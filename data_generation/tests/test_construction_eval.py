"""Focused durable A4 construction-to-C/V candidate workflow tests."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from rtlbench.verification.generator import generate_package
from rtlbench.workflow.construction_eval import (
    resume_construction_evaluation,
    run_construction_evaluation,
)


TOOLS = Path('/root/Project/oss-cad-suite/bin')
CONTRACT = {
    'cwe_id': 'CWE-123', 'assets': ['asset_1'],
    'threat_model': 'Authorized local test.',
    'environment_assumptions': ['The harness drives the DUT.'],
    'normal_behavior': ['The module runs.'], 'trigger_conditions': ['A sample executes.'],
    'security_property': 'No unauthorized exposure.',
    'observations': ['The output is observed.'], 'expected_asset_impact': 'None.',
    'evidence': [{'file': 'dut.sv', 'start_line': 1, 'end_line': 1}],
    'verification_scope': 'Bounded simulation.',
}
SPEC = {
    'top_module': 'dut', 'normal_scope': ['reset'], 'security_scope': ['output'],
    'checker_entry': 'checker.sv', 'testbench_entry': 'testbench.sv',
    'sampling': ['posedge clk'],
}
BUILD = {
    'top_module': 'dut', 'compile_files': ['dut.sv'],
    'iverilog': {'language_mode': '2012'},
}
PATCH = (
    '--- a/dut.sv\n'
    '+++ b/dut.sv\n'
    '@@ -1,1 +1,1 @@\n'
    '-module dut; initial begin\n'
    '+module dut; initial begin\n'
)
# Use a whole-line replacement so the test exercises a real, meaningful RTL change.
BASE_DUT = (
    'module dut; initial begin\n'
    '$display("RTLBENCH_RESULT {\\"checks\\":1,\\"unknowns\\":0,\\"trigger_reached\\":true,\\"security_failures\\":0,\\"functional_failures\\":0}");\n'
    '$finish; end endmodule\n'
)
VULNERABLE_DUT = BASE_DUT.replace('\\"security_failures\\":0', '\\"security_failures\\":1')
PATCH = (
    '--- a/dut.sv\n'
    '+++ b/dut.sv\n'
    '@@ -2,1 +2,1 @@\n'
    f'-{BASE_DUT.splitlines()[1]}\n'
    f'+{VULNERABLE_DUT.splitlines()[1]}\n'
)


def make_package(root: Path):
    return generate_package(
        root, CONTRACT, SPEC, 'module checker_module; endmodule\n',
        testbench='module testbench; endmodule\n',
        test_plan={'normal': ['reset'], 'security': ['output'], 'simulation_top': 'dut'},
    )


def write_dut(root: Path, *, security_failures: int = 0,
              functional_failures: int = 0, unknowns: int = 0,
              trigger_reached: bool = True, malformed: bool = False) -> None:
    root.mkdir(parents=True)
    if malformed:
        content = 'module dut; initial begin $display("RTLBENCH_RESULT {bad-json}"); $finish; end endmodule\n'
    else:
        content = (
            'module dut; initial begin\n'
            f'$display("RTLBENCH_RESULT {{\\"checks\\":1,\\"unknowns\\":{unknowns},'
            f'\\"trigger_reached\\":{str(trigger_reached).lower()},'
            f'\\"security_failures\\":{security_failures},'
            f'\\"functional_failures\\":{functional_failures}}}");\n'
            '$finish; end endmodule\n'
        )
    (root / 'dut.sv').write_text(content)


def invoke(tmp_path: Path, *, c_security: int = 0, c_functional: int = 0,
           c_unknowns: int = 0, c_trigger: bool = True, c_malformed: bool = False,
           v_security: int = 1, v_functional: int = 0,
           v_unknowns: int = 0, v_trigger: bool = True, v_malformed: bool = False,
           build: dict | None = None, patch: str = PATCH, contract: dict = CONTRACT,
           monkeypatch=None):
    package = make_package(tmp_path / 'package')
    c_root = tmp_path / 'C'
    v_root = tmp_path / 'V'
    # Keep the source file patchable; the fake worker controls execution outcomes.
    write_dut(c_root)
    write_dut(v_root, security_failures=v_security,
              functional_failures=v_functional, unknowns=v_unknowns,
              trigger_reached=v_trigger, malformed=v_malformed)
    # A workflow constructs V itself; the prepared fixture is used only as a source
    # of selectable outcomes for the fake worker in classification-only tests.
    v_root.rename(tmp_path / 'v-template')
    if monkeypatch is not None:
        from rtlbench.workflow import construction_eval

        def fake_run(package_root, dut_root, build_decl, tools, logs, **kwargs):
            stage = 'C' if dut_root == c_root else 'V'
            template = tmp_path / 'v-template'
            if stage == 'C':
                values = (c_security, c_functional, c_unknowns, c_trigger, c_malformed)
            else:
                values = (v_security, v_functional, v_unknowns, v_trigger, v_malformed)
            sec, func, unknowns, trigger, malformed = values
            report = {
                'result': {
                    'execution_status': 'completed',
                    'property_result': ('inconclusive' if malformed or unknowns or not trigger else
                                        'violated' if sec else 'no_violation_observed'),
                    'functional_result': ('inconclusive' if malformed or unknowns else
                                          'failed' if func else 'passed'),
                    'evidence_level': 'simulation', 'trigger_reached': trigger,
                    'checks': 0 if malformed else 1, 'unknowns': unknowns,
                },
                'package_revision': kwargs['expected_revision'],
                'benchmark_admitted': False,
            }
            logs.mkdir(parents=True, exist_ok=True)
            (logs / 'worker-report.json').write_text(json.dumps(report))
            return report

        monkeypatch.setattr(construction_eval, 'run_package', fake_run)
    return package, c_root, v_root, tmp_path / 'case', build or BUILD


def evaluate(package, c_root, v_root, case_dir, build=BUILD, *, patch=PATCH,
             contract=CONTRACT, resume=False):
    return run_construction_evaluation(
        package_root=package[0] if isinstance(package, tuple) else package,
        c_root=c_root, v_root=v_root, contract=contract, build=build,
        allowed_files={'dut.sv'}, patch=patch, tools=TOOLS, case_dir=case_dir,
        expected_revision=package[1] if isinstance(package, tuple) else None,
        resume=resume,
    )


def test_construction_eval_runs_frozen_cv_candidate(tmp_path):
    package = make_package(tmp_path / 'package')
    c_root = tmp_path / 'C'
    write_dut(c_root)
    case_dir = tmp_path / 'case'
    result = run_construction_evaluation(
        tmp_path / 'package', c_root, tmp_path / 'V', CONTRACT, BUILD,
        {'dut.sv'}, PATCH, TOOLS, case_dir,
        expected_revision=package.package_revision,
    )

    assert result['status'] == 'cv_candidate'
    assert result['package_revision'] == package.package_revision
    assert result['benchmark_admitted'] is False
    assert result['checker_validated'] is False
    assert result['C']['result']['property_result'] == 'no_violation_observed'
    assert result['V']['result']['property_result'] == 'violated'
    assert result['C']['result']['functional_result'] == 'passed'
    assert result['V']['result']['functional_result'] == 'passed'
    assert result['c_input_hashes_before'] == result['c_input_hashes_after']
    assert result['v_input_hashes_before_execution'] == result['v_input_hashes_after']
    assert result['patch_sha256']
    assert result['modified_files'] == ['dut.sv']
    assert (case_dir / 'verification/c/attempts/attempt-000001').is_dir()
    assert (case_dir / 'verification/v/attempts/attempt-000001').is_dir()
    assert json.loads((tmp_path / 'V/construction.json').read_text())['benchmark_admitted'] is False


def test_construction_eval_retries_incomplete_phase_without_reusing_it(tmp_path, monkeypatch):
    package = make_package(tmp_path / 'package')
    c_root = tmp_path / 'C'
    write_dut(c_root)
    from rtlbench.workflow import construction_eval

    calls = []
    incomplete_sent = False

    def fake_run(package_root, dut_root, build, tools, logs, **kwargs):
        nonlocal incomplete_sent
        stage = 'C' if dut_root == c_root else 'V'
        calls.append(stage)
        logs.mkdir(parents=True, exist_ok=True)
        if stage == incomplete_stage and not incomplete_sent:
            incomplete_sent = True
            (logs / 'partial.log').write_text('partial execution')
            report_result = {
                'execution_status': 'timeout', 'property_result': 'not_run',
                'functional_result': 'not_run', 'evidence_level': 'none',
                'trigger_reached': False, 'checks': 0, 'unknowns': 0,
            }
            return {
                'result': report_result,
                'package_revision': kwargs['expected_revision'],
                'benchmark_admitted': False,
            }
        report_result = {
            'execution_status': 'completed',
            'property_result': 'violated' if stage == 'V' else 'no_violation_observed',
            'functional_result': 'passed', 'evidence_level': 'simulation',
            'trigger_reached': True, 'checks': 1, 'unknowns': 0,
        }
        return {
            'result': report_result,
            'package_revision': kwargs['expected_revision'],
            'benchmark_admitted': False,
        }

    for incomplete_stage in ('C', 'V'):
        case_dir = tmp_path / f'case-{incomplete_stage}'
        v_root = tmp_path / f'V-{incomplete_stage}'
        calls.clear()
        incomplete_sent = False
        monkeypatch.setattr(construction_eval, 'run_package', fake_run)
        args = (tmp_path / 'package', c_root, v_root, CONTRACT, BUILD,
                {'dut.sv'}, PATCH, TOOLS, case_dir)
        kwargs = {'expected_revision': package.package_revision}

        first = run_construction_evaluation(*args, **kwargs)
        assert first['status'] == 'inconclusive'
        assert not (case_dir / 'construction_eval.json').exists()
        assert not (case_dir / f'phase_results/{incomplete_stage}.json').exists()
        assert (case_dir / f'verification/{incomplete_stage.lower()}/attempts/attempt-000001/partial.log').read_text() == 'partial execution'

        resumed = resume_construction_evaluation(*args, **kwargs)
        assert resumed['status'] == 'cv_candidate'
        assert calls.count(incomplete_stage) == 2
        assert (case_dir / f'verification/{incomplete_stage.lower()}/attempts/attempt-000002').is_dir()
        if incomplete_stage == 'C':
            assert calls == ['C', 'C', 'V']
        else:
            assert calls == ['C', 'V', 'V']


@pytest.mark.parametrize('kwargs,expected_status', [
    ({'c_malformed': True}, 'not_candidate'),
    ({'v_functional': 1}, 'not_candidate'),
    ({'v_security': 0}, 'not_candidate'),
    ({'v_unknowns': 1}, 'not_candidate'),
    ({'v_trigger': False}, 'not_candidate'),
])
def test_construction_eval_conservative_classification(tmp_path, monkeypatch, kwargs, expected_status):
    package, c_root, v_root, case_dir, build = invoke(
        tmp_path, monkeypatch=monkeypatch, **kwargs
    )
    result = run_construction_evaluation(
        package_root=tmp_path / 'package', c_root=c_root, v_root=v_root,
        contract=CONTRACT, build=build, allowed_files={'dut.sv'}, patch=PATCH,
        tools=TOOLS, case_dir=case_dir, expected_revision=package.package_revision,
    )
    assert result['status'] == expected_status
    if kwargs.get('c_malformed'):
        assert result['C']['result']['functional_result'] == 'inconclusive'
        # A malformed record is an execution-complete but inconclusive result, so
        # the later V run may execute but cannot turn the pair into a candidate.
        assert result['V'] is not None
        assert (case_dir / 'verification/v/attempts/attempt-000001').is_dir()
    assert result['benchmark_admitted'] is False
    assert result['checker_validated'] is False


def test_construction_eval_retains_interrupted_attempt_and_resumes(tmp_path, monkeypatch):
    package = make_package(tmp_path / 'package')
    c_root = tmp_path / 'C'
    write_dut(c_root)
    v_root = tmp_path / 'V'
    case_dir = tmp_path / 'case'
    from rtlbench.workflow import construction_eval

    calls = []
    interrupted = False

    def fake_run(package_root, dut_root, build, tools, logs, **kwargs):
        nonlocal interrupted
        stage = 'C' if dut_root == c_root else 'V'
        calls.append(stage)
        logs.mkdir(parents=True, exist_ok=True)
        if stage == 'V' and not interrupted:
            interrupted = True
            (logs / 'partial.log').write_text('partial execution')
            raise KeyboardInterrupt()
        result = {
            'execution_status': 'completed',
            'property_result': 'violated' if stage == 'V' else 'no_violation_observed',
            'functional_result': 'passed', 'evidence_level': 'simulation',
            'trigger_reached': True, 'checks': 1, 'unknowns': 0,
        }
        return {'result': result, 'package_revision': kwargs['expected_revision'],
                'benchmark_admitted': False}

    monkeypatch.setattr(construction_eval, 'run_package', fake_run)
    args = (tmp_path / 'package', c_root, v_root, CONTRACT, BUILD,
            {'dut.sv'}, PATCH, TOOLS, case_dir)
    kwargs = {'expected_revision': package.package_revision}
    with pytest.raises(KeyboardInterrupt):
        run_construction_evaluation(*args, **kwargs)
    partial = case_dir / 'verification/v/attempts/attempt-000001/partial.log'
    assert partial.read_text() == 'partial execution'
    assert (case_dir / 'phase_results/C.json').is_file()
    result = resume_construction_evaluation(*args, **kwargs)
    assert result['status'] == 'cv_candidate'
    assert calls == ['C', 'V', 'V']
    assert (case_dir / 'verification/v/attempts/attempt-000002').is_dir()
    assert partial.read_text() == 'partial execution'


def test_construction_eval_reuses_completed_phases_and_final(tmp_path, monkeypatch):
    package = make_package(tmp_path / 'package')
    c_root = tmp_path / 'C'
    write_dut(c_root)
    from rtlbench.workflow import construction_eval

    calls = []
    def fake_run(package_root, dut_root, build, tools, logs, **kwargs):
        calls.append(dut_root)
        stage = 'C' if dut_root == c_root else 'V'
        result = {
            'execution_status': 'completed',
            'property_result': 'violated' if stage == 'V' else 'no_violation_observed',
            'functional_result': 'passed', 'evidence_level': 'simulation',
            'trigger_reached': True, 'checks': 1, 'unknowns': 0,
        }
        return {'result': result, 'package_revision': kwargs['expected_revision'],
                'benchmark_admitted': False}
    monkeypatch.setattr(construction_eval, 'run_package', fake_run)
    args = (tmp_path / 'package', c_root, tmp_path / 'V', CONTRACT, BUILD,
            {'dut.sv'}, PATCH, TOOLS, tmp_path / 'case')
    kwargs = {'expected_revision': package.package_revision}
    first = run_construction_evaluation(*args, **kwargs)
    second = resume_construction_evaluation(*args, **kwargs)
    assert first == second
    assert calls == [c_root, tmp_path / 'V']


def test_construction_eval_rejects_contract_revision_and_existing_outputs(tmp_path):
    package = make_package(tmp_path / 'package')
    c_root = tmp_path / 'C'
    write_dut(c_root)
    with pytest.raises(ValueError, match='revision'):
        run_construction_evaluation(
            tmp_path / 'package', c_root, tmp_path / 'V', CONTRACT, BUILD,
            {'dut.sv'}, PATCH, TOOLS, tmp_path / 'case', expected_revision='wrong',
        )
    with pytest.raises(ValueError, match='Contract'):
        run_construction_evaluation(
            tmp_path / 'package', c_root, tmp_path / 'V',
            {**CONTRACT, 'cwe_id': 'CWE-999'}, BUILD, {'dut.sv'}, PATCH,
            TOOLS, tmp_path / 'case', expected_revision=package.package_revision,
        )

    other_v = tmp_path / 'existing-v'
    other_v.mkdir()
    with pytest.raises(FileExistsError):
        run_construction_evaluation(
            tmp_path / 'package', c_root, other_v, CONTRACT, BUILD,
            {'dut.sv'}, PATCH, TOOLS, tmp_path / 'case2',
            expected_revision=package.package_revision,
        )
    case = tmp_path / 'case3'
    case.mkdir()
    with pytest.raises(FileExistsError):
        run_construction_evaluation(
            tmp_path / 'package', c_root, tmp_path / 'V3', CONTRACT, BUILD,
            {'dut.sv'}, PATCH, TOOLS, case,
            expected_revision=package.package_revision,
        )


@pytest.mark.parametrize('bad_patch', [
    '--- a/checker.sv\n+++ b/checker.sv\n@@ -1,1 +1,1 @@\n-a\n+b\n',
    '--- a/new.sv\n+++ b/new.sv\n@@ -0,0 +1,1 @@\n+a\n',
    '--- a/dut.sv\n+++ b/dut.sv\n@@ -1,1 +1,1 @@\n module dut;\n',
])
def test_construction_eval_rejects_invalid_patch_before_creating_outputs(tmp_path, bad_patch):
    package = make_package(tmp_path / 'package')
    c_root = tmp_path / 'C'
    write_dut(c_root)
    with pytest.raises(ValueError):
        run_construction_evaluation(
            tmp_path / 'package', c_root, tmp_path / 'V', CONTRACT, BUILD,
            {'dut.sv'}, bad_patch, TOOLS, tmp_path / 'case',
            expected_revision=package.package_revision,
        )
    assert not (tmp_path / 'V').exists()
    assert not (tmp_path / 'case/request.json').exists()


def test_construction_eval_rejects_nested_and_missing_input_paths(tmp_path):
    package = make_package(tmp_path / 'package')
    c_root = tmp_path / 'C'
    write_dut(c_root)
    with pytest.raises(ValueError, match='separate'):
        run_construction_evaluation(
            tmp_path / 'package', c_root, tmp_path / 'V', CONTRACT, BUILD,
            {'dut.sv'}, PATCH, TOOLS, tmp_path / 'package/case',
            expected_revision=package.package_revision,
        )
    with pytest.raises(FileNotFoundError, match='Missing declared compile file'):
        run_construction_evaluation(
            tmp_path / 'package', c_root, tmp_path / 'V2', CONTRACT,
            {**BUILD, 'compile_files': ['missing.sv']}, {'missing.sv'}, PATCH,
            TOOLS, tmp_path / 'case2', expected_revision=package.package_revision,
        )


def test_construction_eval_rejects_stale_resume_request(tmp_path):
    package = make_package(tmp_path / 'package')
    c_root = tmp_path / 'C'
    write_dut(c_root)
    from rtlbench.workflow import construction_eval

    def interrupted(*args, **kwargs):
        raise KeyboardInterrupt()
    # A construction must first exist; interruption at C leaves resumable state.
    original = construction_eval.run_package
    construction_eval.run_package = interrupted
    args = (tmp_path / 'package', c_root, tmp_path / 'V', CONTRACT, BUILD,
            {'dut.sv'}, PATCH, TOOLS, tmp_path / 'case')
    kwargs = {'expected_revision': package.package_revision}
    try:
        with pytest.raises(KeyboardInterrupt):
            run_construction_evaluation(*args, **kwargs)
    finally:
        construction_eval.run_package = original
    with pytest.raises(ValueError, match='request changed'):
        resume_construction_evaluation(*args[:6], '\n' + PATCH, *args[7:], **kwargs)


def test_legal_input_functional_violation_gets_verified_causality(tmp_path, monkeypatch):
    """V may fail a normal test when deterministic evidence ties it to the target."""
    legal_contract = dict(
        CONTRACT,
        vulnerability_class='legal_input_functional_violation',
        security_impact_type='integrity_violation',
        trigger_conditions=['legal write to a reserved address'],
        legal_trigger_inputs=['legal write to a reserved address'],
        expected_functional_impact='target_related_anomaly',
        evidence=[{'file': 'dut.sv', 'start_line': 2, 'end_line': 2}],
    )
    package = generate_package(
        tmp_path / 'package', legal_contract, SPEC,
        'module checker_module; endmodule\n',
        testbench='module testbench; endmodule\n',
        test_plan={'normal': ['reset'], 'security': ['output'],
                   'simulation_top': 'dut'},
    )
    base = (
        'module dut;\n'
        '  assign y = a;\n'
        'endmodule\n'
    )
    patch = ('--- a/dut.sv\n+++ b/dut.sv\n@@ -2,1 +2,1 @@\n'
             '-  assign y = a;\n+  assign y = b;\n')
    c_root = tmp_path / 'C'
    c_root.mkdir()
    (c_root / 'dut.sv').write_text(base)

    from rtlbench.workflow import construction_eval

    def fake_run(package_root, dut_root, build_decl, tools, logs, **kwargs):
        values = {
            'execution_status': 'completed', 'evidence_level': 'simulation',
            'trigger_reached': True, 'checks': 5, 'unknowns': 0,
        }
        if dut_root == c_root:
            result = dict(
                values, property_result='no_violation_observed',
                functional_result='passed', normal_functional_result='passed',
                attack_functional_result='passed', functional_impact_type='none',
            )
        else:
            result = dict(
                values, property_result='violated', functional_result='failed',
                normal_functional_result='failed', attack_functional_result='failed',
                functional_impact_type='target_related_anomaly',
                legal_input_anomaly_observed=True,
                normal_functional_failures=3, legal_input_anomalies=3,
                target_related_functional_anomalies=3, target_related_claimed=True,
            )
        logs.mkdir(parents=True, exist_ok=True)
        report = {'result': result, 'package_revision': kwargs['expected_revision'],
                  'benchmark_admitted': False}
        (logs / 'worker-report.json').write_text(json.dumps(report))
        return report

    monkeypatch.setattr(construction_eval, 'run_package', fake_run)
    report = run_construction_evaluation(
        package_root=tmp_path / 'package', c_root=c_root,
        v_root=tmp_path / 'V', contract=legal_contract, build=BUILD,
        allowed_files={'dut.sv'}, patch=patch, tools=TOOLS,
        case_dir=tmp_path / 'case', expected_revision=package.package_revision,
    )
    assert report['status'] == 'cv_candidate'
    assert report['causality_status'] == 'verified'
    assert report['functional_failure_class'] == 'target_related_functional_violation'
    assert report['functional_impact']['V']['normal_functional_result'] == 'failed'
    assert report['functional_impact']['V']['legal_input_anomalies'] == 3
    assert report['V']['result']['normal_functional_result'] == 'failed'
