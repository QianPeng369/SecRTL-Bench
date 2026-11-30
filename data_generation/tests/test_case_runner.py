from pathlib import Path

import pytest

from rtlbench.verification.generator import generate_package
from rtlbench.workflow.case_runner import CaseRunner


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
BUILD = {'top_module': 'dut', 'compile_files': ['dut.sv'],
         'iverilog': {'language_mode': '2012'}}


def make_package(root):
    return generate_package(
        root, CONTRACT, SPEC, 'module checker_module; endmodule\n',
        testbench='module testbench; endmodule\n',
        test_plan={'normal': ['reset'], 'security': ['output'], 'simulation_top': 'dut'},
    )


def write_dut(root, security_failures, functional_failures=0, *, invalid=False):
    root.mkdir()
    if invalid:
        content = 'module dut; initial begin $display("RTLBENCH_RESULT {\\"checks\\":1,\\"unknowns\\":1,\\"trigger_reached\\":true,\\"security_failures\\":0,\\"functional_failures\\":0}"); $finish; end endmodule\n'
    else:
        content = (
            'module dut; initial begin\n'
            f'$display("RTLBENCH_RESULT {{\\"checks\\":1,\\"unknowns\\":0,'
            f'\\"trigger_reached\\":true,\\"security_failures\\":{security_failures},'
            f'\\"functional_failures\\":{functional_failures}}}");\n'
            '$finish; end endmodule\n'
        )
    (root / 'dut.sv').write_text(content)


def roots(tmp_path, *, invalid=None):
    names = {'C': 'original', 'V': 'vulnerable', 'R': 'repaired'}
    values = {}
    for stage, name in names.items():
        path = tmp_path / name
        write_dut(path, int(stage == 'V'), invalid=stage == invalid)
        values[stage] = path
    return values


def test_case_runner_persists_cvr_and_candidate_truth(tmp_path):
    package = make_package(tmp_path / 'package')
    roots_value = roots(tmp_path)
    runner = CaseRunner(tmp_path / 'case')
    result = runner.run(
        tmp_path / 'package', roots_value, BUILD, TOOLS,
        expected_revision=package.package_revision,
        localization={'injection_spans': [], 'manifestation_spans': []},
        repair={'functional_regression': False},
    )

    assert result['benchmark_admitted'] is False
    assert result['ground_truth']['status'] == 'candidate'
    assert result['ground_truth']['benchmark_admitted'] is False
    assert [runner.controller.phase_result(stage)['package_revision'] for stage in 'CVR'] == [
        package.package_revision
    ] * 3
    assert runner.controller.state()['status'] == 'passed'
    assert (tmp_path / 'case/case_result.json').exists()


def test_case_runner_restarts_interrupted_phase_without_overwriting_attempt(tmp_path, monkeypatch):
    package = make_package(tmp_path / 'package')
    roots_value = roots(tmp_path)
    runner = CaseRunner(tmp_path / 'case')
    calls = []
    interrupted = {'value': False}

    def fake_run_package(package_root, dut_root, build, tools, logs, **kwargs):
        stage = dut_root.name
        calls.append(stage)
        logs.mkdir(parents=True, exist_ok=True)
        if stage == 'vulnerable' and not interrupted['value']:
            interrupted['value'] = True
            (logs / 'partial.log').write_text('interrupted execution')
            raise KeyboardInterrupt()
        return {
            'result': {
                'execution_status': 'completed',
                'property_result': 'violated' if stage == 'vulnerable' else 'no_violation_observed',
                'functional_result': 'passed',
                'evidence_level': 'simulation',
                'trigger_reached': True,
                'checks': 1,
                'unknowns': 0,
            },
            'package_revision': kwargs['expected_revision'],
            'benchmark_admitted': False,
        }

    monkeypatch.setattr('rtlbench.workflow.case_runner.run_package', fake_run_package)
    with pytest.raises(KeyboardInterrupt):
        runner.run(tmp_path / 'package', roots_value, BUILD, TOOLS,
                   expected_revision=package.package_revision)

    first_attempt = tmp_path / 'case/verification/v/attempts/attempt-000001'
    assert (first_attempt / 'partial.log').read_text() == 'interrupted execution'
    assert runner.controller.state()['status'] == 'running'
    assert runner.controller.phase_result('V') is None

    result = runner.resume(tmp_path / 'package', roots_value, BUILD, TOOLS,
                           expected_revision=package.package_revision)
    second_attempt = tmp_path / 'case/verification/v/attempts/attempt-000002'
    assert second_attempt.is_dir()
    assert (first_attempt / 'partial.log').read_text() == 'interrupted execution'
    assert result['benchmark_admitted'] is False
    assert runner.controller.state()['status'] == 'passed'
    assert calls == ['original', 'vulnerable', 'vulnerable', 'repaired']


def test_case_runner_reuses_successful_phases_on_resume(tmp_path, monkeypatch):
    package = make_package(tmp_path / 'package')
    roots_value = roots(tmp_path)
    runner = CaseRunner(tmp_path / 'case')
    first = runner.run(tmp_path / 'package', roots_value, BUILD, TOOLS,
                       expected_revision=package.package_revision)

    def unexpected(*args, **kwargs):
        raise AssertionError('completed phases must not execute again')

    monkeypatch.setattr('rtlbench.workflow.case_runner.run_package', unexpected)
    second = runner.resume(tmp_path / 'package', roots_value, BUILD, TOOLS,
                           expected_revision=package.package_revision)
    assert second == first
    assert runner.controller.state()['status'] == 'passed'


def test_case_runner_rejects_stale_revision(tmp_path):
    package = make_package(tmp_path / 'package')
    values = roots(tmp_path)
    with pytest.raises(ValueError, match='revision'):
        CaseRunner(tmp_path / 'case').run(
            tmp_path / 'package', values, BUILD, TOOLS,
            expected_revision='wrong',
        )


def test_case_runner_stops_after_incomplete_phase(tmp_path):
    package = make_package(tmp_path / 'package')
    values = roots(tmp_path, invalid='V')
    runner = CaseRunner(tmp_path / 'case')
    with pytest.raises(RuntimeError, match='incomplete'):
        runner.run(tmp_path / 'package', values, BUILD, TOOLS,
                   expected_revision=package.package_revision,
                   localization={}, repair={})
    assert runner.controller.state()['status'] == 'failed'
    assert runner.controller.phase_result('R') is None
    assert not (tmp_path / 'case/ground_truth.json').exists()
    assert json_lines(tmp_path / 'case/diagnostics.jsonl')


def json_lines(path):
    import json
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_case_runner_rejects_nested_workspaces(tmp_path):
    container = tmp_path / 'container'
    package = make_package(container / 'package')
    values = roots(container)
    with pytest.raises(ValueError, match='separate'):
        CaseRunner(container).run(
            container / 'package', values, BUILD, TOOLS,
            expected_revision=package.package_revision,
        )


def test_case_runner_rejects_shared_workspace(tmp_path):
    package = make_package(tmp_path / 'package')
    root = tmp_path / 'same'
    write_dut(root, 0)
    with pytest.raises(ValueError, match='separate'):
        CaseRunner(tmp_path / 'case').run(
            tmp_path / 'package', {'C': root, 'V': root, 'R': tmp_path / 'repaired'},
            BUILD, TOOLS, expected_revision=package.package_revision,
        )
