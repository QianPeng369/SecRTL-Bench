"""Focused durable A5 repair-evaluation tests."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from rtlbench.agents.repair import validate_repair_diagnostic
from rtlbench.verification.generator import generate_package
from rtlbench.workflow.construction_eval import run_construction_evaluation
from rtlbench.workflow.repair_eval import (
    resume_repair_evaluation,
    run_repair_evaluation,
)


TOOLS = Path('/root/Project/oss-cad-suite/bin')
CONTRACT = {
    'cwe_id': 'CWE-123', 'assets': ['asset_1'],
    'threat_model': 'Authorized local repair evaluation.',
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
BASE_DUT = (
    'module dut; initial begin\n'
    '$display("RTLBENCH_RESULT {\\"checks\\":1,\\"unknowns\\":0,\\"trigger_reached\\":true,\\"security_failures\\":0,\\"functional_failures\\":0}");\n'
    '$finish; end endmodule\n'
)
VULNERABLE_DUT = BASE_DUT.replace('\\"security_failures\\":0', '\\"security_failures\\":1')
CONSTRUCTION_PATCH = (
    '--- a/dut.sv\n+++ b/dut.sv\n@@ -2,1 +2,1 @@\n'
    f'-{BASE_DUT.splitlines()[1]}\n+{VULNERABLE_DUT.splitlines()[1]}\n'
)
REPAIR_PATCH = (
    '--- a/dut.sv\n+++ b/dut.sv\n@@ -2,1 +2,1 @@\n'
    f'-{VULNERABLE_DUT.splitlines()[1]}\n+{BASE_DUT.splitlines()[1]}\n'
)
PERSISTENT_LINE = VULNERABLE_DUT.splitlines()[1].replace('\\"checks\\":1', '\\"checks\\":2')
PERSISTENT_VIOLATION_PATCH = (
    '--- a/dut.sv\n+++ b/dut.sv\n@@ -2,1 +2,1 @@\n'
    f'-{VULNERABLE_DUT.splitlines()[1]}\n+{PERSISTENT_LINE}\n'
)
NORMAL_FAILURE_LINE = BASE_DUT.splitlines()[1].replace(
    '\\"functional_failures\\":0', '\\"functional_failures\\":1')
NORMAL_FAILURE_PATCH = (
    '--- a/dut.sv\n+++ b/dut.sv\n@@ -2,1 +2,1 @@\n'
    f'-{VULNERABLE_DUT.splitlines()[1]}\n+{NORMAL_FAILURE_LINE}\n'
)
RESIDUAL_ANOMALY_LINE = BASE_DUT.splitlines()[1].replace(
    '\\"functional_failures\\":0',
    '\\"functional_failures\\":0,\\"attack_anomalies\\":1,'
    '\\"target_related_anomalies\\":1')
RESIDUAL_ANOMALY_PATCH = (
    '--- a/dut.sv\n+++ b/dut.sv\n@@ -2,1 +2,1 @@\n'
    f'-{VULNERABLE_DUT.splitlines()[1]}\n+{RESIDUAL_ANOMALY_LINE}\n'
)


def make_package(root: Path):
    return generate_package(
        root, CONTRACT, SPEC, 'module checker_module; endmodule\n',
        testbench='module testbench; endmodule\n',
        test_plan={'normal': ['reset'], 'security': ['output'], 'simulation_top': 'dut'},
    )


def write_dut(root: Path, content: str = BASE_DUT) -> None:
    root.mkdir()
    (root / 'dut.sv').write_text(content)


def make_a4(tmp_path: Path):
    package_root = tmp_path / 'package'
    package = make_package(package_root)
    c_root = tmp_path / 'C'
    write_dut(c_root)
    v_root = tmp_path / 'V'
    a4_dir = tmp_path / 'a4'
    a4 = run_construction_evaluation(
        package_root, c_root, v_root, CONTRACT, BUILD, {'dut.sv'},
        CONSTRUCTION_PATCH, TOOLS, a4_dir, expected_revision=package.package_revision,
    )
    assert a4['status'] == 'cv_candidate'
    return package_root, package.package_revision, c_root, v_root, a4_dir


def _diagnostic_from_a4(a4_dir: Path) -> dict:
    phase = json.loads((a4_dir / 'phase_results/V.json').read_text())
    result = dict(phase['report']['result'])
    result['failure_kind'] = 'property_violation'
    return result


def _run_a5(tmp_path: Path, *, patch: str = REPAIR_PATCH, diagnostic=None,
            v_root: Path | None = None, **kwargs):
    package_root, revision, _, created_v, a4_dir = make_a4(tmp_path)
    v_root = v_root or created_v
    diagnostic = diagnostic or _diagnostic_from_a4(a4_dir)
    result = run_repair_evaluation(
        package_root, a4_dir, v_root, tmp_path / 'R', CONTRACT, BUILD,
        {'dut.sv'}, diagnostic, patch, TOOLS, tmp_path / 'a5',
        expected_revision=revision, **kwargs,
    )
    return result, package_root, v_root, a4_dir


def test_repair_eval_success_isolated_and_hash_bound(tmp_path):
    result, package_root, v_root, a4_dir = _run_a5(tmp_path)

    assert result['status'] == 'repair_success'
    assert result['patch_applied'] is True
    assert result['modified_files'] == ['dut.sv']
    assert result['benchmark_admitted'] is False
    assert result['checker_validated'] is False
    assert result['V']['result']['property_result'] == 'violated'
    assert result['R']['result']['property_result'] == 'no_violation_observed'
    assert result['R']['result']['functional_result'] == 'passed'
    assert result['v_input_hashes_before_execution'] == result['v_input_hashes_after']
    assert result['r_input_hashes_before_execution'] == result['r_input_hashes_after']
    assert result['a4_request_signature']
    assert (tmp_path / 'a5/verification/v/attempts/attempt-000001').is_dir()
    assert (tmp_path / 'a5/verification/r/attempts/attempt-000001').is_dir()
    assert (tmp_path / 'R/repair.json').is_file()
    assert json.loads((package_root / 'frozen.json').read_text())['revision'] == result['package_revision']
    assert (v_root / 'dut.sv').read_text() == VULNERABLE_DUT
    assert (a4_dir / 'construction_eval.json').is_file()


def test_repair_eval_does_not_claim_success_for_persistent_violation(tmp_path):
    result, _, _, _ = _run_a5(tmp_path, patch=PERSISTENT_VIOLATION_PATCH)
    assert result['status'] == 'repair_failed'
    assert result['patch_applied'] is True
    assert result['R']['result']['property_result'] == 'violated'
    assert result['benchmark_admitted'] is False


def test_repair_eval_rejects_repair_that_breaks_normal_function(tmp_path):
    result, _, _, _ = _run_a5(tmp_path, patch=NORMAL_FAILURE_PATCH)
    assert result['status'] == 'repair_failed'
    assert result['R']['result']['property_result'] == 'no_violation_observed'
    assert result['R']['result']['normal_functional_result'] == 'failed'
    assert result['benchmark_admitted'] is False


def test_repair_eval_rejects_residual_target_anomaly(tmp_path):
    result, _, _, _ = _run_a5(tmp_path, patch=RESIDUAL_ANOMALY_PATCH)
    assert result['status'] == 'repair_failed'
    assert result['R']['result']['property_result'] == 'no_violation_observed'
    assert result['residual_target_anomalies'] == 1
    assert result['benchmark_admitted'] is False


def test_repair_eval_rejects_diagnostic_mismatch_before_outputs(tmp_path):
    package_root, revision, _, v_root, a4_dir = make_a4(tmp_path)
    diagnostic = _diagnostic_from_a4(a4_dir)
    diagnostic['property_result'] = 'no_violation_observed'
    with pytest.raises(ValueError, match='does not match A4'):
        run_repair_evaluation(
            package_root, a4_dir, v_root, tmp_path / 'R', CONTRACT, BUILD,
            {'dut.sv'}, diagnostic, REPAIR_PATCH, TOOLS, tmp_path / 'a5',
            expected_revision=revision,
        )
    assert not (tmp_path / 'R').exists()
    assert not (tmp_path / 'a5').exists()


def test_repair_eval_rejects_extra_diagnostic_context():
    with pytest.raises(ValueError, match='only normalized'):
        validate_repair_diagnostic({'execution_status': 'completed', 'message': 'answer'})


def test_repair_eval_stops_before_r_for_invalid_v_baseline(tmp_path):
    package_root, revision, _, v_root, a4_dir = make_a4(tmp_path)
    # The A4 evidence remains valid, but the current V bytes are stale and cannot
    # be used as a baseline for a new repair evaluation.
    v_root.joinpath('dut.sv').write_text(BASE_DUT)
    with pytest.raises(ValueError, match='V inputs changed'):
        run_repair_evaluation(
            package_root, a4_dir, v_root, tmp_path / 'R', CONTRACT, BUILD,
            {'dut.sv'}, _diagnostic_from_a4(a4_dir), REPAIR_PATCH, TOOLS,
            tmp_path / 'a5', expected_revision=revision,
        )
    assert not (tmp_path / 'a5').exists()


def test_repair_eval_resume_retries_incomplete_r(tmp_path, monkeypatch):
    package_root, revision, _, v_root, a4_dir = make_a4(tmp_path)
    from rtlbench.workflow import repair_eval

    calls = []
    interrupted = False
    original = repair_eval.run_package

    def fake_run(package_root, dut_root, build, tools, logs, **kwargs):
        nonlocal interrupted
        stage = 'V' if dut_root == v_root else 'R'
        calls.append(stage)
        logs.mkdir(parents=True, exist_ok=True)
        if stage == 'R' and not interrupted:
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

    monkeypatch.setattr(repair_eval, 'run_package', fake_run)
    args = (
        package_root, a4_dir, v_root, tmp_path / 'R', CONTRACT, BUILD,
        {'dut.sv'}, _diagnostic_from_a4(a4_dir), REPAIR_PATCH, TOOLS, tmp_path / 'a5',
    )
    kwargs = {'expected_revision': revision}
    with pytest.raises(KeyboardInterrupt):
        run_repair_evaluation(*args, **kwargs)
    assert (tmp_path / 'a5/verification/r/attempts/attempt-000001/partial.log').read_text() == 'partial execution'
    resumed = resume_repair_evaluation(*args, **kwargs)
    assert resumed['status'] == 'repair_success'
    assert calls == ['V', 'R', 'R']
    assert (tmp_path / 'a5/verification/r/attempts/attempt-000002').is_dir()
    monkeypatch.setattr(repair_eval, 'run_package', original)
