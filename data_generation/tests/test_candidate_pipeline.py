from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from rtlbench.verification.generator import generate_package
from rtlbench.workflow.candidate_pipeline import run_candidate_pipeline


TOOLS = Path('/root/Project/oss-cad-suite/bin')
CONTRACT = {
    'cwe_id': 'CWE-123', 'assets': ['synthetic test asset'],
    'threat_model': 'Synthetic local workflow test.',
    'environment_assumptions': ['The test harness drives the DUT.'],
    'normal_behavior': ['The synthetic module completes.'],
    'trigger_conditions': ['A synthetic sample executes.'],
    'security_property': 'The synthetic test observes the configured result.',
    'observations': ['The simulation result is observed.'],
    'expected_asset_impact': 'No real asset impact; test fixture only.',
    'evidence': [{'file': 'dut.sv', 'start_line': 1, 'end_line': 1}],
    'verification_scope': 'Synthetic bounded simulation fixture.',
}
SPEC = {
    'top_module': 'dut', 'normal_scope': ['synthetic normal run'],
    'security_scope': ['synthetic property result'], 'checker_entry': 'checker.sv',
    'testbench_entry': 'testbench.sv', 'sampling': ['simulation completion'],
}
BUILD = {'top_module': 'dut', 'compile_files': ['dut.sv'],
         'iverilog': {'language_mode': '2012'}}


def _rtl(violates: bool) -> str:
    return (
        'module dut; initial begin '
        '$display("RTLBENCH_RESULT '
        '{\\"checks\\":1,\\"unknowns\\":0,\\"trigger_reached\\":true,'
        f'\\"security_failures\\":{int(violates)},'
        '\\"functional_failures\\":0}"); $finish; end endmodule\n'
    )


def _patch(old: str, new: str) -> str:
    return '--- a/dut.sv\n+++ b/dut.sv\n@@ -1 +1 @@\n' + f'-{old.rstrip()}\n+{new.rstrip()}\n'


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _operation(kind: str, target_hash: str, evidence: str) -> dict:
    return {
        'kind': kind, 'target_file': 'dut.sv', 'target_sha256': target_hash,
        'witness_sha256': 'a' * 64, 'active_dependency_sha256': 'b' * 64,
        'evidence_refs': [evidence],
    }


def _inputs(tmp_path: Path) -> dict:
    package_root = tmp_path / 'package'
    package = generate_package(
        package_root, CONTRACT, SPEC, 'module checker_module; endmodule\n',
        testbench='module testbench; endmodule\n',
        test_plan={'normal': ['synthetic normal run'],
                   'security': ['synthetic property result'], 'simulation_top': 'dut'},
    )
    c_root = tmp_path / 'C'
    c_root.mkdir()
    (c_root / 'dut.sv').write_text(_rtl(False))
    c_text, v_text = _rtl(False), _rtl(True)
    localization = {
        'causal_status': 'confirmed_in_declared_scope',
        'spans': [
            {'role': 'causal', 'file': 'dut.sv', 'file_sha256': _sha(v_text),
             'evidence_refs': ['pipeline-rollback', 'pipeline-forward']},
            {'role': 'manifestation', 'file': 'dut.sv', 'file_sha256': _sha(c_text),
             'evidence_refs': ['synthetic-cvr-fixture']},
            {'role': 'repair', 'file': 'dut.sv', 'file_sha256': _sha(c_text),
             'evidence_refs': ['synthetic-repair-fixture']},
        ],
    }
    reviewer = {
        'reviewer_id': 'synthetic-independent-reviewer',
        'independent_from_contributors': True,
        'findings': [
            {'claim': claim, 'outcome': 'supported',
             'rationale': 'Synthetic fixture for testing only.',
             'evidence_refs': ['synthetic-fixture']}
            for claim in ('cvr_chain', 'causal_localization', 'independent_repair')
        ],
        'attestation': 'Synthetic fixture; this is not a real independent review.',
    }
    return {
        'package_root': package_root, 'expected_revision': package.package_revision,
        'c_root': c_root, 'contract': CONTRACT, 'build': BUILD,
        'allowed_files': {'dut.sv'},
        'construction_patch': _patch(c_text, v_text),
        'repair_patch': _patch(v_text, c_text),
        'rollback_operation': _operation('rollback', _sha(v_text), 'synthetic-rollback'),
        'rollback_patch': _patch(v_text, c_text),
        'forward_operation': _operation('forward', _sha(c_text), 'synthetic-forward'),
        'forward_patch': _patch(c_text, v_text),
        'localization': localization, 'reviewer_evidence': reviewer,
        'contributor_ids': ['synthetic-contributor'], 'tools': TOOLS,
        'case_dir': tmp_path / 'pipeline-case',
        'public_root': tmp_path / 'public-views',
        'private_root': tmp_path / 'private-evaluator',
    }


def test_candidate_pipeline_runs_all_stages_and_resumes_without_new_attempts(tmp_path):
    args = _inputs(tmp_path)
    result = run_candidate_pipeline(**args)

    assert result['status'] == 'task_views_candidate'
    assert result['eligible_tasks'] == ['Detection', 'Localization', 'Repair']
    assert result['benchmark_admitted'] is False
    assert all((args['public_root'] / task / 'manifest.json').is_file()
               for task in ('detection', 'localization', 'repair'))
    assert all(item['benchmark_admitted'] is False for item in json.loads(
        (args['public_root'] / 'manifest.json').read_text()
    )['tasks'].values())

    attempt_dirs = sorted(str(path.relative_to(args['case_dir'])) for path in
                          args['case_dir'].rglob('attempt-*') if path.is_dir())
    resumed = run_candidate_pipeline(**args, resume=True)
    assert resumed == result
    assert sorted(str(path.relative_to(args['case_dir'])) for path in
                  args['case_dir'].rglob('attempt-*') if path.is_dir()) == attempt_dirs


def test_candidate_pipeline_resumes_after_interventions_are_persisted(tmp_path, monkeypatch):
    args = _inputs(tmp_path)
    from rtlbench.workflow import candidate_pipeline

    original_review = candidate_pipeline.review_ground_truth_candidate

    def fail_before_review(*args, **kwargs):
        raise RuntimeError('synthetic interruption after intervention persistence')

    monkeypatch.setattr(candidate_pipeline, 'review_ground_truth_candidate', fail_before_review)
    with pytest.raises(RuntimeError, match='synthetic interruption'):
        run_candidate_pipeline(**args)

    interventions_path = args['case_dir'] / 'interventions.json'
    assert interventions_path.is_file()
    attempt_dirs = sorted(str(path.relative_to(args['case_dir'])) for path in
                          args['case_dir'].rglob('attempt-*') if path.is_dir())
    monkeypatch.setattr(candidate_pipeline, 'review_ground_truth_candidate', original_review)
    result = run_candidate_pipeline(**args, resume=True)

    assert result['status'] == 'task_views_candidate'
    assert result['benchmark_admitted'] is False
    assert sorted(str(path.relative_to(args['case_dir'])) for path in
                  args['case_dir'].rglob('attempt-*') if path.is_dir()) == attempt_dirs


def test_candidate_pipeline_reports_unsupported_rollback_and_resumes(tmp_path):
    args = _inputs(tmp_path)
    vulnerable = _rtl(True)
    neutral_change = vulnerable.replace('module dut;', 'module dut; /* neutral change */')
    args['rollback_patch'] = _patch(vulnerable, neutral_change)

    result = run_candidate_pipeline(**args)
    assert result['status'] == 'rollback_not_supported'
    assert result['benchmark_admitted'] is False
    assert result['evidence_paths']['rollback_outcome'].endswith('outcome.json')
    outcome = json.loads(Path(result['evidence_paths']['rollback_outcome']).read_text())
    assert outcome['status'] == 'not_supported'
    assert outcome['benchmark_admitted'] is False

    attempt_dirs = sorted(str(path.relative_to(args['case_dir'])) for path in
                          args['case_dir'].rglob('attempt-*') if path.is_dir())
    resumed = run_candidate_pipeline(**args, resume=True)
    assert resumed == result
    assert sorted(str(path.relative_to(args['case_dir'])) for path in
                  args['case_dir'].rglob('attempt-*') if path.is_dir()) == attempt_dirs


def test_candidate_pipeline_resume_rejects_changed_review_inputs(tmp_path):
    args = _inputs(tmp_path)
    run_candidate_pipeline(**args)
    changed = dict(args)
    changed['reviewer_evidence'] = {**args['reviewer_evidence'], 'attestation': 'changed'}
    with pytest.raises(ValueError, match='inputs changed|stale'):
        run_candidate_pipeline(**changed, resume=True)


def test_candidate_pipeline_resume_rejects_tampered_task_payload(tmp_path):
    args = _inputs(tmp_path)
    run_candidate_pipeline(**args)
    task_json = args['public_root'] / 'detection' / 'task.json'
    task_json.write_text(task_json.read_text().replace('synthetic', 'tampered'))
    with pytest.raises(ValueError, match='stale|changed'):
        run_candidate_pipeline(**args, resume=True)
