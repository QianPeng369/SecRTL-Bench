from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from rtlbench.dataset.task_views import (
    _assert_public,
    _public_file_names,
    build_task_views,
    evaluate_eligibility,
)
from rtlbench.verification.generator import generate_package
from rtlbench.verification.ground_truth_review import review_ground_truth_candidate


def test_public_guard_rejects_nested_private_keys_and_labels():
    with pytest.raises(ValueError, match='private'):
        _assert_public({'task': {'nested': {'private_causal_labels': 'secret'}}})
    with pytest.raises(ValueError, match='label'):
        _assert_public({'instructions': 'Locate the known vulnerability'})
    with pytest.raises(ValueError, match='private'):
        _assert_public({'notes': 'CWE-123'})


@pytest.mark.parametrize('path', [
    '../outside.sv', '/absolute.sv', 'rtl/../secret.sv',
    'rtl/reference-repair.sv', 'CWE-123/dut.sv', 'vulnerable.sv',
])
def test_task_build_rejects_unsafe_or_label_exposing_paths(path):
    with pytest.raises(ValueError):
        _public_file_names({'top_module': 'dut', 'compile_files': [path]})


def test_eligibility_fails_closed_when_required_evidence_is_missing(tmp_path):
    report = evaluate_eligibility(
        package_root=tmp_path / 'missing-package', expected_revision='a' * 64,
        candidate={}, cvr_evidence={}, repair_evidence={}, interventions=[],
        review={}, reviewer_evidence={}, contributor_ids=[],
    )
    assert report['benchmark_admitted'] is False
    assert set(report['tasks']) == {'Detection', 'Localization', 'Repair'}
    assert all(not item['eligible'] for item in report['tasks'].values())


def test_builder_refuses_to_overwrite_or_share_public_and_private_roots(tmp_path):
    public, private = tmp_path / 'public', tmp_path / 'private'
    public.mkdir()
    with pytest.raises(FileExistsError, match='already exists'):
        build_task_views(
            package_root=tmp_path / 'package', expected_revision='a' * 64,
            candidate={}, cvr_evidence={}, repair_evidence={}, interventions=[],
            review={}, reviewer_evidence={}, contributor_ids=['author'],
            build={'top_module': 'dut', 'compile_files': ['dut.sv']},
            vulnerable_root=tmp_path / 'v', public_root=public, private_root=private,
        )
    with pytest.raises(ValueError, match='separate'):
        build_task_views(
            package_root=tmp_path / 'package', expected_revision='a' * 64,
            candidate={}, cvr_evidence={}, repair_evidence={}, interventions=[],
            review={}, reviewer_evidence={}, contributor_ids=['author'],
            build={'top_module': 'dut', 'compile_files': ['dut.sv']},
            vulnerable_root=tmp_path / 'v', public_root=tmp_path / 'shared',
            private_root=tmp_path / 'shared',
        )


CONTRACT = {
    'cwe_id': 'CWE-123', 'assets': ['status register'],
    'threat_model': 'An untrusted requester can access the interface.',
    'environment_assumptions': ['The test harness drives the DUT.'],
    'normal_behavior': ['Valid requests complete.'],
    'trigger_conditions': ['A request is accepted.'],
    'security_property': 'Unauthorized data is not disclosed.',
    'observations': ['Outputs are sampled.'],
    'expected_asset_impact': 'Confidentiality impact.',
    'evidence': [{'file': 'dut.sv', 'start_line': 1, 'end_line': 1}],
    'verification_scope': 'Bounded local simulation.',
}
SPEC = {
    'top_module': 'dut', 'normal_scope': ['valid request'],
    'security_scope': ['unauthorized response'], 'checker_entry': 'checker.sv',
    'testbench_entry': 'testbench.sv', 'sampling': ['posedge clk'],
}


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def _bound_fixture(tmp_path):
    package_root = tmp_path / 'package'
    package = generate_package(
        package_root, CONTRACT, SPEC, 'module checker_module; endmodule\\n',
        testbench='module testbench; endmodule\\n',
        test_plan={'normal': ['valid request'], 'security': ['unauthorized response'],
                   'simulation_top': 'dut'},
    )
    revision = package.package_revision
    vulnerable_root = tmp_path / 'V'
    vulnerable_root.mkdir()
    vulnerable_rtl = 'module dut; endmodule\\n'
    (vulnerable_root / 'dut.sv').write_text(vulnerable_rtl)
    hashes = {'dut.sv': hashlib.sha256(vulnerable_rtl.encode()).hexdigest()}
    clean = {'execution_status': 'completed', 'property_result': 'no_violation_observed',
             'functional_result': 'passed', 'evidence_level': 'simulation',
             'trigger_reached': True, 'checks': 1, 'unknowns': 0}
    violated = {**clean, 'property_result': 'violated'}

    def report(result, input_hashes):
        return {'package_revision': revision, 'package_verified': True,
                'benchmark_admitted': False, 'result': result,
                'input_hashes': input_hashes, 'input_hashes_before': input_hashes,
                'input_hashes_after': input_hashes}

    c, v, r = report(clean, hashes), report(violated, hashes), report(clean, hashes)
    cvr = {'package_revision': revision, 'C': c, 'V': v, 'R': r,
           'benchmark_admitted': False}
    repair_record = {'modified_files': ['dut.sv'], 'patch_sha256': '2' * 64}
    repair = {'status': 'repair_success', 'package_revision': revision,
              'benchmark_admitted': False, 'V': v, 'R': r, 'repair': repair_record}
    candidate = {
        'status': 'candidate', 'contract_cwe': CONTRACT['cwe_id'],
        'detection': {'c_result': clean, 'v_result': violated, 'r_result': clean},
        'localization': {
            'causal_status': 'confirmed_in_declared_scope',
            'spans': [
                {'role': 'causal', 'file': 'dut.sv',
                 'file_sha256': hashlib.sha256(vulnerable_rtl.encode()).hexdigest(),
                 'evidence_refs': ['rollback-1', 'forward-1']},
                {'role': 'manifestation', 'file': 'dut.sv',
                 'file_sha256': hashes['dut.sv'], 'evidence_refs': ['cvr']},
                {'role': 'repair', 'file': 'dut.sv',
                 'file_sha256': hashes['dut.sv'], 'evidence_refs': ['repair']},
            ],
        },
        'repair': repair_record, 'benchmark_admitted': False,
    }
    interventions = []
    for kind, source_role, source_report, output_digest in (
        ('rollback', 'V', v, '6' * 64), ('forward', 'C', c, '7' * 64),
    ):
        source_hash = _digest(hashes)
        output_hashes = {'dut.sv': output_digest}
        output_hash = _digest(output_hashes)
        operation = {
            'kind': kind, 'target_file': 'dut.sv', 'target_sha256': '8' * 64,
            'witness_sha256': '9' * 64, 'active_dependency_sha256': 'a' * 64,
            'evidence_refs': [kind],
        }
        result = violated if kind == 'forward' else clean
        intervention_report = {
            'package_revision': revision, 'package_verified': True,
            'benchmark_admitted': False, 'result': result,
            'input_hashes': output_hashes, 'input_hashes_before': output_hashes,
            'input_hashes_after': output_hashes,
            'variant_hashes': {'source': source_hash, 'output': output_hash},
            'intervention_sha256': _digest(operation),
            'source_report_sha256': _digest(source_report),
        }
        interventions.append({
            'intervention_id': f'{kind}-1', 'kind': kind,
            'source_role': source_role, 'package_revision': revision,
            'source_variant_sha256': source_hash,
            'output_variant_sha256': output_hash, 'source_input_hashes': hashes,
            'operation': operation, 'intervention_sha256': _digest(operation),
            'source_report_sha256': _digest(source_report),
            'report': intervention_report, 'report_sha256': _digest(intervention_report),
        })
    reviewer = {
        'reviewer_id': 'independent-reviewer', 'independent_from_contributors': True,
        'findings': [
            {'claim': claim, 'outcome': 'supported', 'rationale': 'synthetic test evidence',
             'evidence_refs': ['fixture']}
            for claim in ('cvr_chain', 'causal_localization', 'independent_repair')
        ],
        'attestation': 'Synthetic test fixture only; not a real review.',
    }
    candidate_hash = _digest(candidate)
    repair_hash = _digest(repair)
    reviewer_hash = _digest(reviewer)
    parsed_interventions = []
    from rtlbench.verification.ground_truth_review import InterventionRecord
    for item in interventions:
        parsed_interventions.append(InterventionRecord.model_validate(item).model_dump())
    review = {
        'status': 'reviewed_candidate', 'reviewer_id': reviewer['reviewer_id'],
        'independence_attested': True, 'benchmark_admitted': False,
        'bound_inputs': {
            'candidate_sha256': candidate_hash, 'cvr_evidence_sha256': _digest(cvr),
            'repair_evidence_sha256': repair_hash,
            'interventions_sha256': _digest(parsed_interventions),
            'reviewer_evidence_sha256': reviewer_hash,
            'package_revision': revision,
            'package_hashes': json.loads((package_root / 'frozen.json').read_text())['files'],
        },
    }
    build = {'top_module': 'dut', 'compile_files': ['dut.sv'],
             'iverilog': {'language_mode': '2012'}}
    return package_root, revision, candidate, cvr, repair, interventions, review, reviewer, vulnerable_root, build


def test_builder_generates_separate_candidate_views_with_private_labels(tmp_path):
    (package_root, revision, candidate, cvr, repair, interventions, review, reviewer,
     vulnerable_root, build) = _bound_fixture(tmp_path)
    eligible = evaluate_eligibility(
        package_root=package_root, expected_revision=revision, candidate=candidate,
        cvr_evidence=cvr, repair_evidence=repair, interventions=interventions,
        review=review, reviewer_evidence=reviewer, contributor_ids=['author'],
    )
    assert all(item['eligible'] for item in eligible['tasks'].values()), eligible
    assert eligible['benchmark_admitted'] is False

    public_root, private_root = tmp_path / 'public-views', tmp_path / 'private-records'
    result = build_task_views(
        package_root=package_root, expected_revision=revision, candidate=candidate,
        cvr_evidence=cvr, repair_evidence=repair, interventions=interventions,
        review=review, reviewer_evidence=reviewer, contributor_ids=['author'],
        build=build, vulnerable_root=vulnerable_root,
        public_root=public_root, private_root=private_root,
    )
    assert result['eligible_tasks'] == ['Detection', 'Localization', 'Repair']
    assert result['benchmark_admitted'] is False
    manifest = json.loads((public_root / 'manifest.json').read_text())
    assert set(manifest['tasks']) == {'Detection', 'Localization', 'Repair'}
    assert (private_root / 'evaluator_private.json').is_file()
    for task in ('detection', 'localization', 'repair'):
        directory = public_root / task
        assert (directory / 'rtl/dut.sv').read_text() == (vulnerable_root / 'dut.sv').read_text()
        assert json.loads((directory / 'manifest.json').read_text())['benchmark_admitted'] is False
        public_text = '\\n'.join(path.read_text() for path in directory.rglob('*.json'))
        assert 'CWE-123' not in public_text
        assert 'ground_truth' not in public_text
        assert 'known vulnerability' not in public_text.lower()
    private = json.loads((private_root / 'evaluator_private.json').read_text())
    assert private['task_labels']['Detection']['contract_cwe'] == 'CWE-123'
    assert private['benchmark_admitted'] is False
