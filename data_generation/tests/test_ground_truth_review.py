from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from rtlbench.verification.generator import generate_package
from rtlbench.verification.ground_truth_review import (
    InterventionRecord, review_ground_truth_candidate,
)
from rtlbench.verification.worker import run_package


TOOLS = Path('/root/Project/oss-cad-suite/bin')
REVISION = 'a' * 64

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


def _hash(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def result(**overrides):
    value = {
        'execution_status': 'completed', 'property_result': 'no_violation_observed',
        'functional_result': 'passed', 'evidence_level': 'simulation',
        'trigger_reached': True, 'checks': 1, 'unknowns': 0,
    }
    value.update(overrides)
    return value


def report(revision, value, *, input_hashes, output_hashes=None,
           source_report_sha256=None,
           operation=None, source=None, output=None):
    operation = operation or {
        'kind': 'rollback', 'target_file': 'dut.sv',
        'target_sha256': 'b' * 64, 'witness_sha256': 'c' * 64,
        'active_dependency_sha256': 'd' * 64, 'evidence_refs': ['i1'],
    }
    source = source or _hash(input_hashes)
    output = output or ('e' * 64)
    output_hashes = output_hashes or {'dut.sv': 'e' * 64}
    payload = {
        'package_revision': revision, 'package_verified': True,
        'benchmark_admitted': False, 'result': value,
        'input_hashes': output_hashes, 'input_hashes_before': output_hashes,
        'input_hashes_after': output_hashes,
        'variant_hashes': {'source': source, 'output': output},
        'intervention_sha256': _hash(operation),
        'source_report_sha256': source_report_sha256 or ('f' * 64),
    }
    return payload


def _package(tmp_path):
    root = tmp_path / 'package'
    package = generate_package(
        root, CONTRACT, SPEC,
        'module checker_module; endmodule\n',
        testbench='module testbench; endmodule\n',
        test_plan={'normal': ['reset'], 'security': ['output'], 'simulation_top': 'dut'},
    )
    return root, package


def _candidate(cvr, repair):
    return {
        'status': 'candidate', 'contract_cwe': CONTRACT['cwe_id'],
        'detection': {
            'c_result': cvr['C']['result'], 'v_result': cvr['V']['result'],
            'r_result': cvr['R']['result'],
        },
        'localization': {
            'causal_status': 'confirmed_in_declared_scope',
            'spans': [
                {'role': 'causal', 'file': 'dut.sv',
                 'file_sha256': cvr['V']['input_hashes']['dut.sv'],
                 'evidence_refs': ['rollback-1', 'forward-1']},
                {'role': 'manifestation', 'file': 'dut.sv',
                 'file_sha256': cvr['C']['input_hashes']['dut.sv'],
                 'evidence_refs': ['cvr']},
                {'role': 'repair', 'file': 'dut.sv',
                 'file_sha256': cvr['R']['input_hashes']['dut.sv'],
                 'evidence_refs': ['repair']},
            ],
        },
        'repair': repair['repair'], 'benchmark_admitted': False,
    }


def _evidence(tmp_path):
    package_root, package = _package(tmp_path)
    revision = package.package_revision
    c_hashes = {'dut.sv': '1' * 64}
    v_hashes = {'dut.sv': '2' * 64}
    r_hashes = {'dut.sv': '3' * 64}
    c = report(revision, result(), input_hashes=c_hashes, output_hashes=c_hashes, output='4' * 64)
    v = report(revision, result(property_result='violated'), input_hashes=v_hashes,
               output_hashes=v_hashes, output='5' * 64)
    r = report(revision, result(), input_hashes=r_hashes, output_hashes=r_hashes, output='6' * 64)
    cvr = {'package_revision': revision, 'C': c, 'V': v, 'R': r,
           'benchmark_admitted': False}
    repair = {'status': 'repair_success', 'package_revision': revision,
              'benchmark_admitted': False, 'V': v, 'R': r,
              'repair': {'modified_files': ['dut.sv'], 'patch_sha256': '7' * 64}}
    candidate = _candidate(cvr, repair)
    interventions = []
    for kind, source_role, input_hashes, output, source_report, target in (
        ('rollback', 'V', v_hashes, {'dut.sv': '8' * 64}, v, 'rollback'),
        ('forward', 'C', c_hashes, {'dut.sv': '9' * 64}, c, 'forward'),
    ):
        operation = {
            'kind': kind, 'target_file': 'dut.sv', 'target_sha256': 'a' * 64,
            'witness_sha256': 'b' * 64, 'active_dependency_sha256': 'c' * 64,
            'evidence_refs': [target],
        }
        intervention_report = report(
            revision, result(property_result='violated' if kind == 'forward' else 'no_violation_observed'),
            input_hashes=input_hashes, output_hashes=output,
            source=_hash(input_hashes), output=_hash(output),
            source_report_sha256=_hash(source_role == 'V' and v or c), operation=operation,
        )
        interventions.append({
            'intervention_id': f'{kind}-1', 'kind': kind, 'source_role': source_role,
            'package_revision': revision, 'source_variant_sha256': _hash(input_hashes),
            'output_variant_sha256': _hash(output), 'source_input_hashes': input_hashes,
            'operation': operation, 'intervention_sha256': _hash(operation),
            'source_report_sha256': _hash(source_role == 'V' and v or c),
            'report': intervention_report, 'report_sha256': _hash(intervention_report),
        })
    reviewer = {
        'reviewer_id': 'reviewer-1', 'independent_from_contributors': True,
        'findings': [
            {'claim': claim, 'outcome': 'supported', 'rationale': 'checked',
             'evidence_refs': ['cvr']}
            for claim in ('cvr_chain', 'causal_localization', 'independent_repair')
        ],
        'attestation': 'I reviewed the bounded evidence independently.',
    }
    return package_root, revision, candidate, cvr, repair, interventions, reviewer


def test_complete_review_is_hash_bound_and_non_admitted(tmp_path):
    package_root, revision, candidate, cvr, repair, interventions, reviewer = _evidence(tmp_path)
    output = tmp_path / 'review.json'
    reviewed = review_ground_truth_candidate(
        candidate, cvr_evidence=cvr, repair_evidence=repair,
        interventions=interventions, reviewer_evidence=reviewer,
        contributor_ids=['author-1'], package_root=package_root,
        expected_revision=revision, output=output,
    )
    assert reviewed['status'] == 'reviewed_candidate'
    assert reviewed['benchmark_admitted'] is False
    assert reviewed['bound_inputs']['package_revision'] == revision
    assert json.loads(output.read_text()) == reviewed


def test_forward_intervention_requires_verified_causality_for_target_anomaly(tmp_path):
    _, _, _, _, _, interventions, _ = _evidence(tmp_path)
    forward = json.loads(json.dumps(next(
        item for item in interventions if item['kind'] == 'forward')))
    forward['report']['result'].update({
        'attack_anomaly_observed': True,
        'attack_functional_anomalies': 1,
        'target_related_functional_anomalies': 1,
        'target_related_claimed': True,
        'functional_impact_type': 'target_related_anomaly',
    })
    forward['report_sha256'] = _hash(forward['report'])
    with pytest.raises(ValueError, match='direction'):
        InterventionRecord.model_validate(forward)
    forward['report']['result'].update({
        'functional_failure_class': 'target_related_functional_violation',
        'causality_status': 'verified',
    })
    forward['report']['causality'] = {
        'status': 'verified',
        'functional_failure_class': 'target_related_functional_violation',
    }
    forward['report_sha256'] = _hash(forward['report'])
    parsed = InterventionRecord.model_validate(forward)
    assert parsed.kind == 'forward'


def test_review_rejects_injection_only_or_missing_intervention(tmp_path):
    package_root, revision, candidate, cvr, repair, interventions, reviewer = _evidence(tmp_path)
    candidate['localization']['spans'] = [candidate['localization']['spans'][0]]
    with pytest.raises(ValueError, match='manifestation'):
        review_ground_truth_candidate(
            candidate, cvr_evidence=cvr, repair_evidence=repair,
            interventions=interventions, reviewer_evidence=reviewer,
            contributor_ids=['author-1'], package_root=package_root,
            expected_revision=revision, output=tmp_path / 'one.json',
        )

    with pytest.raises(ValueError, match='one rollback'):
        review_ground_truth_candidate(
            _candidate(cvr, repair), cvr_evidence=cvr, repair_evidence=repair,
            interventions=interventions[:1], reviewer_evidence=reviewer,
            contributor_ids=['author-1'], package_root=package_root,
            expected_revision=revision, output=tmp_path / 'two.json',
        )


def test_review_rejects_tampered_evidence_and_nonindependent_reviewer(tmp_path):
    package_root, revision, candidate, cvr, repair, interventions, reviewer = _evidence(tmp_path)
    cvr['V']['result']['checks'] = 2
    with pytest.raises(ValueError, match='bound|differs'):
        review_ground_truth_candidate(
            candidate, cvr_evidence=cvr, repair_evidence=repair,
            interventions=interventions, reviewer_evidence=reviewer,
            contributor_ids=['author-1'], package_root=package_root,
            expected_revision=revision, output=tmp_path / 'tampered.json',
        )

    reviewer['independent_from_contributors'] = False
    package_root, revision, candidate, cvr, repair, interventions, reviewer = _evidence(tmp_path / 'independent')
    reviewer['independent_from_contributors'] = False
    with pytest.raises(ValueError, match='independence'):
        review_ground_truth_candidate(
            candidate, cvr_evidence=cvr, repair_evidence=repair,
            interventions=interventions, reviewer_evidence=reviewer,
            contributor_ids=['author-1'], package_root=package_root,
            expected_revision=revision, output=tmp_path / 'independent.json',
        )


def test_review_refuses_overwrite_and_contradicted_claim_is_rejected(tmp_path):
    package_root, revision, candidate, cvr, repair, interventions, reviewer = _evidence(tmp_path)
    reviewer['findings'][0]['outcome'] = 'contradicted'
    output = tmp_path / 'review.json'
    output.write_text('keep\n')
    with pytest.raises(FileExistsError):
        review_ground_truth_candidate(
            candidate, cvr_evidence=cvr, repair_evidence=repair,
            interventions=interventions, reviewer_evidence=reviewer,
            contributor_ids=['author-1'], package_root=package_root,
            expected_revision=revision, output=output,
        )
    assert output.read_text() == 'keep\n'
