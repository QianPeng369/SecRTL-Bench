"""Impact-aware C/V/R and independent causality tests (V3.5).

Covered classes:
1. function-preserving vulnerability;
2. attack-triggered security functional anomaly;
3. legal-input-triggered security functional violation;
4. unrelated functional damage, which must remain rejected.

A target-related anomaly is only a testbench claim until the Controller's
deterministic C/V/patch/contract check marks causality verified.
"""
from __future__ import annotations

from rtlbench.ground_truth import build_ground_truth
from rtlbench.schemas import Contract, RunResult
from rtlbench.verification.calibration import calibrate
from rtlbench.verification.causality import (
    classify_functional_failure,
)
from rtlbench.verification.impact import (
    active_clean, active_violation, functional_impact_type, impact_record,
)
from rtlbench.verification.simulation import parse_result
from rtlbench.workflow.construction_eval import _phase_eligibility
from rtlbench.workflow.repair_eval import _active_clean, _active_violation


SPAN = {'file': 'dut.sv', 'start_line': 1, 'end_line': 1}
BASE_CONTRACT = dict(
    cwe_id='CWE-123', assets=['asset_1'], threat_model='attacker-controlled request',
    environment_assumptions=['reset'], normal_behavior=['legal requests complete'],
    trigger_conditions=['attack request'], security_property='unauthorized state change',
    observations=['dut outputs'], expected_asset_impact='integrity loss',
    evidence=[SPAN], verification_scope='finite simulation',
)


def contract(**overrides) -> Contract:
    return Contract(**{**BASE_CONTRACT, **overrides})


FUNCTION_PRESERVING = contract()
SECURITY_ANOMALY = contract(
    vulnerability_class='security_functional_anomaly',
    security_impact_type='availability_denial',
    expected_functional_impact='target_related_anomaly',
    attack_inputs=['attack request'],
    allowed_functional_anomalies=['bounded deadlock'],
    target_functional_impact='the DUT stops completing transactions after the attack',
)
LEGAL_INPUT_VIOLATION = contract(
    vulnerability_class='legal_input_functional_violation',
    security_impact_type='integrity_violation',
    trigger_conditions=['legal write with reserved address'],
    legal_trigger_inputs=['legal write with reserved address'],
    expected_functional_impact='target_related_anomaly',
    expected_defensive_behavior=['reject the reserved-address write'],
    target_functional_impact='the legal write corrupts protected state',
)

VERIFIED = {
    'functional_failure_class': 'target_related_functional_violation',
    'status': 'verified',
    'target_related_claimed': True,
}
UNVERIFIED = {
    'functional_failure_class': 'unverified_functional_failure',
    'status': 'insufficient_evidence',
    'target_related_claimed': True,
}
REJECTED = {
    'functional_failure_class': 'unrelated_functional_regression',
    'status': 'rejected',
    'target_related_claimed': False,
}


def result(**overrides) -> RunResult:
    value = dict(
        execution_status='completed', checks=10, unknowns=0, trigger_reached=True,
        property_result='violated', functional_result='passed',
        normal_functional_result='passed', attack_functional_result='passed',
        functional_impact_type='none', attack_anomaly_observed=False,
        normal_functional_failures=0, attack_functional_anomalies=0,
        target_related_functional_anomalies=0,
    )
    value.update(overrides)
    return RunResult(**value)


def report(value: RunResult) -> dict:
    return {'result': value.model_dump()}


def clean(**overrides) -> RunResult:
    return result(property_result='no_violation_observed', **overrides)


def target_anomaly(**overrides) -> RunResult:
    value = dict(
        property_result='violated', functional_result='passed',
        normal_functional_result='passed', attack_functional_result='failed',
        functional_impact_type='target_related_anomaly', attack_anomaly_observed=True,
        normal_functional_failures=0, attack_functional_anomalies=4,
        legal_input_anomalies=0, target_related_functional_anomalies=4,
        target_related_claimed=True,
    )
    value.update(overrides)
    return result(**value)


def legal_anomaly(**overrides) -> RunResult:
    value = dict(
        property_result='violated', functional_result='failed',
        normal_functional_result='failed', attack_functional_result='failed',
        functional_impact_type='target_related_anomaly',
        attack_anomaly_observed=False, legal_input_anomaly_observed=True,
        normal_functional_failures=3, attack_functional_anomalies=0,
        legal_input_anomalies=4, target_related_functional_anomalies=4,
        target_related_claimed=True,
    )
    value.update(overrides)
    return result(**value)


def unrelated_damage(**overrides) -> RunResult:
    value = dict(
        property_result='violated', functional_result='failed',
        normal_functional_result='failed', attack_functional_result='failed',
        functional_impact_type='unrelated_damage', attack_anomaly_observed=False,
        normal_functional_failures=3, attack_functional_anomalies=0,
        legal_input_anomalies=0, target_related_functional_anomalies=0,
        target_related_claimed=False,
    )
    value.update(overrides)
    return result(**value)


def test_legacy_function_preserving_vulnerability_is_accepted():
    legacy = parse_result(
        'RTLBENCH_RESULT {"checks":5,"unknowns":0,"trigger_reached":true,'
        '"security_failures":2,"functional_failures":0}')
    assert legacy.property_result == 'violated'
    assert legacy.functional_result == 'passed'
    assert functional_impact_type(legacy) == 'none'
    assert active_violation(legacy, FUNCTION_PRESERVING)


def test_target_claim_is_not_accepted_without_causality():
    parsed = parse_result(
        'RTLBENCH_RESULT {"checks":5,"unknowns":0,"trigger_reached":true,'
        '"security_failures":2,"functional_failures":0,'
        '"attack_anomalies":3,"target_related_anomalies":3}')
    assert parsed.functional_result == 'passed'
    assert parsed.normal_functional_result == 'passed'
    assert parsed.attack_functional_result == 'failed'
    assert parsed.functional_impact_type == 'target_related_anomaly'
    assert parsed.target_related_claimed is True
    # anomaly_observed + target_related_claimed is not causality_verified
    assert not active_violation(parsed, SECURITY_ANOMALY)
    assert active_violation(parsed, SECURITY_ANOMALY, VERIFIED)
    assert not active_violation(parsed, FUNCTION_PRESERVING, VERIFIED)
    assert not active_violation(parsed, LEGAL_INPUT_VIOLATION, VERIFIED)


def test_unrelated_attack_anomaly_is_rejected():
    parsed = parse_result(
        'RTLBENCH_RESULT {"checks":5,"unknowns":0,"trigger_reached":true,'
        '"security_failures":2,"functional_failures":0,'
        '"attack_anomalies":2,"target_related_anomalies":0}')
    assert parsed.functional_impact_type == 'unrelated_damage'
    assert not active_violation(parsed, SECURITY_ANOMALY, REJECTED)
    assert not active_violation(parsed, FUNCTION_PRESERVING)


def test_normal_failures_with_target_claim_still_require_causality():
    parsed = parse_result(
        'RTLBENCH_RESULT {"checks":5,"unknowns":0,"trigger_reached":true,'
        '"security_failures":2,"functional_failures":2,'
        '"attack_anomalies":2,"target_related_anomalies":2}')
    assert parsed.normal_functional_result == 'failed'
    # The target claim survives normal failures; only verified causality can
    # distinguish a target-caused legal-input failure from unrelated damage.
    assert parsed.functional_impact_type == 'target_related_anomaly'
    assert not active_violation(parsed, SECURITY_ANOMALY)
    assert not active_violation(parsed, SECURITY_ANOMALY, UNVERIFIED)


def test_ordinary_functional_error_without_target_claim_is_rejected():
    parsed = parse_result(
        'RTLBENCH_RESULT {"checks":5,"unknowns":0,"trigger_reached":true,'
        '"security_failures":2,"functional_failures":2,'
        '"attack_anomalies":0,"target_related_anomalies":0}')
    assert parsed.normal_functional_result == 'failed'
    assert parsed.functional_impact_type == 'unrelated_damage'
    assert not active_violation(parsed, SECURITY_ANOMALY, REJECTED)
    assert not active_violation(parsed, FUNCTION_PRESERVING)


def test_phase_eligibility_distinguishes_three_classes():
    ok, reasons, complete = _phase_eligibility(
        'V', report(target_anomaly()), SECURITY_ANOMALY, VERIFIED)
    assert complete and ok and not reasons
    ok, reasons, _ = _phase_eligibility(
        'V', report(target_anomaly()), SECURITY_ANOMALY)
    assert not ok
    assert 'v_target_causality_not_verified' in reasons
    ok, reasons, _ = _phase_eligibility(
        'V', report(target_anomaly()), FUNCTION_PRESERVING, VERIFIED)
    assert not ok
    assert 'v_target_anomaly_not_allowed_for_function_preserving_contract' in reasons
    ok, reasons, _ = _phase_eligibility(
        'V', report(target_anomaly()), LEGAL_INPUT_VIOLATION, VERIFIED)
    assert not ok
    assert 'v_target_anomaly_without_legal_input_evidence' in reasons
    ok, reasons, _ = _phase_eligibility(
        'V', report(unrelated_damage()), SECURITY_ANOMALY, UNVERIFIED)
    assert not ok
    assert 'v_unrelated_functional_damage' in reasons
    assert 'v_functional_failure_unverified' in reasons


def test_legal_input_violation_is_accepted_only_with_verified_causality():
    ok, reasons, _ = _phase_eligibility(
        'V', report(legal_anomaly()), LEGAL_INPUT_VIOLATION, VERIFIED)
    assert ok and not reasons
    # A target claim sourced from a legal input cannot satisfy a contract whose
    # declared trigger is adversarial.
    ok, reasons, _ = _phase_eligibility(
        'V', report(legal_anomaly()), SECURITY_ANOMALY, VERIFIED)
    assert not ok
    assert 'v_target_anomaly_without_attack_source_evidence' in reasons
    # Raw observation without Controller verification is never enough.
    ok, reasons, _ = _phase_eligibility(
        'V', report(legal_anomaly()), LEGAL_INPUT_VIOLATION)
    assert not ok
    assert 'v_target_causality_not_verified' in reasons


def test_baseline_rejects_target_anomaly():
    baseline = clean(
        functional_result='passed', normal_functional_result='passed',
        functional_impact_type='target_related_anomaly', attack_anomaly_observed=True,
        attack_functional_anomalies=2, target_related_functional_anomalies=2)
    ok, reasons, _ = _phase_eligibility('C', report(baseline), SECURITY_ANOMALY)
    assert not ok
    assert 'c_functional_anomaly_in_baseline' in reasons


def test_calibration_accepts_target_anomaly_only_for_matching_contract_class():
    baseline = clean()
    challenge = target_anomaly()
    accepted = calibrate(report(baseline), report(challenge), SECURITY_ANOMALY)
    assert accepted['execution_calibrated'] is True
    rejected = calibrate(report(baseline), report(challenge), FUNCTION_PRESERVING)
    assert rejected['execution_calibrated'] is False
    assert ('challenge_target_anomaly_not_allowed_for_function_preserving_contract'
            in rejected['reasons'])
    damaged = calibrate(report(baseline), report(unrelated_damage()), SECURITY_ANOMALY)
    assert damaged['execution_calibrated'] is False
    assert 'challenge_unrelated_functional_damage' in damaged['reasons']


def test_repair_helpers_require_verified_target_and_clean_residual():
    assert _active_violation(report(target_anomaly()), SECURITY_ANOMALY, VERIFIED)
    assert not _active_violation(report(target_anomaly()), SECURITY_ANOMALY)
    assert not _active_violation(report(target_anomaly()), FUNCTION_PRESERVING, VERIFIED)
    repaired = clean()
    assert _active_clean(report(repaired), SECURITY_ANOMALY)
    # R must not retain the V functional anomaly, even with the property restored.
    residual = target_anomaly(property_result='no_violation_observed')
    assert not _active_clean(report(residual), SECURITY_ANOMALY)
    assert not _active_clean(report(unrelated_damage(property_result='no_violation_observed')),
                             SECURITY_ANOMALY)


def test_ground_truth_accepts_verified_security_anomaly_chain():
    truth = build_ground_truth(
        contract=SECURITY_ANOMALY.model_dump(),
        c_result=clean().model_dump(),
        v_result=target_anomaly().model_dump(),
        r_result=clean().model_dump(),
        localization={'file': 'dut.sv'}, repair={'modified_files': ['dut.sv']},
        causality=VERIFIED,
    )
    assert truth['status'] == 'candidate'
    assert truth['vulnerability_class'] == 'security_functional_anomaly'
    assert truth['functional_impact']['V']['functional_impact_type'] == 'target_related_anomaly'
    assert truth['causality']['status'] == 'verified'


def test_ground_truth_rejects_missing_causality_and_unrelated_damage():
    unverified = build_ground_truth(
        contract=SECURITY_ANOMALY.model_dump(),
        c_result=clean().model_dump(),
        v_result=target_anomaly().model_dump(),
        r_result=clean().model_dump(),
        localization={}, repair={},
    )
    assert unverified['status'] == 'skipped'
    damaged = build_ground_truth(
        contract=SECURITY_ANOMALY.model_dump(),
        c_result=clean().model_dump(),
        v_result=unrelated_damage().model_dump(),
        r_result=clean().model_dump(),
        localization={}, repair={}, causality=UNVERIFIED,
    )
    assert damaged['status'] == 'skipped'


def test_causality_requires_clean_c_target_and_patch_contract_overlap():
    patch = ('--- a/dut.sv\n+++ b/dut.sv\n@@ -1,1 +1,1 @@\n'
             '-old line\n+new line\n')
    verified = classify_functional_failure(
        clean().model_dump(), target_anomaly().model_dump(),
        SECURITY_ANOMALY.model_dump(), patch)
    assert verified['status'] == 'verified'
    assert verified['functional_failure_class'] == 'target_related_functional_violation'
    assert verified['patch_contract_overlap']
    assert verified['security_impact_observed'] is True
    assert verified['affected_assets'] == ['asset_1']
    elsewhere = ('--- a/other.sv\n+++ b/other.sv\n@@ -50,1 +50,1 @@\n'
                 '-old\n+new\n')
    insufficient = classify_functional_failure(
        clean().model_dump(), target_anomaly().model_dump(),
        SECURITY_ANOMALY.model_dump(), elsewhere)
    assert insufficient['status'] == 'insufficient_evidence'
    assert insufficient['functional_failure_class'] == 'unverified_functional_failure'
    unrelated = classify_functional_failure(
        clean().model_dump(), unrelated_damage().model_dump(),
        SECURITY_ANOMALY.model_dump(), elsewhere)
    assert unrelated['status'] == 'rejected'
    assert unrelated['functional_failure_class'] == 'unrelated_functional_regression'
    overlap_only = classify_functional_failure(
        clean().model_dump(), unrelated_damage().model_dump(),
        SECURITY_ANOMALY.model_dump(), patch)
    assert overlap_only['status'] == 'insufficient_evidence'
    assert overlap_only['functional_failure_class'] == 'unverified_functional_failure'


def test_contract_normalizes_impact_fields():
    value = contract(vulnerability_class='security_functional_anomaly',
                     trigger_conditions=['attack request'])
    assert value.expected_functional_impact == 'target_related_anomaly'
    assert value.attack_inputs == ['attack request']
    legal = contract(vulnerability_class='legal_input_functional_violation',
                     trigger_conditions=['legal reserved write'])
    assert legal.expected_functional_impact == 'target_related_anomaly'
    assert legal.legal_trigger_inputs == ['legal reserved write']
    assert legal.attack_inputs == []


def test_impact_record_labels_are_deterministic():
    record = impact_record(target_anomaly(), SECURITY_ANOMALY)
    assert record['vulnerability_class'] == 'security_functional_anomaly'
    assert record['security_impact_type'] == 'availability_denial'
    assert record['functional_impact_type'] == 'target_related_anomaly'
    assert record['normal_functional_result'] == 'passed'
    assert record['impact_model'] == 'impact_aware'
    legal_record = impact_record(legal_anomaly(), LEGAL_INPUT_VIOLATION)
    assert legal_record['legal_input_anomaly_observed'] is True
    assert legal_record['legal_input_anomalies'] == 4
    assert legal_record['target_related_claimed'] is True


def test_reporter_selection_follows_contract_class():
    from rtlbench.workflow.multi_agent import AgentController
    controller = object.__new__(AgentController)
    controller.config = {'agents': {'functional_impact_model': True}}
    assert controller._impact_aware(FUNCTION_PRESERVING) is False
    assert controller._impact_aware(SECURITY_ANOMALY) is True
    assert controller._impact_aware(LEGAL_INPUT_VIOLATION) is True
    assert 'RTLBENCH_REPORTER_V2' in controller._reporter(SECURITY_ANOMALY)
    assert 'RTLBENCH_REPORTER_V2' not in controller._reporter(FUNCTION_PRESERVING)
    controller.config = {'agents': {}}
    assert controller._impact_aware(SECURITY_ANOMALY) is False
