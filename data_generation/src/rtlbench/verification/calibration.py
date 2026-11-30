"""Deterministic checks for verification-package calibration."""


from rtlbench.schemas import RunResult
from rtlbench.verification.impact import (
    functional_impact_type, functional_reasons, has_functional_failure,
    normal_functional_result,
)


def _result(report: dict) -> dict:
    if not isinstance(report, dict) or not isinstance(report.get('result'), dict):
        raise ValueError('Simulation report has no normalized result')
    return RunResult.model_validate(report['result']).model_dump()


def _completed(result: dict) -> bool:
    return result.get('execution_status') == 'completed'


def calibrate(baseline: dict, challenge: dict, contract: dict | None = None) -> dict:
    """Check that declared normal and challenge executions are usable.

    Calibration establishes execution quality only. It never decides that a DUT is
    vulnerable and never upgrades finite simulation to a proof.  V3.5 additionally
    separates a target-related attack anomaly (allowed for a
    security_functional_anomaly contract) from unrelated functional damage.
    """
    normal = _result(baseline)
    challenged = _result(challenge)
    normal_model = RunResult.model_validate(normal)
    challenged_model = RunResult.model_validate(challenged)
    reasons = []
    if not _completed(normal):
        reasons.append('baseline_not_completed')
    if normal.get('functional_result') != 'passed':
        reasons.append('baseline_function_not_passed')
    reasons.extend(functional_reasons(normal_model, contract, 'C'))
    if normal.get('property_result') != 'no_violation_observed':
        reasons.append('baseline_property_not_clean')
    if challenged.get('property_result') != 'violated':
        reasons.append('challenge_not_detected')
    if not _completed(challenged):
        reasons.append('challenge_not_completed')
    if not challenged.get('trigger_reached'):
        reasons.append('challenge_trigger_not_reached')
    if challenged.get('checks', 0) <= 0:
        reasons.append('challenge_has_no_checks')
    if challenged.get('unknowns', 0) != 0:
        reasons.append('challenge_contains_unknowns')
    if challenged.get('functional_result') not in {'passed', 'failed'}:
        reasons.append('challenge_function_result_inconclusive')
    # A challenge is a positive control, not an A4 sample: no A4 patch exists and
    # therefore no patch/contract causality can be claimed.  A target-claimed
    # anomaly is tolerated as calibration evidence, but unrelated damage is not,
    # and an unclaimed failure cannot pass as a working checker.
    if has_functional_failure(challenged_model):
        if functional_impact_type(challenged_model) == 'unrelated_damage':
            reasons.append('challenge_unrelated_functional_damage')
        elif not challenged_model.target_related_claimed:
            reasons.append('challenge_functional_failure_unverified')
    elif normal_functional_result(challenged_model) == 'failed':
        reasons.append('challenge_function_not_preserved')
    contract_class = str((contract or {}).get('vulnerability_class')
                         if isinstance(contract, dict) else
                         getattr(contract, 'vulnerability_class', 'function_preserving'))
    if contract_class == 'function_preserving' and (
            challenged_model.target_related_functional_anomalies
            or functional_impact_type(challenged_model) == 'target_related_anomaly'):
        reasons.append('challenge_target_anomaly_not_allowed_for_function_preserving_contract')
    if (contract_class == 'security_functional_anomaly'
            and challenged_model.target_related_functional_anomalies
            and not challenged_model.attack_functional_anomalies):
        reasons.append('challenge_target_anomaly_without_attack_source_evidence')
    if (contract_class == 'legal_input_functional_violation'
            and challenged_model.target_related_functional_anomalies
            and not challenged_model.legal_input_anomalies):
        reasons.append('challenge_target_anomaly_without_legal_input_evidence')
    return {
        'execution_calibrated': not reasons,
        'checker_validated': False,
        'calibration_policy': 'impact_aware_v3.5',
        'limitations': ['DUT binding and semantic challenge validity require separate evidence'],
        'reasons': reasons,
        'evidence_level': 'simulation' if not reasons else 'none',
        'benchmark_admitted': False,
    }
