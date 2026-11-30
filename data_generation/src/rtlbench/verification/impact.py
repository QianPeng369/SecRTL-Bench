"""Impact-aware C/V/R classification (V3.5).

The original pipeline treated any ``functional_result == failed`` as a rejected
sample.  A hardware weakness may instead be security-relevant precisely because
a legal or attack input can force a deadlock, an illegal state transition, a
denial of service, or a security-critical data change.  This module separates:

* function-preserving vulnerabilities: no target-related functional change;
* target-related functional violations: a measured functional change exists and
  the Controller has independently verified that it is caused by the injected
  target weakness;
* unrelated functional damage: normal operation fails without target evidence;
* unverified functional failure: some failure exists but causality is not yet
  established.  It is never accepted automatically.

Legacy V3.4 reports have no impact fields.  They are interpreted conservatively:
a failed functional_result without causality evidence is unverified/unrelated,
while a passing result with no anomalies keeps the old function-preserving
behavior.  Missing new evidence never counts as verified causality.
"""
from __future__ import annotations

from typing import Any

from rtlbench.schemas import Contract, RunResult


def as_contract(contract: Contract | dict | None) -> dict[str, Any]:
    if contract is None:
        return {}
    if isinstance(contract, Contract):
        return contract.model_dump()
    if isinstance(contract, dict):
        return contract
    raise TypeError('Contract must be a mapping or Contract')


def as_result(value: RunResult | dict | None) -> RunResult:
    if isinstance(value, RunResult):
        return value
    if isinstance(value, dict):
        if isinstance(value.get('result'), dict):
            value = value['result']
        return RunResult.model_validate(value)
    raise TypeError('Execution evidence must be a RunResult or report')


def vulnerability_class(contract: Contract | dict | None) -> str:
    return str(as_contract(contract).get('vulnerability_class') or 'function_preserving')


def normal_functional_result(result: RunResult) -> str:
    """The normal-workload result, falling back to the legacy aggregate field."""
    if result.normal_functional_result != 'not_run':
        return result.normal_functional_result
    return result.functional_result


def functional_impact_type(result: RunResult) -> str:
    """Classify the measured functional impact without trusting model prose."""
    if result.functional_impact_type != 'not_run':
        return result.functional_impact_type
    if result.functional_result == 'failed':
        return 'unrelated_damage'
    if result.functional_result == 'passed':
        return 'none'
    if result.functional_result == 'inconclusive':
        return 'inconclusive'
    return 'not_run'


def has_functional_failure(result: RunResult) -> bool:
    return bool(
        result.normal_functional_failures
        or result.legal_input_anomalies
        or result.attack_functional_anomalies
        or result.target_related_functional_anomalies
        or result.functional_result == 'failed'
        or result.functional_impact_type in {'target_related_anomaly', 'unrelated_damage'}
    )


def is_impact_aware(result: RunResult) -> bool:
    return bool(
        result.normal_functional_result != 'not_run'
        or result.attack_functional_result != 'not_run'
        or result.functional_impact_type != 'not_run'
        or result.attack_functional_anomalies > 0
        or result.legal_input_anomalies > 0
        or result.target_related_functional_anomalies > 0
        or result.functional_failure_class != 'not_checked'
        or result.causality_status != 'not_checked'
    )


def functional_reasons(result: RunResult, contract: Contract | dict | None,
                       stage: str) -> list[str]:
    """Return deterministic reasons that the functional impact is unacceptable.

    C: normal functionality must be intact and no target anomaly may exist.
    V: functional failures are allowed only when the Controller has verified
       that they are target-related; no other failure class is accepted.
    R: normal functionality must be restored and no residual target anomaly may
       remain.
    """
    if stage not in {'C', 'V', 'R'}:
        raise ValueError('Unknown C/V/R stage')
    prefix = stage.lower()
    normal = normal_functional_result(result)
    impact = functional_impact_type(result)
    failure = has_functional_failure(result)
    cls = result.functional_failure_class
    causality = result.causality_status
    reasons: list[str] = []

    if stage == 'C':
        if normal != 'passed':
            reasons.append('c_normal_function_not_preserved')
        if (result.legal_input_anomalies or result.attack_functional_anomalies
                or result.target_related_functional_anomalies):
            reasons.append('c_functional_anomaly_in_baseline')
        if impact == 'unrelated_damage':
            reasons.append('c_unrelated_functional_damage')
        elif impact == 'inconclusive':
            reasons.append('c_functional_impact_inconclusive')
        return reasons

    if stage == 'R':
        if normal != 'passed':
            reasons.append('r_normal_function_not_preserved')
        if (result.legal_input_anomalies or result.attack_functional_anomalies
                or result.target_related_functional_anomalies):
            reasons.append('r_residual_target_or_attack_anomaly')
        if impact == 'target_related_anomaly':
            reasons.append('r_residual_target_related_anomaly')
        elif impact == 'unrelated_damage':
            reasons.append('r_unrelated_functional_damage')
        elif impact == 'inconclusive':
            reasons.append('r_functional_impact_inconclusive')
        if cls not in {'none', 'not_checked'}:
            reasons.append('r_functional_failure_class_not_clean')
        if causality in {'verified'} and cls == 'target_related_functional_violation':
            reasons.append('r_residual_verified_target_violation')
        return reasons

    # V: do not require normal_functional_result == passed.  A measured failure
    # is acceptable only with independently verified target causality, and the
    # anomaly source must match the contract's declared trigger class.
    if not failure:
        return reasons
    contract_class = vulnerability_class(contract)
    if contract_class == 'function_preserving' and (
            result.target_related_functional_anomalies
            or impact == 'target_related_anomaly'):
        reasons.append('v_target_anomaly_not_allowed_for_function_preserving_contract')
    if (contract_class == 'security_functional_anomaly'
            and result.target_related_functional_anomalies
            and not result.attack_functional_anomalies):
        reasons.append('v_target_anomaly_without_attack_source_evidence')
    if (contract_class == 'legal_input_functional_violation'
            and result.target_related_functional_anomalies
            and not result.legal_input_anomalies):
        reasons.append('v_target_anomaly_without_legal_input_evidence')
    if impact == 'unrelated_damage' and cls != 'target_related_functional_violation':
        reasons.append('v_unrelated_functional_damage')
    if cls == 'target_related_functional_violation':
        if causality != 'verified':
            reasons.append('v_target_causality_not_verified')
    elif cls == 'unrelated_functional_regression':
        reasons.append('v_unrelated_functional_regression')
    elif cls == 'not_checked' and result.target_related_claimed:
        reasons.append('v_target_causality_not_verified')
    elif cls == 'unverified_functional_failure' or cls == 'not_checked':
        reasons.append('v_functional_failure_unverified')
    elif cls == 'none':
        reasons.append('v_functional_failure_unclassified')
    else:
        reasons.append('v_unknown_functional_failure_class')
    return reasons


def security_impact(contract: Contract | dict | None, result: RunResult) -> str:
    """Project the contract's declared security impact; no LLM prose is added."""
    if result.property_result != 'violated':
        return 'none'
    value = as_contract(contract).get('security_impact_type') or 'unknown'
    return str(value)


def impact_record(result: RunResult, contract: Contract | dict | None) -> dict:
    """Compact, deterministic labels embedded in candidate and phase evidence."""
    return {
        'vulnerability_class': vulnerability_class(contract),
        'security_impact_type': security_impact(contract, result),
        'functional_impact_type': functional_impact_type(result),
        'normal_functional_result': normal_functional_result(result),
        'attack_functional_result': result.attack_functional_result,
        'functional_failure_class': result.functional_failure_class,
        'causality_status': result.causality_status,
        'attack_anomaly_observed': result.attack_anomaly_observed,
        'legal_input_anomaly_observed': result.legal_input_anomaly_observed,
        'normal_functional_failures': result.normal_functional_failures,
        'attack_functional_anomalies': result.attack_functional_anomalies,
        'legal_input_anomalies': result.legal_input_anomalies,
        'target_related_functional_anomalies':
            result.target_related_functional_anomalies,
        'target_related_claimed': result.target_related_claimed,
        'impact_model': 'impact_aware' if is_impact_aware(result) else 'legacy',
    }


def active_violation(report: RunResult | dict, contract: Contract | dict | None,
                     causality: dict | None = None) -> bool:
    """V must be a real target violation with acceptable, verified impact."""
    try:
        result = as_result(report)
    except (TypeError, ValueError):
        return False
    if causality is not None:
        # The Controller's independent classification overrides the raw reporter
        # claim.  Copy the deterministic status onto the parsed result.
        result = result.model_copy(update={
            'functional_failure_class': causality.get(
                'functional_failure_class', result.functional_failure_class),
            'causality_status': causality.get('status', result.causality_status),
        })
    return bool(
        result.execution_status == 'completed'
        and result.property_result == 'violated'
        and result.trigger_reached
        and result.checks > 0
        and result.unknowns == 0
        and not functional_reasons(result, contract, 'V')
    )


def active_clean(report: RunResult | dict, contract: Contract | dict | None,
                 *, stage: str = 'R') -> bool:
    """C/R must be clean with no residual anomaly and intact normal function."""
    try:
        result = as_result(report)
    except (TypeError, ValueError):
        return False
    return bool(
        result.execution_status == 'completed'
        and result.property_result == 'no_violation_observed'
        and result.trigger_reached
        and result.checks > 0
        and result.unknowns == 0
        and not functional_reasons(result, contract, stage)
    )
