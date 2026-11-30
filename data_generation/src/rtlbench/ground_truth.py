from __future__ import annotations

import json
from pathlib import Path

from rtlbench.schemas import RunResult
from rtlbench.verification.impact import (
    functional_reasons, has_functional_failure, impact_record,
)
from rtlbench.verification.causality import annotate_result


class GroundTruthError(ValueError):
    pass


def build_ground_truth(
    *,
    contract: dict,
    c_result: dict,
    v_result: dict,
    r_result: dict,
    localization: dict,
    repair: dict,
    candidate: bool = True,
    causality: dict | None = None,
    complexity: dict | None = None,
) -> dict:
    """Assemble C/V/R evidence without upgrading finite evidence to proof."""
    for label, result in (('c', c_result), ('v', v_result), ('r', r_result)):
        if not isinstance(result, dict):
            raise GroundTruthError(f'{label}_result must be an object')
        if 'execution_status' not in result:
            raise GroundTruthError(f'{label}_result lacks execution status')
        try:
            RunResult.model_validate(result)
        except Exception as exc:
            # A timeout/tool error is valid evidence for a skipped chain only when
            # it carries no earned property or functional outcome.
            if result.get('execution_status') in {'timeout', 'tool_error', 'unsupported'}:
                if result.get('property_result') not in {'not_run', 'inconclusive'} or result.get('functional_result') not in {'not_run', 'inconclusive'}:
                    raise GroundTruthError(f'{label}_result has an earned incomplete outcome') from exc
            else:
                raise GroundTruthError(f'Invalid {label}_result') from exc
    if not isinstance(localization, dict) or not isinstance(repair, dict):
        raise GroundTruthError('localization and repair evidence must be objects')
    if not isinstance(contract, dict) or not contract.get('cwe_id'):
        raise GroundTruthError('ground truth requires a contract')
    # C: Baseline must be safe and functionally intact.
    c_model = RunResult.model_validate(c_result)
    v_model = RunResult.model_validate(v_result)
    r_model = RunResult.model_validate(r_result)
    if causality:
        v_model = RunResult.model_validate(annotate_result(v_result, causality)['result'])
    active = lambda result: (result.trigger_reached and result.checks > 0
                             and result.unknowns == 0)
    c_valid = (
        c_result['execution_status'] == 'completed'
        and c_result['property_result'] == 'no_violation_observed'
        and active(c_model)
        and not functional_reasons(c_model, contract, 'C')
    )
    # V: a real trigger and property violation.  A functional failure is
    # accepted only with independent, verified target causality.
    v_valid = (
        v_result['execution_status'] == 'completed'
        and v_result['property_result'] == 'violated'
        and active(v_model)
        and not functional_reasons(v_model, contract, 'V')
    )
    if has_functional_failure(v_model):
        v_valid = v_valid and (causality or {}).get('status') == 'verified'
    # R: property restored, normal workload preserved, no residual anomaly.
    r_valid = (
        r_result['execution_status'] == 'completed'
        and r_result['property_result'] == 'no_violation_observed'
        and active(r_model)
        and not functional_reasons(r_model, contract, 'R')
    )
    valid_chain = c_valid and v_valid and r_valid
    status = 'candidate' if candidate and valid_chain else 'skipped'
    return {
        'status': status,
        'contract_cwe': contract['cwe_id'],
        'vulnerability_class': contract.get('vulnerability_class', 'function_preserving'),
        'security_impact_type': contract.get('security_impact_type', 'unknown'),
        'functional_impact': {
            'C': impact_record(c_model, contract),
            'V': impact_record(v_model, contract),
            'R': impact_record(r_model, contract),
        },
        'detection': {
            'c_result': c_result,
            'v_result': v_result,
            'r_result': r_result,
        },
        'localization': localization,
        'repair': repair,
        'causality': causality,
        'complexity': complexity or {},
        'evidence_level': 'simulation' if valid_chain else 'none',
        'limitations': [
            'C/V/R finite simulation is not an unbounded security proof.',
            'Candidate status requires independent review before main-set admission.',
        ],
        'benchmark_admitted': False,
    }


def save_ground_truth(case_dir: Path, value: dict) -> Path:
    case_dir = case_dir.resolve()
    case_dir.mkdir(parents=True, exist_ok=True)
    path = case_dir / 'ground_truth.json'
    if path.exists():
        raise FileExistsError('ground truth already exists')
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n')
    return path
