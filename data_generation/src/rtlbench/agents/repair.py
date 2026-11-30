from __future__ import annotations

import json
from typing import Literal
from pathlib import Path

from pydantic import Field, StrictBool, StrictInt, ValidationError, model_validator

from rtlbench.schemas import Contract, StrictModel
from rtlbench.utils.patch import apply_unified_diff


_FORBIDDEN_DIAGNOSTIC_TOKENS = (
    'injection.diff', 'repair.diff', 'ground_truth', 'reference_patch',
    'hidden_truth', 'target_line', 'construction_patch', 'reference_answer',
)


class RepairDiagnostic(StrictModel):
    """The bounded A5-visible projection of one normalized execution result."""

    execution_status: Literal['completed', 'timeout', 'tool_error', 'unsupported'] | None = None
    property_result: Literal[
        'violated', 'no_violation_observed', 'inconclusive', 'not_run'
    ] | None = None
    functional_result: Literal[
        'passed', 'failed', 'inconclusive', 'not_run'
    ] | None = None
    normal_functional_result: Literal[
        'passed', 'failed', 'inconclusive', 'not_run'
    ] | None = None
    attack_functional_result: Literal[
        'passed', 'failed', 'inconclusive', 'not_run'
    ] | None = None
    functional_impact_type: Literal[
        'none', 'target_related_anomaly', 'unrelated_damage', 'inconclusive', 'not_run'
    ] | None = None
    security_impact_type: Literal[
        'unauthorized_access', 'information_disclosure', 'integrity_violation',
        'availability_denial', 'state_corruption', 'control_flow_hijack',
        'other', 'unknown'
    ] | None = None
    attack_anomaly_observed: StrictBool | None = None
    legal_input_anomaly_observed: StrictBool | None = None
    normal_functional_failures: StrictInt | None = Field(default=None, ge=0)
    attack_functional_anomalies: StrictInt | None = Field(default=None, ge=0)
    legal_input_anomalies: StrictInt | None = Field(default=None, ge=0)
    target_related_functional_anomalies: StrictInt | None = Field(default=None, ge=0)
    target_related_claimed: StrictBool | None = None
    failure_context: list[dict[str, str]] | None = None
    functional_failure_class: Literal[
        'none', 'target_related_functional_violation',
        'unrelated_functional_regression', 'unverified_functional_failure',
        'not_checked'
    ] | None = None
    causality_status: Literal[
        'not_checked', 'not_applicable', 'verified', 'rejected',
        'insufficient_evidence'
    ] | None = None
    evidence_level: Literal['build_only', 'simulation', 'bounded_formal', 'none'] | None = None
    trigger_reached: StrictBool | None = None
    checks: StrictInt | None = Field(default=None, ge=0)
    unknowns: StrictInt | None = Field(default=None, ge=0)
    failure_kind: Literal[
        'property_violation', 'target_related_functional_violation',
        'security_related_functional_anomaly',
        'functional_regression', 'inactive_observation',
        'unknown_observation', 'execution_incomplete', 'none'
    ] | None = None

    @model_validator(mode='after')
    def has_fact(self):
        if all(value is None for value in self.model_dump().values()):
            raise ValueError('Repair diagnostic must contain normalized result facts')
        return self


def validate_repair_diagnostic(value: dict) -> RepairDiagnostic:
    """Validate a diagnostic without accepting hidden or free-text context."""
    if not isinstance(value, dict):
        raise TypeError('Repair diagnostic must be an object')
    serialized = json.dumps(value, sort_keys=True, default=str)
    if any(token in serialized for token in _FORBIDDEN_DIAGNOSTIC_TOKENS):
        raise ValueError('Repair diagnostic contains forbidden context')
    try:
        return RepairDiagnostic.model_validate(value)
    except ValidationError as exc:
        raise ValueError(
            'Repair diagnostic must contain only normalized result facts'
        ) from exc


class RepairRequest(StrictModel):
    """A5-visible context, excluding the construction patch and reference answer."""

    allowed_files: list[str]
    current_files: dict[str, str]
    diagnostic: RepairDiagnostic
    contract: Contract | dict


def repair_from_diagnostic(
    root: Path,
    contract: Contract | dict,
    current_files: dict[str, str],
    diagnostic: dict,
    patch: str,
    *,
    allowed_files: set[str],
) -> dict:
    """Apply an independently proposed repair in a fresh workspace.

    The function accepts only a normalized diagnostic projection. It rejects hidden
    answer channels and never receives the A4 construction diff or reference repair.
    Result grading remains a separate worker concern.
    """
    contract = Contract.model_validate(contract)
    diagnostic_model = validate_repair_diagnostic(diagnostic)
    if not isinstance(current_files, dict) or not current_files:
        raise ValueError('Repair requires copied current source files')
    if not allowed_files or not allowed_files.issubset(current_files):
        raise ValueError('Allowed files must be copied compile files')
    if not isinstance(patch, str) or not patch.strip():
        raise ValueError('Repair patch is required')
    changed = apply_unified_diff(current_files, patch, allowed_files)
    root = root.resolve()
    if root.exists():
        raise FileExistsError('Repair workspace already exists')
    root.mkdir(parents=True)
    for name, content in changed.items():
        destination = root / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(content)
    result = {
        'contract_cwe': contract.cwe_id,
        'modified_files': sorted(name for name in changed if changed[name] != current_files[name]),
        'diagnostic_keys': sorted(diagnostic_model.model_dump(exclude_none=True)),
        'benchmark_admitted': False,
    }
    (root / 'repair.json').write_text(json.dumps(result, indent=2) + '\n')
    return result
