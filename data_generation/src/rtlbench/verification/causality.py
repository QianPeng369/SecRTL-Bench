"""Independent functional-impact causality validation.

The V2 reporter's ``target_related_anomaly`` is a testbench claim.  This module
turns measured C/V evidence plus the A4 injection location into a deterministic
classification:

* ``target_related_functional_violation``: C is clean, V has a real property
  violation and a measured functional failure, the testbench claims the failure
  is target-related, and the A4 patch touches the contract's source evidence.
* ``unrelated_functional_regression``: a functional failure exists without a
  target-related claim or without a patch/contract link.
* ``unverified_functional_failure``: some evidence exists but is insufficient
  for a causal conclusion.  It is never accepted automatically.

A patch/contract overlap is necessary but not sufficient; the C/V differential
and the security-property violation are also required.  This prevents an LLM
from relabeling an arbitrary functional bug as target-related.
"""
from __future__ import annotations

import re
from typing import Any

from rtlbench.schemas import Contract, RunResult
from rtlbench.verification.impact import (
    as_contract, as_result, has_functional_failure, normal_functional_result,
)


def patch_spans(patch_text: str) -> list[dict]:
    """Extract post-image line ranges from a unified diff."""
    spans, current = [], None
    for line in patch_text.splitlines():
        header = re.match(r'^\+\+\+\s+b/(.+)$', line)
        if header:
            current = header.group(1)
            continue
        hunk = re.match(r'^@@\s+-\d+(?:,\d+)?\s+\+(\d+)(?:,(\d+))?\s+@@', line)
        if hunk and current:
            start = int(hunk.group(1))
            count = int(hunk.group(2) or 1)
            spans.append({'file': current, 'start_line': start,
                          'end_line': start + max(count, 1) - 1})
    return spans


def _merge(spans: list[dict]) -> list[dict]:
    by_file = {}
    for span in spans:
        by_file.setdefault(span['file'], []).append(
            (int(span['start_line']), int(span['end_line'])))
    merged = []
    for file, values in by_file.items():
        for start, end in sorted(values):
            if merged and merged[-1]['file'] == file and start <= merged[-1]['end_line'] + 1:
                merged[-1]['end_line'] = max(merged[-1]['end_line'], end)
            else:
                merged.append({'file': file, 'start_line': start, 'end_line': end})
    return merged


def contract_evidence_spans(contract: Contract | dict, analysis: dict | None = None) -> list[dict]:
    value = as_contract(contract)
    spans = list(value.get('evidence', []) or [])
    if isinstance(analysis, dict):
        asset_ids = set(value.get('assets', []) or [])
        for asset in analysis.get('assets', []) or []:
            if asset.get('asset_id') in asset_ids:
                spans.extend(asset.get('evidence', []) or [])
                for access in asset.get('access', []) or []:
                    spans.extend(access.get('evidence', []) or [])
        for mechanism in analysis.get('mechanisms', []) or []:
            if set(mechanism.get('protects_assets', []) or []) & asset_ids:
                spans.extend(mechanism.get('evidence', []) or [])
    result = []
    for span in spans:
        try:
            result.append({'file': str(span['file']),
                           'start_line': int(span['start_line']),
                           'end_line': int(span['end_line'])})
        except (KeyError, TypeError, ValueError):
            continue
    return _merge(result)


def _overlaps(left: list[dict], right: list[dict], tolerance: int = 2) -> list[dict]:
    hits = []
    for patch in left:
        for evidence in right:
            if patch['file'] != evidence['file']:
                continue
            if (patch['start_line'] - tolerance <= evidence['end_line']
                    and evidence['start_line'] - tolerance <= patch['end_line']):
                hits.append({'file': patch['file'],
                             'patch': [patch['start_line'], patch['end_line']],
                             'contract_evidence': [evidence['start_line'],
                                                   evidence['end_line']]})
    return hits


def _summary(result: RunResult) -> dict:
    return {
        'execution_status': result.execution_status,
        'property_result': result.property_result,
        'normal_functional_result': normal_functional_result(result),
        'functional_impact_type': result.functional_impact_type,
        'normal_functional_failures': result.normal_functional_failures,
        'legal_input_anomalies': result.legal_input_anomalies,
        'attack_functional_anomalies': result.attack_functional_anomalies,
        'target_related_functional_anomalies':
            result.target_related_functional_anomalies,
        'target_related_claimed': result.target_related_claimed,
        'trigger_reached': result.trigger_reached,
        'checks': result.checks,
        'unknowns': result.unknowns,
    }


def classify_functional_failure(
    c_report: RunResult | dict,
    v_report: RunResult | dict,
    contract: Contract | dict,
    patch_text: str,
    analysis: dict | None = None,
) -> dict[str, Any]:
    """Deterministically classify V's functional impact from measured evidence."""
    c_result, v_result = as_result(c_report), as_result(v_report)
    injected = patch_spans(patch_text)
    evidence = contract_evidence_spans(contract, analysis)
    overlap = _overlaps(injected, evidence)
    failure_observed = has_functional_failure(v_result)
    target_claimed = bool(v_result.target_related_functional_anomalies > 0
                          or v_result.target_related_claimed)
    c_clean = bool(
        c_result.execution_status == 'completed'
        and c_result.property_result == 'no_violation_observed'
        and normal_functional_result(c_result) == 'passed'
        and not (c_result.legal_input_anomalies
                 or c_result.attack_functional_anomalies
                 or c_result.target_related_functional_anomalies)
    )
    v_violated = bool(
        v_result.execution_status == 'completed'
        and v_result.property_result == 'violated'
        and v_result.trigger_reached
        and v_result.checks > 0
        and v_result.unknowns == 0
    )

    if not failure_observed:
        failure_class, status = 'none', 'not_applicable'
        rationale = 'V has no measured functional failure; no causality classification is needed.'
    elif not c_clean:
        failure_class, status = 'unverified_functional_failure', 'insufficient_evidence'
        rationale = 'The C baseline is not clean, so the failure cannot be attributed to the A4 injection.'
    elif not v_violated:
        failure_class = ('unverified_functional_failure' if target_claimed
                         else 'unrelated_functional_regression')
        status = 'rejected'
        rationale = 'A functional failure exists but V has no active target property violation.'
    elif target_claimed and overlap:
        failure_class, status = 'target_related_functional_violation', 'verified'
        rationale = ('C is clean, V has an active target violation, the testbench claims the '
                     'failure is target-related, and the A4 patch overlaps the contract evidence.')
    elif target_claimed or overlap:
        failure_class, status = 'unverified_functional_failure', 'insufficient_evidence'
        rationale = ('Target-related or patch/contract evidence exists, but the independent '
                     'causal link is incomplete.')
    else:
        failure_class, status = 'unrelated_functional_regression', 'rejected'
        rationale = ('V has a functional failure, but the testbench does not claim it as '
                     'target-related and the A4 patch does not overlap the contract evidence.')

    return {
        'functional_failure_class': failure_class,
        'status': status,
        'verified': status == 'verified',
        'failure_observed': failure_observed,
        'target_related_claimed': target_claimed,
        'security_impact_observed': v_violated,
        'affected_assets': list(as_contract(contract).get('assets') or []),
        'c_clean': c_clean,
        'v_violated': v_violated,
        'patch_spans': injected,
        'contract_evidence_spans': evidence,
        'patch_contract_overlap': overlap,
        'C': _summary(c_result),
        'V': _summary(v_result),
        'rationale': rationale,
        'benchmark_admitted': False,
    }


def annotate_result(report: RunResult | dict, causality: dict) -> dict:
    """Return a report copy whose normalized result carries the Controller class."""
    result = as_result(report)
    updated = result.model_copy(update={
        'functional_failure_class': causality.get(
            'functional_failure_class', 'not_checked'),
        'causality_status': causality.get('status', 'not_checked'),
        'target_related_claimed': causality.get('target_related_claimed',
                                                result.target_related_claimed),
    })
    if isinstance(report, dict):
        return {**report, 'result': updated.model_dump()}
    return {'result': updated.model_dump()}
