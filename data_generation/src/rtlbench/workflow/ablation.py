"""Bounded counterfactual probes for multi-site construction patches.

Only multi-site proposals are probed.  Each probe applies a subset of the
accepted edits to the immutable C source, compiles it against the frozen
verification package, and records the normalized property result.  This is
finite simulation evidence, not a proof of semantic necessity.
"""
from __future__ import annotations

import json
import shutil
from pathlib import Path

from rtlbench.agents.construction import apply_construction
from rtlbench.agents.runtime import edits_to_patch
from rtlbench.dataset.corpus import contained
from rtlbench.schemas import Contract, RunResult
from rtlbench.verification.causality import (
    annotate_result, classify_functional_failure,
)
from rtlbench.verification.impact import functional_reasons
from rtlbench.verification.worker import run_package


def group_edits(edits: list[dict]) -> dict[str, list[dict]]:
    groups: dict[str, list[dict]] = {}
    for index, edit in enumerate(edits):
        site = str(edit.get('site_id') or f'site_{index + 1}')
        groups.setdefault(site, []).append(edit)
    return groups


def _copy_ancillary(source: Path, destination: Path, build: dict) -> None:
    for name in build.get('header_files', []) + build.get('resources', []):
        src = contained(source, name)
        dst = contained(destination, name)
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)


def _v_validity(c_result: RunResult, v_result: RunResult, contract: Contract,
                patch: str, analysis: dict | None) -> tuple[bool, dict, list[str]]:
    """Apply the same contract-aware V admission rules used for A4.

    A subset probe is a valid V only when its own measured functional failure
    passes the contract's target/legal-input causality rule.  Requiring
    ``normal_functional_result == passed`` would wrongly reject valid
    legal-input/security-functional-anomaly contracts, or wrongly accept a
    subset whose causality was never established.
    """
    causality = classify_functional_failure(c_result, v_result, contract, patch, analysis)
    annotated = RunResult.model_validate(annotate_result(v_result, causality)['result'])
    reasons = functional_reasons(annotated, contract, 'V')
    active = (v_result.execution_status == 'completed' and v_result.trigger_reached
              and v_result.checks > 0 and v_result.unknowns == 0)
    valid = active and v_result.property_result == 'violated' and not reasons
    return valid, causality, reasons


def _probe(package: Path, c_root: Path, build: dict, contract: Contract,
           tools: Path, root: Path, edits: list[dict], expected_revision: str,
           timeout: int, c_result: RunResult | None = None,
           analysis: dict | None = None) -> dict:
    patch = edits_to_patch(c_root, build, edits)
    workspace = root / 'workspace'
    logs = root / 'execution'
    base_files = {name: contained(c_root, name).read_text()
                  for name in build['compile_files']}
    result = apply_construction(workspace, contract, base_files, patch,
                                allowed_files=set(build['compile_files']))
    _copy_ancillary(c_root, workspace, build)
    report = run_package(package, workspace, build, tools, logs,
                         expected_revision=expected_revision, timeout=timeout)
    model = RunResult.model_validate(report.get('result', {}))
    active = (model.execution_status == 'completed' and model.trigger_reached
              and model.checks > 0 and model.unknowns == 0)
    functional_ok = model.normal_functional_result == 'passed'
    causality = None
    reasons = []
    if c_result is not None:
        valid, causality, reasons = _v_validity(
            c_result, model, contract, patch, analysis)
    else:
        valid = (active and model.property_result == 'violated' and functional_ok)
    return {
        'variant': root.name,
        'site_ids': sorted({str(edit.get('site_id') or '') for edit in edits}),
        'modified_files': result.get('modified_files', []),
        'patch_sha256': report.get('patch_sha256'),
        'execution_status': model.execution_status,
        'property_result': model.property_result,
        'functional_result': model.functional_result,
        'normal_functional_result': model.normal_functional_result,
        'functional_impact_type': model.functional_impact_type,
        'functional_failure_class': (causality or {}).get(
            'functional_failure_class', model.functional_failure_class),
        'causality_status': (causality or {}).get('status', model.causality_status),
        'functional_reasons': reasons,
        'trigger_reached': model.trigger_reached,
        'checks': model.checks,
        'unknowns': model.unknowns,
        'active': active,
        'violated': active and model.property_result == 'violated',
        'valid_violation': valid,
        'report': 'package_result.json',
        'benchmark_admitted': False,
    }


def run_ablation(
    *,
    package: Path,
    c_root: Path,
    build: dict,
    contract: Contract | dict,
    tools: Path,
    edits: list[dict],
    full_result: dict,
    output: Path,
    expected_revision: str,
    timeout: int = 60,
    max_variants: int = 4,
    structural_cross_module: bool = False,
    c_result: RunResult | dict | None = None,
    analysis: dict | None = None,
) -> dict:
    """Run bounded single-site and leave-one-site-out probes."""
    if type(max_variants) is not int or max_variants < 1:
        raise ValueError('max_variants must be positive')
    contract = Contract.model_validate(contract)
    groups = group_edits(edits)
    sites = list(groups)
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    variants = []
    errors = []
    full = RunResult.model_validate(full_result)
    full_active = (full.execution_status == 'completed' and full.trigger_reached
                   and full.checks > 0 and full.unknowns == 0)
    full_violated = full_active and full.property_result == 'violated'
    full_causality = None
    full_reasons = []
    if c_result is not None:
        baseline = RunResult.model_validate(c_result)
        full_patch = edits_to_patch(c_root, build, edits)
        full_valid, full_causality, full_reasons = _v_validity(
            baseline, full, contract, full_patch, analysis)
    else:
        # Legacy/test path: no C report available, use the conservative
        # property criterion.  Production callers always pass c_result.
        full_valid = full_violated
    if len(sites) < 2:
        value = {
            'status': 'not_applicable',
            'coordination_status': 'unverified',
            'coordination_required': False,
            'cross_module_causality_verified': False,
            'cross_module_impact_observed': False,
            'sites': sites,
            'variants': [],
            'errors': ['Ablation requires at least two edit sites.'],
            'rationale': 'Single-site patch; no coordination ablation is applicable.',
            'benchmark_admitted': False,
        }
        (output / 'ablation.json').write_text(json.dumps(value, indent=2) + '\n')
        return value

    budgets = max_variants
    # Single-site probes are the primary necessity evidence.  Use remaining
    # budget for leave-one-out probes; never enumerate all combinations.
    probes: list[tuple[str, list[dict]]] = []
    for site in sites:
        if len(probes) >= budgets:
            break
        probes.append((f'single_{site}', groups[site]))
    for site in sites:
        if len(probes) >= budgets:
            break
        probes.append((f'drop_{site}', [edit for other, values in groups.items()
                                        if other != site for edit in values]))
    for name, subset in probes:
        try:
            variants.append(_probe(package, c_root, build, contract, tools,
                                   output / name, subset, expected_revision, timeout,
                                   c_result=RunResult.model_validate(c_result)
                                   if c_result is not None else None,
                                   analysis=analysis))
        except Exception as exc:  # bounded probe failure is recorded, not accepted
            errors.append({'variant': name, 'error': f'{type(exc).__name__}: {exc}'[:1000]})
    singles = [v for v in variants if v['variant'].startswith('single_')]
    drops = [v for v in variants if v['variant'].startswith('drop_')]
    valid = lambda v: bool(v.get('valid_violation', v.get('violated')))
    sufficient = [v['site_ids'] for v in singles if valid(v)]
    if sufficient:
        status = 'single_site_sufficient'
        rationale = 'At least one edit site alone reproduced a contract-valid target violation; coordination is not required.'
    elif (full_valid and len(drops) == len(sites)
          and singles and not any(valid(v) for v in singles)
          and not any(valid(v) for v in drops)):
        status = 'coordinated_verified'
        rationale = ('No tested site alone or complete leave-one-out subset produced a contract-valid '
                     'target violation, while the full set did.')
    elif (full_valid and singles and not any(valid(v) for v in singles)
          and drops and not any(valid(v) for v in drops)):
        status = 'coordinated_supported'
        rationale = ('No tested site alone or tested leave-one-out subset produced a contract-valid '
                     'target violation; the bounded budget did not test every leave-one-out subset.')
    elif full_valid and any(valid(v) for v in drops):
        status = 'redundant_sites'
        rationale = 'A leave-one-out subset still produced a contract-valid violation; at least one edit is redundant for this probe.'
    elif not singles or not drops:
        status = 'unverified'
        rationale = 'The bounded probe budget did not cover both single-site and leave-one-out variants.'
    else:
        status = 'unverified'
        rationale = 'The probes did not establish either single-site sufficiency or coordinated necessity.'
    value = {
        'status': 'complete' if variants else 'failed',
        'coordination_status': status,
        'coordination_required': status == 'coordinated_verified',
        'cross_module_causality_verified': status == 'coordinated_verified' and structural_cross_module,
        'cross_module_impact_observed': bool(full_violated and structural_cross_module),
        'sites': sites,
        'variants': variants,
        'errors': errors,
        'sufficient_sites': sufficient,
        'full_violated': full_violated,
        'full_valid': full_valid,
        'full_causality': full_causality,
        'full_functional_reasons': full_reasons,
        'rationale': rationale,
        'limitations': [
            'Finite subset probes are not an exhaustive counterfactual proof.',
            'A site may be necessary only for the selected trigger and workload.',
            'Probe failures are retained and never converted into a pass.',
            'Subset validity uses the same contract-aware V causality rules as A4.',
        ],
        'benchmark_admitted': False,
    }
    (output / 'ablation.json').write_text(json.dumps(value, indent=2) + '\n')
    return value
