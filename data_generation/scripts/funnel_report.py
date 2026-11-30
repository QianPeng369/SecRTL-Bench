#!/usr/bin/env python3
"""Report the full preparation -> A1/A2 -> A3 -> A4 -> A5 -> export funnel.

Usage:
  .venv/bin/python scripts/funnel_report.py data/<experiment> [--json]

All denominators are explicit.  Provider/transport failures are separated from
semantic and EDA/tool failures.  The report reads completed evidence only; it
does not change any experiment artifact.
"""
from __future__ import annotations

import argparse
import collections
import csv
import json
from pathlib import Path

PROVIDER_TOKENS = (
    'provider_', 'transport_', 'invalid_provider_', 'missing_api_',
    'invalid_api_', 'budget_exhausted', 'temporarily unavailable',
)
TOOL_TOKENS = (
    'compile', 'iverilog', 'verilator', 'yosys', 'slang', 'eda', 'timeout',
    'execution_status', 'not_completed', 'tool_',
)


def _json(path: Path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def _failure_category(stage: str, reason: str) -> str:
    text = (reason or '').lower()
    if any(token in text for token in PROVIDER_TOKENS):
        return 'provider_or_transport'
    if any(token in text for token in TOOL_TOKENS):
        return 'eda_or_tool'
    return 'semantic'


def _branch_case(experiment: Path, record: dict) -> dict:
    trajectory = record.get('trajectory_path') or ''
    case_dir = experiment / trajectory
    state = _json(case_dir / 'case.json') or {}
    return {'dir': case_dir, 'state': state}


def _evidence_status(case_dir: Path, state: dict, role: str, filename: str) -> tuple[str, str]:
    ref = (state.get('outputs') or {}).get(role) or {}
    evidence = ref.get('evidence')
    if not evidence:
        return 'not_reached', ''
    path = case_dir / evidence
    value = _json(path)
    if not isinstance(value, dict):
        return 'missing_evidence', str(path.relative_to(case_dir))
    return str(value.get('status') or 'unknown'), str(path.relative_to(case_dir))


def _role_contracts(experiment: Path, samples: list[dict]) -> dict[str, list[dict]]:
    """Recover A2 contracts from role results during a full (non-analysis-only) run."""
    by_bid = {item.get('baseline_id'): item for item in samples}
    found: dict[str, list[dict]] = {}
    paths = sorted((experiment / 'runs').glob('*/analysis/roles/A2_*/result.json'),
                   key=lambda path: path.stat().st_mtime)
    for path in paths:
        if 'ensemble' in path.name:
            continue
        bid = path.parents[3].name
        if bid not in by_bid:
            continue
        value = _json(path) or {}
        contracts = value.get('contracts') or (
            [value['contract']] if isinstance(value.get('contract'), dict) else [])
        unique, seen = [], set()
        for contract in contracts:
            cwe = contract.get('cwe_id')
            if cwe and cwe not in seen:
                seen.add(cwe)
                unique.append(contract)
        if unique:
            found[bid] = unique
    return found


def snapshot(experiment: Path) -> dict:
    run = _json(experiment / 'run.json') or {}
    samples = run.get('samples', []) or []
    records = run.get('branches', []) or []
    branch_records = [item for item in records if item.get('contract_id')]
    analysis_records = [item for item in records if not item.get('contract_id')]

    index_rows = []
    index_path = experiment / 'index.csv'
    if index_path.is_file():
        with index_path.open(newline='') as handle:
            index_rows = list(csv.DictReader(handle))

    role_contracts = _role_contracts(experiment, samples)
    def _sample_contracts(item):
        return item.get('analysis_contracts') or role_contracts.get(item.get('baseline_id'), [])
    contract_ips = [item for item in samples if _sample_contracts(item)]
    contracts = sum(len(_sample_contracts(item)) for item in samples)
    no_contract = [item for item in samples if item.get('status') == 'passed'
                   and not _sample_contracts(item)]
    analysis_failures = collections.Counter()
    analysis_pending = 0
    run_in_progress = run.get('status') == 'running'
    recorded_analysis = {row.get('sample_id') for row in analysis_records}
    for item in analysis_records:
        analysis_failures[f"{item.get('failure_stage') or 'unknown'}:"
                          f"{_failure_category(item.get('failure_stage', ''), item.get('failure_reason', ''))}"] += 1
    for item in no_contract:
        bid = item.get('baseline_id') or ''
        case_path = experiment / 'runs' / bid / 'analysis' / 'case.json'
        state = _json(case_path) or {}
        status = state.get('status')
        if status in ('running', 'analysis_complete'):
            analysis_pending += 1
            continue
        if status in ('failed', 'skipped'):
            if item.get('sample_id') not in recorded_analysis:
                stage = state.get('stage') or 'A1/A2'
                reason = state.get('failure_reason') or state.get('error') or ''
                analysis_failures[f'{stage}:{_failure_category(stage, str(reason))}'] += 1
            continue
        if run_in_progress and not state:
            # The worker pool has not started this IP's analysis yet.
            analysis_pending += 1
            continue
        if item.get('sample_id') not in recorded_analysis:
            analysis_failures['A2:semantic_no_contract'] += 1

    branch_stage = collections.Counter()
    branch_category = collections.Counter()
    failure_buckets = collections.Counter()
    attempts = collections.defaultdict(list)
    stages = collections.Counter()
    candidates = []
    candidate_ips = set()
    for record in branch_records:
        status = record.get('status', 'unknown')
        branch_stage[status] += 1
        if status == 'cvr_candidate':
            candidates.append(record)
            candidate_ips.add((record.get('source'), record.get('ip')))
        elif status in ('failed', 'skipped'):
            stage = record.get('failure_stage') or 'unknown'
            category = _failure_category(stage, record.get('failure_reason', ''))
            branch_category[f'{stage}:{category}'] += 1
            failure_buckets[f'{stage}:{record.get("failure_reason", "")[:80]}'] += 1
        case = _branch_case(experiment, record)
        state = case['state']
        for role, value in (state.get('attempts') or {}).items():
            attempts[role].append(int(value))
        if (state.get('outputs') or {}).get('A3'):
            stages['A3_package_accepted'] += 1
        a4_status, _ = _evidence_status(case['dir'], state, 'A4', 'construction_eval.json')
        if a4_status == 'cv_candidate':
            stages['A4_cv_candidate'] += 1
        a5_status, _ = _evidence_status(case['dir'], state, 'A5', 'repair_eval.json')
        if a5_status == 'repair_success':
            stages['A5_repair_success'] += 1

    replay = collections.Counter(row.get('replay_status') or 'not_run'
                                 for row in index_rows if row.get('status') == 'cvr_candidate')
    complexity_counts = collections.Counter()
    for record in candidates:
        sample = experiment / (record.get('benchmark_path') or '')
        manifest = _json(sample / 'manifest.json') or {}
        complexity = manifest.get('complexity') or {}
        if not complexity and (sample / 'build.json').is_file() and (
                sample / 'patches' / 'injection.diff').is_file():
            try:
                from rtlbench.analysis.complexity import analyze_patch_complexity
                complexity = analyze_patch_complexity(
                    sample, _json(sample / 'build.json'),
                    (sample / 'patches' / 'injection.diff').read_text())
            except (OSError, ValueError, RuntimeError):
                complexity = {}
        label = complexity.get('patch_scope') or 'unknown'
        complexity_counts[label] += 1
    exported = sum(bool(row.get('benchmark_path')) for row in index_rows
                   if row.get('status') == 'cvr_candidate')
    transport_codes = collections.Counter()
    transport_events = 0
    for path in experiment.rglob('transport_events.jsonl'):
        try:
            lines = path.read_text().splitlines()
        except OSError:
            continue
        for line in lines:
            try:
                event = json.loads(line)
            except ValueError:
                continue
            transport_events += 1
            if event.get('status') != 'completed':
                transport_codes[event.get('error_code', 'unknown')] += 1

    prepared = len(samples)
    live_branches = []
    for case_path in sorted(experiment.glob('runs/*/samples_*/case.json')):
        state = _json(case_path) or {}
        live_branches.append({
            'case': str(case_path.parent.relative_to(experiment)),
            'sample_id': state.get('sample_id'),
            'contract_id': state.get('contract_id'),
            'cwe_id': state.get('cwe_id'),
            'status': state.get('status'),
            'stage': state.get('stage'),
            'attempts': state.get('attempts') or {},
            'has_A3': 'A3' in (state.get('outputs') or {}),
            'has_A4': 'A4' in (state.get('outputs') or {}),
            'has_A5': 'A5' in (state.get('outputs') or {}),
        })
    if not branch_records:
        for item in live_branches:
            for role, value in item['attempts'].items():
                attempts[role].append(int(value))
    return {
        'experiment': str(experiment),
        'run_status': run.get('status'),
        'stage': run.get('stage'),
        'preparation': {'ips': prepared,
                        'passed': sum(item.get('status') == 'passed' for item in samples)},
        'analysis': {
            'ips_with_contract': len(contract_ips),
            'contract_ip_rate': (len(contract_ips) / prepared) if prepared else 0.0,
            'contracts': contracts,
            'ips_without_contract': len(no_contract),
            'ips_pending': analysis_pending,
            'failures': dict(analysis_failures),
        },
        'branches': {
            'total': len(branch_records),
            'by_status': dict(branch_stage),
            'failures_by_stage_and_category': dict(branch_category),
            'top_failure_buckets': dict(failure_buckets.most_common(15)),
        },
        'live_branches': live_branches,
        'live_by_stage_status': dict(collections.Counter(
            f"{item['stage']}:{item['status']}" for item in live_branches)),
        'stages': dict(stages),
        'candidates': {
            'branches': len(candidates),
            'unique_ips': len(candidate_ips),
            'ip_rate': (len(candidate_ips) / prepared) if prepared else 0.0,
            'exported': exported,
            'replay': dict(replay),
            'candidate_ips': sorted(f'{source}|{ip}' for source, ip in candidate_ips),
        },
        'attempts': {
            role: {'count': len(values), 'max': max(values), 'mean': sum(values) / len(values)}
            for role, values in sorted(attempts.items()) if values
        },
        'transport': {'events': transport_events, 'failures': dict(transport_codes)},
        'complexity': dict(complexity_counts),
    }


def render(value: dict) -> str:
    lines = [
        f"# {value['experiment']}",
        f"status: {value['run_status']} / {value['stage']}",
        f"preparation: {value['preparation']['passed']}/{value['preparation']['ips']} passed",
        f"analysis: {value['analysis']['ips_with_contract']}/{value['preparation']['ips']} IPs with contract "
        f"({value['analysis']['contract_ip_rate']:.1%}), {value['analysis']['contracts']} contracts, "
        f"{value['analysis']['ips_without_contract']} without contract, "
        f"{value['analysis']['ips_pending']} pending",
        f"analysis failures: {value['analysis']['failures']}",
        f"branches: {value['branches']['total']} {value['branches']['by_status']}",
        f"live branch states: {value['live_by_stage_status']}",
        f"branch failures: {value['branches']['failures_by_stage_and_category']}",
        f"stages: {value['stages']}",
        f"candidates: {value['candidates']['branches']} branches, "
        f"{value['candidates']['unique_ips']} IPs ({value['candidates']['ip_rate']:.1%}), "
        f"exported={value['candidates']['exported']}, replay={value['candidates']['replay']}",
        f"attempts: {value['attempts']}",
        f"transport: {value['transport']}",
        f"complexity: {value.get('complexity', {})}",
    ]
    if value['candidates']['candidate_ips']:
        lines.append('candidate IPs:')
        lines.extend(f'- {item}' for item in value['candidates']['candidate_ips'])
    return '\n'.join(lines) + '\n'


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('experiment', type=Path)
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args()
    value = snapshot(args.experiment.resolve())
    print(json.dumps(value, indent=2) if args.json else render(value))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
