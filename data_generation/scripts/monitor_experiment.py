#!/usr/bin/env python3
"""Incremental experiment monitor with explicit denominators.

Usage:
  .venv/bin/python scripts/monitor_experiment.py data/<timestamp>
  .venv/bin/python scripts/monitor_experiment.py data/<timestamp> --watch --interval 60
"""
from __future__ import annotations

import argparse
import collections
import json
import time
from pathlib import Path


INFRA = ('provider_', 'transport_', 'invalid_provider_', 'missing_api_',
         'invalid_api_', 'budget_exhausted')


def _is_infra(reason: str) -> bool:
    text = (reason or '').lower()
    return any(token in text for token in INFRA)


def classify_branch(branch: dict) -> str:
    status = branch.get('status')
    if status == 'cvr_candidate':
        return 'candidate'
    if status == 'running':
        return 'running'
    reason = str(branch.get('failure_reason') or '')
    stage = branch.get('failure_stage') or ''
    if _is_infra(reason):
        return 'infrastructure'
    if stage == 'A3' and 'baseline' in reason.lower() and 'violat' in reason.lower():
        return 'A3_baseline_already_violates'
    if stage == 'A4' and ('no_valid' in reason.lower() or 'no validated' in reason.lower()):
        return 'A4_no_valid_mutation'
    if stage == 'A2' and ('no_supported' in reason.lower() or 'applicab' in reason.lower()):
        return 'A2_no_contract'
    if status == 'skipped':
        return f'{stage or "unknown"}_skipped'
    return f'{stage or "unknown"}_failed'


def snapshot(experiment: Path) -> dict:
    run = json.loads((experiment / 'run.json').read_text())
    samples = run.get('samples', [])
    branches = run.get('branches', [])
    contract_ips = sum(bool(item.get('analysis_contracts')) for item in samples)
    contracts = sum(len(item.get('analysis_contracts') or []) for item in samples)
    # A branch row without contract_id is an analysis outcome, not a contract branch.
    contract_branches = [item for item in branches if item.get('contract_id')]
    candidates = [item for item in contract_branches if item.get('status') == 'cvr_candidate']
    candidate_ips = {(item.get('source'), item.get('ip')) for item in candidates}
    buckets = collections.Counter(classify_branch(item) for item in contract_branches)
    analysis_outcomes = collections.Counter(classify_branch(item) for item in branches
                                            if not item.get('contract_id'))
    processed = len(contract_branches)
    transport_codes = collections.Counter()
    transport_cases = transport_events = 0
    for path in experiment.rglob('transport_events.jsonl'):
        transport_cases += 1
        try:
            lines = path.read_text().splitlines()
        except OSError:
            continue
        for line in lines:
            try:
                event = json.loads(line)
            except (TypeError, ValueError):
                continue
            transport_events += 1
            if event.get('status') != 'completed':
                transport_codes[event.get('error_code', 'unknown')] += 1
    return {
        'experiment': str(experiment),
        'run_status': run.get('status'),
        'stage': run.get('stage'),
        'ips_prepared': len(samples),
        'ips_with_contract': contract_ips,
        'contracts': contracts,
        'contract_branches_recorded': processed,
        'contracts_remaining_unrecorded': max(0, contracts - processed),
        'candidate_branches': len(candidates),
        'candidate_ips': len(candidate_ips),
        'candidate_ip_rate_current': (len(candidate_ips) / len(samples)) if samples else 0.0,
        'candidate_branch_rate': (len(candidates) / processed) if processed else 0.0,
        'branch_buckets': dict(buckets),
        'analysis_outcome_buckets': dict(analysis_outcomes),
        'candidate_ip_list': sorted('|'.join(item) for item in candidate_ips),
        'replay': dict(collections.Counter(item.get('replay_status', 'not_run')
                                           for item in candidates)),
        'transport_cases': transport_cases,
        'transport_events': transport_events,
        'transport_failure_codes': dict(transport_codes),
    }


def render(value: dict) -> str:
    lines = [
        f"# {value['experiment']}",
        f"status: {value['run_status']} / {value['stage']}",
        f"IPs: {value['ips_prepared']} prepared, {value['ips_with_contract']} with contract",
        f"contracts: {value['contracts']} total, {value['contract_branches_recorded']} branches recorded, "
        f"{value['contracts_remaining_unrecorded']} not yet recorded",
        f"candidates: {value['candidate_branches']} branches, {value['candidate_ips']} unique IPs "
        f"({value['candidate_ip_rate_current']:.1%} of prepared IPs)",
        f"branch buckets: {value['branch_buckets']}",
        f"analysis outcomes: {value['analysis_outcome_buckets']}",
        f"transport: {value['transport_events']} events in {value['transport_cases']} cases, "
        f"failures {value['transport_failure_codes']}",
        f"replay: {value['replay']}",
    ]
    if value['candidate_ip_list']:
        lines.append('candidate IPs:')
        lines.extend(f'- {item}' for item in value['candidate_ip_list'])
    return '\n'.join(lines) + '\n'


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('experiment', type=Path)
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--watch', action='store_true')
    parser.add_argument('--interval', type=int, default=60)
    parser.add_argument('--iterations', type=int, default=0,
                        help='0 means run until the experiment is completed')
    args = parser.parse_args()
    experiment = args.experiment.resolve()
    if args.interval < 5:
        raise SystemExit('interval must be >= 5 seconds')
    iteration = 0
    while True:
        value = snapshot(experiment)
        print(json.dumps(value, indent=2) if args.json else render(value), flush=True)
        iteration += 1
        if not args.watch:
            break
        if args.iterations and iteration >= args.iterations:
            break
        if value['run_status'] == 'completed':
            break
        time.sleep(args.interval)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
