#!/usr/bin/env python3
"""Summarize an experiment at IP level and contract-branch level.

Usage:
  .venv/bin/python scripts/summarize_experiment.py data/<experiment> [--json]
"""
from __future__ import annotations

import argparse
import collections
import csv
import json
import re
import sys
from pathlib import Path


def failure_bucket(stage: str, reason: str) -> str:
    text = (reason or '').lower()
    if not stage:
        return 'no_failure'
    if stage in ('intake', 'prepare', 'intake_or_resume'):
        return 'infrastructure_or_intake'
    if any(token in text for token in ('provider_', 'transport_', 'budget_exhausted',
                                       'temporarily unavailable', 'timeout')):
        return 'infrastructure_or_api'
    if stage == 'A2':
        if any(token in text for token in ('feasib', 'controll', 'reachab', 'observab',
                                           'tool_supported')):
            return 'A2_contract_infeasible'
        if 'context' in text:
            return 'A2_needs_context'
        return 'A2_no_supported_contract'
    if stage == 'A3':
        if any(token in text for token in ('baseline_function', 'baseline_property',
                                           'baseline_not_completed', 'baseline_coverage',
                                           'normal_function_not_preserved',
                                           'functional_anomaly_in_baseline',
                                           'unrelated_functional',
                                           'target_related_anomaly_in_baseline')):
            return 'A3_baseline_checkpoint'
        if 'baseline' in text and ('violat' in text or 'already violates' in text):
            return 'A3_baseline_already_violates'
        if any(token in text for token in ('challenge_target', 'target_anomaly_not_allowed',
                                           'target_anomaly_without',
                                           'challenge_functional_failure_unverified',
                                           'challenge_unrelated_functional_damage')):
            return 'A3_challenge_functional_scope'
        if any(token in text for token in ('challenge_not_detected', 'trigger_not_reached',
                                           'challenge_not_completed', 'no checks',
                                           'unknowns', 'invalid_challenge_edit',
                                           'challenge_function')):
            return 'A3_challenge_checkpoint'
        if any(token in text for token in ('unreachable', 'not testable', 'no sanctioned',
                                           'invalid-state', 'fault injection', 'force')):
            return 'A3_contract_not_testable'
        if any(token in text for token in ('coverage', 'stimulus', 'trigger', 'byte-lane')):
            return 'A3_stimulus_or_coverage'
        if any(token in text for token in ('four_state', 'four-state', 'iverilog',
                                           'backend', 'tool')):
            return 'A3_tool_or_semantics'
        if any(token in text for token in ('defect', 'refinement', 'no eligible')):
            return 'A3_unresolved_generated_defect'
        if any(token in text for token in ('context', 'source', 'span', 'file')):
            return 'A3_context_or_evidence'
        return 'A3_other'
    if stage == 'A4':
        if any(token in text for token in ('causality_not_verified', 'functional_failure_unverified',
                                           'target_causality')):
            return 'A4_causality_unverified'
        if any(token in text for token in ('unrelated_functional', 'normal_function_not_preserved',
                                           'functional_not_preserved', 'unrelated_functional_regression')):
            return 'A4_unrelated_functional_damage'
        if any(token in text for token in ('unsupported', 'no_functionally', 'no_contract',
                                           'no mutation', 'mutation', 'not expressible')):
            return 'A4_no_valid_mutation'
        return 'A4_other'
    if stage == 'A5':
        return 'A5_repair'
    return f'{stage}_other'


def calibration_summary(experiment: Path) -> dict:
    """Aggregate bounded A3 functional-mutation and structural coverage reports."""
    scores, grades, classifications = [], collections.Counter(), collections.Counter()
    coverage_status, line_values, branch_values = collections.Counter(), [], []
    for path in sorted(experiment.rglob('functional_mutation.json')):
        try:
            value = json.loads(path.read_text())
        except (OSError, ValueError):
            continue
        if value.get('status') != 'completed':
            continue
        if isinstance(value.get('mutation_score'), (int, float)):
            scores.append(float(value['mutation_score']))
        grades[value.get('mutation_score_grade', 'unknown')] += 1
        classifications.update(value.get('classification_counts') or {})
    for path in sorted(experiment.rglob('structural_coverage.json')):
        try:
            value = json.loads(path.read_text())
        except (OSError, ValueError):
            continue
        coverage_status[value.get('status', 'unknown')] += 1
        if isinstance(value.get('line_coverage'), (int, float)):
            line_values.append(float(value['line_coverage']))
        if isinstance(value.get('branch_coverage'), (int, float)):
            branch_values.append(float(value['branch_coverage']))
    return {
        'mutation_reports': len(scores),
        'mutation_score_mean': (sum(scores) / len(scores)) if scores else None,
        'mutation_score_min': min(scores) if scores else None,
        'mutation_score_max': max(scores) if scores else None,
        'mutation_score_grades': dict(grades),
        'mutant_classifications': dict(classifications),
        'structural_coverage_status': dict(coverage_status),
        'line_coverage_mean': (sum(line_values) / len(line_values)) if line_values else None,
        'branch_coverage_mean': (sum(branch_values) / len(branch_values)) if branch_values else None,
    }


def classify(rows: list[dict], samples: list[dict], experiment: Path) -> dict:
    branches = [row for row in rows if (row.get('contract_id') or '').strip()]
    prepared = [row for row in rows if not (row.get('contract_id') or '').strip()]
    baseline_ids = {}
    for manifest in (experiment / 'baselines').glob('*/manifest.json'):
        try:
            value = json.loads(manifest.read_text())
            baseline_ids[manifest.parent.name] = value.get('sample_id')
        except (OSError, ValueError):
            continue
    sample_ips = {sample.get('sample_id') for sample in samples if sample.get('sample_id')}
    all_ips = sample_ips or ({(row.get('source'), row.get('ip')) for row in prepared}
                             | {(row.get('source'), row.get('ip')) for row in branches})
    total_ips = len(all_ips)
    successes = [row for row in branches if row.get('status') == 'cvr_candidate']
    success_identities = {}
    for row in successes:
        identity = baseline_ids.get(row.get('baseline_id')) or (row.get('source'), row.get('ip'))
        success_identities[identity] = row.get('source')
    success_ips = set(success_identities)
    per_source_total = collections.Counter(sample.get('source') for sample in samples)
    if not per_source_total:
        per_source_total = collections.Counter(source for source, _ in all_ips)
    per_source_success = collections.Counter(success_identities.values())
    failures = collections.Counter(failure_bucket(row.get('failure_stage', ''),
                                                  row.get('failure_reason', ''))
                                   for row in branches if row.get('status') not in
                                   ('cvr_candidate', 'passed'))
    examples = collections.defaultdict(list)
    for row in branches:
        if row.get('status') in ('cvr_candidate', 'passed'):
            continue
        bucket = failure_bucket(row.get('failure_stage', ''), row.get('failure_reason', ''))
        if len(examples[bucket]) < 3:
            examples[bucket].append({
                'ip': f"{row.get('source')}|{row.get('ip')}",
                'cwe_id': row.get('cwe_id', ''),
                'reason': (row.get('failure_reason') or '')[:600],
            })
    stage_counts = collections.Counter(row.get('failure_stage') or 'none' for row in branches
                                       if row.get('status') not in ('cvr_candidate', 'passed'))
    by_ip = collections.defaultdict(lambda: {'branches': 0, 'successes': 0, 'cwe': [],
                                             'failure_stages': []})
    for row in branches:
        key = (row.get('source'), row.get('ip'))
        item = by_ip[key]
        item['branches'] += 1
        item['cwe'].append(row.get('cwe_id', ''))
        if row.get('status') == 'cvr_candidate':
            item['successes'] += 1
        elif row.get('failure_stage'):
            item['failure_stages'].append(row['failure_stage'])
    replay = collections.Counter(row.get('replay_status', 'not_run') for row in successes)
    analysis_contract_ips = sum(
        1 for sample in samples if sample.get('analysis_contracts'))
    analysis_contracts = sum(
        len(sample.get('analysis_contracts') or []) for sample in samples)
    causality_counts, failure_class_counts = collections.Counter(), collections.Counter()
    for path in sorted(experiment.rglob('candidate.json')):
        try:
            candidate = json.loads(path.read_text())
        except (OSError, ValueError):
            continue
        if candidate.get('status') != 'candidate':
            continue
        causality_counts[(candidate.get('causality') or {}).get('status', 'missing')] += 1
        failure_class_counts[candidate.get('functional_impact', {}).get('V', {}).get(
            'functional_failure_class', 'missing')] += 1
    return {
        'total_ips': total_ips,
        'prepared_ips': total_ips,
        'successful_ips': len(success_ips),
        'ip_success_rate': (len(success_ips) / total_ips) if total_ips else 0.0,
        'contract_branches': len(branches),
        'contract_successes': len(successes),
        'contract_success_rate': (len(successes) / len(branches)) if branches else 0.0,
        'analysis_contract_ips': analysis_contract_ips,
        'analysis_contract_branches': analysis_contracts,
        'analysis_contract_ip_rate': (analysis_contract_ips / total_ips) if total_ips else 0.0,
        'replay': dict(replay),
        'per_source': {source: {'ips': per_source_total[source],
                                'successful_ips': per_source_success[source]}
                       for source in sorted(per_source_total)},
        'failure_buckets': dict(failures.most_common()),
        'failure_examples': dict(examples),
        'failure_stages': dict(stage_counts.most_common()),
        'by_ip': {'|'.join(key): value for key, value in sorted(by_ip.items())},
        'successful_ip_list': sorted(name if isinstance(name, str) else '|'.join(name)
                                     for name in success_ips),
        'functional_calibration': calibration_summary(experiment),
        'causality_status_counts': dict(causality_counts),
        'v_functional_failure_class_counts': dict(failure_class_counts),
    }


def render(report: dict, experiment: Path) -> str:
    lines = [
        f'# Experiment summary: {experiment}',
        '',
        f"- IP-level success: **{report['successful_ips']}/{report['total_ips']} "
        f"({report['ip_success_rate']:.1%})**",
        f"- Contract branches: **{report['contract_successes']}/{report['contract_branches']} "
        f"({report['contract_success_rate']:.1%})**",
        f"- A1/A2 contract coverage: **{report.get('analysis_contract_ips', 0)}/"
        f"{report['total_ips']} IPs ({report.get('analysis_contract_ip_rate', 0):.1%}), "
        f"{report.get('analysis_contract_branches', 0)} contracts**",
        f"- Replay: {report['replay'] or 'none'}",
        '',
        '## Per source',
        '',
        '| source | IPs | successful IPs |',
        '| --- | ---: | ---: |',
    ]
    for source, value in report['per_source'].items():
        lines.append(f"| {source} | {value['ips']} | {value['successful_ips']} |")
    lines += ['', '## Failure buckets', '', '| bucket | branches |', '| --- | ---: |']
    for name, count in report['failure_buckets'].items():
        lines.append(f'| {name} | {count} |')
    lines += ['', '## Failure stages', '', '| stage | branches |', '| --- | ---: |']
    for name, count in report['failure_stages'].items():
        lines.append(f'| {name} | {count} |')
    calibration = report.get('functional_calibration') or {}
    lines += ['', '## A3 functional calibration', '',
              f"- Mutation reports: {calibration.get('mutation_reports', 0)}",
              f"- Mutation score mean/min/max: {calibration.get('mutation_score_mean')} / "
              f"{calibration.get('mutation_score_min')} / {calibration.get('mutation_score_max')}",
              f"- Mutation grades: {calibration.get('mutation_score_grades') or 'none'}",
              f"- Mutant classifications: {calibration.get('mutant_classifications') or 'none'}",
              f"- Structural coverage status: {calibration.get('structural_coverage_status') or 'none'}",
              f"- Line coverage mean: {calibration.get('line_coverage_mean')}",
              f"- Branch coverage mean: {calibration.get('branch_coverage_mean')}"]
    lines += ['', '## Candidate causality labels', '',
              f"- Causality status: {report.get('causality_status_counts') or 'none'}",
              f"- V functional failure class: {report.get('v_functional_failure_class_counts') or 'none'}"]
    lines += ['', '## Successful IPs', '']
    for name in report['successful_ip_list']:
        lines.append(f'- {name}')
    if not report['successful_ip_list']:
        lines.append('- none')
    lines += ['', '## Per-IP branches', '', '| IP | branches | successes | CWEs | failure stages |',
              '| --- | ---: | ---: | --- | --- |']
    for name, value in report['by_ip'].items():
        lines.append(f"| {name} | {value['branches']} | {value['successes']} | "
                     f"{', '.join(sorted(set(value['cwe'])))} | "
                     f"{', '.join(value['failure_stages'])} |")
    return '\n'.join(lines) + '\n'


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('experiment')
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args()
    experiment = Path(args.experiment).resolve()
    rows = list(csv.DictReader((experiment / 'index.csv').open()))
    run_path = experiment / 'run.json'
    run = json.loads(run_path.read_text()) if run_path.exists() else {}
    samples = run.get('samples', [])
    report = classify(rows, samples, experiment)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        sys.stdout.write(render(report, experiment))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
