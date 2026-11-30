#!/usr/bin/env python3
"""Summarize real patch complexity for candidate samples.

This is a read-only analysis utility.  It never mutates experiment data and
uses the actual injected diff plus the source hierarchy, not an LLM label.
"""
from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from pathlib import Path

from rtlbench.analysis.complexity import analyze_patch_complexity


def _candidate_rows(experiment: Path):
    with (experiment / 'index.csv').open(newline='') as handle:
        for row in csv.DictReader(handle):
            if row.get('status') == 'cvr_candidate':
                yield row


def _patch_root_build(experiment: Path, row: dict, benchmark: bool) -> tuple[Path, Path, dict]:
    if benchmark:
        root = experiment / row['benchmark_path']
        build = json.loads((root / 'build.json').read_text())
        return root, root / 'patches' / 'injection.diff', build
    case = experiment / row['trajectory_path']
    case_data = json.loads((case / 'case.json').read_text())
    a4 = case_data['outputs']['A4']['file']
    return (Path(case_data['baseline']['root']), case / Path(a4).parent / 'patch.diff',
            case_data['baseline']['build'])


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('experiment', type=Path)
    parser.add_argument('--json', type=Path, default=None)
    parser.add_argument('--benchmarks', action='store_true',
                        help='read exported benchmark capsules instead of run trajectories')
    args = parser.parse_args()
    experiment = args.experiment.resolve()
    rows = []
    for row in _candidate_rows(experiment):
        root, patch_path, build = _patch_root_build(experiment, row, args.benchmarks)
        patch = patch_path.read_text()
        value = analyze_patch_complexity(root, build, patch)
        rows.append({
            'source': row['source'], 'ip': row['ip'],
            'sample': Path(row['trajectory_path']).name,
            'cwe': row['cwe_id'],
            'patch_scope': value['patch_scope'],
            'module_scope': value['module_scope'],
            'edit_site_count': value['edit_site_count'],
            'modified_file_count': value['modified_file_count'],
            'semantic_modified_file_count': value.get(
                'semantic_modified_file_count', value['modified_file_count']),
            'modified_module_count': value['modified_module_count'],
            'modified_modules': ','.join(value['modified_modules']),
            'structural_cross_module': value['structural_cross_module'],
            'formatting_only': value['formatting_only'],
            'physical_added_lines': value['physical_added_lines'],
            'physical_removed_lines': value['physical_removed_lines'],
        })
    summary = {
        'candidates': len(rows),
        'patch_scope': dict(Counter(row['patch_scope'] for row in rows)),
        'module_scope': dict(Counter(row['module_scope'] for row in rows)),
        'structural_cross_module': sum(row['structural_cross_module'] for row in rows),
        'formatting_only': sum(row['formatting_only'] for row in rows),
        'multi_site': sum(row['edit_site_count'] > 1 for row in rows),
        'multi_file': sum(row['semantic_modified_file_count'] > 1 for row in rows),
        'physical_multi_file': sum(row['modified_file_count'] > 1 for row in rows),
        'multi_module': sum(row['modified_module_count'] > 1 for row in rows),
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps({'summary': summary, 'samples': rows},
                                        indent=2, sort_keys=True) + '\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
