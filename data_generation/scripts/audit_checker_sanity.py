#!/usr/bin/env python3
"""Audit accepted C/V/R candidates for a reporter-facing constant-zero checker.

Read-only.  This catches an A3 package that passes a clean baseline only because
``security_fail`` can never assert, which would make its claimed V meaningless.
"""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

from rtlbench.agents.runtime import checker_can_report_violation


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('experiment', type=Path)
    parser.add_argument('--json', type=Path, default=None)
    args = parser.parse_args()
    experiment = args.experiment.resolve()
    rows = []
    with (experiment / 'index.csv').open(newline='') as handle:
        for row in csv.DictReader(handle):
            if row.get('status') != 'cvr_candidate':
                continue
            case = experiment / row['trajectory_path']
            state = json.loads((case / 'case.json').read_text())
            a3 = state.get('outputs', {}).get('A3', {}).get('file')
            if not a3:
                rows.append({'source': row['source'], 'ip': row['ip'],
                             'case': str(case), 'status': 'missing_a3'})
                continue
            a3_result = json.loads((case / a3).read_text())
            package = case / a3_result['package']
            checker = package / 'checker.sv'
            testbench = package / 'testbench.sv'
            ok = (checker.is_file() and checker_can_report_violation(
                checker.read_text(), testbench.read_text() if testbench.is_file() else ''))
            rows.append({'source': row['source'], 'ip': row['ip'],
                         'case': str(case), 'status': 'pass' if ok else 'constant_zero',
                         'checker': str(checker)})
    summary = {
        'candidates': len(rows),
        'constant_zero': sum(row['status'] == 'constant_zero' for row in rows),
        'missing_a3': sum(row['status'] == 'missing_a3' for row in rows),
    }
    print(json.dumps({'summary': summary, 'samples': rows}, indent=2, sort_keys=True))
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps({'summary': summary, 'samples': rows},
                                        indent=2, sort_keys=True) + '\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
