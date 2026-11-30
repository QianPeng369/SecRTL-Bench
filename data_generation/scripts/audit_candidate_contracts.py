#!/usr/bin/env python3
"""Audit candidate contract identity across index, case, A3 package, A4 and A5.

Usage:
  .venv/bin/python scripts/audit_candidate_contracts.py data/<experiment> [--json]

The audit is read-only.  It flags candidates whose recorded contract/CWE no
longer match the contract actually used by the accepted A3 package, or where
A4/A5 evidence disagree on the contract hash.
"""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path


def _json(path: Path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def _case_dir(experiment: Path, row: dict) -> Path:
    trajectory = row.get('trajectory_path') or ''
    return experiment / trajectory


def audit(experiment: Path) -> dict:
    index_path = experiment / 'index.csv'
    rows = []
    if index_path.is_file():
        with index_path.open(newline='') as handle:
            rows = list(csv.DictReader(handle))
    candidates = [row for row in rows if row.get('status') == 'cvr_candidate']
    findings = []
    for row in candidates:
        case_dir = _case_dir(experiment, row)
        case = _json(case_dir / 'case.json') or {}
        outputs = case.get('outputs') or {}
        a3_ref = outputs.get('A3') or {}
        a4_ref = outputs.get('A4') or {}
        a5_ref = outputs.get('A5') or {}
        a3_result = _json(case_dir / a3_ref['file']) if a3_ref.get('file') else None
        a4_result = _json(case_dir / a4_ref['file']) if a4_ref.get('file') else None
        a5_result = _json(case_dir / a5_ref['file']) if a5_ref.get('file') else None
        package = case_dir / ((a3_result or {}).get('package') or '')
        package_contract = _json(package / 'contract.json') if (a3_result or {}).get('package') else None
        a4 = _json(case_dir / a4_result['evidence']) if (a4_result or {}).get('evidence') else None
        a5 = _json(case_dir / a5_result['evidence']) if (a5_result or {}).get('evidence') else None
        package_cwe = (package_contract or {}).get('cwe_id')
        package_class = (package_contract or {}).get('vulnerability_class')
        flags = []
        if not package_contract:
            flags.append('missing_A3_contract')
        if case.get('cwe_id') and package_cwe and case.get('cwe_id') != package_cwe:
            flags.append('case_cwe_mismatch')
        if row.get('cwe_id') and package_cwe and row.get('cwe_id') != package_cwe:
            flags.append('index_cwe_mismatch')
        if row.get('contract_id') and case.get('contract_id') and \
                row.get('contract_id') != case.get('contract_id'):
            flags.append('index_case_contract_id_mismatch')
        if (a4 or {}).get('status') != 'cv_candidate':
            flags.append('A4_not_cv_candidate')
        if (a5 or {}).get('status') != 'repair_success':
            flags.append('A5_not_repair_success')
        a4_contract = (a4 or {}).get('contract_sha256')
        a5_contract = (a5 or {}).get('contract_sha256')
        if a4_contract and a5_contract and a4_contract != a5_contract:
            flags.append('A4_A5_contract_hash_mismatch')
        findings.append({
            'source': row.get('source'),
            'ip': row.get('ip'),
            'sample_id': row.get('sample_id'),
            'index_contract_id': row.get('contract_id'),
            'index_cwe_id': row.get('cwe_id'),
            'case_contract_id': case.get('contract_id'),
            'case_cwe_id': case.get('cwe_id'),
            'package_cwe_id': package_cwe,
            'package_vulnerability_class': package_class,
            'replay_status': row.get('replay_status'),
            'benchmark_path': row.get('benchmark_path'),
            'flags': sorted(set(flags)),
        })
    return {
        'experiment': str(experiment),
        'candidates': len(candidates),
        'findings': findings,
        'clean': sum(not item['flags'] for item in findings),
        'flagged': sum(bool(item['flags']) for item in findings),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('experiment', type=Path)
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args()
    value = audit(args.experiment.resolve())
    print(json.dumps(value, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
