#!/usr/bin/env python3
"""Refresh an experiment-level resume signature after a code-only change.

This does not alter analyses, branches, budgets or evidence; it recomputes the
configuration/code/selection binding so a later ``agents resume`` can reuse
completed A1/A2 analyses under new downstream A3/A4/A5 code.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))

from rtlbench.config import load_config
from rtlbench.workflow.experiment import (
    Experiment, code_identity, sanitize_config, sha256_json,
)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--experiment', type=Path, required=True)
    parser.add_argument('--config', type=Path, required=True)
    args = parser.parse_args()
    config = load_config(args.config)
    experiment = Experiment.open(args.experiment)
    run = experiment.load()
    run['config'] = sanitize_config(config)
    run['code'] = code_identity()
    run['request_signature'] = sha256_json({
        'config': run['config'], 'selection': run.get('selection', []),
        'code': run['code']['source_sha256']})
    experiment.save(run)
    print(f'updated {experiment.root}: {len(run.get("samples", []))} samples')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
