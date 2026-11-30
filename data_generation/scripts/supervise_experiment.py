#!/usr/bin/env python3
"""Keep an experiment running across third-party provider/gateway outages.

The supervisor is deliberately conservative about semantics: it only restarts
the existing CLI, which reuses completed semantic evidence and retries provider
failures through infrastructure_retries.  It never changes contracts, checkers,
coverage requirements, causality, or admission rules.

Usage:
  .venv/bin/python scripts/supervise_experiment.py \
    --config configs/full_corpus.yaml --experiment data/<timestamp> \
    --jobs 5 --timeout 120 --sleep 60
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _run_state(experiment: Path) -> dict:
    try:
        return json.loads((experiment / 'run.json').read_text())
    except (OSError, ValueError):
        return {}


def _tail(path: Path, limit: int = 8) -> str:
    try:
        return '\n'.join(path.read_text(errors='replace').splitlines()[-limit:])
    except OSError:
        return ''


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--experiment', type=Path, required=True)
    parser.add_argument('--jobs', type=int, default=5)
    parser.add_argument('--timeout', type=int, default=120)
    parser.add_argument('--sleep', type=int, default=60)
    parser.add_argument('--max-restarts', type=int, default=0,
                        help='0 means retry provider/gateway outages indefinitely')
    parser.add_argument('--log', type=Path)
    args = parser.parse_args()

    experiment = args.experiment.resolve()
    log = (args.log or experiment / 'logs' / 'supervisor.log').resolve()
    log.parent.mkdir(parents=True, exist_ok=True)
    cmd = [sys.executable, '-m', 'rtlbench.cli', '--config', str(args.config)]
    restarts = 0
    while True:
        state = _run_state(experiment)
        status = state.get('status')
        if status in ('completed', 'aborted', 'stopped'):
            print(f'supervisor: experiment {status}; stopping', flush=True)
            return 0
        has_runs = any((experiment / 'runs').glob('*/case.json')) or \
            any((experiment / 'runs').glob('*/analysis/case.json'))
        action = 'resume' if has_runs else 'run'
        attempt_cmd = cmd + ['agents', action, '--experiment', str(experiment),
                             '--jobs', str(args.jobs), '--timeout', str(args.timeout)]
        with log.open('a') as handle:
            handle.write(f"\n===== {datetime.now().astimezone().isoformat()} "
                         f"supervisor start {action} =====" + '\n')
            handle.flush()
            print(f'supervisor: starting {action} (restart {restarts})', flush=True)
            completed = subprocess.run(attempt_cmd, cwd=ROOT, stdout=handle,
                                       stderr=subprocess.STDOUT)
            handle.write(f"===== supervisor exit code {completed.returncode} =====\n")
        state = _run_state(experiment)
        status = state.get('status')
        if status == 'completed':
            print('supervisor: experiment completed', flush=True)
            return 0
        if status in ('aborted', 'stopped'):
            print(f'supervisor: experiment {status}; stopping', flush=True)
            return 0
        restarts += 1
        if args.max_restarts and restarts >= args.max_restarts:
            print(f'supervisor: restart limit {args.max_restarts} reached', flush=True)
            return 1
        print(f'supervisor: provider/exit interruption; sleeping {args.sleep}s '
              f'before retry {restarts}', flush=True)
        print(_tail(log), flush=True)
        time.sleep(args.sleep)


if __name__ == '__main__':
    raise SystemExit(main())
