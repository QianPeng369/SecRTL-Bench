#!/usr/bin/env python3
"""Detached watchdog: restart the experiment supervisor after session teardown.

It never starts a second instance while a supervisor or CLI is alive.  It does
not touch evidence or semantic state; it only restarts the same supervisor.
"""
from __future__ import annotations

import argparse
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def running(pattern: str) -> bool:
    result = subprocess.run(['pgrep', '-af', pattern], capture_output=True, text=True)
    for line in result.stdout.splitlines():
        if 'pgrep' in line or 'supervisor_watchdog.py' in line:
            continue
        return True
    return False


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--config', default='configs/full_corpus.yaml')
    parser.add_argument('--experiment', required=True)
    parser.add_argument('--jobs', type=int, default=5)
    parser.add_argument('--timeout', type=int, default=120)
    parser.add_argument('--sleep', type=int, default=60)
    parser.add_argument('--interval', type=int, default=60)
    args = parser.parse_args()
    experiment = Path(args.experiment).resolve()
    log = experiment / 'logs' / 'supervisor.log'
    while True:
        # Only this experiment's supervisor/CLI counts.  Concurrent experiments
        # use different configs, so a global supervisor check would let one
        # experiment's process mask another experiment's crash.
        if not running('supervise_experiment.py --config ' + args.config) and not running(
                'rtlbench.cli --config ' + args.config):
            log.parent.mkdir(parents=True, exist_ok=True)
            with log.open('a') as handle:
                handle.write(f"\n===== {datetime.now().astimezone().isoformat()} "
                             f"watchdog restart =====" + '\n')
                handle.flush()
                subprocess.Popen(
                    [sys.executable, str(ROOT / 'scripts' / 'supervise_experiment.py'),
                     '--config', args.config, '--experiment', str(experiment),
                     '--jobs', str(args.jobs), '--timeout', str(args.timeout),
                     '--sleep', str(args.sleep)],
                    cwd=ROOT, stdout=handle, stderr=subprocess.STDOUT,
                    stdin=subprocess.DEVNULL, start_new_session=True, close_fds=True)
        time.sleep(args.interval)


if __name__ == '__main__':
    raise SystemExit(main())
