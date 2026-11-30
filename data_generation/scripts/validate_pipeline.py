#!/usr/bin/env python3
"""Prepare and run one timestamped experiment on selected real IPs.

The experiment directory owns baselines/, runs/, benchmarks/ and logs/.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))

from rtlbench.config import load_config
from rtlbench.workflow.experiment import Experiment, default_experiment_root, isoformat
from rtlbench.workflow.intake import prepare_pilot
from rtlbench.workflow.multi_agent import run_agents, write_json


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--experiment', type=Path,
                        help='existing or explicit experiment directory')
    parser.add_argument('--experiment-root', type=Path, default=Path('data'),
                        help='base directory for a new Beijing-time experiment')
    parser.add_argument('--selection', type=Path, required=True,
                        help='selection YAML or JSON')
    parser.add_argument('--config', type=Path)
    parser.add_argument('--jobs', type=int, default=2)
    parser.add_argument('--timeout', type=int, default=180)
    parser.add_argument('--parent-experiment')
    parser.add_argument('--resume', action='store_true')
    parser.add_argument('--no-deliver', action='store_true')
    args = parser.parse_args()
    config = load_config(args.config)
    if args.experiment is not None:
        target = args.experiment
    elif args.resume:
        raise ValueError('--resume requires --experiment')
    else:
        target = default_experiment_root(args.experiment_root)
    target = target.resolve()
    selection = args.selection
    if selection.suffix.lower() == '.json':
        requested = json.loads(selection.read_text())
        if not isinstance(requested, list):
            raise ValueError('JSON selection must contain a list')
        # Reuse the YAML path by writing a temporary selection beside the target.
        import yaml
        target.parent.mkdir(parents=True, exist_ok=True)
        selection = target.parent / (target.name + '.selection.yaml')
        selection.write_text(yaml.safe_dump({'samples': requested, 'min_multi_file_samples': 0,
                                             'max_single_file_samples': len(requested)}))
    prepared = prepare_pilot(config, target, selection=selection, resume=args.resume,
                             timeout=args.timeout, parent_experiment=args.parent_experiment,
                             progress=lambda item: print(
                                 f"[{item['source']}/{item['top_module']}] "
                                 f"{item.get('backend', 'intake')} {item['status']}", flush=True))
    if prepared['status'] != 'passed':
        write_json(target / 'summary.json', {'status': prepared['status'],
                                             'stage': 'prepare',
                                             'ended_at': isoformat()})
        print(json.dumps({'status': prepared['status'], 'stage': 'prepare'}, indent=2))
        return 1
    result = run_agents(config, target, experiment=target, resume=args.resume,
                        jobs=args.jobs, timeout=args.timeout,
                        deliver=not args.no_deliver,
                        progress=lambda message: print(message, flush=True))
    summary = {
        'experiment': str(target),
        'status': result.get('status'),
        'counts': result.get('counts', {}),
        'delivery': result.get('delivery', {}),
        'ended_at': result.get('ended_at'),
    }
    write_json(target / 'summary.json', summary)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
