#!/usr/bin/env python3
"""Fork a prepared/analyzed experiment for a new code/config iteration.

The new timestamped experiment receives the parent's baselines and accepted
A1/A2 analyses, plus a parent_experiment link. Contract branches are not copied:
they are rebuilt under the new code. This is intended for prompt/agent changes
that do not invalidate the baseline or shared analysis.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))

from rtlbench.config import load_config
from rtlbench.workflow.experiment import (
    Experiment, code_identity, default_experiment_root, isoformat, sanitize_config,
    sha256_json, write_json,
)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--parent', type=Path, required=True)
    parser.add_argument('--experiment-root', type=Path, default=Path('data'))
    parser.add_argument('--experiment', type=Path)
    parser.add_argument('--config', type=Path, required=True)
    args = parser.parse_args()
    parent = Experiment.open(args.parent)
    parent_run = parent.load()
    config = load_config(args.config)
    selection = parent_run.get('selection', [])
    target = args.experiment or default_experiment_root(args.experiment_root)
    experiment = Experiment.create(target, config, selection,
                                   parent_experiment=parent.root.name)
    shutil.copytree(parent.root / 'baselines', experiment.root / 'baselines', dirs_exist_ok=True)
    if (parent.root / 'logs/tools').is_dir():
        shutil.copytree(parent.root / 'logs/tools', experiment.root / 'logs/tools', dirs_exist_ok=True)
    samples = []
    index_rows = []
    for item in parent_run.get('samples', []):
        record = dict(item)
        bid = record['baseline_id']
        analysis = parent.root / 'runs' / bid / 'analysis'
        failed = parent.root / 'logs/failed' / bid / 'analysis'
        if analysis.joinpath('case.json').is_file():
            try:
                parent_case = json.loads(analysis.joinpath('case.json').read_text())
            except (OSError, ValueError):
                continue
            if parent_case.get('status') not in {'analysis_complete', 'complete', 'passed'}:
                # Do not fork an analysis that is still running in the parent.
                continue
            shutil.copytree(analysis, experiment.root / 'runs' / bid / 'analysis')
            index_rows.append({
                'source': record['source'], 'ip': record['top_module'],
                'configuration': record.get('configuration', 'default'),
                'contract_id': '', 'cwe_id': '', 'status': 'prepared',
                'failure_stage': '', 'failure_reason': '',
                'trajectory_path': f'baselines/{bid}', 'benchmark_path': '',
                'replay_status': 'not_run', 'review_status': 'unreviewed',
                'baseline_id': bid, 'sample_id': record['sample_id']})
        elif failed.joinpath('case.json').is_file():
            shutil.copytree(failed, experiment.root / 'logs/failed' / bid / 'analysis')
            index_rows.append({
                'source': record['source'], 'ip': record['top_module'],
                'configuration': record.get('configuration', 'default'),
                'contract_id': '', 'cwe_id': '', 'status': 'skipped',
                'failure_stage': 'A2', 'failure_reason': 'inherited no-contract analysis',
                'trajectory_path': f'logs/failed/{bid}/analysis', 'benchmark_path': '',
                'replay_status': 'not_run', 'review_status': 'unreviewed',
                'baseline_id': bid, 'sample_id': record['sample_id']})
        else:
            continue
        record.pop('analysis_contracts', None)
        record['status'] = 'passed'
        samples.append(record)
    run = experiment.load()
    run['samples'] = samples
    run['status'] = 'analysis_complete'
    run['stage'] = 'analysis'
    run['analysis_completed_at'] = isoformat()
    run['analysis_reused_from'] = str(parent.root)
    run['config'] = sanitize_config(config)
    run['code'] = code_identity()
    run['request_signature'] = sha256_json({'config': run['config'], 'selection': selection,
                                            'code': run['code']['source_sha256']})
    experiment.save(run)
    experiment.write_index(index_rows)
    experiment.log(f'forked from {parent.root.name}; analyses reused')
    print(experiment.root)


if __name__ == '__main__':
    main()
