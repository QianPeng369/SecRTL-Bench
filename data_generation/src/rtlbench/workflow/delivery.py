"""Deliver successful trajectories into benchmarks/ and replay them.

Only branches recorded as ``cvr_candidate`` in ``run.json`` are delivered.  The
trajectory itself stays in ``runs/`` with every earlier attempt; the benchmark
package is a separate, content-addressed copy for grading.
"""
from __future__ import annotations

import json
from pathlib import Path

from rtlbench.export.benchmark import export_benchmark_sample, validate_sample
from rtlbench.export.evaluator import self_check_sample
from rtlbench.workflow.experiment import Experiment, isoformat, write_json


def _update(exp: Experiment, branch: dict, **fields) -> dict:
    state = exp.load()
    branches = state.get('branches', [])
    for number, item in enumerate(branches):
        if (item.get('baseline_id'), item.get('contract_id'), item.get('sample_id')) == (
                branch.get('baseline_id'), branch.get('contract_id'), branch.get('sample_id')):
            branches[number] = {**item, **fields}
            break
    state['branches'] = branches
    exp.save(state)
    row = {**branch, **fields,
           'source': branch.get('source', ''), 'ip': branch.get('ip', ''),
           'configuration': branch.get('configuration', 'default')}
    exp.upsert_index(row)
    return row


def deliver_results(config: dict, experiment: Experiment, *, timeout: int = 120, progress=None) -> dict:
    exp = Experiment.open(experiment)
    state = exp.load()
    tools = Path(config['paths']['tools']).resolve()
    delivered = []
    for branch in list(state.get('branches', [])):
        if branch.get('status') != 'cvr_candidate':
            continue
        trajectory = branch.get('trajectory_path', '')
        if not trajectory.startswith('runs/'):
            continue
        case_dir = exp.root / trajectory
        if not (case_dir / 'case.json').is_file():
            _update(exp, branch, replay_status='missing_trajectory',
                    failure_reason='Recorded trajectory is absent')
            continue
        baseline_id, name = branch['baseline_id'], Path(trajectory).name
        sample = exp.root / 'benchmarks' / baseline_id / name
        try:
            if sample.is_dir():
                validate_sample(sample)
            else:
                sample = export_benchmark_sample(case_dir, exp.root / 'benchmarks' / baseline_id,
                                                name, include_private=True, batch_root=exp.root)
            replay_dir = exp.root / 'logs' / 'replays' / baseline_id / name
            result_path = replay_dir / 'result.json'
            if result_path.is_file():
                replay = json.loads(result_path.read_text())
            else:
                replay = self_check_sample(sample, replay_dir, tools=tools, timeout=timeout)
            replay_status = 'passed' if replay.get('passed') else 'failed'
            row = _update(exp, branch, benchmark_path=exp.relative(sample),
                          replay_status=replay_status, replay_result=exp.relative(result_path),
                          review_status='unreviewed')
            delivered.append(row)
            if progress:
                progress(f"[{branch['baseline_id']}] delivered {name}: replay={replay_status}")
        except (OSError, ValueError, RuntimeError, KeyError) as exc:
            _update(exp, branch, replay_status='delivery_failed', failure_reason=str(exc)[:1000])
            if progress:
                progress(f"[{branch['baseline_id']}] delivery failed for {name}: {str(exc)[:160]}")
    state = exp.load()
    state['delivery'] = {
        'completed_at': isoformat(),
        'delivered': len(delivered),
        'replayed': sum(item.get('replay_status') == 'passed' for item in delivered),
        'benchmark_admitted': 0,
    }
    exp.save(state)
    write_json(exp.root / 'logs' / 'delivery.json', state['delivery'])
    return state['delivery']
