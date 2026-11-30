#!/usr/bin/env python3
"""Refresh persisted case signatures after a resume-safety code fix.

This is intentionally narrow: it recomputes the AgentController signature for
existing analysis and contract-branch cases using the same configuration,
timeout, baseline and contract seed. Role outputs, packages, execution evidence
and budgets are not modified. Use only when the code change does not alter the
A1-A5 semantics (for example, branch-reuse/resume bookkeeping).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))

from rtlbench.config import load_config
from rtlbench.utils.build import normalize_build
from rtlbench.workflow.experiment import Experiment, isoformat, write_json
from rtlbench.workflow.multi_agent import AgentController, _seed_for


def _update(case_dir: Path, controller: AgentController, reason: str) -> bool:
    path = case_dir / 'case.json'
    state = json.loads(path.read_text())
    old = state.get('signature')
    if old == controller.signature:
        return False
    state['signature'] = controller.signature
    state.setdefault('signature_updates', []).append({
        'at': isoformat(), 'old': old, 'new': controller.signature, 'reason': reason})
    write_json(path, state)
    return True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--experiment', type=Path, required=True)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--timeout', type=int, default=240)
    args = parser.parse_args()
    experiment = Experiment.open(args.experiment)
    run = experiment.load()
    config = load_config(args.config)
    updated = 0
    for item in run.get('samples', []):
        if item.get('status') != 'passed':
            continue
        baseline = experiment.root / item['baseline_path']
        build = normalize_build(json.loads((baseline / 'build.json').read_text()))
        analysis_dir = experiment.root / 'runs' / item['baseline_id'] / 'analysis'
        analysis_case = analysis_dir / 'case.json'
        if not analysis_case.is_file():
            continue
        analysis_state = json.loads(analysis_case.read_text())
        if analysis_state.get('status') in ('running', 'analysis_complete'):
            controller = AgentController(config, baseline, analysis_dir,
                                         timeout=args.timeout, stop_after='A2')
            updated += _update(analysis_dir, controller, 'resume-safe code fix')
        # Branch signatures depend on the accepted shared analysis and contract.
        try:
            analysis_ref = analysis_state['outputs']['A1']
            assessment_ref = analysis_state['outputs']['A2']
            analysis = json.loads((analysis_dir / analysis_ref['file']).read_text())
            assessment = json.loads((analysis_dir / assessment_ref['file']).read_text())
        except (KeyError, OSError, ValueError):
            continue
        for branch in sorted((experiment.root / 'runs' / item['baseline_id']).glob('samples_*')):
            case_path = branch / 'case.json'
            if not case_path.is_file():
                continue
            state = json.loads(case_path.read_text())
            if state.get('status') != 'running':
                continue
            try:
                contract = json.loads((branch / 'roles/A2_shared/result.json').read_text())['contract']
            except (OSError, KeyError, ValueError):
                continue
            seed = _seed_for(analysis_dir, analysis, assessment, contract, baseline, build)
            controller = AgentController(config, baseline, branch, timeout=args.timeout,
                                         contract_seed=seed)
            updated += _update(branch, controller, 'resume-safe code fix')
    print(f'updated {updated} case signature(s)')


if __name__ == '__main__':
    main()
