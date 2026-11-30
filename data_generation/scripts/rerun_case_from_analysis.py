#!/usr/bin/env python3
"""Re-evaluate accepted analysis in a new case, preserving the old failed run."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))

from rtlbench.config import load_config
from rtlbench.dataset.corpus import sha256
from rtlbench.export.benchmark import export_benchmark_sample, export_public_task
from rtlbench.export.evaluator import self_check_sample
from rtlbench.verification.package import verify_package
from rtlbench.workflow.analysis_seed import load_analysis_seed
from rtlbench.workflow.multi_agent import AgentController, write_json
from rtlbench.workflow.repair_context import role_feedback


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--case-dir', type=Path, required=True)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--diagnostic', type=Path)
    parser.add_argument('--timeout', type=int, default=180)
    args = parser.parse_args()
    source = args.case_dir.resolve()
    state = json.loads((source / 'case.json').read_text())
    baseline = Path(state['baseline']['root'])
    seed = load_analysis_seed(source, baseline)
    history = list(state['history'])
    pending = state.get('pending_failure')
    if pending and pending['stage'] == 'A3' and not any(
            item['stage'] == 'A3' and item['attempt'] == pending['attempt'] for item in history):
        history.append({'stage': 'A3', 'attempt': pending['attempt'],
                        'diagnostic': dict(pending['diagnostic'],
                                           controller_rejections=pending.get('arbiter_errors', []))})
    feedback = role_feedback(history, 'A3', state['feedback'].get('A3'), source) or {}
    feedback['prior_run_history'] = feedback.pop('attempt_history', [])
    feedback['prior_run_case'] = str(source)
    if 'previous_executable_draft' in feedback:
        feedback['previous_executable_draft']['source_case'] = str(source)
    if args.diagnostic:
        diagnostic = args.diagnostic.resolve()
        report = json.loads(diagnostic.read_text())['report']
        verify_package(diagnostic.parent / 'package', report['package_revision'])
        contract = json.loads((diagnostic.parent / 'package/contract.json').read_text())
        if contract != seed['assessment']['contract'] or report['input_hashes'] != seed['input_hashes']:
            raise ValueError('Diagnostic does not match the bound contract and baseline')
        stdout = Path(report['simulation']['stdout'])
        feedback.setdefault('diagnostic', {})['additional_measured_evidence'] = {
            'file': str(diagnostic), 'sha256': sha256(diagnostic),
            'stdout_sha256': sha256(stdout), 'result': report['result'],
            'observations': [line for line in stdout.read_text().splitlines()
                             if line.startswith('MONITOR_DIAG ')],
            'scope': 'Separate diagnostic revision of the old failing package; does not establish a passing C.'}
    seed['initial_feedback'] = feedback
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    write_json(output / 'analysis_seed.json', seed)
    write_json(output / 'pipeline_sources.json', {str(p.relative_to(ROOT)): sha256(p)
                                                 for p in (ROOT / 'src').rglob('*.py')})
    config = load_config(args.config)
    controller = AgentController(config, baseline, output / 'case', timeout=args.timeout,
                                 contract_seed=seed, progress=lambda text: print(text, flush=True))
    result = controller.execute()
    summary = {'status': result['status'], 'result': result.get('result'),
               'failure_reason': result.get('failure_reason'), 'analysis_reused_from': str(source),
               'failure_category': result.get('failure_category'),
               'benchmark_admitted': False, 'replay_passed': False}
    if result.get('result') == 'cvr_candidate':
        sample = export_benchmark_sample(output / 'case', output / 'samples', 'candidate_000001', include_private=True)
        export_public_task(sample, output / 'public', 1)
        export_public_task(sample, output / 'public', 2, variant='C')
        checks = self_check_sample(sample, output / 'replay', tools=Path(config['paths']['tools']), timeout=args.timeout)
        summary.update(sample=str(sample), replay_passed=checks['passed'])
    write_json(output / 'summary.json', summary)
    print(json.dumps(summary, ensure_ascii=False, indent=2), flush=True)


if __name__ == '__main__':
    main()
