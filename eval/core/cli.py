"""Convenient entry points for preparation, execution and offline grading."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys

from .common import LEVELS, read_json
from .configuration import load_config, resolve_path
from .data import discover
from .runner import run, evaluate_saved, retry_saved
from .artifacts import organize_saved
from .requirements import prepare_requirements
from ..evaluation.summary import summarize


def build_parser():
    parser = argparse.ArgumentParser(description='Direct-LLM RTL downstream evaluation')
    sub = parser.add_subparsers(dest='command', required=True)
    execute = sub.add_parser('run', help='Create or automatically continue tasks, optionally followed by evaluation')
    execute.add_argument('--task', choices=[*LEVELS, 'all'], required=True)
    execute.add_argument('--level', action='append', help='Level(s), e.g. E0,E1; all selects every supported level')
    execute.add_argument('--config', type=Path)
    execute.add_argument('--dataset', type=Path)
    execute.add_argument('--output', type=Path, help='Output directory; compatible existing runs continue automatically')
    execute.add_argument('--sample', action='append', help='sample_id or baseline_id/branch directory')
    execute.add_argument('--limit', type=int)
    execute.add_argument('--mode', choices=['run', 'generate', 'prepare'], default='run')
    execute.add_argument('--dry-run', action='store_true', help='Alias for --mode prepare; no API/EDA')
    execute.add_argument('--retry-failed', action='store_true', help='Also retry failed tasks in an existing output directory')
    batch = sub.add_parser('batch', help='Run independent model/task configurations concurrently')
    batch.add_argument('--config', type=Path, required=True, help='YAML containing independent runs')
    batch.add_argument('--workers', type=int, help='Maximum concurrent runs (overrides max_parallel)')
    batch.add_argument('--dry-run', action='store_true', help='Prepare every run without API/EDA')
    batch.add_argument('--retry-failed', action='store_true', help='Also retry failed tasks; existing outputs continue automatically')
    requirements = sub.add_parser('prepare-requirements', help='Generate, review and save abstract public security requirements')
    requirements.add_argument('--config', type=Path)
    requirements.add_argument('--dataset', type=Path)
    requirements.add_argument('--output', type=Path, help='Private generation/review artifacts directory')
    requirements.add_argument('--sample', action='append')
    requirements.add_argument('--limit', type=int)
    requirements.add_argument('--dry-run', action='store_true', help='Prepare generation inputs without API calls or dataset writes')
    requirements.add_argument('--force', action='store_true', help='Regenerate even valid cached requirements')
    for command in (execute, requirements):
        command.add_argument('--model')
        command.add_argument('--base-url')
        command.add_argument('--api-key-env', help='Environment-variable name, not the secret itself')
        command.add_argument('--temperature', type=float)
        command.add_argument('--seed', type=int)
        tokens = command.add_mutually_exclusive_group()
        tokens.add_argument('--max-tokens', type=int)
        tokens.add_argument('--max-completion-tokens', type=int)
        command.add_argument('--stream', action=argparse.BooleanOptionalAction, default=None)
        command.add_argument('--reasoning-effort', choices=['low', 'medium', 'high', 'xhigh', 'max'])
    execute.add_argument('--tools', type=Path)
    execute.add_argument('--timeout', type=int, help='EDA timeout in seconds')
    execute.add_argument('--max-context-chars', type=int)
    retry = sub.add_parser('retry', help='Retry failures, optionally continue unfinished tasks, and refresh the full-run summary')
    retry.add_argument('--run-dir', type=Path, required=True)
    retry.add_argument('--output', type=Path, help='Optional: use a different directory for a separate retry run')
    retry.add_argument('--api-key-env', help='Credential environment variable for this retry')
    retry.add_argument('--error', action='append', dest='error_filters', metavar='CODE',
                       help='Retry only failures with this exact saved error; repeat to select several errors')
    retry.add_argument('--level', action='append',
                       help='Continue only these saved levels, e.g. R0 or D0,D1; may be repeated')
    retry.add_argument('--include-pending', action='store_true',
                       help='Also continue unfinished jobs; keep evaluated results unchanged')
    retry.add_argument('--stream', action=argparse.BooleanOptionalAction, default=None,
                       help='Override streaming; otherwise use the current common default')
    retry.add_argument('--reasoning-effort', choices=['saved', 'low', 'medium', 'high', 'xhigh', 'max'],
                       help='Use the current common effort by default; saved preserves the original effort')
    for command in (execute, retry, requirements):
        command.add_argument('--max-transport-attempts', type=int,
                             help='Maximum HTTP attempts per stage, including the first (default 5)')
        command.add_argument('--api-timeout', type=float, help='Socket timeout per API attempt, seconds')
        command.add_argument('--request-deadline', type=float, help='Response deadline per API attempt, seconds')
    organize = sub.add_parser('organize', help='Give saved job folders readable IP/sample/task names; no API')
    organize.add_argument('--run-dir', type=Path, required=True)
    offline = sub.add_parser('evaluate', help='Grade external JSON answers or a saved run; never calls an LLM')
    inputs = offline.add_mutually_exclusive_group(required=True)
    inputs.add_argument('--run-dir', type=Path, help='Existing framework evaluation directory')
    inputs.add_argument('--submission', type=Path, help='External single-answer or batch JSON file')
    offline.add_argument('--output', type=Path, help='External evaluation output directory; existing compatible runs continue')
    offline.add_argument('--config', type=Path, help='External grading configuration (no API credentials needed)')
    offline.add_argument('--dataset', type=Path, help='Dataset root used to resolve external sample IDs')
    offline.add_argument('--sample', help='Sample ID, IP/sample selector or path for a single external answer')
    offline.add_argument('--task', choices=list(LEVELS), help='External task; inferred from --level if omitted')
    offline.add_argument('--level', choices=[level for levels in LEVELS.values() for level in levels],
                         help='External input level, e.g. R0 or E0')
    offline.add_argument('--method', help='External method name; also used for the default output directory')
    offline.add_argument('--tools', type=Path, help='EDA tool directory for external grading')
    offline.add_argument('--timeout', type=int, help='External EDA timeout in seconds')
    offline.add_argument('--retry-failed', action='store_true', help='Retry failed external evaluations')
    offline.add_argument('--force', action='store_true', help='Write a fresh EDA evidence directory')
    summary = sub.add_parser('summarize', help='Rebuild per-condition metrics; no API/EDA')
    summary.add_argument('--run-dir', type=Path, required=True)
    listing = sub.add_parser('list', help='List delivered candidates and valid task levels')
    listing.add_argument('--dataset', type=Path)
    listing.add_argument('--config', type=Path)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == 'evaluate' and args.submission is not None:
            from .external import evaluate_external
            config = load_config(args.config, environment_overrides=False)
            if args.dataset:
                config['dataset'] = str(resolve_path(args.dataset))
            if args.tools:
                config['evaluation']['tools'] = str(resolve_path(args.tools))
            if args.timeout is not None:
                if args.timeout < 1:
                    raise ValueError('timeout must be positive')
                config['evaluation']['timeout_seconds'] = args.timeout
            output, result = evaluate_external(args.submission, config, output=args.output,
                sample=args.sample, task=args.task, level=args.level, method=args.method,
                force=args.force, retry_failed=args.retry_failed)
            print('Evaluation directory:', output)
            print('Summary:', output / 'summary.json')
            print('Index:', output / 'index.csv')
            return 2 if any(g['excluded_failed'] for g in result['groups'].values()) else 0
        if args.command == 'batch':
            from .batch import run_batch
            return run_batch(args.config, workers=args.workers, dry_run=args.dry_run,
                             retry_failed=args.retry_failed)
        if args.command in {'evaluate', 'summarize', 'organize'}:
            if args.command == 'evaluate' and any(getattr(args, key) is not None for key in
                    ('output', 'config', 'dataset', 'sample', 'task', 'level', 'method', 'tools', 'timeout')):
                raise ValueError('External input/configuration options require --submission; --run-dir uses saved inputs')
            directory = args.run_dir.resolve()
            result = (evaluate_saved(directory, force=args.force, retry_failed=args.retry_failed) if args.command == 'evaluate'
                      else organize_saved(directory) if args.command == 'organize' else summarize(directory))
            print(json.dumps(result, ensure_ascii=False, indent=2))
            if args.command == 'evaluate' and read_json(directory / 'run.json').get('source') == 'external':
                return 2 if any(g['excluded_failed'] for g in result['groups'].values()) else 0
            return 0
        if args.command == 'retry':
            manifest = read_json(args.run_dir / 'run.json')
            if manifest.get('source') == 'external':
                raise ValueError('External runs use evaluate --run-dir ... --retry-failed; no model requests are made')
            config = load_config()
            current_defaults = dict(config['llm'])
            default_attempts = config['llm']['max_transport_attempts']
            for key in ('dataset', 'output_root', 'knowledge', 'evaluation'):
                config[key] = manifest['config'][key]
            config['llm'].update(manifest['config']['llm'])
            # Saved transport settings must not restore an obsolete nonstreaming
            # policy. Preserve model/API/sampling, while using current defaults.
            for key in ('stream', 'timeout_seconds', 'request_deadline_seconds'):
                config['llm'][key] = current_defaults[key]
            if args.reasoning_effort == 'saved':
                config['llm']['reasoning_effort'] = manifest['config']['llm'].get('reasoning_effort')
            else:
                config['llm']['reasoning_effort'] = (args.reasoning_effort
                    or current_defaults.get('reasoning_effort'))
            # Retry uses the current retry budget, rather than an old run's budget.
            config['llm']['max_transport_attempts'] = (args.max_transport_attempts
                if args.max_transport_attempts is not None else default_attempts)
            if args.api_key_env:
                config['llm']['api_key_env'] = args.api_key_env
            if args.stream is not None:
                config['llm']['stream'] = args.stream
            for arg, key in [('api_timeout', 'timeout_seconds'),
                             ('request_deadline', 'request_deadline_seconds')]:
                if getattr(args, arg) is not None:
                    config['llm'][key] = getattr(args, arg)
            from eval.support.llm import resolve_api_key
            resolve_api_key(config)
            output = retry_saved(args.run_dir, config, output=args.output,
                                 include_pending=args.include_pending,
                                 error_filters=args.error_filters,
                                 levels=([level.strip() for item in args.level for level in item.split(',')]
                                         if args.level else None),
                                 allow_reasoning_override=True)
            print('Retry run directory:', output)
            if output == args.run_dir.resolve():
                print('Updated full-run summary:', output / 'summary.json')
                print('Updated index:', output / 'index.csv')
            else:
                print('Source run unchanged:', args.run_dir.resolve())
            return 0
        config = load_config(args.config)
        if args.dataset:
            config['dataset'] = str(resolve_path(args.dataset))
        if args.command == 'list':
            print(json.dumps({'levels': LEVELS, 'samples': [
                {'selector': p.parent.name + '/' + p.name} for p in discover(config['dataset'])
            ]}, ensure_ascii=False, indent=2))
            return 0
        for key in ('model', 'base_url', 'api_key_env', 'temperature', 'seed',
                    'max_tokens', 'max_completion_tokens', 'stream', 'reasoning_effort'):
            value = getattr(args, key)
            if value is not None:
                config['llm'][key] = value
        for arg, key in [('max_transport_attempts', 'max_transport_attempts'),
                         ('api_timeout', 'timeout_seconds'), ('request_deadline', 'request_deadline_seconds')]:
            if getattr(args, arg) is not None:
                config['llm'][key] = getattr(args, arg)
        if args.command == 'prepare-requirements':
            if not args.dry_run:
                from eval.support.llm import resolve_api_key
                if not config['llm'].get('model') or config['llm']['model'] == 'YOUR_MODEL_NAME':
                    raise ValueError('Set --model or configure llm.model before requirement generation')
                resolve_api_key(config)
            output = prepare_requirements(config, output=args.output, selectors=args.sample,
                                          limit=args.limit, dry_run=args.dry_run, force=args.force)
            print('Requirement report:', output / 'report.json')
            return 2 if read_json(output / 'report.json')['status'] == 'failed' else 0
        if args.tools:
            config['evaluation']['tools'] = str(resolve_path(args.tools))
        for arg, key in [('timeout', 'timeout_seconds'), ('max_context_chars', 'max_context_chars')]:
            value = getattr(args, arg)
            if value is not None:
                if value < 1:
                    raise ValueError(arg + ' must be positive')
                config['evaluation'][key] = value
        mode = 'prepare' if args.dry_run else args.mode
        if mode != 'prepare':
            from eval.support.llm import resolve_api_key
            if not config['llm'].get('model') or config['llm']['model'] == 'YOUR_MODEL_NAME':
                raise ValueError('Set --model or configure llm.model before an API run')
            resolve_api_key(config)
        tasks = list(LEVELS) if args.task == 'all' else [args.task]
        levels = [item for value in args.level for item in value.split(',')] if args.level else None
        output = run(config, tasks, levels, output=args.output, selectors=args.sample,
                     limit=args.limit, mode=mode, retry_failed=args.retry_failed)
        print('Run directory:', output)
        print('Summary:', output / 'summary.json')
        return 0
    except (ValueError, FileExistsError, FileNotFoundError, RuntimeError) as exc:
        # Configuration errors contain no provider body or credential values.
        print(f'Error: {exc}', file=sys.stderr)
        return 2


def task_main(task):
    return main(['run', '--task', task, *sys.argv[1:]])


if __name__ == '__main__':
    raise SystemExit(main())
