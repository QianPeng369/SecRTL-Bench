"""Durable sequential experiment runner with generation/evaluation separation."""
from __future__ import annotations

import importlib
from pathlib import Path
from uuid import uuid4

from .common import Calls, LEVELS, ROOT, StageError, digest, now, read_json, write_json
from .artifacts import component, job_directory, readable_job_path
from .configuration import public_config, validate_endpoint, validate_retries
from .data import Sample, Catalog, discover
from .prompts import messages
from .lifecycle import directory_lock, locked_directory, mark_interrupted, uninitialized_output
from ..evaluation.scoring import score
from ..evaluation.summary import summarize
from ..evaluation.evidence import cleanup_job_cache


def code_signature():
    files = (list((ROOT / 'eval').glob('*.py'))
             + [p for group in ('core', 'tasks', 'evaluation', 'support')
                for p in (ROOT / 'eval' / group).glob('*.py')])
    return digest({str(p.relative_to(ROOT)): p.read_text() for p in files})


def choose_samples(dataset, selectors=None, limit=None):
    paths = discover(dataset)
    if selectors:
        chosen = set()
        for selector in selectors:
            selector_path = str(Path(selector).expanduser().resolve())
            matches = [p for p in paths if selector in {
                str(p), p.parent.name + '/' + p.name,
                read_json(p / 'manifest.json')['sample_id']} or selector_path == str(p)]
            if not matches:
                raise ValueError('Unknown sample selector: ' + selector)
            chosen.update(matches)
        paths = [p for p in paths if p in chosen]
    if limit is not None:
        if limit < 1:
            raise ValueError('limit must be positive')
        paths = paths[:limit]
    return paths


def make_jobs(paths, tasks, levels=None):
    jobs = []
    for task in tasks:
        if task not in LEVELS:
            raise ValueError('Invalid task: ' + str(task))
        selected = list(LEVELS[task]) if not levels or levels == ['all'] else levels
        if any(level not in LEVELS[task] for level in selected):
            raise ValueError('Invalid levels for ' + task)
        if len(set(selected)) != len(selected):
            raise ValueError('Duplicate levels')
        for level in selected:
            for path in paths:
                identity = {'task': task, 'level': level, 'sample': str(path)}
                job = {**identity, 'job_id': digest(identity)[:20],
                       'baseline_id': path.parent.name}
                job['output_dir'] = readable_job_path(job)
                jobs.append(job)
    return jobs


def _validate_jobs(jobs):
    """Reject unsupported saved protocols before executing or rewriting a run."""
    for job in jobs:
        if job.get('level') not in LEVELS.get(job.get('task'), ()):
            raise ValueError(f"Unsupported task/level: {job.get('task')}/{job.get('level')}")


def _report_progress(message, progress):
    print(message, flush=True)
    if progress is not None:
        progress(message)


def _check_saved_config(original, config, allow_reasoning_override=False):
    generation_overrides = {}
    for key in ('dataset', 'evaluation'):
        if config[key] != original[key]:
            raise ValueError('Existing output configuration changed: ' + key)
    old_knowledge, new_knowledge = original['knowledge'], config['knowledge']
    if old_knowledge != new_knowledge:
        unchanged = lambda settings: {k: v for k, v in settings.items() if k not in {'mode', 'top_k'}}
        if (new_knowledge.get('mode') != 'full'
                or unchanged(old_knowledge) != unchanged(new_knowledge)):
            raise ValueError('Existing output configuration changed: knowledge')
    for key in ('model', 'base_url', 'temperature', 'top_p', 'max_tokens',
                'max_completion_tokens', 'seed', 'reasoning_effort', 'thinking_budget'):
        if config['llm'].get(key) != original['llm'].get(key):
            if key == 'reasoning_effort' and allow_reasoning_override:
                generation_overrides[key] = {'original': original['llm'].get(key),
                                             'retry': config['llm'].get(key)}
                continue
            raise ValueError('Existing output configuration changed: llm.' + key)
    return generation_overrides


def validate_existing_run(config, jobs, directory, *, allow_reasoning_override=False):
    saved = read_json(Path(directory) / 'run.json')
    _validate_jobs(saved['jobs'])
    if saved['jobs'] != jobs:
        raise ValueError('Existing output task selection changed: use the same tasks, levels and samples or a new output directory')
    return _check_saved_config(saved['config'], config, allow_reasoning_override)


def run(config, tasks, levels=None, output=None, selectors=None, limit=None,
        mode='run', retry_failed=False, client=None, repair_evaluator=None,
        selected_job_ids=None, provenance=None, progress=None):
    if mode not in {'run', 'generate', 'prepare'}:
        raise ValueError('Unknown execution mode')
    validate_endpoint(config['llm']['base_url'])
    validate_retries(config['llm'])
    paths = choose_samples(config['dataset'], selectors, limit)
    jobs = make_jobs(paths, tasks, ['all'] if selected_job_ids is not None and not levels else levels)
    if selected_job_ids is not None:
        jobs = [job for job in jobs if job['job_id'] in selected_job_ids]
        if {job['job_id'] for job in jobs} != set(selected_job_ids):
            raise ValueError('Retry job selection no longer matches dataset')
    if not jobs:
        raise ValueError('No jobs selected')
    from .requirements import preflight_requirements
    preflight_requirements(paths, {job['level'] for job in jobs})
    safe_config = public_config(config)
    catalog_needed = any(j['level'] in {'D1', 'L2', 'R0', 'E1'} for j in jobs)
    catalog = Catalog.from_config(config['knowledge']) if catalog_needed else None
    signature = digest({'config': safe_config, 'jobs': jobs, 'code': code_signature(),
                        'catalog': Path(config['knowledge']['path']).read_text() if catalog_needed else None})
    if output is None:
        label = (tasks[0] + '_' + '_'.join(dict.fromkeys(j['level'] for j in jobs))
                 if len(tasks) == 1 else 'all_tasks')
        output = Path(config['output_root']) / '__'.join(
            (component(label, 60), component(config['llm']['model'], 60)))
    output = Path(output).resolve()
    # Never put prompts/results into a delivered dataset or overwrite it.
    dataset = Path(config['dataset']).resolve()
    if output == dataset or output.is_relative_to(dataset) or dataset.is_relative_to(output):
        raise ValueError('Output and dataset roots must be separate')
    with directory_lock(output):
        if (output / 'run.json').is_file():
            if read_json(output / 'run.json').get('source') == 'external':
                raise ValueError('External answers must be continued with evaluate, not run')
            validate_existing_run(config, jobs, output, allow_reasoning_override=retry_failed)
            return retry_saved(output, config, client=client,
                               repair_evaluator=repair_evaluator, include_pending=True,
                               retry_failures=retry_failed, mode=mode,
                               allow_reasoning_override=retry_failed, progress=progress)
        if output.exists() and not uninitialized_output(output):
            raise ValueError('Existing output has no valid run.json; use an empty or new output directory')
        output.mkdir(parents=True, exist_ok=True)
        manifest = {'protocol': 'rtlbench-eval-v1', 'created_at': now(),
                    'signature': signature, 'config': safe_config, 'jobs': jobs}
        if provenance:
            manifest['provenance'] = provenance
        manifest.update(status='running', mode=mode, updated_at=now())
        write_json(output / 'run.json', manifest)
        try:
            return _execute_jobs(config, output, manifest, jobs, mode=mode, resume=False,
                                 retry_failed=retry_failed, client=client,
                                 repair_evaluator=repair_evaluator, catalog=catalog, progress=progress)
        except BaseException:
            mark_interrupted(output, manifest)
            raise


def _execute_jobs(config, output, manifest, jobs, *, mode='run', resume=False,
                  retry_failed=False, client=None, repair_evaluator=None, catalog=None,
                  progress=None):
    """Execute a subset while retaining the full manifest for metric aggregation."""
    _validate_jobs(jobs)
    if catalog is None and any(job['level'] in {'D1', 'L2', 'R0', 'E1'} for job in jobs):
        catalog = Catalog.from_config(config['knowledge'])
    loaded = {}
    for index, job in enumerate(jobs, 1):
        directory = job_directory(output, job)
        record_path = directory / 'result.json'
        old = read_json(record_path) if record_path.exists() else {}
        label = (f"[{index}/{len(jobs)}] {job['baseline_id']}/{Path(job['sample']).name} "
                 f"{job['task']}/{job['level']}")
        if resume and ((old.get('evaluated') and old.get('status') != 'failed')
                       or old.get('status') == 'failed' and not retry_failed):
            # Revalidate bytes/labels even when not repeating an API call.
            if (directory / 'binding.json').is_file():
                sample = Sample.load(job['sample'])
                if read_json(directory / 'binding.json')['binding'] != sample.binding:
                    raise ValueError('Sample changed since the original run')
            _report_progress(f"{label}: skipped (status={old['status']})", progress)
            continue
        if resume and mode != 'prepare':
            # Rebuild unfinished E0/E1 submissions from validated stages. A new
            # attempt must never be scored using a stale previous submission.
            (directory / 'submission.json').unlink(missing_ok=True)
        record = {**job, 'status': 'running', 'evaluated': False, 'scores': {},
                  'cost': old.get('cost', {}), 'started_at': now()}
        write_json(record_path, record)
        _report_progress(f'{label}: running', progress)
        calls = Calls(config, directory, client, resume=resume)
        sample, ready = None, False
        try:
            if job['sample'] not in loaded:
                loaded[job['sample']] = Sample.load(job['sample'])
            sample = loaded[job['sample']]
            record['variant_group'] = digest({'sources': sample.sources, 'build': sample.build})
            context = sample.context(job['level'], catalog)
            if job['level'] in {'D1', 'E1'}:
                record['knowledge_mode'] = 'full'
            binding = {'binding': sample.binding, 'context_hash': digest(context)}
            if (directory / 'binding.json').exists() and read_json(directory / 'binding.json') != binding:
                raise ValueError('Sample/context changed since the original run')
            write_json(directory / 'binding.json', binding)
            write_json(directory / 'context.json', context)
            initial_stage = 'detection' if job['task'] == 'end_to_end' else job['task']
            initial_messages = messages(initial_stage, context)
            write_json(directory / 'initial_messages.json', initial_messages)
            size = sum(len(m['content']) for m in initial_messages)
            if size > config['evaluation']['max_context_chars']:
                raise ValueError('context_limit_exceeded: no input was truncated')
            ready = True
            if mode == 'prepare':
                record['status'] = 'prepared'
            else:
                module = importlib.import_module('.tasks.' + job['task'], package='eval')
                submission = module.execute(context, calls, directory)
                write_json(directory / 'submission.json', submission)
                record['status'] = 'generated'
        except Exception as exc:
            record.update(status='failed', error=type(exc).__name__,
                          error_stage=calls.current_stage or 'preparation')
            # Error detail is restricted to our own safe, non-provider exceptions.
            if isinstance(exc, ValueError) and 'context_limit_exceeded' in str(exc):
                record['error'] = 'context_limit_exceeded'
            elif isinstance(exc, StageError):
                record['error'] = str(exc)
        finally:
            if calls.records:
                record['cost'] = calls.cost()
        if mode == 'run' and ready:
            submission_path = directory / 'submission.json'
            partial = read_json(submission_path) if submission_path.is_file() else {}
            try:
                record['scores'] = score(job['task'], sample, partial, config,
                                         directory / 'evaluations' / uuid4().hex[:12],
                                         repair_evaluator=repair_evaluator)
                record['evaluated'] = True
                if record['status'] != 'failed':
                    record['status'] = 'evaluated'
            except Exception as exc:
                record.update(status='failed', error='evaluation_error:' + type(exc).__name__,
                              error_stage='evaluation')
        stages = ('detection', 'localization', 'repair') if job['task'] == 'end_to_end' else (job['task'],)
        record['stages'] = {stage: ('completed' if (directory / 'stages' / stage / 'validated.json').is_file()
                                   else 'failed' if (directory / 'stages' / stage / 'response.json').is_file()
                                   else 'not_reached') for stage in stages}
        record['ended_at'] = now()
        write_json(record_path, record)
        cleanup_job_cache(directory)
        summarize(output)
        detail = ''
        if record['status'] == 'failed':
            diagnostic = directory / 'stages' / record['error_stage'] / 'response.json'
            if not diagnostic.is_file():
                diagnostic = record_path
            detail = (f" (stage={record['error_stage']}, error={record['error']}, "
                      f"details={diagnostic.relative_to(output)})")
        _report_progress(f"{label}: {record['status']}{detail}", progress)
    manifest.update(status='completed', updated_at=now())
    write_json(output / 'run.json', manifest)
    summarize(output)
    return output


@locked_directory
def retry_saved(directory, config, output=None, client=None, repair_evaluator=None,
                *, include_pending=False, allow_reasoning_override=False, error_filters=None,
                levels=None, progress=None, retry_failures=True, mode='run'):
    """Continue compatible saved work, optionally retrying failed tasks."""
    if mode not in {'run', 'generate', 'prepare'}:
        raise ValueError('Unknown execution mode')
    directory = Path(directory).resolve()
    manifest = read_json(directory / 'run.json')
    if manifest.get('source') == 'external':
        raise ValueError('External answers must be retried with evaluate --retry-failed')
    error_filters = list(dict.fromkeys(error_filters or []))
    if any(not isinstance(code, str) or not code.strip() for code in error_filters):
        raise ValueError('Retry error filters must be nonempty error codes')
    _validate_jobs(manifest['jobs'])
    levels = list(dict.fromkeys(levels or []))
    saved_levels = {job['level'] for job in manifest['jobs']}
    if any(level not in saved_levels for level in levels):
        raise ValueError('Retry levels must be present in the saved run: ' + ', '.join(sorted(saved_levels)))
    validate_endpoint(config['llm']['base_url'])
    validate_retries(config['llm'])
    in_place = output is None or Path(output).resolve() == directory
    generation_overrides = {}
    if in_place:
        generation_overrides = _check_saved_config(manifest['config'], config, allow_reasoning_override)
    selected = []
    catalog = None
    loaded = {}
    for job in manifest['jobs']:
        if levels and job['level'] not in levels:
            continue
        dest = job_directory(directory, job)
        record = read_json(dest / 'result.json') if (dest / 'result.json').is_file() else {}
        failed = record.get('status') == 'failed'
        status = record.get('status', 'pending')
        unfinished_statuses = {'pending', 'running', 'interrupted'}
        if mode in {'run', 'generate'}:
            unfinished_statuses.add('prepared')
        if mode == 'run':
            unfinished_statuses.add('generated')
        unfinished = not record.get('evaluated') and status in unfinished_statuses
        abandoned = status in {'running', 'interrupted'}
        wanted = ((failed and retry_failures or abandoned)
                  and (not error_filters or record.get('error') in error_filters)
                  or include_pending and unfinished)
        if not wanted and not in_place:
            continue
        binding_path = dest / 'binding.json'
        if not binding_path.is_file():
            # Never-started jobs have no binding. The executor validates each
            # new sample and creates its first binding before any API call.
            if not failed and status in {'pending', 'running', 'interrupted'}:
                if not wanted and status == 'pending':
                    continue
                artifacts = ('context.json', 'initial_messages.json', 'submission.json',
                             'stages', 'evaluations', 'llm_cost.jsonl')
                if wanted and not any((dest / name).exists() for name in artifacts):
                    selected.append(job)
                    continue
            raise ValueError('Missing binding.json for initialized job: ' + job['job_id'])
        if job['sample'] not in loaded:
            loaded[job['sample']] = Sample.load(job['sample'])
        sample = loaded[job['sample']]
        binding = read_json(binding_path)
        if binding['binding'] != sample.binding:
            raise ValueError('Sample changed since the original run')
        if catalog is None and job['level'] in {'D1', 'L2', 'R0', 'E1'}:
            catalog = Catalog.from_config(config['knowledge'])
        context = sample.context(job['level'], catalog)
        if digest(context) != binding['context_hash']:
            raise ValueError('Context changed since the original run')
        if wanted:
            selected.append(job)
    if in_place:
        for job in manifest['jobs']:
            if not levels or job['level'] in levels:
                cleanup_job_cache(job_directory(directory, job))
    if not selected:
        scope = ('failed or unfinished' if retry_failures else 'unfinished') if include_pending else 'failed'
        if error_filters or levels:
            scope = 'matching ' + scope
        if in_place:
            if manifest['status'] == 'running':
                manifest.update(status='interrupted', updated_at=now())
                write_json(directory / 'run.json', manifest)
            summarize(directory)
            _report_progress(f'No {scope} tasks; no API requests made.', progress)
            return directory
        raise ValueError(f'No {scope} tasks in this run')
    if in_place:
        retry = {'retry_id': uuid4().hex[:12], 'started_at': now(), 'status': 'running',
                 'job_ids': [job['job_id'] for job in selected],
                 'include_pending': include_pending, 'retry_failures': retry_failures, 'mode': mode,
                 'source_signature': manifest['signature'], 'code_signature': code_signature(),
                 'config': public_config(config),
                 'recovered_stale_run': manifest['status'] == 'running'}
        if error_filters:
            retry['error_filters'] = error_filters
        if levels:
            retry['levels'] = levels
        if generation_overrides:
            retry['generation_overrides'] = generation_overrides
            manifest['mixed_generation_settings'] = True
        manifest.setdefault('retry_history', []).append(retry)
        manifest.update(status='running', mode=mode, updated_at=now())
        write_json(directory / 'run.json', manifest)
        try:
            _execute_jobs(config, directory, manifest, selected, mode=mode, resume=True, retry_failed=retry_failures,
                          client=client, repair_evaluator=repair_evaluator, catalog=catalog,
                          progress=progress)
        except BaseException:
            retry.update(status='interrupted', ended_at=now())
            mark_interrupted(directory, manifest, jobs=selected)
            raise
        remaining = [job['job_id'] for job in selected
                     if read_json(job_directory(directory, job) / 'result.json')['status'] == 'failed']
        retry.update(status='completed', ended_at=now(), remaining_failed_job_ids=remaining)
        write_json(directory / 'run.json', manifest)
        summarize(directory)
        return directory
    return run(config, list(dict.fromkeys(job['task'] for job in selected)),
               selectors=list(dict.fromkeys(job['sample'] for job in selected)),
               output=output, selected_job_ids={job['job_id'] for job in selected},
               provenance={'retry_from': str(directory), 'source_signature': manifest['signature'],
                           'selection': ('failed_and_pending_tasks' if include_pending else 'failed_tasks_only'),
                           'source_job_ids': [j['job_id'] for j in selected],
                           **({'error_filters': error_filters} if error_filters else {}),
                           **({'levels': levels} if levels else {})},
               client=client, repair_evaluator=repair_evaluator, progress=progress)


@locked_directory
def evaluate_saved(directory, repair_evaluator=None, force=False, retry_failed=False):
    directory = Path(directory).resolve()
    manifest = read_json(directory / 'run.json')
    if manifest.get('source') == 'external':
        from .external import evaluate_external_saved
        return evaluate_external_saved(directory, force=force, retry_failed=retry_failed,
                                       repair_evaluator=repair_evaluator)
    _validate_jobs(manifest['jobs'])
    config = manifest['config']
    for job in manifest['jobs']:
        dest = job_directory(directory, job)
        record = read_json(dest / 'result.json')
        cleanup_job_cache(dest)
        if record.get('evaluated') and not force:
            continue
        record.update(scores={}, evaluated=False)
        try:
            sample = Sample.load(job['sample'])
            binding = read_json(dest / 'binding.json')
            if binding['binding'] != sample.binding:
                raise ValueError('Sample changed since generation')
            # Keep each re-evaluation in a fresh evidence directory.
            evidence = dest / 'evaluations' / uuid4().hex[:12]
            submission = read_json(dest / 'submission.json')
            record['scores'] = score(job['task'], sample, submission, config, evidence,
                                     repair_evaluator=repair_evaluator)
            record['evaluated'] = True
            if record['status'] != 'failed':
                record['status'] = 'evaluated'
        except Exception as exc:
            record.update(status='failed', error='evaluation_error:' + type(exc).__name__)
        write_json(dest / 'result.json', record)
    manifest.update(status='completed', updated_at=now())
    write_json(directory / 'run.json', manifest)
    return summarize(directory)
