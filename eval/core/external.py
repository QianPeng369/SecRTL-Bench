"""Import external answers without invoking a model or trusting supplied scores."""
from __future__ import annotations

from pathlib import Path
import time
from uuid import uuid4

from pydantic import ValidationError

from eval.support.evaluator import RankedDetectionAnswer
from eval.support.localization import resolve_localization

from .artifacts import component, job_directory
from .common import LEVELS, ROOT, digest, now, read_json, write_json
from .data import Sample, discover
from .lifecycle import directory_lock, locked_directory, mark_interrupted, uninitialized_output
from .models import RepairOutput
from ..evaluation.evidence import cleanup_job_cache
from ..evaluation.scoring import score
from ..evaluation.summary import summarize


def _entries(payload, defaults):
    if not isinstance(payload, dict):
        raise ValueError('Submission JSON must be an object')
    if 'submissions' in payload:
        if set(payload) - {'method', 'submissions'}:
            raise ValueError('Batch JSON accepts only method and submissions')
        entries = payload['submissions']
        if not isinstance(entries, list) or not entries:
            raise ValueError('submissions must be a nonempty list')
    elif 'submission' in payload:
        entries = [{k: v for k, v in payload.items() if k != 'method'}]
    else:
        entries = [{'submission': payload}]
    result = []
    for i, entry in enumerate(entries, 1):
        if not isinstance(entry, dict) or set(entry) - {'sample', 'task', 'level', 'submission'}:
            raise ValueError(f'Submission {i}: expected sample, task, level and submission')
        entry = dict(entry)
        for key, value in defaults.items():
            if value is not None:
                if key in entry and entry[key] != value:
                    raise ValueError(f'Submission {i}: conflicts with --{key}')
                entry[key] = value
        if not isinstance(entry.get('sample'), str) or not entry['sample'].strip():
            raise ValueError(f'Submission {i}: provide sample or --sample')
        task = next((task for task, levels in LEVELS.items() if entry.get('level') in levels), None)
        if task is None or entry.get('task', task) != task:
            raise ValueError(f'Submission {i}: specify a supported level and matching task')
        if 'submission' not in entry:
            raise ValueError(f'Submission {i}: missing submission')
        result.append({**entry, 'task': task})
    return result


def _resolve_sample(selector, source_dir, dataset, candidates):
    path = Path(selector).expanduser()
    options = [path] if path.is_absolute() else [source_dir / path, Path(dataset) / path]
    found = {p.resolve() for p in options if (p / 'manifest.json').is_file()}
    if not found:
        if not candidates:
            for candidate in discover(dataset):
                for key in (candidate.parent.name + '/' + candidate.name,
                            read_json(candidate / 'manifest.json')['sample_id']):
                    candidates.setdefault(key, set()).add(candidate)
        found = set(candidates.get(selector, ()))
    if len(found) != 1:
        raise ValueError('Unknown or ambiguous sample: ' + selector)
    return found.pop()


def _signature(manifest):
    return digest({key: manifest[key] for key in ('jobs', 'config', 'external')})


def evaluate_external(submission, config, *, output=None, sample=None, task=None,
                      level=None, method=None, force=False, retry_failed=False,
                      repair_evaluator=None):
    """Preflight every binding before creating or continuing an external run."""
    from .runner import make_jobs

    source = Path(submission).resolve()
    payload = read_json(source)
    entries = _entries(payload, {'sample': sample, 'task': task, 'level': level})
    supplied_method = payload.get('method') if ('submissions' in payload or 'submission' in payload) else None
    if method is not None and supplied_method is not None and method != supplied_method:
        raise ValueError('method conflicts with --method')
    method = method if method is not None else supplied_method if supplied_method is not None else source.stem
    if not isinstance(method, str) or not method.strip():
        raise ValueError('method must be a nonempty string')
    jobs, answers, candidates, sample_info, seen, roots = [], {}, {}, {}, set(), set()
    for entry in entries:
        # Shell arguments follow the launchers' project-root convention; paths
        # written inside a JSON file are relative to that file.
        source_dir = ROOT if sample is not None else source.parent
        path = _resolve_sample(entry['sample'], source_dir, config['dataset'], candidates)
        if path not in sample_info:
            item = Sample.load(path)
            sample_info[path] = {'binding': item.binding,
                                 'variant_group': digest({'sources': item.sources, 'build': item.build})}
        job = make_jobs([path], [entry['task']], [entry['level']])[0]
        if job['job_id'] in seen:
            raise ValueError('Duplicate sample/task/level in submission JSON')
        seen.add(job['job_id'])
        roots.add(path)
        jobs.append(job)
        answers[job['job_id']] = {
            **sample_info[path],
            'submission': entry['submission'], 'answer_digest': digest(entry['submission'])}
    # External grading has no model/endpoint/credential or knowledge dependency.
    saved_config = {key: config[key] for key in ('dataset', 'output_root', 'evaluation')}
    saved_config['llm'] = {'model': method}
    manifest = {'protocol': 'rtlbench-eval-v1', 'source': 'external', 'jobs': jobs,
                'config': saved_config, 'external': {'method': method, 'answers': answers}}
    signature = _signature(manifest)
    output = Path(output or Path(config['output_root']) / 'external' / component(method)).resolve()
    for root in roots | {Path(config['dataset']).resolve()}:
        if output == root or output.is_relative_to(root) or root.is_relative_to(output):
            raise ValueError('Output and dataset/sample roots must be separate')
    with directory_lock(output):
        if (output / 'run.json').is_file():
            saved = read_json(output / 'run.json')
            if saved.get('source') != 'external' or saved.get('signature') != signature:
                raise ValueError('External answers, samples or evaluation settings changed; use a new --output')
        else:
            if output.exists() and not uninitialized_output(output):
                raise ValueError('Existing output has no valid external run.json; use an empty or new output')
            manifest.update(signature=signature, created_at=now(), updated_at=now(), status='prepared',
                            submission_source=str(source))
            write_json(output / 'run.json', manifest)
        summary = evaluate_external_saved(output, force=force, retry_failed=retry_failed,
                                          repair_evaluator=repair_evaluator)
    return output, summary


def _validate_answer(task, raw, sample):
    if not isinstance(raw, dict):
        raise ValueError('submission must be a JSON object')
    allowed = {'detection', 'rationale', 'localization', 'localization_raw', 'localization_resolution',
               'causal_explanation', 'repair', 'repair_patch', 'repair_rationale'}
    if set(raw) - allowed:
        raise ValueError('Unknown answer fields: ' + ', '.join(sorted(set(raw) - allowed)))
    output, stages = dict(raw), {}
    if task in {'detection', 'end_to_end'}:
        output['detection'] = RankedDetectionAnswer.model_validate(raw.get('detection')).model_dump()
        stages['detection'] = 'completed'
        if task == 'end_to_end' and not output['detection']['has_vulnerability']:
            if (raw.get('localization') or raw.get('localization_raw')
                    or raw.get('repair') or raw.get('repair_patch')):
                raise ValueError('Negative end_to_end detection must stop localization and repair')
            output.update(localization=[], repair_patch='')
            stages.update(localization='not_reached', repair='not_reached')
            return output, stages
    if task in {'localization', 'end_to_end'}:
        locations = raw.get('localization_raw', raw.get('localization'))
        if not isinstance(locations, list) or any(not isinstance(x, dict) for x in locations):
            raise ValueError('localization must be a list of locations (an empty list is allowed)')
        output = resolve_localization(output, sample.sources, sample.build['compile_files'])
        stages['localization'] = 'completed'
    if task in {'repair', 'end_to_end'}:
        repair = RepairOutput.model_validate({k: raw[k] for k in ('repair', 'repair_patch') if k in raw})
        output.update(repair.model_dump(exclude_none=True, exclude={'rationale'}))
        stages['repair'] = 'completed'
    return output, stages


@locked_directory
def evaluate_external_saved(directory, *, force=False, retry_failed=False, repair_evaluator=None):
    """Resume frozen external answers; results never depend on claimed API usage."""
    directory = Path(directory).resolve()
    manifest = read_json(directory / 'run.json')
    if manifest.get('signature') != _signature(manifest):
        raise ValueError('Saved external run inputs changed')
    # Check all immutable inputs, including already-scored jobs, before writing.
    bindings = {}
    for job in manifest['jobs']:
        answer = manifest['external']['answers'][job['job_id']]
        if job['sample'] not in bindings:
            bindings[job['sample']] = Sample.load(job['sample']).binding
        if bindings[job['sample']] != answer['binding'] or digest(answer['submission']) != answer['answer_digest']:
            raise ValueError('Sample or external answer changed since submission')
        dest = job_directory(directory, job)
        if (dest / 'submission.json').is_file() and digest(read_json(dest / 'submission.json')) != answer['answer_digest']:
            raise ValueError('Saved submission.json changed; use a new --output')
    manifest.update(status='running', updated_at=now())
    write_json(directory / 'run.json', manifest)
    try:
        summarize(directory)
        last_summary = time.monotonic()
        for i, job in enumerate(manifest['jobs'], 1):
            dest = job_directory(directory, job)
            answer = manifest['external']['answers'][job['job_id']]
            path = dest / 'result.json'
            old = read_json(path) if path.is_file() else {}
            cleanup_job_cache(dest)
            label = f"[{i}/{len(manifest['jobs'])}] {job['baseline_id']}/{Path(job['sample']).name} {job['task']}/{job['level']}"
            if not force and ((old.get('evaluated') and old.get('status') != 'failed')
                              or old.get('status') == 'failed' and not retry_failed):
                print(f"{label}: skipped (status={old['status']})", flush=True)
                continue
            record = {**job, 'source': 'external', 'variant_group': answer['variant_group'],
                      'status': 'running', 'evaluated': False, 'scores': {}, 'started_at': now()}
            write_json(dest / 'submission.json', answer['submission'])
            write_json(dest / 'binding.json', {'binding': answer['binding']})
            write_json(path, record)
            print(f'{label}: running', flush=True)
            phase = 'validation'
            try:
                item = Sample.load(job['sample'])
                output, stages = _validate_answer(job['task'], answer['submission'], item)
                record['stages'] = stages
                phase = 'evaluation'
                record['scores'] = score(job['task'], item, output, manifest['config'],
                                         dest / 'evaluations' / uuid4().hex[:12], repair_evaluator=repair_evaluator)
                record.update(status='evaluated', evaluated=True)
            except Exception as exc:
                record.update(status='failed', error_stage=phase, error=phase + '_error:' + type(exc).__name__)
                if isinstance(exc, ValidationError):
                    record['error_detail'] = '; '.join(
                        '.'.join(map(str, e['loc'])) + ': ' + e['msg'] for e in exc.errors(include_url=False))
                elif isinstance(exc, (ValueError, OSError, RuntimeError)):
                    record['error_detail'] = str(exc)
            record['ended_at'] = now()
            write_json(path, record)
            cleanup_job_cache(dest)
            # Fast detection/localization batches should not rescan every job
            # after every answer. Results are durable immediately; aggregate
            # snapshots are refreshed periodically and at every exit.
            if time.monotonic() - last_summary >= 5:
                summarize(directory)
                last_summary = time.monotonic()
            detail = f" (stage={phase}, error={record['error']}, details={path.relative_to(directory)})" if record['status'] == 'failed' else ''
            print(f"{label}: {record['status']}{detail}", flush=True)
        manifest.update(status='completed', updated_at=now())
        write_json(directory / 'run.json', manifest)
        return summarize(directory)
    except BaseException:
        mark_interrupted(directory, manifest)
        raise
