"""Run independent model/task experiments concurrently, with separate outputs."""
from __future__ import annotations

from collections import deque
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass
import io
import multiprocessing
from pathlib import Path
import queue
import re

import yaml

from .common import LEVELS, digest, now, read_json
from .configuration import load_config, resolve_path
from .artifacts import component
from .lifecycle import directory_lock, mark_interrupted, uninitialized_output, RunLockedError
from .runner import choose_samples, make_jobs, run, validate_existing_run
from .requirements import preflight_requirements
from eval.support.llm import LLMError, resolve_api_key, safe_error_code


@dataclass
class BatchRun:
    name: str
    config: dict
    task: str
    levels: list[str] | None
    output: Path
    selectors: list[str] | None
    limit: int | None
    mode: str
    retry_failed: bool
    source: str


def _positive_integer(value, label):
    if type(value) is not int or value < 1:
        raise ValueError(label + ' must be a positive integer')
    return value


def _boolean(value, label):
    if type(value) is not bool:
        raise ValueError(label + ' must be a boolean')
    return value


def prepare_batch(path, *, workers=None, dry_run=False, retry_failed=False):
    """Validate every entry and output before starting any process or API call."""
    path = Path(path).resolve()
    document = yaml.safe_load(path.read_text(encoding='utf-8'))
    if not isinstance(document, dict) or set(document) - {'max_parallel', 'runs'}:
        raise ValueError('Batch configuration accepts max_parallel and runs')
    items = document.get('runs')
    if not isinstance(items, list) or not items:
        raise ValueError('Batch runs must be a nonempty list')
    configured_workers = _positive_integer(document.get('max_parallel', 2), 'max_parallel')
    parallel = _positive_integer(workers, 'workers') if workers is not None else configured_workers
    allowed = {'name', 'config', 'task', 'levels', 'output', 'llm', 'dataset',
               'knowledge', 'evaluation', 'samples', 'limit', 'mode', 'retry_failed'}
    prepared = []
    names = set()
    for index, item in enumerate(items, 1):
        if not isinstance(item, dict) or set(item) - allowed:
            raise ValueError(f'Batch entry {index} contains unsupported fields')
        name = item.get('name')
        if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,79}', name):
            raise ValueError(f'Batch entry {index} requires a simple, unique name')
        if name in names:
            raise ValueError('Duplicate batch entry name: ' + name)
        names.add(name)
        task = item.get('task')
        if not isinstance(task, str) or task not in LEVELS:
            raise ValueError(f'Batch entry {name}: choose one supported task')
        levels = item.get('levels')
        if levels is not None and (not isinstance(levels, list) or not levels
                                   or any(not isinstance(x, str) for x in levels)):
            raise ValueError(f'Batch entry {name}: levels must be a nonempty list')
        # Use the same level validation as the sequential runner, including E0/E1.
        make_jobs([], [task], levels)
        selectors = item.get('samples')
        if selectors is not None and (not isinstance(selectors, list) or not selectors
                                      or any(not isinstance(x, str) for x in selectors)):
            raise ValueError(f'Batch entry {name}: samples must be a nonempty list')
        limit = item.get('limit')
        if limit is not None:
            _positive_integer(limit, 'limit')
        mode = 'prepare' if dry_run else item.get('mode', 'run')
        if not isinstance(mode, str) or mode not in {'run', 'generate', 'prepare'}:
            raise ValueError(f'Batch entry {name}: invalid mode')
        should_retry = _boolean(item.get('retry_failed', False), 'retry_failed') or retry_failed
        for key in ('config', 'output', 'dataset'):
            if key in item and (not isinstance(item[key], str) or not item[key]):
                raise ValueError(f'Batch entry {name}: {key} must be a nonempty path string')
        config_path = resolve_path(item['config']) if item.get('config') else None
        overrides = {key: item[key] for key in ('llm', 'dataset', 'knowledge', 'evaluation') if key in item}
        for key in ('llm', 'knowledge', 'evaluation'):
            if key in overrides and not isinstance(overrides[key], dict):
                raise ValueError(f'Batch entry {name}: {key} must be a mapping')
        # Model/API settings belong to the entry. Global .env model/URL values
        # must not silently send different experiments to the same endpoint.
        # .env credentials are still loaded and inherited by spawned processes.
        config = load_config(config_path, overrides=overrides, environment_overrides=False)
        samples = choose_samples(config['dataset'], selectors, limit)
        if not samples:
            raise ValueError(f'Batch entry {name}: no samples selected')
        jobs = make_jobs(samples, [task], levels)
        preflight_requirements(samples, {job['level'] for job in jobs})
        if mode != 'prepare':
            if not config['llm'].get('model') or config['llm']['model'] == 'YOUR_MODEL_NAME':
                raise ValueError(f'Batch entry {name}: configure llm.model')
            try:
                resolve_api_key(config)
            except LLMError as exc:
                raise ValueError(f'Batch entry {name}: {safe_error_code(exc)}') from None
        output = (resolve_path(item['output']) if item.get('output') else
                  Path(config['output_root']) / component(path.stem) / name)
        output = output.resolve()
        dataset = Path(config['dataset']).resolve()
        if output == dataset or output.is_relative_to(dataset) or dataset.is_relative_to(output):
            raise ValueError(f'Batch entry {name}: output and dataset roots must be separate')
        if any(output == other.output or output.is_relative_to(other.output)
               or other.output.is_relative_to(output) for other in prepared):
            raise ValueError('Batch output directories must be distinct and must not contain each other')
        if (output / 'run.json').is_file():
            validate_existing_run(config, jobs, output, allow_reasoning_override=should_retry)
        elif output.exists() and not uninitialized_output(output):
            raise ValueError(f'Batch entry {name}: existing output has no valid run.json; use an empty or new output directory')
        prepared.append(BatchRun(name, config, task, levels, output, selectors, limit,
                                 mode, should_retry, str(path)))
    for entry in prepared:
        for other in prepared:
            dataset = Path(other.config['dataset']).resolve()
            if (entry.output == dataset or entry.output.is_relative_to(dataset)
                    or dataset.is_relative_to(entry.output)):
                raise ValueError('Batch outputs must be separate from every selected dataset')
    return prepared, min(parallel, len(prepared))


class _RunLog(io.TextIOBase):
    """Buffer startup messages until the normal runner initializes its manifest."""
    def __init__(self, output):
        self.path = output / 'launcher.log'
        self.stream = None
        self.pending = []

    def write(self, value):
        if self.stream is None and (self.path.parent / 'run.json').is_file():
            self.stream = self.path.open('a', encoding='utf-8', buffering=1)
            self.stream.write(''.join(self.pending))
            self.pending.clear()
        if self.stream is None:
            self.pending.append(value)
        else:
            self.stream.write(value)
        return len(value)

    def flush(self):
        if self.stream is not None:
            self.stream.flush()

    def close(self):
        if self.stream is not None:
            self.stream.close()
            self.stream = None
        super().close()


def _run_one(entry, progress=None):
    with directory_lock(entry.output):
        return _run_one_locked(entry, progress)


def _run_one_locked(entry, progress):
    log = _RunLog(entry.output)

    def report(message):
        log.write(message + '\n')
        log.flush()
        if progress is not None:
            progress(message)

    try:
        with redirect_stdout(log), redirect_stderr(log):
            report(f'[{now()}] {entry.name}: starting {entry.task}')
            output = run(entry.config, [entry.task], entry.levels, output=entry.output,
                         selectors=entry.selectors, limit=entry.limit, mode=entry.mode,
                         retry_failed=entry.retry_failed,
                         provenance={'batch_config': entry.source, 'batch_entry': entry.name},
                         progress=progress)
            summary = read_json(output / 'summary.json')
            failed = sum(group['statuses'].get('failed', 0) for group in summary['groups'].values())
            report(f'[{now()}] {entry.name}: finished; failed jobs={failed}')
        return 1 if failed else 0
    except Exception as exc:
        # A provider/transport exception may contain credentials. Per-job safe
        # error records are already written by the runner; never print its body.
        report(f'[{now()}] {entry.name}: failed '
               f'(error={safe_error_code(exc)}, type={type(exc).__name__})')
        return 1
    finally:
        log.close()


def _worker(entry, results):
    try:
        status = _run_one(entry, progress=lambda message: results.put((entry.name, 'progress', message)))
    except RunLockedError:
        results.put((entry.name, 'progress', 'failed (error=run_directory_locked): output is still in use'))
        status = 1
    results.put((entry.name, status))


def run_batch(path, *, workers=None, dry_run=False, retry_failed=False):
    entries, parallel = prepare_batch(path, workers=workers, dry_run=dry_run,
                                      retry_failed=retry_failed)
    coordinator = Path(entries[0].config['output_root']) / ('batch_' + digest(str(Path(path).resolve()))[:12])
    for entry in entries:
        if coordinator.is_relative_to(Path(entry.config['dataset']).resolve()):
            raise ValueError('Batch lock must be outside the dataset')
        if coordinator.is_relative_to(entry.output):
            raise ValueError('Batch lock must be outside every run output directory')
    with directory_lock(coordinator):
        # Reject a still-active writer before starting any child process.
        for entry in entries:
            if entry.output.exists():
                with directory_lock(entry.output):
                    pass
        return _execute_batch(entries, parallel)


def _execute_batch(entries, parallel):
    context = multiprocessing.get_context('spawn')
    results = context.Queue()
    pending = deque(entries)
    active = {}
    reported = set()
    failed = False
    by_name = {entry.name: entry for entry in entries}

    def report_result(name, status):
        nonlocal failed
        if name in reported:
            return
        reported.add(name)
        failed = failed or status != 0
        entry = by_name[name]
        print(f'[{name}] {"failed" if status else "completed"} -> {entry.output}', flush=True)

    def report_event(event):
        if len(event) == 3 and event[1] == 'progress':
            print(f'[{event[0]}] {event[2]}', flush=True)
        else:
            report_result(*event)

    def drain_results():
        while True:
            try:
                report_event(results.get_nowait())
            except queue.Empty:
                return

    def recover_worker(entry):
        if entry.output.exists():
            with directory_lock(entry.output):
                mark_interrupted(entry.output)

    print(f'Batch: {len(entries)} independent runs, at most {parallel} concurrently.', flush=True)
    try:
        while pending or active:
            while pending and len(active) < parallel:
                entry = pending.popleft()
                process = context.Process(target=_worker, args=(entry, results))
                process.start()
                active[entry.name] = (process, entry)
                print(f'[{entry.name}] started -> {entry.output}', flush=True)
            try:
                report_event(results.get(timeout=0.1))
            except queue.Empty:
                pass
            drain_results()
            for name, (process, entry) in list(active.items()):
                if process.is_alive():
                    continue
                process.join()
                drain_results()
                if name not in reported:
                    recover_worker(entry)
                    report_result(name, process.exitcode or 1)
                    print(f'[{name}] worker exited ({process.exitcode}) -> {entry.output}', flush=True)
                del active[name]
        return 1 if failed else 0
    finally:
        for name, (process, entry) in active.items():
            if process.is_alive():
                process.terminate()
            process.join()
            recover_worker(entry)
        results.close()
        results.join_thread()
