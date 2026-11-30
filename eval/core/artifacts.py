"""Readable artifact paths, with support for existing hash-only runs."""
from __future__ import annotations

import csv
from pathlib import Path
import re

from .common import read_json, write_json
from .lifecycle import locked_directory


def component(value, limit=80):
    return re.sub(r'[^A-Za-z0-9_.-]+', '_', str(value)).strip('._')[:limit] or 'unnamed'


def readable_job_path(job):
    sample = Path(job['sample'])
    label = '__'.join((component(job.get('baseline_id', sample.parent.name)),
                       component(sample.name, 60),
                       component(job['task'] + '_' + job['level'], 40),
                       component(job['job_id'], 8)))
    return 'jobs/' + label


def job_directory(directory, job):
    relative = Path(job.get('output_dir', 'jobs/' + job['job_id']))
    if not relative.parts or relative.is_absolute() or '..' in relative.parts or relative.parts[0] != 'jobs':
        raise ValueError('Invalid job output directory')
    return Path(directory) / relative


def write_index(directory, jobs, records):
    """CSV provides a quick IP/sample/task/status lookup, including pending jobs."""
    destination = Path(directory) / 'index.csv'
    with destination.with_suffix('.csv.tmp').open('w', encoding='utf-8-sig', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=[
            'baseline_id', 'sample_name', 'task', 'level', 'status', 'error', 'job_id', 'output_dir'])
        writer.writeheader()
        for job, record in zip(jobs, records):
            writer.writerow({**{key: job[key] for key in ('baseline_id', 'task', 'level', 'job_id')},
                             'sample_name': Path(job['sample']).name,
                             'status': record['status'], 'error': record.get('error', ''),
                             'output_dir': str(job_directory(directory, job).relative_to(directory))})
    destination.with_suffix('.csv.tmp').replace(destination)


@locked_directory
def organize_saved(directory):
    """Rename completed runs locally; preserve IDs, scores and experiment signature."""
    directory = Path(directory).resolve()
    manifest = read_json(directory / 'run.json')
    if manifest['status'] == 'running':
        raise ValueError('Cannot organize a running experiment')
    moves = [(job, job_directory(directory, job), directory / readable_job_path(job))
             for job in manifest['jobs']]
    for _, source, target in moves:
        if source != target and source.exists() and target.exists():
            raise FileExistsError('Readable job directory already exists: ' + str(target))
    for job, source, target in moves:
        if source != target and source.exists():
            source.rename(target)
        job['output_dir'] = str(target.relative_to(directory))
        if (target / 'result.json').is_file():
            record = read_json(target / 'result.json')
            def relocate(value):
                if isinstance(value, str) and value.startswith(str(source) + '/'):
                    return str(target) + value[len(str(source)):]
                if isinstance(value, list):
                    return [relocate(item) for item in value]
                if isinstance(value, dict):
                    return {key: relocate(item) for key, item in value.items()}
                return value
            record = relocate(record)
            record['output_dir'] = job['output_dir']
            write_json(target / 'result.json', record)
        # Persist each move, so an interrupted rename can be rerun.
        write_json(directory / 'run.json', manifest)
    from ..evaluation.summary import summarize
    return summarize(directory)
