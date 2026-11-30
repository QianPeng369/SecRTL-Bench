"""Independent API configs, concurrent processes and output isolation; no paid API."""
from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
import time

import pytest
import yaml

from eval.core import batch
from eval.core.cli import main
from eval.core.common import read_json
from eval.core.configuration import load_config
from eval.tests.helpers import FakeLLM, capsule


def make_batch(tmp_path, monkeypatch, *, mode='run'):
    _, config = capsule(tmp_path, monkeypatch)
    config['llm'].pop('api_key', None)
    base = tmp_path / 'base.yaml'
    base.write_text(yaml.safe_dump(config))
    monkeypatch.setenv('BATCH_KEY_A', 'SECRET_A')
    monkeypatch.setenv('BATCH_KEY_B', 'SECRET_B')
    rows = []
    for letter in ('a', 'b'):
        rows.append({'name': 'model_' + letter, 'config': str(base),
                     'task': 'detection', 'levels': ['D0'], 'limit': 1, 'mode': mode,
                     'llm': {'model': 'model-' + letter,
                             'base_url': f'https://{letter}.example.test/v1',
                             'api_key_env': 'BATCH_KEY_' + letter.upper()},
                     'output': str(tmp_path / ('output_' + letter))})
    path = tmp_path / 'batch.yaml'
    path.write_text(yaml.safe_dump({'max_parallel': 2, 'runs': rows}))
    return path, rows


def save_batch(path, rows, **options):
    path.write_text(yaml.safe_dump({'max_parallel': 2, 'runs': rows, **options}))


def test_each_entry_overrides_global_model_url_without_mutating_environment(tmp_path, monkeypatch):
    path, _ = make_batch(tmp_path, monkeypatch)
    monkeypatch.setenv('RTLBENCH_MODEL', 'unrelated-global-model')
    monkeypatch.setenv('RTLBENCH_BASE_URL', 'https://global.example.test/v1')
    entries, workers = batch.prepare_batch(path)
    assert workers == 2
    assert [e.config['llm']['model'] for e in entries] == ['model-a', 'model-b']
    assert [e.config['llm']['base_url'] for e in entries] == [
        'https://a.example.test/v1', 'https://b.example.test/v1']
    assert [e.config['llm']['api_key_env'] for e in entries] == ['BATCH_KEY_A', 'BATCH_KEY_B']
    assert os.environ['RTLBENCH_MODEL'] == 'unrelated-global-model'
    # The ordinary single-run configuration retains its established precedence.
    assert load_config()['llm']['model'] == 'unrelated-global-model'


@pytest.mark.parametrize('overlap', ['same', 'nested'])
def test_overlapping_outputs_are_rejected_before_creating_runs(tmp_path, monkeypatch, overlap):
    path, rows = make_batch(tmp_path, monkeypatch)
    rows[1]['output'] = rows[0]['output'] + ('/child' if overlap == 'nested' else '')
    save_batch(path, rows)
    with pytest.raises(ValueError, match='distinct'):
        batch.prepare_batch(path)
    assert not Path(rows[0]['output']).exists()


def test_preflight_checks_every_credential_before_launching_any_run(tmp_path, monkeypatch):
    path, rows = make_batch(tmp_path, monkeypatch)
    monkeypatch.delenv('BATCH_KEY_B')
    with pytest.raises(ValueError, match='model_b: missing_api_key'):
        batch.run_batch(path)
    assert not any(Path(r['output']).exists() for r in rows)
    # A preparation run uses the same inputs without needing either API key.
    monkeypatch.delenv('BATCH_KEY_A')
    assert len(batch.prepare_batch(path, dry_run=True)[0]) == 2


def test_missing_q_in_later_batch_entry_blocks_all_outputs_before_any_api(tmp_path, monkeypatch):
    from eval.core.common import write_json
    path, rows = make_batch(tmp_path, monkeypatch)
    rows[0].update(task='end_to_end', levels=['E0'])
    rows[1].update(task='repair', levels=['R0'])
    save_batch(path, rows)
    contract_path = next(p.parent / 'contract.json' for p in
                         (tmp_path / 'dataset').rglob('manifest.json')
                         if (p.parent / 'contract.json').is_file())
    contract = read_json(contract_path)
    contract.pop('security_requirement')
    write_json(contract_path, contract)
    with pytest.raises(ValueError, match='Q preflight failed: 1 missing'):
        batch.run_batch(path)
    assert not any(Path(row['output']).exists() for row in rows)


def test_one_runs_output_cannot_overlap_another_runs_dataset(tmp_path, monkeypatch):
    path, rows = make_batch(tmp_path, monkeypatch)
    dataset = tmp_path / 'dataset'
    # A separate data root for the first entry makes its output legal relative
    # to its own data, while still threatening the second entry's input tree.
    import shutil
    copied = tmp_path / 'other_dataset'
    shutil.copytree(dataset, copied)
    rows[0].update(dataset=str(copied), output=str(dataset / 'new_results'))
    save_batch(path, rows)
    with pytest.raises(ValueError, match='separate|distinct'):
        batch.prepare_batch(path)


@pytest.mark.parametrize('value', [0, -1, True, 1.5])
def test_concurrency_must_be_a_positive_integer(tmp_path, monkeypatch, value):
    path, _ = make_batch(tmp_path, monkeypatch)
    with pytest.raises(ValueError, match='positive integer'):
        batch.prepare_batch(path, workers=value)


@pytest.mark.parametrize('change', [
    {'levels': ['E2']}, {'task': 'all'}, {'resume': True},
    {'samples': []}, {'limit': 0}, {'mode': 'unknown'}, {'unexpected': True},
])
def test_invalid_entries_do_not_start_experiments(tmp_path, monkeypatch, change):
    path, rows = make_batch(tmp_path, monkeypatch)
    rows[0].update(change)
    save_batch(path, rows)
    with pytest.raises(ValueError):
        batch.prepare_batch(path)
    assert not Path(rows[0]['output']).exists()


def test_api_configuration_reaches_client_and_results_stay_separate(tmp_path, monkeypatch):
    path, _ = make_batch(tmp_path, monkeypatch)
    entries, _ = batch.prepare_batch(path)
    actual_run = batch.run
    captured = []

    def run_with_fake(config, *args, **kwargs):
        fake = FakeLLM()

        def client(current, messages):
            from eval.support.llm import resolve_api_key
            captured.append((current['llm']['model'], current['llm']['base_url'], resolve_api_key(current)))
            return fake(current, messages)

        return actual_run(config, *args, client=client, **kwargs)

    monkeypatch.setattr(batch, 'run', run_with_fake)
    assert [batch._run_one(entry) for entry in entries] == [0, 0]
    assert captured == [('model-a', 'https://a.example.test/v1', 'SECRET_A'),
                        ('model-b', 'https://b.example.test/v1', 'SECRET_B')]
    for entry in entries:
        manifest = read_json(entry.output / 'run.json')
        assert manifest['config']['llm']['model'] == entry.config['llm']['model']
        assert set(read_json(entry.output / 'summary.json')['groups']) == {'detection/D0'}
        assert (entry.output / 'index.csv').is_file()
        assert (entry.output / 'launcher.log').is_file()
        for artifact in (entry.output / 'run.json', entry.output / 'summary.json', entry.output / 'launcher.log'):
            assert 'SECRET_A' not in artifact.read_text() and 'SECRET_B' not in artifact.read_text()


def test_one_failed_run_keeps_safe_logs_and_can_resume_independently(tmp_path, monkeypatch):
    path, _ = make_batch(tmp_path, monkeypatch)
    entries, _ = batch.prepare_batch(path)
    actual_run = batch.run

    def broken(config, *args, **kwargs):
        return actual_run(config, *args, client=FakeLLM(bad_stage='detection'), **kwargs)

    monkeypatch.setattr(batch, 'run', broken)
    assert batch._run_one(entries[0]) == 1
    assert 'SECRET' not in (entries[0].output / 'launcher.log').read_text()

    def good(config, *args, **kwargs):
        return actual_run(config, *args, client=FakeLLM(), **kwargs)

    monkeypatch.setattr(batch, 'run', good)
    assert batch._run_one(replace(entries[0], retry_failed=True)) == 0
    assert batch._run_one(entries[1]) == 0
    assert read_json(entries[0].output / 'summary.json')['groups']['detection/D0']['statuses'] == {'evaluated': 1}


def spawned_test_worker(entry, results):
    """A top-level spawn target exercises the real process scheduler, without API."""
    entry.output.mkdir(parents=True)
    marker = {'pid': os.getpid(), 'model': entry.config['llm']['model'],
              'url': entry.config['llm']['base_url'], 'started': time.monotonic()}
    (entry.output / 'marker.json').write_text(json.dumps(marker))
    if entry.config['llm'].get('test_crash'):
        os._exit(3)
    partner = entry.config['llm'].get('test_partner')
    if partner:
        deadline = time.monotonic() + 10
        while not Path(partner).is_file() and time.monotonic() < deadline:
            time.sleep(.01)
        if not Path(partner).is_file():
            results.put((entry.name, 1))
            return
    time.sleep(.05)
    results.put((entry.name, 0))


def test_real_spawned_runs_overlap_and_keep_distinct_models(tmp_path, monkeypatch):
    path, rows = make_batch(tmp_path, monkeypatch)
    rows[0]['llm']['test_partner'] = str(Path(rows[1]['output']) / 'marker.json')
    rows[1]['llm']['test_partner'] = str(Path(rows[0]['output']) / 'marker.json')
    save_batch(path, rows)
    monkeypatch.setattr(batch, '_worker', spawned_test_worker)
    assert batch.run_batch(path) == 0
    markers = [read_json(Path(r['output']) / 'marker.json') for r in rows]
    assert markers[0]['pid'] != markers[1]['pid']
    assert [m['model'] for m in markers] == ['model-a', 'model-b']
    assert [m['url'] for m in markers] == ['https://a.example.test/v1', 'https://b.example.test/v1']


def test_worker_crash_does_not_cancel_other_runs(tmp_path, monkeypatch):
    path, rows = make_batch(tmp_path, monkeypatch)
    rows[0]['llm']['test_crash'] = True
    save_batch(path, rows)
    monkeypatch.setattr(batch, '_worker', spawned_test_worker)
    assert batch.run_batch(path, workers=1) == 1
    assert all((Path(r['output']) / 'marker.json').is_file() for r in rows)


def test_cli_dispatches_batch_without_loading_single_run_environment(tmp_path, monkeypatch):
    captured = {}

    def fake(path, **kwargs):
        captured.update(path=path, **kwargs)
        return 1

    monkeypatch.setattr(batch, 'run_batch', fake)
    assert main(['batch', '--config', str(tmp_path / 'runs.yaml'), '--workers', '3',
                 '--dry-run', '--retry-failed']) == 1
    assert captured == {'path': tmp_path / 'runs.yaml', 'workers': 3, 'dry_run': True,
                        'retry_failed': True}


def test_batch_worker_streams_job_progress_and_failures_while_retaining_logs(tmp_path, monkeypatch):
    from queue import Queue
    from eval.support.llm import LLMError
    path, _ = make_batch(tmp_path, monkeypatch)
    entry = batch.prepare_batch(path)[0][0]
    actual_run = batch.run

    def run_with_error(config, *args, **kwargs):
        def client(*args):
            raise LLMError('provider_http_403', attempts=1)
        return actual_run(config, *args, client=client, **kwargs)

    monkeypatch.setattr(batch, 'run', run_with_error)
    events = Queue()
    batch._worker(entry, events)
    received = []
    while not events.empty():
        received.append(events.get_nowait())
    assert received[-1] == ('model_a', 1)
    messages = [event[2] for event in received[:-1]]
    assert '[1/1] ip/branch detection/D0: running' in messages
    assert any('stage=detection, error=api_error:provider_http_403' in m for m in messages)
    log = (entry.output / 'launcher.log').read_text()
    assert all(m in log for m in messages)
    assert 'SECRET' not in log


def spawned_progress_worker(entry, results):
    """Exercise the actual worker's forwarding, with an offline run stand-in."""
    def offline_run(config, tasks, levels, *, output, progress, **kwargs):
        from eval.core.common import write_json
        output.mkdir(parents=True)
        message = '[1/1] ip/branch detection/D0: running'
        print(message, flush=True)
        progress(message)
        # The parent must display progress before this worker can complete.
        acknowledgement = output / 'progress_seen'
        deadline = time.monotonic() + 10
        while not acknowledgement.exists() and time.monotonic() < deadline:
            time.sleep(.01)
        if not acknowledgement.exists():
            raise RuntimeError('parent did not display live progress')
        write_json(output / 'summary.json', {'groups': {
            'detection/D0': {'statuses': {'evaluated': 1}}}})
        return output
    batch.run = offline_run
    batch._worker(entry, results)


def test_real_batch_progress_is_displayed_before_worker_finishes(tmp_path, monkeypatch, capsys):
    import builtins
    path, rows = make_batch(tmp_path, monkeypatch)
    by_name = {r['name']: Path(r['output']) for r in rows}

    def observe(message, **kwargs):
        builtins.print(message, **kwargs)
        for name, output in by_name.items():
            if message == f'[{name}] [1/1] ip/branch detection/D0: running':
                (output / 'progress_seen').touch()

    monkeypatch.setattr(batch, 'print', observe, raising=False)
    monkeypatch.setattr(batch, '_worker', spawned_progress_worker)
    assert batch.run_batch(path) == 0
    terminal = capsys.readouterr().out
    for name in by_name:
        assert f'[{name}] [1/1] ip/branch detection/D0: running' in terminal
        assert terminal.index(f'[{name}] [1/1]') < terminal.index(f'[{name}] completed')


def test_batch_launcher_failure_is_forwarded_without_exception_body(tmp_path, monkeypatch):
    path, _ = make_batch(tmp_path, monkeypatch)
    entry = batch.prepare_batch(path)[0][0]

    def broken(*args, **kwargs):
        raise RuntimeError('SECRET_A provider body')

    monkeypatch.setattr(batch, 'run', broken)
    events = []
    assert batch._run_one(entry, progress=events.append) == 1
    assert 'error=unexpected_client_error, type=RuntimeError' in events[-1]
    assert all('SECRET' not in event for event in events)


def offline_evaluation_worker(entry, results):
    """Use the real runner and scheduler with temporary capsules and a fake API."""
    from pytest import MonkeyPatch
    with MonkeyPatch.context() as patch:
        patch.setattr('eval.core.data.validate_sample', lambda path: read_json(path / 'manifest.json'))
        fake = FakeLLM()

        def client(config, messages):
            failed_marker = entry.output / 'failed_once'
            if entry.config['llm'].get('test_fail_once') and not failed_marker.exists():
                from eval.support.llm import LLMError
                failed_marker.write_text('failed')
                raise LLMError('provider_http_403')
            marker = entry.output / 'crashed_once'
            if entry.config['llm'].get('test_crash_once') and not marker.exists():
                marker.write_text('crashed')
                os._exit(7)
            return fake(config, messages)

        patch.setattr('eval.core.common.complete_json', client)
        batch._worker(entry, results)














def test_default_batch_directories_continue_without_any_batch_manifest(tmp_path, monkeypatch, capsys):
    path, rows = make_batch(tmp_path, monkeypatch)
    for row in rows:
        row.pop('output')
    save_batch(path, rows)
    entries, _ = batch.prepare_batch(path)
    outputs = [entry.output for entry in entries]
    assert outputs == [Path(e.config['output_root']) / path.stem / e.name for e in entries]
    monkeypatch.setattr(batch, '_worker', offline_evaluation_worker)
    assert batch.run_batch(path, dry_run=True) == 0
    assert batch.run_batch(path) == 0
    saved = {p: p.read_bytes() for output in outputs for p in output.rglob('*') if p.is_file() and p.name != 'launcher.log'}
    assert batch.run_batch(path) == 0
    assert all(p.read_bytes() == content for p, content in saved.items())
    assert [e.output for e in batch.prepare_batch(path)[0]] == outputs
    assert not (Path(entries[0].config['output_root']) / 'batches').exists()
    assert 'Batch manifest:' not in capsys.readouterr().out


def test_crashed_batch_worker_continues_without_retry_failed_flag(tmp_path, monkeypatch):
    path, rows = make_batch(tmp_path, monkeypatch)
    for row in rows:
        row.pop('output')
    rows[0]['llm']['test_crash_once'] = True
    save_batch(path, rows)
    monkeypatch.setattr(batch, '_worker', offline_evaluation_worker)
    assert batch.run_batch(path, workers=1) == 1
    entries, _ = batch.prepare_batch(path)
    assert read_json(entries[0].output / 'run.json')['status'] == 'interrupted'
    completed = next(entries[1].output.glob('jobs/*/result.json'))
    original = completed.read_bytes()
    assert batch.run_batch(path) == 0
    assert completed.read_bytes() == original
    assert all(read_json(e.output / 'run.json')['status'] == 'completed' for e in entries)


def test_batch_recovers_empty_and_partially_initialized_directories(tmp_path, monkeypatch):
    path, rows = make_batch(tmp_path, monkeypatch)
    for row in rows:
        row.pop('output')
    save_batch(path, rows)
    outputs = [entry.output for entry in batch.prepare_batch(path)[0]]
    for output in outputs:
        output.mkdir(parents=True)
    (outputs[0] / 'run.json.tmp').write_text('interrupted initial state')
    monkeypatch.setattr(batch, '_worker', offline_evaluation_worker)
    assert batch.run_batch(path) == 0
    assert all(read_json(output / 'run.json')['status'] == 'completed' for output in outputs)


def test_changed_config_in_existing_output_blocks_all_batch_workers(tmp_path, monkeypatch):
    path, rows = make_batch(tmp_path, monkeypatch)
    monkeypatch.setattr(batch, '_worker', offline_evaluation_worker)
    assert batch.run_batch(path, dry_run=True) == 0
    original = {p: p.read_bytes() for row in rows for p in Path(row['output']).rglob('*') if p.is_file()}
    rows[1]['llm']['model'] = 'another-model'
    save_batch(path, rows)
    with pytest.raises(ValueError, match='configuration changed: llm.model'):
        batch.run_batch(path)
    assert all(p.read_bytes() == value for p, value in original.items())


def test_batch_preserves_failed_tasks_until_retry_failed_is_requested(tmp_path, monkeypatch):
    path, rows = make_batch(tmp_path, monkeypatch)
    rows[0]['llm']['test_fail_once'] = True
    save_batch(path, rows)
    monkeypatch.setattr(batch, '_worker', offline_evaluation_worker)
    assert batch.run_batch(path) == 1
    entries, _ = batch.prepare_batch(path)
    saved = {p: p.read_bytes() for e in entries for p in e.output.rglob('*')
             if p.name in {'result.json', 'llm_cost.jsonl'}}
    assert batch.run_batch(path) == 1
    assert all(p.read_bytes() == value for p, value in saved.items())
    assert batch.run_batch(path, retry_failed=True) == 0
    completed = next(entries[1].output.glob('jobs/*/result.json'))
    assert completed.read_bytes() == saved[completed]
    journals = [next(e.output.glob('jobs/*/llm_cost.jsonl')) for e in entries]
    assert [len(p.read_text().splitlines()) for p in journals] == [2, 1]
