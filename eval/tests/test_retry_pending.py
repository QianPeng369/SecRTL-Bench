"""One retry entry point covers saved failures and unfinished jobs without APIs."""
import copy
from pathlib import Path
import shutil

import pytest

from eval.core.artifacts import job_directory
from eval.core.common import read_json, write_json
from eval.core.cli import main
from eval.core.runner import make_jobs, retry_saved, run
from eval.evaluation.summary import summarize
from eval.tests.helpers import FakeLLM, capsule, repair_ok


def partial_detection_run(tmp_path, monkeypatch, pending_status=None):
    sample, config = capsule(tmp_path, monkeypatch)
    good = FakeLLM()
    calls = 0

    def first(config, messages):
        nonlocal calls
        calls += 1
        if calls == 1:
            return good(config, messages)
        raise RuntimeError('simulated interrupted run')

    directory = run(config, ['detection', 'localization'],
                    selected_job_ids={j['job_id'] for j in make_jobs(
                        [sample], ['detection', 'localization'])[:3]},
                    output=tmp_path / 'source', client=first)
    manifest = read_json(directory / 'run.json')
    last = manifest['jobs'][2]
    shutil.rmtree(job_directory(directory, last))
    if pending_status is not None:
        write_json(job_directory(directory, last) / 'result.json', {
            **last, 'status': pending_status, 'evaluated': False, 'scores': {}})
    manifest['status'] = 'interrupted'
    write_json(directory / 'run.json', manifest)
    summarize(directory)
    return directory, config, manifest


@pytest.mark.parametrize('pending_status', [None, 'pending', 'running'])
def test_unified_retry_preserves_success_and_runs_only_failed_and_pending(
        tmp_path, monkeypatch, pending_status):
    directory, config, manifest = partial_detection_run(tmp_path, monkeypatch, pending_status)
    completed = job_directory(directory, manifest['jobs'][0]) / 'result.json'
    completed_bytes = completed.read_bytes()
    pending = job_directory(directory, manifest['jobs'][2])
    fake = FakeLLM()

    def client(config, messages):
        stage = config['llm']['transport_diagnostics_file']
        folder = Path(stage).parents[2]
        assert (folder / 'binding.json').is_file()
        return fake(config, messages)

    assert retry_saved(directory, config, client=client, include_pending=True) == directory
    assert len(fake.requests) == 2
    assert completed.read_bytes() == completed_bytes
    assert (pending / 'binding.json').is_file()
    updated = read_json(directory / 'run.json')
    assert updated['status'] == 'completed'
    assert updated['jobs'] == manifest['jobs']
    assert updated['retry_history'][-1]['include_pending'] is True
    assert updated['retry_history'][-1]['job_ids'] == [j['job_id'] for j in manifest['jobs'][1:]]
    assert all(g['statuses'] == {'evaluated': 1}
               for g in read_json(directory / 'summary.json')['groups'].values())


@pytest.mark.parametrize('mode', ['prepare', 'generate'])
def test_include_pending_finishes_prepared_and_generated_runs(tmp_path, monkeypatch, mode):
    _, config = capsule(tmp_path, monkeypatch)
    directory = run(config, ['end_to_end'], ['E0'], output=tmp_path / mode,
                    mode=mode, client=FakeLLM())
    fake = FakeLLM()
    retry_saved(directory, config, client=fake, repair_evaluator=repair_ok, include_pending=True)
    assert len(fake.requests) == (3 if mode == 'prepare' else 0)
    group = read_json(directory / 'summary.json')['groups']['end_to_end/E0']
    assert group['statuses'] == {'evaluated': 1}
    assert group['end_to_end_success_rate'] == 1


def test_interrupted_job_reuses_validated_stages(tmp_path, monkeypatch):
    _, config = capsule(tmp_path, monkeypatch)
    directory = run(config, ['end_to_end'], ['E0'], output=tmp_path / 'run',
                    client=FakeLLM(bad_stage='localization'))
    manifest = read_json(directory / 'run.json')
    folder = job_directory(directory, manifest['jobs'][0])
    detection = folder / 'stages/detection/validated.json'
    original = detection.read_bytes()
    record = read_json(folder / 'result.json')
    record.update(status='running', evaluated=False)
    write_json(folder / 'result.json', record)
    manifest['status'] = 'interrupted'
    write_json(directory / 'run.json', manifest)
    fake = FakeLLM()
    retry_saved(directory, config, client=fake, repair_evaluator=repair_ok, include_pending=True)
    assert [stage for stage, _ in fake.requests] == ['localization', 'repair']
    assert detection.read_bytes() == original
    assert read_json(folder / 'result.json')['status'] == 'evaluated'


def test_interrupt_does_not_require_results_for_pending_jobs_not_yet_started(tmp_path, monkeypatch):
    directory, config, manifest = partial_detection_run(tmp_path, monkeypatch)
    pending = job_directory(directory, manifest['jobs'][2])

    def interrupted(*args):
        raise KeyboardInterrupt()

    with pytest.raises(KeyboardInterrupt):
        retry_saved(directory, config, client=interrupted, include_pending=True)
    assert not pending.exists()
    assert read_json(directory / 'run.json')['status'] == 'interrupted'
    fake = FakeLLM()
    retry_saved(directory, config, client=fake, include_pending=True)
    assert len(fake.requests) == 2
    assert read_json(directory / 'run.json')['status'] == 'completed'


@pytest.mark.parametrize('corruption', ['source', 'context', 'missing_binding'])
def test_unfinished_saved_jobs_keep_input_identity_checks(tmp_path, monkeypatch, corruption):
    sample, config = capsule(tmp_path, monkeypatch)
    directory = run(config, ['detection'], ['D0'], output=tmp_path / 'run', mode='prepare')
    manifest = read_json(directory / 'run.json')
    folder = job_directory(directory, manifest['jobs'][0])
    if corruption == 'source':
        (sample / 'rtl/dut.v').write_text('CHANGED SOURCE\n')
    elif corruption == 'context':
        binding = read_json(folder / 'binding.json')
        binding['context_hash'] = 'changed'
        write_json(folder / 'binding.json', binding)
    else:
        (folder / 'binding.json').unlink()
    original = {p: p.read_bytes() for p in directory.rglob('*') if p.is_file()}
    fake = FakeLLM()
    with pytest.raises(ValueError, match='(?:Sample|Context|Missing binding.json)'):
        retry_saved(directory, config, client=fake, include_pending=True)
    assert not fake.requests
    assert all(p.read_bytes() == value for p, value in original.items())


def test_pending_outputs_cannot_be_reused_without_an_original_binding(tmp_path, monkeypatch):
    directory, config, manifest = partial_detection_run(tmp_path, monkeypatch)
    pending = job_directory(directory, manifest['jobs'][2])
    write_json(pending / 'stages/detection/validated.json', {'untrusted': 'saved output'})
    original = (directory / 'run.json').read_bytes()
    fake = FakeLLM()
    with pytest.raises(ValueError, match='Missing binding.json'):
        retry_saved(directory, config, client=fake, include_pending=True)
    assert not fake.requests
    assert (directory / 'run.json').read_bytes() == original


def test_pending_retry_cannot_score_a_stale_submission_after_a_new_failure(tmp_path, monkeypatch):
    from eval.tests.helpers import DETECTION, REPAIR
    _, config = capsule(tmp_path, monkeypatch)
    directory = run(config, ['end_to_end'], ['E0'], output=tmp_path / 'run', mode='prepare')
    job = read_json(directory / 'run.json')['jobs'][0]
    folder = job_directory(directory, job)
    write_json(folder / 'submission.json', {**DETECTION, **REPAIR})
    retry_saved(directory, config, client=FakeLLM(bad_stage='detection'),
                repair_evaluator=repair_ok, include_pending=True)
    assert not (folder / 'submission.json').exists()
    result = read_json(folder / 'result.json')
    assert result['status'] == 'failed'
    assert result['scores']['end_to_end_passed'] is False
    assert result['scores']['errors']['detection'] == 'invalid_or_missing_output'


def test_forked_unified_retry_leaves_source_unchanged(tmp_path, monkeypatch):
    directory, config, _ = partial_detection_run(tmp_path, monkeypatch)
    original = {p: p.read_bytes() for p in directory.rglob('*') if p.is_file()}
    fake = FakeLLM()
    destination = tmp_path / 'fork'
    assert retry_saved(directory, config, output=destination, client=fake,
                       include_pending=True) == destination
    assert len(fake.requests) == 2
    assert all(p.read_bytes() == value for p, value in original.items())
    fork = read_json(destination / 'run.json')
    assert len(fork['jobs']) == 2
    assert fork['provenance']['selection'] == 'failed_and_pending_tasks'


def test_no_unfinished_jobs_makes_unified_retry_a_noop(tmp_path, monkeypatch):
    _, config = capsule(tmp_path, monkeypatch)
    directory = run(config, ['detection'], ['D0'], output=tmp_path / 'run', client=FakeLLM())
    fake = FakeLLM()
    retry_saved(directory, config, client=fake, include_pending=True)
    assert not fake.requests
    assert 'retry_history' not in read_json(directory / 'run.json')


def test_abandoned_running_state_is_recovered_without_manual_edits(tmp_path, monkeypatch):
    directory, config, manifest = partial_detection_run(tmp_path, monkeypatch)
    manifest['status'] = 'running'
    write_json(directory / 'run.json', manifest)
    fake = FakeLLM()
    retry_saved(directory, config, client=fake, include_pending=True)
    assert len(fake.requests) == 2
    saved = read_json(directory / 'run.json')
    assert saved['status'] == 'completed'
    assert saved['retry_history'][-1]['recovered_stale_run'] is True


@pytest.mark.parametrize('forked', [False, True])
def test_error_filter_retries_only_matching_failures_and_preserves_other_results(
        tmp_path, monkeypatch, forked):
    from eval.support.llm import LLMError
    sample, config = capsule(tmp_path, monkeypatch)
    good = FakeLLM()
    attempts = 0

    def initial(config, messages):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return good(config, messages)
        raise LLMError('provider_http_403' if attempts == 2 else 'provider_http_500')

    directory = run(config, ['detection', 'localization'],
                    selected_job_ids={j['job_id'] for j in make_jobs(
                        [sample], ['detection', 'localization'])[:3]},
                    output=tmp_path / 'source', client=initial)
    manifest = read_json(directory / 'run.json')
    results = [job_directory(directory, job) / 'result.json' for job in manifest['jobs']]
    originals = [p.read_bytes() for p in results]
    fake = FakeLLM()
    destination = tmp_path / 'fork' if forked else None
    output = retry_saved(directory, config, output=destination, client=fake,
                         error_filters=['api_error:provider_http_403'])
    assert len(fake.requests) == 1
    assert results[0].read_bytes() == originals[0]
    assert results[2].read_bytes() == originals[2]
    saved = read_json(output / 'run.json')
    audit = saved['provenance'] if forked else saved['retry_history'][-1]
    assert audit['error_filters'] == ['api_error:provider_http_403']
    assert audit['source_job_ids' if forked else 'job_ids'] == [manifest['jobs'][1]['job_id']]
    if forked:
        assert all(p.read_bytes() == old for p, old in zip(results, originals))
        assert len(saved['jobs']) == 1
    else:
        assert read_json(results[1])['status'] == 'evaluated'
        groups = read_json(output / 'summary.json')['groups']
        assert groups['localization/L0']['statuses'] == {'failed': 1}


def test_unmatched_error_filter_does_not_call_api_or_add_retry_history(tmp_path, monkeypatch):
    directory, config, _ = partial_detection_run(tmp_path, monkeypatch)
    original = (directory / 'run.json').read_bytes()
    fake = FakeLLM()
    retry_saved(directory, config, client=fake, error_filters=['api_error:provider_http_403'])
    assert not fake.requests
    assert (directory / 'run.json').read_bytes() == original


@pytest.mark.parametrize('forked', [False, True])
def test_level_filter_continues_only_r0_and_keeps_other_levels_untouched(
        tmp_path, monkeypatch, forked):
    _, config = capsule(tmp_path, monkeypatch)
    directory = run(config, ['repair', 'detection'],
                    output=tmp_path / 'repairs', mode='prepare')
    manifest = read_json(directory / 'run.json')
    r0, d0, d1 = [job_directory(directory, job) for job in manifest['jobs']]
    shutil.rmtree(d1)
    record = read_json(r0 / 'result.json')
    record['status'] = 'running'
    write_json(r0 / 'result.json', record)
    manifest['status'] = 'interrupted'
    write_json(directory / 'run.json', manifest)
    original_r0 = (r0 / 'result.json').read_bytes()
    original_d0 = {p: p.read_bytes() for p in d0.rglob('*') if p.is_file()}
    fake = FakeLLM()
    output = retry_saved(directory, config, levels=['R0'], include_pending=True,
                         output=tmp_path / 'fork' if forked else None,
                         client=fake, repair_evaluator=repair_ok)
    assert len(fake.requests) == 1
    assert all(p.read_bytes() == value for p, value in original_d0.items())
    assert not d1.exists()
    updated = read_json(output / 'run.json')
    audit = updated['provenance'] if forked else updated['retry_history'][-1]
    assert audit['levels'] == ['R0']
    assert audit['source_job_ids' if forked else 'job_ids'] == [manifest['jobs'][0]['job_id']]
    if forked:
        assert (r0 / 'result.json').read_bytes() == original_r0
        assert len(updated['jobs']) == 1
    else:
        assert updated['jobs'] == manifest['jobs']
        assert read_json(r0 / 'result.json')['status'] == 'evaluated'
        completed_bytes = (r0 / 'result.json').read_bytes()
        retry_saved(directory, config, levels=['R0'], include_pending=True, client=fake)
        assert len(fake.requests) == 1
        assert (r0 / 'result.json').read_bytes() == completed_bytes


def test_unknown_retry_level_is_rejected_without_changes(tmp_path, monkeypatch):
    directory, config, _ = partial_detection_run(tmp_path, monkeypatch)
    original = (directory / 'run.json').read_bytes()
    fake = FakeLLM()
    with pytest.raises(ValueError, match='levels must be present'):
        retry_saved(directory, config, levels=['R0'], include_pending=True, client=fake)
    assert not fake.requests
    assert (directory / 'run.json').read_bytes() == original


@pytest.mark.parametrize('flag,expected', [('--stream', True), ('--no-stream', False), (None, True)])
def test_cli_unified_retry_passes_selection_stream_and_timeout_settings(
        tmp_path, monkeypatch, capsys, flag, expected):
    directory, config, _ = partial_detection_run(tmp_path, monkeypatch)
    manifest = read_json(directory / 'run.json')
    manifest['config']['llm']['stream'] = True
    write_json(directory / 'run.json', manifest)
    monkeypatch.setenv('UNIFIED_TEST_KEY', 'PRIVATE_TEST_KEY')
    captured = {}

    def retry(path, current, **kwargs):
        captured.update(config=copy.deepcopy(current), **kwargs)
        return path.resolve()

    monkeypatch.setattr('eval.core.cli.retry_saved', retry)
    args = ['retry', '--run-dir', str(directory), '--include-pending',
            '--api-key-env', 'UNIFIED_TEST_KEY', '--api-timeout', '300', '--request-deadline', '900',
            '--error', 'api_error:provider_http_403', '--error', 'ValidationError',
            '--level', 'D0', '--level', 'D1']
    if flag:
        args.append(flag)
    assert main(args) == 0
    assert captured['include_pending'] is True
    assert captured['error_filters'] == ['api_error:provider_http_403', 'ValidationError']
    assert captured['levels'] == ['D0', 'D1']
    assert captured['config']['llm']['stream'] is expected
    assert captured['config']['llm']['api_key_env'] == 'UNIFIED_TEST_KEY'
    assert captured['config']['llm']['timeout_seconds'] == 300
    assert captured['config']['llm']['request_deadline_seconds'] == 900
    assert captured['config']['llm']['model'] == config['llm']['model']
    assert 'PRIVATE_TEST_KEY' not in capsys.readouterr().out
