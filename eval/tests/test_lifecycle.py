"""Real process locks, interrupted execution and recovery without paid APIs."""
from contextlib import contextmanager
import multiprocessing
from pathlib import Path

import pytest

from eval.core.artifacts import organize_saved
from eval.core.common import read_json
from eval.core.lifecycle import directory_lock, RunLockedError
from eval.core.runner import evaluate_saved, retry_saved, run
from eval.evaluation.summary import summarize
from eval.tests.helpers import FakeLLM, capsule, repair_ok


@pytest.mark.parametrize('interruption', [None, RuntimeError, KeyboardInterrupt, SystemExit])
def test_output_lock_is_removed_after_normal_and_exceptional_exit(tmp_path, interruption):
    output = tmp_path / 'run'
    path = tmp_path / '.run.lock'

    def operation():
        with directory_lock(output):
            assert path.is_file()
            with directory_lock(output):
                assert path.is_file()
            assert path.is_file()
            if interruption:
                raise interruption()

    if interruption:
        with pytest.raises(interruption):
            operation()
    else:
        operation()
    assert not path.exists()
    with directory_lock(output):
        assert path.is_file()
    assert not path.exists()


def delayed_lock_acquisition(output, connection):
    """Pause after opening the lock but before flock, across real processes."""
    from eval.core import lifecycle
    original_flock = lifecycle.fcntl.flock
    first = True

    def delayed_flock(fd, operation):
        nonlocal first
        if first and operation == lifecycle.fcntl.LOCK_EX | lifecycle.fcntl.LOCK_NB:
            first = False
            connection.send('opened')
            if not connection.poll(15):
                raise RuntimeError('parent did not resume the lock acquisition')
            connection.recv()
        return original_flock(fd, operation)

    lifecycle.fcntl.flock = delayed_flock
    try:
        with lifecycle.directory_lock(output):
            connection.send('acquired')
            if not connection.poll(15):
                raise RuntimeError('parent did not release the lock holder')
            connection.recv()
    except lifecycle.RunLockedError:
        connection.send('blocked')
    finally:
        connection.close()


@pytest.mark.parametrize('replacement_owner', [False, True])
def test_opener_of_removed_lock_cannot_bypass_current_owner(tmp_path, replacement_owner):
    output = tmp_path / 'run'
    path = tmp_path / '.run.lock'
    context = multiprocessing.get_context('spawn')
    parent, child = context.Pipe()
    process = context.Process(target=delayed_lock_acquisition, args=(output, child))
    try:
        with directory_lock(output):
            process.start()
            child.close()
            assert parent.poll(15), 'contender failed to open the lock'
            assert parent.recv() == 'opened'
        assert not path.exists()
        if replacement_owner:
            with directory_lock(output):
                metadata = path.read_bytes()
                parent.send('continue')
                assert parent.poll(15), 'contender failed to check the new owner'
                assert parent.recv() == 'blocked'
                assert path.read_bytes() == metadata
        else:
            parent.send('continue')
            assert parent.poll(15), 'contender failed to reopen the removed lock'
            assert parent.recv() == 'acquired'
            with pytest.raises(RunLockedError):
                with directory_lock(output):
                    pytest.fail('contender did not lock the current inode')
            parent.send('release')
        process.join(5)
        assert process.exitcode == 0
        assert not path.exists()
    finally:
        if process.is_alive():
            process.kill()
            process.join(5)
        parent.close()


def test_lock_cleanup_error_preserves_result_and_releases_ownership(tmp_path, monkeypatch):
    output = tmp_path / 'run'
    path = tmp_path / '.run.lock'
    original_unlink = Path.unlink

    def denied_unlink(current, *args, **kwargs):
        if current == path:
            raise PermissionError('cleanup denied')
        return original_unlink(current, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(Path, 'unlink', denied_unlink)
        with directory_lock(output):
            assert path.is_file()
    assert path.exists()
    with directory_lock(output):
        pass
    assert not path.exists()


def hold_output_lock(output, connection):
    with directory_lock(output):
        connection.send('locked')
        connection.recv()


@contextmanager
def active_lock(output):
    context = multiprocessing.get_context('spawn')
    parent, child = context.Pipe()
    process = context.Process(target=hold_output_lock, args=(output, child))
    process.start()
    child.close()
    try:
        assert parent.poll(15), 'lock holder failed to start'
        assert parent.recv() == 'locked'
        yield process
    finally:
        if process.is_alive():
            parent.send('release')
        process.join(5)
        if process.is_alive():
            process.kill()
            process.join(5)
        parent.close()


def test_live_output_lock_blocks_generation_recovery_and_offline_writers(tmp_path, monkeypatch):
    _, config = capsule(tmp_path, monkeypatch)
    output = run(config, ['detection'], ['D0'], output=tmp_path / 'run', mode='prepare')
    before = {p: p.read_bytes() for p in output.rglob('*') if p.is_file()}
    fake = FakeLLM()
    operations = [
        lambda: run(config, ['detection'], ['D0'], output=output, client=fake),
        lambda: run(config, ['detection'], ['D0'], output=output,
                    retry_failed=True, client=fake),
        lambda: retry_saved(output, config, include_pending=True, client=fake),
        lambda: evaluate_saved(output),
        lambda: summarize(output),
        lambda: organize_saved(output),
    ]
    with active_lock(output):
        for operation in operations:
            with pytest.raises(RuntimeError, match='locked by an active process'):
                operation()
    assert fake.requests == []
    assert all(p.read_bytes() == content for p, content in before.items())
    retry_saved(output, config, include_pending=True, client=fake)
    assert len(fake.requests) == 1


def test_initial_run_cannot_create_output_owned_by_another_process(tmp_path, monkeypatch):
    _, config = capsule(tmp_path, monkeypatch)
    output = tmp_path / 'new_run'
    with active_lock(output):
        with pytest.raises(RuntimeError, match='locked by an active process'):
            run(config, ['detection'], ['D0'], output=output, client=FakeLLM())
    assert not output.exists()


def test_keyboard_interrupt_marks_state_and_preserves_validated_stages(tmp_path, monkeypatch):
    _, config = capsule(tmp_path, monkeypatch)
    output = tmp_path / 'run'
    first = FakeLLM()

    def client(config, messages):
        if first.requests:
            raise KeyboardInterrupt()
        return first(config, messages)

    with pytest.raises(KeyboardInterrupt):
        run(config, ['end_to_end'], ['E0'], output=output, client=client)
    manifest = read_json(output / 'run.json')
    folder = output / manifest['jobs'][0]['output_dir']
    assert manifest['status'] == 'interrupted'
    assert read_json(folder / 'result.json')['error'] == 'execution_interrupted'
    cached = (folder / 'stages/detection/validated.json').read_bytes()
    fake = FakeLLM()
    run(config, ['end_to_end'], ['E0'], output=output, client=fake, repair_evaluator=repair_ok)
    assert [stage for stage, _ in fake.requests] == ['localization', 'repair']
    assert (folder / 'stages/detection/validated.json').read_bytes() == cached


def blocked_run(root, connection):
    from pytest import MonkeyPatch
    with MonkeyPatch.context() as patch:
        _, config = capsule(Path(root), patch)
        fake = FakeLLM()

        def client(current, messages):
            if fake.requests:
                connection.send(config)
                connection.recv()
            return fake(current, messages)

        run(config, ['end_to_end'], ['E0'], output=Path(root) / 'run', client=client)


@pytest.mark.parametrize('signal', ['terminate', 'kill'])
def test_kernel_releases_lock_after_forced_exit_and_retry_recovers(tmp_path, monkeypatch, signal):
    context = multiprocessing.get_context('spawn')
    parent, child = context.Pipe()
    process = context.Process(target=blocked_run, args=(tmp_path, child))
    process.start()
    child.close()
    try:
        assert parent.poll(15), 'run failed to reach the blocked stage'
        config = parent.recv()
        output = tmp_path / 'run'
        manifest = read_json(output / 'run.json')
        folder = output / manifest['jobs'][0]['output_dir']
        cached = (folder / 'stages/detection/validated.json').read_bytes()
        assert manifest['status'] == 'running'
        with pytest.raises(RuntimeError, match='locked by an active process'):
            retry_saved(output, config, include_pending=True, client=FakeLLM())
        getattr(process, signal)()
        process.join(5)
        assert not process.is_alive()
        assert read_json(output / 'run.json')['status'] == 'running'
        monkeypatch.setattr('eval.core.data.validate_sample', lambda path: read_json(path / 'manifest.json'))
        fake = FakeLLM()
        run(config, ['end_to_end'], ['E0'], output=output, client=fake, repair_evaluator=repair_ok)
        saved = read_json(output / 'run.json')
        assert saved['status'] == 'completed'
        assert saved['retry_history'][-1]['recovered_stale_run'] is True
        assert [stage for stage, _ in fake.requests] == ['localization', 'repair']
        assert (folder / 'stages/detection/validated.json').read_bytes() == cached
    finally:
        if process.is_alive():
            process.kill()
        process.join(5)
        parent.close()




def test_batch_worker_cannot_append_logs_to_an_active_output(tmp_path, monkeypatch):
    from queue import Queue
    from eval.core import batch
    _, config = capsule(tmp_path, monkeypatch)
    entry = batch.BatchRun(name='model', config=config, task='detection', levels=['D0'],
                           output=tmp_path / 'run', selectors=None, limit=None,
                           mode='run', retry_failed=False, source='test')
    run(entry.config, [entry.task], entry.levels, output=entry.output, mode='prepare')
    log = entry.output / 'launcher.log'
    log.write_text('existing log\n')
    events = Queue()
    with active_lock(entry.output):
        batch._worker(entry, events)
    assert log.read_text() == 'existing log\n'
    assert 'run_directory_locked' in events.get_nowait()[2]
    assert events.get_nowait() == (entry.name, 1)
