"""Exclusive output ownership and recovery of abandoned execution state."""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from functools import wraps
import fcntl
import json
import os
from pathlib import Path
import socket

from .common import now, read_json, write_json

_HELD = ContextVar('rtlbench_output_locks', default=None)


class RunLockedError(RuntimeError):
    pass


def uninitialized_output(directory):
    """No initialized inputs or answers exist if only the initial temp file remains."""
    directory = Path(directory)
    return directory.is_dir() and {p.name for p in directory.iterdir()} <= {'run.json.tmp'}


def locked_directory(function):
    @wraps(function)
    def locked(directory, *args, **kwargs):
        with directory_lock(directory):
            return function(directory, *args, **kwargs)
    return locked


def _current_lock_file(stream, path):
    """An opener may still refer to an inode removed by the previous owner."""
    opened = os.fstat(stream.fileno())
    try:
        current = path.stat()
    except FileNotFoundError:
        return False
    return (opened.st_dev, opened.st_ino) == (current.st_dev, current.st_ino)


@contextmanager
def directory_lock(directory):
    """Remove the sibling lock after use without granting ownership of old inodes.

    Nested operations in this execution context can reuse a lock. Threads and
    other processes must acquire their own lock, even if a PID is reused.
    """
    directory = Path(directory).resolve()
    pid = os.getpid()
    owner = _HELD.get()
    held = owner[1] if owner and owner[0] == pid else frozenset()
    if directory in held:
        yield
        return
    directory.parent.mkdir(parents=True, exist_ok=True)
    path = directory.with_name('.' + directory.name + '.lock')
    while True:
        stream = path.open('a+', encoding='utf-8')
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if _current_lock_file(stream, path):
                break
        except BlockingIOError:
            stream.close()
            raise RunLockedError('Run directory is locked by an active process: ' + str(directory)) from None
        except BaseException:
            stream.close()
            raise
        # The previous owner removed this inode after we opened it. Reopen the
        # current path, so an old descriptor cannot bypass a new owner's lock.
        stream.close()
    with stream:
        token = _HELD.set((pid, held | {directory}))
        try:
            stream.seek(0)
            stream.truncate()
            json.dump({'pid': pid, 'host': socket.gethostname(), 'acquired_at': now()}, stream)
            stream.flush()
            yield
        finally:
            _HELD.reset(token)
            try:
                # The protected work has finished. Unlink while still owning
                # this inode; any opener of the old file must recheck its identity.
                if _current_lock_file(stream, path):
                    path.unlink()
            except OSError:
                # Cleanup failure must not replace a result or an interruption.
                # Leaving the file is harmless: ownership is released below.
                pass
            finally:
                fcntl.flock(stream, fcntl.LOCK_UN)


def mark_interrupted(directory, manifest=None, *, jobs=None):
    """Call only under the output lock, after its writer has stopped."""
    from .artifacts import job_directory
    from ..evaluation.summary import summarize
    from ..evaluation.evidence import cleanup_job_cache

    directory = Path(directory)
    if manifest is None:
        if not (directory / 'run.json').is_file():
            return
        manifest = read_json(directory / 'run.json')
        if manifest.get('status') != 'running':
            return
    for job in manifest['jobs'] if jobs is None else jobs:
        path = job_directory(directory, job) / 'result.json'
        if not path.is_file():
            continue
        record = read_json(path)
        if record.get('status') == 'running':
            record.update(status='interrupted', evaluated=False, error='execution_interrupted',
                          error_stage='interruption', ended_at=now())
            record.setdefault('cost', {})['usage_complete'] = False
            write_json(path, record)
        cleanup_job_cache(job_directory(directory, job))
    manifest.update(status='interrupted', updated_at=now())
    write_json(directory / 'run.json', manifest)
    summarize(directory)
