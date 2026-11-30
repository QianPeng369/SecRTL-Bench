"""Retain verification evidence while reclaiming rebuildable tool artifacts."""
from contextlib import ExitStack
from pathlib import Path

from eval.support.eda import execution_lease

REPORT_SUFFIXES = {'.json', '.log', '.txt', '.csv', '.xml'}
CACHE_PATHS = ('execution/compile/obj', 'execution/compile/simulation.vvp',
               'execution/compile/dut.vvp', 'workspace')


def _prune_cache(path):
    if path.is_symlink():
        path.unlink()
    elif path.is_dir():
        for child in path.iterdir():
            _prune_cache(child)
        if not any(path.iterdir()):
            path.rmdir()
    elif path.is_file() and path.suffix.lower() not in REPORT_SUFFIXES:
        path.unlink()


def cleanup_repair_cache(evidence, *, finished=False):
    """Skip live tools and untracked incomplete attempts; never follow symlinks.

    ``finished`` is set by the evaluator's finally block after synchronous tool
    execution. Saved attempts need a completed report or inherited tool leases.
    """
    evidence = Path(evidence)
    if evidence.is_symlink() or not evidence.is_dir():
        return False
    try:
        candidates = [evidence / relative for relative in CACHE_PATHS]
        stages = [evidence / 'execution' / name for name in ('compile', 'run')]
        for path in candidates + stages:
            relative = path.relative_to(evidence)
            if any((evidence / Path(*relative.parts[:i])).is_symlink()
                   for i in range(1, len(relative.parts))):
                return False
        if not any(p.exists() or p.is_symlink() for p in candidates):
            return True
        # Completed reports also permit reclaiming artifacts produced before
        # tool leases were introduced. Untracked partial executions are kept.
        if not finished and not (evidence / 'package_result.json').is_file():
            if not any((stage / '.tool.lock').is_file() for stage in stages):
                return False
        with ExitStack() as leases:
            for stage in stages:
                if stage.is_symlink():
                    return False
                if stage.is_dir():
                    leases.enter_context(execution_lease(stage))
            for candidate in candidates:
                _prune_cache(candidate)
        return True
    except OSError:
        # Cleanup must not replace a verification verdict or an interruption.
        return False


def cleanup_job_cache(directory):
    directory = Path(directory)
    if directory.is_symlink():
        return
    evaluations = directory / 'evaluations'
    if evaluations.is_symlink() or not evaluations.is_dir():
        return
    for attempt in evaluations.iterdir():
        if attempt.is_dir() and not attempt.is_symlink():
            cleanup_repair_cache(attempt / 'repair_execution')
