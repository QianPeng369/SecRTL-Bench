"""Independent L0/L1/L2 localization execution."""
from pathlib import Path
import sys
if __package__ in {None, ''}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    __package__ = 'eval.tasks'
from ..core.prompts import execute_stage


def execute(context, calls, directory):
    return execute_stage('localization', context, calls, directory)


if __name__ == '__main__':
    from ..core.cli import task_main
    raise SystemExit(task_main('localization'))
