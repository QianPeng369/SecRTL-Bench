"""Independent D0/D1 detection execution."""
from pathlib import Path
import sys
if __package__ in {None, ''}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    __package__ = 'eval.tasks'
from ..core.prompts import execute_stage


def execute(context, calls, directory):
    return execute_stage('detection', context, calls, directory)


if __name__ == '__main__':
    from ..core.cli import task_main
    raise SystemExit(task_main('detection'))
