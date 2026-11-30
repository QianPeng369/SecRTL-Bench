"""Fixed E0/E1 detection -> localization -> repair, with no oracle feedback."""
from pathlib import Path
import sys
if __package__ in {None, ''}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    __package__ = 'eval.tasks'
from ..core.common import write_json
from ..core.prompts import execute_stage


def execute(context, calls, directory):
    output = execute_stage('detection', context, calls, directory)
    write_json(directory / 'submission.json', output)
    if not output['detection']['has_vulnerability']:
        output.update(localization=[], repair_patch='')
        write_json(directory / 'submission.json', output)
        return output
    located = execute_stage('localization', context, calls, directory, history=output)
    output.update(located)
    write_json(directory / 'submission.json', output)
    repaired = execute_stage('repair', context, calls, directory, history=output)
    # Keep detection rationale separately rather than overwrite it with repair rationale.
    output['repair_rationale'] = repaired.pop('rationale', '')
    output.update(repaired)
    write_json(directory / 'submission.json', output)
    return output


if __name__ == '__main__':
    from ..core.cli import task_main
    raise SystemExit(task_main('end_to_end'))
