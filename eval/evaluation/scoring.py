"""Score tasks independently; repair/end-to-end invoke the frozen EDA package."""
from __future__ import annotations
import time
from pathlib import Path

from eval.support.edits import edits_to_patch
from eval.support.evaluator import (RankedDetectionAnswer,
                                         evaluate_detection, evaluate_repair)
from eval.support.localization import localization_score
from .composite import composite_score
from .evidence import cleanup_repair_cache


def score(task, sample, output, config, directory, repair_evaluator=None):
    result = {}
    errors = {}
    if task in {'detection', 'end_to_end'}:
        try:
            answer = RankedDetectionAnswer.model_validate(output['detection'])
            result['detection'] = evaluate_detection(answer, sample.truth['detection'])
        except (ValueError, KeyError, TypeError):
            errors['detection'] = 'invalid_or_missing_output'
    if task in {'localization', 'end_to_end'}:
        early_stop = (task == 'end_to_end'
                      and output.get('detection', {}).get('has_vulnerability') is False
                      and not output.get('localization_raw', output.get('localization')))
        if early_stop:
            # The fixed pipeline adds [] after a negative detection; it is not
            # an executed localization answer and must not earn valid credit.
            errors['localization'] = 'not_reached'
        else:
            try:
                result['localization'] = localization_score(sample, output)
            except (ValueError, KeyError, TypeError):
                errors['localization'] = 'invalid_or_missing_output'
    if (task == 'end_to_end' and early_stop and not output.get('repair_patch')
            and not (output.get('repair') or {}).get('edits')):
        errors['repair'] = 'not_reached'
        result.update(verification_seconds=0.0, end_to_end_passed=False, errors=errors)
        result['composite'] = composite_score(result)
        return result
    if task in {'repair', 'end_to_end'}:
        start = time.monotonic()
        try:
            if 'repair_patch' in output and output['repair_patch'] is not None:
                patch = output['repair_patch']
                if not isinstance(patch, str):
                    raise ValueError('Patch must be text')
            else:
                patch = edits_to_patch(sample.path, sample.build, output['repair']['edits'])
            evaluation = (repair_evaluator or evaluate_repair)(
                sample.path, patch, sample.path, sample.build,
                tools=(Path(config['evaluation']['tools'])
                       if config['evaluation']['tools'] else None),
                timeout=config['evaluation']['timeout_seconds'],
                evidence_dir=directory / 'repair_execution')
            result['repair'] = evaluation.model_dump()
        except (ValueError, KeyError, TypeError):
            errors['repair'] = 'invalid_or_missing_patch'
        finally:
            cleanup_repair_cache(directory / 'repair_execution', finished=True)
        result['verification_seconds'] = time.monotonic() - start
        if task == 'end_to_end':
            result['end_to_end_passed'] = result.get('repair', {}).get('verdict') == 'accepted'
    result['errors'] = errors
    if task == 'end_to_end':
        result['composite'] = composite_score(result)
    return result
