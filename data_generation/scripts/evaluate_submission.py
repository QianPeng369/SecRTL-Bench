#!/usr/bin/env python3
"""Grade one model submission against a delivered V sample.

The model receives only the V RTL and public task context. This grader uses the
private ground truth and frozen verification package:

    detection    -> positive-instance detection and ranked CWE Top-1/3/5 hits
    localization -> compared with ground_truth.json causal/change spans
    repair       -> apply the model diff/edits to V, then run verification/

Usage:
    .venv/bin/python scripts/evaluate_submission.py \
      --sample data/20261019_001712/benchmarks/opencores_aes_cipher_top__544832af/samples_01_CWE-1431 \
      --submission /tmp/submission.json \
      --tools /root/Project/oss-cad-suite/bin \
      --output /tmp/evaluation.json

Submission JSON (repair_patch or repair.edits):
{
  "detection": {"has_vulnerability": true,
                "cwe_ids": ["CWE-1431", "CWE-203", "CWE-226", "CWE-1250", "CWE-1298"],
                "confidence": "high"},
  "localization": [{"file": "rtl/aes_cipher_top.v", "start_line": 183, "end_line": 183}],
  "repair_patch": "--- a/...\\n+++ b/...\\n@@ ...",
  "repair": {"edits": [{"file": "rtl/aes_cipher_top.v", "old": "...", "new": "..."}]}
}

CWE IDs are ordered by descending confidence: exactly five distinct candidates
for a finding, or [] for a no-finding decision. Final end_to_end_passed depends
only on the frozen repair verdict; intermediate detection/localization scores
are reported separately.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))

from rtlbench.agents.runtime import edits_to_patch
from rtlbench.dataset.corpus import contained
from rtlbench.export.benchmark import validate_sample
from rtlbench.export.evaluator import (
    RankedDetectionAnswer, LocationAnswer, evaluate_detection, evaluate_repair,
)


def _spans_to_lines(spans: list[dict]) -> set[tuple[str, int]]:
    lines = set()
    for span in spans:
        for line in range(int(span['start_line']), int(span['end_line']) + 1):
            lines.add((span['file'], line))
    return lines


def _functional_entries(sample: Path) -> list[str]:
    """Return the frozen functional-test entries for legacy and multi-file packages.

    New packages declare ``spec.functional_entries`` (``functional_tests_1.sv`` …).
    Older packages have no such field and contain the legacy ``functional_tests.sv``.
    Every declared entry must also be present in ``frozen.json`` and on disk; this
    prevents a grader from silently compiling only a subset of the functional tests.
    """
    verification = sample / 'verification'
    spec_path = verification / 'spec.json'
    frozen_path = verification / 'frozen.json'
    if not spec_path.is_file() or not frozen_path.is_file():
        return []
    spec = json.loads(spec_path.read_text())
    frozen = json.loads(frozen_path.read_text())
    entries = spec.get('functional_entries')
    if entries is None:
        entries = sorted(path.name for path in verification.glob('functional_tests*.sv'))
    if not isinstance(entries, list) or not all(
            isinstance(name, str) and name for name in entries):
        raise ValueError('spec.functional_entries must be a list of non-empty filenames')
    if not entries:
        raise ValueError('Verification package declares no functional test entry')
    frozen_files = set(frozen.get('files', []))
    missing = [name for name in entries
               if name not in frozen_files or not (verification / name).is_file()]
    if missing:
        raise ValueError('Functional test entries are missing from the frozen package: '
                         + ', '.join(missing))
    return entries


def _localization_score(sample: Path, build: dict, predicted: list[LocationAnswer],
                        actual_spans: list[dict]) -> dict:
    compile_files = set(build['compile_files'])
    valid = True
    predicted_lines = set()
    for item in predicted:
        if item.file not in compile_files:
            valid = False
            continue
        try:
            line_count = len(contained(sample, item.file).read_text().splitlines())
        except (OSError, ValueError):
            valid = False
            continue
        if item.end_line > line_count:
            valid = False
            continue
        for line in range(item.start_line, item.end_line + 1):
            predicted_lines.add((item.file, line))
    actual_lines = _spans_to_lines(actual_spans)
    union = predicted_lines | actual_lines
    intersection = predicted_lines & actual_lines
    iou = len(intersection) / len(union) if union else 1.0
    return {
        'valid': valid,
        'predicted_spans': [item.model_dump() for item in predicted],
        'ground_truth_spans': actual_spans,
        'exact_match': valid and predicted_lines == actual_lines,
        'iou': iou if valid else 0.0,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--sample', type=Path, required=True)
    parser.add_argument('--submission', type=Path, required=True)
    parser.add_argument('--tools', type=Path, default=Path('/root/Project/oss-cad-suite/bin'))
    parser.add_argument('--output', type=Path)
    parser.add_argument('--timeout', type=int, default=240)
    args = parser.parse_args()

    sample = args.sample.resolve()
    submission = json.loads(args.submission.read_text())
    truth = json.loads((sample / 'ground_truth.json').read_text())
    build = json.loads((sample / 'build.json').read_text())
    validate_sample(sample)
    functional_entries = _functional_entries(sample)

    # 1. Detection / CWE: ground truth is a candidate label, not yet admitted.
    detection = RankedDetectionAnswer.model_validate(submission['detection'])
    detection_result = evaluate_detection(detection, truth['detection'])

    # 2. Localization: compare predicted lines with ground-truth change spans.
    locations = [LocationAnswer.model_validate(item)
                 for item in submission.get('localization', [])]
    localization_result = _localization_score(
        sample, build, locations, truth['localization']['causal_spans'])
    localization_result['causal_status'] = truth['localization'].get('causal_status')

    # 3. Repair: model diff, or edits converted by the framework.
    repair_patch = submission.get('repair_patch')
    if not repair_patch:
        edits = (submission.get('repair') or {}).get('edits', [])
        try:
            repair_patch = edits_to_patch(sample, build, edits)
        except (ValueError, OSError, KeyError) as exc:
            repair_patch = ''
            repair_conversion_error = str(exc)
        else:
            repair_conversion_error = None
    else:
        repair_conversion_error = None
    output = (args.output or Path('/tmp') / (
        f'rtlbench_eval_{datetime.now().strftime("%Y%m%d_%H%M%S")}.json')).resolve()
    evidence_dir = output.parent / (output.stem + '_execution')
    if evidence_dir.exists():
        raise FileExistsError(f'Evidence directory exists: {evidence_dir}')
    evaluation = evaluate_repair(
        sample, repair_patch, sample, build, timeout=args.timeout,
        tools=args.tools, evidence_dir=evidence_dir)
    repair_result = evaluation.model_dump()
    if repair_conversion_error:
        repair_result['conversion_error'] = repair_conversion_error

    result = {
        'sample': str(sample),
        'sample_id': json.loads((sample / 'manifest.json').read_text()).get('sample_id'),
        'contract_id': json.loads((sample / 'manifest.json').read_text()).get('contract_id'),
        'cwe_id': truth['detection']['cwe_ids'][0] if truth['detection']['cwe_ids'] else None,
        'verification': {
            'functional_entries': functional_entries,
            'package_revision': json.loads(
                (sample / 'verification' / 'frozen.json').read_text()
            ).get('revision') if (sample / 'verification' / 'frozen.json').is_file() else None,
        },
        'detection': detection_result,
        'localization': localization_result,
        'repair': repair_result,
        'end_to_end_passed': evaluation.verdict == 'accepted',
        'provisional': truth.get('benchmark_admitted') is not True,
        'limitations': truth.get('limitations', []),
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + '\n')

    print(f"sample: {sample}")
    print(f"verification: functional_entries={functional_entries} "
          f"revision={result['verification']['package_revision']}")
    print(f"detection: correct={detection_result['detection_correct']} "
          f"detected={detection_result['detected']} "
          f"expected_vulnerable={detection_result['expected_vulnerable']} "
          f"predicted={detection.has_vulnerability}")
    print(f"cwe: top1={detection_result['cwe_top1_match']} "
          f"top3={detection_result['cwe_top3_match']} "
          f"top5={detection_result['cwe_top5_match']} "
          f"expected={detection_result['expected_cwe_ids']} "
          f"predicted_ranked={detection_result['predicted_cwe_ids']}")
    print(f"localization: valid={localization_result['valid']} "
          f"exact={localization_result['exact_match']} iou={localization_result['iou']:.4f}")
    print(f"repair: verdict={evaluation.verdict} compile={evaluation.compile_success} "
          f"functional={evaluation.functional_pass} security={evaluation.security_pass}")
    print(f"repair reasons: {evaluation.reasons}")
    print(f"end_to_end_passed: {result['end_to_end_passed']}")
    report = evaluation.evidence.get('report', {})
    if report:
        print(f"repair execution: {json.dumps(report.get('result', {}), ensure_ascii=False)}")
    print(f"result: {output}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
