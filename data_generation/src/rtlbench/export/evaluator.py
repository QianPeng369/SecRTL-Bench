"""Grade patches by re-executing the frozen package, never by reference text equality."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import tempfile
from typing import Annotated, Literal

from pydantic import Field, StrictBool, model_validator

from rtlbench.dataset.corpus import contained
from rtlbench.schemas import StrictModel, Span, RunResult
from rtlbench.utils.build import normalize_build
from rtlbench.utils.patch import apply_unified_diff
from rtlbench.verification.impact import active_clean, functional_reasons, normal_functional_result
from rtlbench.verification.package import verify_package
from rtlbench.verification.worker import run_package, _hash_input_tree


class DetectionAnswer(StrictModel):
    has_vulnerability: StrictBool
    cwe_ids: list[str]
    confidence: Literal['high', 'medium', 'low'] = 'medium'


class RankedDetectionAnswer(DetectionAnswer):
    """Top-5 downstream protocol; keep the legacy construction answer unchanged.

    List position encodes descending model confidence. A no-finding decision has
    no CWE predictions; a finding must include exactly five distinct candidates.
    """

    cwe_ids: list[Annotated[str, Field(strict=True, pattern=r'^CWE-[1-9][0-9]*$')]] = Field(
        max_length=5)

    @model_validator(mode='after')
    def ranked_candidates(self):
        if len(set(self.cwe_ids)) != len(self.cwe_ids):
            raise ValueError('Ranked CWE candidates must be distinct')
        if self.has_vulnerability and len(self.cwe_ids) != 5:
            raise ValueError('A positive detection requires exactly five ranked CWE candidates')
        if not self.has_vulnerability and self.cwe_ids:
            raise ValueError('A no-finding detection must have an empty CWE ranking')
        return self


def evaluate_detection(answer: RankedDetectionAnswer, truth: dict) -> dict:
    """Score a ranked answer against detection labels, preserving prediction order.

    Top-k is a hit on any expected label, not exact set equality. No-finding
    answers receive no Top-k credit on positive instances. The old exact-set
    field is retained for consumers which still inspect it.
    """
    positive = truth['label'] in {'candidate_positive', 'known_positive'}
    expected = set(truth['cwe_ids'])
    predicted = answer.cwe_ids
    return {
        'expected_vulnerable': positive,
        'predicted_vulnerable': answer.has_vulnerability,
        'detection_correct': answer.has_vulnerability == positive,
        'detected': positive and answer.has_vulnerability,
        'expected_cwe_ids': sorted(expected),
        'predicted_cwe_ids': list(predicted),
        'cwe_match': set(predicted) == expected,
        **{f'cwe_top{k}_match': positive and answer.has_vulnerability
           and bool(expected.intersection(predicted[:k])) for k in (1, 3, 5)},
        'cwe_mapping_confirmed': truth.get('cwe_mapping_confirmed', False),
    }


class LocationAnswer(Span):
    description: str = ''


class TaskSubmission(StrictModel):
    detection: DetectionAnswer
    localization: list[LocationAnswer]
    repair_patch: str


class RepairEvaluation(StrictModel):
    patch_applied: bool
    compile_success: bool
    functional_pass: bool
    security_pass: bool
    verdict: Literal['accepted', 'rejected']
    reasons: list[str]
    evidence: dict


def apply_patch(rtl_dir: Path, patch_content: str, output_dir: Path,
                *, build: dict | None = None) -> tuple[bool, str]:
    try:
        compile_files = build['compile_files'] if build else [
            p.relative_to(rtl_dir).as_posix() for p in rtl_dir.rglob('*')
            if p.is_file() and p.suffix in {'.v', '.sv', '.vh', '.svh'}]
        names = list(dict.fromkeys(compile_files + (build.get('header_files', [])
                     + build.get('resources', []) if build else [])))
        originals = {name: contained(rtl_dir, name).read_text() for name in compile_files}
        patched = apply_unified_diff(originals, patch_content, set(compile_files))
        for name in names:
            target = contained(output_dir, name)
            target.parent.mkdir(parents=True, exist_ok=True)
            if name in patched:
                target.write_text(patched[name])
            else:
                shutil.copyfile(contained(rtl_dir, name), target)
        return True, ''
    except (ValueError, OSError, UnicodeError) as exc:
        return False, str(exc)


def run_verification(rtl_dir: Path, verification_dir: Path, build_config: dict,
                     timeout: int = 120, *, tools: Path | None = None,
                     logs: Path | None = None) -> dict:
    frozen = json.loads((verification_dir / 'frozen.json').read_text())
    revision = frozen['revision']
    verify_package(verification_dir, revision)
    tools = tools or Path(os.environ.get('RTLBENCH_EDA_BIN',
                                         '/root/Project/oss-cad-suite/bin'))
    if logs is None:
        with tempfile.TemporaryDirectory(prefix='rtlbench-grade-') as temporary:
            return run_verification(rtl_dir, verification_dir, build_config, timeout,
                                    tools=tools, logs=Path(temporary) / 'execution')
    return run_package(verification_dir, rtl_dir, normalize_build(build_config), tools, logs,
                       expected_revision=revision, timeout=timeout)


def compile_rtl(rtl_dir: Path, top_module: str, build_config: dict,
                timeout: int = 120) -> tuple[bool, str]:
    from rtlbench.utils.eda import compile_rtl as compile_dut
    with tempfile.TemporaryDirectory(prefix='rtlbench-compile-') as temporary:
        build = normalize_build(dict(build_config, top_module=top_module))
        tools = Path(os.environ.get('RTLBENCH_EDA_BIN',
                                    '/root/Project/oss-cad-suite/bin'))
        report = compile_dut(tools, rtl_dir, build,
                             Path(temporary), timeout=timeout)
        stderr = Path(report['stderr']).read_text() if report.get('stderr') else ''
        return report['execution_status'] == 'completed', stderr


def _sample_contract(sample_dir: Path) -> dict | None:
    try:
        value = json.loads((sample_dir / 'contract.json').read_text())
    except (OSError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def evaluate_repair(v_dir: Path, repair_patch: str, ground_truth_dir: Path,
                    build_config: dict, timeout: int = 120, *, tools: Path | None = None,
                    evidence_dir: Path | None = None) -> RepairEvaluation:
    build = normalize_build(build_config)
    contract = _sample_contract(ground_truth_dir)
    evidence, patch_ok = {}, False
    try:
        # New capsules bind submissions to the exact V while allowing a relocated public root.
        if (ground_truth_dir / 'manifest.json').exists():
            from rtlbench.export.benchmark import validate_sample
            manifest = validate_sample(ground_truth_dir)
            if _hash_input_tree(v_dir, build) != manifest['variants']['V']:
                raise ValueError('Submitted repair targets a different V payload')
        with tempfile.TemporaryDirectory(prefix='rtlbench-repair-') as temporary:
            repaired = Path(temporary) / 'rtl'
            repaired.mkdir()
            patch_ok, error = apply_patch(v_dir, repair_patch, repaired, build=build)
            if not patch_ok:
                raise ValueError('Patch application failed: ' + error)
            report = run_verification(repaired, ground_truth_dir / 'verification', build, timeout,
                                      tools=tools, logs=evidence_dir)
            evidence['report'] = report
            result = RunResult.model_validate(report['result'])
            compiled = (report.get('compile') or {}).get('execution_status') == 'completed'
            functional = (result.execution_status == 'completed'
                          and normal_functional_result(result) == 'passed'
                          and not functional_reasons(result, contract, 'R'))
            security = active_clean(report, contract, stage='R')
            reasons = []
            if not compiled: reasons.append('Compilation failed')
            if not functional: reasons.append('Functional verification failed or lacked measured coverage')
            if not security: reasons.append('Target security property was not established')
            accepted = compiled and functional and security
            return RepairEvaluation(patch_applied=True, compile_success=compiled,
                functional_pass=functional, security_pass=security,
                verdict='accepted' if accepted else 'rejected',
                reasons=reasons or ['Frozen functional/security checks passed in the declared finite scope'],
                evidence=evidence)
    except (ValueError, OSError, RuntimeError, KeyError) as exc:
        return RepairEvaluation(patch_applied=patch_ok, compile_success=False,
            functional_pass=False, security_pass=False, verdict='rejected', reasons=[str(exc)], evidence=evidence)


def score_submission(submission: dict, sample_dir: Path, *, v_dir: Path | None = None,
                      tools: Path | None = None, evidence_dir: Path | None = None,
                      timeout: int = 120, variant: str = 'V') -> dict:
    answer = TaskSubmission.model_validate(submission)
    truth = json.loads((sample_dir / 'ground_truth.json').read_text())
    build = json.loads((sample_dir / 'build.json').read_text())
    v_dir = v_dir or sample_dir
    if variant not in {'C', 'V'}:
        raise ValueError('Unknown private task variant')
    if variant == 'C':
        from rtlbench.export.benchmark import validate_sample
        manifest = validate_sample(sample_dir)
        if _hash_input_tree(v_dir, normalize_build(build)) != manifest['variants']['C']:
            raise ValueError('Negative view differs from the bound baseline')
        correct = (answer.detection.has_vulnerability is False
                   and not answer.detection.cwe_ids and not answer.localization and not answer.repair_patch)
        return {'detection_correct': not answer.detection.has_vulnerability,
                'cwe_match': not answer.detection.cwe_ids, 'localization_iou': None,
                'repair': {'verdict': 'not_applicable'}, 'scope': 'contract_scoped_negative',
                'end_to_end_passed': correct, 'provisional': truth.get('benchmark_admitted') is not True}
    predicted, actual = set(), set()
    for location in answer.localization:
        if location.file not in build['compile_files']:
            raise ValueError('Localization must refer to a declared RTL compile file')
        if location.end_line > len(contained(v_dir, location.file).read_text().splitlines()):
            raise ValueError('Localization exceeds the submitted RTL')
        predicted.update((location.file, line) for line in range(location.start_line, location.end_line + 1))
    for span in truth['localization']['causal_spans']:
        actual.update((span['file'], line) for line in range(span['start_line'], span['end_line'] + 1))
    iou = len(predicted & actual) / len(predicted | actual) if predicted | actual else 1.0
    confirmed = truth['localization'].get('causal_status') == 'confirmed_in_declared_scope'
    label = truth['detection']['label']
    positive = label in {'candidate_positive', 'known_positive'}
    detection = answer.detection.has_vulnerability == positive
    repair = evaluate_repair(v_dir, answer.repair_patch, sample_dir, build, timeout,
                             tools=tools, evidence_dir=evidence_dir)
    return {'detection_correct': detection,
            'cwe_match': set(answer.detection.cwe_ids) == set(truth['detection']['cwe_ids']),
            'localization_iou': iou if confirmed else None, 'candidate_change_span_iou': iou,
            'localization_status': truth['localization'].get('causal_status'),
            'repair': repair.model_dump(),
            'provisional': truth.get('benchmark_admitted') is not True,
            'end_to_end_passed': detection and confirmed and iou == 1 and repair.verdict == 'accepted'}


def self_check_sample(sample_dir: Path, output_dir: Path, *, tools: Path | None = None,
                       timeout: int = 120) -> dict:
    """Reload delivered artifacts and verify reference, alternate and rejecting controls."""
    from rtlbench.export.benchmark import validate_sample
    import difflib
    manifest = validate_sample(sample_dir)
    build = normalize_build(json.loads((sample_dir / 'build.json').read_text()))
    contract = _sample_contract(sample_dir)
    output_dir.mkdir(parents=True, exist_ok=False)
    verification = sample_dir / 'verification'
    v_report = run_verification(sample_dir, verification, build, timeout,
                                tools=tools, logs=output_dir / 'V')
    truth = json.loads((sample_dir / 'ground_truth.json').read_text())
    causality = truth.get('causality')
    from rtlbench.verification.causality import annotate_result
    v_check_report = (annotate_result(v_report, causality)
                      if isinstance(causality, dict) else v_report)
    ref = json.loads((sample_dir / 'baseline_ref.json').read_text())
    from rtlbench.export.benchmark import resolve_baseline_ref
    baseline = resolve_baseline_ref(sample_dir, ref)
    if _hash_input_tree(baseline, build) != manifest['variants']['C']:
        raise ValueError('Shared baseline no longer matches the capsule')
    c_report = run_verification(baseline, verification, build, timeout,
                                tools=tools, logs=output_dir / 'C')
    reference = (sample_dir / 'patches/repair.diff').read_text()
    originals = {n: contained(sample_dir, n).read_text() for n in build['compile_files']}
    restored = apply_unified_diff(originals, reference, set(originals))
    first = build['compile_files'][0]

    def diff(after):
        return ''.join(''.join(difflib.unified_diff(originals[n].splitlines(True), after[n].splitlines(True),
                        fromfile='a/' + n, tofile='b/' + n)) for n in originals if originals[n] != after[n])

    unrelated = dict(originals); unrelated[first] += '\n// Formatting-only control.\n'
    alternate = dict(restored); alternate[first] += '\n// Equivalent repaired implementation.\n'
    invalid = dict(originals); invalid[first] += '\nthis is deliberately invalid HDL ;\n'
    controls = {'reference': reference, 'empty': '', 'unrelated': diff(unrelated),
                'alternate': diff(alternate), 'compile_error': diff(invalid)}
    evaluations = {name: evaluate_repair(sample_dir, patch, sample_dir, build, timeout,
                   tools=tools, evidence_dir=output_dir / name).model_dump()
                   for name, patch in controls.items()}
    reference_report = evaluations['reference']['evidence'].get('report', {})
    identity_ok = reference_report.get('input_hashes') == manifest['variants']['R']
    c_model = RunResult.model_validate(c_report['result'])
    v_model = RunResult.model_validate(v_check_report['result'])
    from rtlbench.verification.impact import has_functional_failure
    directions = (c_model.execution_status == 'completed'
                  and c_model.property_result == 'no_violation_observed'
                  and not functional_reasons(c_model, contract, 'C')
                  and v_model.execution_status == 'completed'
                  and v_model.property_result == 'violated'
                  and not functional_reasons(v_model, contract, 'V')
                  and (not has_functional_failure(v_model)
                       or (isinstance(causality, dict)
                           and causality.get('status') == 'verified')))
    expected = {'reference': 'accepted', 'alternate': 'accepted', 'empty': 'rejected',
                'unrelated': 'rejected', 'compile_error': 'rejected'}
    result = {'passed': directions and identity_ok and all(evaluations[n]['verdict'] == v
                              for n, v in expected.items()),
              'reference_R_identity_matches': identity_ok, 'C': c_report, 'V': v_report,
              'controls': evaluations, 'benchmark_admitted': False,
              'limitations': ['Self-check validates execution and grader controls, not semantic admission.']}
    (output_dir / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    return result
