"""Grade ranked detections and repair patches using the frozen verification package."""
from __future__ import annotations
import json
from pathlib import Path
import shutil
import tempfile
from typing import Annotated, Literal
from pydantic import Field, StrictBool, model_validator
from eval.support.files import contained
from eval.support.schemas import StrictModel, RunResult
from eval.support.build import normalize_build
from eval.support.patch import apply_unified_diff
from eval.support.package import verify_package
from eval.support.worker import run_package, _hash_input_tree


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
    if logs is None:
        with tempfile.TemporaryDirectory(prefix='rtlbench-grade-') as temporary:
            return run_verification(rtl_dir, verification_dir, build_config, timeout,
                                    tools=tools, logs=Path(temporary) / 'execution')
    return run_package(verification_dir, rtl_dir, normalize_build(build_config), tools, logs,
                       expected_revision=revision, timeout=timeout)


def evaluate_repair(v_dir: Path, repair_patch: str, ground_truth_dir: Path,
                    build_config: dict, timeout: int = 120, *, tools: Path | None = None,
                    evidence_dir: Path | None = None) -> RepairEvaluation:
    build = normalize_build(build_config)
    evidence, patch_ok = {}, False
    try:
        # New capsules bind submissions to the exact V while allowing a relocated public root.
        if (ground_truth_dir / 'manifest.json').exists():
            from eval.support.benchmark import validate_sample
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
            functional = result.execution_status == 'completed' and result.functional_result == 'passed'
            security = (result.execution_status == 'completed'
                        and result.property_result == 'no_violation_observed'
                        and result.trigger_reached and result.checks > 0 and result.unknowns == 0)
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
