"""Evidence-gated, hash-bound A3 checker review; this is not semantic proof."""
from __future__ import annotations

import hashlib
import json
import os
import uuid
from pathlib import Path
from typing import Literal

from pydantic import Field, StrictBool, StrictInt, model_validator

from rtlbench.dataset.corpus import contained, sha256
from rtlbench.schemas import RunResult, StrictModel
from rtlbench.verification.calibration import calibrate
from rtlbench.verification.impact import functional_reasons
from rtlbench.verification.package import verify_package
from rtlbench.verification.worker import _hash_input_tree, _sha256_json


_HASH = r'^[0-9a-f]{64}$'


class ReviewSpan(StrictModel):
    workspace: Literal['package', 'baseline', 'challenge']
    file: str = Field(min_length=1)
    start_line: StrictInt = Field(ge=1)
    end_line: StrictInt = Field(ge=1)

    @model_validator(mode='after')
    def ordered_span(self):
        if self.end_line < self.start_line:
            raise ValueError('Reversed review evidence span')
        return self


class DUTBinding(StrictModel):
    top_module: str = Field(min_length=1)
    observed_signals: list[str] = Field(min_length=1)
    evidence: list[ReviewSpan] = Field(min_length=1)

    @model_validator(mode='after')
    def cross_reference_sources(self):
        if not {'package', 'challenge'}.issubset({span.workspace for span in self.evidence}):
            raise ValueError('DUT binding evidence must cite package and challenge sources')
        return self


class CheckerObservation(StrictModel):
    dut_signal: str = Field(min_length=1)
    checker_condition: str = Field(min_length=1)
    evidence: list[ReviewSpan] = Field(min_length=1)

    @model_validator(mode='after')
    def cross_reference_sources(self):
        if not {'package', 'challenge'}.issubset({span.workspace for span in self.evidence}):
            raise ValueError('Checker observation must cite checker and challenge source')
        return self


class FunctionalCheck(StrictModel):
    description: str = Field(min_length=1)
    evidence: list[ReviewSpan] = Field(min_length=1)

    @model_validator(mode='after')
    def baseline_source(self):
        if 'baseline' not in {span.workspace for span in self.evidence}:
            raise ValueError('Functional check must cite baseline source')
        return self


class ChallengeEvidence(StrictModel):
    trigger_description: str = Field(min_length=1)
    violation_description: str = Field(min_length=1)
    trigger_reached: StrictBool
    checks: StrictInt = Field(gt=0)
    unknowns: StrictInt = Field(default=0, ge=0)
    trigger_evidence: list[ReviewSpan] = Field(min_length=1)
    violation_evidence: list[ReviewSpan] = Field(min_length=1)

    @model_validator(mode='after')
    def known_observation(self):
        if not self.trigger_reached:
            raise ValueError('Challenge trigger was not reached')
        if self.unknowns != 0:
            raise ValueError('Challenge review requires zero unknown observations')
        return self


class A3ReviewEvidence(StrictModel):
    package_revision: str = Field(pattern=_HASH)
    calibration_report_sha256: str = Field(pattern=_HASH)
    reviewer_id: str = Field(min_length=1)
    independent_from_package_author: StrictBool
    dut_binding: DUTBinding
    checker_observations: list[CheckerObservation] = Field(min_length=1)
    baseline_functional_checks: list[FunctionalCheck] = Field(min_length=1)
    challenge: ChallengeEvidence
    attestation: str = Field(min_length=1)

    @model_validator(mode='after')
    def independent_attestation(self):
        if not self.independent_from_package_author:
            raise ValueError('A3 reviewer must be independent from package author')
        if not self.reviewer_id.strip() or not self.attestation.strip():
            raise ValueError('Reviewer identity and attestation must be nonempty')
        return self


def _read_calibration(path: Path) -> tuple[dict, str]:
    raw = path.read_bytes()
    try:
        value = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError('Invalid calibration report JSON') from exc
    if not isinstance(value, dict):
        raise ValueError('Calibration report must be an object')
    return value, hashlib.sha256(raw).hexdigest()


def _validate_calibration(
    package_root: Path,
    baseline_root: Path,
    challenge_root: Path,
    build: dict,
    report: dict,
    expected_revision: str,
    review: A3ReviewEvidence,
) -> None:
    frozen = verify_package(package_root, expected_revision)
    if report.get('package_revision') != expected_revision:
        raise ValueError('Calibration package revision mismatch')
    if report.get('build_sha256') != _sha256_json(build):
        raise ValueError('Calibration build declaration mismatch')
    if report.get('package_hashes') != frozen.get('files'):
        raise ValueError('Calibration frozen-package hashes mismatch')
    baseline_hashes = _hash_input_tree(baseline_root, build)
    challenge_hashes = _hash_input_tree(challenge_root, build)
    if report.get('baseline_input_hashes') != baseline_hashes:
        raise ValueError('Calibration baseline input hashes mismatch')
    if report.get('challenge_input_hashes') != challenge_hashes:
        raise ValueError('Calibration challenge input hashes mismatch')
    for label in ('baseline', 'challenge'):
        run = report.get(label)
        if (not isinstance(run, dict) or run.get('package_revision') != expected_revision
                or run.get('package_verified') is not True):
            raise ValueError(f'Calibration {label} report is not package-bound')
    contract = json.loads((package_root / 'contract.json').read_text())
    calculated = calibrate(report['baseline'], report['challenge'], contract)
    stored = report.get('calibration')
    if not isinstance(stored, dict) or stored.get('execution_calibrated') is not True:
        raise ValueError('Execution calibration is incomplete')
    # V3.5 reports carry an explicit policy label.  Legacy V3.4 calibration
    # reports were stricter (normal function had to pass), so they remain
    # acceptable without retroactively applying the new causal policy.
    if stored.get('calibration_policy') == calculated['calibration_policy']:
        if stored != calculated:
            raise ValueError('Calibration classification does not match execution results')
    elif not calculated['execution_calibrated']:
        raise ValueError('Execution calibration is incomplete under the current policy')
    baseline_result = report['baseline'].get('result', {})
    challenge_result = report['challenge'].get('result', {})
    baseline_model = RunResult.model_validate(baseline_result)
    if (baseline_model.execution_status != 'completed'
            or functional_reasons(baseline_model, contract, 'C')):
        raise ValueError('Baseline functional result is not passing')
    if (review.challenge.checks != challenge_result.get('checks')
            or review.challenge.unknowns != challenge_result.get('unknowns')
            or review.challenge.trigger_reached != challenge_result.get('trigger_reached')):
        raise ValueError('Reviewed challenge counts/trigger do not match calibration result')
    fingerprint = _sha256_json({
        'package_revision': expected_revision,
        'build_sha256': _sha256_json(build),
        'package_hashes': frozen['files'],
        'baseline_input_hashes': baseline_hashes,
        'challenge_input_hashes': challenge_hashes,
        'baseline_result': report['baseline'].get('result'),
        'challenge_result': report['challenge'].get('result'),
        'calibration': (calculated
                        if stored.get('calibration_policy') == calculated['calibration_policy']
                        else stored),
    })
    if report.get('calibration_fingerprint') != fingerprint:
        raise ValueError('Calibration fingerprint mismatch')


def _ensure_separate(paths: list[Path]) -> None:
    values = [path.resolve() for path in paths]
    for index, left in enumerate(values):
        for right in values[index + 1:]:
            if left == right or left in right.parents or right in left.parents:
                raise ValueError('A3 review inputs and output must be separate workspaces')


def _validate_spans(evidence: A3ReviewEvidence, roots: dict[str, Path]) -> None:
    spans = []
    spans.extend(evidence.dut_binding.evidence)
    for observation in evidence.checker_observations:
        spans.extend(observation.evidence)
    for check in evidence.baseline_functional_checks:
        spans.extend(check.evidence)
    spans.extend(evidence.challenge.trigger_evidence)
    spans.extend(evidence.challenge.violation_evidence)
    for span in spans:
        root = roots[span.workspace]
        source = contained(root, span.file)
        if not source.is_file():
            raise ValueError('Review evidence references a missing source file')
        line_count = len(source.read_text(errors='replace').splitlines())
        if span.end_line > line_count:
            raise ValueError('Review evidence span exceeds source file')


def review_a3_package(
    package_root: Path,
    calibration_report: Path,
    baseline_dut_root: Path,
    challenge_dut_root: Path,
    build: dict,
    evidence: dict,
    output: Path,
    *,
    expected_revision: str,
) -> dict:
    """Record independently attested A3 review claims against exact inputs.

    This gate validates provenance, evidence references and completeness only. Human
    review claims remain claims; arbitrary HDL checker semantics are not proven here.
    """
    package_root = package_root.resolve()
    calibration_report = calibration_report.resolve()
    baseline_dut_root = baseline_dut_root.resolve()
    challenge_dut_root = challenge_dut_root.resolve()
    output = output.resolve()
    if not isinstance(build, dict):
        raise TypeError('Build declaration must be an object')
    review = A3ReviewEvidence.model_validate(evidence)
    if not build:
        raise ValueError('Build declaration must not be empty')
    if output.exists():
        raise FileExistsError('A3 review evidence already exists; preserve prior review')
    _ensure_separate([package_root, baseline_dut_root, challenge_dut_root,
                      calibration_report.parent, output])
    if review.package_revision != expected_revision:
        raise ValueError('Review package revision mismatch')
    frozen = verify_package(package_root, expected_revision)
    spec = json.loads(contained(package_root, 'spec.json').read_text())
    if review.dut_binding.top_module != spec.get('top_module'):
        raise ValueError('Reviewed DUT top does not match frozen package top')
    if review.dut_binding.top_module != build.get('top_module'):
        raise ValueError('Reviewed DUT top does not match build top')
    observed = {item.dut_signal for item in review.checker_observations}
    if not observed.issubset(set(review.dut_binding.observed_signals)):
        raise ValueError('Checker observations are not included in reviewed DUT binding')

    report, report_hash = _read_calibration(calibration_report)
    if review.calibration_report_sha256 != report_hash:
        raise ValueError('Calibration report hash mismatch')
    _validate_calibration(package_root, baseline_dut_root, challenge_dut_root,
                          build, report, expected_revision, review)
    roots = {
        'package': package_root,
        'baseline': baseline_dut_root,
        'challenge': challenge_dut_root,
    }
    _validate_spans(review, roots)
    compile_files = set(build.get('compile_files', []))
    checker_entry = spec.get('checker_entry')
    for observation in review.checker_observations:
        package_sources = {span.file for span in observation.evidence
                           if span.workspace == 'package'}
        challenge_sources = {span.file for span in observation.evidence
                             if span.workspace == 'challenge'}
        if checker_entry not in package_sources:
            raise ValueError('Checker observation must cite the frozen checker entry')
        if not (challenge_sources & compile_files):
            raise ValueError('Checker observation must cite a compiled challenge source')
    for item in review.baseline_functional_checks:
        if not ({span.file for span in item.evidence} & compile_files):
            raise ValueError('Baseline functional check must cite a compiled DUT source')
    challenge_sources = {
        span.file for span in review.challenge.trigger_evidence + review.challenge.violation_evidence
        if span.workspace == 'challenge'
    }
    if not (challenge_sources & compile_files):
        raise ValueError('Challenge evidence must cite a compiled DUT source')

    result = {
        'package_revision': expected_revision,
        'calibration_report_sha256': report_hash,
        'package_hashes': frozen['files'],
        'baseline_input_hashes': report['baseline_input_hashes'],
        'challenge_input_hashes': report['challenge_input_hashes'],
        'checker_review_status': 'reviewed_candidate',
        'review_evidence': review.model_dump(),
        'limitations': [
            'Review evidence is an independently attested human claim, not an automated proof.',
            'Arbitrary SystemVerilog checker semantics and causal validity are not established.',
            'Finite simulation is not an unbounded security proof.',
        ],
        'benchmark_admitted': False,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_name(f'.{output.name}.{uuid.uuid4().hex}.tmp')
    try:
        with temporary.open('x') as handle:
            json.dump(result, handle, indent=2)
            handle.write('\n')
            handle.flush()
            os.fsync(handle.fileno())
        # A hard link gives no-replace atomic publication on the same filesystem.
        os.link(temporary, output)
    finally:
        temporary.unlink(missing_ok=True)
    return result
