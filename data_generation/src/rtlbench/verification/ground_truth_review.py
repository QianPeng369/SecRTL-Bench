"""Independent review gate for candidate causal Ground Truth records.

This module validates bindings and review completeness. It cannot establish that
human causal claims are semantically correct or prove the HDL behavior.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from pathlib import Path
from typing import Literal

from pydantic import Field, StrictBool, model_validator

from rtlbench.schemas import RunResult, StrictModel
from rtlbench.verification.causality import annotate_result
from rtlbench.verification.impact import (
    functional_reasons, has_functional_failure, normal_functional_result,
)
from rtlbench.verification.package import verify_package

_HASH = r'^[0-9a-f]{64}$'
_REQUIRED_CLAIMS = {'cvr_chain', 'causal_localization', 'independent_repair'}


def _canonical(value: object) -> str:
    try:
        return json.dumps(value, sort_keys=True, separators=(',', ':'),
                          ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValueError('Ground Truth review inputs must be bounded JSON data') from exc


def _hash(value: object) -> str:
    return hashlib.sha256(_canonical(value).encode('utf-8')).hexdigest()


class GroundTruthSpan(StrictModel):
    role: Literal['causal', 'manifestation', 'repair']
    file: str = Field(min_length=1)
    file_sha256: str = Field(pattern=_HASH)
    evidence_refs: list[str] = Field(min_length=1)


class InterventionOperation(StrictModel):
    kind: Literal['rollback', 'forward']
    target_file: str = Field(min_length=1)
    target_sha256: str = Field(pattern=_HASH)
    witness_sha256: str = Field(pattern=_HASH)
    active_dependency_sha256: str = Field(pattern=_HASH)
    evidence_refs: list[str] = Field(min_length=1)


class InterventionRecord(StrictModel):
    intervention_id: str = Field(min_length=1)
    kind: Literal['rollback', 'forward']
    source_role: Literal['C', 'V']
    package_revision: str = Field(pattern=_HASH)
    source_variant_sha256: str = Field(pattern=_HASH)
    output_variant_sha256: str = Field(pattern=_HASH)
    source_input_hashes: dict[str, str]
    operation: InterventionOperation
    intervention_sha256: str = Field(pattern=_HASH)
    source_report_sha256: str = Field(pattern=_HASH)
    report: dict
    report_sha256: str = Field(pattern=_HASH)

    @model_validator(mode='after')
    def report_binding(self):
        if _hash(self.report) != self.report_sha256:
            raise ValueError('Causal intervention report hash mismatch')
        if self.report.get('package_revision') != self.package_revision:
            raise ValueError('Causal intervention package revision mismatch')
        if self.report.get('package_verified') is not True:
            raise ValueError('Causal intervention package verification is missing')
        if self.report.get('benchmark_admitted') is not False:
            raise ValueError('Causal intervention report has an unsupported admission claim')
        if _hash(self.source_input_hashes) != self.source_variant_sha256:
            raise ValueError('Causal intervention source variant hash mismatch')
        if _hash(self.operation.model_dump()) != self.intervention_sha256:
            raise ValueError('Causal intervention operation hash mismatch')
        output_input_hashes = self.report.get('input_hashes')
        if (not isinstance(output_input_hashes, dict) or not output_input_hashes
                or self.report.get('input_hashes_before') != output_input_hashes
                or self.report.get('input_hashes_after') != output_input_hashes):
            raise ValueError('Causal intervention output inputs are missing or changed')
        if any(not isinstance(name, str) or not name or not isinstance(digest, str)
               or len(digest) != 64 or any(char not in '0123456789abcdef' for char in digest)
               for hashes in (self.source_input_hashes, output_input_hashes)
               for name, digest in hashes.items()):
            raise ValueError('Causal intervention input hashes are invalid')
        if _hash(output_input_hashes) != self.output_variant_sha256:
            raise ValueError('Causal intervention output variant hash mismatch')
        try:
            result = RunResult.model_validate(self.report.get('result', {}))
        except Exception as exc:
            raise ValueError('Causal intervention report has an invalid normalized result') from exc
        expected_property = 'no_violation_observed' if self.kind == 'rollback' else 'violated'
        causality = self.report.get('causality')
        if self.kind == 'rollback':
            # R must restore normal behavior; defensive security behavior may remain,
            # but no target/attack functional anomaly and no unrelated damage may remain.
            functional_ok = (
                normal_functional_result(result) == 'passed'
                and not has_functional_failure(result)
                and result.functional_impact_type not in {
                    'target_related_anomaly', 'unrelated_damage'}
            )
        else:
            # A forward C->V intervention may reproduce the target anomaly only when
            # its own deterministic causality record is verified.  A missing record
            # is never treated as verified.
            functional_ok = (
                not has_functional_failure(result)
                or (isinstance(causality, dict)
                    and causality.get('status') == 'verified'
                    and causality.get('functional_failure_class')
                    == 'target_related_functional_violation')
            )
        if (result.execution_status != 'completed'
                or not functional_ok
                or result.property_result != expected_property
                or not result.trigger_reached or result.checks <= 0 or result.unknowns != 0):
            raise ValueError('Causal intervention result is incomplete or does not match its direction')
        expected_role = 'V' if self.kind == 'rollback' else 'C'
        if self.source_role != expected_role:
            raise ValueError('Causal intervention source role does not match its direction')
        if self.output_variant_sha256 == self.source_variant_sha256:
            raise ValueError('Causal intervention must bind a distinct output variant')
        if (self.report.get('variant_hashes') != {
                'source': self.source_variant_sha256,
                'output': self.output_variant_sha256,
            }
                or self.report.get('intervention_sha256') != self.intervention_sha256
                or self.report.get('source_report_sha256') != self.source_report_sha256):
            raise ValueError('Causal intervention variants or provenance are not report-bound')
        return self


class ReviewFinding(StrictModel):
    claim: Literal['cvr_chain', 'causal_localization', 'independent_repair']
    outcome: Literal['supported', 'contradicted', 'insufficient']
    rationale: str = Field(min_length=1)
    evidence_refs: list[str] = Field(min_length=1)


class GroundTruthReviewerAttestation(StrictModel):
    reviewer_id: str = Field(min_length=1)
    independent_from_contributors: StrictBool
    findings: list[ReviewFinding] = Field(min_length=1)
    attestation: str = Field(min_length=1)

    @model_validator(mode='after')
    def complete_findings(self):
        if not self.reviewer_id.strip() or not self.attestation.strip():
            raise ValueError('Reviewer identity and attestation must be nonempty')
        claims = [finding.claim for finding in self.findings]
        if len(set(claims)) != len(claims) or set(claims) != _REQUIRED_CLAIMS:
            raise ValueError('Ground Truth review must cover each required claim exactly once')
        return self


def _phase_result(report: object, label: str, revision: str) -> dict:
    if not isinstance(report, dict):
        raise ValueError(f'{label} report must be an object')
    if (report.get('package_revision') != revision
            or report.get('benchmark_admitted') is not False):
        raise ValueError(f'{label} report is stale or has an unsupported admission claim')
    try:
        result = RunResult.model_validate(report.get('result', {})).model_dump()
    except Exception as exc:
        raise ValueError(f'{label} report has an invalid normalized result') from exc
    if result['execution_status'] != 'completed':
        raise ValueError(f'{label} report is incomplete')
    return result


def _check_cvr(candidate: dict, cvr: dict, revision: str,
               contract: dict | None = None) -> dict[str, dict]:
    if cvr.get('package_revision') != revision or cvr.get('benchmark_admitted') is not False:
        raise ValueError('C/V/R bundle is stale or has an unsupported admission claim')
    reports = {label: cvr.get(label) for label in ('C', 'V', 'R')}
    results = {label: _phase_result(report, label, revision)
               for label, report in reports.items()}
    c, v, r = (results[label] for label in ('C', 'V', 'R'))
    c_model, v_model, r_model = (RunResult.model_validate(item) for item in (c, v, r))
    causality = candidate.get('causality')
    v_check_model = v_model
    if isinstance(causality, dict):
        v_check_model = RunResult.model_validate(
            annotate_result({'result': v}, causality)['result'])
    if c['property_result'] != 'no_violation_observed' or functional_reasons(c_model, contract, 'C'):
        raise ValueError('C evidence is not an active, clean functional baseline')
    if v['property_result'] != 'violated' or functional_reasons(v_check_model, contract, 'V'):
        raise ValueError('V evidence is not a functional target violation')
    if has_functional_failure(v_model) and (
            not isinstance(causality, dict) or causality.get('status') != 'verified'):
        raise ValueError('V functional failure lacks independent verified causality')
    if r['property_result'] != 'no_violation_observed' or functional_reasons(r_model, contract, 'R'):
        raise ValueError('R evidence is not an active, clean functional repair')
    detection = candidate.get('detection')
    if not isinstance(detection, dict):
        raise ValueError('Candidate Ground Truth lacks C/V/R detection evidence')
    for phase, key in (('C', 'c_result'), ('V', 'v_result'), ('R', 'r_result')):
        try:
            normalized = RunResult.model_validate(detection.get(key)).model_dump()
        except Exception as exc:
            raise ValueError(f'Candidate Ground Truth {phase} result is malformed') from exc
        if normalized != results[phase]:
            raise ValueError(f'Candidate Ground Truth {phase} result differs from bound evidence')
    return results


def _check_repair(candidate: dict, repair_evidence: dict, revision: str,
                  cvr: dict) -> None:
    if (repair_evidence.get('package_revision') != revision
            or repair_evidence.get('benchmark_admitted') is not False
            or repair_evidence.get('status') != 'repair_success'):
        raise ValueError('Independent repair evidence is incomplete or stale')
    if repair_evidence.get('V') != cvr.get('V') or repair_evidence.get('R') != cvr.get('R'):
        raise ValueError('Repair evidence V/R reports do not match reviewed C/V/R evidence')
    repair = repair_evidence.get('repair')
    if not isinstance(repair, dict) or not repair.get('modified_files'):
        raise ValueError('Independent repair evidence has no applied repair')
    if candidate.get('repair') != repair:
        raise ValueError('Candidate Ground Truth repair evidence does not match the bound repair')


def _check_intervention_sources(interventions: list[InterventionRecord], cvr: dict) -> None:
    for item in interventions:
        source_report = cvr.get(item.source_role)
        if not isinstance(source_report, dict):
            raise ValueError('Causal intervention source report is missing')
        source_hashes = source_report.get('input_hashes')
        if (not isinstance(source_hashes, dict) or not source_hashes
                or source_hashes != item.source_input_hashes
                or _hash(source_hashes) != item.source_variant_sha256):
            raise ValueError('Causal intervention source variant does not match C/V evidence')
        if (item.report.get('source_report_sha256') != _hash(source_report)
                or item.source_report_sha256 != _hash(source_report)):
            raise ValueError('Causal intervention is not bound to its C/V source report')


def _check_localization(
    candidate: dict,
    interventions: list[InterventionRecord],
    cvr: dict,
    frozen: dict,
) -> None:
    localization = candidate.get('localization')
    if not isinstance(localization, dict):
        raise ValueError('Candidate Ground Truth localization must be an object')
    if localization.get('causal_status') != 'confirmed_in_declared_scope':
        raise ValueError('Causal localization is not confirmed in a declared scope')
    spans = localization.get('spans')
    if not isinstance(spans, list) or not spans:
        raise ValueError('Localization must separate causal and manifestation spans')
    parsed = [GroundTruthSpan.model_validate(span) for span in spans]
    roles = {span.role for span in parsed}
    if not {'causal', 'manifestation'}.issubset(roles):
        raise ValueError('Localization requires distinct causal and manifestation spans')

    phase_hashes = {}
    for phase in ('C', 'V', 'R'):
        report = cvr.get(phase)
        hashes = report.get('input_hashes') if isinstance(report, dict) else None
        if (not isinstance(hashes, dict) or not hashes
                or report.get('input_hashes_before') != hashes
                or report.get('input_hashes_after') != hashes
                or any(not isinstance(name, str) or not name or not isinstance(digest, str)
                       or not re.fullmatch(_HASH, digest) for name, digest in hashes.items())):
            raise ValueError(f'{phase} localization source hashes are missing or inconsistent')
        phase_hashes[phase] = hashes

    repair_files = candidate.get('repair', {}).get('modified_files', [])
    if not repair_files or not any(
        span.role == 'repair' and span.file in repair_files for span in parsed
    ):
        raise ValueError('Localization requires a repair span for an applied repair file')
    package_hashes = frozen.get('files', {})
    for span in parsed:
        path = Path(span.file)
        if path.is_absolute() or '\\\\' in span.file or '..' in path.parts:
            raise ValueError('Localization span path is unsafe')
        if span.role == 'causal':
            matches = phase_hashes['V'].get(span.file) == span.file_sha256
        elif span.role == 'repair':
            matches = (span.file in repair_files
                       and phase_hashes['R'].get(span.file) == span.file_sha256)
        else:
            matches = (
                package_hashes.get(span.file) == span.file_sha256
                or any(hashes.get(span.file) == span.file_sha256
                       for hashes in phase_hashes.values())
            )
        if not matches:
            raise ValueError(f'{span.role.title()} localization span is not bound to source bytes')

    intervention_ids = {item.intervention_id for item in interventions}
    for span in parsed:
        if span.role == 'causal' and not intervention_ids.issubset(set(span.evidence_refs)):
            raise ValueError('Causal span must cite both rollback and forward interventions')


def _write_new_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f'.{path.name}.{uuid.uuid4().hex}.tmp')
    try:
        with temporary.open('x', encoding='utf-8') as handle:
            json.dump(value, handle, ensure_ascii=False, indent=2, sort_keys=True)
            handle.write('\n')
            handle.flush()
            os.fsync(handle.fileno())
        os.link(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def review_ground_truth_candidate(
    candidate: dict,
    *,
    cvr_evidence: dict,
    repair_evidence: dict,
    interventions: list[dict],
    reviewer_evidence: dict,
    contributor_ids: list[str],
    package_root: Path,
    expected_revision: str,
    output: Path,
) -> dict:
    """Record an independent, hash-bound review of a causal GT candidate.

    A ``reviewed_candidate`` result only means the supplied attestation supports
    the named claims and all structural/hash bindings validate. It does not prove
    those human claims, establish global causality, or admit a benchmark.
    """
    if not isinstance(candidate, dict) or candidate.get('status') != 'candidate':
        raise ValueError('Only candidate Ground Truth can be reviewed')
    if candidate.get('benchmark_admitted') is not False:
        raise ValueError('Candidate Ground Truth has an unsupported admission claim')
    if (not isinstance(expected_revision, str) or len(expected_revision) != 64
            or any(char not in '0123456789abcdef' for char in expected_revision)):
        raise ValueError('Invalid expected package revision')
    if not isinstance(contributor_ids, list) or not contributor_ids or any(
        not isinstance(item, str) or not item.strip() for item in contributor_ids
    ):
        raise ValueError('Contributor identities are required for independence review')
    package_root = Path(package_root).resolve()
    output = Path(output).resolve()
    frozen = verify_package(package_root, expected_revision)
    contract = json.loads((package_root / 'contract.json').read_text())
    if candidate.get('contract_cwe') != contract.get('cwe_id'):
        raise ValueError('Candidate Ground Truth Contract does not match the frozen package')

    _check_cvr(candidate, cvr_evidence, expected_revision, contract)
    _check_repair(candidate, repair_evidence, expected_revision, cvr_evidence)
    parsed_interventions = [InterventionRecord.model_validate(item) for item in interventions]
    kinds = [item.kind for item in parsed_interventions]
    if len(parsed_interventions) < 2 or set(kinds) != {'rollback', 'forward'} or len(set(kinds)) != len(kinds):
        raise ValueError('Causal review requires one rollback and one forward intervention')
    if any(item.package_revision != expected_revision for item in parsed_interventions):
        raise ValueError('Causal intervention package revision mismatch')
    _check_intervention_sources(parsed_interventions, cvr_evidence)
    _check_localization(candidate, parsed_interventions, cvr_evidence, frozen)

    reviewer = GroundTruthReviewerAttestation.model_validate(reviewer_evidence)
    if not reviewer.independent_from_contributors:
        raise ValueError('Ground Truth reviewer must attest independence from contributors')
    if reviewer.reviewer_id in set(contributor_ids):
        raise ValueError('Ground Truth reviewer is listed as a contributor')
    findings = {item.claim: item.outcome for item in reviewer.findings}
    if any(value == 'contradicted' for value in findings.values()):
        status = 'rejected_candidate'
    elif any(value == 'insufficient' for value in findings.values()):
        status = 'unresolved'
    else:
        status = 'reviewed_candidate'

    bound_inputs = {
        'candidate_sha256': _hash(candidate),
        'cvr_evidence_sha256': _hash(cvr_evidence),
        'repair_evidence_sha256': _hash(repair_evidence),
        'interventions_sha256': _hash([item.model_dump() for item in parsed_interventions]),
        'reviewer_evidence_sha256': _hash(reviewer.model_dump()),
        'package_revision': expected_revision,
        'package_hashes': frozen['files'],
    }
    result = {
        'status': status,
        'reviewer_id': reviewer.reviewer_id,
        'review_findings': [item.model_dump() for item in reviewer.findings],
        'review_attestation': reviewer.attestation,
        'independence_attested': True,
        'bound_inputs': bound_inputs,
        'limitations': [
            'Independent review and causal interpretation are human attestations, not programmatically proven facts.',
            'Finite interventions support only the declared tested scope and do not establish a unique or global root cause.',
            'This reviewed candidate is not an admission decision or formal security proof.',
        ],
        'benchmark_admitted': False,
    }
    _write_new_json(output, result)
    return result
