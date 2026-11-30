"""Fail-closed generation of independent public task views and private labels."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import uuid
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from rtlbench.dataset.corpus import contained, sha256
from rtlbench.schemas import RunResult
from rtlbench.verification.causality import annotate_result
from rtlbench.verification.impact import (
    functional_reasons, has_functional_failure, impact_record,
)
from rtlbench.verification.ground_truth_review import (
    GroundTruthReviewerAttestation,
    GroundTruthSpan,
    InterventionRecord,
)
from rtlbench.verification.package import verify_package


_TASKS = ('Detection', 'Localization', 'Repair')
_FORBIDDEN_KEYS = {
    'cwe', 'cwe_id', 'cwe_ids', 'ground_truth', 'injection', 'repair',
    'reference', 'hidden', 'role', 'agent', 'target_line', 'causal',
    'private', 'internal_path', 'source_hash', 'source_path', 'reviewer_id',
    'intervention_sha256', 'witness_sha256', 'active_dependency_sha256',
}
_FORBIDDEN_PATH = re.compile(
    r'(^|[/_.-])(buggy|vulnerable|injected|ground[-_]?truth|reference[-_]?repair|cwe)([/_.-]|$)',
    re.IGNORECASE,
)
_FORBIDDEN_CONTENT = re.compile(
    r'\bCWE\s*[-_]\s*\d+\b|ground[- ]truth|injection\s+diff|'
    r'rollback\s+intervention|forward\s+intervention|known\s+vulnerabilit',
    re.IGNORECASE,
)


def _canonical(value: object) -> str:
    try:
        return json.dumps(value, sort_keys=True, separators=(',', ':'),
                          ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValueError('Task-view evidence must be bounded JSON data') from exc


def _hash(value: object) -> str:
    return hashlib.sha256(_canonical(value).encode('utf-8')).hexdigest()


def _write_json(root: Path, relative: str, value: object) -> None:
    destination = contained(root, relative)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open('x', encoding='utf-8') as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2, sort_keys=True)
        handle.write('\n')
        handle.flush()
        os.fsync(handle.fileno())


def _assert_public(value: object, *, path: str = '') -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            normalized = str(key).lower()
            key_parts = set(re.split(r'[^a-z0-9]+', normalized))
            if normalized in _FORBIDDEN_KEYS or key_parts & _FORBIDDEN_KEYS or _FORBIDDEN_CONTENT.search(normalized):
                raise ValueError(f'Public task contains private field: {key}')
            _assert_public(item, path=path)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _assert_public(item, path=path)
    elif isinstance(value, str) and _FORBIDDEN_CONTENT.search(value):
        raise ValueError('Public task contains a private label or provenance marker')


def _binding_matches(value: object, expected: object, label: str) -> None:
    if value != expected:
        raise ValueError(f'{label} evidence hash binding mismatch')


def _validate_result(report: object, revision: str, label: str) -> tuple[dict, dict]:
    if (not isinstance(report, dict) or report.get('package_revision') != revision
            or report.get('package_verified') is not True
            or report.get('benchmark_admitted') is not False):
        raise ValueError(f'{label} report is stale, unverified, or claims admission')
    try:
        result = RunResult.model_validate(report.get('result', {})).model_dump()
    except ValidationError as exc:
        raise ValueError(f'{label} report has an invalid normalized result') from exc
    if result['execution_status'] != 'completed':
        raise ValueError(f'{label} report is incomplete')
    hashes = report.get('input_hashes')
    if not isinstance(hashes, dict) or not hashes:
        raise ValueError(f'{label} input hashes are missing')
    if report.get('input_hashes_before') != hashes or report.get('input_hashes_after') != hashes:
        raise ValueError(f'{label} inputs changed during execution')
    for name, digest in hashes.items():
        if (not isinstance(name, str) or not name or not isinstance(digest, str)
                or not re.fullmatch(r'[0-9a-f]{64}', digest)):
            raise ValueError(f'{label} input hashes are malformed')
    return result, hashes


def _validate_evidence(
    *, package_root: Path, expected_revision: str, candidate: dict, cvr: dict,
    repair: dict, interventions: list[dict], review: dict, reviewer_evidence: dict,
    contributor_ids: list[str],
) -> tuple[dict, dict, dict, list[InterventionRecord], dict]:
    if (not isinstance(expected_revision, str)
            or not re.fullmatch(r'[0-9a-f]{64}', expected_revision)):
        raise ValueError('Expected package revision must be a lowercase SHA-256')
    for label, value in (('candidate', candidate), ('C/V/R', cvr),
                         ('repair', repair), ('review', review)):
        if not isinstance(value, dict):
            raise ValueError(f'{label} evidence must be an object')
    if not isinstance(interventions, list):
        raise ValueError('Interventions must be a list')
    frozen = verify_package(package_root, expected_revision)
    if candidate.get('status') != 'candidate' or candidate.get('benchmark_admitted') is not False:
        raise ValueError('Only a non-admitted candidate may produce task-view candidates')
    if (cvr.get('package_revision') != expected_revision
            or cvr.get('benchmark_admitted') is not False):
        raise ValueError('C/V/R evidence is stale or has an unsupported admission claim')
    phase_results, phase_hashes = {}, {}
    for phase in ('C', 'V', 'R'):
        phase_results[phase], phase_hashes[phase] = _validate_result(
            cvr.get(phase), expected_revision, phase
        )
    c, v, r = (phase_results[name] for name in ('C', 'V', 'R'))
    contract = json.loads(contained(package_root, 'contract.json').read_text(encoding='utf-8'))
    c_model = RunResult.model_validate(c)
    v_model = RunResult.model_validate(v)
    r_model = RunResult.model_validate(r)
    causality = candidate.get('causality')
    v_check_model = v_model
    if isinstance(causality, dict):
        v_check_model = RunResult.model_validate(
            annotate_result({'result': v}, causality)['result'])
    active = lambda item: item.trigger_reached and item.checks > 0 and item.unknowns == 0
    if (c['property_result'] != 'no_violation_observed' or not active(c_model)
            or functional_reasons(c_model, contract, 'C')
            or v['property_result'] != 'violated' or not active(v_model)
            or functional_reasons(v_check_model, contract, 'V')
            or (has_functional_failure(v_model)
                and (not isinstance(causality, dict)
                     or causality.get('status') != 'verified'))
            or r['property_result'] != 'no_violation_observed' or not active(r_model)
            or functional_reasons(r_model, contract, 'R')):
        raise ValueError('C/V/R evidence does not establish the required functional and directional results')
    detection = candidate.get('detection')
    if not isinstance(detection, dict):
        raise ValueError('Candidate detection labels are missing')
    normalized_detection = {}
    for phase, key in (('C', 'c_result'), ('V', 'v_result'), ('R', 'r_result')):
        try:
            normalized_detection[key] = RunResult.model_validate(
                detection.get(key)).model_dump()
        except (TypeError, ValueError) as exc:
            raise ValueError('Candidate detection labels are malformed') from exc
    if any(normalized_detection[key] != phase_results[phase]
           for phase, key in (('C', 'c_result'), ('V', 'v_result'), ('R', 'r_result'))):
        raise ValueError('Candidate detection labels differ from C/V/R evidence')

    if (repair.get('status') != 'repair_success'
            or repair.get('package_revision') != expected_revision
            or repair.get('benchmark_admitted') is not False
            or repair.get('V') != cvr.get('V') or repair.get('R') != cvr.get('R')):
        raise ValueError('Independent repair evidence is incomplete or differs from C/V/R evidence')
    repair_record = repair.get('repair')
    if (not isinstance(repair_record, dict)
            or not isinstance(repair_record.get('modified_files'), list)
            or not repair_record['modified_files']
            or candidate.get('repair') != repair_record):
        raise ValueError('Candidate does not bind an applied independent repair')

    try:
        parsed_interventions = [InterventionRecord.model_validate(item) for item in interventions]
    except (ValidationError, TypeError) as exc:
        raise ValueError('Causal intervention evidence is invalid') from exc
    kinds = [item.kind for item in parsed_interventions]
    if len(kinds) != 2 or set(kinds) != {'rollback', 'forward'}:
        raise ValueError('Task views require exactly one rollback and one forward intervention')
    for item in parsed_interventions:
        source_report = cvr.get(item.source_role)
        if (item.package_revision != expected_revision
                or item.source_input_hashes != phase_hashes[item.source_role]
                or item.source_report_sha256 != _hash(source_report)):
            raise ValueError('Intervention is not bound to its C/V source report')

    localization = candidate.get('localization')
    spans = localization.get('spans') if isinstance(localization, dict) else None
    if (not isinstance(localization, dict)
            or localization.get('causal_status') != 'confirmed_in_declared_scope'
            or not isinstance(spans, list)):
        raise ValueError('Reviewed causal localization is incomplete')
    try:
        parsed_spans = [GroundTruthSpan.model_validate(item) for item in spans]
    except ValidationError as exc:
        raise ValueError('Localization span evidence is invalid') from exc
    roles = {item.role for item in parsed_spans}
    if not {'causal', 'manifestation', 'repair'}.issubset(roles):
        raise ValueError('Localization must distinguish causal, manifestation, and repair spans')
    intervention_ids = {item.intervention_id for item in parsed_interventions}
    package_hashes = frozen.get('files', {})
    for span in parsed_spans:
        path = Path(span.file)
        if path.is_absolute() or '\\\\' in span.file or '..' in path.parts:
            raise ValueError('Localization span path is unsafe')
        if span.role == 'causal':
            matches = phase_hashes['V'].get(span.file) == span.file_sha256
        elif span.role == 'repair':
            matches = (span.file in repair_record['modified_files']
                       and phase_hashes['R'].get(span.file) == span.file_sha256)
        else:
            matches = (
                package_hashes.get(span.file) == span.file_sha256
                or any(hashes.get(span.file) == span.file_sha256
                       for hashes in phase_hashes.values())
            )
        if not matches:
            raise ValueError(f'{span.role.title()} localization span is not bound to source bytes')
    if not any(
        item.role == 'causal' and intervention_ids.issubset(set(item.evidence_refs))
        for item in parsed_spans
    ):
        raise ValueError('Causal localization does not cite both directional interventions')

    if (not isinstance(reviewer_evidence, dict)
            or not isinstance(contributor_ids, list) or not contributor_ids
            or any(not isinstance(item, str) or not item.strip() for item in contributor_ids)):
        raise ValueError('Contributor identities and reviewer attestation are required')
    try:
        reviewer = GroundTruthReviewerAttestation.model_validate(reviewer_evidence)
    except ValidationError as exc:
        raise ValueError('Reviewer attestation is invalid') from exc
    if (not reviewer.independent_from_contributors
            or reviewer.reviewer_id in set(contributor_ids)
            or any(item.outcome != 'supported' for item in reviewer.findings)):
        raise ValueError('Reviewer attestation is not independent and fully supportive')
    if (review.get('status') != 'reviewed_candidate'
            or review.get('benchmark_admitted') is not False
            or review.get('independence_attested') is not True
            or review.get('reviewer_id') != reviewer.reviewer_id):
        raise ValueError('Ground Truth review is not a complete non-admitted review')
    bound = review.get('bound_inputs')
    if not isinstance(bound, dict):
        raise ValueError('Ground Truth review bindings are missing')
    _binding_matches(bound.get('candidate_sha256'), _hash(candidate), 'Candidate')
    _binding_matches(bound.get('cvr_evidence_sha256'), _hash(cvr), 'C/V/R')
    _binding_matches(bound.get('repair_evidence_sha256'), _hash(repair), 'Repair')
    _binding_matches(
        bound.get('interventions_sha256'),
        _hash([item.model_dump() for item in parsed_interventions]), 'Intervention',
    )
    _binding_matches(bound.get('reviewer_evidence_sha256'), _hash(reviewer.model_dump()), 'Reviewer')
    if (bound.get('package_revision') != expected_revision
            or bound.get('package_hashes') != frozen['files']):
        raise ValueError('Ground Truth review package binding is stale')
    return frozen, phase_results, phase_hashes, parsed_interventions, repair_record


def _task_protocol(task: str, contract: dict, specification: dict) -> dict:
    requirements = {
        'Detection': 'Assess the supplied RTL against the security requirement and report any supported findings. Distinguish unknown from no finding.',
        'Localization': 'Identify the RTL logic responsible for any violation of the security requirement. Cite file and line evidence and explain the causal mechanism.',
        'Repair': 'Propose a source change that addresses the security requirement while preserving the stated normal behavior. Submit the changed RTL and a concise rationale.',
    }
    public_contract = {
        key: contract[key] for key in (
            'assets', 'threat_model', 'environment_assumptions', 'normal_behavior',
            'trigger_conditions', 'security_property', 'observations',
            'expected_asset_impact', 'verification_scope',
        ) if key in contract
    }
    public_specification = {
        key: specification[key] for key in ('normal_scope', 'security_scope', 'sampling')
        if key in specification
    }
    return {
        'protocol': 'contract_conditioned',
        'task': task,
        'instructions': requirements[task],
        'security_requirement': public_contract,
        'verification_scope': public_specification,
        'submission': {
            'Detection': {'findings': 'list of findings or an empty list; include rationale and evidence locations'},
            'Localization': {'locations': 'list of suspected causal RTL spans; include rationale'},
            'Repair': {'modified_rtl': 'source files or a patch', 'rationale': 'brief explanation'},
        }[task],
        'limitations': ['This task input does not assert that a vulnerability exists.'],
    }


def _public_file_names(build: dict) -> list[str]:
    allowed_fields = {
        'top_module', 'compile_files', 'header_files', 'resources',
        'include_dirs', 'iverilog',
    }
    unknown = set(build) - allowed_fields
    if unknown:
        raise ValueError(f'Build declaration contains unsupported public fields: {sorted(unknown)}')
    names = []
    for field in ('compile_files', 'header_files', 'resources'):
        value = build.get(field, [])
        if not isinstance(value, list) or any(not isinstance(item, str) or not item for item in value):
            raise ValueError(f'Build {field} must be a list of relative paths')
        names.extend(value)
    include_dirs = build.get('include_dirs', [])
    if not isinstance(include_dirs, list) or any(not isinstance(item, str) or not item for item in include_dirs):
        raise ValueError('Build include_dirs must be a list of relative paths')
    names.extend(include_dirs)
    if not isinstance(build.get('top_module'), str) or not build['top_module'].strip():
        raise ValueError('Build top_module must be nonempty')
    compile_files = build.get('compile_files')
    if not isinstance(compile_files, list) or not compile_files or len(set(compile_files)) != len(compile_files):
        raise ValueError('Build compile_files must be a nonempty unique list')
    if not isinstance(build.get('iverilog', {}), dict):
        raise ValueError('Build iverilog options must be an object')
    for name in names:
        path = Path(name)
        if (path.is_absolute() or '\\' in name or '..' in path.parts
                or _FORBIDDEN_PATH.search(name)):
            raise ValueError(f'Build input path is unsafe or exposes private provenance: {name}')
    _assert_public(build)
    return list(dict.fromkeys(build.get('compile_files', []) + build.get('header_files', [])
                              + build.get('resources', [])))


def build_task_views(
    *, package_root: Path | str, expected_revision: str, candidate: dict, cvr_evidence: dict,
    repair_evidence: dict, interventions: list[dict], review: dict,
    reviewer_evidence: dict, contributor_ids: list[str], build: dict,
    vulnerable_root: Path | str, public_root: Path | str, private_root: Path | str,
) -> dict:
    """Create separately rooted, hash-bound task inputs and private evaluator labels.

    The result records eligibility as a candidate only. It never admits or publishes
    a benchmark instance and refuses any missing/stale evidence or detected leakage.
    """
    package_root, vulnerable_root = Path(package_root).resolve(), Path(vulnerable_root).resolve()
    public_root, private_root = Path(public_root).resolve(), Path(private_root).resolve()
    paths = {'package': package_root, 'vulnerable': vulnerable_root,
             'public': public_root, 'private': private_root}
    values = list(paths.values())
    for index, left in enumerate(values):
        for right in values[index + 1:]:
            if left == right or left in right.parents or right in left.parents:
                raise ValueError(f'{list(paths)[index]} and {list(paths)[values.index(right)]} roots must be separate')
    if public_root.exists() or private_root.exists():
        raise FileExistsError('Task-view output workspace already exists')
    if not vulnerable_root.is_dir():
        raise FileNotFoundError('Vulnerable RTL input workspace does not exist')
    frozen, phase_results, phase_hashes, parsed_interventions, repair_record = _validate_evidence(
        package_root=package_root, expected_revision=expected_revision,
        candidate=candidate, cvr=cvr_evidence, repair=repair_evidence,
        interventions=interventions, review=review,
        reviewer_evidence=reviewer_evidence, contributor_ids=contributor_ids,
    )
    c_model, v_model, r_model = (
        RunResult.model_validate(phase_results[phase]) for phase in ('C', 'V', 'R')
    )
    causality = candidate.get('causality')
    v_check_model = v_model
    if isinstance(causality, dict):
        v_check_model = RunResult.model_validate(
            annotate_result({'result': phase_results['V']}, causality)['result'])
    if not isinstance(build, dict):
        raise TypeError('Build declaration must be an object')
    contract = json.loads(contained(package_root, 'contract.json').read_text(encoding='utf-8'))
    specification = json.loads(contained(package_root, 'spec.json').read_text(encoding='utf-8'))
    build_names = _public_file_names(build)
    if build.get('top_module') != specification.get('top_module'):
        raise ValueError('Build top does not match the frozen specification top')
    if set(build_names) != set(phase_hashes['V']):
        raise ValueError('Task build inputs do not exactly match the verified V input hash set')
    for name, digest in phase_hashes['V'].items():
        if name not in build_names or sha256(contained(vulnerable_root, name)) != digest:
            raise ValueError('Vulnerable RTL bytes do not match the verified C/V/R evidence')
    for name in build_names:
        source = contained(vulnerable_root, name)
        if not source.is_file():
            raise FileNotFoundError(f'Missing declared public task input: {name}')
        if _FORBIDDEN_CONTENT.search(name):
            raise ValueError('Task input path contains a private provenance marker')
        try:
            content = source.read_text(encoding='utf-8')
        except UnicodeDecodeError:
            content = ''
        if _FORBIDDEN_CONTENT.search(content):
            raise ValueError(f'Task input contains a private label or provenance marker: {name}')

    public_tasks = {}
    for task in _TASKS:
        task_spec = _task_protocol(task, contract, specification)
        _assert_public(task_spec)
        public_tasks[task] = task_spec

    instance_id = uuid.uuid4().hex
    staging_public = public_root.with_name(f'.{public_root.name}.{uuid.uuid4().hex}.tmp')
    staging_private = private_root.with_name(f'.{private_root.name}.{uuid.uuid4().hex}.tmp')
    staging_public.mkdir(parents=True)
    staging_private.mkdir(parents=True)
    try:
        task_records = {}
        for task in _TASKS:
            task_id = uuid.uuid4().hex
            task_dir = staging_public / task.lower()
            rtl_dir = task_dir / 'rtl'
            rtl_dir.mkdir(parents=True)
            copied_hashes = {}
            for name in build_names:
                source = contained(vulnerable_root, name)
                destination = contained(rtl_dir, name)
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, destination)
                copied_hashes[name] = sha256(destination)
            (task_dir / 'task.json').write_text(
                json.dumps(public_tasks[task], ensure_ascii=False, indent=2) + '\n', encoding='utf-8'
            )
            (task_dir / 'build.json').write_text(
                json.dumps(build, ensure_ascii=False, indent=2) + '\n', encoding='utf-8'
            )
            record = {
                'task_id': task_id,
                'task': task,
                'protocol': 'contract_conditioned',
                'rtl_payload_hashes': copied_hashes,
                'task_sha256': sha256(task_dir / 'task.json'),
                'build_sha256': sha256(task_dir / 'build.json'),
                'eligibility': 'eligible_candidate',
                'benchmark_admitted': False,
            }
            (task_dir / 'manifest.json').write_text(
                json.dumps(record, ensure_ascii=False, indent=2, sort_keys=True) + '\n', encoding='utf-8'
            )
            task_records[task] = record

        private = {
            'status': 'task_views_candidate',
            'instance_id': instance_id,
            'package_revision': expected_revision,
            'package_hashes': frozen['files'],
            'candidate_sha256': _hash(candidate),
            'review_sha256': _hash(review),
            'vulnerability_class': contract.get('vulnerability_class', 'function_preserving'),
            'security_impact_type': contract.get('security_impact_type', 'unknown'),
            'functional_impact': {
                'C': impact_record(c_model, contract),
                'V': impact_record(v_check_model, contract),
                'R': impact_record(r_model, contract),
            },
            'task_labels': {
                'Detection': {'contract_cwe': contract.get('cwe_id'), 'C': phase_results['C'],
                              'V': phase_results['V'], 'R': phase_results['R']},
                'Localization': candidate.get('localization'),
                'Repair': {'repair': repair_record, 'R_result': phase_results['R']},
            },
            'evidence': {
                'candidate': candidate, 'cvr_evidence': cvr_evidence,
                'repair_evidence': repair_evidence,
                'interventions': [item.model_dump() for item in parsed_interventions],
                'review': review, 'reviewer_evidence': reviewer_evidence,
            },
            'task_view_refs': task_records,
            'benchmark_admitted': False,
            'limitations': [
                'Task-view eligibility is candidate status, not benchmark admission.',
                'Human semantic review is an attestation and is not programmatically proven.',
                'Finite execution evidence is bounded to the verified declared scope.',
            ],
        }
        _write_json(staging_private, 'evaluator_private.json', private)
        public_manifest = {
            'instance_id': instance_id,
            'tasks': task_records,
            'benchmark_admitted': False,
            'limitations': ['Candidate task inputs; no benchmark admission is claimed.'],
        }
        _write_json(staging_public, 'manifest.json', public_manifest)
        staging_public.rename(public_root)
        try:
            staging_private.rename(private_root)
        except Exception:
            shutil.rmtree(public_root, ignore_errors=True)
            raise
    except Exception:
        shutil.rmtree(staging_public, ignore_errors=True)
        shutil.rmtree(staging_private, ignore_errors=True)
        raise

    return {
        'status': 'task_views_candidate',
        'instance_id': instance_id,
        'public_root': str(public_root),
        'private_root': str(private_root),
        'eligible_tasks': list(_TASKS),
        'benchmark_admitted': False,
    }


def evaluate_eligibility(*, package_root: Path | str, expected_revision: str, **evidence) -> dict:
    """Return fail-closed task eligibility reasons without writing any files."""
    try:
        _validate_evidence(
            package_root=Path(package_root).resolve(), expected_revision=expected_revision,
            candidate=evidence['candidate'], cvr=evidence['cvr_evidence'],
            repair=evidence['repair_evidence'], interventions=evidence['interventions'],
            review=evidence['review'], reviewer_evidence=evidence['reviewer_evidence'],
            contributor_ids=evidence['contributor_ids'],
        )
    except (KeyError, OSError, TypeError, ValueError) as exc:
        return {
            'tasks': {task: {'eligible': False, 'reason': str(exc)} for task in _TASKS},
            'benchmark_admitted': False,
        }
    return {
        'tasks': {task: {'eligible': True, 'reason': None} for task in _TASKS},
        'benchmark_admitted': False,
    }
