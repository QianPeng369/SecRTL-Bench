"""Durable orchestration of the candidate evidence pipeline.

This workflow only coordinates independently implemented candidate stages. It
never creates findings, reviewer attestations, or benchmark admissions itself.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from rtlbench.dataset.corpus import contained, sha256
from rtlbench.analysis.complexity import analyze_patch_complexity
from rtlbench.dataset.task_views import (
    _FORBIDDEN_CONTENT,
    _TASKS,
    _assert_public,
    _public_file_names,
    _task_protocol,
    build_task_views,
    evaluate_eligibility,
)
from rtlbench.ground_truth import build_ground_truth
from rtlbench.schemas import Contract
from rtlbench.verification.ground_truth_review import (
    InterventionOperation,
    review_ground_truth_candidate,
)
from rtlbench.verification.package import verify_package
from rtlbench.workflow.causal_intervention import run_causal_intervention
from rtlbench.workflow.construction_eval import run_construction_evaluation
from rtlbench.workflow.repair_eval import (
    _diagnostic_projection, run_repair_evaluation,
)


_HASH = re.compile(r'^[0-9a-f]{64}$')


def _canonical(value: object) -> str:
    try:
        return json.dumps(value, sort_keys=True, separators=(',', ':'),
                          ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValueError('Pipeline request must be bounded JSON data') from exc


def _hash(value: object) -> str:
    return hashlib.sha256(_canonical(value).encode('utf-8')).hexdigest()


def _path(value: Path | str, label: str) -> Path:
    if not isinstance(value, (Path, str)):
        raise TypeError(f'{label} must be a path')
    return Path(value).resolve()


def _load_json(path: Path, label: str) -> dict:
    try:
        value = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f'Invalid {label}') from exc
    if not isinstance(value, dict):
        raise ValueError(f'{label} must be an object')
    return value


def _atomic_json(path: Path, value: dict) -> None:
    temporary = path.with_name(path.name + '.tmp')
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2,
                                    sort_keys=True) + '\n', encoding='utf-8')
    temporary.replace(path)


def _write_new_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8') as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2, sort_keys=True)
        handle.write('\n')


def _persist_json(path: Path, value: dict, label: str) -> None:
    if path.exists():
        existing = _load_json(path, label)
        if existing != value:
            raise ValueError(f'Persisted {label} differs from bound pipeline evidence')
        return
    _write_new_json(path, value)


def _persist_list(path: Path, value: list, label: str) -> None:
    if path.exists():
        try:
            existing = json.loads(path.read_text(encoding='utf-8'))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f'Invalid {label}') from exc
        if not isinstance(existing, list) or existing != value:
            raise ValueError(f'Persisted {label} differs from bound pipeline evidence')
        return
    _write_new_json(path, value)


def _ensure_separate(roots: dict[str, Path]) -> None:
    entries = list(roots.items())
    for index, (left_name, left) in enumerate(entries):
        for right_name, right in entries[index + 1:]:
            if left == right or left in right.parents or right in left.parents:
                raise ValueError(f'{left_name} and {right_name} workspaces must be separate')


def _persist_stage(state_path: Path, state: dict, stage: str, value: dict) -> dict:
    stages = dict(state.get('stages', {}))
    stages[stage] = {
        'status': value.get('status', 'completed'),
        'evidence_sha256': _hash(value),
    }
    state.update({'status': 'running', 'stage': stage, 'stages': stages,
                  'benchmark_admitted': False})
    _atomic_json(state_path, state)
    return state


def _finish(case_dir: Path, state: dict, result: dict) -> dict:
    result['benchmark_admitted'] = False
    final_path = case_dir / 'pipeline_result.json'
    _atomic_json(final_path, result)
    state.update({'status': result['status'], 'stage': 'complete',
                  'result_sha256': _hash(result), 'benchmark_admitted': False})
    _atomic_json(case_dir / 'state.json', state)
    return result


def _recover_task_views(
    *, public_root: Path, private_root: Path, package_root: Path,
    expected_revision: str, vulnerable_root: Path, build: dict,
    candidate: dict, cvr: dict, repair: dict, interventions: list[dict],
    review: dict, reviewer_evidence: dict, contributor_ids: list[str],
) -> dict:
    if not public_root.is_dir() or not private_root.is_dir():
        raise ValueError('Task-view output roots are incomplete; inspect before resuming')
    public = _load_json(public_root / 'manifest.json', 'public task-view manifest')
    private = _load_json(private_root / 'evaluator_private.json', 'private task-view evidence')
    eligibility = evaluate_eligibility(
        package_root=package_root, expected_revision=expected_revision,
        candidate=candidate, cvr_evidence=cvr, repair_evidence=repair,
        interventions=interventions, review=review,
        reviewer_evidence=reviewer_evidence, contributor_ids=contributor_ids,
    )
    if not all(item['eligible'] for item in eligibility['tasks'].values()):
        raise ValueError('Persisted task-view evidence is no longer eligible')
    frozen = verify_package(package_root, expected_revision)
    expected_evidence = {
        'candidate': candidate, 'cvr_evidence': cvr, 'repair_evidence': repair,
        'interventions': interventions, 'review': review,
        'reviewer_evidence': reviewer_evidence,
    }
    contract = json.loads(contained(package_root, 'contract.json').read_text(encoding='utf-8'))
    specification = json.loads(contained(package_root, 'spec.json').read_text(encoding='utf-8'))
    expected_tasks = {
        task: _task_protocol(task, contract, specification) for task in _TASKS
    }
    public_names = _public_file_names(build)
    private_expected_labels = {
        'Detection': {
            'contract_cwe': contract.get('cwe_id'),
            'C': cvr['C']['result'], 'V': cvr['V']['result'], 'R': cvr['R']['result'],
        },
        'Localization': candidate.get('localization'),
        'Repair': {'repair': repair['repair'], 'R_result': cvr['R']['result']},
    }
    if (public.get('benchmark_admitted') is not False
            or private.get('benchmark_admitted') is not False
            or public.get('instance_id') != private.get('instance_id')
            or private.get('package_revision') != expected_revision
            or private.get('package_hashes') != frozen['files']
            or private.get('candidate_sha256') != _hash(candidate)
            or private.get('review_sha256') != _hash(review)
            or private.get('evidence') != expected_evidence
            or private.get('task_labels') != private_expected_labels
            or private.get('task_view_refs') != public.get('tasks')
            or set(public.get('tasks', {})) != set(_TASKS)):
        raise ValueError('Persisted task-view manifests are stale or unbound')
    task_records = public['tasks']
    for task in _TASKS:
        directory = public_root / task.lower()
        record = _load_json(directory / 'manifest.json', f'{task} manifest')
        task_input = _load_json(directory / 'task.json', f'{task} input')
        task_build = _load_json(directory / 'build.json', f'{task} build')
        _assert_public(task_input)
        _assert_public(task_build)
        if (record != task_records[task]
                or record.get('task') != task
                or task_input != expected_tasks[task]
                or task_build != build
                or set(record.get('rtl_payload_hashes', {})) != set(public_names)
                or record.get('benchmark_admitted') is not False
                or record.get('rtl_payload_hashes') != {
                    name: sha256(contained(directory / 'rtl', name)) for name in public_names
                }
                or record.get('task_sha256') != sha256(directory / 'task.json')
                or record.get('build_sha256') != sha256(directory / 'build.json')):
            raise ValueError(f'Persisted {task} task view is stale or changed')
        for name in record.get('rtl_payload_hashes', {}):
            content_path = contained(directory / 'rtl', name)
            try:
                content = content_path.read_text(encoding='utf-8')
            except UnicodeDecodeError:
                content = ''
            if _FORBIDDEN_CONTENT.search(name) or _FORBIDDEN_CONTENT.search(content):
                raise ValueError(f'Persisted {task} task view exposes private provenance')
            if sha256(content_path) != sha256(contained(vulnerable_root, name)):
                raise ValueError(f'Persisted {task} RTL no longer matches the verified V source')
    return {
        'status': 'task_views_candidate', 'instance_id': public['instance_id'],
        'public_root': str(public_root), 'private_root': str(private_root),
        'eligible_tasks': list(_TASKS), 'benchmark_admitted': False,
    }


def run_candidate_pipeline(
    *,
    package_root: Path | str,
    c_root: Path | str,
    contract: Contract | dict[str, Any],
    build: dict[str, Any],
    allowed_files: set[str],
    construction_patch: str,
    repair_patch: str,
    rollback_operation: dict,
    rollback_patch: str,
    forward_operation: dict,
    forward_patch: str,
    localization: dict,
    reviewer_evidence: dict,
    contributor_ids: list[str],
    tools: Path | str,
    case_dir: Path | str,
    public_root: Path | str,
    private_root: Path | str,
    expected_revision: str,
    timeout: int = 60,
    resume: bool = False,
) -> dict:
    """Run deterministic candidate stages and resume each from its own evidence.

    Required semantic evidence is supplied by the caller, never synthesized here.
    Every returned state is non-admitted; a completed pipeline means only that
    the configured evidence checks produced three task-view candidates.
    """
    package_root = _path(package_root, 'Package root')
    c_root = _path(c_root, 'C root')
    tools = _path(tools, 'Tools directory')
    case_dir = _path(case_dir, 'Pipeline case directory')
    public_root = _path(public_root, 'Public task-view root')
    private_root = _path(private_root, 'Private evaluator root')
    contract_model = Contract.model_validate(contract)
    contract_value = contract_model.model_dump()
    if not isinstance(build, dict) or not isinstance(localization, dict):
        raise TypeError('Build and localization evidence must be objects')
    _assert_public(build)
    if not isinstance(allowed_files, set) or not allowed_files:
        raise ValueError('Allowed construction and repair files must be a nonempty set')
    if not isinstance(contributor_ids, list) or not contributor_ids:
        raise ValueError('Contributor identities are required')
    if type(timeout) is not int or timeout < 1:
        raise ValueError('Timeout must be a positive integer')
    if not isinstance(expected_revision, str) or not _HASH.fullmatch(expected_revision):
        raise ValueError('Expected package revision must be a lowercase SHA-256')
    if not all(isinstance(value, str) and value.strip() for value in
               (construction_patch, repair_patch, rollback_patch, forward_patch)):
        raise ValueError('Construction, repair, rollback, and forward patches are required')
    rollback_model = InterventionOperation.model_validate(rollback_operation)
    forward_model = InterventionOperation.model_validate(forward_operation)
    if rollback_model.kind != 'rollback' or forward_model.kind != 'forward':
        raise ValueError('Pipeline requires rollback and forward operation declarations')
    if (not isinstance(reviewer_evidence, dict)
            or not isinstance(contributor_ids, list)
            or any(not isinstance(item, str) or not item.strip() for item in contributor_ids)):
        raise ValueError('Reviewer evidence and contributor identities are required')
    if not package_root.is_dir() or not c_root.is_dir():
        raise FileNotFoundError('Frozen package and original C workspace must exist')
    frozen = verify_package(package_root, expected_revision)
    packaged_contract = Contract.model_validate(
        json.loads(contained(package_root, 'contract.json').read_text(encoding='utf-8'))
    )
    if packaged_contract.model_dump() != contract_value:
        raise ValueError('Pipeline Contract does not match the frozen package')

    v_root, r_root = case_dir / 'V', case_dir / 'R'
    a4_dir, a5_dir = case_dir / 'A4', case_dir / 'A5'
    rollback_case, rollback_root = case_dir / 'rollback-state', case_dir / 'rollback-output'
    forward_case, forward_root = case_dir / 'forward-state', case_dir / 'forward-output'
    _ensure_separate({
        'package': package_root, 'C': c_root, 'pipeline': case_dir,
        'public': public_root, 'private': private_root,
    })
    _ensure_separate({
        'V': v_root, 'A4': a4_dir, 'A5': a5_dir,
        'rollback_output': rollback_root, 'rollback_case': rollback_case,
        'forward_output': forward_root, 'forward_case': forward_case,
    })
    review_path = case_dir / 'ground-truth-review.json'
    state_path, request_path = case_dir / 'state.json', case_dir / 'request.json'
    request_data = {
        'package_root': str(package_root), 'package_revision': expected_revision,
        'package_hashes': frozen['files'], 'c_root': str(c_root),
        'case_dir': str(case_dir), 'public_root': str(public_root),
        'private_root': str(private_root), 'tools': str(tools), 'timeout': timeout,
        'contract_sha256': _hash(contract_value), 'build_sha256': _hash(build),
        'allowed_files': sorted(allowed_files),
        'construction_patch_sha256': hashlib.sha256(construction_patch.encode()).hexdigest(),
        'repair_patch_sha256': hashlib.sha256(repair_patch.encode()).hexdigest(),
        'rollback_operation_sha256': _hash(rollback_model.model_dump()),
        'rollback_patch_sha256': hashlib.sha256(rollback_patch.encode()).hexdigest(),
        'forward_operation_sha256': _hash(forward_model.model_dump()),
        'forward_patch_sha256': hashlib.sha256(forward_patch.encode()).hexdigest(),
        'localization_sha256': _hash(localization),
        'reviewer_evidence_sha256': _hash(reviewer_evidence),
        'contributor_ids': list(contributor_ids),
        'benchmark_admitted': False,
    }
    signature = _hash(request_data)
    if resume:
        if not request_path.is_file() or not state_path.is_file():
            raise FileNotFoundError('Cannot resume pipeline without persisted state')
        request = _load_json(request_path, 'pipeline request')
        state = _load_json(state_path, 'pipeline state')
        if (request.get('signature') != signature
                or state.get('request_signature') != signature
                or request.get('request') != request_data
                or state.get('benchmark_admitted') is not False):
            raise ValueError('Pipeline inputs changed; previous evidence is stale')
    else:
        if case_dir.exists() or public_root.exists() or private_root.exists():
            raise FileExistsError('Pipeline or task-view output workspace already exists')
        case_dir.mkdir(parents=True)
        _write_new_json(request_path, {'signature': signature, 'request': request_data})
        state = {
            'request_signature': signature, 'status': 'running',
            'stage': 'construction', 'stages': {}, 'benchmark_admitted': False,
        }
        _atomic_json(state_path, state)

    def save(stage: str, value: dict) -> None:
        nonlocal state
        state = _persist_stage(state_path, state, stage, value)

    def finish(status: str, evidence_paths: dict[str, str], **details) -> dict:
        return _finish(case_dir, state, {
            'status': status, 'package_revision': expected_revision,
            'evidence_paths': evidence_paths, **details,
            'limitations': [
                'This pipeline records bounded candidate evidence only.',
                'Human semantic attestations and source-level truth are not proven by orchestration.',
                'Candidate task views do not constitute benchmark admission.',
            ],
            'benchmark_admitted': False,
        })

    try:
        a4 = run_construction_evaluation(
            package_root, c_root, v_root, contract_value, build, allowed_files,
            construction_patch, tools, a4_dir, expected_revision=expected_revision,
            timeout=timeout, resume=a4_dir.exists(),
        )
        save('construction', a4)
        evidence_paths = {'construction': str(a4_dir / 'construction_eval.json')}
        if a4.get('status') != 'cv_candidate':
            return finish('construction_not_candidate', evidence_paths,
                          construction_status=a4.get('status'))

        v_phase = _load_json(a4_dir / 'phase_results/V.json', 'A4 V phase')
        diagnostic = _diagnostic_projection(v_phase['report'], a4.get('causality'))
        repair = run_repair_evaluation(
            package_root, a4_dir, v_root, r_root, contract_value, build,
            allowed_files, diagnostic, repair_patch, tools, a5_dir,
            expected_revision=expected_revision, timeout=timeout,
            resume=a5_dir.exists(),
        )
        save('repair', repair)
        evidence_paths['repair'] = str(a5_dir / 'repair_eval.json')
        if repair.get('status') != 'repair_success':
            return finish('repair_not_success', evidence_paths,
                          construction_status=a4.get('status'),
                          repair_status=repair.get('status'))

        cvr = {
            'package_revision': expected_revision,
            'C': a4['C'], 'V': repair['V'], 'R': repair['R'],
            'benchmark_admitted': False,
        }
        try:
            complexity = analyze_patch_complexity(c_root, build, construction_patch)
        except (ValueError, OSError, RuntimeError) as exc:
            complexity = {'status': 'unavailable', 'rationale': str(exc)[:1000]}
        candidate = build_ground_truth(
            contract=contract_value,
            c_result=cvr['C']['result'], v_result=cvr['V']['result'],
            r_result=cvr['R']['result'], localization=localization,
            repair=repair['repair'], candidate=True,
            causality=a4.get('causality'),
            complexity=complexity,
        )
        if candidate.get('status') != 'candidate':
            _persist_json(case_dir / 'cvr_evidence.json', cvr, 'C/V/R evidence')
            return finish('ground_truth_candidate_failed', evidence_paths,
                          construction_status=a4.get('status'),
                          repair_status=repair.get('status'))
        _persist_json(case_dir / 'cvr_evidence.json', cvr, 'C/V/R evidence')
        _persist_json(case_dir / 'candidate.json', candidate, 'candidate evidence')
        evidence_paths.update({
            'candidate': str(case_dir / 'candidate.json'),
            'cvr': str(case_dir / 'cvr_evidence.json'),
        })
        save('candidate', candidate)

        rollback = run_causal_intervention(
            package_root, v_root, rollback_root, cvr['V'],
            rollback_model.model_dump(), rollback_patch, build, allowed_files,
            tools, rollback_case, intervention_id='pipeline-rollback',
            source_role='V', expected_revision=expected_revision, timeout=timeout,
            source_causality=a4.get('causality'),
            resume=rollback_case.exists(),
        )
        evidence_paths.update({
            'rollback_case': str(rollback_case),
            'rollback_output': str(rollback_root),
        })
        if rollback.get('status') == 'not_supported':
            evidence_paths['rollback_outcome'] = str(rollback_case / 'outcome.json')
            save('rollback', rollback)
            return finish('rollback_not_supported', evidence_paths)
        save('rollback', rollback)
        forward = run_causal_intervention(
            package_root, c_root, forward_root, cvr['C'],
            forward_model.model_dump(), forward_patch, build, allowed_files,
            tools, forward_case, intervention_id='pipeline-forward',
            source_role='C', expected_revision=expected_revision, timeout=timeout,
            resume=forward_case.exists(),
        )
        evidence_paths.update({
            'forward_case': str(forward_case),
            'forward_output': str(forward_root),
        })
        if forward.get('status') == 'not_supported':
            evidence_paths['forward_outcome'] = str(forward_case / 'outcome.json')
            save('forward', forward)
            return finish('forward_not_supported', evidence_paths)
        save('forward', forward)
        interventions = [rollback, forward]
        _persist_list(case_dir / 'interventions.json', interventions, 'intervention evidence')
        evidence_paths.update({
            'rollback': str(rollback_case / 'intervention.json'),
            'rollback_output': str(rollback_root),
            'forward': str(forward_case / 'intervention.json'),
            'forward_output': str(forward_root),
            'interventions': str(case_dir / 'interventions.json'),
        })

        if review_path.exists():
            review = _load_json(review_path, 'persisted Ground Truth review')
        else:
            review = review_ground_truth_candidate(
                candidate, cvr_evidence=cvr, repair_evidence=repair,
                interventions=interventions, reviewer_evidence=reviewer_evidence,
                contributor_ids=contributor_ids, package_root=package_root,
                expected_revision=expected_revision, output=review_path,
            )
        save('review', review)
        evidence_paths['review'] = str(review_path)
        if review.get('status') != 'reviewed_candidate':
            return finish('ground_truth_review_' + str(review.get('status', 'invalid')),
                          evidence_paths, review_status=review.get('status'))

        eligibility = evaluate_eligibility(
            package_root=package_root, expected_revision=expected_revision,
            candidate=candidate, cvr_evidence=cvr, repair_evidence=repair,
            interventions=interventions, review=review,
            reviewer_evidence=reviewer_evidence, contributor_ids=contributor_ids,
        )
        if not all(item['eligible'] for item in eligibility['tasks'].values()):
            return finish('task_views_ineligible', evidence_paths,
                          eligibility=eligibility)
        if public_root.exists() or private_root.exists():
            views = _recover_task_views(
                public_root=public_root, private_root=private_root,
                package_root=package_root, expected_revision=expected_revision,
                vulnerable_root=v_root, build=build, candidate=candidate,
                cvr=cvr, repair=repair, interventions=interventions, review=review,
                reviewer_evidence=reviewer_evidence, contributor_ids=contributor_ids,
            )
        else:
            views = build_task_views(
                package_root=package_root, expected_revision=expected_revision,
                candidate=candidate, cvr_evidence=cvr, repair_evidence=repair,
                interventions=interventions, review=review,
                reviewer_evidence=reviewer_evidence, contributor_ids=contributor_ids,
                build=build, vulnerable_root=v_root, public_root=public_root,
                private_root=private_root,
            )
        save('task_views', views)
        evidence_paths.update({'public_task_views': str(public_root),
                               'private_evaluator_records': str(private_root)})
        return finish(
            'task_views_candidate', evidence_paths,
            construction_status=a4.get('status'), repair_status=repair.get('status'),
            review_status=review.get('status'),
            eligible_tasks=views.get('eligible_tasks', []),
            task_view_instance_id=views.get('instance_id'),
        )
    except Exception as exc:
        state.update({'status': 'failed', 'last_error': {
            'type': type(exc).__name__, 'message': str(exc),
        }, 'benchmark_admitted': False})
        _atomic_json(state_path, state)
        raise


def resume_candidate_pipeline(*args, **kwargs) -> dict:
    """Resume a prior pipeline while retaining each child stage's attempts."""
    kwargs['resume'] = True
    return run_candidate_pipeline(*args, **kwargs)
