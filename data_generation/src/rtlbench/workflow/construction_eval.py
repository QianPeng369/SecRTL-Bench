"""Durable, candidate-only A4 construction followed by C/V evaluation."""
from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path
from typing import Any

from rtlbench.agents.construction import apply_construction
from rtlbench.dataset.corpus import contained, sha256
from rtlbench.schemas import Contract, RunResult
from rtlbench.utils.patch import apply_unified_diff
from rtlbench.verification.package import verify_package
from rtlbench.verification.worker import run_package
from rtlbench.verification.impact import (
    functional_reasons, impact_record, is_impact_aware,
)
from rtlbench.verification.causality import (
    annotate_result, classify_functional_failure,
)


def _canonical_hash(value: object) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(',', ':')).encode()
    return hashlib.sha256(encoded).hexdigest()


def _validate_declared_paths(names: list[str]) -> None:
    for name in names:
        if not isinstance(name, str) or not name:
            raise ValueError('Build input paths must be nonempty strings')
        path = Path(name)
        if path.is_absolute() or '\\' in name or '..' in path.parts:
            raise ValueError(f'Unsafe build input path: {name}')


def _path(value: Path | str, label: str) -> Path:
    if not isinstance(value, (Path, str)):
        raise TypeError(f'{label} must be a path')
    return Path(value).resolve()


def _separate(paths: dict[str, Path]) -> None:
    values = list(paths.items())
    for index, (left_name, left) in enumerate(values):
        for right_name, right in values[index + 1:]:
            if left == right or left in right.parents or right in left.parents:
                raise ValueError(
                    f'{left_name} and {right_name} workspaces must be separate'
                )


def _hash_inputs(root: Path, names: list[str]) -> dict[str, str]:
    hashes = {}
    for name in names:
        path = contained(root, name)
        if not path.is_file():
            raise FileNotFoundError(f'Missing declared RTL input: {name}')
        hashes[name] = sha256(path)
    return hashes


def _atomic_json(path: Path, value: dict) -> None:
    temporary = path.with_name(path.name + '.tmp')
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')
    temporary.replace(path)


def _write_new_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x') as handle:
        json.dump(value, handle, indent=2, sort_keys=True)
        handle.write('\n')


def _allocate_attempt(case_dir: Path, stage: str) -> Path:
    attempts = case_dir / 'verification' / stage.lower() / 'attempts'
    attempts.mkdir(parents=True, exist_ok=True)
    index = 1
    while True:
        attempt = attempts / f'attempt-{index:06d}'
        try:
            attempt.mkdir()
            return attempt
        except FileExistsError:
            index += 1


def _result(report: dict) -> RunResult | None:
    if not isinstance(report, dict) or not isinstance(report.get('result'), dict):
        return None
    try:
        return RunResult.model_validate(report['result'])
    except Exception:
        return None


def _phase_eligibility(stage: str, report: dict,
                       contract: Contract | dict | None = None,
                       causality: dict | None = None) -> tuple[bool, list[str], bool]:
    """Return (eligible, reasons, execution_complete) from normalized evidence."""
    result = _result(report)
    if result is None or result.execution_status != 'completed':
        return False, [f'{stage.lower()}_execution_incomplete'], False
    if stage == 'V' and causality:
        annotated = RunResult.model_validate(annotate_result(report, causality)['result'])
    else:
        annotated = result
    reasons = []
    # C: normal functionality and a clean baseline are mandatory.
    # V: a functional failure is allowed only when the independent causality
    #    check classifies it as target-related and verified.
    # R is handled by repair_eval, not here.
    reasons.extend(functional_reasons(annotated, contract, stage))
    if stage == 'C':
        if result.property_result != 'no_violation_observed':
            reasons.append('c_property_not_clean')
        if not result.trigger_reached or result.checks <= 0 or result.unknowns != 0:
            reasons.append('c_observation_inactive_or_unknown')
    else:
        if result.property_result != 'violated':
            reasons.append('v_target_violation_not_observed')
        if not result.trigger_reached or result.checks <= 0 or result.unknowns != 0:
            reasons.append('v_observation_inactive_or_unknown')
    return not reasons, reasons, True


def _load_request(case_dir: Path, signature: str) -> dict:
    path = case_dir / 'request.json'
    request = json.loads(path.read_text())
    if not isinstance(request, dict) or request.get('signature') != signature:
        raise ValueError('Construction evaluation request changed; previous evidence is stale')
    return request


def _load_phase(case_dir: Path, stage: str, signature: str, expected_revision: str) -> dict | None:
    path = case_dir / 'phase_results' / f'{stage}.json'
    if not path.exists():
        return None
    value = json.loads(path.read_text())
    if (not isinstance(value, dict) or value.get('request_signature') != signature
            or value.get('package_revision') != expected_revision):
        raise ValueError(f'Persisted {stage} phase is stale or unbound')
    report = value.get('report', {}) if isinstance(value, dict) else {}
    if _result(report) is None:
        raise ValueError(f'Persisted {stage} phase has an invalid report')
    if _result(report).execution_status != 'completed':
        raise ValueError(f'Persisted {stage} phase is not a completed execution')
    if report.get('package_revision') != expected_revision:
        raise ValueError(f'Persisted {stage} report has a stale package revision')
    if report.get('benchmark_admitted') is not False:
        raise ValueError(f'Persisted {stage} report has an unsupported admission claim')
    report_hash = hashlib.sha256(
        json.dumps(report, sort_keys=True, separators=(',', ':')).encode()
    ).hexdigest()
    if value.get('report_sha256') != report_hash:
        raise ValueError(f'Persisted {stage} report hash is invalid')
    return value


def _copy_declared_inputs(c_root: Path, v_root: Path, names: list[str],
                          compile_files: list[str]) -> None:
    for name in names:
        if name in compile_files:
            continue
        source = contained(c_root, name)
        destination = contained(v_root, name)
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)


def _validate_build(build: dict[str, Any]) -> tuple[list[str], list[str], list[str]]:
    if not isinstance(build, dict):
        raise TypeError('Build declaration must be an object')
    top_module = build.get('top_module')
    if not isinstance(top_module, str) or not top_module.strip():
        raise ValueError('Build top_module must be a nonempty module name')
    compile_files = build.get('compile_files')
    if not isinstance(compile_files, list) or not compile_files or any(
        not isinstance(name, str) for name in compile_files
    ):
        raise ValueError('Build compile_files must be a nonempty list of paths')
    if len(set(compile_files)) != len(compile_files):
        raise ValueError('Build compile_files must be unique')
    ancillary = []
    for field in ('header_files', 'resources'):
        value = build.get(field, [])
        if not isinstance(value, list) or any(not isinstance(name, str) for name in value):
            raise ValueError(f'Build {field} must be a list of paths')
        ancillary.extend(value)
    names = list(dict.fromkeys(compile_files + ancillary))
    return compile_files, sorted(names), ancillary


def _load_final(path: Path, signature: str,
                contract: Contract | dict | None = None) -> dict | None:
    if not path.exists():
        return None
    value = json.loads(path.read_text())
    if (not isinstance(value, dict) or value.get('request_signature') != signature
            or value.get('benchmark_admitted') is not False
            or value.get('status') not in {'cv_candidate', 'not_candidate'}):
        raise FileExistsError('Existing construction evaluation evidence is unbound or invalid')
    if value.get('checker_validated') is not False:
        raise ValueError('Existing construction evaluation has unsupported checker claims')
    reports = []
    for stage in ('C', 'V'):
        report = value.get(stage)
        if (not isinstance(report, dict) or report.get('package_revision') is None
                or report.get('benchmark_admitted') is not False
                or _result(report) is None
                or _result(report).execution_status != 'completed'):
            raise ValueError('Existing construction evaluation has incomplete phase evidence')
        reports.append(report)
    c_eligible, _, _ = _phase_eligibility('C', reports[0], contract)
    v_eligible, _, _ = _phase_eligibility('V', reports[1], contract,
                                          value.get('causality'))
    expected_status = 'cv_candidate' if c_eligible and v_eligible else 'not_candidate'
    if value.get('status') != expected_status:
        raise ValueError('Existing construction evaluation classification is inconsistent')
    return value


def run_construction_evaluation(
    package_root: Path | str,
    c_root: Path | str,
    v_root: Path | str,
    contract: Contract | dict,
    build: dict[str, Any],
    allowed_files: set[str],
    patch: str,
    tools: Path | str,
    case_dir: Path | str,
    *,
    expected_revision: str,
    timeout: int = 60,
    resume: bool = False,
    analysis: dict | None = None,
) -> dict:
    """Construct an isolated V and execute frozen-package C/V candidate checks.

    This workflow records bounded finite-execution evidence only. It does not
    prove checker semantics, causal localization, or benchmark admission.
    """
    package_root = _path(package_root, 'Package root')
    c_root = _path(c_root, 'C root')
    v_root = _path(v_root, 'V root')
    tools = _path(tools, 'Tools directory')
    case_dir = _path(case_dir, 'Case directory')
    _separate({'package': package_root, 'C': c_root, 'V': v_root, 'case': case_dir})
    if not package_root.is_dir() or not c_root.is_dir():
        raise FileNotFoundError('Frozen package and original C workspace must exist')
    if not isinstance(expected_revision, str) or not expected_revision.strip():
        raise ValueError('Expected package revision must be nonempty')
    if type(timeout) is not int or timeout < 1:
        raise ValueError('Timeout must be a positive integer')
    compile_files, names, _ = _validate_build(build)
    _validate_declared_paths(names)
    contract = Contract.model_validate(contract)
    if not isinstance(allowed_files, set) or not allowed_files or any(
        not isinstance(name, str) for name in allowed_files
    ):
        raise ValueError('Allowed DUT files must be a nonempty set of paths')
    if not allowed_files.issubset(set(compile_files)):
        raise ValueError('Allowed DUT files must be declared compile files')
    _validate_declared_paths(list(allowed_files))
    _validate_declared_paths(sorted(allowed_files))
    if not isinstance(patch, str) or not patch.strip():
        raise ValueError('Construction patch is required')

    # Validate every source name and the entire patch before creating either output.
    base_files = {}
    for name in names:
        source = contained(c_root, name)
        if not source.is_file():
            raise FileNotFoundError(f'Missing declared compile file: {name}')
    for name in compile_files:
        source = contained(c_root, name)
        base_files[name] = source.read_text()
    apply_unified_diff(base_files, patch, allowed_files)
    original_hashes = _hash_inputs(c_root, names)
    frozen = verify_package(package_root, expected_revision)
    packaged_contract = Contract.model_validate(
        json.loads(contained(package_root, 'contract.json').read_text())
    )
    if packaged_contract.model_dump() != contract.model_dump():
        raise ValueError('Construction Contract does not match the frozen package')
    package_hashes = frozen['files']
    patch_hash = hashlib.sha256(patch.encode()).hexdigest()
    signature_data = {
        'package_root': str(package_root), 'package_revision': expected_revision,
        'package_hashes': package_hashes, 'c_root': str(c_root), 'v_root': str(v_root),
        'case_dir': str(case_dir), 'contract_sha256': _canonical_hash(contract.model_dump()),
        'build_sha256': _canonical_hash(build), 'allowed_files': sorted(allowed_files),
        'patch_sha256': patch_hash, 'c_input_hashes': original_hashes,
        'tools': str(tools), 'timeout': timeout,
    }
    signature = _canonical_hash(signature_data)
    request_path = case_dir / 'request.json'
    final_path = case_dir / 'construction_eval.json'

    if resume:
        if not case_dir.is_dir() or not request_path.is_file():
            raise FileNotFoundError('Cannot resume without construction evaluation state')
        _load_request(case_dir, signature)
        if not v_root.is_dir():
            raise FileNotFoundError('Constructed V workspace is missing')
        manifest_path = v_root / 'construction.json'
        if not manifest_path.is_file():
            raise ValueError('Constructed V workspace has no provenance manifest')
        manifest = json.loads(manifest_path.read_text())
        state_path = case_dir / 'state.json'
        state = json.loads(state_path.read_text()) if state_path.exists() else {}
        if state.get('request_signature') != signature:
            raise ValueError('Construction evaluation state is stale')
        if (not isinstance(manifest, dict)
                or manifest.get('request_signature') != signature
                or manifest.get('patch_sha256') != patch_hash
                or manifest.get('package_revision') != expected_revision
                or manifest.get('package_hashes') != package_hashes
                or manifest.get('build_sha256') != signature_data['build_sha256']
                or manifest.get('c_input_hashes') != original_hashes
                or manifest.get('v_input_hashes') != state.get('v_input_hashes')):
            raise ValueError('Constructed V provenance is stale or unbound')
        expected_modified = state.get('construction', {}).get('modified_files')
        if manifest.get('modified_files') != expected_modified or not expected_modified:
            raise ValueError('Constructed V patch provenance is invalid')
        v_constructed_hashes = _hash_inputs(v_root, names)
        expected_v_hashes = state.get('v_input_hashes')
        if expected_v_hashes is None or v_constructed_hashes != expected_v_hashes:
            raise ValueError('Constructed V inputs changed; persisted evidence is stale')
        existing_final = _load_final(final_path, signature, contract)
        if existing_final is not None:
            return existing_final
    else:
        if v_root.exists() or case_dir.exists():
            raise FileExistsError('V or construction evaluation output workspace already exists')
        case_dir.mkdir(parents=True)
        _write_new_json(request_path, {**signature_data, 'signature': signature})
        result = apply_construction(
            v_root, contract, base_files, patch, allowed_files=allowed_files
        )
        result.update({
            'request_signature': signature,
            'patch_sha256': patch_hash,
            'package_revision': expected_revision,
            'package_hashes': package_hashes,
            'build_sha256': signature_data['build_sha256'],
            'c_input_hashes': original_hashes,
        })
        _atomic_json(v_root / 'construction.json', result)
        _copy_declared_inputs(c_root, v_root, names, compile_files)
        if _hash_inputs(c_root, names) != original_hashes:
            raise RuntimeError('Original C inputs changed during construction')
        v_constructed_hashes = _hash_inputs(v_root, names)
        result['v_input_hashes'] = v_constructed_hashes
        _atomic_json(v_root / 'construction.json', result)
        state = {
            'request_signature': signature, 'status': 'running', 'stage': 'C',
            'completed_phases': [], 'v_input_hashes': v_constructed_hashes,
            'construction': result, 'benchmark_admitted': False,
        }
        _atomic_json(case_dir / 'state.json', state)

    # Re-verify provenance before reusing or executing any phase.
    if verify_package(package_root, expected_revision)['files'] != package_hashes:
        raise ValueError('Frozen package changed; previous evidence is stale')
    if _hash_inputs(c_root, names) != original_hashes:
        raise ValueError('Original C inputs changed; previous evidence is stale')
    v_input_hashes = _hash_inputs(v_root, names)
    state = json.loads((case_dir / 'state.json').read_text())
    if state.get('v_input_hashes') != v_input_hashes:
        raise ValueError('Constructed V inputs changed; previous evidence is stale')

    phase_reports = {}
    for stage, root in (('C', c_root), ('V', v_root)):
        phase = _load_phase(case_dir, stage, signature, expected_revision)
        if phase is None:
            state.update({'status': 'running', 'stage': stage})
            _atomic_json(case_dir / 'state.json', state)
            attempt = _allocate_attempt(case_dir, stage)
            report = run_package(
                package_root, root, build, tools, attempt,
                expected_revision=expected_revision, timeout=timeout,
            )
            if (not isinstance(report, dict)
                    or report.get('package_revision') != expected_revision
                    or _result(report) is None):
                raise ValueError(f'{stage} worker returned an invalid or unbound report')
            if report.get('benchmark_admitted') is not False:
                raise ValueError(f'{stage} worker report has an unsupported admission claim')
            # Verify immutable inputs after each execution before persisting a usable phase.
            if verify_package(package_root, expected_revision)['files'] != package_hashes:
                raise RuntimeError('Frozen package changed during C/V execution')
            if _hash_inputs(c_root, names) != original_hashes:
                raise RuntimeError('Original C inputs changed during C/V execution')
            after_v_hashes = _hash_inputs(v_root, names)
            if after_v_hashes != v_input_hashes:
                raise RuntimeError('Constructed V inputs changed during C/V execution')
            result = _result(report)
            if result.execution_status != 'completed':
                # Keep the exclusive attempt and partial logs for audit, but do not
                # publish an incomplete phase as reusable evidence.
                _write_new_json(attempt / 'incomplete_report.json', {
                    'stage': stage, 'request_signature': signature,
                    'package_revision': expected_revision,
                    'input_hashes': original_hashes if stage == 'C' else v_input_hashes,
                    'report': report, 'benchmark_admitted': False,
                })
                phase_reports[stage] = report
                _, reasons, _ = _phase_eligibility(stage, report, contract)
                if stage == 'C':
                    c_reasons = reasons
                    break
                v_reasons = reasons
                break
            phase = {
                'stage': stage, 'request_signature': signature,
                'package_revision': expected_revision,
                'input_hashes': original_hashes if stage == 'C' else v_input_hashes,
                'report_sha256': hashlib.sha256(
                    json.dumps(report, sort_keys=True, separators=(',', ':')).encode()
                ).hexdigest(),
                'report': report, 'benchmark_admitted': False,
            }
            _write_new_json(case_dir / 'phase_results' / f'{stage}.json', phase)
            state = json.loads((case_dir / 'state.json').read_text())
            state['completed_phases'] = sorted(set(state.get('completed_phases', [])) | {stage})
            state['stage'] = 'V' if stage == 'C' else 'complete'
            _atomic_json(case_dir / 'state.json', state)
        else:
            expected_inputs = original_hashes if stage == 'C' else v_input_hashes
            if phase.get('input_hashes') != expected_inputs:
                raise ValueError(f'Persisted {stage} input hashes are stale')
        phase_reports[stage] = phase['report']
        _, _, complete = _phase_eligibility(stage, phase['report'], contract)
        if stage == 'C' and not complete:
            break

    c_eligible, c_reasons, c_complete = _phase_eligibility('C', phase_reports['C'], contract)
    v_report = phase_reports.get('V')
    causality = None
    if v_report is None:
        v_eligible, v_reasons, v_complete = False, ['v_not_run_after_incomplete_c'], False
    else:
        causality = classify_functional_failure(
            phase_reports['C'], v_report, contract, patch, analysis)
        v_eligible, v_reasons, v_complete = _phase_eligibility(
            'V', v_report, contract, causality)
    candidate = c_eligible and v_eligible
    if candidate:
        status = 'cv_candidate'
    elif c_complete and v_complete:
        status = 'not_candidate'
    else:
        status = 'inconclusive'
    v_annotated = None
    if v_report is not None and causality is not None:
        v_annotated = RunResult.model_validate(
            annotate_result(v_report, causality)['result'])
    elif v_report is not None:
        v_annotated = _result(v_report)
    final = {
        'status': status,
        'package_revision': expected_revision,
        'package_hashes': package_hashes,
        'build_sha256': signature_data['build_sha256'],
        'contract_sha256': signature_data['contract_sha256'],
        'vulnerability_class': contract.vulnerability_class,
        'security_impact_type': contract.security_impact_type,
        'causality': causality,
        'functional_failure_class': (causality or {}).get('functional_failure_class', 'none'),
        'causality_status': (causality or {}).get('status', 'not_applicable'),
        'functional_impact': {
            'C': impact_record(_result(phase_reports['C']), contract),
            **({'V': impact_record(v_annotated, contract)}
               if v_annotated is not None else {}),
        },
        'impact_model': ('impact_aware'
                         if (is_impact_aware(_result(phase_reports['C']))
                             or (v_annotated is not None and is_impact_aware(v_annotated)))
                         else 'legacy'),
        'patch_sha256': patch_hash,
        'modified_files': state.get('construction', {}).get('modified_files', []),
        'construction': state.get('construction', {}),
        'c_input_hashes_before': original_hashes,
        'c_input_hashes_after': _hash_inputs(c_root, names),
        'v_input_hashes_before_execution': v_input_hashes,
        'v_input_hashes_after': _hash_inputs(v_root, names),
        'C': phase_reports['C'],
        'V': v_report,
        'classification_reasons': c_reasons + v_reasons,
        'evidence_level': 'simulation' if c_complete and (v_complete or v_report is None) else 'none',
        'checker_validated': False,
        'limitations': [
            'Finite simulation is bounded evidence, not an unbounded proof.',
            'Checker semantics, DUT binding, causal localization, and asset impact are not independently established here.',
            'A C/V candidate is not a benchmark admission.',
        ],
        'benchmark_admitted': False,
    }
    from rtlbench.analysis.complexity import analyze_patch_complexity
    try:
        final['complexity'] = analyze_patch_complexity(c_root, build, patch)
    except (ValueError, OSError, RuntimeError) as exc:
        final['complexity'] = {
            'status': 'unavailable', 'patch_scope': 'unknown',
            'modified_file_count': len(final.get('modified_files', [])),
            'edit_site_count': 0, 'modified_module_count': 0,
            'security_impact_scope': 'unverified',
            'coordination_required': False,
            'cross_module_causality_verified': False,
            'rationale': f'{type(exc).__name__}: {exc}'[:1000],
        }
    final['request_signature'] = signature
    if final_path.exists():
        raise FileExistsError('Final construction evaluation result already exists')
    if not c_complete or (v_report is not None and not v_complete):
        state.update({
            'status': 'incomplete',
            'stage': 'C' if not c_complete else 'V',
            'benchmark_admitted': False,
        })
        _atomic_json(case_dir / 'state.json', state)
        return final
    _write_new_json(final_path, final)
    state.update({'status': 'complete' if status == 'cv_candidate' else status,
                  'stage': 'complete', 'result': str(final_path),
                  'benchmark_admitted': False})
    _atomic_json(case_dir / 'state.json', state)
    return final


def resume_construction_evaluation(*args, **kwargs) -> dict:
    """Resume a prior candidate evaluation while retaining its attempt evidence."""
    if len(args) > 6 and 'patch' in kwargs:
        values = list(args)
        values[6] = kwargs.pop('patch')
        args = tuple(values)
    kwargs['resume'] = True
    return run_construction_evaluation(*args, **kwargs)
