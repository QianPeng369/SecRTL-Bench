"""Durable, candidate-only A5 repair evaluation against a frozen package."""
from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path
from typing import Any

from rtlbench.agents.repair import repair_from_diagnostic, validate_repair_diagnostic
from rtlbench.dataset.corpus import contained, sha256
from rtlbench.schemas import Contract, RunResult
from rtlbench.utils.patch import apply_unified_diff
from rtlbench.verification.package import verify_package
from rtlbench.verification.worker import run_package
from rtlbench.verification.causality import annotate_result
from rtlbench.verification.impact import (
    active_clean, active_violation, has_functional_failure, impact_record,
    is_impact_aware,
)



def _canonical_hash(value: object) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(',', ':')).encode()
    return hashlib.sha256(encoded).hexdigest()


def _path(value: Path | str, label: str) -> Path:
    if not isinstance(value, (Path, str)):
        raise TypeError(f'{label} must be a path')
    return Path(value).resolve()


def _separate(paths: dict[str, Path]) -> None:
    values = list(paths.items())
    for index, (left_name, left) in enumerate(values):
        for right_name, right in values[index + 1:]:
            if left == right or left in right.parents or right in left.parents:
                raise ValueError(f'{left_name} and {right_name} workspaces must be separate')


def _validate_declared_paths(names: list[str]) -> None:
    for name in names:
        if not isinstance(name, str) or not name:
            raise ValueError('Build input paths must be nonempty strings')
        path = Path(name)
        if path.is_absolute() or '\\' in name or '..' in path.parts:
            raise ValueError(f'Unsafe build input path: {name}')


def _validate_build(build: dict[str, Any]) -> tuple[list[str], list[str]]:
    if not isinstance(build, dict):
        raise TypeError('Build declaration must be an object')
    top_module = build.get('top_module')
    if not isinstance(top_module, str) or not top_module.strip():
        raise ValueError('Build top_module must be a nonempty module name')
    compile_files = build.get('compile_files')
    if (not isinstance(compile_files, list) or not compile_files
            or any(not isinstance(name, str) for name in compile_files)):
        raise ValueError('Build compile_files must be a nonempty list of paths')
    if len(set(compile_files)) != len(compile_files):
        raise ValueError('Build compile_files must be unique')
    ancillary: list[str] = []
    for field in ('header_files', 'resources'):
        value = build.get(field, [])
        if not isinstance(value, list) or any(not isinstance(name, str) for name in value):
            raise ValueError(f'Build {field} must be a list of paths')
        ancillary.extend(value)
    names = list(dict.fromkeys(compile_files + ancillary))
    _validate_declared_paths(names)
    return compile_files, sorted(names)


def _hash_inputs(root: Path, names: list[str]) -> dict[str, str]:
    result = {}
    for name in names:
        path = contained(root, name)
        if not path.is_file():
            raise FileNotFoundError(f'Missing declared RTL input: {name}')
        result[name] = sha256(path)
    return result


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


def _report_result(report: dict) -> RunResult | None:
    if not isinstance(report, dict) or not isinstance(report.get('result'), dict):
        return None
    try:
        return RunResult.model_validate(report['result'])
    except Exception:
        return None


def _active_violation(report: dict, contract: Contract | dict | None = None,
                      causality: dict | None = None) -> bool:
    return active_violation(report, contract, causality)


def _active_clean(report: dict, contract: Contract | dict | None = None, *,
                  stage: str = 'R') -> bool:
    return active_clean(report, contract, stage=stage)


def _coverage_reasons(c_report: dict | None, r_report: dict | None) -> list[str]:
    """Reject a repair that only passes by disabling normal service/coverage."""
    c_cov = (c_report or {}).get('coverage') or {}
    r_cov = (r_report or {}).get('coverage') or {}
    c_counts = c_cov.get('counts') or {}
    r_counts = r_cov.get('counts') or {}
    reasons = []
    for name in ('normal_operations', 'checked_vectors', 'security_observations'):
        expected = int(c_counts.get(name, 0) or 0)
        actual = int(r_counts.get(name, 0) or 0)
        if expected > 0 and actual < expected:
            reasons.append(f'r_coverage_{name}_reduced')
    return reasons


def _load_json(path: Path, label: str) -> dict:
    try:
        value = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f'Invalid {label}') from exc
    if not isinstance(value, dict):
        raise ValueError(f'{label} must be an object')
    return value


def _phase_hash(report: dict) -> str:
    return _canonical_hash(report)


def _load_a4_phase(a4_dir: Path, stage: str, expected_revision: str,
                   request_signature: str) -> dict:
    value = _load_json(a4_dir / 'phase_results' / f'{stage}.json', f'A4 {stage} phase')
    if (value.get('request_signature') != request_signature
            or value.get('package_revision') != expected_revision
            or value.get('benchmark_admitted') is not False):
        raise ValueError(f'A4 {stage} phase is stale or unbound')
    report = value.get('report')
    if not isinstance(report, dict) or value.get('report_sha256') != _phase_hash(report):
        raise ValueError(f'A4 {stage} phase report hash is invalid')
    if report.get('package_revision') != expected_revision or report.get('benchmark_admitted') is not False:
        raise ValueError(f'A4 {stage} report is stale or has an unsupported admission claim')
    result = _report_result(report)
    if result is None or result.execution_status != 'completed':
        raise ValueError(f'A4 {stage} phase is not complete')
    return value


def _validate_a4(
    a4_dir: Path,
    package_root: Path,
    contract: Contract,
    build: dict,
    expected_revision: str,
    v_root: Path,
    names: list[str],
) -> tuple[dict, dict, str]:
    final = _load_json(a4_dir / 'construction_eval.json', 'A4 construction evidence')
    if final.get('request_signature') != _load_json(a4_dir / 'request.json', 'A4 request').get('signature'):
        raise ValueError('A4 construction evidence request signature is invalid')
    if final.get('status') != 'cv_candidate' or final.get('benchmark_admitted') is not False:
        raise ValueError('A5 requires a completed A4 cv_candidate evidence directory')
    if final.get('checker_validated') is not False:
        raise ValueError('A4 evidence has an unsupported checker claim')
    if final.get('package_revision') != expected_revision:
        raise ValueError('A4 package revision does not match the requested package')
    frozen = verify_package(package_root, expected_revision)
    if final.get('package_hashes') != frozen.get('files'):
        raise ValueError('A4 package hashes are stale')
    if final.get('build_sha256') != _canonical_hash(build):
        raise ValueError('A4 build declaration is stale')
    if final.get('contract_sha256') != _canonical_hash(contract.model_dump()):
        raise ValueError('A4 Contract is stale')
    signature = final.get('request_signature')
    if not isinstance(signature, str) or not signature:
        raise ValueError('A4 evidence has no request signature')
    request = _load_json(a4_dir / 'request.json', 'A4 request')
    if request.get('signature') != signature:
        raise ValueError('A4 request signature is invalid')
    c_phase = _load_a4_phase(a4_dir, 'C', expected_revision, signature)
    v_phase = _load_a4_phase(a4_dir, 'V', expected_revision, signature)
    if final.get('C') != c_phase.get('report') or final.get('V') != v_phase.get('report'):
        raise ValueError('A4 embedded phase reports do not match phase evidence')
    if not _active_violation(v_phase['report'], contract, final.get('causality')):
        raise ValueError('A4 V evidence is not an active known functional violation')
    from rtlbench.verification.impact import has_functional_failure as _has_failure
    if (_has_failure(RunResult.model_validate(v_phase['report']['result']))
            and (final.get('causality') or {}).get('status') != 'verified'):
        raise ValueError('A4 V has a functional failure without verified causality')
    v_before = final.get('v_input_hashes_before_execution')
    v_after = final.get('v_input_hashes_after')
    if v_before != v_after or v_before != v_phase.get('input_hashes'):
        raise ValueError('A4 V input hashes are inconsistent')
    current = _hash_inputs(v_root, names)
    if current != v_before:
        raise ValueError('V inputs changed since A4 evidence')
    if final.get('C', {}).get('result') != c_phase['report'].get('result'):
        raise ValueError('A4 C report is inconsistent')
    return final, v_phase['report'], signature


def _diagnostic_projection(report: dict, causality: dict | None = None) -> dict:
    result = _report_result(report)
    if result is None:
        raise ValueError('A4 V report has no normalized result')
    if causality and (has_functional_failure(result)
                      or causality.get('status') not in {
                          None, 'not_checked', 'not_applicable'}):
        from rtlbench.verification.causality import annotate_result
        result = RunResult.model_validate(annotate_result(report, causality)['result'])
    projection = result.model_dump()
    if result.functional_failure_class == 'target_related_functional_violation':
        projection['failure_kind'] = 'target_related_functional_violation'
    elif result.normal_functional_failures or result.functional_result == 'failed':
        projection['failure_kind'] = 'functional_regression'
    elif (result.attack_functional_anomalies or result.legal_input_anomalies
          or result.target_related_functional_anomalies):
        projection['failure_kind'] = 'security_related_functional_anomaly'
    else:
        projection['failure_kind'] = 'property_violation'
    return projection


def _validate_persisted_phase(case_dir: Path, stage: str, signature: str,
                              expected_revision: str, expected_inputs: dict[str, str]) -> dict | None:
    path = case_dir / 'phase_results' / f'{stage}.json'
    if not path.exists():
        return None
    value = _load_json(path, f'persisted {stage} phase')
    if (value.get('request_signature') != signature
            or value.get('package_revision') != expected_revision
            or value.get('input_hashes') != expected_inputs
            or value.get('benchmark_admitted') is not False):
        raise ValueError(f'Persisted {stage} phase is stale or unbound')
    report = value.get('report')
    result = _report_result(report)
    if result is None or result.execution_status != 'completed':
        raise ValueError(f'Persisted {stage} phase is incomplete')
    if value.get('report_sha256') != _phase_hash(report):
        raise ValueError(f'Persisted {stage} report hash is invalid')
    if report.get('package_revision') != expected_revision or report.get('benchmark_admitted') is not False:
        raise ValueError(f'Persisted {stage} report is stale')
    return value


def _copy_inputs(source: Path, destination: Path, names: list[str]) -> None:
    for name in names:
        source_path = contained(source, name)
        if not source_path.is_file():
            raise FileNotFoundError(f'Missing declared RTL input: {name}')
        target = contained(destination, name)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source_path, target)


def _write_r_workspace(
    r_root: Path,
    v_root: Path,
    contract: Contract,
    build: dict,
    names: list[str],
    compile_files: list[str],
    allowed_files: set[str],
    diagnostic: dict,
    patch: str,
    *,
    request_signature: str,
    patch_hash: str,
    diagnostic_hash: str,
    a4_signature: str,
    package_revision: str,
) -> dict:
    current_files = {
        name: contained(v_root, name).read_text() for name in compile_files
    }
    repair = repair_from_diagnostic(
        r_root, contract, current_files, diagnostic, patch,
        allowed_files=allowed_files,
    )
    _copy_inputs(v_root, r_root, [name for name in names if name not in compile_files])
    repair.update({
        'request_signature': request_signature,
        'a4_request_signature': a4_signature,
        'package_revision': package_revision,
        'patch_sha256': patch_hash,
        'diagnostic_sha256': diagnostic_hash,
        'benchmark_admitted': False,
    })
    _atomic_json(r_root / 'repair.json', repair)
    return repair


def _final_result(
    signature: str,
    expected_revision: str,
    package_hashes: dict,
    build_hash: str,
    contract_hash: str,
    patch_hash: str,
    diagnostic_hash: str,
    a4_signature: str,
    v_before: dict,
    v_after: dict,
    r_before: dict,
    r_after: dict,
    repair: dict,
    v_report: dict,
    r_report: dict | None,
    *,
    contract: Contract | dict | None = None,
    a4_causality: dict | None = None,
    coverage_reasons: list[str] | None = None,
    status: str,
    reasons: list[str],
) -> dict:
    impact = {}
    for label, report in (('V', v_report), ('R', r_report)):
        result = _report_result(report) if report is not None else None
        if result is not None:
            if label == 'V' and isinstance(a4_causality, dict):
                result = RunResult.model_validate(
                    annotate_result({'result': result.model_dump()}, a4_causality)['result'])
            impact[label] = impact_record(result, contract)
    return {
        'status': status,
        'patch_applied': bool(repair.get('modified_files')),
        'package_revision': expected_revision,
        'package_hashes': package_hashes,
        'build_sha256': build_hash,
        'contract_sha256': contract_hash,
        'vulnerability_class': (contract.vulnerability_class
                                 if isinstance(contract, Contract)
                                 else (contract or {}).get('vulnerability_class', 'function_preserving')),
        'security_impact_type': (contract.security_impact_type
                                  if isinstance(contract, Contract)
                                  else (contract or {}).get('security_impact_type', 'unknown')),
        'functional_impact': impact,
        'a4_causality': a4_causality,
        'causality_status': (a4_causality or {}).get('status', 'not_applicable'),
        'functional_failure_class': (a4_causality or {}).get(
            'functional_failure_class', 'none'),
        'residual_target_anomalies': (
            _report_result(r_report).target_related_functional_anomalies
            if r_report is not None and _report_result(r_report) is not None else 0),
        'repair_coverage_reasons': coverage_reasons or [],
        'impact_model': ('impact_aware' if any(
            is_impact_aware(_report_result(report))
            for report in (v_report, r_report) if _report_result(report) is not None) else 'legacy'),
        'patch_sha256': patch_hash,
        'diagnostic_sha256': diagnostic_hash,
        'a4_request_signature': a4_signature,
        'request_signature': signature,
        'modified_files': repair.get('modified_files', []),
        'repair': repair,
        'v_input_hashes_before_execution': v_before,
        'v_input_hashes_after': v_after,
        'r_input_hashes_before_execution': r_before,
        'r_input_hashes_after': r_after,
        'V': v_report,
        'R': r_report,
        'classification_reasons': reasons,
        'evidence_level': 'simulation' if r_report is not None else 'none',
        'checker_validated': False,
        'limitations': [
            'Finite simulation is bounded evidence, not an unbounded proof.',
            'Repair success is not causal localization, checker validation, or formal proof.',
            'A repair candidate is not a benchmark admission.',
        ],
        'benchmark_admitted': False,
    }


def run_repair_evaluation(
    package_root: Path | str,
    a4_case_dir: Path | str,
    v_root: Path | str,
    r_root: Path | str,
    contract: Contract | dict,
    build: dict[str, Any],
    allowed_files: set[str],
    diagnostic: dict,
    patch: str,
    tools: Path | str,
    case_dir: Path | str,
    *,
    expected_revision: str,
    timeout: int = 60,
    resume: bool = False,
) -> dict:
    """Apply and grade one independent repair candidate in isolated R evidence.

    This records finite, hash-bound V/R evidence only.  It never asserts causal
    repair, checker validity, formal proof, or benchmark admission.
    """
    package_root = _path(package_root, 'Package root')
    a4_case_dir = _path(a4_case_dir, 'A4 evidence directory')
    v_root = _path(v_root, 'V root')
    r_root = _path(r_root, 'R root')
    tools = _path(tools, 'Tools directory')
    case_dir = _path(case_dir, 'Case directory')
    _separate({
        'package': package_root, 'A4': a4_case_dir, 'V': v_root,
        'R': r_root, 'case': case_dir,
    })
    if (not package_root.is_dir() or not a4_case_dir.is_dir() or not v_root.is_dir()):
        raise FileNotFoundError('Frozen package, A4 evidence, and V workspace must exist')
    if not isinstance(expected_revision, str) or not expected_revision.strip():
        raise ValueError('Expected package revision must be nonempty')
    if type(timeout) is not int or timeout < 1:
        raise ValueError('Timeout must be a positive integer')
    contract = Contract.model_validate(contract)
    compile_files, names = _validate_build(build)
    if not isinstance(allowed_files, set) or not allowed_files or not allowed_files.issubset(set(compile_files)):
        raise ValueError('Allowed repair files must be declared DUT compile files')
    _validate_declared_paths(sorted(allowed_files))
    diagnostic_model = validate_repair_diagnostic(diagnostic)
    diagnostic = diagnostic_model.model_dump(exclude_none=True)
    if not isinstance(patch, str) or not patch.strip():
        raise ValueError('Repair patch is required')
    package = verify_package(package_root, expected_revision)
    packaged_contract = Contract.model_validate(
        json.loads(contained(package_root, 'contract.json').read_text())
    )
    if packaged_contract.model_dump() != contract.model_dump():
        raise ValueError('Repair Contract does not match the frozen package')
    a4_final, a4_v_report, a4_signature = _validate_a4(
        a4_case_dir, package_root, contract, build, expected_revision, v_root, names
    )
    expected_projection = _diagnostic_projection(a4_v_report, a4_final.get('causality'))
    if diagnostic != expected_projection:
        raise ValueError('Repair diagnostic does not match A4 V evidence')
    v_hashes = _hash_inputs(v_root, names)
    current_files = {name: contained(v_root, name).read_text() for name in compile_files}
    apply_unified_diff(current_files, patch, allowed_files)
    patch_hash = hashlib.sha256(patch.encode()).hexdigest()
    diagnostic_hash = _canonical_hash(diagnostic)
    signature_data = {
        'package_revision': expected_revision,
        'package_hashes': package['files'],
        'a4_case_dir': str(a4_case_dir),
        'a4_request_signature': a4_signature,
        'v_root': str(v_root), 'r_root': str(r_root),
        'case_dir': str(case_dir), 'v_input_hashes': v_hashes,
        'contract_sha256': _canonical_hash(contract.model_dump()),
        'build_sha256': _canonical_hash(build),
        'allowed_files': sorted(allowed_files),
        'patch_sha256': patch_hash, 'diagnostic_sha256': diagnostic_hash,
        'tools': str(tools), 'timeout': timeout,
    }
    signature = _canonical_hash(signature_data)
    request_path = case_dir / 'request.json'
    final_path = case_dir / 'repair_eval.json'

    if resume:
        if not case_dir.is_dir() or not request_path.is_file():
            raise FileNotFoundError('Cannot resume without repair evaluation state')
        request = _load_json(request_path, 'repair request')
        if request.get('signature') != signature:
            raise ValueError('Repair evaluation request changed; previous evidence is stale')
        if not r_root.is_dir():
            raise FileNotFoundError('Repaired R workspace is missing')
        repair = _load_json(r_root / 'repair.json', 'repair provenance')
        if (repair.get('request_signature') != signature
                or repair.get('patch_sha256') != patch_hash
                or repair.get('diagnostic_sha256') != diagnostic_hash
                or repair.get('a4_request_signature') != a4_signature):
            raise ValueError('Repair provenance is stale or unbound')
        if not repair.get('modified_files'):
            raise ValueError('Repair provenance has no applied modification')
        r_hashes = _hash_inputs(r_root, names)
    else:
        if r_root.exists() or case_dir.exists():
            raise FileExistsError('R or repair evaluation output workspace already exists')
        case_dir.mkdir(parents=True)
        _write_new_json(request_path, {
            **{key: value for key, value in signature_data.items()
               if key not in {'patch_sha256'}},
            'signature': signature, 'patch_sha256': patch_hash,
            'benchmark_admitted': False,
        })
        repair = _write_r_workspace(
            r_root, v_root, contract, build, names, compile_files, allowed_files,
            diagnostic, patch,
            request_signature=signature, patch_hash=patch_hash,
            diagnostic_hash=diagnostic_hash, a4_signature=a4_signature,
            package_revision=expected_revision,
        )
        r_hashes = _hash_inputs(r_root, names)
        _atomic_json(r_root / 'repair.json', {
            **repair, 'v_input_hashes': v_hashes, 'r_input_hashes': r_hashes,
        })
        _atomic_json(case_dir / 'state.json', {
            'request_signature': signature, 'status': 'running', 'stage': 'V',
            'completed_phases': [], 'v_input_hashes': v_hashes,
            'r_input_hashes': r_hashes, 'repair': repair,
            'benchmark_admitted': False,
        })

    # The package and original V inputs are immutable across every phase and resume.
    if verify_package(package_root, expected_revision)['files'] != package['files']:
        raise ValueError('Frozen package changed; previous evidence is stale')
    if _hash_inputs(v_root, names) != v_hashes:
        raise ValueError('V inputs changed; previous evidence is stale')
    if _hash_inputs(r_root, names) != r_hashes:
        raise ValueError('R inputs changed; previous evidence is stale')

    phase_reports: dict[str, dict | None] = {}
    for stage, root, input_hashes in (
        ('V', v_root, v_hashes), ('R', r_root, r_hashes)
    ):
        phase = _validate_persisted_phase(
            case_dir, stage, signature, expected_revision, input_hashes
        )
        if phase is None:
            state = _load_json(case_dir / 'state.json', 'repair state')
            state.update({'status': 'running', 'stage': stage})
            _atomic_json(case_dir / 'state.json', state)
            attempt = _allocate_attempt(case_dir, stage)
            report = run_package(
                package_root, root, build, tools, attempt,
                expected_revision=expected_revision, timeout=timeout,
            )
            if (not isinstance(report, dict) or report.get('package_revision') != expected_revision
                    or _report_result(report) is None
                    or report.get('benchmark_admitted') is not False):
                raise ValueError(f'{stage} worker returned an invalid or unbound report')
            if verify_package(package_root, expected_revision)['files'] != package['files']:
                raise RuntimeError('Frozen package changed during repair evaluation')
            if _hash_inputs(v_root, names) != v_hashes:
                raise RuntimeError('V inputs changed during repair evaluation')
            after_hashes = _hash_inputs(root, names)
            if after_hashes != input_hashes:
                raise RuntimeError(f'{stage} inputs changed during repair evaluation')
            result = _report_result(report)
            if result.execution_status != 'completed':
                _write_new_json(attempt / 'incomplete_report.json', {
                    'stage': stage, 'request_signature': signature,
                    'package_revision': expected_revision,
                    'input_hashes': input_hashes, 'report': report,
                    'benchmark_admitted': False,
                })
                phase_reports[stage] = report
                break
            phase = {
                'stage': stage, 'request_signature': signature,
                'package_revision': expected_revision, 'input_hashes': input_hashes,
                'report_sha256': _phase_hash(report), 'report': report,
                'benchmark_admitted': False,
            }
            _write_new_json(case_dir / 'phase_results' / f'{stage}.json', phase)
            state = _load_json(case_dir / 'state.json', 'repair state')
            state['completed_phases'] = sorted(set(state.get('completed_phases', [])) | {stage})
            state['stage'] = 'R' if stage == 'V' else 'complete'
            _atomic_json(case_dir / 'state.json', state)
        phase_reports[stage] = phase['report'] if phase is not None else None
        if stage == 'V' and phase_reports['V'] is not None:
            v_result = _report_result(phase_reports['V'])
            if v_result is None or v_result.execution_status != 'completed':
                break
            if not _active_violation(phase_reports['V'], contract,
                                     a4_final.get('causality')):
                break

    v_report = phase_reports.get('V')
    r_report = phase_reports.get('R')
    v_complete = _report_result(v_report) is not None and _report_result(v_report).execution_status == 'completed'
    r_complete = _report_result(r_report) is not None and _report_result(r_report).execution_status == 'completed'
    coverage_reasons = _coverage_reasons(a4_final.get('C'), r_report)
    if not v_complete or (v_report is not None and not r_complete):
        status = 'inconclusive'
    elif not _active_violation(v_report, contract, a4_final.get('causality')):
        status = 'repair_failed'
    elif not _active_clean(r_report, contract) or coverage_reasons:
        status = 'repair_failed'
    else:
        status = 'repair_success'
    reasons = []
    if not _active_violation(v_report, contract, a4_final.get('causality')):
        reasons.append('v_baseline_not_active_known_functional_violation')
    if v_complete and r_report is None:
        reasons.append('r_not_run_after_invalid_v_baseline')
    if r_report is not None and not _active_clean(r_report, contract):
        reasons.append('r_repair_not_clean_and_functionally_passing')
    reasons.extend(coverage_reasons)
    state = _load_json(case_dir / 'state.json', 'repair state')
    final = _final_result(
        signature, expected_revision, package['files'], signature_data['build_sha256'],
        signature_data['contract_sha256'], patch_hash, diagnostic_hash, a4_signature,
        v_hashes, _hash_inputs(v_root, names), r_hashes, _hash_inputs(r_root, names),
        repair, v_report, r_report, contract=contract,
        a4_causality=a4_final.get('causality'), coverage_reasons=coverage_reasons,
        status=status, reasons=reasons,
    )
    if not v_complete or (v_report is not None and not r_complete):
        state.update({'status': 'incomplete', 'stage': 'V' if not v_complete else 'R',
                      'benchmark_admitted': False})
        _atomic_json(case_dir / 'state.json', state)
        return final
    if final_path.exists():
        existing = _load_json(final_path, 'existing repair evaluation')
        if existing.get('request_signature') != signature:
            raise FileExistsError('Existing repair evaluation evidence is unbound or invalid')
        return existing
    _write_new_json(final_path, final)
    state.update({'status': status, 'stage': 'complete', 'result': str(final_path),
                  'benchmark_admitted': False})
    _atomic_json(case_dir / 'state.json', state)
    return final


def resume_repair_evaluation(*args, **kwargs) -> dict:
    """Resume a prior repair evaluation while retaining every prior attempt."""
    kwargs['resume'] = True
    return run_repair_evaluation(*args, **kwargs)
