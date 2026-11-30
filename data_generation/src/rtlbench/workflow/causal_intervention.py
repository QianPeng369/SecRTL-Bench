"""Durable, bounded rollback/forward intervention execution."""
from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path
from typing import Any

from rtlbench.dataset.corpus import contained, sha256
from rtlbench.schemas import RunResult
from rtlbench.utils.patch import apply_unified_diff
from rtlbench.verification.ground_truth_review import (
    InterventionOperation,
    InterventionRecord,
)
from rtlbench.verification.package import verify_package
from rtlbench.verification.causality import (
    annotate_result, classify_functional_failure,
)
from rtlbench.verification.impact import functional_reasons
from rtlbench.verification.worker import run_package


def _hash(value: object) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(',', ':'),
                         ensure_ascii=False, allow_nan=False).encode('utf-8')
    return hashlib.sha256(encoded).hexdigest()


def _path(value: Path | str, label: str) -> Path:
    if not isinstance(value, (Path, str)):
        raise TypeError(f'{label} must be a path')
    return Path(value).resolve()


def _separate(paths: dict[str, Path]) -> None:
    entries = list(paths.items())
    for index, (left_name, left) in enumerate(entries):
        for right_name, right in entries[index + 1:]:
            if left == right or left in right.parents or right in left.parents:
                raise ValueError(f'{left_name} and {right_name} workspaces must be separate')


def _build_inputs(build: dict[str, Any]) -> tuple[list[str], list[str]]:
    if not isinstance(build, dict):
        raise TypeError('Build declaration must be an object')
    if not isinstance(build.get('top_module'), str) or not build['top_module'].strip():
        raise ValueError('Build top_module must be a nonempty module name')
    compile_files = build.get('compile_files')
    if not isinstance(compile_files, list) or not compile_files or any(
        not isinstance(name, str) or not name for name in compile_files
    ) or len(set(compile_files)) != len(compile_files):
        raise ValueError('Build compile_files must be a nonempty unique list of paths')
    ancillary = []
    for field in ('header_files', 'resources'):
        values = build.get(field, [])
        if not isinstance(values, list) or any(not isinstance(name, str) or not name for name in values):
            raise ValueError(f'Build {field} must be a list of paths')
        ancillary.extend(values)
    names = list(dict.fromkeys(compile_files + ancillary))
    for name in names:
        path = Path(name)
        if path.is_absolute() or '\\' in name or '..' in path.parts:
            raise ValueError(f'Unsafe build input path: {name}')
    return compile_files, sorted(names)


def _input_hashes(root: Path, names: list[str]) -> dict[str, str]:
    hashes = {}
    for name in names:
        path = contained(root, name)
        if not path.is_file():
            raise FileNotFoundError(f'Missing declared RTL input: {name}')
        hashes[name] = sha256(path)
    return hashes


def _atomic_json(path: Path, value: dict) -> None:
    temporary = path.with_name(path.name + '.tmp')
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    temporary.replace(path)


def _write_new_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8') as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2, sort_keys=True)
        handle.write('\n')


def _allocate_attempt(case_dir: Path) -> Path:
    attempts = case_dir / 'attempts'
    attempts.mkdir(parents=True, exist_ok=True)
    index = 1
    while True:
        attempt = attempts / f'attempt-{index:06d}'
        try:
            attempt.mkdir()
            return attempt
        except FileExistsError:
            index += 1


def _validate_source(source_report: dict, source_role: str, revision: str,
                     source_hashes: dict[str, str], contract: dict | None = None,
                     causality: dict | None = None) -> dict:
    if (not isinstance(source_report, dict)
            or source_report.get('package_revision') != revision
            or source_report.get('package_verified') is not True
            or source_report.get('benchmark_admitted') is not False):
        raise ValueError('Intervention source report is stale or unverified')
    if (source_report.get('input_hashes') != source_hashes
            or source_report.get('input_hashes_before') != source_hashes
            or source_report.get('input_hashes_after') != source_hashes):
        raise ValueError('Intervention source report inputs do not match its workspace')
    try:
        result = RunResult.model_validate(source_report.get('result', {})).model_dump()
    except Exception as exc:
        raise ValueError('Intervention source report has an invalid normalized result') from exc
    expected = 'violated' if source_role == 'V' else 'no_violation_observed'
    model = RunResult.model_validate(result)
    if source_role == 'V' and isinstance(causality, dict):
        model = RunResult.model_validate(
            annotate_result({'result': result}, causality)['result'])
    if (result['execution_status'] != 'completed'
            or functional_reasons(model, contract, source_role)
            or result['property_result'] != expected
            or not result['trigger_reached'] or result['checks'] <= 0
            or result['unknowns'] != 0):
        raise ValueError('Intervention source result is not an active, known source variant')
    return result


def _load_state(case_dir: Path, signature: str) -> dict:
    request_path = case_dir / 'request.json'
    state_path = case_dir / 'state.json'
    if not request_path.is_file() or not state_path.is_file():
        raise FileNotFoundError('Intervention resume state is incomplete')
    request = json.loads(request_path.read_text(encoding='utf-8'))
    state = json.loads(state_path.read_text(encoding='utf-8'))
    if (not isinstance(request, dict) or request.get('signature') != signature
            or not isinstance(state, dict) or state.get('request_signature') != signature):
        raise ValueError('Intervention request changed; previous evidence is stale')
    return state


def run_causal_intervention(
    package_root: Path | str,
    source_root: Path | str,
    output_root: Path | str,
    source_report: dict,
    operation: dict,
    patch: str,
    build: dict,
    allowed_files: set[str],
    tools: Path | str,
    case_dir: Path | str,
    *,
    intervention_id: str,
    source_role: str,
    expected_revision: str,
    timeout: int = 60,
    resume: bool = False,
    source_causality: dict | None = None,
) -> dict:
    """Apply one declared intervention in a fresh copy and execute it.

    A successful record supports only the supplied finite simulation scope. The
    witness and dependency hashes bind caller-supplied evidence references; this
    runner does not independently prove the semantics of either claim.
    """
    package_root = _path(package_root, 'Package root')
    source_root = _path(source_root, 'Source root')
    output_root = _path(output_root, 'Output root')
    tools = _path(tools, 'Tools directory')
    case_dir = _path(case_dir, 'Intervention case directory')
    _separate({'package': package_root, 'source': source_root,
               'output': output_root, 'case': case_dir})
    contract = None
    try:
        contract = json.loads((package_root / 'contract.json').read_text(encoding='utf-8'))
    except (OSError, json.JSONDecodeError):
        pass
    if not package_root.is_dir() or not source_root.is_dir():
        raise FileNotFoundError('Frozen package and intervention source must exist')
    if not isinstance(intervention_id, str) or not intervention_id.strip():
        raise ValueError('Intervention id must be nonempty')
    if source_role not in {'C', 'V'}:
        raise ValueError('Intervention source role must be C or V')
    parsed_operation = InterventionOperation.model_validate(operation)
    expected_role = 'V' if parsed_operation.kind == 'rollback' else 'C'
    if source_role != expected_role:
        raise ValueError('Intervention source role does not match its direction')
    if type(timeout) is not int or timeout < 1:
        raise ValueError('Timeout must be a positive integer')
    if not isinstance(patch, str) or not patch.strip():
        raise ValueError('Intervention patch is required')
    if not isinstance(allowed_files, set) or not allowed_files or any(
        not isinstance(name, str) for name in allowed_files
    ):
        raise ValueError('Allowed intervention files must be a nonempty set')
    compile_files, names = _build_inputs(build)
    if not allowed_files.issubset(set(compile_files)):
        raise ValueError('Allowed intervention files must be declared compile files')
    if parsed_operation.target_file not in allowed_files:
        raise ValueError('Intervention target must be an authorized compile file')
    frozen = verify_package(package_root, expected_revision)
    source_hashes = _input_hashes(source_root, names)
    _validate_source(source_report, source_role, expected_revision, source_hashes,
                     contract, source_causality)
    source_variant_hash = _hash(source_hashes)
    if source_hashes[parsed_operation.target_file] != parsed_operation.target_sha256:
        raise ValueError('Intervention target hash does not match source variant')
    source_report_hash = _hash(source_report)
    operation_hash = _hash(parsed_operation.model_dump())
    patch_hash = hashlib.sha256(patch.encode('utf-8')).hexdigest()
    signature_data = {
        'intervention_id': intervention_id,
        'kind': parsed_operation.kind,
        'source_role': source_role,
        'package_revision': expected_revision,
        'package_hashes': frozen['files'],
        'source_root': str(source_root),
        'source_variant_sha256': source_variant_hash,
        'source_input_hashes': source_hashes,
        'source_report_sha256': source_report_hash,
        'output_root': str(output_root),
        'case_dir': str(case_dir),
        'operation': parsed_operation.model_dump(),
        'intervention_sha256': operation_hash,
        'patch_sha256': patch_hash,
        'build_sha256': _hash(build),
        'allowed_files': sorted(allowed_files),
        'tools': str(tools),
        'timeout': timeout,
    }
    if source_causality is not None:
        signature_data['source_causality_sha256'] = _hash(source_causality)
    signature = _hash(signature_data)
    request_path = case_dir / 'request.json'
    state_path = case_dir / 'state.json'
    final_path = case_dir / 'intervention.json'
    outcome_path = case_dir / 'outcome.json'

    if resume:
        state = _load_state(case_dir, signature)
        if state.get('status') in {'complete', 'not_supported'}:
            result_path = final_path if state['status'] == 'complete' else outcome_path
            result = json.loads(result_path.read_text(encoding='utf-8'))
            if not isinstance(result, dict) or result.get('request_signature') != signature:
                raise ValueError('Persisted intervention outcome is stale or unbound')
            if state['status'] == 'complete':
                record = result.get('record')
                InterventionRecord.model_validate(record)
                return record
            return result
        if not output_root.is_dir():
            raise FileNotFoundError('Intervention output workspace is missing')
        manifest_path = output_root / 'intervention.json'
        if not manifest_path.is_file():
            raise ValueError('Intervention output has no provenance manifest')
        manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
        if (not isinstance(manifest, dict)
                or manifest.get('request_signature') != signature
                or manifest.get('package_hashes') != frozen['files']
                or manifest.get('source_input_hashes') != source_hashes
                or manifest.get('source_report_sha256') != source_report_hash
                or manifest.get('operation_sha256') != operation_hash):
            raise ValueError('Intervention output provenance is stale or unbound')
        output_hashes = _input_hashes(output_root, names)
        if output_hashes != state.get('output_input_hashes'):
            raise ValueError('Intervention output inputs changed; previous evidence is stale')
    else:
        if output_root.exists() or case_dir.exists():
            raise FileExistsError('Intervention output or case workspace already exists')
        source_files = {}
        for name in compile_files:
            source_files[name] = contained(source_root, name).read_text(encoding='utf-8')
        changed_files = apply_unified_diff(source_files, patch, allowed_files)
        modified_files = sorted(name for name in source_files
                                if source_files[name] != changed_files[name])
        if modified_files != [parsed_operation.target_file]:
            raise ValueError('Intervention patch must change exactly its declared target file')
        case_dir.mkdir(parents=True)
        _write_new_json(request_path, {**signature_data, 'signature': signature,
                                       'benchmark_admitted': False})
        output_root.mkdir(parents=True)
        for name in names:
            source = contained(source_root, name)
            destination = contained(output_root, name)
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, destination)
        for name, content in changed_files.items():
            if name in modified_files:
                contained(output_root, name).write_text(content, encoding='utf-8')
        output_hashes = _input_hashes(output_root, names)
        if output_hashes == source_hashes:
            raise ValueError('Intervention did not produce a distinct input variant')
        manifest = {
            'request_signature': signature,
            'intervention_id': intervention_id,
            'kind': parsed_operation.kind,
            'source_role': source_role,
            'package_revision': expected_revision,
            'package_hashes': frozen['files'],
            'source_input_hashes': source_hashes,
            'source_variant_sha256': source_variant_hash,
            'source_report_sha256': source_report_hash,
            'operation_sha256': operation_hash,
            'patch_sha256': patch_hash,
            'modified_files': modified_files,
            'output_input_hashes': output_hashes,
            'benchmark_admitted': False,
        }
        _write_new_json(output_root / 'intervention.json', manifest)
        state = {
            'request_signature': signature,
            'status': 'running',
            'output_input_hashes': output_hashes,
            'benchmark_admitted': False,
        }
        _atomic_json(state_path, state)

    if verify_package(package_root, expected_revision)['files'] != frozen['files']:
        raise ValueError('Frozen package changed; intervention evidence is stale')
    if _input_hashes(source_root, names) != source_hashes:
        raise ValueError('Intervention source inputs changed; evidence is stale')
    attempt = _allocate_attempt(case_dir)
    report = run_package(package_root, output_root, build, tools, attempt,
                         expected_revision=expected_revision, timeout=timeout)
    if verify_package(package_root, expected_revision)['files'] != frozen['files']:
        raise RuntimeError('Frozen package changed during intervention execution')
    if _input_hashes(source_root, names) != source_hashes:
        raise RuntimeError('Intervention source inputs changed during execution')
    output_after = _input_hashes(output_root, names)
    if output_after != output_hashes:
        raise RuntimeError('Intervention output inputs changed during execution')
    if (not isinstance(report, dict) or report.get('package_revision') != expected_revision
            or report.get('package_verified') is not True
            or report.get('benchmark_admitted') is not False
            or report.get('input_hashes_before') != output_hashes
            or report.get('input_hashes_after') != output_hashes
            or report.get('input_hashes') != output_hashes):
        raise ValueError('Intervention worker report is invalid or not hash-bound')
    output_causality = None
    if parsed_operation.kind == 'forward' and isinstance(contract, dict):
        # An independent forward intervention repeats the C->V direction.  Its
        # functional impact must be classified from its own measured evidence and
        # patch, never inherited from the original A4 record.
        output_causality = classify_functional_failure(
            source_report, report, contract, patch)
        result = RunResult.model_validate(
            annotate_result({'result': report.get('result', {})}, output_causality)['result'])
    else:
        result = RunResult.model_validate(report.get('result', {}))
    expected_property = ('no_violation_observed' if parsed_operation.kind == 'rollback'
                         else 'violated')
    result_is_supported = (
        result.execution_status == 'completed'
        and not functional_reasons(
            result, contract,
            'R' if parsed_operation.kind == 'rollback' else 'V')
        and result.property_result == expected_property
        and result.trigger_reached and result.checks > 0 and result.unknowns == 0
    )
    enriched_report = {
        **report,
        'variant_hashes': {
            'source': source_variant_hash,
            'output': _hash(output_hashes),
        },
        'intervention_sha256': operation_hash,
        'source_report_sha256': source_report_hash,
        'benchmark_admitted': False,
    }
    if output_causality is not None:
        enriched_report['causality'] = output_causality
    state.update({'status': 'complete' if result_is_supported else 'not_supported',
                  'report_sha256': _hash(enriched_report),
                  'benchmark_admitted': False})
    _atomic_json(state_path, state)
    if not result_is_supported:
        outcome = {
            'status': 'not_supported',
            'request_signature': signature,
            'intervention_id': intervention_id,
            'report': enriched_report,
            'source_input_hashes': source_hashes,
            'output_input_hashes': output_hashes,
            'limitations': [
                'The intervention did not produce the required active, known, function-preserving directional result.'
            ],
            'benchmark_admitted': False,
        }
        _write_new_json(outcome_path, outcome)
        return outcome

    record = InterventionRecord.model_validate({
        'intervention_id': intervention_id,
        'kind': parsed_operation.kind,
        'source_role': source_role,
        'package_revision': expected_revision,
        'source_variant_sha256': source_variant_hash,
        'output_variant_sha256': _hash(output_hashes),
        'source_input_hashes': source_hashes,
        'operation': parsed_operation.model_dump(),
        'intervention_sha256': operation_hash,
        'source_report_sha256': source_report_hash,
        'report': enriched_report,
        'report_sha256': _hash(enriched_report),
    }).model_dump()
    _write_new_json(final_path, {'request_signature': signature, 'record': record,
                                 'benchmark_admitted': False})
    return record


def resume_causal_intervention(*args, **kwargs) -> dict:
    """Resume an incomplete intervention without discarding prior attempts."""
    kwargs['resume'] = True
    return run_causal_intervention(*args, **kwargs)
