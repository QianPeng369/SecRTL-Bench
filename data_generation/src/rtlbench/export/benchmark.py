"""Content-bound internal candidates and whitelisted public V capsules."""
from __future__ import annotations

import difflib
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
from typing import Any

from rtlbench.dataset.corpus import contained, sha256
from rtlbench.schemas import StrictModel, RunResult
from rtlbench.analysis.complexity import analyze_patch_complexity, merge_ablation
from rtlbench.utils.build import normalize_build, select_backend
from rtlbench.utils.patch import apply_unified_diff
from rtlbench.verification.causality import annotate_result
from rtlbench.verification.impact import functional_reasons, impact_record
from rtlbench.verification.package import verify_package
from rtlbench.verification.worker import _hash_input_tree


class BenchmarkSampleMetadata(StrictModel):
    case_id: str
    source: str
    sample_id: str
    top_module: str
    cwe_id: str
    security_mechanism: str
    file_count: int
    created_at: str = ''


class GroundTruth(StrictModel):
    detection: dict[str, Any]
    localization: dict[str, Any]
    repair: dict[str, Any]
    verification: dict[str, Any]


def _read(path: Path) -> dict:
    value = json.loads(path.read_text())
    if not isinstance(value, dict):
        raise ValueError(f'Expected JSON object: {path.name}')
    return value


def _write(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + '\n')


def portable_build(build: dict) -> dict:
    """Preserve executable options without archived commands or host tool paths."""
    value = {k: build[k] for k in ('top_module', 'compile_files', 'header_files', 'include_dirs',
                                   'resources', 'languages', 'parameters') if k in build}
    value['simulation_backend'] = select_backend(build)
    value['working_directory'] = '.'
    for backend in ('iverilog', 'verilator'):
        value[backend] = {k: v for k, v in build[backend].items()
                          if k in {'defines', 'parameter_overrides', 'language_mode', 'extra_flags'}}
    return normalize_build(value)


def _role(root: Path, state: dict, role: str) -> tuple[dict, Path]:
    ref = state['outputs'][role]
    path = contained(root, ref['file'])
    if sha256(path) != ref['hash']:
        raise ValueError(f'{role} result changed since Controller execution')
    return _read(path), path


def candidate_inputs(case_dir: Path) -> dict:
    root = case_dir.resolve()
    state = _read(root / 'case.json')
    if state.get('status') != 'passed' or state.get('result') != 'cvr_candidate':
        raise ValueError('Export requires a completed cvr_candidate')
    if 'baseline' not in state:
        raise ValueError('Legacy case lacks a bound baseline/build; replay in a new run before export')
    roles, paths = {}, {}
    for role in ('A1', 'A2', 'A3', 'A4', 'A5'):
        roles[role], paths[role] = _role(root, state, role)
    build = normalize_build(state['baseline']['build'])
    package = contained(root, roles['A3']['package'])
    revision = roles['A3']['revision']
    frozen = verify_package(package, revision)
    reports = {}
    for role in ('A4', 'A5'):
        path = contained(root, roles[role]['evidence'])
        if sha256(path) != roles[role]['evidence_hash']:
            raise ValueError(f'{role} execution evidence changed')
        reports[role] = _read(path)
        if (reports[role].get('package_revision') != revision
                or reports[role].get('package_hashes') != frozen['files']):
            raise ValueError('Mixed or changed verification packages cannot be exported')
        build_hash = hashlib.sha256(json.dumps(build, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        if reports[role].get('build_sha256') != build_hash:
            raise ValueError('Export build differs from the executed build')
    contract = roles['A2']['contract']
    if _read(package / 'contract.json') != contract:
        raise ValueError('Contract differs from the executed package')
    contract_hash = hashlib.sha256(json.dumps(contract, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    if any(report.get('contract_sha256') != contract_hash for report in reports.values()):
        raise ValueError('Contract differs from bound execution evidence')
    roots = {'C': Path(state['baseline']['root']), 'V': contained(root, roles['A4']['dut']),
             'R': contained(root, roles['A5']['dut'])}
    phases = {'C': reports['A4']['C'], 'V': reports['A4']['V'], 'R': reports['A5']['R']}
    causality = reports['A4'].get('causality')
    annotated = {
        'C': RunResult.model_validate(phases['C']['result']),
        'V': RunResult.model_validate(
            annotate_result(phases['V'], causality)['result']
            if isinstance(causality, dict) else phases['V']['result']),
        'R': RunResult.model_validate(phases['R']['result']),
    }
    expected = {'C': 'no_violation_observed', 'V': 'violated', 'R': 'no_violation_observed'}
    for phase, report in phases.items():
        result = annotated[phase]
        hashes = _hash_input_tree(roots[phase], build)
        if (result.execution_status != 'completed'
                or result.property_result != expected[phase] or not result.trigger_reached
                or not result.checks or result.unknowns
                or functional_reasons(result, contract, phase)):
            raise ValueError(f'{phase} lacks active functional/security evidence')
        if (report.get('package_revision') != revision or report.get('package_verified') is not True
                or report.get('input_hashes') != hashes
                or report.get('input_hashes_before') != hashes or report.get('input_hashes_after') != hashes):
            raise ValueError(f'{phase} current RTL is not bound to its execution evidence')
        if report.get('coverage') and report['coverage']['passed'] is not True:
            raise ValueError(f'{phase} has insufficient measured operations')
    if phases['C']['input_hashes'] == phases['V']['input_hashes']:
        raise ValueError('C and V must be distinct payloads')
    if reports['A5']['V']['input_hashes'] != phases['V']['input_hashes']:
        raise ValueError('Repair was evaluated against a different V')
    return dict(state=state, roles=roles, paths=paths, build=build, roots=roots,
                phases=phases, annotated=annotated, causality=causality,
                package=package, revision=revision, contract=contract, reports=reports)


def _spans(before: dict[str, str], after: dict[str, str]) -> list[dict]:
    spans = []
    for name in before:
        for tag, _, _, start, end in difflib.SequenceMatcher(
                a=before[name].splitlines(), b=after[name].splitlines()).get_opcodes():
            if tag != 'equal':
                line = min(start + 1, max(1, len(after[name].splitlines())))
                spans.append({'file': name, 'start_line': line, 'end_line': max(line, end),
                              'description': 'Injection change span; causal interpretation requires review'})
    return spans


def resolve_baseline_ref(sample_dir: Path, ref: dict) -> Path:
    """Resolve a shared C reference relative to the experiment that owns it."""
    sample_dir = Path(sample_dir).resolve()
    relative = ref.get('path')
    if relative:
        for parent in [sample_dir, *sample_dir.parents]:
            candidate = (parent / relative).resolve()
            if candidate.is_dir():
                return candidate
        raise ValueError('Shared baseline path is not present under the sample parents')
    if ref.get('root'):
        return Path(ref['root'])
    raise ValueError('Shared baseline reference is missing')


def export_benchmark_sample(case_dir: Path, output_dir: Path, case_id: str,
                            include_private: bool = False,
                            batch_root: Path | None = None) -> Path:
    inputs = candidate_inputs(case_dir)
    destination = contained(output_dir.resolve(), case_id)
    if destination.exists():
        raise FileExistsError('Sample already exists; export a new immutable revision')
    output_dir.mkdir(parents=True, exist_ok=True)
    build, roots, phases = (inputs[k] for k in ('build', 'roots', 'phases'))
    annotated, causality = inputs['annotated'], inputs['causality']
    files = list(dict.fromkeys(build['compile_files'] + build['header_files'] + build['resources']))
    reserved = {'case.json', 'build.json', 'ground_truth.json', 'manifest.json', 'baseline_ref.json',
                'assets.json', 'contract.json', 'patches', 'verification', 'evidence'}
    if any(Path(name).parts[0] in reserved for name in files):
        raise ValueError('RTL payload collides with capsule metadata')
    texts = {phase: {n: contained(path, n).read_text() for n in build['compile_files']}
             for phase, path in roots.items()}
    injection = (inputs['paths']['A4'].parent / 'patch.diff').read_text()
    repair = (inputs['paths']['A5'].parent / 'patch.diff').read_text()
    complexity = inputs['reports']['A4'].get('complexity')
    if not isinstance(complexity, dict):
        complexity = analyze_patch_complexity(roots['C'], build, injection)
    ablation = inputs['reports']['A4'].get('ablation')
    if isinstance(ablation, dict) and not complexity.get('ablation'):
        complexity = merge_ablation(complexity, ablation)
    allowed = set(build['compile_files'])
    if apply_unified_diff(texts['C'], injection, allowed) != texts['V']:
        raise ValueError('Injection patch does not reconstruct the executed V')
    if apply_unified_diff(texts['V'], repair, allowed) != texts['R']:
        raise ValueError('Repair patch does not reconstruct the executed R')
    state, contract = inputs['state'], inputs['contract']
    corpus_sample_id = state.get('corpus_sample_id') or state['sample_id']
    internal_sample_id = state.get('sample_id') or corpus_sample_id
    contract_identity = state.get('contract_id') or hashlib.sha256(
        json.dumps(contract, sort_keys=True, separators=(',', ':')).encode()).hexdigest()[:12]
    baseline_identity = state.get('baseline_id')
    c_root = roots['C'].resolve()
    reference = {'source': state['source'], 'sample_id': corpus_sample_id,
                 'input_hashes': phases['C']['input_hashes'], 'build': build,
                 'sample_id_internal': internal_sample_id,
                 'contract_id': contract_identity, 'cwe_id': contract['cwe_id'],
                 'baseline_id': baseline_identity}
    if batch_root is not None:
        experiment = Path(batch_root).resolve()
        if c_root.is_relative_to(experiment):
            reference['path'] = c_root.relative_to(experiment).as_posix()
        else:
            reference['root'] = str(c_root)
    else:
        reference['root'] = str(c_root)
    with tempfile.TemporaryDirectory(prefix='.export-', dir=output_dir) as temporary:
        staging = Path(temporary) / 'sample'
        staging.mkdir()
        for name in files:
            target = contained(staging, name)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(contained(roots['V'], name), target)
        shutil.copytree(inputs['package'], staging / 'verification')
        _write(staging / 'build.json', portable_build(build))
        _write(staging / 'contract.json', contract)
        _write(staging / 'assets.json', inputs['roles']['A1'])
        _write(staging / 'baseline_ref.json', reference)
        (staging / 'patches').mkdir()
        (staging / 'patches/injection.diff').write_text(injection)
        (staging / 'patches/repair.diff').write_text(repair)
        _write(staging / 'evidence/construction.json', inputs['reports']['A4'])
        _write(staging / 'evidence/repair.json', inputs['reports']['A5'])
        _write(staging / 'evidence/controller.json', state)
        truth = {
            'status': 'candidate', 'benchmark_admitted': False,
            'detection': {'label': 'candidate_positive', 'cwe_ids': [contract['cwe_id']],
                          'contract_assets': contract['assets'], 'affected_assets': [],
                          'asset_definitions': 'assets.json', 'cwe_mapping_confirmed': False,
                          'potential_asset_impact': contract['expected_asset_impact'],
                          'confirmed_asset_impacts': []},
            'localization': {'causal_status': 'unreviewed_change_spans',
                             'causal_spans': _spans(texts['C'], texts['V'])},
            'repair': {'reference_patch': 'patches/repair.diff', 'verification_passed': True,
                       'result': 'repair_success', 'evidence': 'evidence/repair.json'},
            'causality': causality,
            'complexity': complexity,
            'verification': {'package_revision': inputs['revision'], 'contract': 'contract.json',
                             **{k: phases[p]['result'] for k, p in
                                [('c_baseline', 'C'), ('v_challenge', 'V'), ('r_repair', 'R')]},
                             'semantics': {p: phases[p].get('semantics') for p in phases},
                             'coverage': {p: phases[p].get('coverage') for p in phases}},
            'limitations': ['Finite execution is not unbounded proof or independent CWE/asset-impact review.',
                            'Changed lines are not automatically individually causal.']}
        _write(staging / 'ground_truth.json', truth)
        _write(staging / 'case.json', {'case_id': case_id, 'source': state['source'],
            'sample_id': internal_sample_id, 'corpus_sample_id': corpus_sample_id,
            'contract_id': contract_identity, 'cwe_id': contract['cwe_id'],
            'baseline_id': baseline_identity, 'top_module': build['top_module'],
            'status': 'cvr_candidate', 'benchmark_admitted': False,
            'rtl_files': files, 'file_count': len(build['compile_files']),
            'header_count': len(build['header_files']), 'variant': 'V',
            'complexity': complexity})
        _write(staging / 'manifest.json', {
            'format_version': 2, 'sample_id': internal_sample_id,
            'corpus_sample_id': corpus_sample_id, 'contract_id': contract_identity,
            'cwe_id': contract['cwe_id'], 'baseline_id': baseline_identity,
            'vulnerability_class': contract.get('vulnerability_class', 'function_preserving'),
            'security_impact_type': contract.get('security_impact_type', 'unknown'),
            'complexity': complexity,
            'functional_impact': {
                phase: impact_record(annotated[phase], contract) for phase in phases
            },
            'package_revision': inputs['revision'], 'payload_files': files,
            'variants': {p: phases[p]['input_hashes'] for p in phases},
            'files': {p.relative_to(staging).as_posix(): sha256(p)
                      for p in staging.rglob('*') if p.is_file()}})
        staging.rename(destination)
    return destination


def validate_sample(sample_dir: Path) -> dict:
    manifest = _read(sample_dir / 'manifest.json')
    if manifest.get('format_version') != 2:
        raise ValueError('Unsupported sample manifest')
    for name, value in manifest['files'].items():
        if sha256(contained(sample_dir, name)) != value:
            raise ValueError(f'Sample artifact changed: {name}')
    verify_package(sample_dir / 'verification', manifest['package_revision'])
    build = normalize_build(_read(sample_dir / 'build.json'))
    if _hash_input_tree(sample_dir, build) != manifest['variants']['V']:
        raise ValueError('Sample V differs from its validated identity')
    return manifest


def submission_schema() -> dict:
    from rtlbench.export.evaluator import TaskSubmission
    return TaskSubmission.model_json_schema()


def export_public_task(sample_dir: Path, export_dir: Path, sample_number: int, *, variant: str = 'V') -> Path:
    manifest = validate_sample(sample_dir)
    if variant not in {'C', 'V'}:
        raise ValueError('Public views support V and contract-scoped C negatives only')
    payload = sample_dir
    if variant == 'C':
        ref = _read(sample_dir / 'baseline_ref.json')
        payload = resolve_baseline_ref(sample_dir, ref)
        if _hash_input_tree(payload, _read(sample_dir / 'build.json')) != manifest['variants']['C']:
            raise ValueError('Baseline reference changed')
    task = export_dir / f'sample_{sample_number:06d}'
    if task.exists():
        raise FileExistsError('Public task exists; use a new output')
    task.mkdir(parents=True)
    for name in manifest['payload_files']:
        dest = contained(task, name)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(contained(payload, name), dest)
    build, contract = _read(sample_dir / 'build.json'), _read(sample_dir / 'contract.json')
    _write(task / 'build.json', build)
    _write(task / 'submission.schema.json', submission_schema())
    _write(task / 'task.json', {
        'task_type': 'rtl_security_benchmark', 'version': '3.1.1', 'sample_id': sample_number,
        'rtl_top_module': build['top_module'],
        'security_context': {k: contract[k] for k in ('normal_behavior', 'threat_model', 'environment_assumptions')},
        'tasks': {'detection': 'Return detection.has_vulnerability and detection.cwe_ids.',
                  'localization': 'Return localization as an array of file/start_line/end_line objects.',
                  'repair': 'Return repair_patch as a unified diff against this exact payload.'},
        'submission_format': 'submission.json', 'submission_schema': 'submission.schema.json',
        'limitations': ['Experimental task view; dataset-level detection also requires scoped negatives.']})
    return task
