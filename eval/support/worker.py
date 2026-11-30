"""Replay frozen verification packages without modifying the released inputs."""
from __future__ import annotations
import json
import shutil
import re
from pathlib import Path
from eval.support.files import contained, sha256
from eval.support.package import verify_package
from eval.support.simulation import run_simulation
from eval.support.build import normalize_build, select_backend, top_parameters


class PackageExecutionError(ValueError):
    pass


def _verilog_integer(value: str) -> int | None:
    """Parse plain integers and Verilog sized literals for parameter comparison."""
    text = str(value).strip().replace('_', '')
    sized = re.fullmatch(r"(?:\d+)?'[sS]?([bBoOdDhH])([0-9a-fA-F]+)", text)
    if sized:
        base = {'b': 2, 'o': 8, 'd': 10, 'h': 16}[sized.group(1).lower()]
        try:
            return int(sized.group(2), base)
        except ValueError:
            return None
    if re.fullmatch(r'[+-]?\d+', text):
        return int(text)
    return None


def _parameter_equal(actual: str, expected: str) -> bool:
    """Compare parameters by value, not by surface spelling (1'b1 == 1)."""
    left, right = str(actual).strip(), str(expected).strip()
    if left == right:
        return True
    left_value, right_value = _verilog_integer(left), _verilog_integer(right)
    return left_value is not None and right_value is not None and left_value == right_value


def _bound_parameter(text: str, name: str) -> str | None:
    match = re.search(r'\.' + re.escape(name) + r'\s*\(\s*([^()]*?)\s*\)', text, re.S)
    return match.group(1).strip() if match else None


def _copy_input(source_root: Path, name: str, destination_root: Path, destination_name: str | None = None) -> None:
    source = contained(source_root, name)
    if not source.is_file():
        raise PackageExecutionError(f'Missing package input: {name}')
    destination = contained(destination_root, destination_name or name)
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)


def run_package(
    package_root: Path,
    dut_root: Path,
    build: dict,
    tools: Path,
    logs: Path,
    *,
    expected_revision: str,
    timeout: int = 60,
) -> dict:
    """Execute one frozen package against a copied DUT workspace.

    The worker verifies the package revision before staging and never writes to either
    the package or DUT roots.  It reports finite execution evidence only; admission
    and semantic checker validation remain separate decisions.
    """
    package_root = package_root.resolve()
    dut_root = dut_root.resolve()
    logs = logs.resolve()
    frozen = verify_package(package_root, expected_revision)
    build = normalize_build(build)
    spec = json.loads((contained(package_root, 'spec.json')).read_text())
    plan = json.loads((contained(package_root, 'test_plan.json')).read_text())
    if spec.get('top_module') != build.get('top_module'):
        raise PackageExecutionError('Verification package DUT top does not match build top')
    input_hashes_before = _hash_input_tree(dut_root, build)
    if not isinstance(plan, dict):
        raise PackageExecutionError('Verification test plan must be an object')
    simulation_top = plan.get('simulation_top', spec['top_module'])
    if not isinstance(simulation_top, str) or not simulation_top:
        raise PackageExecutionError('Verification test plan lacks simulation top')

    staging = logs / 'workspace'
    if staging.exists():
        raise FileExistsError('Package execution workspace already exists')
    staging.mkdir(parents=True)
    compile_files = []
    for name in build.get('compile_files', []):
        _copy_input(dut_root, name, staging)
        compile_files.append(name)
    for name in build.get('header_files', []) + build.get('resources', []):
        _copy_input(dut_root, name, staging)
    package_sources = []
    for name in frozen['files']:
        if name.endswith(('.v', '.sv', '.vh')):
            destination_name = f'package/{name}'
            _copy_input(package_root, name, staging, destination_name)
            package_sources.append(destination_name)
    requires_four_state = spec.get('requires_four_state', False)
    # Semantic requirements are enforced, never silently downgraded.
    selected_backend = 'iverilog' if requires_four_state else select_backend(build)
    declaration = {
        'top_module': simulation_top,
        'compile_files': compile_files + package_sources,
        'include_dirs': list(build.get('include_dirs', [])) + ['package'],
        'iverilog': dict(build.get('iverilog', {})),
        'verilator': dict(build.get('verilator', {})),
        'simulation_backend': selected_backend,
        'dut_top_module': build['top_module'],
    }
    if any(name.endswith('.sv') for name in package_sources):
        declaration['iverilog']['language_mode'] = '2012'
    declared = spec.get('dut_parameters', {})
    if declared:
        backend = selected_backend
        expected = dict(item.split('=', 1) for item in top_parameters(build, backend))
        if (set(declared) != set(expected)
                or any(not _parameter_equal(declared[name], value) for name, value in expected.items())):
            raise PackageExecutionError('Testbench parameters differ from the upstream configuration: '
                                        + json.dumps({'expected_overrides': expected, 'provided': declared})
                                        + '; empty overrides require native defaults and an empty dut_parameters map')
        tb = contained(package_root, spec['testbench_entry']).read_text()
        binding = re.search(r'\b' + re.escape(build['top_module'])
                            + r'\s*#\s*\((.*?)\)\s*instance_dut\s*\(', tb, re.S)
        if not binding or any(not _parameter_equal(_bound_parameter(binding[1], name) or '', value)
                              for name, value in expected.items()):
            raise PackageExecutionError(
                'DUT instance does not bind the declared parameters; expected '
                + json.dumps(expected) + ' inside the top parameter list')
        for name in ('iverilog', 'verilator'):
            declaration[name]['parameter_overrides'] = []
    report = run_simulation(tools, staging, declaration, logs / 'execution', timeout=timeout)
    requirements = spec.get('coverage_requirements', {})
    if requirements:
        from eval.support.coverage import validate_coverage
        stdout = (report.get('simulation') or {}).get('stdout')
        report['coverage'] = validate_coverage(Path(stdout).read_text() if stdout else '', requirements)
        if not report['coverage']['passed'] and report['result']['execution_status'] == 'completed':
            report['result']['functional_result'] = 'inconclusive'
            report['result']['property_result'] = 'inconclusive'
            report['classification_reasons'] = ['insufficient_measured_coverage']
    report['semantics'] = {'requires_four_state': requires_four_state,
                           'actual': 'four_state' if selected_backend == 'iverilog' else 'two_state',
                           'rationale': spec.get('semantics_rationale', '')}
    input_hashes_after = _hash_input_tree(dut_root, build)
    if input_hashes_after != input_hashes_before:
        raise RuntimeError('DUT inputs changed during frozen-package execution')
    if verify_package(package_root, expected_revision)['files'] != frozen['files']:
        raise RuntimeError('Frozen package changed during frozen-package execution')
    report.update({
        'package_revision': expected_revision,
        'simulation_top': simulation_top,
        'package_verified': True,
        'package_hashes': frozen['files'],
        'input_hashes': input_hashes_after,
        'input_hashes_before': input_hashes_before,
        'input_hashes_after': input_hashes_after,
        'benchmark_admitted': False,
    })
    (logs / 'package_result.json').write_text(json.dumps(report, indent=2) + '\n')
    # The staging tree is a temporary compiled copy of the declared inputs; the
    # long-term evidence is the package, input hashes and tool logs.
    shutil.rmtree(staging, ignore_errors=True)
    return report


def _hash_input_tree(root: Path, build: dict) -> dict:
    names = list(dict.fromkeys(
        build.get('compile_files', []) + build.get('header_files', [])
        + build.get('resources', [])
    ))
    return {name: sha256(contained(root, name)) for name in sorted(names)}
