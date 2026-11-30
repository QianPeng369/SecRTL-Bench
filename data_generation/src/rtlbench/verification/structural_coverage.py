"""Best-effort structural coverage measurement for A3 calibration (V3.5).

Functional-scenario counters answer "did the test exercise the declared normal
operations?"; they do not answer "which RTL lines/branches were exercised?".
This module runs a separate Verilator coverage build of the same frozen package
and clean baseline, then parses LCOV output.  It is deliberately best-effort:
unsupported HDL or missing tools produce ``not_available`` with a reason instead
of a fabricated percentage.  FSM coverage is not inferred from line coverage.
"""
from __future__ import annotations

import json
import shutil
from pathlib import Path

from rtlbench.dataset.corpus import contained
from rtlbench.utils.build import normalize_build
from rtlbench.utils.eda import execute
from rtlbench.verification.package import verify_package


def _stage(package_root: Path, c_root: Path, build: dict, frozen: dict,
           logs: Path) -> tuple[Path, str]:
    spec = json.loads((package_root / 'spec.json').read_text())
    plan = json.loads((package_root / 'test_plan.json').read_text())
    top = plan.get('simulation_top', spec.get('top_module'))
    if not isinstance(top, str) or not top:
        raise ValueError('Coverage run lacks a simulation top')
    staging = logs / 'workspace'
    if staging.exists():
        raise FileExistsError('Coverage workspace already exists')
    staging.mkdir(parents=True)
    names = list(dict.fromkeys(
        list(build.get('compile_files') or []) + list(build.get('header_files') or [])
        + list(build.get('resources') or [])))
    for name in names:
        source = contained(c_root, name)
        if not source.is_file():
            raise FileNotFoundError(f'Missing declared RTL input: {name}')
        destination = contained(staging, name)
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)
    for name in frozen['files']:
        if name.endswith(('.v', '.sv', '.vh')):
            destination = contained(staging, f'package/{name}')
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(contained(package_root, name), destination)
    return staging, top


def _parse_lcov(path: Path, staging: Path) -> dict:
    line_total = line_hit = 0
    branch_total = branch_hit = 0
    files: dict[str, dict] = {}
    current = None
    for raw in path.read_text(errors='replace').splitlines():
        if raw.startswith('SF:'):
            source = raw[3:]
            try:
                current = Path(source).resolve().relative_to(staging).as_posix()
            except ValueError:
                current = Path(source).name
            files.setdefault(current, {'lines_total': 0, 'lines_hit': 0,
                                       'branches_total': 0, 'branches_hit': 0})
        elif raw.startswith('DA:') and current:
            pieces = raw[3:].split(',')
            if len(pieces) >= 2:
                line_total += 1
                files[current]['lines_total'] += 1
                if int(pieces[1]) > 0:
                    line_hit += 1
                    files[current]['lines_hit'] += 1
        elif raw.startswith('BRDA:') and current:
            pieces = raw[5:].split(',')
            if len(pieces) >= 4:
                branch_total += 1
                files[current]['branches_total'] += 1
                taken = pieces[3]
                if taken not in {'-', ''} and int(taken) > 0:
                    branch_hit += 1
                    files[current]['branches_hit'] += 1

    def ratio(hit: int, total: int) -> float | None:
        return (hit / total) if total else None

    dut_files = {name: stats for name, stats in files.items()
                 if not name.startswith('package/')}
    dut_lines = sum(stats['lines_total'] for stats in dut_files.values())
    dut_line_hit = sum(stats['lines_hit'] for stats in dut_files.values())
    dut_branches = sum(stats['branches_total'] for stats in dut_files.values())
    dut_branch_hit = sum(stats['branches_hit'] for stats in dut_files.values())
    return {
        'line_coverage': ratio(dut_line_hit, dut_lines) if dut_lines else ratio(line_hit, line_total),
        'branch_coverage': (ratio(dut_branch_hit, dut_branches)
                            if dut_branches else ratio(branch_hit, branch_total)),
        'line_counts': ({'hit': dut_line_hit, 'total': dut_lines}
                        if dut_lines else {'hit': line_hit, 'total': line_total}),
        'branch_counts': ({'hit': dut_branch_hit, 'total': dut_branches}
                          if dut_branches else {'hit': branch_hit, 'total': branch_total}),
        'total_line_coverage': ratio(line_hit, line_total),
        'total_branch_coverage': ratio(branch_hit, branch_total),
        'dut_files': sorted(dut_files),
        'files': files,
    }


def measure_structural_coverage(
    package_root: Path,
    c_root: Path,
    build: dict,
    tools: Path,
    logs: Path,
    *,
    expected_revision: str,
    timeout: int = 60,
) -> dict:
    """Measure line/branch coverage with Verilator; never infer FSM coverage."""
    package_root, c_root = Path(package_root).resolve(), Path(c_root).resolve()
    tools, logs = Path(tools).resolve(), Path(logs).resolve()
    result = {
        'status': 'not_available',
        'line_coverage': None,
        'branch_coverage': None,
        'fsm_coverage': {
            'status': 'not_measured',
            'reason': 'Verilator LCOV does not provide FSM state/transition coverage.'},
        'limitations': [
            'Structural coverage is measured on a separate Verilator build of the same frozen package.',
            'A line/branch percentage is not functional-scenario coverage and is not a correctness proof.',
            'Unsupported HDL yields not_available rather than a fabricated value.',
        ],
        'benchmark_admitted': False,
    }
    output = logs.parent / 'structural_coverage.json'
    try:
        if not (tools / 'verilator').exists() or not (tools / 'verilator_coverage').exists():
            result['reason'] = 'verilator_coverage_not_available'
            return result
        frozen = verify_package(package_root, expected_revision)
        build = normalize_build(build)
        staging, top = _stage(package_root, c_root, build, frozen, logs)
        compile_files = (
            list(build['compile_files'])
            + [f'package/{name}' for name in frozen['files']
               if name.endswith(('.v', '.sv', '.vh'))])
        obj = logs / 'obj'
        argv = [str(tools / 'verilator'), '--binary', '--timing', '--assert',
                '-Wno-fatal', '--top-module', top, '--Mdir', str(obj),
                '-j', '2', '-o', 'simulation', '--coverage',
                '--coverage-line', '--coverage-toggle']
        for name in build.get('include_dirs', []):
            candidate = c_root / name
            if candidate.is_dir():
                argv.append('-I' + str(candidate))
        argv.append('-I' + str(staging / 'package'))
        argv += ['-D' + value for value in build['verilator']['defines']]
        argv += [str(contained(staging, name)) for name in compile_files]
        compiled = execute(argv, staging, logs / 'compile', timeout=timeout)
        if compiled['execution_status'] != 'completed':
            result['reason'] = 'verilator_compile_failed'
            result['compile_status'] = compiled['execution_status']
            result['compile_stderr'] = Path(
                compiled['stderr']).read_text(errors='replace')[-3000:]
            return result
        run_dir = logs / 'run'
        run_dir.mkdir(parents=True, exist_ok=True)
        simulated = execute([str(obj / 'simulation')], run_dir, run_dir, timeout=timeout)
        if simulated['execution_status'] != 'completed':
            result['reason'] = 'coverage_simulation_failed'
            result['simulation_status'] = simulated['execution_status']
            return result
        data_files = sorted(run_dir.glob('coverage*.dat')) + sorted(logs.glob('coverage*.dat'))
        if not data_files:
            result['reason'] = 'verilator_coverage_data_missing'
            return result
        info = logs / 'coverage.info'
        parsed_run = execute(
            [str(tools / 'verilator_coverage'), '--write-info', str(info),
             *[str(path) for path in data_files]],
            logs, logs / 'coverage_info', timeout=timeout)
        if parsed_run['execution_status'] != 'completed' or not info.is_file():
            result['reason'] = 'verilator_coverage_parse_failed'
            return result
        result.update({'status': 'measured', **_parse_lcov(info, staging)})
        return result
    except (OSError, ValueError, RuntimeError, KeyError, json.JSONDecodeError) as exc:
        result['reason'] = 'coverage_measurement_error'
        result['error'] = str(exc)[:2000]
        return result
    finally:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(result, indent=2) + '\n')
