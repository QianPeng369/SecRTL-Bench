import json
import os
import shutil
import signal
import subprocess
import time
from pathlib import Path

from rtlbench.dataset.corpus import contained
from rtlbench.utils.build import normalize_build, select_backend, top_parameters


def execute(argv: list[str], cwd: Path, logs: Path, timeout=60) -> dict:
    logs.mkdir(parents=True, exist_ok=True)
    start = time.monotonic()
    try:
        process = subprocess.Popen(argv, cwd=cwd, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True, start_new_session=True)
        try:
            stdout, stderr = process.communicate(timeout=timeout)
            code = process.returncode
            status = 'completed' if code == 0 else 'tool_error'
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            stdout, stderr = process.communicate()
            status, code = 'timeout', None
    except OSError as error:
        status, stdout, stderr, code = 'tool_error', '', type(error).__name__, None
    (logs / 'stdout.log').write_text(stdout)
    (logs / 'stderr.log').write_text(stderr)
    result = {'execution_status': status, 'returncode': code, 'argv': argv,
              'duration_seconds': time.monotonic() - start,
              'stdout': str(logs / 'stdout.log'), 'stderr': str(logs / 'stderr.log')}
    (logs / 'run.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


def unsupported_run(logs: Path, reason: str, backend: str) -> dict:
    logs.mkdir(parents=True, exist_ok=True)
    (logs / 'stdout.log').write_text('')
    (logs / 'stderr.log').write_text(reason + '\n')
    result = {'execution_status': 'unsupported', 'returncode': None, 'argv': [],
              'duration_seconds': 0, 'stdout': str(logs / 'stdout.log'),
              'stderr': str(logs / 'stderr.log'), 'backend': backend, 'reason': reason}
    (logs / 'run.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


def _flags(build: dict, backend: str) -> list[str]:
    flags = build[backend]['extra_flags']
    allowed = ('-W', '-g') if backend == 'iverilog' else ('-W', '--W')
    if any(not flag.startswith(allowed) for flag in flags):
        raise ValueError('Unsupported extra tool flag; use structured build options')
    return flags


def iverilog_command(tools: Path, root: Path, build: dict, output: Path) -> list[str]:
    options = build['iverilog']
    if (options['parameter_overrides']
            and build.get('dut_top_module', build['top_module']) != build['top_module']):
        raise ValueError('DUT parameter overrides require a parameterized testbench')
    argv = [str(tools / 'iverilog'), '-g' + str(options['language_mode']),
            '-s', build['top_module'], '-o', str(output), *_flags(build, 'iverilog')]
    for name in build['include_dirs']:
        argv += ['-I', str(contained(root, name))]
    for definition in options['defines']:
        argv += ['-D', definition]
    for value in options['parameter_overrides']:
        name, expression = value.split('=', 1)
        if '.' not in name:
            name = build['top_module'] + '.' + name
        elif name.rsplit('.', 1)[0] != build['top_module']:
            raise ValueError('Non-top parameter override requires a parameterized testbench')
        argv += ['-P', name + '=' + expression]
    return argv + [str(contained(root, name)) for name in build['compile_files']]


def verilator_command(tools: Path, root: Path, build: dict, logs: Path, *, simulation=False) -> list[str]:
    argv = [str(tools / 'verilator'), '--binary' if simulation else '--lint-only',
            '--timing', '--assert', '-Wno-fatal', '--top-module', build['top_module'],
            '--Mdir', str(logs.resolve() / 'obj'), *_flags(build, 'verilator')]
    if simulation:
        argv += ['-j', '2', '-o', 'simulation']
    for name in build['include_dirs']:
        argv.append('-I' + str(contained(root, name)))
    argv += ['-D' + value for value in build['verilator']['defines']]
    argv += ['-G' + value for value in top_parameters(build, 'verilator', simulation=simulation)]
    return argv + [str(contained(root, name)) for name in build['compile_files']]


def compile_rtl(tools: Path, root: Path, build: dict, logs: Path, *, backend='auto', timeout=60) -> dict:
    root, tools, logs = root.resolve(), tools.resolve(), logs.resolve()
    build = normalize_build(build)
    selected = select_backend(build, backend)
    if not os.access(tools / selected, os.X_OK):
        return unsupported_run(logs, selected + '_not_available', selected)
    try:
        argv = (iverilog_command(tools, root, build, logs / 'dut.vvp') if selected == 'iverilog'
                else verilator_command(tools, root, build, logs))
    except ValueError as error:
        return unsupported_run(logs, str(error), selected)
    run = execute(argv, root, logs, timeout=timeout)
    run.update(backend=selected, kind='compile' if selected == 'iverilog' else 'lint')
    return run


def compile_simulation(tools: Path, root: Path, build: dict, logs: Path, *, backend='auto', timeout=60):
    build = normalize_build(build)
    selected = select_backend(build, backend)
    if not os.access(tools / selected, os.X_OK):
        return unsupported_run(logs, selected + '_not_available', selected), None
    if selected == 'verilator' and not all(shutil.which(tool) for tool in ('make', 'g++')):
        return unsupported_run(logs, 'verilator_build_dependencies_missing', selected), None
    try:
        if selected == 'iverilog':
            binary = logs.resolve() / 'simulation.vvp'
            argv = iverilog_command(tools, root, build, binary)
            run_argv = [str(tools / 'vvp'), str(binary)]
        else:
            argv = verilator_command(tools, root, build, logs, simulation=True)
            run_argv = [str(logs.resolve() / 'obj' / 'simulation')]
    except ValueError as error:
        return unsupported_run(logs, str(error), selected), None
    run = execute(argv, root, logs, timeout=timeout)
    run.update(backend=selected, kind='compile')
    return run, run_argv
