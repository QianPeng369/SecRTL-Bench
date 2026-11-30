import json
import os
import shutil
import signal
import subprocess
import time
import fcntl
from contextlib import contextmanager
from pathlib import Path

from eval.support.files import contained
from eval.support.build import normalize_build, select_backend, top_parameters


def tool_path(tools: Path | None, name: str) -> Path:
    """Use an explicit tool directory, or discover each executable on PATH."""
    if tools is not None:
        return tools / name
    return Path(shutil.which(name) or name)


@contextmanager
def execution_lease(logs: Path):
    """Keep tool artifacts owned until the tool exits, even if its caller dies."""
    logs.mkdir(parents=True, exist_ok=True)
    with (logs / '.tool.lock').open('a+') as stream:
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Do not explicitly unlock: a tool may still own an inherited FD
        # if its caller was terminated. Closing the last FD releases it.
        yield stream.fileno()


def _stop_process(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    return process.communicate()


def execute(argv: list[str], cwd: Path, logs: Path, timeout=60) -> dict:
    logs.mkdir(parents=True, exist_ok=True)
    start = time.monotonic()
    status, stdout, stderr, code = 'tool_error', '', '', None
    with execution_lease(logs) as lease_fd:
        try:
            process = subprocess.Popen(argv, cwd=cwd, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, text=True, start_new_session=True,
                                       pass_fds=(lease_fd,))
            try:
                stdout, stderr = process.communicate(timeout=timeout)
                code = process.returncode
                status = 'completed' if code == 0 else 'tool_error'
            except subprocess.TimeoutExpired:
                stdout, stderr = _stop_process(process)
                status, code = 'timeout', None
            except BaseException:
                stdout, stderr = _stop_process(process)
                status, code = 'interrupted', process.returncode
                raise
        except OSError as error:
            status, stdout, stderr, code = 'tool_error', '', type(error).__name__, None
        finally:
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


def iverilog_command(tools: Path | None, root: Path, build: dict, output: Path) -> list[str]:
    options = build['iverilog']
    if (options['parameter_overrides']
            and build.get('dut_top_module', build['top_module']) != build['top_module']):
        raise ValueError('DUT parameter overrides require a parameterized testbench')
    argv = [str(tool_path(tools, 'iverilog')), '-g' + str(options['language_mode']),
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


def verilator_command(tools: Path | None, root: Path, build: dict, logs: Path, *, simulation=False) -> list[str]:
    argv = [str(tool_path(tools, 'verilator')), '--binary' if simulation else '--lint-only',
            '--timing', '--assert', '-Wno-fatal', '--top-module', build['top_module'],
            '--Mdir', str(logs.resolve() / 'obj'), *_flags(build, 'verilator')]
    if simulation:
        argv += ['-j', '2', '-o', 'simulation']
    for name in build['include_dirs']:
        argv.append('-I' + str(contained(root, name)))
    argv += ['-D' + value for value in build['verilator']['defines']]
    argv += ['-G' + value for value in top_parameters(build, 'verilator', simulation=simulation)]
    return argv + [str(contained(root, name)) for name in build['compile_files']]


def compile_rtl(tools: Path | None, root: Path, build: dict, logs: Path, *, backend='auto', timeout=60) -> dict:
    root, logs = root.resolve(), logs.resolve()
    tools = tools.resolve() if tools is not None else None
    build = normalize_build(build)
    selected = select_backend(build, backend)
    if not os.access(tool_path(tools, selected), os.X_OK):
        return unsupported_run(logs, selected + '_not_available', selected)
    try:
        argv = (iverilog_command(tools, root, build, logs / 'dut.vvp') if selected == 'iverilog'
                else verilator_command(tools, root, build, logs))
    except ValueError as error:
        return unsupported_run(logs, str(error), selected)
    run = execute(argv, root, logs, timeout=timeout)
    run.update(backend=selected, kind='compile' if selected == 'iverilog' else 'lint')
    return run


def compile_simulation(tools: Path | None, root: Path, build: dict, logs: Path, *, backend='auto', timeout=60):
    build = normalize_build(build)
    selected = select_backend(build, backend)
    if not os.access(tool_path(tools, selected), os.X_OK):
        return unsupported_run(logs, selected + '_not_available', selected), None
    if selected == 'iverilog' and not os.access(tool_path(tools, 'vvp'), os.X_OK):
        return unsupported_run(logs, 'vvp_not_available', selected), None
    if selected == 'verilator' and not all(shutil.which(tool) for tool in ('make', 'g++')):
        return unsupported_run(logs, 'verilator_build_dependencies_missing', selected), None
    try:
        if selected == 'iverilog':
            binary = logs.resolve() / 'simulation.vvp'
            argv = iverilog_command(tools, root, build, binary)
            run_argv = [str(tool_path(tools, 'vvp')), str(binary)]
        else:
            argv = verilator_command(tools, root, build, logs, simulation=True)
            run_argv = [str(logs.resolve() / 'obj' / 'simulation')]
    except ValueError as error:
        return unsupported_run(logs, str(error), selected), None
    run = execute(argv, root, logs, timeout=timeout)
    run.update(backend=selected, kind='compile')
    return run, run_argv
