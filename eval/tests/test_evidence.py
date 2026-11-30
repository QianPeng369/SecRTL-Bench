"""Verification reports survive cache cleanup, process exits and reevaluation."""
import json
import multiprocessing
import os
import shutil
from pathlib import Path
import signal
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from eval.core.common import read_json, write_json
from eval.core.runner import run, evaluate_saved
from eval.evaluation.evidence import cleanup_repair_cache
from eval.evaluation.scoring import score
from eval.tests.helpers import FakeLLM, capsule
from eval.support import eda
from eval.support.simulation import run_simulation


def make_evidence(root):
    reports = {
        'package_result.json': '{"result":"saved"}\n',
        'execution/results.json': '{"result":"saved"}\n',
        'execution/compile/run.json': '{"execution_status":"completed"}\n',
        'execution/compile/stdout.log': 'compile output\n',
        'execution/compile/stderr.log': 'compile warning\n',
        'execution/run/stdout.log': 'simulation evidence\n',
        'execution/run/stderr.log': '',
        'execution/compile/obj/build.log': 'additional tool log\n',
        'execution/compile/obj/stats.json': '{"statistics":true}\n',
    }
    caches = ('execution/compile/obj/simulation', 'execution/compile/obj/file.cpp',
              'execution/compile/obj/file.h', 'execution/compile/obj/file.o',
              'execution/compile/obj/nested/file.a', 'execution/compile/simulation.vvp',
              'execution/compile/dut.vvp', 'workspace/rtl/dut.sv')
    for relative, content in {**reports, **dict.fromkeys(caches, 'rebuildable cache')}.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    return {root / name: content.encode() for name, content in reports.items()}, [root / name for name in caches]


def assert_retained_and_cleaned(reports, caches):
    assert all(path.read_bytes() == content for path, content in reports.items())
    assert all(not path.exists() for path in caches)


@pytest.mark.parametrize('outcome', ['accepted', 'rejected', 'value_error', 'runtime_error', 'interrupt'])
def test_scoring_cleans_cache_on_all_exits_without_losing_reports(tmp_path, outcome):
    created = []

    def evaluator(*args, evidence_dir, **kwargs):
        created.append(make_evidence(evidence_dir))
        if outcome == 'value_error':
            raise ValueError('verification setup failed')
        if outcome == 'runtime_error':
            raise RuntimeError('verification tool failed')
        if outcome == 'interrupt':
            raise KeyboardInterrupt()
        return SimpleNamespace(model_dump=lambda: {
            'verdict': outcome, 'patch_applied': True, 'compile_success': True,
            'functional_pass': outcome == 'accepted', 'security_pass': outcome == 'accepted'})

    sample = SimpleNamespace(path=tmp_path, build={})
    config = {'evaluation': {'tools': '/unused', 'timeout_seconds': 1}}
    call = lambda: score('repair', sample, {'repair_patch': 'test patch'}, config, tmp_path,
                         repair_evaluator=evaluator)
    if outcome in {'runtime_error', 'interrupt'}:
        with pytest.raises(RuntimeError if outcome == 'runtime_error' else KeyboardInterrupt):
            call()
    else:
        result = call()
        if outcome == 'value_error':
            assert result['errors']['repair'] == 'invalid_or_missing_patch'
        else:
            assert result['repair']['verdict'] == outcome
    assert_retained_and_cleaned(*created[0])


def test_cleanup_does_not_follow_cache_symlinks(tmp_path):
    evidence = tmp_path / 'evidence'
    evidence.mkdir()
    outside = tmp_path / 'outside'
    outside.mkdir()
    important = outside / 'input.sv'
    important.write_text('preserve original input')
    (evidence / 'execution').symlink_to(outside, target_is_directory=True)
    assert cleanup_repair_cache(evidence, finished=True) is False
    assert important.read_text() == 'preserve original input'


def test_untracked_partial_attempt_is_retained(tmp_path):
    evidence = tmp_path / 'evidence'
    reports, caches = make_evidence(evidence)
    (evidence / 'package_result.json').unlink()
    assert cleanup_repair_cache(evidence) is False
    assert all(p.exists() for p in caches)


def leased_tool(evidence, tool_script, ready, release):
    eda.execute([sys.executable, str(tool_script), str(ready), str(release)],
                Path(evidence), Path(evidence) / 'execution/compile', timeout=30)


def test_orphaned_tool_keeps_cache_locked_after_runner_is_killed(tmp_path):
    evidence = tmp_path / 'evidence'
    reports, caches = make_evidence(evidence)
    # A hard kill during tool execution leaves no completed package report.
    reports.pop(evidence / 'package_result.json')
    (evidence / 'package_result.json').unlink()
    tool_script = tmp_path / 'tool.py'
    tool_script.write_text('''import os, sys, time
from pathlib import Path
Path(sys.argv[1]).write_text(str(os.getpid()))
while not Path(sys.argv[2]).exists():
    time.sleep(0.01)
''')
    ready, release = tmp_path / 'ready', tmp_path / 'release'
    context = multiprocessing.get_context('spawn')
    owner = context.Process(target=leased_tool, args=(evidence, tool_script, ready, release))
    owner.start()
    tool_pid = None
    try:
        deadline = time.monotonic() + 15
        while not ready.exists() and time.monotonic() < deadline:
            time.sleep(.01)
        assert ready.exists(), 'tool failed to start'
        tool_pid = int(ready.read_text())
        assert cleanup_repair_cache(evidence, finished=True) is False
        owner.kill()
        owner.join(5)
        assert not owner.is_alive()
        # The inherited kernel lock belongs to the still-running tool as well.
        assert cleanup_repair_cache(evidence, finished=True) is False
        assert all(path.exists() for path in caches)
        release.touch()
        deadline = time.monotonic() + 10
        while not cleanup_repair_cache(evidence) and time.monotonic() < deadline:
            time.sleep(.01)
        # The killed caller could not rewrite the tool report/log files.
        assert_retained_and_cleaned(reports, caches)
    finally:
        release.touch()
        if owner.is_alive():
            owner.kill()
        owner.join(5)
        if tool_pid is not None:
            try:
                os.killpg(tool_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


def test_keyboard_interrupt_stops_tool_and_preserves_partial_logs(tmp_path, monkeypatch):
    evidence = tmp_path / 'evidence'
    _, caches = make_evidence(evidence)
    ready = tmp_path / 'ready'
    command = [sys.executable, '-u', '-c',
               'import pathlib,sys,time; print("partial tool evidence", flush=True); '
               'pathlib.Path(sys.argv[1]).touch(); time.sleep(30)', str(ready)]
    popen = eda.subprocess.Popen
    processes = []

    def interrupting_popen(*args, **kwargs):
        process = popen(*args, **kwargs)
        processes.append(process)
        communicate = process.communicate
        first = True

        def interrupt(*a, **kw):
            nonlocal first
            if first:
                first = False
                deadline = time.monotonic() + 10
                while not ready.exists() and time.monotonic() < deadline:
                    time.sleep(.01)
                assert ready.exists()
                raise KeyboardInterrupt()
            return communicate(*a, **kw)

        process.communicate = interrupt
        return process

    monkeypatch.setattr(eda.subprocess, 'Popen', interrupting_popen)
    with pytest.raises(KeyboardInterrupt):
        try:
            eda.execute(command, evidence, evidence / 'execution/compile')
        finally:
            cleanup_repair_cache(evidence, finished=True)
    assert processes[0].poll() is not None
    assert not any(path.exists() for path in caches)
    compile_logs = evidence / 'execution/compile'
    assert read_json(compile_logs / 'run.json')['execution_status'] == 'interrupted'
    assert 'partial tool evidence' in (compile_logs / 'stdout.log').read_text()


@pytest.mark.parametrize('backend', ['iverilog', 'verilator'])
def test_real_backend_runs_before_its_binary_is_cleaned(tmp_path, backend):
    configured = os.environ.get('RTLBENCH_EDA_BIN')
    executable = str(Path(configured) / backend) if configured else shutil.which(backend)
    if not executable or not os.access(executable, os.X_OK):
        pytest.skip(backend + ' is unavailable')
    tools = Path(executable).resolve().parent
    if backend == 'verilator':
        version = subprocess.run([executable, '--version'], capture_output=True,
                                 text=True, timeout=10)
        if not version.stdout.startswith('Verilator ') or int(version.stdout.split()[1].split('.')[0]) < 5:
            pytest.skip('Verilator 5+ is required for --binary')
    (tmp_path / 'dut.sv').write_text('''module dut; initial begin
$display("RTLBENCH_RESULT {\\"checks\\":1,\\"unknowns\\":0,\\"trigger_reached\\":true,\\"security_failures\\":0,\\"functional_failures\\":0}");
$finish; end endmodule
''')
    saved = []

    def evaluator(*args, evidence_dir, **kwargs):
        report = run_simulation(tools, tmp_path, {
            'top_module': 'dut', 'compile_files': ['dut.sv'],
            'simulation_backend': backend, 'iverilog': {'language_mode': '2012'}},
            evidence_dir / 'execution', timeout=30)
        assert report['result']['functional_result'] == 'passed', report
        binary = (evidence_dir / 'execution/compile/obj/simulation' if backend == 'verilator'
                  else evidence_dir / 'execution/compile/simulation.vvp')
        assert binary.is_file()
        write_json(evidence_dir / 'package_result.json', report)
        saved.append((evidence_dir, binary))
        return SimpleNamespace(model_dump=lambda: {'verdict': 'accepted', 'evidence': {'report': report}})

    result = score('repair', SimpleNamespace(path=tmp_path, build={}), {'repair_patch': 'test patch'},
                   {'evaluation': {'tools': str(tools), 'timeout_seconds': 30}}, tmp_path / 'evaluation',
                   repair_evaluator=evaluator)
    assert result['repair']['verdict'] == 'accepted'
    evidence, binary = saved[0]
    assert not binary.exists()
    assert read_json(evidence / 'package_result.json')['result']['checks'] == 1
    assert (evidence / 'execution/compile/stdout.log').is_file()
    assert 'RTLBENCH_RESULT' in (evidence / 'execution/run/stdout.log').read_text()


def test_interrupted_verification_restarts_with_cached_model_output(tmp_path, monkeypatch):
    _, config = capsule(tmp_path, monkeypatch)
    attempts = []
    saved_evidence = []

    def evaluator(*args, evidence_dir, **kwargs):
        attempts.append(evidence_dir)
        saved_evidence.append(make_evidence(evidence_dir))
        if len(attempts) == 1:
            raise KeyboardInterrupt()
        return SimpleNamespace(model_dump=lambda: {'verdict': 'accepted'})

    output = tmp_path / 'run'
    first = FakeLLM()
    with pytest.raises(KeyboardInterrupt):
        run(config, ['repair'], ['R0'], output=output, client=first, repair_evaluator=evaluator)
    assert len(first.requests) == 1
    manifest = read_json(output / 'run.json')
    job = output / manifest['jobs'][0]['output_dir']
    cached = (job / 'stages/repair/validated.json').read_bytes()
    second = FakeLLM()
    run(config, ['repair'], ['R0'], output=output, client=second, repair_evaluator=evaluator)
    assert second.requests == []
    assert len(attempts) == 2 and attempts[0] != attempts[1]
    assert (job / 'stages/repair/validated.json').read_bytes() == cached
    assert read_json(job / 'result.json')['status'] == 'evaluated'
    for reports, caches in saved_evidence:
        assert_retained_and_cleaned(reports, caches)


@pytest.mark.parametrize('entry', ['startup', 'offline'])
def test_repeated_start_reclaims_saved_caches_without_touching_results_or_llm(tmp_path, monkeypatch, entry):
    _, config = capsule(tmp_path, monkeypatch)
    first = FakeLLM()
    output = run(config, ['repair'], ['R0'], client=first,
                 repair_evaluator=lambda *a, **kw: SimpleNamespace(model_dump=lambda: {'verdict': 'accepted'}))
    manifest = read_json(output / 'run.json')
    job = output / manifest['jobs'][0]['output_dir']
    reports, caches = make_evidence(job / 'evaluations/old/repair_execution')
    result_bytes = (job / 'result.json').read_bytes()
    second = FakeLLM()
    if entry == 'startup':
        run(config, ['repair'], ['R0'], client=second)
    else:
        evaluate_saved(output)
    assert second.requests == []
    assert (job / 'result.json').read_bytes() == result_bytes
    assert_retained_and_cleaned(reports, caches)


def test_timeout_preserves_logs_and_releases_cache_for_cleanup(tmp_path):
    evidence = tmp_path / 'evidence'
    _, caches = make_evidence(evidence)
    report = eda.execute([sys.executable, '-u', '-c',
                          'import time; print("before timeout", flush=True); time.sleep(30)'],
                         evidence, evidence / 'execution/compile', timeout=.3)
    assert report['execution_status'] == 'timeout'
    assert cleanup_repair_cache(evidence, finished=True)
    assert not any(path.exists() for path in caches)
    assert read_json(evidence / 'execution/compile/run.json')['execution_status'] == 'timeout'
    assert 'before timeout' in (evidence / 'execution/compile/stdout.log').read_text()
