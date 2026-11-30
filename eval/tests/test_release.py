"""A relocated evaluation checkout runs real capsule validation without the pipeline."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from eval.core.common import ROOT, read_json, write_json
from eval.core.configuration import load_config
from eval.core.external import evaluate_external
from eval.support.benchmark import portable_build
from eval.support.eda import tool_path
from eval.support.simulation import parse_result
from eval.tests.helpers import ABSTRACT_REQUIREMENT, DETECTION


def _hash(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _released_capsule(root, backend='iverilog'):
    sample = root / 'data/SecRTL-Bench_Data/ip/samples_01'
    (sample / 'rtl').mkdir(parents=True)
    (sample / 'verification').mkdir()
    (sample / 'rtl/dut.v').write_text(
        'module dut(input wire x, input wire enabled, output wire y);\n'
        'assign y = x;\nendmodule\n')
    build = {'top_module': 'dut', 'compile_files': ['rtl/dut.v'],
             'header_files': [], 'resources': [], 'include_dirs': ['rtl'],
             'simulation_backend': backend, 'iverilog': {'language_mode': '2012'},
             'verilator': {}, 'parameters': {}}
    contract = {'cwe_id': 'CWE-1431', 'security_requirement': ABSTRACT_REQUIREMENT}
    write_json(sample / 'build.json', build)
    write_json(sample / 'contract.json', contract)
    write_json(sample / 'assets.json', {'function': 'Forward x only when enabled.'})
    write_json(sample / 'ground_truth.json', {
        'status': 'candidate', 'benchmark_admitted': False,
        'detection': {'label': 'candidate_positive', 'cwe_ids': ['CWE-1431']},
        'localization': {'causal_status': 'unreviewed_change_spans',
                         'causal_spans': [{'file': 'rtl/dut.v', 'start_line': 2, 'end_line': 2}]}})
    write_json(sample / 'verification/contract.json', contract)
    write_json(sample / 'verification/spec.json', {
        'top_module': 'dut', 'testbench_entry': 'tb.sv',
        'coverage_requirements': {'blocked': 1}})
    write_json(sample / 'verification/test_plan.json', {'simulation_top': 'tb'})
    (sample / 'verification/tb.sv').write_text('''module tb;
reg x = 1;
reg enabled = 0;
wire y;
dut instance_dut(.x(x), .enabled(enabled), .y(y));
initial begin
  #1;
  $display("RTLBENCH_COVERAGE {\\"name\\":\\"blocked\\",\\"count\\":1}");
  $display("RTLBENCH_RESULT {\\"checks\\":1,\\"unknowns\\":0,\\"trigger_reached\\":true,\\"security_failures\\":%0d,\\"functional_failures\\":0}", y !== 1'b0);
  $finish;
end
endmodule
''')
    hashes = {p.name: _hash(p) for p in (sample / 'verification').iterdir()}
    revision = hashlib.sha256(json.dumps(hashes, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    write_json(sample / 'verification/frozen.json', {
        'format_version': 1, 'files': hashes, 'revision': revision})
    files = {p.relative_to(sample).as_posix(): _hash(p)
             for p in sample.rglob('*') if p.is_file()}
    write_json(sample / 'manifest.json', {
        'format_version': 2, 'sample_id': 'release-sample', 'contract_id': 'release-contract',
        'package_revision': revision, 'files': files,
        'variants': {'V': {'rtl/dut.v': _hash(sample / 'rtl/dut.v')}}})
    catalog = root / 'hardware_design_cwe/cwe_1194_v4.20.json'
    catalog.parent.mkdir(exist_ok=True)
    write_json(catalog, {'weakness': [{'cwe_id': 'CWE-1431', 'name': 'Test weakness',
                                      'description': 'Test security reference.'}]})
    return sample


def test_relocated_eval_prepares_all_levels_and_grades_without_pipeline(tmp_path):
    release = tmp_path / 'relocated release'
    release.mkdir()
    shutil.copytree(ROOT / 'eval', release / 'eval', ignore=shutil.ignore_patterns(
        'tests', 'outputs', '__pycache__', '.env'))
    sample = _released_capsule(release)
    write_json(release / 'answer.json', {'submissions': [
        {'sample': 'release-sample', 'level': 'D0', 'submission': DETECTION},
        {'sample': 'release-sample', 'level': 'L0', 'submission': {
            'localization': [{'file': 'rtl/dut.v', 'source_excerpt': 'assign y = x;'}]}}]})
    before = {p.relative_to(sample).as_posix(): _hash(p)
              for p in sample.rglob('*') if p.is_file()}
    script = '''
import importlib.abc, sys
from pathlib import Path
root = Path(sys.argv[1])
sys.path.insert(0, str(root))
class BlockPipeline(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split('.')[0] in {'rtlbench', 'rtlbench_v3'}:
            raise AssertionError('Evaluation imported the data-generation package')
sys.meta_path.insert(0, BlockPipeline())
from eval.core.cli import main
assert main(['run', '--task', 'all', '--dry-run', '--output', str(root / 'prepared')]) == 0
assert main(['evaluate', '--submission', str(root / 'answer.json'), '--output', str(root / 'graded')]) == 0
'''
    env = {k: v for k, v in os.environ.items() if not k.startswith('RTLBENCH_')}
    env['PYTHONDONTWRITEBYTECODE'] = '1'
    completed = subprocess.run([sys.executable, '-I', '-c', script, str(release)],
                               cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30)
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert len(read_json(release / 'prepared/run.json')['jobs']) == 8
    groups = read_json(release / 'graded/summary.json')['groups']
    assert groups['detection/D0']['excluded_failed'] == 0
    assert groups['localization/L0']['excluded_failed'] == 0
    assert before == {p.relative_to(sample).as_posix(): _hash(p)
                      for p in sample.rglob('*') if p.is_file()}
    # Real validation must reject changed artifacts, without the fixture monkeypatches
    # used by tests that focus on scheduling and recovery.
    (sample / 'rtl/dut.v').write_text('changed payload\n')
    completed = subprocess.run([sys.executable, '-I', '-c', script, str(release)],
                               cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30)
    assert completed.returncode != 0
    assert 'Sample artifact changed' in completed.stderr


@pytest.mark.parametrize('backend', ['iverilog', 'verilator'])
def test_external_repair_replays_real_frozen_capsule(tmp_path, monkeypatch, backend):
    monkeypatch.setenv('RTLBENCH_EVAL_ENV_FILE', str(tmp_path / 'no-env'))
    config = load_config(environment_overrides=False)
    tools = Path(config['evaluation']['tools']) if config['evaluation']['tools'] else None
    executable = tool_path(tools, backend)
    if not os.access(executable, os.X_OK):
        pytest.skip(backend + ' is unavailable')
    if backend == 'verilator':
        version = subprocess.run([str(executable), '--version'], capture_output=True,
                                 text=True, timeout=10)
        if int(version.stdout.split()[1].split('.')[0]) < 5:
            pytest.skip('Verilator 5+ is required for --binary')
    sample = _released_capsule(tmp_path, backend)
    config['dataset'] = str(tmp_path / 'data/SecRTL-Bench_Data')
    answer = tmp_path / 'answer.json'
    write_json(answer, {'repair': {'edits': [
        {'file': 'rtl/dut.v', 'old': 'assign y = x;', 'new': 'assign y = x & enabled;'}]}})
    output, summary = evaluate_external(answer, config, sample='release-sample', level='R0',
                                       output=tmp_path / 'graded')
    result = next((output / 'jobs').glob('*/result.json'))
    repair = read_json(result)['scores']['repair']
    assert repair['verdict'] == 'accepted'
    assert repair['evidence']['report']['coverage']['passed'] is True
    assert summary['groups']['repair/R0']['excluded_failed'] == 0
    assert 'assign y = x;' in (sample / 'rtl/dut.v').read_text()
    assert not list(output.rglob('simulation.vvp'))
    assert not list(output.rglob('obj/simulation'))


def test_public_build_omits_generator_environment_without_mutating_input():
    build = {'top_module': 'dut', 'compile_files': ['rtl/dut.v'], 'iverilog': {},
             'verilator': {}, 'parameters': {'mode': 'generated',
             'generator_environment': {'PRIVATE_TOOL_PATH': '/private/tools/bin'}}}
    public = portable_build(build)
    assert public['parameters'] == {'mode': 'generated'}
    assert 'generator_environment' in build['parameters']


def test_frozen_reporter_impact_extensions_remain_compatible():
    # The released data includes both five-counter and impact-aware reporters.
    result = parse_result('RTLBENCH_RESULT ' + json.dumps({
        'checks': 1, 'unknowns': 0, 'trigger_reached': True,
        'security_failures': 0, 'functional_failures': 0,
        'attack_anomalies': 0, 'legal_input_anomalies': 0, 'target_related_anomalies': 0}))
    assert result.property_result == 'no_violation_observed'
