"""Real backend execution and six-source ingress, separate from benchmark claims."""
import json
from pathlib import Path

import pytest

from rtlbench.config import load_config
from rtlbench.dataset.corpus import Corpus, SOURCES
from rtlbench.llm import complete_json, resolve_api_key
from rtlbench.utils.build import normalize_build, select_backend
from rtlbench.verification.generator import generate_package
from rtlbench.verification.worker import run_package
from rtlbench.verification.simulation import run_simulation
from rtlbench.workflow.intake import prepare_pilot, select_samples
from rtlbench.workflow.connection import check_connection

TOOLS = Path('/root/Project/oss-cad-suite/bin')


def make_corpus(root, source):
    sid = 'same-sample'
    build = {'top_module': 'dut', 'compile_files': ['rtl/leaf.v', 'rtl/dut.v'],
             'header_files': ['rtl/values.vh'], 'include_dirs': ['rtl'],
             'resources': ['resources/memory.hex'],
             'iverilog': {'defines': {'FEATURE': 1}, 'parameter_overrides': {'N': 4},
                          'extra_flags': ['-tnull']}}
    clean = root / source / 'normalized_clean'
    audit = root / source / 'normalized'
    sample = clean / 'samples' / sid
    original = audit / 'samples' / sid
    for base in (sample, original):
        (base / 'rtl').mkdir(parents=True)
        (base / 'resources').mkdir()
        (base / 'rtl/leaf.v').write_text('module leaf; endmodule\n')
        (base / 'rtl/dut.v').write_text('module dut #(parameter N=1); leaf child(); endmodule\n')
        (base / 'rtl/values.vh').write_text('`define VALUE 4\n')
    (original / 'resources/memory.hex').write_text('a5\n')
    manifest = {'sample_id': sid, 'top_module': 'dut', 'build': build,
                'function': {'summary': 'Local ingress test'}}
    (sample / 'manifest.json').write_text(json.dumps(manifest))
    (original / 'manifest.json').write_text(json.dumps({
        **manifest, 'identity': {'top_module': 'dut'}, 'provenance': {'source': source}}))
    (clean / 'index.jsonl').write_text(json.dumps({'sample_id': sid, 'top_module': 'dut',
                                                 'manifest': f'samples/{sid}/manifest.json'}) + '\n')
    return sid, original, clean


@pytest.mark.parametrize('source', SOURCES)
def test_every_source_materializes_order_parameters_and_recovered_resources(tmp_path, source):
    root = tmp_path / 'corpus'
    sid, original, clean = make_corpus(root, source)
    before = {str(p): p.read_bytes() for p in root.rglob('*') if p.is_file()}
    ip = Corpus(root, source).materialize(sid, tmp_path / 'copy')
    assert ip['ip_id'] == f'{source}/{sid}'
    assert ip['build']['compile_files'] == ['rtl/leaf.v', 'rtl/dut.v']
    assert ip['build']['iverilog']['parameter_overrides'] == ['N=4']
    assert ip['build']['iverilog']['defines'] == ['FEATURE=1']
    assert ip['build']['iverilog']['extra_flags'] == []
    assert ip['resources_recovered'] == ['resources/memory.hex']
    assert (tmp_path / 'copy/resources/memory.hex').read_text() == 'a5\n'
    assert before == {str(p): p.read_bytes() for p in root.rglob('*') if p.is_file()}


def test_sources_with_same_sample_id_remain_separate(tmp_path):
    root = tmp_path / 'corpus'
    for source in ('pulp', 'opentitan'):
        sid, _, _ = make_corpus(root, source)
        ip = Corpus(root).materialize(sid, tmp_path / source, source=source)
        assert ip['source'] == source
    with pytest.raises(ValueError, match='source'):
        Corpus(root, '../pulp')


def test_build_normalization_preserves_input_and_selects_declared_frontend():
    raw = {'top_module': 'dut', 'compile_files': ['b.sv', 'a.sv'],
           'iverilog': {'used_for_acceptance': False, 'defines': {'ENABLED': None},
                        'parameter_overrides': {'dut.N': 4}, 'extra_flags': ['-tnull']},
           'yosys': {'frontend': 'slang'}}
    before = json.dumps(raw)
    normalized = normalize_build(raw)
    assert normalized['compile_files'] == ['b.sv', 'a.sv']
    assert normalized['verilator']['parameter_overrides'] == ['dut.N=4']
    assert normalized['yosys']['read_units'][0]['files'] == ['b.sv', 'a.sv']
    assert select_backend(normalized) == 'verilator'
    assert before == json.dumps(raw)
    with pytest.raises(ValueError, match='unsafe'):
        normalize_build({**raw, 'compile_files': ['../outside.sv']})


def test_literal_explicit_and_environment_credentials(monkeypatch, tmp_path):
    monkeypatch.setenv('LOCAL_TEST_KEY', 'env-test')
    assert resolve_api_key({'llm': {'api_key_env': 'LOCAL_TEST_KEY'}}) == 'env-test'
    assert resolve_api_key({'llm': {'api_key_env': 'sk-literal-test'}}) == 'sk-literal-test'
    p = tmp_path / 'config.yaml'
    p.write_text('llm:\n  api_key: explicit-test\n')
    assert resolve_api_key(load_config(p)) == 'explicit-test'
    requests = []

    class Response:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def read(self): return b'{"choices":[{"message":{"content":"{\\"ok\\":true}"}}]}'

    def opener(request, **kwargs):
        requests.append(request)
        return Response()

    result = complete_json({'llm': {'api_key_env': 'sk-literal-test', 'base_url': 'https://example.test'}},
                           [], opener=opener)
    assert result['output'] == {'ok': True}
    assert requests[0].get_header('Authorization') == 'Bearer sk-literal-test'


def test_connection_record_never_serializes_configuration(tmp_path):
    config = {'llm': {'api_key_env': 'sk-private-test', 'model': 'local-test'}}

    def client(config, messages, consume_attempt):
        consume_attempt()
        return {'output': {'ok': True}, 'usage': {'total_tokens': 5, 'private': 'sk-private-test'}}

    output = tmp_path / 'connection.json'
    result = check_connection(config, output, client=client)
    assert result['status'] == 'passed' and result['transport_attempts'] == 1
    assert result['usage'] == {'total_tokens': 5}
    assert 'sk-private-test' not in output.read_text()


CONTRACT = {
    'cwe_id': 'CWE-123', 'assets': ['asset_1'], 'threat_model': 'Software backend test',
    'environment_assumptions': ['Initialized test signals'], 'normal_behavior': ['XOR output'],
    'trigger_conditions': ['Four inputs are driven'], 'security_property': 'Declared output check',
    'observations': ['DUT output'], 'expected_asset_impact': 'None; software test only',
    'evidence': [{'file': 'rtl/dut.sv', 'start_line': 1, 'end_line': 1}],
    'verification_scope': 'Four simulated inputs',
}
TESTBENCH = '''module tb;
  logic [7:0] value; wire [7:0] result;
  dut instance_dut(.value(value), .result(result));
  integer failures = 0;
  initial begin
    value=0;
    for(integer i=0; i<4; i=i+1) begin
      value=i; #1;
      if(result !== (value ^ 8'h5a)) failures=failures+1;
    end
    $display("RTLBENCH_RESULT {\\"checks\\":4,\\"unknowns\\":0,\\"trigger_reached\\":true,\\"security_failures\\":%0d,\\"functional_failures\\":%0d}",failures,failures);
    $finish;
  end
endmodule
'''


@pytest.mark.parametrize('backend', ['iverilog', 'verilator'])
def test_frozen_worker_executes_multifile_dut_with_each_backend(tmp_path, backend):
    dut = tmp_path / 'dut'
    (dut / 'rtl').mkdir(parents=True)
    (dut / 'rtl/leaf.sv').write_text('module leaf(input logic [7:0] value, output wire [7:0] result); assign result=value ^ 8\'h5a; endmodule\n')
    (dut / 'rtl/dut.sv').write_text('module dut(input logic [7:0] value, output wire [7:0] result); leaf sub(.value(value),.result(result)); endmodule\n')
    package_root = tmp_path / 'package'
    package = generate_package(package_root, CONTRACT, {
        'top_module': 'dut', 'normal_scope': ['XOR'], 'security_scope': ['output check'],
        'checker_entry': 'checker.sv', 'testbench_entry': 'testbench.sv', 'sampling': ['after stimulus'],
    }, 'module checker_module; endmodule\n', testbench=TESTBENCH,
       test_plan={'simulation_top': 'tb'})
    report = run_package(package_root, dut, {
        'top_module': 'dut', 'compile_files': ['rtl/leaf.sv', 'rtl/dut.sv'],
        'simulation_backend': backend, 'iverilog': {'language_mode': '2012', 'extra_flags': ['-tnull']},
    }, TOOLS, tmp_path / 'logs', expected_revision=package.package_revision, timeout=90)
    assert report['backend'] == backend
    assert report['result']['functional_result'] == 'passed'
    assert report['result']['checks'] == 4
    assert report['benchmark_admitted'] is False


def test_rom_parameter_and_resource_are_used_by_executable_simulation(tmp_path):
    (tmp_path / 'memory.hex').write_text('a5\n')
    (tmp_path / 'rom.v').write_text('''module rom #(parameter FILE="missing.hex");
      reg [7:0] memory[0:0]; integer failures;
      initial begin $readmemh(FILE,memory); failures=(memory[0] !== 8'ha5);
        $display("RTLBENCH_RESULT {\\"checks\\":1,\\"unknowns\\":0,\\"trigger_reached\\":true,\\"security_failures\\":%0d,\\"functional_failures\\":%0d}",failures,failures);
        $finish; end
      endmodule\n''')
    report = run_simulation(TOOLS, tmp_path, {'top_module': 'rom', 'compile_files': ['rom.v'],
        'resources': ['memory.hex'], 'iverilog': {'parameter_overrides': {'rom.FILE': '"memory.hex"'},
                                               'extra_flags': ['-tnull']}}, tmp_path / 'logs')
    assert report['result']['functional_result'] == 'passed'
    assert '-tnull' not in report['compile']['argv']


@pytest.mark.parametrize('backend', ['iverilog', 'verilator'])
def test_nested_dut_parameters_cannot_silently_use_defaults(tmp_path, backend):
    (tmp_path / 'dut.sv').write_text('module dut #(parameter N=1); endmodule\nmodule tb; dut d(); endmodule\n')
    report = run_simulation(TOOLS, tmp_path, {
        'top_module': 'tb', 'dut_top_module': 'dut', 'compile_files': ['dut.sv'],
        'simulation_backend': backend, 'iverilog': {'parameter_overrides': {'dut.N': 4}},
    }, tmp_path / 'logs')
    assert report['result']['execution_status'] == 'unsupported'
    assert report['result']['functional_result'] == 'not_run'
    assert report['simulation'] is None


def test_released_selection_covers_the_packaged_corpus():
    selected = select_samples(load_config())
    assert len(selected) == 675
    assert {item['source'] for item in selected} == {
        'caliptra', 'cv32e40s', 'cva6', 'fusesoc', 'opencores',
        'opentitan', 'pulp', 'xiangshan'}
    assert sum(item['compile_file_count'] > 1 for item in selected) > 0


def test_smoke_selection_is_small_and_bounded():
    from rtlbench.config import ROOT
    config = load_config()
    selected = select_samples(config, ROOT / 'configs' / 'smoke_selection.yaml')
    assert len(selected) == 1
    assert selected[0]['source'] == 'pulp'
    assert selected[0]['sample_id'] == 'common_cells--cdc_fifo_gray_clearable--db38632dadb58f31'


def test_slang_elaborates_actual_multifile_systemverilog(tmp_path):
    from rtlbench.analysis.yosys_ast import analyze_yosys
    (tmp_path / 'types.sv').write_text('package types; typedef logic [7:0] byte_t; endpackage\n')
    (tmp_path / 'leaf.sv').write_text('module leaf(input types::byte_t data, output types::byte_t result); assign result=data; endmodule\n')
    (tmp_path / 'dut.sv').write_text('module dut(input types::byte_t data, output types::byte_t result); leaf sub(data,result); endmodule\n')
    graph = analyze_yosys(tmp_path, {'top_module': 'dut',
        'compile_files': ['types.sv', 'leaf.sv', 'dut.sv'],
        'yosys': {'frontend': 'slang'}, 'iverilog': {'used_for_acceptance': False}},
        TOOLS / 'yosys', tmp_path / 'logs')
    assert graph['frontend'] == 'yosys_slang_json'
    assert graph['tool_run']['execution_status'] == 'completed'
    assert graph['ports']


def test_prepare_resume_reuses_only_unchanged_workspaces(tmp_path, monkeypatch):
    from rtlbench.workflow import intake
    root = tmp_path / 'corpus'
    sid, _, _ = make_corpus(root, 'pulp')
    selection = tmp_path / 'selection.yaml'
    selection.write_text(f'samples:\n  - source: pulp\n    sample_id: {sid}\n')
    config = {'paths': {'corpus': str(root), 'tools': str(TOOLS)}}
    calls = []
    monkeypatch.setattr(intake, 'compile_rtl', lambda *args, **kwargs:
                        (calls.append(1) or {'backend': 'iverilog', 'execution_status': 'completed'}))
    monkeypatch.setattr(intake, 'analyze_yosys', lambda *args, **kwargs:
                        {'frontend': 'test-only', 'modules': [], 'registers': [],
                         'data_dependencies': [], 'limitations': ['Software fixture']})
    output = tmp_path / 'run'
    assert prepare_pilot(config, output, selection=selection)['status'] == 'passed'
    assert prepare_pilot(config, output, selection=selection, resume=True)['status'] == 'passed'
    assert calls == [1]
    run_state = json.loads((output / 'run.json').read_text())
    baseline = output / run_state['samples'][0]['baseline_path']
    (baseline / 'rtl/dut.v').write_text('// changed\n')
    result = prepare_pilot(config, output, selection=selection, resume=True)
    assert result['status'] == 'failed'
    assert calls == [1]
