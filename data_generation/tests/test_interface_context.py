from rtlbench.agents.runtime import _mutation_targets, interface_context


def test_interface_context_preserves_header_ports_and_contract_signals(tmp_path):
    lines = [
        'module dut #(parameter WIDTH = 8) (',
        '  input  logic clk,',
        '  input  logic rst_n,',
        '  input  logic valid_i,',
        '  output logic [WIDTH-1:0] data_o',
        ');',
    ]
    lines += ['  logic filler_%d;' % index for index in range(400)]
    lines += ['  assign data_o = 8\'h00;', 'endmodule']
    (tmp_path / 'dut.sv').write_text('\n'.join(lines) + '\n')
    build = {'top_module': 'dut', 'compile_files': ['dut.sv'], 'header_files': []}
    contract = {'observations': ['data_o remains stable while valid_i is low']}
    summary = interface_context(tmp_path, build, contract)
    entry = summary['files']['dut.sv']
    assert entry['line_count'] == len(lines)
    assert any('module dut' in item['text'] for item in entry['module_header'])
    assert any('data_o' in item['text'] for item in entry['ports'])
    assert any('WIDTH' in item['text'] for item in entry['module_header'])
    assert summary['contract_signal_context']
    assert summary['truncated'] is False


def test_mutation_targets_follow_a1_mechanisms_and_contract_assets():
    analysis = {
        'assets': [{'asset_id': 'asset_1', 'name': 'key', 'rtl_signals': ['key_q'],
                    'access': [{'operation': 'read', 'signals': ['key_q', 'data_o']}]}],
        'mechanisms': [{'name': 'lock gate', 'kind': 'authorization', 'signals': ['lock'],
                        'protects_assets': ['asset_1'], 'description': 'blocks reads'}],
    }
    targets = _mutation_targets(analysis, {'assets': ['asset_1']})
    assert targets[0]['family'] == 'bypass_or_weaken_protection'
    assert targets[0]['signals'] == ['lock']
    assert targets[-1]['family'] == 'expose_or_misroute_asset'
    assert targets[-1]['accesses'][0]['operation'] == 'read'


def test_edits_to_patch_tolerates_newline_and_indent_drift(tmp_path):
    from rtlbench.agents import runtime

    (tmp_path / 'dut.v').write_text('module dut;\r\n    assign x = a;\r\nendmodule\r\n')
    patch = runtime.edits_to_patch(
        tmp_path, {'compile_files': ['dut.v']},
        [runtime.Edit(file='dut.v', old='  assign x = a;\n', new='  assign x = b;\n')])
    assert 'assign x = b;' in patch
