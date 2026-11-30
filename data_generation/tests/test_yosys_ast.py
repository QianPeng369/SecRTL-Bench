from pathlib import Path

from rtlbench.analysis.yosys_ast import analyze_yosys


def test_actual_ast_dependencies(tmp_path):
    source = tmp_path / 'fixture.v'
    source.write_text('module fixture(input clk, input enable, input [7:0] data, output reg [7:0] q);\n'
                      'always @(posedge clk) if (enable) q <= data;\nendmodule\n')
    build = {'top_module': 'fixture', 'include_dirs': [],
             'yosys': {'read_units': [{'files': ['fixture.v'], 'flags': [], 'defines': []}],
                       'parameter_overrides': []}}
    graph = analyze_yosys(tmp_path, build, Path('/root/Project/oss-cad-suite/bin/yosys'), tmp_path / 'logs')
    assert graph['frontend'] == 'yosys_ast2'
    assert any(e['source'] == 'data' and e['target'] == 'q' for e in graph['data_dependencies'])
    assert any(e['source'] == 'enable' and e['target'] == 'q' for e in graph['control_dependencies'])
    assert any(e['source'] == 'clk' and e['target'] == 'q' for e in graph['sequential_dependencies'])
    assert any(n['kind'] == 'AST_ASSIGN_LE' and n['start_line'] == 2 for n in graph['ast_nodes'])
