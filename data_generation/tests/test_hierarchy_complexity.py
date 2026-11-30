from pathlib import Path

from rtlbench.analysis.complexity import analyze_patch_complexity, parse_patch
from rtlbench.analysis.hierarchy import analyze_hierarchy, module_for_line


def _write(root: Path, name: str, text: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def _build(*files: str, top: str = 'top') -> dict:
    return {'top_module': top, 'compile_files': list(files),
            'header_files': [], 'resources': []}


def _top_with_child() -> str:
    return (
        'module top(input logic a, input logic c, output logic b);\n'
        '  child u_child(.a(a), .c(c), .b(b));\n'
        'endmodule\n')


def _child() -> str:
    return (
        'module child(input logic a, input logic c, output logic b);\n'
        '  assign b = a & c;\n'
        'endmodule\n')


def test_hierarchy_extracts_modules_instances_and_path(tmp_path):
    _write(tmp_path, 'rtl/top.sv', _top_with_child())
    _write(tmp_path, 'rtl/child.sv', _child())
    hierarchy = analyze_hierarchy(tmp_path, _build('rtl/top.sv', 'rtl/child.sv'))
    assert hierarchy['top_module'] == 'top'
    assert {m['name'] for m in hierarchy['modules']} == {'top', 'child'}
    assert hierarchy['edges'][0]['parent'] == 'top'
    assert hierarchy['edges'][0]['child'] == 'child'
    assert hierarchy['edges'][0]['instances'][0]['instance'] == 'u_child'
    assert hierarchy['file_modules']['rtl/top.sv'] == ['top']
    assert module_for_line(hierarchy, 'rtl/top.sv', 2) == 'top'
    assert module_for_line(hierarchy, 'rtl/child.sv', 2) == 'child'


def test_complexity_single_line_and_formatting_only(tmp_path):
    _write(tmp_path, 'rtl/top.sv', _top_with_child().replace('a & c', 'a'))
    _write(tmp_path, 'rtl/child.sv', _child())
    build = _build('rtl/top.sv', 'rtl/child.sv')
    single = (
        '--- a/rtl/top.sv\n+++ b/rtl/top.sv\n@@ -1,3 +1,3 @@\n'
        ' module top(input logic a, input logic c, output logic b);\n'
        '-  child u_child(.a(a), .c(c), .b(b));\n'
        '+  child u_child(.a(c), .c(c), .b(b));\n'
        ' endmodule\n')
    result = analyze_patch_complexity(tmp_path, build, single)
    assert result['patch_scope'] == 'single_line'
    assert result['edit_site_count'] == 1
    assert result['modified_module_count'] == 1
    assert result['modified_modules'] == ['top']
    reflow = (
        '--- a/rtl/top.sv\n+++ b/rtl/top.sv\n@@ -1,3 +1,4 @@\n'
        ' module top(input logic a, input logic c, output logic b);\n'
        '-  child u_child(.a(a), .c(c), .b(b));\n'
        '+  child u_child(.a(a),\n'
        '+                 .c(c),\n'
        '+                 .b(b));\n'
        ' endmodule\n')
    formatting = analyze_patch_complexity(tmp_path, build, reflow)
    assert formatting['patch_scope'] == 'formatting_only'
    assert formatting['edit_site_count'] == 0


def test_complexity_multi_site_and_multi_file(tmp_path):
    _write(tmp_path, 'rtl/top.sv', _top_with_child())
    _write(tmp_path, 'rtl/child.sv', _child())
    build = _build('rtl/top.sv', 'rtl/child.sv')
    multi_site = (
        '--- a/rtl/child.sv\n+++ b/rtl/child.sv\n@@ -1,3 +1,3 @@\n'
        ' module child(input logic a, input logic c, output logic b);\n'
        '-  assign b = a & c;\n'
        '+  assign b = a | c;\n'
        ' endmodule\n'
        '--- a/rtl/top.sv\n+++ b/rtl/top.sv\n@@ -1,3 +1,3 @@\n'
        ' module top(input logic a, input logic c, output logic b);\n'
        '-  child u_child(.a(a), .c(c), .b(b));\n'
        '+  child u_child(.a(c), .c(c), .b(b));\n'
        ' endmodule\n')
    result = analyze_patch_complexity(tmp_path, build, multi_site)
    assert result['patch_scope'] == 'multi_file'
    assert result['modified_file_count'] == 2
    assert result['edit_site_count'] == 2
    assert result['modified_module_count'] == 2
    assert result['structural_cross_module'] is True
    assert result['module_paths']
    parsed = parse_patch(multi_site)
    assert parsed['files'] == ['rtl/child.sv', 'rtl/top.sv']
    assert len(parsed['sites']) == 2


def test_complexity_merges_declaration_use_but_not_duplicate_branches(tmp_path):
    _write(tmp_path, 'rtl/top.sv',
           'module top(input logic a, input logic c, output logic b);\n'
           '  logic seen;\n'
           '  always_ff @(posedge c) seen <= a;\n'
           '  assign b = seen;\n'
           'endmodule\n')
    build = _build('rtl/top.sv')
    declaration_use = (
        '--- a/rtl/top.sv\n+++ b/rtl/top.sv\n@@ -1,4 +1,5 @@\n'
        ' module top(input logic a, input logic c, output logic b);\n'
        '+  logic stall_seen;\n'
        '   logic seen;\n'
        '   always_ff @(posedge c) seen <= a;\n'
        '-  assign b = seen;\n'
        '+  assign b = seen ^ stall_seen;\n'
        ' endmodule\n')
    result = analyze_patch_complexity(tmp_path, build, declaration_use)
    assert result['edit_site_count'] == 1
    assert result['patch_scope'] == 'multi_line_single_site'
    assert result['diff_change_block_count'] == 2
    duplicated = (
        '--- a/rtl/top.sv\n+++ b/rtl/top.sv\n@@ -1,4 +1,4 @@\n'
        ' module top(input logic a, input logic c, output logic b);\n'
        '   logic seen;\n'
        '-  always_ff @(posedge c) seen <= a;\n'
        '+  always_ff @(posedge c) seen <= c;\n'
        '   assign b = seen;\n'
        ' endmodule\n'
        '--- a/rtl/top.sv\n+++ b/rtl/top.sv\n@@ -1,4 +1,4 @@\n'
        ' module top(input logic a, input logic c, output logic b);\n'
        '   logic seen;\n'
        '   always_ff @(posedge c) seen <= a;\n'
        '-  assign b = seen;\n'
        '+  assign b = c;\n'
        ' endmodule\n')
    # Two separate patches to the same file are intentionally parsed as two
    # file sections; apply_unified_diff rejects that shape, so use one file
    # section with two hunks instead.
    two_hunks = (
        '--- a/rtl/top.sv\n+++ b/rtl/top.sv\n@@ -2,3 +2,3 @@\n'
        '   logic seen;\n'
        '-  always_ff @(posedge c) seen <= a;\n'
        '+  always_ff @(posedge c) seen <= c;\n'
        '   assign b = seen;\n'
        '@@ -2,3 +2,3 @@\n'
        '   logic seen;\n'
        '   always_ff @(posedge c) seen <= a;\n'
        '-  assign b = seen;\n'
        '+  assign b = c;\n')
    # This hunk shape is only for complexity parsing; actual patch application
    # is tested separately.
    result = analyze_patch_complexity(tmp_path, build, two_hunks)
    assert result['edit_site_count'] == 2
    assert result['patch_scope'] == 'multi_site_single_file'
