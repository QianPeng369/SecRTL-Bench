from pathlib import Path

import pytest

from rtlbench.verification.cvr import run_cvr
from rtlbench.verification.generator import generate_package


TOOLS = Path('/root/Project/oss-cad-suite/bin')
CONTRACT = {
    'cwe_id': 'CWE-123', 'assets': ['asset_1'],
    'threat_model': 'Authorized local test.',
    'environment_assumptions': ['The harness drives the DUT.'],
    'normal_behavior': ['The module runs.'], 'trigger_conditions': ['A sample executes.'],
    'security_property': 'No unauthorized exposure.',
    'observations': ['The output is observed.'], 'expected_asset_impact': 'None.',
    'evidence': [{'file': 'dut.sv', 'start_line': 1, 'end_line': 1}],
    'verification_scope': 'Bounded simulation.',
}
SPEC = {
    'top_module': 'dut', 'normal_scope': ['reset'], 'security_scope': ['output'],
    'checker_entry': 'checker.sv', 'testbench_entry': 'testbench.sv',
    'sampling': ['posedge clk'],
}
BUILD = {'top_module': 'dut', 'compile_files': ['dut.sv'],
         'iverilog': {'language_mode': '2012'}}


def make_package(root):
    return generate_package(
        root, CONTRACT, SPEC, 'module checker_module; endmodule\n',
        testbench='module testbench; endmodule\n',
        test_plan={'normal': ['reset'], 'security': ['output'], 'simulation_top': 'dut'},
    )


def write_dut(root, security_failures, functional_failures=0):
    root.mkdir()
    (root / 'dut.sv').write_text(
        'module dut; initial begin\n'
        f'$display("RTLBENCH_RESULT {{\\"checks\\":1,\\"unknowns\\":0,'
        f'\\"trigger_reached\\":true,\\"security_failures\\":{security_failures},'
        f'\\"functional_failures\\":{functional_failures}}}");\n'
        '$finish; end endmodule\n'
    )


def test_cvr_uses_same_frozen_package_and_assembles_candidate(tmp_path):
    package = make_package(tmp_path / 'package')
    original = tmp_path / 'original'
    vulnerable = tmp_path / 'vulnerable'
    repaired = tmp_path / 'repaired'
    write_dut(original, 0)
    write_dut(vulnerable, 1)
    write_dut(repaired, 0)

    result = run_cvr(
        tmp_path / 'package', original, vulnerable, repaired, BUILD, TOOLS,
        tmp_path / 'cvr', expected_revision=package.package_revision,
        localization={'injection_spans': [], 'manifestation_spans': []},
        repair={'functional_regression': False},
    )

    assert [result[label]['package_revision'] for label in 'cvr'] == [package.package_revision] * 3
    assert result['c']['result']['property_result'] == 'no_violation_observed'
    assert result['v']['result']['property_result'] == 'violated'
    assert result['r']['result']['property_result'] == 'no_violation_observed'
    assert result['ground_truth']['status'] == 'candidate'
    assert result['benchmark_admitted'] is False
    assert result['ground_truth']['benchmark_admitted'] is False
    assert (tmp_path / 'cvr/cvr.json').exists()


def test_cvr_rejects_nested_workspaces(tmp_path):
    package = make_package(tmp_path / 'container' / 'package')
    roots = [tmp_path / 'container' / name for name in ('original', 'vulnerable', 'repaired')]
    for root in roots:
        write_dut(root, 0)
    with pytest.raises(ValueError, match='separate'):
        run_cvr(tmp_path / 'container' / 'package', *roots, BUILD, TOOLS,
                tmp_path / 'container' / 'package' / 'logs',
                expected_revision=package.package_revision)


def test_cvr_rejects_shared_workspace(tmp_path):
    package = make_package(tmp_path / 'package')
    root = tmp_path / 'same'
    write_dut(root, 0)
    with pytest.raises(ValueError, match='separate'):
        run_cvr(tmp_path / 'package', root, root, tmp_path / 'repaired', BUILD,
                TOOLS, tmp_path / 'logs', expected_revision=package.package_revision)
