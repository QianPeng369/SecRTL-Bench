from pathlib import Path

import pytest

from rtlbench.verification.generator import generate_package
from rtlbench.verification.worker import PackageExecutionError, run_package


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
        root, CONTRACT, SPEC,
        'module checker_module; endmodule\n',
        testbench='module testbench; endmodule\n',
        test_plan={'normal': ['reset'], 'security': ['output'], 'simulation_top': 'dut'},
    )


def test_worker_uses_frozen_package_and_separate_workspace(tmp_path):
    dut = tmp_path / 'dut'
    dut.mkdir()
    (dut / 'dut.sv').write_text('''module dut; initial begin
$display("RTLBENCH_RESULT {\\"checks\\":1,\\"unknowns\\":0,\\"trigger_reached\\":true,\\"security_failures\\":0,\\"functional_failures\\":0}");
$finish; end endmodule
''')
    package = make_package(tmp_path / 'package')
    report = run_package(package_root=tmp_path / 'package', dut_root=dut, build=BUILD,
                         tools=TOOLS, logs=tmp_path / 'logs',
                         expected_revision=package.package_revision)
    assert report['package_verified'] is True
    assert report['result']['functional_result'] == 'passed'
    assert report['benchmark_admitted'] is False
    assert (tmp_path / 'package/frozen.json').exists()


def test_worker_rejects_stale_revision(tmp_path):
    package = make_package(tmp_path / 'package')
    (tmp_path / 'package/checker.sv').write_text('changed\n')
    with pytest.raises(ValueError, match='stale'):
        run_package(tmp_path / 'package', tmp_path, BUILD, TOOLS, tmp_path / 'logs',
                    expected_revision=package.package_revision)


def test_worker_rejects_top_mismatch(tmp_path):
    package = make_package(tmp_path / 'package')
    with pytest.raises(PackageExecutionError, match='top'):
        run_package(tmp_path / 'package', tmp_path, {**BUILD, 'top_module': 'other'},
                    TOOLS, tmp_path / 'logs', expected_revision=package.package_revision)
