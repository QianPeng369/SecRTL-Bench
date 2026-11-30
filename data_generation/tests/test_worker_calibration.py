from pathlib import Path

from rtlbench.verification.generator import generate_package
from rtlbench.verification.worker import run_package_calibration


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


def write_dut(root, security_failures):
    root.mkdir()
    (root / 'dut.sv').write_text(
        'module dut; initial begin\n'
        f'$display("RTLBENCH_RESULT {{\\"checks\\":1,\\"unknowns\\":0,'
        f'\\"trigger_reached\\":true,\\"security_failures\\":{security_failures},'
        '\\"functional_failures\\":0}");\n'
        '$finish; end endmodule\n'
    )


def test_package_calibration_reuses_one_frozen_package(tmp_path):
    package = make_package(tmp_path / 'package')
    baseline = tmp_path / 'baseline'
    challenge = tmp_path / 'challenge'
    write_dut(baseline, 0)
    write_dut(challenge, 1)

    report = run_package_calibration(
        tmp_path / 'package', baseline, challenge, BUILD, TOOLS,
        tmp_path / 'calibration', expected_revision=package.package_revision,
    )

    assert report['baseline']['package_revision'] == package.package_revision
    assert report['challenge']['package_revision'] == package.package_revision
    assert report['baseline']['package_verified'] is True
    assert report['challenge']['package_verified'] is True
    assert report['calibration']['execution_calibrated'] is True
    assert report['calibration']['checker_validated'] is False
    assert report['benchmark_admitted'] is False
    assert (tmp_path / 'calibration/calibration.json').exists()
    assert not (tmp_path / 'calibration/baseline/workspace').exists()
    assert not (tmp_path / 'calibration/challenge/workspace').exists()
    assert (tmp_path / 'calibration/baseline/execution/compile').exists()
    assert (tmp_path / 'calibration/challenge/execution/compile').exists()
    assert not (baseline / 'baseline_result.json').exists()
    assert not (challenge / 'challenge_result.json').exists()
