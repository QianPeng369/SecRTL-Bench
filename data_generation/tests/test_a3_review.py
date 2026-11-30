import hashlib
import json
from pathlib import Path

import pytest

from rtlbench.verification.generator import generate_package
from rtlbench.verification.review import review_a3_package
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
        'module checker_module;\n  // checker observes dut.secret\nendmodule\n',
        testbench='module testbench; endmodule\n',
        test_plan={'normal': ['reset'], 'security': ['output'], 'simulation_top': 'dut'},
    )


def write_dut(root, failures):
    root.mkdir()
    (root / 'dut.sv').write_text(
        'module dut;\n  logic secret;\n  initial begin\n'
        f'$display("RTLBENCH_RESULT {{\\"checks\\":1,\\"unknowns\\":0,'
        f'\\"trigger_reached\\":true,\\"security_failures\\":{failures},'
        '\\"functional_failures\\":0}");\n'
        '$finish; end\nendmodule\n'
    )


def setup(tmp_path):
    package = make_package(tmp_path / 'package')
    baseline = tmp_path / 'baseline'
    challenge = tmp_path / 'challenge'
    write_dut(baseline, 0)
    write_dut(challenge, 1)
    report = run_package_calibration(
        tmp_path / 'package', baseline, challenge, BUILD, TOOLS,
        tmp_path / 'calibration', expected_revision=package.package_revision,
    )
    calibration_path = tmp_path / 'calibration/calibration.json'
    return package, baseline, challenge, calibration_path, report


def span(workspace, file):
    return {'workspace': workspace, 'file': file, 'start_line': 1, 'end_line': 1}


def evidence(package, report, *, overrides=None):
    data = {
        'package_revision': package.package_revision,
        'calibration_report_sha256': hashlib.sha256(
            json.dumps(report, indent=2).encode() + b'\n'
        ).hexdigest(),
        'reviewer_id': 'independent-reviewer-1',
        'independent_from_package_author': True,
        'dut_binding': {
            'top_module': 'dut', 'observed_signals': ['secret'],
            'evidence': [span('package', 'spec.json'), span('challenge', 'dut.sv')],
        },
        'checker_observations': [{
            'dut_signal': 'secret', 'checker_condition': 'secret is observed',
            'evidence': [span('package', 'checker.sv'), span('challenge', 'dut.sv')],
        }],
        'baseline_functional_checks': [{
            'description': 'Nominal operation completed without functional failures.',
            'evidence': [span('baseline', 'dut.sv')],
        }],
        'challenge': {
            'trigger_description': 'The challenge reaches the observation point.',
            'violation_description': 'The protected signal is exposed.',
            'trigger_reached': True, 'checks': 1, 'unknowns': 0,
            'trigger_evidence': [span('challenge', 'dut.sv')],
            'violation_evidence': [span('challenge', 'dut.sv')],
        },
        'attestation': 'I independently reviewed the cited sources and run evidence.',
    }
    data.update(overrides or {})
    return data


def test_independent_review_is_bound_to_frozen_inputs_and_calibration(tmp_path):
    package, baseline, challenge, calibration_path, report = setup(tmp_path)
    data = evidence(package, report)
    # Hash the exact on-disk report bytes, not a reserialized equivalent.
    data['calibration_report_sha256'] = hashlib.sha256(calibration_path.read_bytes()).hexdigest()
    output = tmp_path / 'case/a3/review.json'

    result = review_a3_package(
        tmp_path / 'package', calibration_path, baseline, challenge, BUILD, data, output,
        expected_revision=package.package_revision,
    )

    assert result['checker_review_status'] == 'reviewed_candidate'
    assert result['benchmark_admitted'] is False
    assert output.is_file()
    assert result['package_hashes'] == json.loads(
        (tmp_path / 'package/frozen.json').read_text()
    )['files']


def test_review_rejects_missing_or_nonindependent_evidence(tmp_path):
    package, baseline, challenge, calibration_path, report = setup(tmp_path)
    data = evidence(package, report)
    data['calibration_report_sha256'] = hashlib.sha256(calibration_path.read_bytes()).hexdigest()
    del data['checker_observations']
    with pytest.raises(ValueError):
        review_a3_package(tmp_path / 'package', calibration_path, baseline, challenge,
                          BUILD, data, tmp_path / 'review.json',
                          expected_revision=package.package_revision)

    data = evidence(package, report, overrides={'independent_from_package_author': False})
    data['calibration_report_sha256'] = hashlib.sha256(calibration_path.read_bytes()).hexdigest()
    with pytest.raises(ValueError, match='independent'):
        review_a3_package(tmp_path / 'package', calibration_path, baseline, challenge,
                          BUILD, data, tmp_path / 'review.json',
                          expected_revision=package.package_revision)


def test_review_rejects_vacuity_and_unbound_checker_signal(tmp_path):
    package, baseline, challenge, calibration_path, report = setup(tmp_path)
    data = evidence(package, report)
    data['calibration_report_sha256'] = hashlib.sha256(calibration_path.read_bytes()).hexdigest()
    data['challenge']['trigger_reached'] = False
    with pytest.raises(ValueError, match='trigger'):
        review_a3_package(tmp_path / 'package', calibration_path, baseline, challenge,
                          BUILD, data, tmp_path / 'review.json',
                          expected_revision=package.package_revision)

    data = evidence(package, report)
    data['calibration_report_sha256'] = hashlib.sha256(calibration_path.read_bytes()).hexdigest()
    data['checker_observations'][0]['dut_signal'] = 'unbound'
    with pytest.raises(ValueError, match='binding'):
        review_a3_package(tmp_path / 'package', calibration_path, baseline, challenge,
                          BUILD, data, tmp_path / 'review.json',
                          expected_revision=package.package_revision)


def test_review_rejects_stale_or_tampered_inputs(tmp_path):
    package, baseline, challenge, calibration_path, report = setup(tmp_path)
    data = evidence(package, report)
    data['calibration_report_sha256'] = hashlib.sha256(calibration_path.read_bytes()).hexdigest()
    (challenge / 'dut.sv').write_text((challenge / 'dut.sv').read_text() + '// changed\n')
    with pytest.raises(ValueError, match='challenge input hashes'):
        review_a3_package(tmp_path / 'package', calibration_path, baseline, challenge,
                          BUILD, data, tmp_path / 'review.json',
                          expected_revision=package.package_revision)

    with pytest.raises(ValueError, match='challenge input hashes'):
        review_a3_package(tmp_path / 'package', calibration_path, baseline, challenge,
                          BUILD, data, tmp_path / 'review.json',
                          expected_revision=package.package_revision)

    # Restore the exact challenge RTL from a fresh deterministic calibration.
    # A separate package/calibration pair checks frozen package tampering below.
    another = tmp_path / 'another'
    package2, baseline2, challenge2, calibration_path2, report2 = setup(another)
    data2 = evidence(package2, report2)
    data2['calibration_report_sha256'] = hashlib.sha256(calibration_path2.read_bytes()).hexdigest()
    (another / 'package/checker.sv').write_text('tampered\n')
    with pytest.raises(ValueError, match='stale'):
        review_a3_package(another / 'package', calibration_path2, baseline2, challenge2,
                          BUILD, data2, another / 'review.json',
                          expected_revision=package2.package_revision)


def test_review_refuses_overwrite_and_admission_field(tmp_path):
    package, baseline, challenge, calibration_path, report = setup(tmp_path)
    data = evidence(package, report)
    data['calibration_report_sha256'] = hashlib.sha256(calibration_path.read_bytes()).hexdigest()
    output = tmp_path / 'review.json'
    output.write_text('preserve\n')
    with pytest.raises(FileExistsError):
        review_a3_package(tmp_path / 'package', calibration_path, baseline, challenge,
                          BUILD, data, output, expected_revision=package.package_revision)
    assert output.read_text() == 'preserve\n'

    data = evidence(package, report, overrides={'benchmark_admitted': True})
    data['calibration_report_sha256'] = hashlib.sha256(calibration_path.read_bytes()).hexdigest()
    with pytest.raises(ValueError):
        review_a3_package(tmp_path / 'package', calibration_path, baseline, challenge,
                          BUILD, data, tmp_path / 'other.json',
                          expected_revision=package.package_revision)
