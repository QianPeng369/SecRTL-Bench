import json

import pytest

from rtlbench.verification.generator import generate_package
from rtlbench.verification.package import verify_package


CONTRACT = {
    'cwe_id': 'CWE-123',
    'assets': ['asset_1'],
    'threat_model': 'An attacker can issue ordinary interface requests.',
    'environment_assumptions': ['Clock and reset are driven by the harness.'],
    'normal_behavior': ['Valid requests complete with the expected response.'],
    'trigger_conditions': ['A request reaches the declared observation point.'],
    'security_property': 'The protected asset is not exposed without the declared condition.',
    'observations': ['The harness observes the response and completion signals.'],
    'expected_asset_impact': 'The asset becomes observable only when the property is violated.',
    'evidence': [{'file': 'rtl/dut.sv', 'start_line': 4, 'end_line': 8}],
    'verification_scope': 'Bounded simulation of the declared interface behavior.',
}

SPEC = {
    'top_module': 'dut',
    'normal_scope': ['reset', 'valid request'],
    'security_scope': ['response observation'],
    'checker_entry': 'checker.sv',
    'testbench_entry': 'testbench.sv',
    'sampling': ['posedge clk'],
    'timeout_seconds': 15,
}

CHECKER = '''module checker;\nendmodule\n'''
TESTBENCH = '''module testbench;\nendmodule\n'''


def test_generate_package_freezes_all_declared_inputs(tmp_path):
    root = tmp_path / 'package'
    package = generate_package(
        root,
        CONTRACT,
        SPEC,
        CHECKER,
        testbench=TESTBENCH,
        functional_tests='module functional_tests; endmodule\n',
        test_plan={'normal': ['reset'], 'security': ['response observation']},
    )

    assert package.frozen is True
    assert package.benchmark_admitted is False
    assert package.contract_cwe == 'CWE-123'
    assert package.files == [
        'contract.json', 'spec.json', 'test_plan.json', 'checker.sv',
        'testbench.sv', 'functional_tests.sv',
    ]
    assert verify_package(root, package.package_revision)['benchmark_admitted'] is False
    assert json.loads((root / 'contract.json').read_text())['cwe_id'] == 'CWE-123'


def test_generate_package_multiple_functional_files(tmp_path):
    spec = {**SPEC, 'functional_entries': ['functional_tests_1.sv', 'functional_tests_2.sv']}
    package = generate_package(
        tmp_path / 'package', CONTRACT, spec, CHECKER, testbench=TESTBENCH,
        functional_tests={'functional_tests_1.sv': 'module f1; endmodule\n',
                          'functional_tests_2.sv': 'module f2; endmodule\n'})
    assert package.files == [
        'contract.json', 'spec.json', 'test_plan.json', 'checker.sv',
        'testbench.sv', 'functional_tests_1.sv', 'functional_tests_2.sv',
    ]
    assert (tmp_path / 'package/functional_tests_2.sv').is_file()


def test_functional_entries_must_match_files(tmp_path):
    spec = {**SPEC, 'functional_entries': ['functional_tests_1.sv']}
    with pytest.raises(ValueError, match='functional_entries'):
        generate_package(tmp_path / 'package', CONTRACT, spec, CHECKER,
                         testbench=TESTBENCH,
                         functional_tests={'functional_tests_2.sv': 'module f2; endmodule\n'})


def test_package_requires_declared_testbench(tmp_path):
    spec = {**SPEC, 'testbench_entry': 'testbench.sv'}
    with pytest.raises(ValueError, match='testbench'):
        generate_package(tmp_path / 'package', CONTRACT, spec, CHECKER)


def test_package_rejects_non_local_entries(tmp_path):
    with pytest.raises(ValueError, match='Checker entry'):
        generate_package(
            tmp_path / 'package', CONTRACT,
            {**SPEC, 'checker_entry': 'other.sv'}, CHECKER,
        )


def test_package_rejects_invalid_top_module(tmp_path):
    with pytest.raises(ValueError):
        generate_package(
            tmp_path / 'package', CONTRACT,
            {**SPEC, 'top_module': 'not a module'}, CHECKER,
        )


def test_package_output_is_not_overwritten(tmp_path):
    root = tmp_path / 'package'
    generate_package(root, CONTRACT, {**SPEC, 'testbench_entry': None}, CHECKER)
    with pytest.raises(FileExistsError):
        generate_package(root, CONTRACT, {**SPEC, 'testbench_entry': None}, CHECKER)


def test_generator_does_not_accept_future_mutation_or_repair_context(tmp_path):
    with pytest.raises(TypeError):
        generate_package(
            tmp_path / 'package', CONTRACT,
            {**SPEC, 'testbench_entry': None}, CHECKER,
            injection_diff='hidden.diff', repair_answer='reference.patch',
        )


def test_invalid_inputs_do_not_leave_output_directory(tmp_path):
    root = tmp_path / 'package'
    with pytest.raises(ValueError):
        generate_package(root, CONTRACT, {**SPEC, 'top_module': 'bad name'}, CHECKER)
    assert not root.exists()


def test_generator_rejects_non_object_test_plan(tmp_path):
    with pytest.raises(TypeError, match='Test plan'):
        generate_package(
            tmp_path / 'package', CONTRACT,
            {**SPEC, 'testbench_entry': None}, CHECKER,
            test_plan=[],
        )
