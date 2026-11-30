import pytest
from pydantic import ValidationError

from rtlbench.agents.runtime import VerificationDraft, checker_can_report_violation


def _ready_draft(checker: str) -> dict:
    return {
        'status': 'ready',
        'reason': 'test package',
        'checker_source': checker,
        'functional_source': 'module functional_test; endmodule\n',
        'testbench_source': 'module rtlbench_tb; endmodule\n',
        'sampling': ['posedge clk'],
        'functional_basis': [{
            'description': 'known answer',
            'evidence': [{'file': 'rtl/top.sv', 'start_line': 1, 'end_line': 1}],
        }],
    }


def test_constant_zero_checker_is_rejected():
    checker = (
        'module check(output logic security_fail, input logic clk);\n'
        '  always_comb begin\n'
        "    security_fail = 1'b0;\n"
        '  end\n'
        'endmodule\n')
    assert checker_can_report_violation(checker) is False
    with pytest.raises(ValidationError, match='checker_security_fail_never_asserts'):
        VerificationDraft.model_validate(_ready_draft(checker))


def test_conditional_checker_is_accepted():
    checker = (
        'module check(output logic security_fail, input logic full, input logic wr);\n'
        '  always_comb begin\n'
        "    security_fail = 1'b0;\n"
        '    if (wr && full) security_fail = 1\'b1;\n'
        '  end\n'
        'endmodule\n')
    assert checker_can_report_violation(checker) is True
    assert VerificationDraft.model_validate(_ready_draft(checker)).status == 'ready'


def test_submodule_checker_driver_is_accepted():
    checker = (
        'module check(output logic security_fail, input logic a, input logic b);\n'
        '  property_core core(.violation(security_fail), .a(a), .b(b));\n'
        'endmodule\n')
    assert checker_can_report_violation(checker) is True


def test_reporter_wire_expression_is_accepted():
    checker = (
        'module check(output logic mismatch, input logic a, input logic b);\n'
        '  assign mismatch = a != b;\n'
        'endmodule\n')
    testbench = (
        'module tb;\n'
        '  wire security_fail = checker_mismatch || security_bad_seen;\n'
        '  rtlbench_reporter report_inst(.security_fail(security_fail));\n'
        'endmodule\n')
    assert checker_can_report_violation(checker, testbench) is True


def test_renamed_checker_output_is_accepted():
    checker = (
        'module check(output logic mismatch, input logic a, input logic b);\n'
        '  assign mismatch = a != b;\n'
        'endmodule\n')
    testbench = (
        'module tb;\n'
        '  wire checker_mismatch;\n'
        '  check check_inst(.mismatch(checker_mismatch), .a(a), .b(b));\n'
        '  rtlbench_reporter report_inst(.security_fail(checker_mismatch));\n'
        'endmodule\n')
    assert checker_can_report_violation(checker, testbench) is True
