import pytest

from rtlbench.agents.repair import repair_from_diagnostic


CONTRACT = {
    'cwe_id': 'CWE-123', 'assets': ['asset_1'],
    'threat_model': 'Authorized local benchmark repair.',
    'environment_assumptions': ['The copied workspace is isolated.'],
    'normal_behavior': ['Requests complete normally.'],
    'trigger_conditions': ['The declared challenge executes.'],
    'security_property': 'The protected asset remains protected.',
    'observations': ['The checker observes the output.'],
    'expected_asset_impact': 'No unauthorized disclosure.',
    'evidence': [{'file': 'dut.sv', 'start_line': 1, 'end_line': 1}],
    'verification_scope': 'Local bounded test.',
}
CURRENT = {'dut.sv': 'module dut;\n  assign out = 1\'b0;\nendmodule\n'}
PATCH = '''--- a/dut.sv
+++ b/dut.sv
@@ -1,3 +1,3 @@
 module dut;
-  assign out = 1'b0;
+  assign out = in;
 endmodule
'''


def test_repair_uses_only_normalized_diagnostic(tmp_path):
    result = repair_from_diagnostic(
        tmp_path / 'repair', CONTRACT, CURRENT,
        {'execution_status': 'completed', 'property_result': 'violated'}, PATCH,
        allowed_files={'dut.sv'},
    )
    assert result['modified_files'] == ['dut.sv']
    assert result['benchmark_admitted'] is False


def test_repair_rejects_hidden_context(tmp_path):
    with pytest.raises(ValueError, match='forbidden'):
        repair_from_diagnostic(
            tmp_path / 'repair', CONTRACT, CURRENT,
            {'ground_truth': {'target_line': 2}}, PATCH,
            allowed_files={'dut.sv'},
        )
    assert not (tmp_path / 'repair').exists()


def test_repair_rejects_injection_context(tmp_path):
    with pytest.raises(ValueError, match='forbidden'):
        repair_from_diagnostic(
            tmp_path / 'repair', CONTRACT, CURRENT,
            {'message': 'see injection.diff'}, PATCH,
            allowed_files={'dut.sv'},
        )
