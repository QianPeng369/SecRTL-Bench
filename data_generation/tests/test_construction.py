from pathlib import Path

import pytest

from rtlbench.agents.construction import apply_construction


CONTRACT = {
    'cwe_id': 'CWE-123', 'assets': ['asset_1'],
    'threat_model': 'Authorized local benchmark construction.',
    'environment_assumptions': ['The copied workspace is isolated.'],
    'normal_behavior': ['The original design remains functional.'],
    'trigger_conditions': ['The declared challenge is applied.'],
    'security_property': 'The protected asset remains protected.',
    'observations': ['The checker observes the declared output.'],
    'expected_asset_impact': 'The asset is exposed only under the challenge.',
    'evidence': [{'file': 'dut.sv', 'start_line': 1, 'end_line': 1}],
    'verification_scope': 'Local bounded test.',
}

BASE = {'dut.sv': 'module dut;\n  assign out = in;\nendmodule\n'}
PATCH = '''--- a/dut.sv
+++ b/dut.sv
@@ -1,3 +1,3 @@
 module dut;
-  assign out = in;
+  assign out = 1'b0;
 endmodule
'''


def test_construction_applies_only_allowed_change_in_copy(tmp_path):
    root = tmp_path / 'construction'
    result = apply_construction(root, CONTRACT, BASE, PATCH, allowed_files={'dut.sv'})
    assert result['contract_cwe'] == 'CWE-123'
    assert result['modified_files'] == ['dut.sv']
    assert (root / 'dut.sv').read_text().count("1'b0") == 1
    assert result['benchmark_admitted'] is False


def test_construction_rejects_unallowed_patch_path(tmp_path):
    patch = PATCH.replace('dut.sv', 'other.sv')
    with pytest.raises(ValueError, match='Unauthorized'):
        apply_construction(tmp_path / 'construction', CONTRACT, BASE, patch,
                           allowed_files={'dut.sv'})
    assert not (tmp_path / 'construction').exists()


def test_construction_rejects_new_file_patch(tmp_path):
    patch = '''--- /dev/null
+++ b/new.sv
@@ -0,0 +1,1 @@
+module new; endmodule
'''
    with pytest.raises(ValueError):
        apply_construction(tmp_path / 'construction', CONTRACT, BASE, patch,
                           allowed_files={'dut.sv'})


def test_construction_does_not_overwrite_workspace(tmp_path):
    root = tmp_path / 'construction'
    root.mkdir()
    with pytest.raises(FileExistsError):
        apply_construction(root, CONTRACT, BASE, PATCH, allowed_files={'dut.sv'})


def test_construction_applies_multiple_existing_files_atomically(tmp_path):
    base = {'a.sv': 'module a; endmodule\n', 'b.sv': 'module b; endmodule\n'}
    patch = (
        '--- a/a.sv\n+++ b/a.sv\n@@ -1 +1 @@\n'
        '-module a; endmodule\n+module a; wire x; endmodule\n'
        '--- a/b.sv\n+++ b/b.sv\n@@ -1 +1 @@\n'
        '-module b; endmodule\n+module b; wire y; endmodule\n')
    root = tmp_path / 'multi'
    result = apply_construction(root, CONTRACT, base, patch,
                                allowed_files={'a.sv', 'b.sv'})
    assert result['modified_files'] == ['a.sv', 'b.sv']
    assert 'wire x;' in (root / 'a.sv').read_text()
    assert 'wire y;' in (root / 'b.sv').read_text()
