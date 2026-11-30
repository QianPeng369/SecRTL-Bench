import json

import pytest

from rtlbench.dataset.exporter import export_public, write_ground_truth


def test_public_export_copies_only_rtl_and_rejects_private_material(tmp_path):
    rtl = tmp_path / 'rtl'
    rtl.mkdir()
    (rtl / 'dut.sv').write_text('module dut; endmodule\n')
    (rtl / 'notes.txt').write_text('private\n')
    output = tmp_path / 'export'
    export_public(
        tmp_path / 'case', output,
        {'task_id': 'sample_1', 'prompt': 'submit a result'},
        {'top_module': 'dut', 'compile_files': ['dut.sv']}, rtl,
    )
    assert (output / 'rtl/dut.sv').exists()
    assert not (output / 'rtl/notes.txt').exists()
    assert not (output / 'ground_truth.json').exists()
    assert 'private' not in (output / 'task.json').read_text()


def test_public_export_rejects_ground_truth_names(tmp_path):
    rtl = tmp_path / 'rtl'
    rtl.mkdir()
    with pytest.raises(ValueError, match='private'):
        export_public(tmp_path / 'case', tmp_path / 'export',
                      {'ground_truth.json': 'secret'}, {}, rtl)


def test_public_export_rejects_private_fields(tmp_path):
    rtl = tmp_path / 'rtl'
    rtl.mkdir()
    with pytest.raises(ValueError, match='private'):
        export_public(tmp_path / 'case', tmp_path / 'export',
                      {'cwe_id': 'CWE-123'}, {}, rtl)


def test_public_export_is_not_overwritten(tmp_path):
    rtl = tmp_path / 'rtl'
    rtl.mkdir()
    output = tmp_path / 'export'
    export_public(tmp_path / 'case', output, {}, {}, rtl)
    with pytest.raises(FileExistsError):
        export_public(tmp_path / 'case', output, {}, {}, rtl)


def test_ground_truth_is_written_once(tmp_path):
    path = write_ground_truth(tmp_path, {'status': 'candidate', 'evidence_level': 'simulation'})
    assert json.loads(path.read_text())['status'] == 'candidate'
    with pytest.raises(FileExistsError):
        write_ground_truth(tmp_path, {'status': 'other'})
