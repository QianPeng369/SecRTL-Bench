import json
import pytest

from rtlbench.verification.package import freeze_package, verify_package


FILES = ['contract.json', 'spec.json', 'test_plan.json', 'checker.sv']


def package(root):
    for name in FILES:
        (root / name).write_text('module checker; endmodule' if name.endswith('.sv') else '{}')


def test_freeze_round_trip_is_not_admission(tmp_path):
    package(tmp_path)
    frozen = freeze_package(tmp_path, FILES)
    assert verify_package(tmp_path, frozen['revision']) == frozen
    assert frozen['benchmark_admitted'] is False
    with pytest.raises(FileExistsError):
        freeze_package(tmp_path, FILES)


@pytest.mark.parametrize('name', FILES)
def test_any_frozen_input_change_invalidates_evidence(tmp_path, name):
    package(tmp_path)
    frozen = freeze_package(tmp_path, FILES)
    (tmp_path / name).write_text('changed')
    with pytest.raises(ValueError, match='stale'):
        verify_package(tmp_path, frozen['revision'])


def test_manifest_rewrite_cannot_reuse_expected_revision(tmp_path):
    package(tmp_path)
    frozen = freeze_package(tmp_path, FILES)
    value = json.loads((tmp_path / 'frozen.json').read_text())
    value['files']['checker.sv'] = '0' * 64
    (tmp_path / 'frozen.json').write_text(json.dumps(value))
    with pytest.raises(ValueError, match='revision'):
        verify_package(tmp_path, frozen['revision'])


def test_package_escape_is_rejected(tmp_path):
    package(tmp_path)
    with pytest.raises(ValueError):
        freeze_package(tmp_path, FILES + ['../secret'])


def test_package_symlink_is_rejected(tmp_path):
    package(tmp_path)
    (tmp_path / 'alias.sv').symlink_to(tmp_path / 'checker.sv')
    with pytest.raises(ValueError):
        freeze_package(tmp_path, FILES + ['alias.sv'])


def test_duplicate_and_missing_inputs_are_rejected(tmp_path):
    package(tmp_path)
    with pytest.raises(ValueError):
        freeze_package(tmp_path, FILES + ['checker.sv'])
    with pytest.raises(ValueError):
        freeze_package(tmp_path, ['checker.sv'])
