"""Only supported task levels may enter generation, retry, or grading."""
from pathlib import Path

import pytest

from eval.core.common import LEVELS
from eval.core.data import Sample
from eval.core.runner import make_jobs, run
from eval.tests.helpers import FakeLLM, capsule


@pytest.mark.parametrize('selection', [None, ['all']])
def test_default_and_all_select_exactly_eight_supported_levels(selection):
    assert LEVELS == {
        'detection': ('D0', 'D1'), 'localization': ('L0', 'L1', 'L2'),
        'repair': ('R0',), 'end_to_end': ('E0', 'E1'),
    }
    jobs = make_jobs([Path('/example/dut/sample')], list(LEVELS), selection)
    assert [job['level'] for job in jobs] == ['D0', 'D1', 'L0', 'L1', 'L2', 'R0', 'E0', 'E1']


@pytest.mark.parametrize('task,level', [
    ('detection', 'D9'), ('localization', 'L9'),
    ('repair', 'R9'), ('end_to_end', 'E9'),
])
def test_invalid_level_is_rejected_before_generation(tmp_path, monkeypatch, task, level):
    path, config = capsule(tmp_path, monkeypatch)
    fake = FakeLLM()
    with pytest.raises(ValueError, match='Invalid levels'):
        run(config, [task], [level], output=tmp_path / 'invalid', client=fake)
    assert fake.requests == []
    assert not (tmp_path / 'invalid').exists()
    with pytest.raises(ValueError, match='Invalid task level'):
        Sample.load(path).context(level)
