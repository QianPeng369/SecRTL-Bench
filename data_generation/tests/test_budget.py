import json
import pytest
from rtlbench.workflow.retry import Budget


def test_separate_clients_do_not_reset_counts(tmp_path):
    path = tmp_path / 'budget.json'
    first = Budget(path, max_attempts=3, total=2)
    second = Budget(path, max_attempts=3, total=2)
    first.consume('A1')
    second.consume('A2')
    with pytest.raises(RuntimeError, match='budget_exhausted'):
        first.consume('A1')
    assert json.loads(path.read_text()) == {'A1': 1, 'A2': 1}


@pytest.mark.parametrize('counts', [[], {'A1': -1}, {'A1': True}, {'A1': '1'}])
def test_invalid_persisted_budget_is_not_reset(tmp_path, counts):
    path = tmp_path / 'budget.json'
    path.write_text(json.dumps(counts))
    with pytest.raises(ValueError):
        Budget(path)
    assert json.loads(path.read_text()) == counts


def test_stage_limit_remains_after_resume(tmp_path):
    path = tmp_path / 'budget.json'
    Budget(path, max_attempts=1).consume('A3')
    with pytest.raises(RuntimeError):
        Budget(path, max_attempts=1).consume('A3')


def test_provider_refund_does_not_go_negative(tmp_path):
    path = tmp_path / 'budget.json'
    budget = Budget(path, max_attempts=2, total=2)
    budget.consume('A3')
    budget.refund('A3')
    assert not path.exists() or json.loads(path.read_text()) == {}
    budget.refund('A3')
    assert json.loads(path.read_text()) == {}
    budget.consume('A3')
    assert json.loads(path.read_text()) == {'A3': 1}
