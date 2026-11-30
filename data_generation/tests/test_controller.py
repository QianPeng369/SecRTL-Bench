import json
import pytest
from rtlbench.workflow.controller import Controller


def test_case_state_and_budget_survive_resume(tmp_path):
    controller = Controller(tmp_path, max_attempts=2, max_total=3)
    assert controller.state()['status'] == 'queued'
    controller.record('A1', {'ok': True})
    resumed = Controller(tmp_path, max_attempts=2, max_total=3)
    assert resumed.resume()['status'] == 'running'
    resumed.finish('failed', failure_reason='tool_error')
    assert resumed.state()['status'] == 'failed'
    with pytest.raises(RuntimeError):
        resumed.record('A2', {'later': True})
    assert len((tmp_path / 'attempts.jsonl').read_text().splitlines()) == 1
    assert json.loads((tmp_path / 'budget.json').read_text()) == {'A1': 1}


def test_terminal_status_is_idempotent_but_not_rewritable(tmp_path):
    controller = Controller(tmp_path)
    controller.finish('skipped', stage='A2', failure_reason='missing_context')
    assert controller.finish('skipped')['status'] == 'skipped'
    with pytest.raises(RuntimeError):
        controller.finish('passed')


def test_unknown_stage_and_invalid_finish_are_rejected(tmp_path):
    controller = Controller(tmp_path)
    with pytest.raises(ValueError):
        controller.record('unknown_stage', {})
    with pytest.raises(ValueError):
        controller.finish('running')


def test_unsupported_construction_is_explicit_skip(tmp_path):
    state = Controller(tmp_path).unsupported_construction()
    assert state['status'] == 'skipped'
    assert state['failure_reason'] == 'unsupported_controlled_mutation'
