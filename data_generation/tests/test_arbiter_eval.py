import json

import pytest

from rtlbench.workflow.arbiter_eval import (
    resume_arbiter_evaluation,
    run_arbiter_evaluation,
)
from rtlbench.workflow.controller import Controller

REVISION = 'a' * 64
DIAGNOSTIC = {'execution_status': 'tool_error', 'message': 'compile failed'}
HISTORY = [{'stage': 'A3', 'status': 'failed'}]


def proposal(action='refine'):
    return {
        'failure_type': 'compile_error',
        'responsible_agent': 'A3',
        'feedback': 'Inspect the compile diagnostic',
        'recommended_action': action,
        'required_evidence': ['compile output'],
    }


def client_for(action='refine', attempts=1):
    calls = []

    def client(config, messages, *, consume_attempt):
        calls.append(1)
        for _ in range(attempts):
            consume_attempt()
        return {
            'output': proposal(action),
            'attempts': attempts,
            'events': ([{'attempt': 1, 'status': 422, 'retry': True,
                         'delay_seconds': 8}] if attempts > 1 else []),
        }

    return client, calls


def evaluate(case_dir, client, **overrides):
    values = {
        'stage': 'A3',
        'diagnostic': DIAGNOSTIC,
        'history': HISTORY,
        'package_revision': REVISION,
        'package_frozen': False,
        'config': {},
        'max_refinements': 2,
        'max_transport_attempts': 3,
        'max_attempts': 4,
        'max_total': 10,
        'client': client,
    }
    values.update(overrides)
    return run_arbiter_evaluation(case_dir, **values)


def test_refine_is_hash_bound_durable_and_not_admitted(tmp_path):
    client, calls = client_for()
    result = evaluate(tmp_path, client)
    signature = result['request_signature']
    path = tmp_path / 'arbiter' / 'requests' / f'{signature}.json'
    saved = json.loads(path.read_text())
    assert result['status'] == 'decided'
    assert result['decision']['recommended_action'] == 'refine'
    assert result['diagnostic_sha256'] == saved['request']['diagnostic_sha256']
    assert result['history_sha256'] == saved['request']['history_sha256']
    assert saved['attempts'][0]['proposal_sha256']
    assert saved['attempts'][0]['transport_attempts'] == 1
    assert result['benchmark_admitted'] is False
    assert result['checker_validated'] is False
    assert json.loads((tmp_path / 'budget.json').read_text()) == {
        'A6_refine': 1, 'A6_transport': 1,
    }
    assert calls == [1]


def test_skip_and_stop_are_terminal_without_refinement_reservation(tmp_path):
    for action, expected_status in [('skip', 'skipped'), ('stop', 'stopped')]:
        case_dir = tmp_path / action
        client, _ = client_for(action)
        result = evaluate(case_dir, client, max_refinements=0)
        assert result['status'] == expected_status
        assert result['decision']['recommended_action'] == action
        assert 'A6_refine' not in json.loads((case_dir / 'budget.json').read_text())
        assert result['benchmark_admitted'] is False


def test_transport_retry_reserves_each_attempt_and_records_retry_event(tmp_path):
    client, _ = client_for(attempts=2)
    result = evaluate(tmp_path, client)
    attempt = result['attempts'][0]
    assert result['status'] == 'decided'
    assert attempt['transport_attempts'] == 2
    assert len(attempt['retry_events']) == 1
    assert json.loads((tmp_path / 'budget.json').read_text())['A6_transport'] == 2


def test_changed_context_or_package_revision_is_rejected_before_client(tmp_path):
    client, calls = client_for()
    evaluate(tmp_path, client, max_refinements=0)
    with pytest.raises(ValueError, match='No matching persisted'):
        resume_arbiter_evaluation(
            tmp_path, stage='A3', diagnostic={**DIAGNOSTIC, 'message': 'changed'},
            history=HISTORY, package_revision=REVISION, package_frozen=False,
            config={}, max_refinements=0, max_transport_attempts=3,
            max_attempts=4, max_total=10, client=client,
        )
    with pytest.raises(ValueError, match='No matching persisted'):
        resume_arbiter_evaluation(
            tmp_path, stage='A3', diagnostic=DIAGNOSTIC, history=HISTORY,
            package_revision='b' * 64, package_frozen=False, config={},
            max_refinements=0, max_transport_attempts=3,
            max_attempts=4, max_total=10, client=client,
        )
    assert calls == [1]


def test_terminal_replay_is_idempotent_and_does_not_call_client_again(tmp_path):
    client, calls = client_for('skip')
    original = evaluate(tmp_path, client, max_refinements=0)
    replay = evaluate(tmp_path, client, max_refinements=0)
    assert replay == original
    assert calls == [1]


def test_global_terminal_case_cannot_start_arbiter(tmp_path):
    controller = Controller(tmp_path)
    controller.finish('failed', failure_reason='prior_failure')
    client, calls = client_for()
    with pytest.raises(RuntimeError, match='terminal case'):
        evaluate(tmp_path, client)
    assert calls == []


def test_invalid_proposal_persists_sanitized_failure_and_never_admits(tmp_path):
    def invalid_client(config, messages, *, consume_attempt):
        consume_attempt()
        return {'output': {**proposal(), 'property_result': 'violated'},
                'attempts': 1, 'events': []}

    result = evaluate(tmp_path, invalid_client)
    assert result['status'] == 'failed'
    assert result['decision'] is None
    assert result['attempts'][0]['failure_reason'] == 'invalid_or_unavailable_arbiter_response'
    assert result['benchmark_admitted'] is False


def test_budget_configuration_cannot_be_overridden_from_llm_config(tmp_path):
    client, calls = client_for()
    with pytest.raises(ValueError, match='cannot override Arbiter budgets'):
        evaluate(tmp_path, client, config={'llm': {'max_refinements': 99}})
    assert calls == []
