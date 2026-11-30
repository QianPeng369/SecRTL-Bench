import pytest

from rtlbench.agents.arbiter import assess_failure


def proposal(action='refine'):
    return {'failure_type': 'compile_error', 'responsible_agent': 'A3',
            'feedback': 'Check declared port connections',
            'recommended_action': action, 'required_evidence': ['compile log']}


def client(action='refine', attempts=1):
    def call(*args, **kwargs):
        for _ in range(attempts):
            kwargs['consume_attempt']()
        return {'output': proposal(action), 'attempts': attempts, 'events': []}
    return call


def test_arbiter_proposal_is_validated_after_transport_budget():
    reservations = []
    result = assess_failure({}, 'A3', {'execution_status': 'tool_error'}, [],
                            remaining_calls=3, package_frozen=False,
                            consume_attempt=lambda: reservations.append(1), client=client())
    assert result['decision']['responsible_agent'] == 'A3'
    assert reservations == [1]


def test_last_budget_call_cannot_propose_refinement():
    with pytest.raises(ValueError, match='refinement_budget_exhausted'):
        assess_failure({}, 'A3', {}, [], remaining_calls=1, package_frozen=False,
                       consume_attempt=lambda: None, client=client())


def test_last_budget_call_can_propose_skip():
    result = assess_failure({}, 'A3', {}, [], remaining_calls=1, package_frozen=True,
                            consume_attempt=lambda: None, client=client('skip'))
    assert result['decision']['recommended_action'] == 'skip'


def test_frozen_package_cannot_be_revised_in_place():
    with pytest.raises(ValueError, match='new_revision'):
        assess_failure({}, 'A3', {}, [], remaining_calls=3, package_frozen=True,
                       consume_attempt=lambda: None, client=client())


def test_invalid_transport_accounting_is_rejected():
    with pytest.raises(ValueError, match='transport_accounting'):
        assess_failure({}, 'A3', {}, [], remaining_calls=1, package_frozen=False,
                       consume_attempt=lambda: None, client=client('skip', attempts=2))
