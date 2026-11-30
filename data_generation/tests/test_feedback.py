import pytest

from rtlbench.workflow.feedback import validate_decision


def decision(**overrides):
    value = {'failure_type': 'checker_error', 'responsible_agent': 'A3',
             'feedback': 'Inspect the clock sampling edge',
             'recommended_action': 'refine', 'required_evidence': ['simulation log']}
    value.update(overrides)
    return value


def test_allowed_route_is_validated():
    assert validate_decision('A4', decision(), remaining_calls=2).responsible_agent == 'A3'
    assert validate_decision('A4', decision(responsible_agent='A2'),
                             remaining_calls=2).responsible_agent == 'A2'
    assert validate_decision('A3', decision(responsible_agent='A2'),
                             remaining_calls=2).responsible_agent == 'A2'


@pytest.mark.parametrize('extra', ['budget', 'property_result', 'contract', 'package_revision'])
def test_arbiter_cannot_write_facts_or_budget(extra):
    with pytest.raises(ValueError):
        validate_decision('A4', decision(**{extra: 'override'}), remaining_calls=2)


def test_disallowed_route_is_rejected():
    with pytest.raises(ValueError, match='route_not_allowed'):
        validate_decision('A1', decision(), remaining_calls=2)


def test_refinement_requires_budget():
    with pytest.raises(ValueError, match='budget_exhausted'):
        validate_decision('A4', decision(), remaining_calls=0)


def test_frozen_checker_cannot_be_refined_in_place():
    with pytest.raises(ValueError, match='new_revision'):
        validate_decision('A4', decision(), remaining_calls=2, package_frozen=True)


def test_skip_is_allowed_without_remaining_budget():
    checked = validate_decision('A4', decision(recommended_action='skip'),
                                remaining_calls=0, package_frozen=True)
    assert checked.recommended_action == 'skip'
