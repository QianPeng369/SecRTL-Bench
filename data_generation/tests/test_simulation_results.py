import json
import pytest
from rtlbench.verification.simulation import parse_result


def record(**overrides):
    value = {'checks': 10, 'unknowns': 0, 'trigger_reached': True,
             'security_failures': 0, 'functional_failures': 0}
    value.update(overrides)
    return 'RTLBENCH_RESULT ' + json.dumps(value)


def test_zero_exit_without_checker_is_inconclusive():
    result = parse_result('simulation exited normally')
    assert result.property_result == 'inconclusive'


def test_unreached_trigger_is_not_security_pass():
    assert parse_result(record(trigger_reached=False)).property_result == 'inconclusive'


def test_unknowns_are_not_pass():
    result = parse_result(record(unknowns=1))
    assert result.property_result == 'inconclusive'
    assert result.functional_result == 'inconclusive'


def test_function_and_security_are_independent():
    result = parse_result(record(security_failures=1))
    assert result.property_result == 'violated'
    assert result.functional_result == 'passed'
    assert result.evidence_level == 'simulation'


def test_timeout_cannot_reuse_result_record():
    result = parse_result(record(), execution_status='timeout')
    assert result.property_result == 'not_run'
    assert result.functional_result == 'not_run'


@pytest.mark.parametrize('payload', [
    'null', '[]', '1', '"text"', '{}', '{invalid',
    '{"checks":1,"checks":2,"unknowns":0,"trigger_reached":true,"security_failures":0,"functional_failures":0}',
])
def test_malformed_records_are_inconclusive(payload):
    result = parse_result('RTLBENCH_RESULT ' + payload)
    assert result.property_result == 'inconclusive'
    assert result.functional_result == 'inconclusive'


@pytest.mark.parametrize('overrides', [
    {'checks': True}, {'checks': -1}, {'checks': 1.5},
    {'unknowns': False}, {'unknowns': -1}, {'trigger_reached': 1},
    {'security_failures': 11}, {'functional_failures': 11},
    {'security_failures': -1}, {'extra': 0},
])
def test_invalid_fields_are_inconclusive(overrides):
    result = parse_result(record(**overrides))
    assert result.property_result == 'inconclusive'
    assert result.functional_result == 'inconclusive'


def test_multiple_records_are_not_selected_arbitrarily():
    result = parse_result(record() + '\n' + record(security_failures=1))
    assert result.property_result == 'inconclusive'
