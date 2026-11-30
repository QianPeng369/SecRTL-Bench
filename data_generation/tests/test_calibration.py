import pytest
from rtlbench.verification.calibration import calibrate
from rtlbench.verification.simulation import parse_result
import json


def report(**overrides):
    fields = {'checks': 1, 'unknowns': 0, 'trigger_reached': True,
              'security_failures': 0, 'functional_failures': 0}
    fields.update(overrides)
    result = parse_result('RTLBENCH_RESULT ' + json.dumps(fields))
    return {'result': result.model_dump()}


def test_discriminating_execution_is_not_semantic_validation():
    result = calibrate(report(), report(security_failures=1))
    assert result['execution_calibrated'] is True
    assert result['checker_validated'] is False
    assert result['benchmark_admitted'] is False


@pytest.mark.parametrize('overrides,reason', [
    ({}, 'challenge_not_detected'),
    ({'trigger_reached': False}, 'challenge_trigger_not_reached'),
    ({'checks': 0}, 'challenge_has_no_checks'),
    ({'unknowns': 1}, 'challenge_contains_unknowns'),
])
def test_nondiscriminating_or_vacuous_challenge_fails(overrides, reason):
    result = calibrate(report(), report(**overrides))
    assert result['execution_calibrated'] is False
    assert reason in result['reasons']


def test_functionally_broken_baseline_fails():
    result = calibrate(report(functional_failures=1), report(security_failures=1))
    assert 'baseline_function_not_passed' in result['reasons']


def test_timeout_challenge_fails():
    result = calibrate(report(), {'result': parse_result('', 'timeout').model_dump()})
    assert 'challenge_not_completed' in result['reasons']
