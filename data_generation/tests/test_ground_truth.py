import pytest

from rtlbench.ground_truth import GroundTruthError, build_ground_truth


def result(**kwargs):
    value = {
        'execution_status': 'completed',
        'property_result': 'no_violation_observed',
        'functional_result': 'passed',
        'evidence_level': 'simulation',
        'trigger_reached': True,
        'checks': 1,
        'unknowns': 0,
    }
    value.update(kwargs)
    return value


CONTRACT = {'cwe_id': 'CWE-123'}


def test_valid_cvr_chain_is_candidate_not_admission():
    # Valid C/V/R chain requires:
    # C: functional=passed, property=no_violation
    # V: functional=passed, property=violated (vulnerability must be discoverable)
    # R: functional=passed, property=no_violation (repair must restore safety)
    value = build_ground_truth(
        contract=CONTRACT,
        c_result=result(),
        v_result=result(property_result='violated'),
        r_result=result(),
        localization={'spans': []},
        repair={'functional_regression': False},
    )
    assert value['status'] == 'candidate'
    assert value['benchmark_admitted'] is False
    assert value['evidence_level'] == 'simulation'


def test_incomplete_chain_is_skipped():
    value = build_ground_truth(
        contract=CONTRACT,
        c_result=result(execution_status='timeout', property_result='not_run', functional_result='not_run'),
        v_result=result(property_result='violated'),
        r_result=result(), localization={}, repair={},
    )
    assert value['status'] == 'skipped'
    assert value['evidence_level'] == 'none'


def test_invalid_result_is_rejected():
    with pytest.raises(GroundTruthError):
        build_ground_truth(
            contract=CONTRACT, c_result={}, v_result=result(), r_result=result(),
            localization={}, repair={},
        )


def test_v_functional_failure_breaks_chain():
    """V with functional failure is not a valid candidate."""
    value = build_ground_truth(
        contract=CONTRACT,
        c_result=result(),
        v_result=result(property_result='violated', functional_result='failed'),
        r_result=result(),
        localization={'spans': []},
        repair={},
    )
    assert value['status'] == 'skipped'
    assert value['evidence_level'] == 'none'
