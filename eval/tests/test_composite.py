"""Composite policy boundaries, evidence validity and failed/macro denominators."""
from copy import deepcopy
from types import SimpleNamespace

import pytest

from eval.core.common import write_json
from eval.evaluation.composite import composite_score
from eval.evaluation.summary import aggregate, summarize
from eval.evaluation.scoring import score


def scores(rank=1, f1=1, functional=True, security=True):
    return {
        'detection': {'expected_vulnerable': True, 'expected_cwe_ids': ['CWE-1'],
                      'predicted_cwe_ids': [f'CWE-{n}' for n in range(2, rank + 1)] + ['CWE-1']},
        'localization': {'valid': True, 'f1': f1},
        'repair': {'patch_applied': True, 'compile_success': True,
                   'functional_pass': functional, 'security_pass': security,
                   'verdict': 'accepted' if functional and security else 'rejected',
                   'evidence': {'report': {'coverage': {'passed': True}, 'result': {
                       'execution_status': 'completed',
                       'functional_result': 'passed' if functional else 'failed',
                       'property_result': 'no_violation_observed' if security else 'violated',
                       'trigger_reached': True, 'checks': 10, 'unknowns': 0}}}},
        'end_to_end_passed': functional and security}


def record(job_id, value=None, status='evaluated', ip='a', variant='v'):
    return {'job_id': job_id, 'task': 'end_to_end', 'level': 'E0', 'sample': job_id,
            'baseline_id': ip, 'variant_group': variant, 'status': status,
            'evaluated': status == 'evaluated', 'scores': value if value is not None else scores()}


@pytest.mark.parametrize('rank,line_f1,functional,security,expected', [
    (1, 1, True, True, 100),
    (1, 1, False, False, 23),
    (1, 0, True, True, 80),
    (2, 0.5, True, True, 75),
    (6, 0, True, True, 50),
    (6, 0, True, False, 15),
    (6, 0, False, True, 24),
    (6, 0, False, False, 0),
])
def test_composite_score_for_current_process_and_repair_outcomes(
        rank, line_f1, functional, security, expected):
    actual = composite_score(scores(rank, line_f1, functional, security))
    assert actual['score_100'] == pytest.approx(expected)
    assert 0 <= actual['score_100'] <= 100


@pytest.mark.parametrize('field,value', [('trigger_reached', False), ('checks', 0),
                                      ('unknowns', 1), ('execution_status', 'failed')])
def test_security_requires_valid_saved_measurement(field, value):
    saved = scores(functional=False)
    saved['repair']['evidence']['report']['result'][field] = value
    actual = composite_score(saved)
    assert actual['V_security'] == 0


def test_security_independent_of_functional_but_requires_coverage_and_compile():
    saved = scores(functional=False)
    assert composite_score(saved)['V_security'] == 1
    for mutate in ('coverage', 'compile'):
        invalid = deepcopy(saved)
        if mutate == 'coverage':
            invalid['repair']['evidence']['report']['coverage']['passed'] = False
        else:
            invalid['repair']['compile_success'] = False
        actual = composite_score(invalid)
        assert actual['F_functional'] == actual['V_security'] == 0


def test_unreached_stages_do_not_receive_process_or_repair_credit():
    actual = composite_score(scores(), {'localization': 'not_reached', 'repair': 'not_reached'})
    assert actual['L_line_f1'] == actual['F_functional'] == actual['V_security'] == 0
    assert actual['score_100'] == pytest.approx(13.8)


def test_failed_partial_scores_excluded_normal_zero_and_pending_distinguished():
    zero = {'detection': {}, 'repair': {}}
    records = [record('ok'), record('failed', status='failed'), record('wrong', zero)]
    result = aggregate(records)
    assert result['mean_score_100'] == pytest.approx(50)
    assert result['metric_denominator'] == 2 and result['excluded_failed'] == 1
    assert aggregate([record('failed', status='failed')])['mean_score_100'] is None
    records.append(record('pending', status='pending'))
    result = aggregate(records)
    assert result['mean_score_100'] is None and not result['composite_metrics_complete']


def test_summary_macro_partial_snapshot_and_source_records_unchanged(tmp_path):
    records = [record('1'), record('2', {'repair': {}}),
               record('3', status='failed', ip='b', variant='bad'),
               record('4', ip='c', variant='good')]
    jobs = [{k: r[k] for k in ('job_id', 'task', 'level', 'sample', 'baseline_id')} for r in records]
    write_json(tmp_path / 'run.json', {'status': 'completed', 'jobs': jobs})
    for r in records:
        write_json(tmp_path / 'jobs' / r['job_id'] / 'result.json', r)
    source = (tmp_path / 'jobs/1/result.json').read_bytes()
    group = summarize(tmp_path)['groups']['end_to_end/E0']
    assert group['mean_score_100'] == pytest.approx(200 / 3)
    assert group['unique_v_macro']['mean_score_100'] == pytest.approx(75)
    assert group['ip_macro']['mean_score_100'] == pytest.approx(75)
    assert group['unique_v_macro_groups'] == 2
    assert group['per_instance'][2]['scores']['composite'] is None
    assert group['per_instance'][0]['scores']['composite']['score_100'] == pytest.approx(100)
    assert (tmp_path / 'jobs/1/result.json').read_bytes() == source
    assert 'composite' not in records[0]['scores']
    # A new pending job with no files must not dilute the completed-only snapshot.
    jobs.append({**jobs[0], 'job_id': '5'})
    write_json(tmp_path / 'run.json', {'status': 'running', 'jobs': jobs})
    before = (tmp_path / 'summary.json').read_bytes()
    group = summarize(tmp_path, persist=False)['groups']['end_to_end/E0']
    assert group['mean_score_100'] is None
    assert group['completed_only']['metric_denominator'] == 3
    assert group['completed_only']['unique_v_macro']['mean_score_100'] == pytest.approx(75)
    assert (tmp_path / 'summary.json').read_bytes() == before


def test_live_scoring_emits_composite_without_extra_model_or_eda_calls(tmp_path, monkeypatch):
    saved = scores()
    sample = SimpleNamespace(path=tmp_path, build={}, truth={
        'detection': {'label': 'candidate_positive', 'cwe_ids': ['CWE-1']}})
    monkeypatch.setattr('eval.evaluation.scoring.localization_score', lambda *_: saved['localization'])
    calls = []
    def evaluate(*args, **kwargs):
        calls.append(args)
        return SimpleNamespace(model_dump=lambda: saved['repair'])
    result = score('end_to_end', sample, {
        'detection': {'has_vulnerability': True, 'cwe_ids': [f'CWE-{n}' for n in range(1, 6)]},
        'localization': [], 'repair_patch': 'existing patch'},
        {'evaluation': {'tools': str(tmp_path), 'timeout_seconds': 1}}, tmp_path,
        repair_evaluator=evaluate)
    assert len(calls) == 1
    assert result['end_to_end_passed'] is True
    assert result['composite']['score_100'] == pytest.approx(100)
