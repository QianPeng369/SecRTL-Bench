"""Metric eligibility is independent of job counts and incurred API costs."""
import pytest

from eval.core.common import write_json
from eval.evaluation.summary import _is_metric, aggregate, summarize


def outcome(status='evaluated', success=True, **extra):
    return {'task': 'end_to_end', 'status': status, 'evaluated': True,
            'scores': {'detection': {'detected': success, 'cwe_top1_match': success,
                                     'cwe_top3_match': success, 'cwe_top5_match': success},
                       'localization': {'valid': success, 'precision': float(success),
                                        'recall': float(success), 'f1': float(success),
                                        'hit': success, 'file_hit': success},
                       'repair': {'verdict': 'accepted' if success else 'rejected',
                                  'compile_success': success, 'functional_pass': success},
                       'end_to_end_passed': success}, **extra}


def test_failed_partial_scores_are_excluded_but_normal_wrong_answers_count():
    failed = outcome('failed', cost={'usage': {'prompt_tokens': 10}, 'llm_seconds': 5})
    accepted = outcome(cost={'usage': {'prompt_tokens': 20}, 'llm_seconds': 3})
    rejected = outcome(success=False)
    result = aggregate([failed, accepted, rejected])
    assert result['planned'] == 3
    assert result['metric_denominator'] == 2 and result['excluded_failed'] == 1
    for metric in ('detection_rate', 'cwe_top1_accuracy', 'valid_localization_rate',
                   'mean_f1', 'hit_rate', 'repair_success_rate', 'compile_rate',
                   'functional_pass_rate', 'end_to_end_success_rate'):
        assert result[metric] == 0.5
    assert result['token_usage'] == {'prompt_tokens': 30}
    assert result['llm_seconds'] == 8


def test_all_failed_metrics_are_null_with_zero_denominator():
    result = aggregate([outcome('failed')])
    assert result['metric_denominator'] == 0
    assert result['excluded_failed'] == result['planned'] == 1
    assert result['metrics_complete'] is True
    assert result['localization_metrics_complete'] is False
    for metric in result:
        if _is_metric(metric):
            assert result[metric] is None


def test_pending_jobs_still_prevent_reporting_complete_metrics():
    pending = outcome('pending', evaluated=False)
    result = aggregate([outcome('failed'), outcome(), pending])
    assert result['metric_denominator'] == 2
    assert result['metrics_complete'] is False
    assert result['end_to_end_success_rate'] is None


@pytest.mark.parametrize('all_failed', [False, True])
def test_macro_excludes_failed_members_and_groups_without_eligible_members(tmp_path, all_failed):
    specs = [('ip_a', 'v_a', 'failed', True),
             ('ip_a', 'v_a', 'evaluated', True),
             ('ip_a', 'v_a', 'evaluated', False),
             ('ip_b', 'v_b', 'failed', True),
             ('ip_c', 'v_c', 'evaluated', True)]
    jobs = []
    for index, (ip, variant, status, success) in enumerate(specs):
        job = {'job_id': str(index), 'task': 'end_to_end', 'level': 'E0',
               'sample': str(index), 'baseline_id': ip}
        jobs.append(job)
        write_json(tmp_path / 'jobs' / str(index) / 'result.json', {
            **outcome('failed' if all_failed else status, success),
            **job, 'variant_group': variant})
    write_json(tmp_path / 'run.json', {'status': 'completed', 'jobs': jobs})
    group = summarize(tmp_path)['groups']['end_to_end/E0']
    assert group['planned'] == len(group['per_instance']) == 5
    assert group['unique_ips'] == group['unique_v_configurations'] == 3
    assert group['metric_denominator'] == (0 if all_failed else 3)
    assert group['excluded_failed'] == (5 if all_failed else 2)
    assert group['ip_macro_groups'] == group['unique_v_macro_groups'] == (0 if all_failed else 2)
    assert group['end_to_end_success_rate'] == (None if all_failed else pytest.approx(2 / 3))
    for name in ('ip_macro', 'unique_v_macro'):
        assert group[name]['end_to_end_success_rate'] == (None if all_failed else 0.75)
