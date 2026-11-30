"""Localization overlap metrics separate coverage from selection precision."""
from types import SimpleNamespace

import pytest

from eval.core.common import write_json
from eval.evaluation.scoring import localization_score, score
from eval.evaluation.summary import aggregate, summarize


@pytest.fixture
def sample(tmp_path):
    for name in ('dut.sv', 'other.sv'):
        (tmp_path / name).write_text(''.join(f'wire line_{n};\n' for n in range(1, 11)))
    return SimpleNamespace(
        path=tmp_path, build={'compile_files': ['dut.sv', 'other.sv']},
        sources=[{'file': name, 'content': (tmp_path / name).read_text()}
                 for name in ('dut.sv', 'other.sv')],
        truth={'localization': {
            'causal_status': 'unreviewed_change_spans',
            'causal_spans': [{'file': 'dut.sv', 'start_line': 4, 'end_line': 5}]}})


def location(start, end, file='dut.sv'):
    return {'file': file, 'start_line': start, 'end_line': end}


@pytest.mark.parametrize('spans,precision,recall,f1,hit,file_hit', [
    ([location(4, 5)], 1, 1, 1, True, True),
    ([location(4, 4)], 1, 0.5, 2 / 3, True, True),
    ([location(3, 6)], 0.5, 1, 2 / 3, True, True),
    ([location(1, 10)], 0.2, 1, 1 / 3, True, True),
    ([location(1, 2)], 0, 0, 0, False, True),
    ([location(4, 5, 'other.sv')], 0, 0, 0, False, False),
    ([], 0, 0, 0, False, False),
])
def test_line_coverage_and_precision_scores(
        sample, spans, precision, recall, f1, hit, file_hit):
    result = localization_score(sample, {'localization': spans})
    assert result['valid'] is True
    for key, expected in [('precision', precision), ('recall', recall), ('f1', f1)]:
        assert result[key] == pytest.approx(expected)
    assert result['hit'] is hit and result['file_hit'] is file_hit
    assert result['causal_status'] == 'unreviewed_change_spans'
    assert result['label_convention'] == 'injection_spans_as_correct_locations'


def test_duplicate_and_overlapping_spans_use_line_set_union(sample):
    result = localization_score(sample, {'localization': [
        location(3, 4), location(4, 5), location(4, 5)]})
    assert result['predicted_lines'] == 3
    assert result['matched_lines'] == result['expected_lines'] == 2
    assert result['precision'] == pytest.approx(2 / 3)
    assert result['recall'] == 1
    assert result['f1'] == pytest.approx(0.8)


def test_scoring_resolves_raw_excerpt_again_and_ignores_cached_spans(sample):
    output = {
        'localization': [location(1, 2)],
        'localization_raw': [{**location(1, 2),
                              'source_excerpt': 'wire line_4;\nwire line_5;'}],
        'localization_resolution': {'method': 'source_excerpt', 'all_resolved': False},
    }
    result = localization_score(sample, output)
    assert result['valid'] is True
    assert result['precision'] == result['recall'] == result['f1'] == 1


def test_unresolved_candidate_cannot_be_silently_discarded_for_better_metrics(sample):
    output = {
        'localization': [location(4, 5)],
        'localization_raw': [
            {'file': 'dut.sv', 'source_excerpt': 'wire line_4;\nwire line_5;'},
            {'file': 'dut.sv', 'source_excerpt': 'wire nonexistent;'},
        ],
        'localization_resolution': {'method': 'source_excerpt', 'all_resolved': True},
    }
    result = localization_score(sample, output)
    assert result['valid'] is False
    assert all(result[key] == 0 for key in ('precision', 'recall', 'f1'))
    assert result['hit'] is result['file_hit'] is False


@pytest.mark.parametrize('invalid_span', [location(1, 11), location(4, 5, 'missing.sv')])
def test_one_invalid_span_prevents_any_localization_credit(sample, invalid_span):
    result = localization_score(sample, {'localization': [location(4, 5), invalid_span]})
    assert result['valid'] is False
    assert all(result[key] == 0 for key in ('precision', 'recall', 'f1', 'matched_lines'))
    assert all(result[key] is False for key in ('hit', 'file_hit'))


def test_schema_invalid_localization_still_reports_scoring_error(sample, tmp_path):
    result = score('localization', sample, {'localization': [location(0, 4)]}, {}, tmp_path)
    assert 'localization' not in result
    assert result['errors'] == {'localization': 'invalid_or_missing_output'}


def test_missing_or_not_reached_localization_cannot_earn_valid_output_credit(sample, tmp_path):
    result = score('localization', sample, {}, {}, tmp_path)
    assert 'localization' not in result
    assert result['errors'] == {'localization': 'invalid_or_missing_output'}
    summary = aggregate([record(status='evaluated', scores=result.get('localization'))])
    assert summary['valid_localization_rate'] == summary['hit_rate'] == 0


def test_end_to_end_early_stop_placeholder_does_not_count_as_localization(sample, tmp_path):
    sample.truth['detection'] = {'label': 'candidate_positive', 'cwe_ids': ['CWE-1431']}
    output = {'detection': {'has_vulnerability': False, 'cwe_ids': []},
              'localization': [], 'repair_patch': ''}
    result = score('end_to_end', sample, output,
                   {'evaluation': {'tools': str(tmp_path), 'timeout_seconds': 1}}, tmp_path,
                   repair_evaluator=lambda *args, **kwargs: SimpleNamespace(model_dump=lambda: {
                       'verdict': 'rejected', 'compile_success': False, 'functional_pass': False}))
    assert 'localization' not in result
    assert result['errors']['localization'] == 'not_reached'
    assert result['end_to_end_passed'] is False


def record(scores=None, status='evaluated', **extra):
    return {'task': 'localization', 'status': status,
            'scores': {'localization': scores} if scores is not None else {}, **extra}


def test_summary_excludes_failed_jobs_from_metrics(sample):
    full = localization_score(sample, {'localization': [location(4, 5)]})
    wide = localization_score(sample, {'localization': [location(3, 6)]})
    result = aggregate([record(full), record(wide), record(status='failed')])
    assert result['planned'] == 3 and result['metric_denominator'] == 2
    assert result['excluded_failed'] == 1
    assert result['mean_precision'] == pytest.approx(0.75)
    assert result['mean_recall'] == 1
    assert result['mean_f1'] == pytest.approx(5 / 6)
    assert result['hit_rate'] == result['file_hit_rate'] == 1
    assert result['localization_metrics_complete'] is True


def test_incomplete_run_keeps_all_localization_metrics_null(sample):
    full = localization_score(sample, {'localization': [location(4, 5)]})
    result = aggregate([record(full), record(status='pending')])
    assert result['metrics_complete'] is False
    assert result['localization_metrics_complete'] is False
    for name in ('mean_precision', 'mean_recall', 'mean_f1',
                 'hit_rate', 'file_hit_rate', 'valid_localization_rate'):
        assert result[name] is None


def test_metrics_appear_in_ip_and_variant_macro_summaries(sample, tmp_path):
    directory = tmp_path / 'run'
    jobs = []
    for index, (baseline, start, end) in enumerate([
            ('ip_a', 4, 5), ('ip_a', 3, 6), ('ip_b', 1, 2)]):
        job = {'job_id': str(index), 'task': 'localization', 'level': 'L1',
               'baseline_id': baseline, 'sample': 'sample_' + str(index)}
        jobs.append(job)
        scores = localization_score(sample, {'localization': [location(start, end)]})
        write_json(directory / 'jobs' / str(index) / 'result.json',
                   record(scores, **{key: value for key, value in job.items() if key != 'task'}))
    write_json(directory / 'run.json', {'status': 'completed', 'jobs': jobs})
    result = summarize(directory)['groups']['localization/L1']
    assert result['mean_f1'] == pytest.approx(5 / 9)
    assert result['ip_macro']['mean_f1'] == pytest.approx(5 / 12)
    assert result['ip_macro']['hit_rate'] == pytest.approx(0.5)
    assert result['unique_v_macro']['mean_f1'] == pytest.approx(5 / 9)


def test_end_to_end_success_still_depends_on_repair_acceptance(sample, tmp_path):
    output = {'localization': [location(1, 2)], 'repair_patch': 'test patch'}
    result = score('end_to_end', sample, output,
                   {'evaluation': {'tools': str(tmp_path), 'timeout_seconds': 1}}, tmp_path,
                   repair_evaluator=lambda *args, **kwargs: SimpleNamespace(
                       model_dump=lambda: {'verdict': 'accepted'}))
    assert result['localization']['hit'] is False
    assert result['localization']['f1'] == 0
    assert result['end_to_end_passed'] is True
