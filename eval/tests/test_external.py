"""External JSON is graded independently of model calls and claimed results."""
import copy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from eval.core.cli import main
from eval.core.common import LEVELS, read_json, write_json
from eval.core.external import evaluate_external
from eval.core.lifecycle import directory_lock, RunLockedError
from eval.core.runner import evaluate_saved
from eval.tests.helpers import capsule, DETECTION, REPAIR
from eval.tests.test_evidence import make_evidence, assert_retained_and_cleaned


LOCATION = {'localization': [{'file': 'rtl/dut.v', 'source_excerpt': 'assign y = x;'}]}


def accepted(*args, evidence_dir, **kwargs):
    make_evidence(evidence_dir)
    report = {'result': {'execution_status': 'completed', 'functional_result': 'passed',
                        'property_result': 'no_violation_observed', 'trigger_reached': True,
                        'checks': 1, 'unknowns': 0}, 'coverage': {'passed': True}}
    return SimpleNamespace(model_dump=lambda: {
        'verdict': 'accepted', 'patch_applied': True, 'compile_success': True,
        'functional_pass': True, 'security_pass': True, 'evidence': {'report': report}})


@pytest.fixture
def external_case(tmp_path, monkeypatch):
    sample, config = capsule(tmp_path, monkeypatch)
    def forbidden(*args, **kwargs):
        pytest.fail('External evaluation must never request an API key or invoke an LLM')
    monkeypatch.setattr('eval.support.llm.resolve_api_key', forbidden)
    monkeypatch.setattr('eval.support.llm.complete_json', forbidden)
    monkeypatch.setattr('eval.core.common.complete_json', forbidden)
    # Grading must not open the CWE catalog or construct generation prompts.
    config['knowledge']['path'] = '/missing/catalog.json'
    return sample, config, tmp_path / 'answers.json', tmp_path / 'external'


def entry(level, answer, sample='sample'):
    return {'sample': sample, 'level': level, 'submission': copy.deepcopy(answer)}


def job_files(output):
    return [output / j['output_dir'] for j in read_json(output / 'run.json')['jobs']]


def test_all_eight_levels_share_metrics_and_cleanup(external_case):
    sample, config, source, output = external_case
    answers = {'detection': DETECTION, 'localization': LOCATION, 'repair': REPAIR,
               'end_to_end': {**DETECTION, **LOCATION, **REPAIR}}
    write_json(source, {'method': 'other-agent', 'submissions': [
        entry(level, answers[task]) for task, levels in LEVELS.items() for level in levels]})
    path, summary = evaluate_external(source, config, output=output, repair_evaluator=accepted)
    assert path == output
    assert len(summary['groups']) == 8
    assert all(g['statuses'] == {'evaluated': 1} for g in summary['groups'].values())
    assert summary['groups']['detection/D0']['cwe_top1_accuracy'] == 1
    assert summary['groups']['localization/L2']['mean_f1'] == 1
    assert summary['groups']['repair/R0']['repair_success_rate'] == 1
    assert summary['groups']['end_to_end/E0']['mean_score_100'] == pytest.approx(100)
    assert summary['groups']['end_to_end/E1']['mean_score_100'] == pytest.approx(100)
    assert (output / 'index.csv').is_file()
    saved = read_json(output / 'run.json')
    assert saved['config']['llm'] == {'model': 'other-agent'}
    assert 'SECRET_API_KEY' not in json.dumps(saved)
    for directory in job_files(output):
        assert read_json(directory / 'submission.json') in answers.values()
        for evidence in directory.glob('evaluations/*/repair_execution'):
            assert (evidence / 'execution/compile/stdout.log').is_file()
            assert not (evidence / 'execution/compile/simulation.vvp').exists()
            assert not (evidence / 'workspace').exists()


@pytest.mark.parametrize('selector', ['sample', 'ip/branch', 'dataset/benchmarks/ip/branch'])
def test_sample_selectors_and_json_relative_paths(external_case, selector):
    sample, config, source, output = external_case
    write_json(source, entry('D0', DETECTION, selector))
    _, result = evaluate_external(source, config, output=output)
    assert result['groups']['detection/D0']['detection_rate'] == 1
    assert read_json(output / 'run.json')['jobs'][0]['sample'] == str(sample)


def test_raw_answer_cli_and_saved_directory_dispatch(external_case, monkeypatch, capsys):
    sample, config, source, output = external_case
    write_json(source, DETECTION)
    monkeypatch.setattr('eval.core.cli.load_config', lambda *a, **kw: config)
    assert main(['evaluate', '--submission', str(source), '--sample', str(sample),
                 '--level', 'D1', '--method', 'external-method', '--output', str(output)]) == 0
    assert main(['evaluate', '--run-dir', str(output)]) == 0
    assert 'skipped (status=evaluated)' in capsys.readouterr().out
    assert read_json(output / 'summary.json')['groups']['detection/D1']['cwe_top5_accuracy'] == 1


def test_unified_diff_is_accepted_without_detection(external_case):
    sample, config, source, output = external_case
    patch = '--- a/rtl/dut.v\n+++ b/rtl/dut.v\n@@ -1,3 +1,3 @@\n module dut;\n-assign y = x;\n+assign y = x & enabled;\n endmodule\n'
    write_json(source, entry('R0', {'repair_patch': patch}))
    received = []
    def verify(*args, **kwargs):
        received.append(args[1])
        return accepted(*args, **kwargs)
    evaluate_external(source, config, output=output, repair_evaluator=verify)
    assert received == [patch]
    assert read_json(output / 'summary.json')['groups']['repair/R0']['repair_success_rate'] == 1


def test_resume_force_and_retry_failed_do_not_repeat_finished_work(external_case):
    sample, config, source, output = external_case
    write_json(source, {'submissions': [entry('R0', REPAIR), entry('E0', {**DETECTION, **LOCATION, **REPAIR})]})
    attempts = []
    def verify(*args, **kwargs):
        attempts.append(kwargs['evidence_dir'])
        if len(attempts) == 1:
            raise RuntimeError('temporary evaluator failure')
        return accepted(*args, **kwargs)
    _, result = evaluate_external(source, config, output=output, repair_evaluator=verify)
    assert result['groups']['repair/R0']['statuses'] == {'failed': 1}
    assert len(attempts) == 2
    evaluate_external(source, config, output=output, repair_evaluator=verify)
    assert len(attempts) == 2
    result = evaluate_saved(output, retry_failed=True, repair_evaluator=verify)
    assert len(attempts) == 3
    assert result['groups']['repair/R0']['statuses'] == {'evaluated': 1}
    evaluate_external(source, config, output=output, force=True, repair_evaluator=verify)
    assert len(attempts) == 5 and len(set(attempts)) == 5


@pytest.mark.parametrize('hard', [False, True])
def test_interrupted_evaluation_restarts_from_saved_answer(external_case, hard):
    sample, config, source, output = external_case
    write_json(source, entry('R0', REPAIR))
    artifacts = []
    def interrupted(*args, evidence_dir, **kwargs):
        artifacts.append(make_evidence(evidence_dir))
        raise KeyboardInterrupt()
    with pytest.raises(KeyboardInterrupt):
        evaluate_external(source, config, output=output, repair_evaluator=interrupted)
    folder = job_files(output)[0]
    answer_bytes = (folder / 'submission.json').read_bytes()
    assert read_json(folder / 'result.json')['status'] == 'interrupted'
    assert read_json(output / 'run.json')['status'] == 'interrupted'
    assert_retained_and_cleaned(*artifacts[0])
    if hard:
        write_json(folder / 'result.json', {**read_json(folder / 'result.json'), 'status': 'running'})
    result = evaluate_saved(output, repair_evaluator=accepted)
    assert result['groups']['repair/R0']['repair_success_rate'] == 1
    assert (folder / 'submission.json').read_bytes() == answer_bytes
    assert len(list(folder.glob('evaluations/*'))) == 2


@pytest.mark.parametrize('change', ['answer', 'sample', 'saved_answer', 'tools'])
def test_changed_inputs_are_rejected_without_rewriting_scores(external_case, change):
    sample, config, source, output = external_case
    write_json(source, entry('D0', DETECTION))
    evaluate_external(source, config, output=output)
    folder = job_files(output)[0]
    result_bytes = (folder / 'result.json').read_bytes()
    if change == 'answer':
        write_json(source, entry('D0', {'detection': {'has_vulnerability': False, 'cwe_ids': []}}))
    elif change == 'sample':
        (sample / 'rtl/dut.v').write_text('module changed; endmodule\n')
    elif change == 'saved_answer':
        write_json(folder / 'submission.json', {})
    else:
        config['evaluation']['tools'] = '/changed/tools'
    with pytest.raises(ValueError, match='changed'):
        evaluate_external(source, config, output=output)
    assert (folder / 'result.json').read_bytes() == result_bytes


@pytest.mark.parametrize('bad', [
    {'submissions': []},
    {'submissions': [entry('D0', DETECTION), entry('D0', DETECTION)]},
    entry('D2', DETECTION),
    {**entry('D0', DETECTION), 'task': 'repair'},
    entry('D0', DETECTION, 'missing-sample'),
    {'submissions': [entry('D0', DETECTION)], 'submissons': []},
])
def test_invalid_metadata_never_creates_an_output(external_case, bad):
    sample, config, source, output = external_case
    write_json(source, bad)
    with pytest.raises(ValueError):
        evaluate_external(source, config, output=output)
    assert not output.exists()


def test_bad_answer_is_isolated_and_wrong_answer_remains_in_denominator(external_case):
    sample, config, source, output = external_case
    write_json(source, {'submissions': [
        entry('D0', {'detection': {'has_vulnerability': True, 'cwe_ids': ['CWE-1431']}}),
        entry('D1', {'detection': {'has_vulnerability': False, 'cwe_ids': []}}),
        entry('L0', {'localization': [{'file': 'rtl/dut.v', 'source_excerpt': 'missing code'}]}),
        entry('R0', {'repair_patch': 'bad patch'}),
    ]})
    def rejected(*a, **kw):
        return SimpleNamespace(model_dump=lambda: {'verdict': 'rejected', 'compile_success': False})
    _, result = evaluate_external(source, config, output=output, repair_evaluator=rejected)
    assert result['groups']['detection/D0']['excluded_failed'] == 1
    assert result['groups']['detection/D1']['metric_denominator'] == 1
    assert result['groups']['detection/D1']['detection_rate'] == 0
    assert result['groups']['localization/L0']['metric_denominator'] == 1
    assert result['groups']['localization/L0']['mean_f1'] == 0
    assert result['groups']['repair/R0']['metric_denominator'] == 1
    assert result['groups']['repair/R0']['repair_success_rate'] == 0
    assert 'five' in read_json(job_files(output)[0] / 'result.json')['error_detail']


def test_negative_e2e_early_stop_has_zero_score_and_never_runs_eda(external_case):
    sample, config, source, output = external_case
    write_json(source, entry('E0', {'detection': {'has_vulnerability': False, 'cwe_ids': []}}))
    def forbidden(*a, **kw):
        pytest.fail('Early stop must not run EDA')
    _, result = evaluate_external(source, config, output=output, repair_evaluator=forbidden)
    group = result['groups']['end_to_end/E0']
    assert group['metric_denominator'] == 1
    assert group['mean_score_100'] == 0
    assert group['end_to_end_success_rate'] == 0
    record = read_json(job_files(output)[0] / 'result.json')
    assert record['stages'] == {'detection': 'completed', 'localization': 'not_reached', 'repair': 'not_reached'}


def test_output_cannot_overlap_dataset_or_an_unrelated_directory(external_case):
    sample, config, source, output = external_case
    write_json(source, entry('D0', DETECTION))
    for dest in (sample / 'output', sample, sample.parent):
        with pytest.raises(ValueError, match='separate'):
            evaluate_external(source, config, output=dest)
    output.mkdir()
    (output / 'keep').write_text('unrelated data')
    with pytest.raises(ValueError, match='empty or new'):
        evaluate_external(source, config, output=output)
    assert (output / 'keep').read_text() == 'unrelated data'


def test_external_evaluator_uses_existing_output_lock(external_case):
    sample, config, source, output = external_case
    write_json(source, entry('D0', DETECTION))
    evaluate_external(source, config, output=output)
    # Use a separate context to simulate another owner in this process.
    from contextvars import Context
    with directory_lock(output):
        with pytest.raises(RunLockedError):
            Context().run(evaluate_saved, output)


def test_cli_validates_external_options_and_failed_exit_status(external_case, monkeypatch):
    sample, config, source, output = external_case
    monkeypatch.setattr('eval.core.cli.load_config', lambda *a, **kw: config)
    write_json(source, entry('D0', {}))
    assert main(['evaluate', '--submission', str(source), '--output', str(output)]) == 2
    assert main(['evaluate', '--run-dir', str(output), '--timeout', '5']) == 2
    assert main(['evaluate', '--submission', str(source), '--timeout', '0']) == 2
    assert main(['evaluate', '--run-dir', str(output)]) == 2


def test_saved_snapshot_recovers_when_initialization_stops_before_job_files(external_case, monkeypatch):
    sample, config, source, output = external_case
    write_json(source, entry('R0', REPAIR))
    import eval.core.external as external
    original = external.evaluate_external_saved
    def stop(*a, **kw):
        raise KeyboardInterrupt()
    monkeypatch.setattr(external, 'evaluate_external_saved', stop)
    with pytest.raises(KeyboardInterrupt):
        evaluate_external(source, config, output=output)
    assert (output / 'run.json').is_file()
    assert not (output / 'jobs').exists()
    source.unlink()
    monkeypatch.setattr(external, 'evaluate_external_saved', original)
    result = evaluate_saved(output, repair_evaluator=accepted)
    assert result['groups']['repair/R0']['repair_success_rate'] == 1
    assert read_json(job_files(output)[0] / 'submission.json') == REPAIR


@pytest.mark.parametrize('change', ['contract', 'snapshot'])
def test_saved_directory_validates_immutable_inputs_even_when_completed(external_case, change):
    sample, config, source, output = external_case
    write_json(source, entry('D0', DETECTION))
    evaluate_external(source, config, output=output)
    score_bytes = (job_files(output)[0] / 'result.json').read_bytes()
    if change == 'contract':
        path = sample / 'contract.json'
        write_json(path, {**read_json(path), 'security_property': 'changed'})
    else:
        path = output / 'run.json'
        saved = read_json(path)
        next(iter(saved['external']['answers'].values()))['submission'] = {}
        write_json(path, saved)
    with pytest.raises(ValueError, match='changed'):
        evaluate_saved(output)
    assert (job_files(output)[0] / 'result.json').read_bytes() == score_bytes


@pytest.mark.parametrize('answer', [
    {**DETECTION, **LOCATION, **REPAIR, 'scores': {'repair_success_rate': 1}},
    {**DETECTION, **LOCATION, **REPAIR, 'repair_patch': 'ambiguous duplicate representation'},
    {'detection': {'has_vulnerability': False, 'cwe_ids': []}, **LOCATION, **REPAIR},
])
def test_forged_scores_ambiguous_repairs_and_invalid_early_stop_fail(external_case, answer):
    sample, config, source, output = external_case
    write_json(source, entry('E0', answer))
    def forbidden(*a, **kw):
        pytest.fail('Invalid external submissions must not invoke EDA')
    _, result = evaluate_external(source, config, output=output, repair_evaluator=forbidden)
    assert result['groups']['end_to_end/E0']['excluded_failed'] == 1


def test_default_output_and_configuration_do_not_require_generation_fields(external_case):
    sample, config, source, output = external_case
    minimal = {key: config[key] for key in ('dataset', 'output_root', 'evaluation')}
    write_json(source, {**entry('D0', DETECTION), 'method': 'external-method'})
    path, result = evaluate_external(source, minimal)
    assert path == Path(minimal['output_root']) / 'external/external-method'
    assert result['groups']['detection/D0']['detection_rate'] == 1
