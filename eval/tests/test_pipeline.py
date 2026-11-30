"""Direct LLM workflow tests use fake clients; no paid API requests."""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from eval.core.common import LEVELS, read_json, write_json
from eval.core.data import Sample, Catalog, discover
from eval.core.runner import run, evaluate_saved
from eval.evaluation.summary import aggregate
from eval.core.cli import main

from eval.tests.helpers import (
    ABSTRACT_REQUIREMENT, CWES, DETECTION, LOCATION, FakeLLM,
    assert_private_requirement_fields_absent, capsule, repair_ok,
)


def test_discover_accepts_delivery_root_and_benchmark_directory(tmp_path, monkeypatch):
    path, config = capsule(tmp_path, monkeypatch)
    assert discover(config['dataset']) == [path]
    assert discover(path.parents[1]) == [path]


@pytest.mark.parametrize('level', [level for levels in LEVELS.values() for level in levels])
def test_all_levels_have_only_allowed_inputs(tmp_path, monkeypatch, level):
    s, config = capsule(tmp_path, monkeypatch)
    sample = Sample.load(s)
    catalog = Catalog(config['knowledge']['path'], 5)
    ctx = sample.context(level, catalog)
    assert 'sources' in ctx and 'build' in ctx
    assert ('normal_function_specification' in ctx) == (
        level in {'D0', 'D1', 'L0', 'L1', 'L2', 'R0', 'E0', 'E1'})
    if 'normal_function_specification' in ctx:
        assert ctx['normal_function_specification'] == sample.assets['function']
    assert ('security_requirement' in ctx) == (level in {'L1', 'L2', 'R0'})
    if 'security_requirement' in ctx:
        assert ctx['security_requirement'] == ABSTRACT_REQUIREMENT
    assert_private_requirement_fields_absent(ctx)
    assert ('known_cwe' in ctx) == (level in {'L2', 'R0'})
    assert ('known_locations' in ctx) == (level in {'R0'})
    assert ('cwe_knowledge' in ctx) == (level in {'D1', 'E1'})
    assert 'retrieval' not in ctx
    if level in {'E0', 'E1'}:
        assert set(ctx) == ({'build', 'sources', 'normal_function_specification'}
                            | ({'cwe_knowledge'} if level == 'E1' else set()))
        assert 'SECRET_TARGET_REQUIREMENT' not in json.dumps(ctx)
    assert 'PRIVATE_MITIGATION' not in json.dumps(ctx)


@pytest.mark.parametrize('level,extra_fields', [
    ('L0', set()),
    ('L1', {'security_requirement'}),
    ('L2', {'security_requirement', 'known_cwe'}),
])
def test_localization_levels_send_function_then_requirement_then_target_cwe(
        tmp_path, monkeypatch, level, extra_fields):
    path, config = capsule(tmp_path, monkeypatch)
    fake = FakeLLM()
    dest = run(config, ['localization'], [level], output=tmp_path / level,
               mode='generate', client=fake)
    assert len(fake.requests) == 1
    stage, payload = fake.requests[0]
    assert stage == 'localization'
    assert 'a security issue is known to exist' in payload['instruction']
    project = payload['project']
    assert set(project) == {'build', 'sources', 'normal_function_specification'} | extra_fields
    assert project['normal_function_specification'] == 'NORMAL_FUNCTION'
    if level in {'L1', 'L2'}:
        assert project['security_requirement'] == ABSTRACT_REQUIREMENT
    if level == 'L2':
        sample = Sample.load(path)
        catalog = Catalog.from_config(config['knowledge'])
        assert project['known_cwe'] == catalog.definition(sample.contract['cwe_id'])
    assert_private_requirement_fields_absent(project)
    job = read_json(dest / 'run.json')['jobs'][0]
    directory = dest / job['output_dir']
    assert read_json(directory / 'context.json') == project
    saved_payload = json.loads(read_json(directory / 'initial_messages.json')[1]['content'])
    assert saved_payload == payload


def test_all_tasks_execute_and_evaluate_without_unrelated_scores(tmp_path, monkeypatch):
    _, config = capsule(tmp_path, monkeypatch)
    fake = FakeLLM()
    dest = run(config, list(LEVELS), output=tmp_path / 'run', client=fake, repair_evaluator=repair_ok)
    summary = read_json(dest / 'summary.json')
    assert len(summary['groups']) == 8
    assert summary['groups']['detection/D0']['detection_rate'] == 1
    assert summary['groups']['localization/L1']['mean_f1'] == 1
    assert summary['groups']['repair/R0']['repair_success_rate'] == 1
    assert summary['groups']['end_to_end/E0']['end_to_end_success_rate'] == 1
    assert summary['groups']['end_to_end/E1']['end_to_end_success_rate'] == 1
    records = [read_json(p) for p in (dest / 'jobs').glob('*/result.json')]
    for r in records:
        if r['task'] == 'detection':
            assert 'repair' not in r['scores'] and 'localization' not in r['scores']
        if r['task'] == 'localization':
            assert 'detection' not in r['scores'] and 'repair' not in r['scores']
    for _, payload in fake.requests:
        assert_private_requirement_fields_absent(payload)
    assert 'SECRET_API_KEY' not in (dest / 'run.json').read_text()
    n = len(fake.requests)
    run(config, list(LEVELS), output=dest, client=fake, repair_evaluator=repair_ok)
    assert len(fake.requests) == n


def test_e0_transmits_only_model_outputs_and_stops_on_no_finding(tmp_path, monkeypatch):
    _, config = capsule(tmp_path, monkeypatch)
    fake = FakeLLM()
    dest = run(config, ['end_to_end'], ['E0'], output=tmp_path / 'e0', client=fake, repair_evaluator=repair_ok)
    assert [stage for stage, _ in fake.requests] == ['detection', 'localization', 'repair']
    for stage, payload in fake.requests:
        assert 'security_requirement' not in payload['project']
        assert 'known_cwe' not in payload['project']
        assert 'known_locations' not in payload['project']
        assert 'SECRET_TARGET_REQUIREMENT' not in json.dumps(payload)
        assert ABSTRACT_REQUIREMENT not in json.dumps(payload)
        assert_private_requirement_fields_absent(payload)
        if stage != 'detection':
            assert payload['your_previous_outputs']['detection'] == DETECTION['detection']
            assert 'known to exist' not in payload['instruction']
    assert (dest / 'summary.json').is_file()

    fake = FakeLLM(no_finding=True)
    dest = run(config, ['end_to_end'], ['E0'], output=tmp_path / 'no', client=fake)
    assert len(fake.requests) == 1
    record = read_json(next((dest / 'jobs').glob('*/result.json')))
    assert record['stages']['localization'] == 'not_reached'
    assert record['scores']['end_to_end_passed'] is False
    assert read_json(dest / 'summary.json')['groups']['end_to_end/E0']['planned'] == 1


def test_generation_can_be_graded_later_without_api(tmp_path, monkeypatch):
    _, config = capsule(tmp_path, monkeypatch)
    fake = FakeLLM()
    dest = run(config, ['repair'], ['R0'], output=tmp_path / 'gen', mode='generate', client=fake)
    assert read_json(dest / 'summary.json')['groups']['repair/R0']['evaluation_completed'] == 0
    result = evaluate_saved(dest, repair_evaluator=repair_ok)
    assert result['groups']['repair/R0']['repair_success_rate'] == 1
    assert len(fake.requests) == 1


def test_prepare_never_calls_api_or_eda_and_can_resume(tmp_path, monkeypatch):
    _, config = capsule(tmp_path, monkeypatch)
    fake = FakeLLM()
    dest = run(config, ['detection'], ['D0'], output=tmp_path / 'prep', mode='prepare', client=fake)
    assert not fake.requests
    assert len(list((dest / 'jobs').glob('*/initial_messages.json'))) == 1
    run(config, ['detection'], ['D0'], output=dest, mode='run', client=fake)
    assert len(fake.requests) == 1


def test_failed_e0_keeps_detection_and_retries_only_failed_stage(tmp_path, monkeypatch):
    _, config = capsule(tmp_path, monkeypatch)
    fake = FakeLLM(bad_stage='localization')
    dest = run(config, ['end_to_end'], ['E0'], output=tmp_path / 'failed', client=fake)
    record = read_json(next((dest / 'jobs').glob('*/result.json')))
    assert record['status'] == 'failed'
    assert record['scores']['detection']['detected']
    assert not record['scores']['end_to_end_passed']
    assert 'SECRET_API_KEY' not in json.dumps(record)
    fake = FakeLLM()
    run(config, ['end_to_end'], ['E0'], output=dest, retry_failed=True,
        client=fake, repair_evaluator=repair_ok)
    assert [stage for stage, _ in fake.requests] == ['localization', 'repair']


def test_e0_resolves_quotes_before_repair_and_reuses_them_on_resume(tmp_path, monkeypatch):
    _, config = capsule(tmp_path, monkeypatch)
    dest = run(config, ['end_to_end'], ['E0'], output=tmp_path / 'failed_repair',
               client=FakeLLM(bad_stage='repair'))
    job = next((dest / 'jobs').iterdir())
    located = read_json(job / 'stages/localization/validated.json')
    # FakeLLM deliberately reports line 1 for source physically on line 2.
    assert located['localization'][0]['start_line'] == 2
    assert located['localization_raw'][0]['start_line'] == 1
    assert located['localization_resolution']['all_resolved']

    fake = FakeLLM()
    run(config, ['end_to_end'], ['E0'], output=dest, retry_failed=True,
        client=fake, repair_evaluator=repair_ok)
    assert [stage for stage, _ in fake.requests] == ['repair']
    history = fake.requests[0][1]['your_previous_outputs']
    assert history['localization'][0]['start_line'] == 2
    assert history['localization_raw'][0]['start_line'] == 1
    result = read_json(job / 'result.json')
    assert result['scores']['localization']['f1'] == 1
    assert result['scores']['end_to_end_passed']


def test_unmatched_excerpt_is_explicit_but_e0_can_still_repair(tmp_path, monkeypatch):
    _, config = capsule(tmp_path, monkeypatch)

    class UnmatchedLLM(FakeLLM):
        def __call__(self, config, messages):
            result = super().__call__(config, messages)
            if 'localization' in result['output']:
                result['output']['localization'][0].update(
                    source_excerpt='assign y = invented;', start_line=2, end_line=2)
            return result

    fake = UnmatchedLLM()
    dest = run(config, ['end_to_end'], ['E0'], output=tmp_path / 'unmatched',
               client=fake, repair_evaluator=repair_ok)
    history = fake.requests[-1][1]['your_previous_outputs']
    assert history['localization'] == []
    assert history['localization_raw'][0]['source_excerpt'] == 'assign y = invented;'
    assert history['localization_resolution']['items'][0]['status'] == 'not_found'
    result = read_json(next((dest / 'jobs').glob('*/result.json')))
    assert result['scores']['localization']['valid'] is False
    assert result['scores']['localization']['hit'] is False
    assert result['scores']['localization']['f1'] == 0
    assert result['scores']['end_to_end_passed']


def test_fresh_localization_requires_excerpt_but_not_estimated_numbers(tmp_path, monkeypatch):
    from pydantic import ValidationError
    from eval.core.models import parse_output
    with pytest.raises(ValidationError, match='source_excerpt'):
        parse_output('localization', LOCATION)
    with pytest.raises(ValidationError, match='source code'):
        parse_output('localization', {'localization': [
            {'file': 'rtl/dut.v', 'source_excerpt': ' \n\t'}]})
    parsed = parse_output('localization', {'localization': [
        {'file': 'rtl/dut.v', 'source_excerpt': 'assign y = x;'}]})
    assert 'start_line' not in parsed['localization'][0]
    # Bad numeric estimates must not invalidate a correct code excerpt.
    parsed = parse_output('localization', {'localization': [
        {'file': 'rtl/dut.v', 'source_excerpt': 'assign y = x;',
         'start_line': 20, 'end_line': 1}]})
    assert parsed['localization'][0]['start_line'] == 20


def test_context_limit_fails_without_truncation_or_api(tmp_path, monkeypatch):
    _, config = capsule(tmp_path, monkeypatch)
    config['evaluation']['max_context_chars'] = 10
    fake = FakeLLM()
    dest = run(config, ['detection'], ['D0'], output=tmp_path / 'small', client=fake)
    assert not fake.requests
    record = read_json(next((dest / 'jobs').glob('*/result.json')))
    assert record['error'] == 'context_limit_exceeded'
    summary = read_json(dest / 'summary.json')['groups']['detection/D0']
    assert summary['detection_rate'] is None
    assert summary['metric_denominator'] == 0 and summary['excluded_failed'] == 1


def test_resume_rejects_configuration_or_data_drift(tmp_path, monkeypatch):
    s, config = capsule(tmp_path, monkeypatch)
    dest = run(config, ['detection'], ['D0'], output=tmp_path / 'run', client=FakeLLM())
    changed = copy.deepcopy(config)
    changed['llm']['model'] = 'other'
    with pytest.raises(ValueError, match='configuration changed: llm.model'):
        run(changed, ['detection'], ['D0'], output=dest, client=FakeLLM())
    assets = read_json(s / 'assets.json')
    assets['function'] = 'changed function'
    write_json(s / 'assets.json', assets)
    with pytest.raises(ValueError, match='Sample changed'):
        run(config, ['detection'], ['D0'], output=dest, client=FakeLLM())


def test_failures_are_excluded_from_metric_denominators():
    records = [{'task': 'detection', 'status': 'failed', 'scores': {}},
               {'task': 'detection', 'status': 'evaluated',
                'scores': {'detection': {'detected': True, 'cwe_top1_match': True}}}]
    result = aggregate(records)
    assert result['planned'] == 2 and result['detection_rate'] == 1
    assert result['metric_denominator'] == result['excluded_failed'] == 1
    assert result['statuses'] == {'failed': 1, 'evaluated': 1}
    assert result['cwe_top1_accuracy'] == 1


def test_cli_defaults_and_dry_run_do_not_require_credentials(tmp_path, monkeypatch):
    _, config = capsule(tmp_path, monkeypatch)
    monkeypatch.delenv('RTLBENCH_API_KEY', raising=False)
    assert main(['run', '--task', 'detection', '--level', 'D0', '--dry-run',
                 '--dataset', config['dataset'], '--output', str(tmp_path / 'cli')]) == 0
    assert main(['run', '--task', 'repair', '--level', 'D0', '--dry-run',
                 '--dataset', config['dataset'], '--output', str(tmp_path / 'bad')]) == 2


def test_real_http_serialization_is_mocked_and_secrets_are_not_saved(tmp_path, monkeypatch):
    _, config = capsule(tmp_path, monkeypatch)
    requests = []
    config['llm'].update(temperature=0.2, max_completion_tokens=4000)

    class Response:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def read(self):
            return json.dumps({'choices': [{'message': {'content': json.dumps(DETECTION)}}],
                               'usage': {'prompt_tokens': 12, 'completion_tokens': 8}}).encode()
        def __iter__(self):
            yield ('data: ' + json.dumps({'choices': [{'delta': {'content': json.dumps(DETECTION)},
                'finish_reason': 'stop'}], 'usage': {'prompt_tokens': 12, 'completion_tokens': 8}}) + '\n\n').encode()
            yield b'data: [DONE]\n\n'

    def opener(request, **kwargs):
        requests.append(json.loads(request.data))
        assert request.get_header('Authorization') == 'Bearer SECRET_API_KEY'
        return Response()

    monkeypatch.setattr('urllib.request.urlopen', opener)
    dest = run(config, ['detection'], ['D0'], output=tmp_path / 'http')
    assert requests[0]['temperature'] == 0.2
    assert requests[0]['max_completion_tokens'] == 4000
    assert requests[0]['stream'] is True
    assert requests[0]['reasoning_effort'] == 'low'
    assert read_json(dest / 'summary.json')['groups']['detection/D0']['token_usage'] == {
        'prompt_tokens': 12, 'completion_tokens': 8}
    for p in dest.rglob('*'):
        if p.is_file():
            assert 'SECRET_API_KEY' not in p.read_text()


def test_failed_format_is_not_retried_and_is_excluded_from_denominator(tmp_path, monkeypatch):
    _, config = capsule(tmp_path, monkeypatch)
    seen = []
    def client(config, messages):
        seen.append(1)
        return {'output': {'detection': {'has_vulnerability': True, 'cwe_ids': CWES[:1]}},
                'usage': {'completion_tokens': 4}}
    dest = run(config, ['detection'], ['D0'], output=tmp_path / 'invalid', client=client)
    assert len(seen) == 1
    result = read_json(dest / 'summary.json')['groups']['detection/D0']
    assert result['planned'] == 1 and result['detection_rate'] is None
    assert result['metric_denominator'] == 0 and result['excluded_failed'] == 1
    assert result['statuses'] == {'failed': 1}
    assert result['token_usage']['completion_tokens'] == 4


def test_config_rejects_credentials_in_url_and_output_inside_dataset(tmp_path, monkeypatch):
    _, config = capsule(tmp_path, monkeypatch)
    config['llm']['base_url'] = 'https://user:secret@example.com/v1'
    with pytest.raises(ValueError, match='embedded credentials'):
        run(config, ['detection'], ['D0'], output=tmp_path / 'no', mode='prepare')
    config['llm']['base_url'] = 'https://example.com/v1'
    with pytest.raises(ValueError, match='separate'):
        run(config, ['detection'], ['D0'], output=Path(config['dataset']) / 'bad', mode='prepare')


def test_relative_full_sample_selector_is_supported(tmp_path, monkeypatch):
    from eval.core.runner import choose_samples
    s, config = capsule(tmp_path, monkeypatch)
    monkeypatch.chdir(tmp_path)
    relative = str(s.relative_to(tmp_path))
    assert choose_samples(config['dataset'], [relative]) == [s]


def test_summary_does_not_overweight_duplicate_v(tmp_path):
    from eval.evaluation.summary import summarize
    jobs = []
    for index, (variant, detected) in enumerate([('same', True), ('same', True), ('other', False)]):
        job = {'job_id': str(index), 'task': 'detection', 'level': 'D0',
               'sample': str(index), 'baseline_id': 'ip'}
        jobs.append(job)
        write_json(tmp_path / 'jobs' / str(index) / 'result.json', {
            **job, 'variant_group': variant, 'status': 'evaluated', 'evaluated': True,
            'scores': {'detection': {'detected': detected}}})
    write_json(tmp_path / 'run.json', {'jobs': jobs, 'status': 'completed'})
    result = summarize(tmp_path)['groups']['detection/D0']
    assert result['detection_rate'] == pytest.approx(2 / 3)
    assert result['unique_v_configurations'] == 2
    assert result['unique_v_macro']['detection_rate'] == 0.5


@pytest.mark.parametrize('task', ['detection', 'localization', 'repair', 'end_to_end'])
def test_task_scripts_run_from_another_directory(tmp_path, task):
    import subprocess
    import sys
    from eval.core.common import ROOT
    completed = subprocess.run(
        [sys.executable, str(ROOT / 'eval/tasks' / (task + '.py')), '--help'],
        cwd=tmp_path, capture_output=True, text=True, timeout=30)
    assert completed.returncode == 0, completed.stderr
    assert '--level' in completed.stdout and '--dry-run' in completed.stdout


@pytest.mark.parametrize('relative', ['eval/tasks/detection.py', 'eval/support/localization.py'])
def test_resume_signature_includes_nested_implementation_but_not_outputs(tmp_path, monkeypatch, relative):
    from eval.core import runner
    monkeypatch.setattr(runner, 'ROOT', tmp_path)
    nested = tmp_path / relative
    nested.parent.mkdir(parents=True)
    nested.write_text('original task')
    first = runner.code_signature()
    nested.write_text('updated task')
    second = runner.code_signature()
    assert first != second
    output = tmp_path / 'eval/outputs/generated.py'
    output.parent.mkdir(parents=True)
    output.write_text('generated output is not implementation')
    assert runner.code_signature() == second


def test_readable_outputs_and_index(tmp_path, monkeypatch):
    import csv
    from eval.core.artifacts import job_directory
    _, config = capsule(tmp_path, monkeypatch)
    dest = run(config, ['detection'], ['D0'], client=FakeLLM())
    assert dest.name == 'detection_D0__mock-model'
    manifest = read_json(dest / 'run.json')
    job = manifest['jobs'][0]
    folder = job_directory(dest, job)
    assert folder.name.startswith('ip__branch__detection_D0__')
    index = list(csv.DictReader((dest / 'index.csv').open(encoding='utf-8-sig')))
    assert index[0]['baseline_id'] == 'ip' and index[0]['status'] == 'evaluated'
    before = read_json(dest / 'summary.json')['groups']['detection/D0']['detection_rate']
    assert before == 1
    assert folder.is_dir()
    assert job['output_dir'] == str(folder.relative_to(dest))


def test_retry_saved_selects_failures_only_and_preserves_original(tmp_path, monkeypatch):
    from eval.core.runner import retry_saved
    _, config = capsule(tmp_path, monkeypatch)
    dest = run(config, ['detection', 'end_to_end'], output=tmp_path / 'original',
               client=FakeLLM(bad_stage='localization'))
    original = {str(p.relative_to(dest)): p.read_bytes() for p in dest.rglob('*') if p.is_file()}
    fake = FakeLLM()
    retried = retry_saved(dest, config, output=tmp_path / 'retried', client=fake,
                         repair_evaluator=repair_ok)
    assert [stage for stage, _ in fake.requests] == ['detection', 'localization', 'repair'] * 2
    assert list(read_json(retried / 'summary.json')['groups']) == ['end_to_end/E0', 'end_to_end/E1']
    assert read_json(retried / 'run.json')['provenance']['retry_from'] == str(dest)
    assert original == {str(p.relative_to(dest)): p.read_bytes() for p in dest.rglob('*') if p.is_file()}


def test_api_failure_details_survive_in_result_and_unknown_usage(tmp_path, monkeypatch):
    _, config = capsule(tmp_path, monkeypatch)
    config['llm']['max_transport_attempts'] = 2
    seen = []
    def opener(*args, **kwargs):
        seen.append(1)
        raise TimeoutError('SECRET_API_KEY')
    monkeypatch.setattr('urllib.request.urlopen', opener)
    monkeypatch.setattr('eval.support.llm._delay', lambda *args: 0)
    dest = run(config, ['detection'], ['D0'], output=tmp_path / 'failure')
    record = read_json(next((dest / 'jobs').glob('*/result.json')))
    assert len(seen) == 2 and record['error'] == 'api_error:transport_timeout'
    response = read_json(next((dest / 'jobs').glob('*/stages/detection/response.json')))
    assert response['transport_attempts'] == 2 and response['retryable']
    assert len(response['transport_events']) == 2
    assert record['cost']['usage_complete'] is False
    for path in dest.rglob('*'):
        if path.is_file():
            assert 'SECRET_API_KEY' not in path.read_text(encoding='utf-8-sig')


def test_retry_cli_uses_saved_model_and_selected_budget_without_real_api(tmp_path, monkeypatch):
    _, config = capsule(tmp_path, monkeypatch)
    source = run(config, ['detection'], ['D0'], output=tmp_path / 'source',
                 client=FakeLLM(bad_stage='detection'))
    defaults = copy.deepcopy(config)
    defaults['llm']['model'] = 'different-current-default'
    monkeypatch.setattr('eval.core.cli.load_config', lambda *args: copy.deepcopy(defaults))
    fake = FakeLLM()
    monkeypatch.setattr('eval.core.common.complete_json', fake)
    destination = tmp_path / 'retry'
    assert main(['retry', '--run-dir', str(source), '--output', str(destination),
                 '--max-transport-attempts', '2', '--api-timeout', '240',
                 '--request-deadline', '360']) == 0
    manifest = read_json(destination / 'run.json')
    assert manifest['config']['llm']['model'] == 'mock-model'
    assert manifest['config']['llm']['max_transport_attempts'] == 2
    assert manifest['config']['llm']['timeout_seconds'] == 240
    assert manifest['config']['llm']['request_deadline_seconds'] == 360
    assert len(fake.requests) == 1
    assert main(['retry', '--run-dir', str(source)]) == 0
    assert len(fake.requests) == 2
    assert read_json(source / 'summary.json')['groups']['detection/D0']['statuses'] == {'evaluated': 1}
    assert read_json(source / 'run.json')['retry_history'][0]['status'] == 'completed'
    assert not Path(config['output_root']).exists()


@pytest.mark.parametrize('task,level,metric', [
    ('detection', 'D1', 'detection_rate'),
    ('localization', 'L1', 'mean_f1'),
    ('repair', 'R0', 'repair_success_rate'),
    ('end_to_end', 'E0', 'end_to_end_success_rate'),
    ('end_to_end', 'E1', 'end_to_end_success_rate'),
])
def test_in_place_retry_updates_full_summary_and_keeps_successes(tmp_path, monkeypatch, task, level, metric):
    import csv
    import shutil
    from eval.core.runner import retry_saved
    from eval.core.artifacts import job_directory
    s, config = capsule(tmp_path, monkeypatch)
    other = s.parent.parent / 'other_ip' / 'branch'
    shutil.copytree(s, other)
    original = FakeLLM()
    count = 0
    def fail_first(config, messages):
        nonlocal count
        count += 1
        if count == 1:
            raise RuntimeError('simulated first-sample failure')
        return original(config, messages)
    dest = run(config, [task], [level], output=tmp_path / 'run', client=fail_first,
               repair_evaluator=repair_ok)
    manifest = read_json(dest / 'run.json')
    failed = job_directory(dest, manifest['jobs'][0])
    successful = job_directory(dest, manifest['jobs'][1])
    preserved = {str(p.relative_to(successful)): p.read_bytes()
                 for p in successful.rglob('*') if p.is_file()}
    previous_journal = (failed / 'llm_cost.jsonl').read_text()
    root_entries = set(tmp_path.iterdir())
    fake = FakeLLM()
    assert retry_saved(dest, config, client=fake, repair_evaluator=repair_ok) == dest
    assert set(tmp_path.iterdir()) == root_entries
    assert preserved == {str(p.relative_to(successful)): p.read_bytes()
                         for p in successful.rglob('*') if p.is_file()}
    assert (failed / 'llm_cost.jsonl').read_text().startswith(previous_journal)
    assert read_json(failed / 'result.json')['status'] == 'evaluated'
    assert 'error' not in read_json(failed / 'result.json')
    summary = read_json(dest / 'summary.json')['groups'][task + '/' + level]
    assert summary['planned'] == 2 and summary[metric] == 1
    assert summary['statuses'] == {'evaluated': 2}
    rows = list(csv.DictReader((dest / 'index.csv').open(encoding='utf-8-sig')))
    assert len(rows) == 2 and {row['status'] for row in rows} == {'evaluated'}
    assert len(fake.requests) == (3 if task == 'end_to_end' else 1)
    assert read_json(dest / 'run.json')['jobs'] == manifest['jobs']


def test_in_place_e0_retry_reuses_completed_stages(tmp_path, monkeypatch):
    from eval.core.runner import retry_saved
    _, config = capsule(tmp_path, monkeypatch)
    dest = run(config, ['end_to_end'], ['E0'], output=tmp_path / 'e0',
               client=FakeLLM(bad_stage='localization'))
    detection = next((dest / 'jobs').glob('*/stages/detection/validated.json'))
    saved = detection.read_bytes()
    fake = FakeLLM()
    retry_saved(dest, config, client=fake, repair_evaluator=repair_ok)
    assert [stage for stage, _ in fake.requests] == ['localization', 'repair']
    assert detection.read_bytes() == saved
    assert read_json(dest / 'summary.json')['groups']['end_to_end/E0']['end_to_end_success_rate'] == 1


def test_failed_in_place_retry_drops_stale_submission_and_accumulates_cost(tmp_path, monkeypatch):
    from eval.core.runner import retry_saved
    _, config = capsule(tmp_path, monkeypatch)
    fake = FakeLLM()
    def invalid(config, messages):
        result = fake(config, messages)
        result['output']['repair'] = 'extra field invalid for detection'
        return result
    dest = run(config, ['detection'], ['D0'], output=tmp_path / 'invalid', client=invalid)
    folder = next((dest / 'jobs').iterdir())
    write_json(folder / 'submission.json', DETECTION)
    retry_saved(dest, config, client=invalid)
    assert not (folder / 'submission.json').exists()
    summary = read_json(dest / 'summary.json')['groups']['detection/D0']
    assert summary['planned'] == 1 and summary['detection_rate'] is None
    assert summary['statuses'] == {'failed': 1}
    assert summary['token_usage']['prompt_tokens'] == 20
    retry_saved(dest, config, client=FakeLLM())
    summary = read_json(dest / 'summary.json')['groups']['detection/D0']
    assert summary['token_usage']['prompt_tokens'] == 30
    assert summary['detection_rate'] == summary['detection_output_valid_rate'] == 1
    assert len(read_json(dest / 'run.json')['retry_history']) == 2


def test_in_place_retry_checks_drift_before_writing(tmp_path, monkeypatch):
    from eval.core.runner import retry_saved
    s, config = capsule(tmp_path, monkeypatch)
    dest = run(config, ['detection'], ['D0'], output=tmp_path / 'drift',
               client=FakeLLM(bad_stage='detection'))
    original = {str(p.relative_to(dest)): p.read_bytes() for p in dest.rglob('*') if p.is_file()}
    changed = copy.deepcopy(config)
    changed['llm']['model'] = 'different-model'
    with pytest.raises(ValueError, match='configuration changed'):
        retry_saved(dest, changed, client=FakeLLM())
    (s / 'rtl/dut.v').write_text('changed RTL\n')
    with pytest.raises(ValueError, match='(?:Sample|Context) changed'):
        retry_saved(dest, config, client=FakeLLM())
    assert original == {str(p.relative_to(dest)): p.read_bytes() for p in dest.rglob('*') if p.is_file()}


def test_interrupted_in_place_retry_can_be_retried_again(tmp_path, monkeypatch):
    from eval.core.runner import retry_saved
    _, config = capsule(tmp_path, monkeypatch)
    dest = run(config, ['detection'], ['D0'], output=tmp_path / 'interrupted',
               client=FakeLLM(bad_stage='detection'))
    def interrupted(*args):
        raise KeyboardInterrupt()
    with pytest.raises(KeyboardInterrupt):
        retry_saved(dest, config, client=interrupted)
    assert read_json(dest / 'run.json')['status'] == 'interrupted'
    retry_saved(dest, config, client=FakeLLM())
    assert read_json(dest / 'run.json')['status'] == 'completed'
    assert read_json(dest / 'summary.json')['groups']['detection/D0']['detection_rate'] == 1


def test_in_place_retry_without_failures_is_a_noop(tmp_path, monkeypatch):
    from eval.core.runner import retry_saved
    _, config = capsule(tmp_path, monkeypatch)
    dest = run(config, ['detection'], ['D0'], output=tmp_path / 'complete', client=FakeLLM())
    fake = FakeLLM()
    assert retry_saved(dest, config, client=fake) == dest
    assert not fake.requests
    assert 'retry_history' not in read_json(dest / 'run.json')


@pytest.mark.parametrize('pending_record_exists', [False, True])
@pytest.mark.parametrize('has_failed_job', [False, True])
def test_retry_skips_never_started_jobs_without_bindings(
        tmp_path, monkeypatch, pending_record_exists, has_failed_job):
    from eval.core.runner import retry_saved
    _, config = capsule(tmp_path, monkeypatch)
    dest = run(config, ['detection'], ['D0'], output=tmp_path / 'partial',
               client=FakeLLM(bad_stage='detection' if has_failed_job else None))
    manifest = read_json(dest / 'run.json')
    original = dest / manifest['jobs'][0]['output_dir'] / 'result.json'
    original_bytes = original.read_bytes()
    pending = {**manifest['jobs'][0], 'job_id': 'never_started',
               'sample': str(tmp_path / 'not_yet_loaded_sample'),
               'output_dir': 'jobs/never_started'}
    manifest['jobs'].append(pending)
    write_json(dest / 'run.json', manifest)
    folder = dest / pending['output_dir']
    if pending_record_exists:
        write_json(folder / 'result.json', {**pending, 'status': 'pending',
                                          'evaluated': False, 'scores': {}})
    pending_bytes = (folder / 'result.json').read_bytes() if pending_record_exists else None
    fake = FakeLLM()
    assert retry_saved(dest, config, client=fake) == dest
    assert len(fake.requests) == int(has_failed_job)
    assert not (folder / 'binding.json').exists()
    if pending_record_exists:
        assert (folder / 'result.json').read_bytes() == pending_bytes
    else:
        assert not folder.exists()
    if not has_failed_job:
        assert original.read_bytes() == original_bytes
    summary = read_json(dest / 'summary.json')['groups']['detection/D0']
    assert summary['statuses'] == {'evaluated': 1, 'pending': 1}
    assert summary['metrics_complete'] is False
    assert summary['detection_rate'] is None


@pytest.mark.parametrize('failed', [False, True])
def test_retry_rejects_missing_binding_for_initialized_jobs(tmp_path, monkeypatch, failed):
    from eval.core.runner import retry_saved
    _, config = capsule(tmp_path, monkeypatch)
    dest = run(config, ['detection'], ['D0'], output=tmp_path / 'missing_binding',
               client=FakeLLM(bad_stage='detection' if failed else None))
    manifest = read_json(dest / 'run.json')
    folder = dest / manifest['jobs'][0]['output_dir']
    (folder / 'binding.json').unlink()
    before = {str(p.relative_to(dest)): p.read_bytes() for p in dest.rglob('*') if p.is_file()}
    fake = FakeLLM()
    with pytest.raises(ValueError, match='Missing binding.json for initialized job'):
        retry_saved(dest, config, client=fake)
    assert not fake.requests
    assert before == {str(p.relative_to(dest)): p.read_bytes() for p in dest.rglob('*') if p.is_file()}


@pytest.mark.parametrize('failure,error,stage', [
    ('http', 'api_error:provider_http_403', 'detection'),
    ('timeout', 'api_error:transport_timeout', 'detection'),
    ('schema', 'ValidationError', 'detection'),
    ('context', 'context_limit_exceeded', 'preparation'),
    ('evaluation', 'evaluation_error:RuntimeError', 'evaluation'),
])
def test_job_progress_reports_safe_failure_reason_and_diagnostic(
        tmp_path, monkeypatch, capsys, failure, error, stage):
    from eval.support.llm import LLMError
    _, config = capsule(tmp_path, monkeypatch)
    events = []
    fake = FakeLLM()

    def client(current, messages):
        # The start event must arrive before the model call returns.
        assert events[-1] == '[1/1] ip/branch detection/D0: running'
        if failure in {'http', 'timeout'}:
            raise LLMError('provider_http_403' if failure == 'http' else 'transport_timeout')
        if failure == 'schema':
            return {'output': {'detection': {'has_vulnerability': True, 'cwe_ids': []}}}
        return fake(current, messages)

    if failure == 'context':
        config['evaluation']['max_context_chars'] = 1
    if failure == 'evaluation':
        def broken_score(*args, **kwargs):
            raise RuntimeError('SECRET_EVALUATOR_MESSAGE')
        monkeypatch.setattr('eval.core.runner.score', broken_score)
    dest = run(config, ['detection'], ['D0'], output=tmp_path / 'run',
               client=client, progress=events.append)
    assert len(events) == 2
    assert f'failed (stage={stage}, error={error}, details=' in events[-1]
    diagnostic = events[-1].split('details=', 1)[1][:-1]
    assert (dest / diagnostic).is_file()
    record = read_json(next((dest / 'jobs').glob('*/result.json')))
    assert record['error'] == error and record['error_stage'] == stage
    output = capsys.readouterr().out
    assert events[-1] in output
    assert 'SECRET' not in output


def test_later_stage_context_limit_reports_the_attempted_stage(tmp_path, monkeypatch):
    from eval.core.prompts import messages
    sample, config = capsule(tmp_path, monkeypatch)
    initial = messages('detection', Sample.load(sample).context('E0'))
    config['evaluation']['max_context_chars'] = sum(len(m['content']) for m in initial)
    events = []
    dest = run(config, ['end_to_end'], ['E0'], output=tmp_path / 'run',
               mode='generate', client=FakeLLM(), progress=events.append)
    record = read_json(next((dest / 'jobs').glob('*/result.json')))
    assert record['error'] == 'context_limit_exceeded'
    assert record['error_stage'] == 'localization'
    assert 'stage=localization' in events[-1]


@pytest.mark.parametrize('retry', [False, True])
def test_progress_survives_resume_and_retry_dispatch(tmp_path, monkeypatch, retry):
    _, config = capsule(tmp_path, monkeypatch)
    fake = FakeLLM(bad_stage='detection' if retry else None)
    dest = run(config, ['detection'], ['D0'], output=tmp_path / 'run', client=fake)
    events = []
    run(config, ['detection'], ['D0'], output=dest, retry_failed=retry,
        client=FakeLLM(), progress=events.append)
    if retry:
        assert len(events) == 2
        assert events[0].endswith(': running') and events[-1].endswith(': evaluated')
    else:
        assert events == ['No unfinished tasks; no API requests made.']


def test_default_output_is_stable_and_completed_run_is_unchanged(tmp_path, monkeypatch):
    _, config = capsule(tmp_path, monkeypatch)
    first = FakeLLM()
    output = run(config, ['detection'], ['D0'], client=first)
    assert output == Path(config['output_root']) / 'detection_D0__mock-model'
    original = {p: p.read_bytes() for p in output.rglob('*') if p.is_file()}
    second = FakeLLM()
    assert run(config, ['detection'], ['D0'], client=second) == output
    assert second.requests == []
    assert all(p.read_bytes() == content for p, content in original.items())


def test_failed_jobs_are_preserved_until_retry_failed_is_requested(tmp_path, monkeypatch):
    from eval.support.llm import LLMError
    _, config = capsule(tmp_path, monkeypatch)
    good = FakeLLM()
    count = 0

    def first(current, messages):
        nonlocal count
        count += 1
        if count == 2:
            raise LLMError('provider_http_403')
        return good(current, messages)

    output = run(config, ['detection'], client=first)
    jobs = read_json(output / 'run.json')['jobs']
    paths = [output / job['output_dir'] / 'result.json' for job in jobs]
    original = [p.read_bytes() for p in paths]
    fake = FakeLLM()
    run(config, ['detection'], client=fake)
    assert not fake.requests
    assert [p.read_bytes() for p in paths] == original
    run(config, ['detection'], retry_failed=True, client=fake)
    assert len(fake.requests) == 1
    assert paths[0].read_bytes() == original[0]
    assert read_json(paths[1])['status'] == 'evaluated'


def test_prepare_generate_and_run_continue_automatically_without_reasking(tmp_path, monkeypatch):
    _, config = capsule(tmp_path, monkeypatch)
    fake = FakeLLM()
    output = run(config, ['detection'], ['D0'], mode='prepare', client=fake)
    result = next(output.glob('jobs/*/result.json'))
    prepared = result.read_bytes()
    run(config, ['detection'], ['D0'], mode='prepare', client=fake)
    assert not fake.requests and result.read_bytes() == prepared
    run(config, ['detection'], ['D0'], mode='generate', client=fake)
    assert len(fake.requests) == 1 and read_json(result)['status'] == 'generated'
    generated = result.read_bytes()
    run(config, ['detection'], ['D0'], mode='generate', client=fake)
    run(config, ['detection'], ['D0'], mode='prepare', client=fake)
    assert len(fake.requests) == 1 and result.read_bytes() == generated
    run(config, ['detection'], ['D0'], client=fake)
    assert len(fake.requests) == 1 and read_json(result)['status'] == 'evaluated'


def test_existing_unrelated_directory_is_not_overwritten(tmp_path, monkeypatch):
    _, config = capsule(tmp_path, monkeypatch)
    output = tmp_path / 'existing'
    output.mkdir()
    content = output / 'important.txt'
    content.write_text('preserve this')
    fake = FakeLLM()
    with pytest.raises(ValueError, match='no valid run.json'):
        run(config, ['detection'], ['D0'], output=output, client=fake)
    assert content.read_text() == 'preserve this' and not fake.requests


def test_changed_catalog_is_rejected_even_when_all_jobs_are_completed(tmp_path, monkeypatch):
    _, config = capsule(tmp_path, monkeypatch)
    output = run(config, ['detection'], ['D1'], client=FakeLLM())
    catalog_path = Path(config['knowledge']['path'])
    catalog = read_json(catalog_path)
    catalog['weakness'][0]['description'] = 'A changed definition'
    write_json(catalog_path, catalog)
    original = {p: p.read_bytes() for p in output.rglob('*') if p.is_file()}
    fake = FakeLLM()
    with pytest.raises(ValueError, match='Context changed'):
        run(config, ['detection'], ['D1'], client=fake)
    assert not fake.requests
    assert all(p.read_bytes() == data for p, data in original.items())


def test_cli_automatically_continues_and_only_retries_failures_with_flag(tmp_path, monkeypatch):
    _, config = capsule(tmp_path, monkeypatch)
    monkeypatch.setattr('eval.core.cli.load_config', lambda *args: copy.deepcopy(config))
    broken = FakeLLM(bad_stage='detection')
    monkeypatch.setattr('eval.core.common.complete_json', broken)
    args = ['run', '--task', 'detection', '--level', 'D0', '--output', str(tmp_path / 'cli_run')]
    assert main(args) == 0
    assert len(broken.requests) == 1
    assert main(args) == 0
    assert len(broken.requests) == 1
    good = FakeLLM()
    monkeypatch.setattr('eval.core.common.complete_json', good)
    assert main(args + ['--retry-failed']) == 0
    assert len(good.requests) == 1
