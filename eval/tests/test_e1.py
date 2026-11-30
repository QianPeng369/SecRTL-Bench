"""E1 runs the complete end-to-end protocol with E0 plus the public CWE catalog."""
from __future__ import annotations

import copy
import json
from types import SimpleNamespace

import pytest

from eval.core.artifacts import job_directory
from eval.core.cli import main
from eval.core.common import read_json, write_json
from eval.core.data import Catalog, Sample
from eval.core.runner import evaluate_saved, make_jobs, retry_saved, run
from eval.evaluation.summary import summarize
from eval.tests.helpers import (
    ABSTRACT_REQUIREMENT, DETECTION, FakeLLM,
    assert_private_requirement_fields_absent, capsule, repair_ok,
)


def catalog_capsule(tmp_path, monkeypatch):
    """Keep the standard sample, but exercise all 110 catalog entries."""
    path, config = capsule(tmp_path, monkeypatch)
    entries = read_json(config['knowledge']['path'])['weakness']
    entries.extend({'cwe_id': f'CWE-{number}', 'name': f'Hardware {number}',
                    'description': f'Public definition {number}',
                    'potential mitigations': 'PRIVATE_MITIGATION'}
                   for number in range(2000, 2105))
    assert len(entries) == 110
    write_json(config['knowledge']['path'], {'weakness': entries})
    return path, config


def forbid_private_or_retrieval(*args, **kwargs):
    raise AssertionError('E1 must use the full catalog without requirement or oracle hints')


def test_e1_is_e0_plus_all_110_definitions_without_q_or_oracle_inputs(
        tmp_path, monkeypatch):
    path, config = catalog_capsule(tmp_path, monkeypatch)
    sample = Sample.load(path)
    baseline = sample.context('E0')
    expected_knowledge = Catalog(config['knowledge']['path']).all_definitions()
    catalog = Catalog.from_config(config['knowledge'])
    monkeypatch.setattr('eval.core.data.CWEIndex', forbid_private_or_retrieval)
    monkeypatch.setattr(Catalog, 'retrieve', forbid_private_or_retrieval)
    monkeypatch.setattr(Catalog, 'definition', forbid_private_or_retrieval)
    monkeypatch.setattr('eval.core.data.get_requirement', forbid_private_or_retrieval)
    # Missing Q, target CWE and locations cannot affect the model-visible input.
    sample.contract = {}
    sample.truth = {}

    context = sample.context('E1', catalog)
    assert context == {**baseline, 'cwe_knowledge': expected_knowledge}
    assert set(context) == {'build', 'sources', 'normal_function_specification', 'cwe_knowledge'}
    knowledge = context['cwe_knowledge']
    assert knowledge['method'] == 'full_catalog'
    assert knowledge['entry_count'] == len(knowledge['entries']) == 110
    assert [entry['cwe_id'] for entry in knowledge['entries']] == sorted(
        catalog.entries, key=lambda cwe: int(cwe.split('-')[1]))
    assert all(set(entry) == {'cwe_id', 'name', 'description'} for entry in knowledge['entries'])
    assert 'PRIVATE_MITIGATION' not in json.dumps(context)
    assert_private_requirement_fields_absent(context)
    assert catalog.index is None

    sample.contract = {'cwe_id': 'CWE-999999', 'security_requirement': ABSTRACT_REQUIREMENT}
    sample.truth = {'detection': {'cwe_ids': ['CWE-999999']},
                    'localization': {'causal_spans': [{'file': 'private.v', 'start_line': 42}]}}
    assert sample.context('E1', catalog) == context


def test_e1_requires_catalog(tmp_path, monkeypatch):
    path, _ = capsule(tmp_path, monkeypatch)
    with pytest.raises(ValueError, match='(?i)catalog'):
        Sample.load(path).context('E1')


def test_e1_three_stages_keep_full_input_and_only_their_own_history(tmp_path, monkeypatch):
    path, config = catalog_capsule(tmp_path, monkeypatch)
    contract = read_json(path / 'contract.json')
    contract.pop('security_requirement')
    write_json(path / 'contract.json', contract)
    monkeypatch.setattr('eval.core.data.get_requirement', forbid_private_or_retrieval)
    monkeypatch.setattr('eval.core.data.CWEIndex', forbid_private_or_retrieval)
    monkeypatch.setattr(Catalog, 'retrieve', forbid_private_or_retrieval)
    fake = FakeLLM()
    dest = run(config, ['end_to_end'], ['E1'], output=tmp_path / 'e1',
               client=fake, repair_evaluator=repair_ok)
    directory = next((dest / 'jobs').iterdir())
    context = read_json(directory / 'context.json')
    assert [stage for stage, _ in fake.requests] == ['detection', 'localization', 'repair']
    detection = read_json(directory / 'stages/detection/validated.json')
    localized = read_json(directory / 'stages/localization/validated.json')
    for stage, payload in fake.requests:
        assert payload['project'] == context
        assert context['cwe_knowledge']['entry_count'] == 110
        assert 'not an answer key' in payload['instruction']
        assert 'not likelihood' in payload['instruction']
        assert 'security_requirement' not in context
        assert 'known_cwe' not in context and 'known_locations' not in context
        assert ABSTRACT_REQUIREMENT not in json.dumps(payload)
        assert_private_requirement_fields_absent(payload)
        if stage == 'detection':
            assert 'your_previous_outputs' not in payload
            assert 'Do not assume one exists.' in payload['instruction']
        else:
            assert payload['instruction'].startswith('Based only on your ')
            assert 'known to exist' not in payload['instruction']
            assert payload['your_previous_outputs'] == (
                detection if stage == 'localization' else {**detection, **localized})
            assert payload['your_previous_outputs']['detection'] == DETECTION['detection']
    repair_history = fake.requests[-1][1]['your_previous_outputs']
    assert repair_history['localization'][0]['start_line'] == 2
    assert repair_history['localization_raw'][0]['start_line'] == 1
    result = read_json(directory / 'result.json')
    assert result['stages'] == dict.fromkeys(('detection', 'localization', 'repair'), 'completed')
    assert result['knowledge_mode'] == 'full'
    assert result['scores']['localization']['f1'] == 1
    assert result['scores']['end_to_end_passed']
    group = read_json(dest / 'summary.json')['groups']['end_to_end/E1']
    assert group['knowledge_modes'] == {'full': 1}
    assert group['per_instance'][0]['knowledge_mode'] == 'full'


def test_e1_generate_can_be_graded_offline_and_resumed_without_more_calls(tmp_path, monkeypatch):
    _, config = catalog_capsule(tmp_path, monkeypatch)
    monkeypatch.setattr('eval.core.data.CWEIndex', forbid_private_or_retrieval)
    fake = FakeLLM()
    dest = run(config, ['end_to_end'], ['E1'], output=tmp_path / 'generated',
               mode='generate', client=fake, repair_evaluator=forbid_private_or_retrieval)
    assert len(fake.requests) == 3
    group = read_json(dest / 'summary.json')['groups']['end_to_end/E1']
    assert group['evaluation_completed'] == 0
    assert group['end_to_end_success_rate'] is None
    assert group['knowledge_modes'] == {'full': 1}
    monkeypatch.setattr('eval.core.common.complete_json', forbid_private_or_retrieval)
    group = evaluate_saved(dest, repair_evaluator=repair_ok)['groups']['end_to_end/E1']
    assert group['evaluation_completed'] == 1
    assert group['end_to_end_success_rate'] == group['mean_f1'] == group['cwe_top1_accuracy'] == 1
    assert group['knowledge_modes'] == {'full': 1}
    run(config, ['end_to_end'], ['E1'], output=dest, client=fake,
        repair_evaluator=forbid_private_or_retrieval)
    assert len(fake.requests) == 3


def test_e1_no_finding_stops_later_model_stages_and_stays_in_denominators(tmp_path, monkeypatch):
    _, config = catalog_capsule(tmp_path, monkeypatch)
    fake = FakeLLM(no_finding=True)

    def empty_repair(*args, **kwargs):
        assert args[1] == ''
        return SimpleNamespace(model_dump=lambda: {
            'verdict': 'rejected', 'compile_success': False, 'functional_pass': False})

    dest = run(config, ['end_to_end'], ['E1'], output=tmp_path / 'no_finding',
               client=fake, repair_evaluator=empty_repair)
    assert [stage for stage, _ in fake.requests] == ['detection']
    directory = next((dest / 'jobs').iterdir())
    result = read_json(directory / 'result.json')
    assert result['stages'] == {'detection': 'completed', 'localization': 'not_reached',
                                'repair': 'not_reached'}
    assert not result['scores']['end_to_end_passed']
    submission = read_json(directory / 'submission.json')
    assert submission['localization'] == [] and submission['repair_patch'] == ''
    group = read_json(dest / 'summary.json')['groups']['end_to_end/E1']
    assert group['planned'] == group['evaluation_completed'] == 1
    for metric in ('detection_rate', 'cwe_top1_accuracy', 'mean_f1', 'repair_success_rate',
                   'end_to_end_success_rate'):
        assert group[metric] == 0
    assert group['knowledge_modes'] == {'full': 1}


@pytest.mark.parametrize('bad_stage', ['detection', 'localization', 'repair'])
@pytest.mark.parametrize('retry_method', ['resume', 'in_place', 'fork'])
def test_failed_e1_retries_with_full_catalog_and_preserves_completed_stages(
        tmp_path, monkeypatch, bad_stage, retry_method):
    _, config = catalog_capsule(tmp_path, monkeypatch)
    monkeypatch.setattr('eval.core.data.CWEIndex', forbid_private_or_retrieval)
    monkeypatch.setattr(Catalog, 'retrieve', forbid_private_or_retrieval)
    source = run(config, ['end_to_end'], ['E1'], output=tmp_path / 'failed',
                 client=FakeLLM(bad_stage=bad_stage), repair_evaluator=repair_ok)
    job = next((source / 'jobs').iterdir())
    before = {str(path.relative_to(source)): path.read_bytes()
              for path in source.rglob('*') if path.is_file()}
    cached = {path: path.read_bytes() for path in job.glob('stages/*/validated.json')}
    failed = read_json(job / 'result.json')
    assert failed['status'] == 'failed'
    assert failed['stages'][bad_stage] == 'failed'
    assert failed['knowledge_mode'] == 'full'
    assert 'SECRET_API_KEY' not in json.dumps(failed)
    fake = FakeLLM()
    if retry_method == 'resume':
        dest = run(config, ['end_to_end'], ['E1'], output=source,
                   retry_failed=True, client=fake, repair_evaluator=repair_ok)
    else:
        dest = retry_saved(source, config, output=tmp_path / 'retried' if retry_method == 'fork' else None,
                           client=fake, repair_evaluator=repair_ok)
    stages = ['detection', 'localization', 'repair']
    assert [stage for stage, _ in fake.requests] == (
        stages if retry_method == 'fork' else stages[stages.index(bad_stage):])
    for _, payload in fake.requests:
        assert payload['project']['cwe_knowledge']['entry_count'] == 110
        assert 'retrieval' not in payload['project']
        assert_private_requirement_fields_absent(payload)
    if retry_method == 'fork':
        assert before == {str(path.relative_to(source)): path.read_bytes()
                          for path in source.rglob('*') if path.is_file()}
    else:
        assert dest == source
        assert all(path.read_bytes() == content for path, content in cached.items())
    group = read_json(dest / 'summary.json')['groups']['end_to_end/E1']
    assert group['planned'] == 1 and group['statuses'] == {'evaluated': 1}
    assert group['end_to_end_success_rate'] == group['mean_f1'] == 1
    assert group['knowledge_modes'] == {'full': 1}
    history = fake.requests[-1][1]['your_previous_outputs']
    assert history['detection'] == DETECTION['detection']
    assert history['localization'][0]['start_line'] == 2
    assert history['localization_raw'][0]['start_line'] == 1


@pytest.mark.parametrize('explicit_e1', [False, True])
def test_cli_end_to_end_prepares_e1_full_catalog_without_api(tmp_path, monkeypatch, explicit_e1):
    _, config = catalog_capsule(tmp_path, monkeypatch)
    monkeypatch.setattr('eval.core.cli.load_config', lambda *args: copy.deepcopy(config))
    monkeypatch.setattr('eval.core.common.complete_json', forbid_private_or_retrieval)
    monkeypatch.setattr('eval.core.data.CWEIndex', forbid_private_or_retrieval)
    dest = tmp_path / 'cli_e1'
    args = ['run', '--task', 'end_to_end', '--output', str(dest), '--dry-run']
    if explicit_e1:
        args.extend(['--level', 'E1'])
    assert main(args) == 0
    jobs = read_json(dest / 'run.json')['jobs']
    assert [job['level'] for job in jobs] == (['E1'] if explicit_e1 else ['E0', 'E1'])
    job = next(job for job in jobs if job['level'] == 'E1')
    directory = job_directory(dest, job)
    assert read_json(directory / 'result.json')['status'] == 'prepared'
    context = read_json(directory / 'context.json')
    assert context['cwe_knowledge']['entry_count'] == 110
    assert set(context) == {'build', 'sources', 'normal_function_specification', 'cwe_knowledge'}
    group = read_json(dest / 'summary.json')['groups']['end_to_end/E1']
    assert group['knowledge_modes'] == {'full': 1}
    assert group['end_to_end_success_rate'] is None


def test_pending_e1_summary_always_labels_full_catalog(tmp_path, monkeypatch):
    path, _ = capsule(tmp_path, monkeypatch)
    jobs = make_jobs([path], ['end_to_end'])
    dest = tmp_path / 'pending'
    write_json(dest / 'run.json', {'jobs': jobs, 'status': 'running',
                                 'config': {'knowledge': {'mode': 'full'}}})
    groups = summarize(dest)['groups']
    assert set(groups) == {'end_to_end/E0', 'end_to_end/E1'}
    assert 'knowledge_modes' not in groups['end_to_end/E0']
    group = groups['end_to_end/E1']
    assert group['knowledge_modes'] == {'full': 1}
    assert group['per_instance'][0]['knowledge_mode'] == 'full'
    assert group['statuses'] == {'pending': 1}
    assert group['end_to_end_success_rate'] is None
