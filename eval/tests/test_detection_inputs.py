"""D0/E0 and D1/E1 share public inputs and detection prompts."""
from __future__ import annotations

import copy
import json

import pytest

from eval.core.artifacts import job_directory
from eval.core.cli import main
from eval.core.common import read_json, write_json
from eval.core.data import Catalog, Sample
from eval.core.runner import evaluate_saved, make_jobs, retry_saved, run
from eval.evaluation.summary import summarize
from eval.tests.helpers import CWES, FakeLLM, capsule


def forbid_retrieval(*args, **kwargs):
    raise AssertionError('D1 must include every CWE without BM25 retrieval')


def test_d1_is_d0_plus_complete_catalog_without_reading_q(tmp_path, monkeypatch):
    path, config = capsule(tmp_path, monkeypatch)
    sample = Sample.load(path)
    expected_knowledge = sample.context(
        'D1', Catalog(config['knowledge']['path']))['cwe_knowledge']
    catalog = Catalog.from_config(config['knowledge'])
    monkeypatch.setattr('eval.core.data.CWEIndex', forbid_retrieval)
    monkeypatch.setattr(Catalog, 'retrieve', forbid_retrieval)
    monkeypatch.setattr('eval.core.data.get_requirement', forbid_retrieval)
    sample.contract.pop('security_requirement')

    context = sample.context('D1', catalog)
    assert context == {**sample.context('D0'), 'cwe_knowledge': expected_knowledge}
    assert set(context) == {'build', 'sources', 'normal_function_specification', 'cwe_knowledge'}
    knowledge = context['cwe_knowledge']
    assert knowledge['entry_count'] == len(CWES)
    assert [entry['cwe_id'] for entry in knowledge['entries']] == sorted(
        CWES, key=lambda cwe: int(cwe.split('-')[1]))
    assert all(set(entry) == {'cwe_id', 'name', 'description'}
               for entry in knowledge['entries'])
    assert 'PRIVATE_MITIGATION' not in json.dumps(context)
    assert catalog.index is None

    # Neither the true CWE nor injection locations influence selection or order.
    sample.contract['cwe_id'] = 'CWE-999999'
    sample.truth['detection']['cwe_ids'] = ['CWE-999999']
    sample.truth['localization']['causal_spans'] = []
    assert sample.context('D1', catalog) == context


def test_d1_requires_catalog(tmp_path, monkeypatch):
    path, _ = capsule(tmp_path, monkeypatch)
    with pytest.raises(ValueError, match='(?i)catalog'):
        Sample.load(path).context('D1')


def test_d1_generate_offline_evaluate_and_resume_without_requirement(tmp_path, monkeypatch):
    path, config = capsule(tmp_path, monkeypatch)
    contract = read_json(path / 'contract.json')
    contract.pop('security_requirement')
    write_json(path / 'contract.json', contract)
    monkeypatch.setattr('eval.core.data.CWEIndex', forbid_retrieval)
    monkeypatch.setattr(Catalog, 'retrieve', forbid_retrieval)
    fake = FakeLLM()
    dest = run(config, ['detection'], ['D1'], output=tmp_path / 'generated',
               mode='generate', client=fake)
    assert len(fake.requests) == 1
    project = fake.requests[0][1]['project']
    assert set(project) == {'build', 'sources', 'normal_function_specification', 'cwe_knowledge'}
    assert project['cwe_knowledge']['entry_count'] == len(CWES)
    group = read_json(dest / 'summary.json')['groups']['detection/D1']
    assert group['evaluation_completed'] == 0
    assert group['detection_rate'] is None
    assert group['knowledge_modes'] == {'full': 1}
    record = read_json(next((dest / 'jobs').glob('*/result.json')))
    assert record['knowledge_mode'] == 'full'

    group = evaluate_saved(dest)['groups']['detection/D1']
    assert group['detection_rate'] == group['cwe_top1_accuracy'] == 1
    assert group['knowledge_modes'] == {'full': 1}
    assert group['per_instance'][0]['knowledge_mode'] == 'full'
    run(config, ['detection'], ['D1'], output=dest, client=fake)
    assert len(fake.requests) == 1


def test_cli_d1_dry_run_prepares_full_catalog_without_api(tmp_path, monkeypatch):
    _, config = capsule(tmp_path, monkeypatch)
    monkeypatch.setattr('eval.core.cli.load_config', lambda *args: copy.deepcopy(config))
    monkeypatch.setattr('eval.core.common.complete_json', forbid_retrieval)
    monkeypatch.setattr('eval.core.data.CWEIndex', forbid_retrieval)
    dest = tmp_path / 'cli_d1'
    assert main(['run', '--task', 'detection', '--level', 'D1',
                 '--output', str(dest), '--dry-run']) == 0
    job = read_json(dest / 'run.json')['jobs'][0]
    assert job['level'] == 'D1'
    directory = job_directory(dest, job)
    assert read_json(directory / 'result.json')['status'] == 'prepared'
    context = read_json(directory / 'context.json')
    assert set(context) == {'build', 'sources', 'normal_function_specification', 'cwe_knowledge'}
    assert context['cwe_knowledge']['entry_count'] == len(CWES)
    group = read_json(dest / 'summary.json')['groups']['detection/D1']
    assert group['knowledge_modes'] == {'full': 1}


@pytest.mark.parametrize('fork', [False, True])
def test_failed_d1_can_retry_with_complete_catalog(tmp_path, monkeypatch, fork):
    _, config = capsule(tmp_path, monkeypatch)
    monkeypatch.setattr('eval.core.data.CWEIndex', forbid_retrieval)
    monkeypatch.setattr(Catalog, 'retrieve', forbid_retrieval)
    source = run(config, ['detection'], ['D1'], output=tmp_path / 'failed',
                 client=FakeLLM(bad_stage='detection'))
    before = {str(path.relative_to(source)): path.read_bytes()
              for path in source.rglob('*') if path.is_file()}
    assert read_json(source / 'summary.json')['groups']['detection/D1']['statuses'] == {'failed': 1}

    fake = FakeLLM()
    dest = retry_saved(source, config, output=tmp_path / 'retried' if fork else None,
                       client=fake)
    assert len(fake.requests) == 1
    project = fake.requests[0][1]['project']
    assert set(project) == {'build', 'sources', 'normal_function_specification', 'cwe_knowledge'}
    assert project['cwe_knowledge']['entry_count'] == len(CWES)
    group = read_json(dest / 'summary.json')['groups']['detection/D1']
    assert group['detection_rate'] == 1
    assert group['knowledge_modes'] == {'full': 1}
    assert group['per_instance'][0]['knowledge_mode'] == 'full'
    if fork:
        assert before == {str(path.relative_to(source)): path.read_bytes()
                          for path in source.rglob('*') if path.is_file()}
    else:
        assert dest == source


def test_pending_d1_summary_labels_full_catalog(tmp_path, monkeypatch):
    path, _ = capsule(tmp_path, monkeypatch)
    jobs = make_jobs([path], ['detection'])
    dest = tmp_path / 'pending'
    write_json(dest / 'run.json', {'jobs': jobs, 'status': 'running',
                                 'config': {'knowledge': {'mode': 'full'}}})
    groups = summarize(dest)['groups']
    assert 'knowledge_modes' not in groups['detection/D0']
    group = groups['detection/D1']
    assert group['knowledge_modes'] == {'full': 1}
    assert group['per_instance'][0]['knowledge_mode'] == 'full'
    assert group['statuses'] == {'pending': 1}


@pytest.mark.parametrize('detection_level,end_to_end_level', [('D0', 'E0'), ('D1', 'E1')])
def test_detection_inputs_and_prompts_equal_end_to_end(
        tmp_path, monkeypatch, detection_level, end_to_end_level):
    from eval.core.prompts import messages
    path, config = capsule(tmp_path, monkeypatch)
    sample = Sample.load(path)
    sample.contract.pop('security_requirement')
    catalog = Catalog.from_config(config['knowledge'])
    monkeypatch.setattr('eval.core.data.get_requirement', forbid_retrieval)
    monkeypatch.setattr(Catalog, 'retrieve', forbid_retrieval)
    detection = sample.context(detection_level, catalog)
    end_to_end = sample.context(end_to_end_level, catalog)
    assert detection == end_to_end
    assert messages('detection', detection) == messages('detection', end_to_end)
    assert detection['normal_function_specification'] == sample.assets['function']
    assert set(detection) == ({'build', 'sources', 'normal_function_specification'}
                              | ({'cwe_knowledge'} if detection_level == 'D1' else set()))


@pytest.mark.parametrize('level', ['D0', 'D1'])
def test_detection_run_does_not_preflight_security_requirement(tmp_path, monkeypatch, level):
    path, config = capsule(tmp_path, monkeypatch)
    contract = read_json(path / 'contract.json')
    contract.pop('security_requirement')
    write_json(path / 'contract.json', contract)
    fake = FakeLLM()
    dest = run(config, ['detection'], [level], output=tmp_path / 'run', client=fake)
    assert len(fake.requests) == 1
    assert read_json(dest / 'summary.json')['groups']['detection/' + level]['detection_rate'] == 1
