"""Timestamped experiment layout, shared analysis and branch trajectories."""
import json
import shutil
from pathlib import Path

import pytest

from test_multi_agent_runtime import Model, TOOLS, fixture

from rtlbench.export.benchmark import export_benchmark_sample
from rtlbench.export.evaluator import self_check_sample
from rtlbench.workflow.experiment import Experiment, baseline_id, write_json
from rtlbench.workflow.multi_agent import run_agents
from rtlbench.utils.build import normalize_build


def test_experiment_prepare_agents_and_index(tmp_path):
    config, prepared = fixture(tmp_path)
    ip = json.loads((prepared / 'ip.json').read_text())
    bid = baseline_id(ip['source'], ip['sample_id'], ip['top_module'])
    experiment_root = tmp_path / '20261018_120000'
    experiment = Experiment.create(experiment_root, config, [{
        'source': ip['source'], 'sample_id': ip['sample_id'], 'top_module': ip['top_module']}])
    baseline = experiment.root / 'baselines' / bid
    shutil.copytree(prepared, baseline)
    build = normalize_build(ip['build'])
    write_json(baseline / 'build.json', build)
    run = experiment.load()
    run['samples'] = [{
        'source': ip['source'], 'sample_id': ip['sample_id'], 'top_module': ip['top_module'],
        'status': 'passed', 'baseline_id': bid, 'baseline_path': f'baselines/{bid}',
        'workspace': f'baselines/{bid}', 'build': build,
    }]
    experiment.save(run)

    result = run_agents(config, experiment.root, experiment=experiment.root,
                        client=Model(), timeout=20, deliver=True)
    assert result['status'] == 'completed'
    analysis = experiment.root / 'runs' / bid / 'analysis' / 'case.json'
    assert json.loads(analysis.read_text())['status'] == 'analysis_complete'
    branch = experiment.root / 'runs' / bid / 'samples_01_CWE-123'
    state = json.loads((branch / 'case.json').read_text())
    assert state['status'] == 'passed' and state['result'] == 'cvr_candidate'
    assert state['sample_id'].startswith('smp_')
    assert state['contract_id'].startswith('ctr_')
    assert state['corpus_sample_id'] == ip['sample_id']
    assert (branch / 'roles' / 'A3_1' / 'result.json').is_file()
    assert result['counts']['cvr_candidates'] == 1
    sample = experiment.root / 'benchmarks' / bid / 'samples_01_CWE-123'
    assert (sample / 'manifest.json').is_file()
    assert (experiment.root / 'logs' / 'replays' / bid / 'samples_01_CWE-123' / 'result.json').is_file()
    rows = experiment.read_index()
    assert len(rows) == 1
    assert rows[0]['baseline_id'] == bid
    assert rows[0]['contract_id'] == state['contract_id']
    assert rows[0]['cwe_id'] == 'CWE-123'
    assert rows[0]['status'] == 'cvr_candidate'
    assert rows[0]['trajectory_path'] == f'runs/{bid}/samples_01_CWE-123'
    assert rows[0]['benchmark_path'] == f'benchmarks/{bid}/samples_01_CWE-123'
    assert rows[0]['replay_status'] == 'passed'
    assert 'experiment_id' in json.loads((experiment.root / 'run.json').read_text())


def test_export_uses_relocatable_baseline_reference(tmp_path):
    config, prepared = fixture(tmp_path)
    ip = json.loads((prepared / 'ip.json').read_text())
    bid = baseline_id(ip['source'], ip['sample_id'], ip['top_module'])
    experiment = Experiment.create(tmp_path / '20261018_140000', config, [{
        'source': ip['source'], 'sample_id': ip['sample_id'], 'top_module': ip['top_module']}])
    baseline = experiment.root / 'baselines' / bid
    shutil.copytree(prepared, baseline)
    build = normalize_build(ip['build'])
    write_json(baseline / 'build.json', build)
    run = experiment.load()
    run['samples'] = [{
        'source': ip['source'], 'sample_id': ip['sample_id'], 'top_module': ip['top_module'],
        'status': 'passed', 'baseline_id': bid, 'baseline_path': f'baselines/{bid}',
        'workspace': f'baselines/{bid}', 'build': build,
    }]
    experiment.save(run)
    result = run_agents(config, experiment.root, experiment=experiment.root,
                        client=Model(), timeout=20, deliver=False)
    branch = experiment.root / 'runs' / bid / 'samples_01_CWE-123'
    sample = export_benchmark_sample(branch, experiment.root / 'benchmarks' / bid,
                                     'samples_01_CWE-123', batch_root=experiment.root)
    ref = json.loads((sample / 'baseline_ref.json').read_text())
    assert ref['path'] == f'baselines/{bid}' and 'root' not in ref
    assert ref['contract_id'].startswith('ctr_')
    assert ref['sample_id_internal'].startswith('smp_')
    moved = tmp_path / 'relocated_batch'
    shutil.move(str(experiment.root), str(moved))
    replay = self_check_sample(moved / 'benchmarks' / bid / 'samples_01_CWE-123',
                               moved / 'logs' / 'replays' / bid / 'samples_01_CWE-123',
                               tools=TOOLS, timeout=20)
    assert replay['passed'] is True


def test_experiment_resume_checks_identity_and_records_time(tmp_path):
    config = {'paths': {}, 'llm': {'model': 'test'}}
    selection = [{'source': 'pulp', 'sample_id': 's', 'top_module': 'dut'}]
    experiment = Experiment.create(tmp_path / '20261018_150000', config, selection)
    reopened, resumed = Experiment.open_or_create(experiment.root, config, selection, resume=True)
    assert resumed is True
    assert len(reopened.load()['resumed_at']) == 1
    with pytest.raises(ValueError, match='changed'):
        Experiment.open_or_create(experiment.root, config,
                                  selection + [{'source': 'pulp', 'sample_id': 't',
                                                'top_module': 'other'}], resume=True)


def test_experiment_agents_reject_changed_config(tmp_path):
    config = {'paths': {}, 'llm': {'model': 'test'}}
    experiment = Experiment.create(tmp_path / '20261018_160000', config, [])
    changed = {'paths': {}, 'llm': {'model': 'different'}}
    with pytest.raises(ValueError, match='configuration differs'):
        run_agents(changed, experiment.root, experiment=experiment.root, client=Model())


def test_analysis_only_can_be_resumed_for_branches(tmp_path):
    config, prepared = fixture(tmp_path)
    ip = json.loads((prepared / 'ip.json').read_text())
    bid = baseline_id(ip['source'], ip['sample_id'], ip['top_module'])
    experiment = Experiment.create(tmp_path / '20261018_170000', config, [{
        'source': ip['source'], 'sample_id': ip['sample_id'], 'top_module': ip['top_module']}])
    baseline = experiment.root / 'baselines' / bid
    shutil.copytree(prepared, baseline)
    build = normalize_build(ip['build'])
    write_json(baseline / 'build.json', build)
    run = experiment.load()
    run['samples'] = [{
        'source': ip['source'], 'sample_id': ip['sample_id'], 'top_module': ip['top_module'],
        'status': 'passed', 'baseline_id': bid, 'baseline_path': f'baselines/{bid}',
        'workspace': f'baselines/{bid}', 'build': build,
    }]
    experiment.save(run)
    first = run_agents(config, experiment.root, experiment=experiment.root,
                       client=Model(), timeout=20, analysis_only=True)
    assert first['status'] == 'analysis_complete'
    assert (experiment.root / 'runs' / bid / 'analysis' / 'case.json').is_file()
    assert not list((experiment.root / 'runs' / bid).glob('samples_*'))
    second = run_agents(config, experiment.root, experiment=experiment.root, resume=True,
                        client=Model(), timeout=20, deliver=False)
    assert second['status'] == 'completed'
    assert (experiment.root / 'runs' / bid / 'samples_01_CWE-123' / 'case.json').is_file()


def test_resume_reuses_completed_branch_without_duplicates(tmp_path):
    config, prepared = fixture(tmp_path)
    ip = json.loads((prepared / 'ip.json').read_text())
    bid = baseline_id(ip['source'], ip['sample_id'], ip['top_module'])
    experiment = Experiment.create(tmp_path / '20261018_180000', config, [{
        'source': ip['source'], 'sample_id': ip['sample_id'], 'top_module': ip['top_module']}])
    baseline = experiment.root / 'baselines' / bid
    shutil.copytree(prepared, baseline)
    build = normalize_build(ip['build'])
    write_json(baseline / 'build.json', build)
    run = experiment.load()
    run['samples'] = [{
        'source': ip['source'], 'sample_id': ip['sample_id'], 'top_module': ip['top_module'],
        'status': 'passed', 'baseline_id': bid, 'baseline_path': f'baselines/{bid}',
        'workspace': f'baselines/{bid}', 'build': build,
    }]
    experiment.save(run)
    first = run_agents(config, experiment.root, experiment=experiment.root,
                       client=Model(), timeout=20, deliver=False)
    assert first['counts']['cvr_candidates'] == 1
    runs_root = experiment.root / 'runs' / bid
    assert len(list(runs_root.glob('samples_*'))) == 1
    resumed = run_agents(config, experiment.root, experiment=experiment.root, resume=True,
                         client=Model(), timeout=20, deliver=False)
    assert resumed['counts']['cvr_candidates'] == 1
    assert len(list(runs_root.glob('samples_*'))) == 1
    assert len(experiment.read_index()) == 1


def test_failed_branch_moves_to_logs_failed(tmp_path):
    config, prepared = fixture(tmp_path)
    ip = json.loads((prepared / 'ip.json').read_text())
    bid = baseline_id(ip['source'], ip['sample_id'], ip['top_module'])
    config = dict(config, retry={'default_max_attempts': 1, 'a3_max_attempts': 1,
                                 'max_total_case_llm_calls': 12})
    experiment = Experiment.create(tmp_path / '20261018_130000', config, [{
        'source': ip['source'], 'sample_id': ip['sample_id'], 'top_module': ip['top_module']}])
    baseline = experiment.root / 'baselines' / bid
    shutil.copytree(prepared, baseline)
    build = normalize_build(ip['build'])
    write_json(baseline / 'build.json', build)
    run = experiment.load()
    run['samples'] = [{
        'source': ip['source'], 'sample_id': ip['sample_id'], 'top_module': ip['top_module'],
        'status': 'passed', 'baseline_id': bid, 'baseline_path': f'baselines/{bid}',
        'workspace': f'baselines/{bid}', 'build': build,
    }]
    experiment.save(run)
    # A3 returns an uncalibrated checker on its first attempt; with a single
    # attempt budget A6 stops the branch instead of producing a candidate.
    config = dict(config, retry={'default_max_attempts': 1, 'a3_max_attempts': 1,
                                 'max_total_case_llm_calls': 12})
    result = run_agents(config, experiment.root, experiment=experiment.root,
                        client=Model(bad_a3=True), timeout=20, deliver=False)
    assert result['counts']['cvr_candidates'] == 0
    failed = experiment.root / 'logs' / 'failed' / bid / 'samples_01_CWE-123'
    assert (failed / 'case.json').is_file()
    assert not (experiment.root / 'runs' / bid / 'samples_01_CWE-123').exists()
    row = experiment.read_index()[0]
    assert row['status'] in {'failed', 'skipped'}
    assert row['trajectory_path'].startswith('logs/failed/')
