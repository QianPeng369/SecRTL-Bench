"""Actual EDA delivery/grading controls; synthetic fixtures do not count as real IPs."""
import copy
import difflib
import json

import pytest

from test_multi_agent_runtime import fixture, Model, CONTRACT
from rtlbench.analysis.context import semantic_query, bind_asset_ids
from rtlbench.export.benchmark import export_benchmark_sample, export_public_task, validate_sample
from rtlbench.export.evaluator import evaluate_repair, score_submission, self_check_sample
from rtlbench.verification.coverage import validate_coverage
from rtlbench.workflow.multi_agent import AgentController, run_agents
from rtlbench.llm import _decode_output
from rtlbench.workflow.configuration import configure_native


def test_measured_operations_reject_empty_and_duplicate_coverage():
    required = {'normal_operations': 2, 'security_observations': 1}
    samples_only = 'RTLBENCH_RESULT {"checks":900,"functional_failures":0}\n'
    assert not validate_coverage(samples_only, required)['passed']
    records = ('RTLBENCH_COVERAGE {"name":"normal_operations","count":2}\n'
               'RTLBENCH_COVERAGE {"name":"security_observations","count":1}\n')
    assert validate_coverage(records, required)['passed']
    assert not validate_coverage(records + records, required)['passed']


def test_query_ignores_citation_numbers_and_metadata():
    original = {'function': 'FIFO clear/reset isolation', 'assets': [
        {'asset_id': 'asset_1', 'name': 'FIFO payload', 'meaning': 'Ordered transaction data',
         'evidence': [{'file': 'rtl/a.sv', 'start_line': 13, 'end_line': 22}]}]}
    changed = copy.deepcopy(original)
    changed['assets'][0]['evidence'][0].update(file='different.sv', start_line=999, end_line=1000)
    assert semantic_query(original) == semantic_query(changed)


def test_explicit_gateway_json_envelopes_preserve_hdl_text():
    expected = {'source': 'module dut;\n  assign out = "data";\nendmodule\n'}
    encoded = json.dumps(expected)
    assert _decode_output(encoded) == expected
    assert _decode_output(json.dumps(encoded)) == expected
    assert _decode_output(json.dumps(encoded)[1:-1]) == expected
    with pytest.raises(ValueError):
        _decode_output('This is not JSON')


def test_asset_refinement_does_not_reassign_existing_ids():
    a = {'asset_id': 'asset_1', 'name': 'payload', 'rtl_signals': ['data']}
    first, registry = bind_asset_ids({'assets': [copy.deepcopy(a)], 'mechanisms': []})
    changed = {'assets': [{'asset_id': 'asset_1', 'name': 'control', 'rtl_signals': ['state']},
                          dict(a, asset_id='asset_2')],
               'mechanisms': [{'protects_assets': ['asset_2']}]}
    second, _ = bind_asset_ids(changed, registry)
    assert second['assets'][1]['asset_id'] == first['assets'][0]['asset_id']
    assert second['assets'][0]['asset_id'] != first['assets'][0]['asset_id']
    assert second['mechanisms'][0]['protects_assets'] == [first['assets'][0]['asset_id']]
    assert second['catalog_revision'] != first['catalog_revision']


def test_native_configuration_preserves_payload_and_binds_overrides(tmp_path):
    config, baseline = fixture(tmp_path)
    path = baseline / 'ip.json'
    ip = json.loads(path.read_text())
    ip['build']['parameters'] = {'source_default_declarations': {'N': {'default_expression': '0'}}}
    path.write_text(json.dumps(ip))
    configured = configure_native(baseline, tmp_path / 'configured', {'N': '1'}, rationale='Test native option')
    assert configured['sample_id'] != ip['sample_id']
    assert configured['payload_hashes'] == ip['payload_hashes']
    assert configured['build']['verilator']['parameter_overrides'] == ['N=1']
    assert configured['configuration']['payload_unchanged']
    with pytest.raises(ValueError, match='documented'):
        configure_native(baseline, tmp_path / 'bad', {'InventedParameter': '1'}, rationale='Invalid')


def test_export_replay_grader_and_negative_view(tmp_path):
    config, baseline = fixture(tmp_path)
    case = tmp_path / 'case'
    state = AgentController(config, baseline, case, client=Model()).execute()
    assert state['result'] == 'cvr_candidate'
    sample = export_benchmark_sample(case, tmp_path / 'samples', 'opaque', include_private=True)
    manifest = validate_sample(sample)
    assert manifest['variants']['C'] != manifest['variants']['V']
    assert not (sample / 'rtl/C').exists()
    assert (sample / 'verification/rtlbench_reporter.sv').is_file()
    public = export_public_task(sample, tmp_path / 'public', 1)
    negative = export_public_task(sample, tmp_path / 'public', 2, variant='C')
    build = json.loads((sample / 'build.json').read_text())
    assert build['compile_files'] == ['gate.v', 'dut.v']
    assert (public / 'gate.v').is_file()
    assert not (public / 'ground_truth.json').exists()
    assert not (public / 'patches').exists()
    truth = json.loads((sample / 'ground_truth.json').read_text())
    assert truth['detection']['contract_assets'] == ['asset_1']
    assert truth['detection']['affected_assets'] == []
    assert truth['benchmark_admitted'] is False
    result = self_check_sample(sample, tmp_path / 'replay')
    assert result['passed'] is True
    assert result['controls']['unrelated']['verdict'] == 'rejected'
    assert result['controls']['alternate']['verdict'] == 'accepted'
    submission = {'detection': {'has_vulnerability': False, 'cwe_ids': []},
                  'localization': [], 'repair_patch': ''}
    assert score_submission(submission, sample, v_dir=negative, variant='C')['end_to_end_passed']
    # A compiling repair which disables authorized writes must fail functionality.
    old = (public / 'gate.v').read_text()
    new = old.replace('assign allow = write_en;', "assign allow = 1'b0;")
    patch = ''.join(difflib.unified_diff(old.splitlines(True), new.splitlines(True),
                                       fromfile='a/gate.v', tofile='b/gate.v'))
    bad = evaluate_repair(public, patch, sample, build)
    assert bad.compile_success and not bad.functional_pass and bad.verdict == 'rejected'
    (sample / 'gate.v').write_text('changed')
    with pytest.raises(ValueError, match='changed'):
        validate_sample(sample)


def test_contract_branches_reuse_analysis_but_execute_independently(tmp_path):
    config, baseline = fixture(tmp_path)
    catalog = tmp_path / 'cwe.json'
    catalog.write_text(json.dumps({'weakness': [
        {'cwe_id': 'CWE-123', 'name': 'Authorization'},
        {'cwe_id': 'CWE-124', 'name': 'Write authorization'}]}))
    config['cwe']['top_k'] = 2
    config['agents'] = {'expand_contracts': True, 'max_contracts_per_ip': 2}

    class TwoContracts(Model):
        def __call__(self, config, messages, *, consume_attempt):
            response = super().__call__(config, messages, consume_attempt=consume_attempt)
            if self.requests[-1][0] == 'A2':
                second = dict(CONTRACT, cwe_id='CWE-124')
                response = copy.deepcopy(response)
                response['output']['assessments'].append({
                    'cwe_id': 'CWE-124', 'status': 'supported', 'reason': 'Synthetic second contract',
                    'feasibility': {'controllable': True, 'reachable': True, 'observable': True,
                                    'tool_supported': True, 'violation_injectable': True,
                                    'mutation_family': 'drop guard', 'rationale': 'declared interface'},
                    'contract': second})
            return response

    model = TwoContracts()
    result = run_agents(config, baseline.parent, tmp_path / 'run', client=model)
    item = result['samples'][0]
    assert item['result'] == 'cvr_candidate'
    assert len(item['contract_cases']) == 1 and item['contract_cases'][0]['result'] == 'cvr_candidate'
    assert model.counts['A1'] == model.counts['A2'] == 1
    assert model.counts['A3'] == model.counts['A4'] == model.counts['A5'] == 2
