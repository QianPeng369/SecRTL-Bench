"""Regressions for failures observed in the real validation batch."""
import copy
import json

from test_multi_agent_runtime import fixture, Model, ANALYSIS, CONTRACT
from rtlbench.agents import runtime
from rtlbench.agents.arbiter import assess_failure
from rtlbench.workflow.multi_agent import AgentController
from rtlbench.workflow.repair_context import role_feedback
from rtlbench.workflow.analysis_seed import load_analysis_seed
import pytest


class TwoFailures(Model):
    def __call__(self, config, messages, *, consume_attempt):
        result = super().__call__(config, messages, consume_attempt=consume_attempt)
        role = messages[0]['content'].split('You are ')[1].split(',')[0].split(' ')[0]
        if role == 'A3' and self.counts[role] <= 2:
            source = result['output']['testbench_source']
            source = source.replace('endmodule', f'missing_type_{self.counts[role]} missing_inst();\nendmodule')
            result['output']['testbench_source'] = source
        return result


def test_third_attempt_receives_both_real_compile_failures_and_uses_a3_limit(tmp_path):
    config, baseline = fixture(tmp_path)
    config['retry'].update(default_max_attempts=2, a3_max_attempts=3)
    model = TwoFailures()
    controller = AgentController(config, baseline, tmp_path / 'case', client=model, timeout=20)
    state = controller.execute()
    assert state['status'] == 'passed', state.get('failure_reason')
    assert state['attempts']['A3'] == 3
    requests = [json.loads(messages[1]['content']) for role, messages in model.requests if role == 'A3']
    feedback = requests[2]['feedback']
    assert [item['attempt'] for item in feedback['attempt_history']] == [1, 2]
    for number in (1, 2):
        entry = feedback['attempt_history'][number - 1]
        assert f'missing_type_{number}' in json.dumps(entry['diagnostic'])
        assert entry['execution_evidence']
        assert entry['decision']['responsible_agent'] == 'A3'
        assert 'checker_source' not in json.dumps(entry)
    assert feedback['previous_executable_draft']['attempt'] == 2
    assert 'own_previous_proposal' not in feedback['diagnostic']


def test_unavailable_trace_description_does_not_prevent_corrective_model_call(tmp_path):
    config, baseline = fixture(tmp_path)
    ip = json.loads((baseline / 'ip.json').read_text())
    model = Model()
    feedback = {'diagnostic': {'requested_files': ['first acknowledgement runtime trace'],
                               'requested_spans': [{'file': 'gate.v', 'start_line': 2, 'end_line': 2}]}}
    draft = runtime.propose_verification(baseline, ip, ANALYSIS, CONTRACT, config,
                                         client=model, consume_attempt=lambda: None, feedback=feedback)
    assert draft.status == 'ready'
    request = json.loads(model.requests[-1][1][1]['content'])
    resolution = request['context_request_resolution']
    assert resolution['unfulfilled_requests'][0]['request'] == 'first acknowledgement runtime trace'
    assert set(resolution['available_source_files']) == {'gate.v', 'dut.v'}
    assert request['source_context']['sources']


def test_a6_receives_actual_build_capability_context():
    captured = []
    def client(config, messages, *, consume_attempt):
        captured.append(json.loads(messages[1]['content']))
        consume_attempt()
        return {'output': {'failure_type': 'tool_compatibility', 'responsible_agent': 'A3',
                'feedback': 'Preserve immutable C and report the unsupported tool requirement.',
                'recommended_action': 'skip', 'required_evidence': []},
                'attempts': 1, 'events': []}
    evidence = {'backend_declarations': {'iverilog': {'used_for_acceptance': False,
                                                     'result_returncode': 24}},
                'ownership': {'baseline_C': 'immutable'}}
    assess_failure({}, 'A3', {'reason': 'compile_failed'}, [], remaining_calls=3,
                   package_frozen=False, consume_attempt=lambda: None, client=client,
                   execution_context=evidence)
    assert captured[0]['execution_context'] == evidence


def test_repair_history_does_not_include_other_role_private_drafts(tmp_path):
    history = [{'stage': 'A3', 'attempt': 1, 'diagnostic': {
        'own_previous_proposal': {'status': 'ready', 'checker_source': 'PRIVATE_CHECKER_TOKEN'}}},
        {'stage': 'A5', 'attempt': 1, 'diagnostic': {'reason': ['r_target_still_violated'],
         'own_previous_proposal': {'status': 'ready', 'edits': [{'new': 'OWN_REPAIR_TOKEN'}]}}}]
    original = copy.deepcopy(history)
    feedback = role_feedback(history, 'A5', {'diagnostic': history[1]['diagnostic']}, tmp_path)
    assert 'PRIVATE_CHECKER_TOKEN' not in json.dumps(feedback)
    assert 'OWN_REPAIR_TOKEN' in json.dumps(feedback)
    assert len(feedback['attempt_history']) == 1
    assert 'execution_evidence' not in feedback['attempt_history'][0]
    assert history == original


def test_analysis_reuse_binds_build_as_well_as_unchanged_rtl(tmp_path):
    config, baseline = fixture(tmp_path)
    source = tmp_path / 'source'
    AgentController(config, baseline, source, client=Model(), timeout=20).execute()
    seed = load_analysis_seed(source, baseline)
    assert seed['accepted_analysis_refs']['A1']['hash']
    result = AgentController(config, baseline, tmp_path / 'reused', client=Model(),
                             timeout=20, contract_seed=seed).execute()
    assert result['result'] == 'cvr_candidate'
    ip_path = baseline / 'ip.json'
    ip = json.loads(ip_path.read_text())
    ip['build']['iverilog']['defines'] = ['DIFFERENT_CONFIGURATION']
    ip_path.write_text(json.dumps(ip))
    with pytest.raises(ValueError, match='different build'):
        load_analysis_seed(source, baseline)


def test_imported_failure_context_survives_a_new_provider_failure(tmp_path):
    config, baseline = fixture(tmp_path)
    source = tmp_path / 'source'
    AgentController(config, baseline, source, client=Model(bad_a3=True), timeout=20).execute()
    old = json.loads((source / 'case.json').read_text())
    seed = load_analysis_seed(source, baseline)
    initial = role_feedback(old['history'], 'A3', None, source)
    initial['prior_run_history'] = initial.pop('attempt_history')
    initial['diagnostic']['additional_measured_evidence'] = {'evidence_id': 'retained-diagnostic'}
    seed['initial_feedback'] = initial
    class InterruptedProvider(Model):
        def __call__(self, config, messages, *, consume_attempt):
            result = super().__call__(config, messages, consume_attempt=consume_attempt)
            role = messages[0]['content'].split('You are ')[1].split(',')[0].split(' ')[0]
            if role == 'A3' and self.counts[role] == 1:
                raise RuntimeError('invalid_provider_response')
            return result
    model = InterruptedProvider()
    state = AgentController(config, baseline, tmp_path / 'reused', client=model,
                            contract_seed=seed, timeout=20).execute()
    assert state['result'] == 'cvr_candidate'
    payloads = [json.loads(messages[1]['content']) for role, messages in model.requests if role == 'A3']
    feedback = payloads[1]['feedback']
    assert feedback['prior_run_history'][0]['attempt'] == 1
    assert feedback['diagnostic']['additional_measured_evidence']['evidence_id'] == 'retained-diagnostic'
    assert feedback['attempt_history'][0]['diagnostic']['error'] == 'invalid_provider_response'
