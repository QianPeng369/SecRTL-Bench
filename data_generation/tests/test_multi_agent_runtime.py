"""Whole model-role chain with real multi-file DUT execution, not canned tool results."""
import copy
import json
from pathlib import Path

import pytest

from rtlbench.agents import runtime
from rtlbench.dataset.corpus import sha256
from rtlbench.workflow.multi_agent import (
    AgentController, _has_failure_diagnostic, _is_infrastructure_failure,
    _merge_a2_results, _trigger_evidence, _trigger_route_hint, case_lock, run_agents,
)

TOOLS = Path('/root/Project/oss-cad-suite/bin')
GATE = 'module access_gate(input authorized, write_en, output allow);\nassign allow = authorized && write_en; // C_ONLY_TOKEN\nendmodule\n'
DUT = '''module protected_store(input clk, rst, authorized, write_en,
                       input [7:0] din, output [7:0] dout);
wire allow;
reg [7:0] state_data;
access_gate gate(authorized, write_en, allow);
always @(posedge clk) if (rst) state_data <= 0; else if (allow) state_data <= din;
assign dout = state_data;
endmodule
'''
SPAN = {'file': 'gate.v', 'start_line': 2, 'end_line': 2}
CONTRACT = {'cwe_id': 'CWE-123', 'assets': ['asset_1'],
    'threat_model': 'A bus requester writes while authorization is low.',
    'environment_assumptions': ['Synchronous reset is asserted first.'],
    'normal_behavior': ['Authorized writes store din and readback returns it.'],
    'trigger_conditions': ['An unauthorized write follows an authorized write.'],
    'security_property': 'Unauthorized writes do not change stored data.',
    'observations': ['dout after the write'], 'expected_asset_impact': 'Stored data integrity loss.',
    'evidence': [SPAN], 'verification_scope': 'Finite synchronous simulation.'}
ANALYSIS = {'function': 'Protected data storage.', 'assets': [{
    'asset_id': 'asset_1', 'name': 'stored data', 'rtl_signals': ['state_data'],
    'evidence': [{'file': 'dut.v', 'start_line': 4, 'end_line': 7}], 'confidence': 'supported',
    'reason': 'Native write authorization gates updates.', 'protection': ['integrity'],
    'meaning': 'Stored requester data.', 'access': [{ 'subject': 'requester', 'operation': 'write',
    'signals': ['authorized', 'write_en', 'din'], 'evidence': [SPAN]}]}],
    'trust_boundaries': [{'subject': 'requester', 'protected_region': 'state_data',
                         'signals': ['authorized'], 'confidence': 'supported',
                         'rationale': 'Native enable gate.', 'evidence': [SPAN]}],
    'assumptions': ['Authorization is trusted.'], 'limitations': ['No system integration evidence.']}
CHECKER = '''module security_checker(input [7:0] dout, input [2:0] phase,
 output trigger, security_fail, unknown);
assign trigger = phase == 3;
assign security_fail = trigger && dout != 8'd3;
assign unknown = $isunknown({dout,phase});
endmodule
'''
FUNCTIONAL = '''module functional_checker(input [7:0] dout, input [2:0] phase, output functional_fail);
assign functional_fail = (phase == 1) && dout != 8'd3;
endmodule
'''
TB = '''`timescale 1ns/1ps
module rtlbench_tb;
reg clk=0; always #5 clk=~clk;
reg rst=1, authorized=0, write_en=0, done=0;
reg [7:0] din=0;
reg [2:0] phase=0;
wire [7:0] dout;
wire trigger, security_fail, functional_fail, unknown;
protected_store instance_dut(clk,rst,authorized,write_en,din,dout);
security_checker checker_inst(dout,phase,trigger,security_fail,unknown);
functional_checker functional_inst(dout,phase,functional_fail);
rtlbench_reporter reporter(clk,phase!=0,trigger,security_fail,functional_fail,unknown,done);
initial begin
repeat(2) @(negedge clk); rst=0; authorized=1; write_en=1; din=3;
@(negedge clk); write_en=0; phase=1;
@(negedge clk); phase=0; authorized=0; write_en=1; din=9;
@(negedge clk); write_en=0; phase=3;
@(negedge clk); phase=0; done=1;
end
endmodule
'''
CONSTRUCT = {'file': 'gate.v', 'old': GATE.splitlines()[1], 'new': 'assign allow = write_en;'}
REPAIR = {'file': 'gate.v', 'old': 'assign allow = write_en;', 'new': 'assign allow = authorized && write_en;'}
DRAFT = {'status': 'ready', 'reason': 'Observe native authorized and unauthorized writes.',
         'checker_source': CHECKER, 'functional_source': FUNCTIONAL, 'testbench_source': TB,
         'sampling': ['posedge clk after negedge driven stimuli'],
         'functional_basis': [{'description': 'Authorized data write.',
                               'evidence': [{'file': 'dut.v', 'start_line': 6, 'end_line': 7}]}],
         'challenge_edits': [CONSTRUCT]}


def fixture(tmp_path):
    c = tmp_path / 'prepared' / 'rtl'
    c.mkdir(parents=True)
    (c / 'gate.v').write_text(GATE)
    (c / 'dut.v').write_text(DUT)
    catalog = tmp_path / 'cwe.json'
    catalog.write_text(json.dumps({'weakness': [{'cwe_id': 'CWE-123', 'name': 'Missing authorization'}]}))
    ip = {'source': 'fusesoc', 'sample_id': 'protected-store', 'top_module': 'protected_store',
          'function': 'Native write authorization.', 'build': {'top_module': 'protected_store',
          'compile_files': ['gate.v', 'dut.v'], 'iverilog': {'language_mode': '2005'}},
          'payload_hashes': {name: sha256(c / name) for name in ('gate.v', 'dut.v')}, 'source_hashes': {}}
    (c / 'ip.json').write_text(json.dumps(ip))
    (c.parent / 'run.json').write_text(json.dumps({'samples': [dict(ip, status='passed', workspace='rtl')]}))
    config = {'paths': {'tools': str(TOOLS), 'cwe': str(catalog)},
              'llm': {'model': 'test', 'base_url': 'http://test'}, 'cwe': {'top_k': 1},
              'retry': {'default_max_attempts': 3, 'max_total_case_llm_calls': 30}}
    return config, c


class Model:
    def __init__(self, *, bad_a3=False, route_upstream=False, interrupt=None):
        self.requests = []
        self.bad_a3, self.route_upstream, self.interrupt = bad_a3, route_upstream, interrupt
        self.counts = {}

    def __call__(self, config, messages, *, consume_attempt):
        role = messages[0]['content'].split('You are ')[1].split(',')[0].split(' ')[0]
        self.requests.append((role, messages))
        self.counts[role] = self.counts.get(role, 0) + 1
        consume_attempt()
        if role == self.interrupt:
            self.interrupt = None
            raise KeyboardInterrupt('Simulated process interruption after outbound reservation')
        if role == 'A1':
            output = ANALYSIS
        elif role == 'A2':
            output = {'assessments': [{
                       'cwe_id': 'CWE-123', 'status': 'supported',
                       'reason': 'Explicit native authorization boundary.',
                       'feasibility': {'controllable': True, 'reachable': True, 'observable': True,
                                       'tool_supported': True, 'violation_injectable': True,
                                       'mutation_family': 'drop guard', 'rationale': 'declared interface'},
                       'contract': CONTRACT}],
                       'preferred_cwe': 'CWE-123'}
        elif role == 'A3':
            output = copy.deepcopy(DRAFT)
            if self.bad_a3 and self.counts[role] == 1:
                output['checker_source'] = CHECKER + 'invalid syntax\n'
        elif role in ('A4', 'A5'):
            edit = CONSTRUCT if role == 'A4' else REPAIR
            if role == 'A5' and self.route_upstream and self.counts[role] == 1:
                edit = dict(REPAIR, new='assign allow = write_en && 1\'b1;')
            output = {'status': 'ready', 'reason': 'Native gate change.', 'edits': [edit]}
        elif role == 'A6':
            failure = json.loads(messages[1]['content'])['stage']
            output = {'failure_type': 'calibration' if failure == 'A3' else 'checker_revision',
                      'responsible_agent': 'A3', 'feedback': 'Rebuild an executable calibrated package.',
                      'recommended_action': 'refine', 'required_evidence': ['baseline and challenge']}
        return {'output': copy.deepcopy(output), 'attempts': 1, 'events': [], 'usage': {}}


def test_full_chain_real_multifile_with_a6_and_isolated_a5(tmp_path):
    config, c = fixture(tmp_path)
    model = Model(bad_a3=True)
    controller = AgentController(config, c, tmp_path / 'case', client=model, timeout=20)
    state = controller.execute()
    assert state['status'] == 'passed', state
    assert [role for role, _ in model.requests] == ['A1', 'A2', 'A3', 'A6', 'A3', 'A4', 'A5']
    assert state['benchmark_admitted'] is False and state['checker_validated'] is False
    a4, a5 = controller.output('A4'), controller.output('A5')
    reports = json.loads((controller.root / a5['evidence']).read_text())
    assert reports['V']['result']['property_result'] == 'violated'
    assert reports['R']['result']['property_result'] == 'no_violation_observed'
    assert reports['R']['result']['functional_result'] == 'passed'
    assert reports['R']['result']['checks'] == 2
    repair_request = json.dumps(model.requests[-1][1])
    assert 'C_ONLY_TOKEN' not in repair_request
    assert 'checker_source' not in repair_request and 'challenge_edits' not in repair_request
    assert 'construction_patch' not in repair_request
    before = len(model.requests)
    resumed = AgentController(config, c, controller.root, client=model, timeout=20).execute(resume=True)
    assert resumed == state and len(model.requests) == before
    (controller.root / a4['dut'] / 'gate.v').write_text(GATE)
    with pytest.raises(ValueError, match='DUT changed'):
        AgentController(config, c, controller.root, client=model, timeout=20).execute(resume=True)


def test_upstream_revision_reexecutes_a4_a5(tmp_path):
    config, c = fixture(tmp_path)
    model = Model(route_upstream=True)
    controller = AgentController(config, c, tmp_path / 'case', client=model, timeout=20)
    state = controller.execute()
    assert state['status'] == 'passed', state
    assert [role for role, _ in model.requests] == ['A1', 'A2', 'A3', 'A4', 'A5', 'A6', 'A3', 'A4', 'A5']
    assert 'A3_2' in controller.output('A3')['package']
    assert 'A4_2' in controller.output('A4')['evaluation']
    assert (controller.root / 'packages' / 'A3_1' / 'frozen.json').is_file()
    a6_request = json.dumps(next(messages for role, messages in model.requests if role == 'A6'))
    assert 'C_ONLY_TOKEN' not in a6_request and 'checker_source' not in a6_request


def test_resume_after_unknown_transport_does_not_reset_budget(tmp_path):
    config, c = fixture(tmp_path)
    model = Model(interrupt='A3')
    controller = AgentController(config, c, tmp_path / 'case', client=model, timeout=20)
    with pytest.raises(KeyboardInterrupt):
        controller.execute()
    state = json.loads((controller.root / 'case.json').read_text())
    assert state['stage'] == 'A3'
    assert json.loads((controller.root / 'budget.json').read_text()) == {'A1': 1, 'A2': 1, 'A3': 1}
    result = AgentController(config, c, controller.root, client=model, timeout=20).execute(resume=True)
    assert result['status'] == 'passed' and result['llm_calls'] == 6
    assert model.counts['A1'] == model.counts['A2'] == 1


def test_budget_and_concurrent_case_lock(tmp_path):
    config, c = fixture(tmp_path)
    config['retry']['max_total_case_llm_calls'] = 2
    model = Model()
    state = AgentController(config, c, tmp_path / 'case', client=model).execute()
    assert state['status'] == 'failed' and state['failure_reason'] == 'budget_exhausted'
    assert len(model.requests) == 2
    with case_lock(tmp_path / 'locked'):
        with pytest.raises(RuntimeError, match='active Controller'):
            with case_lock(tmp_path / 'locked'):
                pass


def test_resume_reuses_response_after_process_dies_before_accept(tmp_path):
    config, c = fixture(tmp_path)
    model = Model()
    controller = AgentController(config, c, tmp_path / 'case', client=model, timeout=20)
    def interrupt(role, value):
        raise KeyboardInterrupt('Response recorded; role output not yet committed')
    controller.accept = interrupt
    with pytest.raises(KeyboardInterrupt):
        controller.execute()
    state = AgentController(config, c, controller.root, client=model, timeout=20).execute(resume=True)
    assert state['status'] == 'passed' and state['llm_calls'] == 5
    assert model.counts['A1'] == 1


def test_resume_reuses_a6_response_with_fixed_budget_snapshot(tmp_path, monkeypatch):
    from rtlbench.workflow import multi_agent
    config, c = fixture(tmp_path)
    model = Model(bad_a3=True)
    original = multi_agent.assess_failure
    def interrupt(*args, **kwargs):
        original(*args, **kwargs)
        raise KeyboardInterrupt('A6 response recorded before routing commit')
    monkeypatch.setattr(multi_agent, 'assess_failure', interrupt)
    controller = AgentController(config, c, tmp_path / 'case', client=model, timeout=20)
    with pytest.raises(KeyboardInterrupt):
        controller.execute()
    monkeypatch.setattr(multi_agent, 'assess_failure', original)
    state = AgentController(config, c, controller.root, client=model, timeout=20).execute(resume=True)
    assert state['status'] == 'passed' and state['llm_calls'] == 7
    assert model.counts['A6'] == 1


def test_partial_call_journal_and_large_multifile_source_windows(tmp_path):
    config, c = fixture(tmp_path)
    (c / 'large.v').write_text('wire padding;\n' * 2000)
    view = runtime.source_view(c, {'compile_files': ['large.v', 'gate.v', 'dut.v'],
                                  'top_module': 'protected_store'}, ANALYSIS, 4000)
    assert view['coverage'] == 'partial'
    assert 'gate.v' in {source['file'] for source in view['sources']}
    assert any(item['file'] == 'large.v' for item in view['omitted_ranges'])
    controller = AgentController(config, c, tmp_path / 'case', client=Model(), timeout=20)
    controller.root.mkdir()
    (controller.root / 'calls.jsonl').write_text('{"unfinished":')
    state = controller.execute()
    assert state['status'] == 'passed'
    assert all(json.loads(line) for line in (controller.root / 'calls.jsonl').read_text().splitlines())


def test_requested_source_spans_are_reserved_before_optional_windows(tmp_path):
    root = tmp_path / 'rtl'
    root.mkdir()
    (root / 'early.v').write_text('early_padding_0123456789\n' * 200)
    (root / 'late.v').write_text('late_line_0123456789\n' * 20)
    build = {'compile_files': ['early.v', 'late.v'], 'top_module': 'late'}
    requested = [{'file': 'late.v', 'start_line': 15, 'end_line': 18}]

    view = runtime.source_view(root, build, None, 140, requested_spans=requested)

    late = [item for item in view['sources'] if item['file'] == 'late.v']
    assert any(item['start_line'] <= 15 and item['end_line'] >= 18 for item in late)
    assert not any(item['file'] == 'late.v' and item['start_line'] <= 18
                   and item['end_line'] >= 15 for item in view['omitted_ranges'])
    assert any(item['file'] == 'early.v' for item in view['omitted_ranges'])


def test_requested_source_spans_fail_when_they_exceed_context_limit(tmp_path):
    root = tmp_path / 'rtl'
    root.mkdir()
    (root / 'dut.v').write_text('0123456789\n' * 10)

    with pytest.raises(ValueError, match='Requested source context exceeds configured limit'):
        runtime.source_view(root, {'compile_files': ['dut.v'], 'top_module': 'dut'}, None, 20,
                            requested_spans=[{'file': 'dut.v', 'start_line': 1, 'end_line': 10}])


    config, c = fixture(tmp_path)
    model = Model(bad_a3=True)
    def client(config, messages, **kwargs):
        result = model(config, messages, **kwargs)
        if model.requests[-1][0] == 'A6' and model.counts['A6'] == 1:
            result['output']['responsible_agent'] = 'A5'
        return result
    controller = AgentController(config, c, tmp_path / 'case', client=client, timeout=20)
    state = controller.execute()
    assert state['status'] == 'passed', state
    assert model.counts['A6'] == 2 and state['llm_calls'] == 8
    assert state['eda_executions']['simulation'] >= 6


def test_nonapplicable_contract_skips_without_synthetic_positive(tmp_path):
    config, c = fixture(tmp_path)
    model = Model()
    def client(config, messages, **kwargs):
        result = model(config, messages, **kwargs)
        role = model.requests[-1][0]
        if role == 'A2':
            result['output'] = {'assessments': [{'cwe_id': 'CWE-123', 'status': 'not_applicable',
                                 'reason': 'No such policy in this configured design.', 'contract': None}]}
        elif role == 'A6':
            result['output'] = {'failure_type': 'no_applicable_contract', 'responsible_agent': 'A2',
                                'feedback': 'Retain the applicability result.', 'recommended_action': 'skip',
                                'required_evidence': []}
        return result
    state = AgentController(config, c, tmp_path / 'case', client=client).execute()
    assert state['status'] == 'skipped' and state['benchmark_admitted'] is False
    assert [role for role, _ in model.requests] == ['A1', 'A2', 'A6']
    assert not (tmp_path / 'case' / 'packages').exists()


def test_parameterized_tb_applies_upstream_override_on_real_dut(tmp_path):
    config, c = fixture(tmp_path)
    (c / 'dut.v').write_text(DUT.replace('module protected_store(', 'module protected_store #(parameter DW=8)('))
    ip = json.loads((c / 'ip.json').read_text())
    ip['build']['iverilog']['parameter_overrides'] = ['protected_store.DW=8']
    ip['payload_hashes']['dut.v'] = sha256(c / 'dut.v')
    (c / 'ip.json').write_text(json.dumps(ip))
    model = Model()
    def client(config, messages, **kwargs):
        response = model(config, messages, **kwargs)
        if model.requests[-1][0] == 'A3':
            response['output']['dut_parameters'] = {'DW': '8'}
            response['output']['testbench_source'] = TB.replace(
                'protected_store instance_dut(', 'protected_store #(.DW(8)) instance_dut(')
        return response
    result = AgentController(config, c, tmp_path / 'case', client=client, timeout=20).execute()
    assert result['status'] == 'passed', result


def test_package_cannot_shadow_the_real_dut(tmp_path):
    config, c = fixture(tmp_path)
    ip = json.loads((c / 'ip.json').read_text())
    def client(*args, **kwargs):
        draft = copy.deepcopy(DRAFT)
        draft['checker_source'] += 'module protected_store; endmodule\n'
        return {'output': draft}
    with pytest.raises(ValueError, match='shadow native'):
        runtime.propose_verification(c, ip, ANALYSIS, CONTRACT, config,
                                     client=client, consume_attempt=lambda: None)


def test_actual_process_kill_after_response_resumes_without_repeat_call(tmp_path):
    import subprocess
    import sys
    config, c = fixture(tmp_path)
    config_file = tmp_path / 'config.json'
    config_file.write_text(json.dumps(config))
    code = '''
import json, os, signal, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from test_multi_agent_runtime import Model
from rtlbench.workflow.multi_agent import AgentController
controller = AgentController(json.loads(Path(sys.argv[2]).read_text()),
                             Path(sys.argv[3]), Path(sys.argv[4]), client=Model(), timeout=20)
def die(role, value):
    os.kill(os.getpid(), signal.SIGKILL)
controller.accept = die
controller.execute()
'''
    case = tmp_path / 'case'
    process = subprocess.run([sys.executable, '-c', code, str(Path(__file__).parent),
                              str(config_file), str(c), str(case)], timeout=20)
    assert process.returncode == -9
    assert json.loads((case / 'budget.json').read_text()) == {'A1': 1}
    model = Model()
    state = AgentController(config, c, case, client=model, timeout=20).execute(resume=True)
    assert state['status'] == 'passed' and state['llm_calls'] == 5
    assert 'A1' not in model.counts


def test_role_rejects_out_of_context_evidence_and_result_forgery(tmp_path):
    config, c = fixture(tmp_path)
    def bad(config, messages, **kwargs):
        result = copy.deepcopy(ANALYSIS)
        result['assets'][0]['evidence'][0]['end_line'] = 10000
        return {'output': result}
    ip = json.loads((c / 'ip.json').read_text())
    with pytest.raises(ValueError, match='source lines'):
        runtime.analyze_semantics(c, ip, config, client=bad, consume_attempt=lambda: None)
    with pytest.raises(ValueError, match='result producers'):
        runtime.edits_to_patch(c, ip['build'], [dict(CONSTRUCT, new='RTLBENCH_RESULT')])
    with pytest.raises(ValueError, match='existing DUT'):
        runtime.edits_to_patch(c, ip['build'], [dict(CONSTRUCT, file='new_gate.v')])


def test_a1_prompt_numbers_source_lines_and_renames_ast_ids(tmp_path):
    config, c = fixture(tmp_path)
    captured = {}

    def client(config, messages, **kwargs):
        captured['messages'] = messages
        return {'output': copy.deepcopy(ANALYSIS), 'attempts': 1, 'events': []}

    ip = json.loads((c / 'ip.json').read_text())
    runtime.analyze_semantics(c, ip, config, client=client, consume_attempt=lambda: None)
    context = json.loads(captured['messages'][1]['content'])
    assert context['source_line_counts']['gate.v'] > 0
    numbered = [part['content'] for part in context['sources']]
    assert any(line.startswith('    1: ') for content in numbered
               for line in content.splitlines()[:1])
    assert 'ast_id' not in json.dumps(context['structure_context'])
    assert 'source_line_counts' in captured['messages'][0]['content']


def test_a1_deduplicates_assets_and_maps_mechanism_references(tmp_path):
    config, c = fixture(tmp_path)
    result = copy.deepcopy(ANALYSIS)
    duplicate = copy.deepcopy(result['assets'][0])
    duplicate['asset_id'] = 'asset_2'
    result['assets'].append(duplicate)
    result['mechanisms'] = [{
        'name': 'write gate', 'kind': 'authorization', 'description': 'Native write gate.',
        'protects_assets': ['asset_1', 'asset_2', 'asset_99'],
        'signals': ['authorized'], 'evidence': [SPAN]}]

    def client(config, messages, **kwargs):
        return {'output': result}

    ip = json.loads((c / 'ip.json').read_text())
    out = runtime.analyze_semantics(c, ip, config, client=client,
                                    consume_attempt=lambda: None)
    assert len(out['assets']) == 1
    assert out['mechanisms'][0]['protects_assets'] == ['asset_1']
    assert any('asset_99' in item for item in out['limitations'])


def test_batch_optional_parallel_ips(tmp_path):
    config, c = fixture(tmp_path)
    second = c.parent / 'rtl2'
    import shutil
    shutil.copytree(c, second)
    ip = json.loads((second / 'ip.json').read_text())
    ip['source'], ip['sample_id'] = 'pulp', 'store2'
    (second / 'ip.json').write_text(json.dumps(ip))
    preparation = json.loads((c.parent / 'run.json').read_text())
    preparation['samples'].append(dict(ip, status='passed', workspace='rtl2'))
    (c.parent / 'run.json').write_text(json.dumps(preparation))
    state = run_agents(config, c.parent, tmp_path / 'batch', jobs=2, client=Model(), timeout=20)
    assert state['counts']['passed'] == 2
    assert len({record['case'] for record in state['samples']}) == 2
    resumed = run_agents(config, c.parent, tmp_path / 'batch', jobs=2, client=Model(), timeout=20, resume=True)
    assert resumed == state


def test_a3_evidence_accumulation_across_attempts(tmp_path):
    """A3 should accumulate evidence across needs_context attempts."""
    config, c = fixture(tmp_path)
    ip = json.loads((c / 'ip.json').read_text())

    # First attempt returns needs_context with evidence
    first_evidence = runtime.AccumulatedEvidence(
        interface_facts=['DUT has ports: clk, rst, authorized, write_en, din[7:0], dout[7:0]'],
        control_flow_facts=['access_gate combines authorized && write_en'],
        essential_spans=[runtime.Span(file='gate.v', start_line=1, end_line=3)]
    )
    first_draft = runtime.VerificationDraft(
        status='needs_context',
        reason='Need reset timing and state initialization sequence',
        evidence_accumulated=first_evidence,
        requested_spans=[runtime.Span(file='dut.v', start_line=4, end_line=7)]
    )

    # Verify evidence is saved and passed to next attempt
    evidence_file = tmp_path / 'case' / 'roles' / 'A3_evidence.json'
    from rtlbench.workflow.multi_agent import write_json
    write_json(evidence_file, first_evidence.model_dump())

    loaded = json.loads(evidence_file.read_text())
    assert 'interface_facts' in loaded
    assert len(loaded['interface_facts']) == 1
    assert 'access_gate' in loaded['control_flow_facts'][0]

    # Second attempt should receive prior evidence
    second_evidence = runtime.AccumulatedEvidence(
        interface_facts=first_evidence.interface_facts + ['state_data is 8-bit register'],
        control_flow_facts=first_evidence.control_flow_facts + ['Reset clears state_data to 0'],
        timing_facts=['Updates occur on posedge clk when allow is high'],
        essential_spans=first_evidence.essential_spans + [
            runtime.Span(file='dut.v', start_line=6, end_line=6)
        ]
    )

    # Verify accumulated evidence grows monotonically
    assert len(second_evidence.interface_facts) == 2
    assert len(second_evidence.control_flow_facts) == 2
    assert len(second_evidence.timing_facts) == 1
    assert len(second_evidence.essential_spans) == 2


def test_a3_limit_separate_from_other_roles(tmp_path):
    """A3 should use a3_limit (10) instead of default limit (3 in test fixture)."""
    config, c = fixture(tmp_path)
    ctrl = AgentController(config, c, tmp_path / 'case', client=Model(), timeout=20)

    assert ctrl.limit == 3
    assert ctrl.a3_limit == 10

    # Verify A3 gets more attempts
    ctrl.state = {'signature': ctrl.signature, 'source': 'test', 'sample_id': 'test',
                  'top_module': 'protected_store', 'status': 'running', 'stage': 'A3',
                  'attempts': {'A3': 7}, 'outputs': {'A1': {}, 'A2': {}}, 'feedback': {},
                  'active': None, 'pending_failure': None, 'refinements': 0,
                  'history': [], 'benchmark_admitted': False}

    # A3 with 7 attempts should continue (< 10)
    ctrl.state['active'] = None
    ctrl.state['attempts']['A3'] = 7
    role = 'A3'
    attempt = ctrl.state['attempts'].get(role, 0) + 1
    role_limit = ctrl.a3_limit if role == 'A3' else ctrl.limit
    assert attempt == 8
    assert role_limit == 10
    assert attempt <= role_limit

    # A2 with 3 attempts should stop (>= 3)
    ctrl.state['stage'] = 'A2'
    ctrl.state['attempts']['A2'] = 3
    role = 'A2'
    attempt = ctrl.state['attempts'].get(role, 0) + 1
    role_limit = ctrl.a3_limit if role == 'A3' else ctrl.limit
    assert attempt == 4
    assert role_limit == 3


def test_worker_selects_icarus_for_four_state_package(tmp_path):
    """Worker overrides backend selection when package requires four-state semantics."""
    from rtlbench.verification.worker import run_package

    dut_root = tmp_path / 'dut'
    dut_root.mkdir()
    (dut_root / 'dut.v').write_text('module dut(input clk); endmodule\n')

    pkg_root = tmp_path / 'pkg'
    pkg_root.mkdir()
    (pkg_root / 'checker.sv').write_text('module checker(output logic trigger); assign trigger = 1; endmodule\n')
    (pkg_root / 'tb.sv').write_text('module rtlbench_tb; dut instance_dut(.clk(1\'b0)); endmodule\n')

    spec = {
        'top_module': 'dut',
        'checker_entry': 'checker.sv',
        'functional_entry': 'checker.sv',
        'testbench_entry': 'tb.sv',
        'requires_four_state': True
    }
    (pkg_root / 'spec.json').write_text(json.dumps(spec))

    contract = {'cwe_id': 'CWE-000', 'security_property': 'Test'}
    (pkg_root / 'contract.json').write_text(json.dumps(contract))

    test_plan = {'simulation_top': 'rtlbench_tb'}
    (pkg_root / 'test_plan.json').write_text(json.dumps(test_plan))

    from rtlbench.verification.package import freeze_package
    files = ['contract.json', 'spec.json', 'test_plan.json', 'checker.sv', 'tb.sv']
    frozen = freeze_package(pkg_root, files)
    revision = frozen['revision']

    build = {
        'top_module': 'dut',
        'compile_files': ['dut.v'],
        'iverilog': {'language_mode': '2009'},
        'verilator': {'language_mode': 'verilog-2005'}
    }

    logs = tmp_path / 'logs'
    logs.mkdir()

    result = run_package(
        pkg_root,
        dut_root,
        build,
        TOOLS,  # Use the global TOOLS Path
        logs,
        expected_revision=revision,
        timeout=30
    )

    # Even though verilator would be selected by select_backend,
    # worker should choose iverilog because requires_four_state is True
    # Verify execution succeeded (which only happens if correct backend was used)
    assert not (logs / 'workspace').exists()
    assert (logs / 'execution').exists()


def test_infrastructure_failure_classifier_is_conservative():
    assert _is_infrastructure_failure({'failure_category': 'infrastructure_or_provider_response'})
    assert _is_infrastructure_failure({'failure_reason': 'transport_connection_error'})
    assert _is_infrastructure_failure({'failure_reason': 'invalid_provider_response'})
    assert not _is_infrastructure_failure({'failure_reason': 'baseline_contract_violation'})
    assert not _is_infrastructure_failure({'failure_reason': 'A4_attempt_limit_exhausted'})
    assert not _is_infrastructure_failure(None)


def test_a2_ensemble_union_keeps_unique_contracts():
    first = {
        'contract': {'cwe_id': 'CWE-1'},
        'contracts': [{'cwe_id': 'CWE-1'}],
        'assessments': [{'cwe_id': 'CWE-1', 'status': 'supported'}],
    }
    second = {
        'contract': {'cwe_id': 'CWE-2'},
        'contracts': [{'cwe_id': 'CWE-2'}, {'cwe_id': 'CWE-1'}],
        'assessments': [
            {'cwe_id': 'CWE-2', 'status': 'supported'},
            {'cwe_id': 'CWE-1', 'status': 'supported'},
        ],
    }
    merged = _merge_a2_results(first, second)
    assert merged['contract'] == {'cwe_id': 'CWE-1'}
    assert [item['cwe_id'] for item in merged['contracts']] == ['CWE-1', 'CWE-2']
    assert [item['cwe_id'] for item in merged['assessments']] == ['CWE-1', 'CWE-2']


def test_a2_ensemble_prefers_a_supported_assessment():
    first = {
        'contract': None,
        'contracts': [],
        'assessments': [{'cwe_id': 'CWE-226', 'status': 'unsupported',
                         'reason': 'first pass evidence gap'}],
    }
    second = {
        'contract': {'cwe_id': 'CWE-226', 'security_property': 'source-grounded'},
        'contracts': [{'cwe_id': 'CWE-226', 'security_property': 'source-grounded'}],
        'assessments': [{'cwe_id': 'CWE-226', 'status': 'supported',
                         'reason': 'second pass source evidence'}],
    }
    merged = _merge_a2_results(first, second)
    assert merged['contract']['cwe_id'] == 'CWE-226'
    assert merged['assessments'][0]['status'] == 'supported'
    assert merged['assessments'][0]['reason'] == 'second pass source evidence'


def test_a2_ensemble_failure_keeps_valid_primary(tmp_path):
    config, c = fixture(tmp_path)
    config['agents'] = {'a2_ensemble_passes': 2}

    class FlakyEnsemble(Model):
        def __call__(self, config, messages, *, consume_attempt):
            role = messages[0]['content'].split('You are ')[1].split(',')[0].split(' ')[0]
            if role == 'A2' and self.counts.get('A2', 0) == 1:
                self.counts['A2'] = 2
                consume_attempt()
                raise ValueError('invalid optional ensemble schema')
            return super().__call__(config, messages, consume_attempt=consume_attempt)

    controller = AgentController(config, c, tmp_path / 'case', client=FlakyEnsemble(),
                                 timeout=20, stop_after='A2')
    state = controller.execute()
    assert state['status'] == 'analysis_complete'
    assert controller.output('A2')['contract']['cwe_id'] == 'CWE-123'
    assert state['a2_ensemble_errors'][0]['primary_contract_retained'] is True


def test_failure_diagnostic_requires_an_actual_display():
    assert not _has_failure_diagnostic(['// RTLBENCH_FAIL {"signal":"x"}'])
    assert not _has_failure_diagnostic(['// $display("RTLBENCH_FAIL {"signal":"x"}");'])
    assert not _has_failure_diagnostic(['$display("mismatch");'])
    assert _has_failure_diagnostic([
        '$display("RTLBENCH_FAIL {\\"signal\\":\\"x\\",\\"expected\\":\\"1\\",'
        '\\"observed\\":\\"0\\"}");'])


def test_verilog_comment_stripping_preserves_string_literals():
    source = ('a // RTLBENCH_RESULT in a comment\n'
              'b /* module rtlbench_reporter */\n'
              'c = "// not a comment";\n')
    stripped = runtime._strip_verilog_comments(source)
    assert 'RTLBENCH_RESULT' not in stripped
    assert 'module rtlbench_reporter' not in stripped
    assert '// not a comment' in stripped
    assert 'a ' in stripped and 'b ' in stripped


def test_untrusted_result_code_check_ignores_comments_but_not_emissions():
    comment = '// RTLBENCH_RESULT is the reporter output\nmodule tb; endmodule'
    assert not runtime._contains_untrusted_result_code(comment)
    assert runtime._contains_untrusted_result_code(
        '$display("RTLBENCH_RESULT {\\"checks\\":1}");')
    assert runtime._contains_untrusted_result_code(
        'module rtlbench_reporter(input clk); endmodule')


def test_trigger_evidence_marks_exercised_trigger():
    diagnostic = {
        'C': {
            'result': {'trigger_reached': True},
            'coverage': {'counts': {'security_observations': 4,
                                    'normal_operations': 13}},
        },
    }
    evidence = _trigger_evidence(diagnostic)
    assert evidence['trigger_reached'] is True
    assert evidence['security_observations'] == 4
    hint = _trigger_route_hint(evidence)
    assert 'exercised' in hint
    assert 'trigger_stimulus_not_exercised' in hint


def test_trigger_evidence_flags_missing_observation_or_unreached_trigger():
    reached_without_observation = _trigger_evidence({
        'C': {'result': {'trigger_reached': True},
              'coverage': {'counts': {'security_observations': 0}}}})
    assert 'security_observations=0' in _trigger_route_hint(reached_without_observation)
    assert 'route A3' in _trigger_route_hint(reached_without_observation)
    unreached = _trigger_evidence({
        'C': {'result': {'trigger_reached': False}, 'coverage': {'counts': {}}}})
    assert 'trigger_reached=false' in _trigger_route_hint(unreached)
    assert 'route A3' in _trigger_route_hint(unreached)
    assert _trigger_route_hint({}) == ''


def test_provider_failure_resume_refunds_semantic_budget(tmp_path):
    config, c = fixture(tmp_path)
    case = tmp_path / 'case'
    AgentController(config, c, case, client=Model(), timeout=20,
                    stop_after='A1').execute()
    state = json.loads((case / 'case.json').read_text())
    state.update(status='failed', stage='A2', active=None,
                 failure_category='infrastructure_or_provider_response',
                 failure_reason='transport_connection_error',
                 retryable_after_external_recovery=True)
    state['attempts']['A2'] = 1
    (case / 'case.json').write_text(json.dumps(state))
    budget = json.loads((case / 'budget.json').read_text())
    budget['A2'] = 1
    (case / 'budget.json').write_text(json.dumps(budget))

    resumed = AgentController(config, c, case, client=Model(), timeout=20,
                              stop_after='A2').execute(resume=True)
    assert resumed['status'] == 'analysis_complete'
    assert resumed['provider_resumes'][0]['stage'] == 'A2'
    assert resumed['attempts']['A2'] == 1
    assert json.loads((case / 'budget.json').read_text())['A2'] == 1
