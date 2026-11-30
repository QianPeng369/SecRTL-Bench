import json

import pytest

from rtlbench.agents import runtime
from rtlbench.schemas import Span
from rtlbench.workflow import multi_agent
from rtlbench.workflow.multi_agent import AgentController, RoleFailure


CONTRACT = {
    'cwe_id': 'CWE-123',
    'assets': ['asset_1'],
    'threat_model': 'An attacker can issue ordinary interface requests.',
    'environment_assumptions': ['Clock and reset are driven by the harness.'],
    'normal_behavior': ['Valid requests complete with the expected response.'],
    'trigger_conditions': ['A request reaches the declared observation point.'],
    'security_property': 'The protected asset is not exposed without the declared condition.',
    'observations': ['The harness observes the response and completion signals.'],
    'expected_asset_impact': 'The asset becomes observable only when the property is violated.',
    'evidence': [{'file': 'dut.sv', 'start_line': 1, 'end_line': 2}],
    'verification_scope': 'Bounded simulation of the declared interface behavior.',
}
BUILD = {
    'top_module': 'dut',
    'compile_files': ['dut.sv'],
    'header_files': [],
    'resources': [],
    'iverilog': {'language_mode': '2012'},
}
DUT = 'module dut;\n  wire marker;\nendmodule\n'


def draft(checker='module checker; endmodule\n'):
    return runtime.VerificationDraft(
        status='ready', reason='ready',
        checker_source=checker,
        functional_tests=[
            runtime.FunctionalTestSource(module='functional_tests_1', scenario='known answer',
                                         source='module functional_tests_1; endmodule\n'),
            runtime.FunctionalTestSource(module='functional_tests_2', scenario='reset recovery',
                                         source='module functional_tests_2; endmodule\n'),
        ],
        testbench_source='module rtlbench_tb;\n'
                         '  dut instance_dut();\n'
                         '  rtlbench_reporter reporter();\n'
                         '  functional_tests_1 f1();\n'
                         '  functional_tests_2 f2();\n'
                         'endmodule\n',
        sampling=['posedge clk'],
        functional_basis=[runtime.FunctionalBasis(
            description='requests complete', evidence=[Span(file='dut.sv', start_line=1, end_line=1)])],
    )


def challenge(change='marker_changed'):
    return runtime.ChallengeProposal(
        status='ready', reason='mutate',
        edits=[runtime.Edit(file='dut.sv', old='wire marker;', new=f'wire {change};')])


def result_report(status='completed', functional='passed', prop='no_violation_observed', checks=1):
    return {
        'execution_status': status,
        'functional_result': functional,
        'property_result': prop,
        'evidence_level': 'simulation',
        'trigger_reached': prop == 'no_violation_observed',
        'checks': checks,
        'unknowns': 0,
    }


def controller(tmp_path):
    c_root = tmp_path / 'baseline'
    c_root.mkdir()
    (c_root / 'ip.json').write_text(json.dumps({'top_module': 'dut'}))
    (c_root / 'dut.sv').write_text(DUT)
    root = tmp_path / 'case'
    attempt_dir = root / 'roles' / 'A3_1'
    attempt_dir.mkdir(parents=True)
    value = object.__new__(AgentController)
    value.config = {'paths': {'tools': '/nonexistent'}, 'agents': {}}
    value.c_root = c_root
    value.root = root
    value.ip = {'top_module': 'dut', 'build': BUILD, 'source': 'unit', 'function': 'unit DUT'}
    value.tools = tmp_path
    value.timeout = 10
    value.progress = None
    value.call_stage = 'A3'
    value.call_attempt = 1
    value.attempt_dir = attempt_dir
    return value


def test_staged_a3_accepts_baseline_then_retries_only_challenge(tmp_path, monkeypatch):
    value = controller(tmp_path)
    package = value.root / 'packages' / 'A3_1'
    logs = value.root / 'executions' / 'A3_1'
    proposals = iter([challenge('marker_one'), challenge('marker_two')])
    calls = {'verification': 0, 'challenge': 0, 'baseline': 0, 'calibration': 0}
    roots = []

    def fake_verification(root, *args, **kwargs):
        calls['verification'] += 1
        roots.append(root)
        assert kwargs['staged'] is True
        assert kwargs['validate_challenge'] is False
        return draft()

    def fake_challenge(root, *args, **kwargs):
        calls['challenge'] += 1
        roots.append(root)
        return next(proposals)

    def fake_run_package(package_root, dut_root, build, tools, run_logs, **kwargs):
        calls['baseline'] += 1
        run_logs.mkdir(parents=True)
        report = {
            'result': result_report(),
            'package_revision': kwargs['expected_revision'],
            'package_verified': True,
            'package_hashes': {'dut.sv': 'package-hash'},
            'input_hashes': multi_agent._hash_input_tree(value.c_root, BUILD),
            'benchmark_admitted': False,
        }
        (run_logs / 'package_result.json').write_text(json.dumps(report))
        return report

    def fake_calibration(package_root, baseline_root, challenge_root, build, tools, run_logs,
                         **kwargs):
        calls['calibration'] += 1
        run_logs.mkdir(parents=True)
        failing = calls['calibration'] == 1
        report = {
            'package_revision': kwargs['expected_revision'],
            'package_hashes': {'dut.sv': 'package-hash'},
            'baseline_input_hashes': multi_agent._hash_input_tree(baseline_root, BUILD),
            'challenge_input_hashes': multi_agent._hash_input_tree(challenge_root, BUILD),
            'baseline': kwargs['baseline_report'],
            'challenge': {'result': result_report(
                prop='no_violation_observed' if failing else 'violated')},
            'calibration': {
                'execution_calibrated': not failing,
                'reasons': ['challenge_not_detected'] if failing else [],
                'benchmark_admitted': False,
            },
            'benchmark_admitted': False,
        }
        (run_logs / 'calibration.json').write_text(json.dumps(report))
        return report

    monkeypatch.setattr(runtime, 'propose_verification', fake_verification)
    monkeypatch.setattr(runtime, 'propose_challenge', fake_challenge)
    monkeypatch.setattr(multi_agent, 'run_package', fake_run_package)
    monkeypatch.setattr(multi_agent, 'run_package_calibration', fake_calibration)

    result = value._run_a3_staged(
        {'function': 'unit DUT'}, CONTRACT, BUILD, package, logs, {})

    assert calls == {'verification': 1, 'challenge': 2, 'baseline': 1, 'calibration': 2}
    assert roots == [value.c_root, value.c_root, value.c_root]
    assert result['staged'] is True
    assert result['challenge_attempts'] == 2
    assert result['benchmark_admitted'] is False
    checkpoint = json.loads((value.attempt_dir / 'baseline_checkpoint.json').read_text())
    assert checkpoint['accepted'] is True
    assert checkpoint['reasons'] == []
    # Baseline was executed once and reused by both challenge calibrations.
    assert len(list(logs.glob('baseline_*/package_result.json'))) == 1
    assert len(list(logs.glob('challenge_*/calibration.json'))) == 2


def test_staged_a3_rejects_baseline_without_requesting_challenge(tmp_path, monkeypatch):
    value = controller(tmp_path)
    package = value.root / 'packages' / 'A3_1'
    logs = value.root / 'executions' / 'A3_1'
    challenged = {'called': False}

    monkeypatch.setattr(runtime, 'propose_verification', lambda *args, **kwargs: draft())

    def fake_challenge(*args, **kwargs):
        challenged['called'] = True
        return challenge()

    def fake_run_package(package_root, dut_root, build, tools, run_logs, **kwargs):
        run_logs.mkdir(parents=True)
        report = {
            'result': result_report(functional='failed'),
            'package_revision': kwargs['expected_revision'],
            'package_verified': True,
            'package_hashes': {'dut.sv': 'package-hash'},
            'input_hashes': multi_agent._hash_input_tree(value.c_root, BUILD),
        }
        (run_logs / 'package_result.json').write_text(json.dumps(report))
        return report

    monkeypatch.setattr(runtime, 'propose_challenge', fake_challenge)
    monkeypatch.setattr(multi_agent, 'run_package', fake_run_package)

    with pytest.raises(RoleFailure) as raised:
        value._run_a3_staged(
            {'function': 'unit DUT'}, CONTRACT, BUILD, package, logs, {})

    assert raised.value.diagnostic['phase'] == 'baseline'
    assert 'baseline_function_not_passed' in raised.value.diagnostic['reason']
    assert challenged['called'] is False
    checkpoint = json.loads((value.attempt_dir / 'baseline_checkpoint.json').read_text())
    assert checkpoint['accepted'] is False
    assert 'baseline_function_not_passed' in checkpoint['reasons']
    assert 'c_normal_function_not_preserved' in checkpoint['reasons']
    assert 'c_unrelated_functional_damage' in checkpoint['reasons']


def test_staged_a3_retries_needs_context_challenge_locally(tmp_path, monkeypatch):
    value = controller(tmp_path)
    package = value.root / 'packages' / 'A3_1'
    logs = value.root / 'executions' / 'A3_1'
    proposals = iter([
        runtime.ChallengeProposal(
            status='needs_context', reason='need the guard lines',
            requested_spans=[Span(file='dut.sv', start_line=1, end_line=2)]),
        challenge('marker_after_context')])
    seen = []

    monkeypatch.setattr(runtime, 'propose_verification', lambda *args, **kwargs: draft())

    def fake_challenge(*args, **kwargs):
        seen.append(kwargs.get('feedback'))
        return next(proposals)

    monkeypatch.setattr(runtime, 'propose_challenge', fake_challenge)

    def fake_run_package(package_root, dut_root, build, tools, run_logs, **kwargs):
        run_logs.mkdir(parents=True)
        report = {
            'result': result_report(),
            'package_revision': kwargs['expected_revision'],
            'package_verified': True,
            'package_hashes': {'dut.sv': 'package-hash'},
            'input_hashes': multi_agent._hash_input_tree(value.c_root, BUILD),
        }
        (run_logs / 'package_result.json').write_text(json.dumps(report))
        return report

    def fake_calibration(package_root, baseline_root, challenge_root, build, tools, run_logs,
                         **kwargs):
        run_logs.mkdir(parents=True)
        report = {
            'package_revision': kwargs['expected_revision'],
            'package_hashes': {'dut.sv': 'package-hash'},
            'baseline_input_hashes': multi_agent._hash_input_tree(baseline_root, BUILD),
            'challenge_input_hashes': multi_agent._hash_input_tree(challenge_root, BUILD),
            'baseline': kwargs['baseline_report'],
            'challenge': {'result': result_report(prop='violated')},
            'calibration': {'execution_calibrated': True, 'reasons': [],
                            'benchmark_admitted': False},
            'benchmark_admitted': False,
        }
        (run_logs / 'calibration.json').write_text(json.dumps(report))
        return report

    monkeypatch.setattr(multi_agent, 'run_package', fake_run_package)
    monkeypatch.setattr(multi_agent, 'run_package_calibration', fake_calibration)

    result = value._run_a3_staged(
        {'function': 'unit DUT'}, CONTRACT, BUILD, package, logs, {})

    assert result['challenge_attempts'] == 2
    assert seen[1]['diagnostic']['requested_spans'][0]['file'] == 'dut.sv'


def test_staged_a3_revises_baseline_locally_before_challenge(tmp_path, monkeypatch):
    value = controller(tmp_path)
    value.config['agents'] = {'a3_baseline_attempts': 2, 'a3_challenge_attempts': 1}
    package = value.root / 'packages' / 'A3_1'
    logs = value.root / 'executions' / 'A3_1'
    verification = {'calls': 0, 'feedback': []}
    challenge_calls = {'count': 0}

    def fake_verification(root, *args, **kwargs):
        verification['calls'] += 1
        verification['feedback'].append(kwargs.get('feedback'))
        return draft() if verification['calls'] == 1 else draft(
            'module checker; // revised after compile feedback\nendmodule\n')

    def fake_challenge(*args, **kwargs):
        challenge_calls['count'] += 1
        return challenge('marker_after_revision')

    def fake_run_package(package_root, dut_root, build, tools, run_logs, **kwargs):
        run_logs.mkdir(parents=True)
        failing = verification['calls'] == 1
        report = {
            'result': result_report(functional='failed' if failing else 'passed',
                                    prop='inconclusive' if failing else 'no_violation_observed'),
            'package_revision': kwargs['expected_revision'],
            'package_verified': True,
            'package_hashes': {'dut.sv': 'package-hash'},
            'input_hashes': multi_agent._hash_input_tree(value.c_root, BUILD),
        }
        if failing:
            (run_logs / 'compile.stderr').write_text('syntax error')
        (run_logs / 'package_result.json').write_text(json.dumps(report))
        return report

    def fake_calibration(package_root, baseline_root, challenge_root, build, tools, run_logs,
                         **kwargs):
        run_logs.mkdir(parents=True)
        report = {
            'package_revision': kwargs['expected_revision'],
            'package_hashes': {'dut.sv': 'package-hash'},
            'baseline_input_hashes': multi_agent._hash_input_tree(baseline_root, BUILD),
            'challenge_input_hashes': multi_agent._hash_input_tree(challenge_root, BUILD),
            'baseline': kwargs['baseline_report'],
            'challenge': {'result': result_report(prop='violated')},
            'calibration': {'execution_calibrated': True, 'reasons': [],
                            'benchmark_admitted': False},
            'benchmark_admitted': False,
        }
        (run_logs / 'calibration.json').write_text(json.dumps(report))
        return report

    monkeypatch.setattr(runtime, 'propose_verification', fake_verification)
    monkeypatch.setattr(runtime, 'propose_challenge', fake_challenge)
    monkeypatch.setattr(multi_agent, 'run_package', fake_run_package)
    monkeypatch.setattr(multi_agent, 'run_package_calibration', fake_calibration)

    result = value._run_a3_staged(
        {'function': 'unit DUT'}, CONTRACT, BUILD, package, logs, {})

    assert verification['calls'] == 2
    assert challenge_calls['count'] == 1
    assert result['challenge_attempts'] == 1
    assert result['package'].endswith('A3_1_b02')
    checkpoint = json.loads((value.attempt_dir / 'baseline_checkpoint.json').read_text())
    assert checkpoint['accepted'] is True
    assert checkpoint['baseline_attempt'] == 2
    assert (value.attempt_dir / 'baseline_proposal_02.json').exists()


def test_staged_a3_retries_baseline_needs_context_locally(tmp_path, monkeypatch):
    value = controller(tmp_path)
    value.config['agents'] = {'a3_baseline_attempts': 2, 'a3_challenge_attempts': 1}
    package = value.root / 'packages' / 'A3_1'
    logs = value.root / 'executions' / 'A3_1'
    drafts = iter([
        runtime.VerificationDraft(
            status='needs_context', reason='need the module header',
            requested_spans=[Span(file='dut.sv', start_line=1, end_line=2)]),
        draft()])
    seen = []

    def fake_verification(root, *args, **kwargs):
        seen.append(kwargs.get('feedback'))
        return next(drafts)

    monkeypatch.setattr(runtime, 'propose_verification', fake_verification)
    monkeypatch.setattr(runtime, 'propose_challenge', lambda *a, **k: challenge('marker_context'))

    def fake_run_package(package_root, dut_root, build, tools, run_logs, **kwargs):
        run_logs.mkdir(parents=True)
        report = {
            'result': result_report(),
            'package_revision': kwargs['expected_revision'],
            'package_verified': True,
            'package_hashes': {'dut.sv': 'package-hash'},
            'input_hashes': multi_agent._hash_input_tree(value.c_root, BUILD),
        }
        (run_logs / 'package_result.json').write_text(json.dumps(report))
        return report

    def fake_calibration(package_root, baseline_root, challenge_root, build, tools, run_logs,
                         **kwargs):
        run_logs.mkdir(parents=True)
        report = {
            'package_revision': kwargs['expected_revision'],
            'package_hashes': {'dut.sv': 'package-hash'},
            'baseline_input_hashes': multi_agent._hash_input_tree(baseline_root, BUILD),
            'challenge_input_hashes': multi_agent._hash_input_tree(challenge_root, BUILD),
            'baseline': kwargs['baseline_report'],
            'challenge': {'result': result_report(prop='violated')},
            'calibration': {'execution_calibrated': True, 'reasons': [],
                            'benchmark_admitted': False},
            'benchmark_admitted': False,
        }
        (run_logs / 'calibration.json').write_text(json.dumps(report))
        return report

    monkeypatch.setattr(multi_agent, 'run_package', fake_run_package)
    monkeypatch.setattr(multi_agent, 'run_package_calibration', fake_calibration)

    result = value._run_a3_staged(
        {'function': 'unit DUT'}, CONTRACT, BUILD, package, logs, {})

    assert result['challenge_attempts'] == 1
    assert seen[1]['diagnostic']['requested_spans'][0]['file'] == 'dut.sv'


def test_staged_a3_retries_invalid_challenge_edits_locally(tmp_path, monkeypatch):
    value = controller(tmp_path)
    package = value.root / 'packages' / 'A3_1'
    logs = value.root / 'executions' / 'A3_1'
    invalid = runtime.ChallengeProposal(
        status='ready', reason='bad edit',
        edits=[runtime.Edit(file='dut.sv', old='not present', new='wire changed;')])
    proposals = iter([invalid, challenge('marker_good')])

    monkeypatch.setattr(runtime, 'propose_verification', lambda *args, **kwargs: draft())
    monkeypatch.setattr(runtime, 'propose_challenge', lambda *args, **kwargs: next(proposals))

    def fake_run_package(package_root, dut_root, build, tools, run_logs, **kwargs):
        run_logs.mkdir(parents=True)
        report = {
            'result': result_report(),
            'package_revision': kwargs['expected_revision'],
            'package_verified': True,
            'package_hashes': {'dut.sv': 'package-hash'},
            'input_hashes': multi_agent._hash_input_tree(value.c_root, BUILD),
        }
        (run_logs / 'package_result.json').write_text(json.dumps(report))
        return report

    def fake_calibration(package_root, baseline_root, challenge_root, build, tools, run_logs,
                         **kwargs):
        run_logs.mkdir(parents=True)
        report = {
            'package_revision': kwargs['expected_revision'],
            'package_hashes': {'dut.sv': 'package-hash'},
            'baseline_input_hashes': multi_agent._hash_input_tree(baseline_root, BUILD),
            'challenge_input_hashes': multi_agent._hash_input_tree(challenge_root, BUILD),
            'baseline': kwargs['baseline_report'],
            'challenge': {'result': result_report(prop='violated')},
            'calibration': {'execution_calibrated': True, 'reasons': [],
                            'benchmark_admitted': False},
            'benchmark_admitted': False,
        }
        (run_logs / 'calibration.json').write_text(json.dumps(report))
        return report

    monkeypatch.setattr(multi_agent, 'run_package', fake_run_package)
    monkeypatch.setattr(multi_agent, 'run_package_calibration', fake_calibration)

    result = value._run_a3_staged(
        {'function': 'unit DUT'}, CONTRACT, BUILD, package, logs, {})

    assert result['challenge_attempts'] == 2
    assert (value.attempt_dir / 'challenge_proposal_001.json').exists()
    assert (value.attempt_dir / 'challenge_proposal_002.json').exists()
    assert (logs / 'challenge_001/calibration.json').exists()
