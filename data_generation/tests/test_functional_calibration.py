"""Bounded functional-mutation calibration tests (real Icarus execution)."""
from __future__ import annotations

import json
from pathlib import Path

from rtlbench.agents.runtime import (
    FunctionalBasis, FunctionalTestSource, VerificationDraft,
)
from rtlbench.verification.functional_calibration import (
    proposal_sites, run_functional_mutation_calibration, select_mutants,
)
from rtlbench.verification.generator import generate_package
from rtlbench.verification.reporter import REPORTER
from rtlbench.verification.structural_coverage import measure_structural_coverage
from rtlbench.workflow.multi_agent import AgentController


TOOLS = Path('/root/Project/oss-cad-suite/bin')
CONTRACT = {
    'cwe_id': 'CWE-123', 'assets': ['asset_1'],
    'threat_model': 'Authorized local mutation calibration.',
    'environment_assumptions': ['The harness drives the DUT.'],
    'normal_behavior': ['The arithmetic result is correct.'],
    'trigger_conditions': ['A transaction executes.'],
    'security_property': 'No unauthorized state change.',
    'observations': ['The output is observed.'], 'expected_asset_impact': 'None.',
    'evidence': [{'file': 'dut.sv', 'start_line': 1, 'end_line': 1}],
    'verification_scope': 'Bounded simulation.',
}
SPEC = {
    'top_module': 'dut', 'normal_scope': ['arithmetic'], 'security_scope': ['output'],
    'checker_entry': 'checker.sv', 'testbench_entry': 'testbench.sv',
    'functional_entries': ['functional_tests.sv'],
    'sampling': ['posedge clk'],
}
BUILD = {'top_module': 'dut', 'compile_files': ['dut.sv'],
         'iverilog': {'language_mode': '2012'}}
DUT = '''module dut(input logic [3:0] a, b, output logic [4:0] y);
  assign y = (a == b) ? (a + b) : (a - b);
endmodule
'''
TESTBENCH = '''`timescale 1ns/1ps
module rtlbench_tb;
  reg clk = 0, enable = 1, trigger = 1, security_fail = 0, unknown = 0, done = 0;
  always #5 clk = ~clk;
  reg functional_fail = 0;
  reg [3:0] a = 0, b = 0;
  wire [4:0] y;
  reg [4:0] expected;
  integer i;
  dut instance_dut(.a(a), .b(b), .y(y));
  rtlbench_reporter reporter(.clk(clk), .enable(enable), .trigger(trigger),
    .security_fail(security_fail), .functional_fail(functional_fail),
    .unknown(unknown), .done(done));
  initial begin
    for (i = 0; i < 8; i = i + 1) begin
      a = i[3:0]; b = (8 - i) % 16; #1;
      expected = (a == b) ? (a + b) : (a - b);
      if (y !== expected) functional_fail = 1;
    end
    done = 1;
  end
endmodule
'''
FUNCTIONAL = 'module functional_tests; endmodule\n'
CHECKER = 'module checker_module; initial forever #10; endmodule\n'


def make_package(root: Path):
    return generate_package(
        root, CONTRACT, SPEC, CHECKER, testbench=TESTBENCH,
        functional_tests={'functional_tests.sv': FUNCTIONAL},
        support_files={'rtlbench_reporter.sv': REPORTER},
        test_plan={'normal': ['arithmetic'], 'security': ['output'],
                   'simulation_top': 'rtlbench_tb'},
    )


def test_proposal_sites_are_deterministic_and_skip_comments():
    files = {'dut.sv': '// a == b in a comment\n'
                       'assign x = (a == b);\nassign y = (c != d);\n'}
    sites = proposal_sites(files)
    operators = [(item['old'], item['new']) for item in sites]
    assert ('==', '!=') in operators
    assert ('!=', '==') in operators
    assert len(sites) == len({(item['file'], item['line'], item['old'])
                              for item in sites})


def test_select_mutants_round_robins_and_respects_budget():
    sites = ([{'file': 'a.sv', 'line': i, 'old': '==', 'new': '!='} for i in range(5)]
             + [{'file': 'b.sv', 'line': i, 'old': '==', 'new': '!='} for i in range(5)])
    selected = select_mutants(sites, 3)
    assert len(selected) == 3
    assert [item['file'] for item in selected] == ['a.sv', 'b.sv', 'a.sv']


def test_real_mutant_is_killed_by_functional_checker(tmp_path):
    package_root = tmp_path / 'package'
    package = make_package(package_root)
    c_root = tmp_path / 'C'
    c_root.mkdir()
    (c_root / 'dut.sv').write_text(DUT)
    logs = tmp_path / 'mutation'
    report = run_functional_mutation_calibration(
        package_root, c_root, BUILD, TOOLS, logs,
        expected_revision=package.package_revision, budget=4, timeout=30,
        max_total_seconds=120,
    )
    assert report['status'] == 'completed'
    assert report['baseline_functional_result'] == 'passed'
    assert report['selected_mutants'] >= 1
    assert report['classification_counts'].get('killed', 0) >= 1
    assert report['mutation_score'] == 1.0
    assert report['mutation_score_grade'] == 'strong'
    assert report['benchmark_admitted'] is False
    assert (logs / 'functional_mutation.json').is_file()
    # Mutants are calibration evidence, not exported samples.
    assert all(item['site']['file'] == 'dut.sv' for item in report['mutants'])


def test_structural_coverage_is_measured_or_explicitly_unavailable(tmp_path):
    package_root = tmp_path / 'package'
    package = make_package(package_root)
    c_root = tmp_path / 'C'
    c_root.mkdir()
    (c_root / 'dut.sv').write_text(DUT)
    report = measure_structural_coverage(
        package_root, c_root, BUILD, TOOLS, tmp_path / 'coverage',
        expected_revision=package.package_revision, timeout=60,
    )
    assert report['status'] in {'measured', 'not_available'}
    assert report['fsm_coverage']['status'] == 'not_measured'
    if report['status'] == 'measured':
        assert report['line_counts']['total'] > 0
        assert report['line_coverage'] is not None
        assert 0.0 <= report['line_coverage'] <= 1.0
    else:
        assert report['reason']
    assert (tmp_path / 'structural_coverage.json').is_file()


def test_undetected_mutants_feed_back_and_replace_only_when_better(tmp_path, monkeypatch):
    attempt = tmp_path / 'A3'
    fm = attempt / 'functional_mutation'
    fm.mkdir(parents=True)
    (fm / 'functional_mutation.json').write_text(json.dumps({
        'mutants': [{'site': {'file': 'dut.sv', 'line': 2, 'old': '==',
                              'new': '!=', 'kind': 'operator'},
                     'classification': 'survived'}],
        'functional_scenario_coverage': {'normal_operations': {'passed': True}},
    }))
    controller = object.__new__(AgentController)
    controller.config = {'agents': {
        'functional_mutation_refine': True,
        'functional_mutation_min_score': 0.6,
        'functional_mutation_refine_attempts': 1,
    }}
    controller.attempt_dir = attempt
    controller.root = tmp_path
    controller.c_root = tmp_path / 'C'
    controller.ip = {'source': 'x', 'top_module': 'dut'}
    controller.journal_client = lambda *args, **kwargs: {}
    draft = VerificationDraft(
        status='ready', reason='baseline',
        checker_source='module checker; endmodule\n',
        functional_tests=[FunctionalTestSource(
            module='functional_tests', scenario='arithmetic',
            source='module functional_tests; endmodule\n', checked_vectors=2)],
        testbench_source='module tb; endmodule\n', sampling=['posedge clk'],
        functional_basis=[FunctionalBasis(description='spec',
                                          evidence=[{'file': 'dut.sv',
                                                     'start_line': 1,
                                                     'end_line': 1}])],
    )
    refined = draft.model_copy(update={'reason': 'revised'})

    def fake_propose(*args, **kwargs):
        assert kwargs['feedback']['diagnostic']['survived_mutants']
        return refined
    monkeypatch.setattr('rtlbench.workflow.multi_agent.runtime.propose_verification',
                        fake_propose)
    controller._prepare_verification_package = lambda *args, **kwargs: (
        'b' * 64, {}, [])
    evidence = tmp_path / 'refined_evidence.json'
    evidence.write_text('{}')
    controller._run_baseline_package = lambda *args, **kwargs: (
        {'result': {'normal_functional_result': 'passed'},
         'package_hashes': {}, 'input_hashes': {}}, evidence)
    controller._baseline_reasons = lambda report, contract: []
    controller._functional_mutation_calibration = lambda *args, **kwargs: {
        'status': 'completed', 'mutation_score': 0.9,
        'mutation_score_grade': 'strong', 'evidence': 'x'}
    result = controller._functional_mutation_refinement(
        tmp_path / 'package', {}, 'a' * 64, {}, {}, {}, tmp_path / 'logs',
        draft, {'mutation_score': 0.2, 'mutation_score_grade': 'poor',
                'evidence': 'A3/functional_mutation/functional_mutation.json'},
        {},
    )
    assert result['accepted'] is True
    assert result['original_score'] == 0.2
    assert result['refined_score'] == 0.9
    assert result['revision'] == 'b' * 64
