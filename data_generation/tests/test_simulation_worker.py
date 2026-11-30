import pytest
from pathlib import Path

from rtlbench.verification.reporter import REPORTER_V2
from rtlbench.verification.simulation import run_simulation


TOOLS = Path('/root/Project/oss-cad-suite/bin')


def build():
    return {'top_module': 'fixture', 'compile_files': ['fixture.sv'],
            'iverilog': {'language_mode': '2012'}}


def test_compile_error_never_runs_simulation(tmp_path):
    (tmp_path / 'fixture.sv').write_text('not valid Verilog;')
    report = run_simulation(TOOLS, tmp_path, build(), tmp_path / 'logs')
    assert report['compile']['execution_status'] == 'tool_error'
    assert report['simulation'] is None
    assert report['result']['property_result'] == 'not_run'
    assert report['result']['functional_result'] == 'not_run'


def test_failure_context_is_bounded_and_optional():
    from rtlbench.verification.simulation import parse_result
    parsed = parse_result(
        'RTLBENCH_FAIL {"signal":"state","expected":"IDLE","observed":"BAD","input":"0x55"}\n'
        'RTLBENCH_FAIL not-json\n'
        'RTLBENCH_RESULT {"checks":2,"unknowns":0,"trigger_reached":true,'
        '"security_failures":1,"functional_failures":0}')
    assert parsed.failure_context == [{
        'signal': 'state', 'expected': 'IDLE', 'observed': 'BAD', 'input': '0x55'}]
    missing = parse_result(
        'RTLBENCH_RESULT {"checks":1,"unknowns":0,"trigger_reached":true,'
        '"security_failures":0,"functional_failures":0}')
    assert missing.failure_context == []


def test_normal_exit_without_record_is_inconclusive(tmp_path):
    (tmp_path / 'fixture.sv').write_text('module fixture; initial $finish; endmodule')
    report = run_simulation(TOOLS, tmp_path, build(), tmp_path / 'logs')
    assert report['simulation']['execution_status'] == 'completed'
    assert report['result']['property_result'] == 'inconclusive'


def test_timeout_discards_printed_record(tmp_path):
    (tmp_path / 'fixture.sv').write_text('''module fixture;
initial begin
  $display("RTLBENCH_RESULT {\\"checks\\":1,\\"unknowns\\":0,\\"trigger_reached\\":true,\\"security_failures\\":0,\\"functional_failures\\":0}");
  forever #1;
end
endmodule
''')
    report = run_simulation(TOOLS, tmp_path, build(), tmp_path / 'logs', timeout=0.2)
    assert report['simulation']['execution_status'] == 'timeout'
    assert report['result']['property_result'] == 'not_run'
    assert report['result']['functional_result'] == 'not_run'


def test_source_escape_is_rejected(tmp_path):
    declaration = build()
    declaration['compile_files'] = ['../outside.sv']
    with pytest.raises(ValueError):
        run_simulation(TOOLS, tmp_path, declaration, tmp_path / 'logs')


def test_v2_reporter_measures_target_related_attack_anomaly(tmp_path):
    (tmp_path / 'rtlbench_reporter.sv').write_text(REPORTER_V2)
    (tmp_path / 'fixture.sv').write_text('''`timescale 1ns/1ps
module rtlbench_tb;
  reg clk = 0; always #5 clk = ~clk;
  reg enable = 1, trigger = 1, security_fail = 1, functional_fail = 0, unknown = 0;
  reg attack_anomaly = 1, legal_input_anomaly = 0, target_related_anomaly = 1, done = 0;
  rtlbench_reporter reporter(.clk(clk), .enable(enable), .trigger(trigger),
    .security_fail(security_fail), .functional_fail(functional_fail), .unknown(unknown),
    .done(done), .attack_anomaly(attack_anomaly),
    .legal_input_anomaly(legal_input_anomaly),
    .target_related_anomaly(target_related_anomaly));
  initial begin
    repeat (3) @(negedge clk);
    done = 1;
  end
endmodule
''')
    declaration = {'top_module': 'rtlbench_tb',
                   'compile_files': ['fixture.sv', 'rtlbench_reporter.sv'],
                   'iverilog': {'language_mode': '2012'}}
    report = run_simulation(TOOLS, tmp_path, declaration, tmp_path / 'logs')
    result = report['result']
    assert report['simulation']['execution_status'] == 'completed'
    assert result['property_result'] == 'violated'
    assert result['normal_functional_result'] == 'passed'
    assert result['functional_impact_type'] == 'target_related_anomaly'
    assert result['attack_functional_anomalies'] == 3
    assert result['target_related_functional_anomalies'] == 3


def test_v2_reporter_measures_legal_input_functional_violation(tmp_path):
    (tmp_path / 'rtlbench_reporter.sv').write_text(REPORTER_V2)
    (tmp_path / 'fixture.sv').write_text('''`timescale 1ns/1ps
module rtlbench_tb;
  reg clk = 0; always #5 clk = ~clk;
  reg enable = 1, trigger = 1, security_fail = 1, functional_fail = 1, unknown = 0;
  reg attack_anomaly = 0, legal_input_anomaly = 1, target_related_anomaly = 1, done = 0;
  rtlbench_reporter reporter(.clk(clk), .enable(enable), .trigger(trigger),
    .security_fail(security_fail), .functional_fail(functional_fail), .unknown(unknown),
    .done(done), .attack_anomaly(attack_anomaly),
    .legal_input_anomaly(legal_input_anomaly),
    .target_related_anomaly(target_related_anomaly));
  initial begin
    repeat (3) @(negedge clk);
    done = 1;
  end
endmodule
''')
    declaration = {'top_module': 'rtlbench_tb',
                   'compile_files': ['fixture.sv', 'rtlbench_reporter.sv'],
                   'iverilog': {'language_mode': '2012'}}
    report = run_simulation(TOOLS, tmp_path, declaration, tmp_path / 'logs')
    result = report['result']
    assert result['normal_functional_result'] == 'failed'
    assert result['legal_input_anomalies'] == 3
    assert result['target_related_functional_anomalies'] == 3
    assert result['functional_impact_type'] == 'target_related_anomaly'
    assert result['target_related_claimed'] is True


def test_reporter_prints_trigger_samples_after_the_first_twenty(tmp_path):
    (tmp_path / 'rtlbench_reporter.sv').write_text(REPORTER_V2)
    (tmp_path / 'fixture.sv').write_text('''`timescale 1ns/1ps
module rtlbench_tb;
  reg clk = 0; always #5 clk = ~clk;
  reg enable = 1, trigger = 0, security_fail = 0, functional_fail = 0, unknown = 0;
  reg attack_anomaly = 0, legal_input_anomaly = 0, target_related_anomaly = 0, done = 0;
  rtlbench_reporter reporter(.clk(clk), .enable(enable), .trigger(trigger),
    .security_fail(security_fail), .functional_fail(functional_fail), .unknown(unknown),
    .done(done), .attack_anomaly(attack_anomaly),
    .legal_input_anomaly(legal_input_anomaly),
    .target_related_anomaly(target_related_anomaly));
  initial begin
    repeat (25) @(negedge clk);
    trigger = 1;
    repeat (3) @(negedge clk);
    trigger = 0;
    @(negedge clk);
    done = 1;
  end
endmodule
''')
    declaration = {'top_module': 'rtlbench_tb',
                   'compile_files': ['fixture.sv', 'rtlbench_reporter.sv'],
                   'iverilog': {'language_mode': '2012'}}
    report = run_simulation(TOOLS, tmp_path, declaration, tmp_path / 'logs')
    assert report['simulation']['execution_status'] == 'completed'
    assert report['result']['trigger_reached'] is True
    log = Path(report['simulation']['stdout']).read_text()
    assert 'trigger=1' in log


def test_new_reporter_compiles_under_verilator(tmp_path):
    (tmp_path / 'rtlbench_reporter.sv').write_text(REPORTER_V2)
    (tmp_path / 'fixture.sv').write_text('''`timescale 1ns/1ps
module rtlbench_tb;
  reg clk = 0; always #5 clk = ~clk;
  reg enable = 1, trigger = 0, security_fail = 0, functional_fail = 0, unknown = 0;
  reg attack_anomaly = 0, legal_input_anomaly = 0, target_related_anomaly = 0, done = 0;
  rtlbench_reporter reporter(.clk(clk), .enable(enable), .trigger(trigger),
    .security_fail(security_fail), .functional_fail(functional_fail), .unknown(unknown),
    .done(done), .attack_anomaly(attack_anomaly),
    .legal_input_anomaly(legal_input_anomaly),
    .target_related_anomaly(target_related_anomaly));
  initial begin
    repeat (25) @(negedge clk);
    trigger = 1;
    repeat (3) @(negedge clk);
    trigger = 0;
    @(negedge clk);
    done = 1;
  end
endmodule
''')
    declaration = {'top_module': 'rtlbench_tb',
                   'compile_files': ['fixture.sv', 'rtlbench_reporter.sv'],
                   'verilator': {}}
    report = run_simulation(TOOLS, tmp_path, declaration, tmp_path / 'logs',
                            backend='verilator')
    assert report['simulation']['execution_status'] == 'completed'
    assert report['result']['trigger_reached'] is True
    log = Path(report['simulation']['stdout']).read_text()
    assert 'trigger=1' in log
