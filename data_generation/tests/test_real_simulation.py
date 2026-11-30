from pathlib import Path
from rtlbench.verification.simulation import run_simulation
from rtlbench.verification.calibration import calibrate


def test_real_simulation_checker_fixture(tmp_path):
    source = tmp_path / 'fixture.sv'
    source.write_text('''module fixture;
reg clk = 0;
reg enable = 0;
reg [7:0] data = 0;
reg [7:0] q = 0;
integer checks = 0;
integer failures = 0;
always @(posedge clk) if (enable) q <= data;
initial begin
  enable = 1; data = 8'h42;
  #5 clk = 1;
  #2 checks = checks + 1;
  if (q !== 8'h42) failures = failures + 1;
  $display("RTLBENCH_RESULT {\\"checks\\":%0d,\\"unknowns\\":0,\\"trigger_reached\\":true,\\"security_failures\\":0,\\"functional_failures\\":%0d}", checks, failures);
  $finish;
end
endmodule
''')
    tools = Path('/root/Project/oss-cad-suite/bin')
    report = run_simulation(tools, tmp_path, {
        'top_module': 'fixture', 'compile_files': ['fixture.sv'],
        'iverilog': {'language_mode': '2012'},
    }, tmp_path / 'logs')
    assert report['compile']['execution_status'] == 'completed'
    assert report['simulation']['execution_status'] == 'completed'
    assert report['result']['functional_result'] == 'passed'
    assert report['result']['checks'] == 1
    assert report['benchmark_admitted'] is False
    # This software fixture is not a security contract or benchmark sample.


def test_real_checker_detects_deliberate_observation_challenge(tmp_path):
    source = '''module fixture;
reg observed = 0;
integer failures = 0;
initial begin
  #1;
  if (observed !== 0) failures = failures + 1;
  $display("RTLBENCH_RESULT {\\"checks\\":1,\\"unknowns\\":0,\\"trigger_reached\\":true,\\"security_failures\\":%0d,\\"functional_failures\\":0}", failures);
  $finish;
end
endmodule
'''
    declaration = {'top_module': 'fixture', 'compile_files': ['fixture.sv'],
                   'iverilog': {'language_mode': '2012'}}
    reports = []
    for name, text in [('baseline', source),
                       ('challenge', source.replace('observed = 0', 'observed = 1'))]:
        root = tmp_path / name
        root.mkdir()
        (root / 'fixture.sv').write_text(text)
        reports.append(run_simulation(Path('/root/Project/oss-cad-suite/bin'),
                                      root, declaration, root / 'logs'))
    assert reports[0]['result']['property_result'] == 'no_violation_observed'
    assert reports[1]['result']['property_result'] == 'violated'
    result = calibrate(*reports)
    assert result['execution_calibrated'] is True
    assert result['checker_validated'] is False
    assert result['benchmark_admitted'] is False
