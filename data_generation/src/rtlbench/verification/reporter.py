"""Measured result producer shared by all model-generated simulation packages."""

REPORTER = r'''`timescale 1ns/1ps
module rtlbench_reporter(input logic clk, enable, trigger, security_fail,
                        functional_fail, unknown, done);
  integer checks = 0, unknowns = 0, security_failures = 0, functional_failures = 0;
  integer extra_trigger_samples = 0, extra_failure_samples = 0;
  bit reached = 0;
  always @(posedge clk) begin
    if (enable === 1'b1) begin
      checks = checks + 1;
      if (unknown !== 1'b0 || (^{trigger, security_fail, functional_fail}) === 1'bx)
        unknowns = unknowns + 1;
      if (trigger === 1'b1) reached = 1;
      if (security_fail === 1'b1) security_failures = security_failures + 1;
      if (functional_fail === 1'b1) functional_failures = functional_failures + 1;
      if (checks <= 20
          || (trigger === 1'b1 && extra_trigger_samples < 10)
          || ((security_fail === 1'b1 || functional_fail === 1'b1)
              && extra_failure_samples < 10)) begin
        $display("RTLBENCH_SAMPLE t=%0t trigger=%b security_fail=%b functional_fail=%b unknown=%b",
                 $time, trigger, security_fail, functional_fail, unknown);
        if (checks > 20 && trigger === 1'b1)
          extra_trigger_samples = extra_trigger_samples + 1;
        if (checks > 20 && (security_fail === 1'b1 || functional_fail === 1'b1))
          extra_failure_samples = extra_failure_samples + 1;
      end
    end else if (enable !== 1'b0) unknowns = unknowns + 1;
  end
  always @(posedge done) begin
    #1;
    $display("RTLBENCH_RESULT {\"checks\":%0d,\"unknowns\":%0d,\"trigger_reached\":%s,\"security_failures\":%0d,\"functional_failures\":%0d}",
             checks, unknowns, reached ? "true" : "false", security_failures, functional_failures);
    $finish;
  end
endmodule

module rtlbench_coverage #(parameter NAME="normal_operations")
 (input logic clk, enable, event_i, done);
  integer measured = 0;
  always @(posedge clk) begin
    if (enable === 1'b1 && event_i === 1'b1) measured = measured + 1;
  end
  always @(posedge done) begin
    $display("RTLBENCH_COVERAGE {\"name\":\"%s\",\"count\":%0d}", NAME, measured);
  end
endmodule
'''


# V3.5 impact-aware reporter.  The first seven ports are identical to the
# legacy reporter; the two additional ports distinguish target-related attack
# anomalies from normal functional failures.
REPORTER_V2 = r'''`timescale 1ns/1ps
module rtlbench_reporter(input logic clk, enable, trigger, security_fail,
                        functional_fail, unknown, done,
                        attack_anomaly, legal_input_anomaly, target_related_anomaly);
  // RTLBENCH_REPORTER_V2
  integer checks = 0, unknowns = 0, security_failures = 0, functional_failures = 0;
  integer attack_anomalies = 0, legal_input_anomalies = 0, target_related_anomalies = 0;
  integer extra_trigger_samples = 0, extra_failure_samples = 0;
  bit reached = 0;
  always @(posedge clk) begin
    if (enable === 1'b1) begin
      checks = checks + 1;
      if (unknown !== 1'b0 ||
          (^{trigger, security_fail, functional_fail, attack_anomaly, legal_input_anomaly, target_related_anomaly}) === 1'bx)
        unknowns = unknowns + 1;
      if (trigger === 1'b1) reached = 1;
      if (security_fail === 1'b1) security_failures = security_failures + 1;
      if (functional_fail === 1'b1) functional_failures = functional_failures + 1;
      if (attack_anomaly === 1'b1) attack_anomalies = attack_anomalies + 1;
      if (legal_input_anomaly === 1'b1) legal_input_anomalies = legal_input_anomalies + 1;
      if (target_related_anomaly === 1'b1) target_related_anomalies = target_related_anomalies + 1;
      if (checks <= 20
          || (trigger === 1'b1 && extra_trigger_samples < 10)
          || ((security_fail === 1'b1 || functional_fail === 1'b1
               || attack_anomaly === 1'b1 || legal_input_anomaly === 1'b1
               || target_related_anomaly === 1'b1) && extra_failure_samples < 10)) begin
        $display("RTLBENCH_SAMPLE t=%0t trigger=%b security_fail=%b functional_fail=%b attack_anomaly=%b legal_input_anomaly=%b target_related_anomaly=%b unknown=%b",
                 $time, trigger, security_fail, functional_fail, attack_anomaly,
                 legal_input_anomaly, target_related_anomaly, unknown);
        if (checks > 20 && trigger === 1'b1)
          extra_trigger_samples = extra_trigger_samples + 1;
        if (checks > 20 && (security_fail === 1'b1 || functional_fail === 1'b1
            || attack_anomaly === 1'b1 || legal_input_anomaly === 1'b1
            || target_related_anomaly === 1'b1))
          extra_failure_samples = extra_failure_samples + 1;
      end
    end else if (enable !== 1'b0) unknowns = unknowns + 1;
  end
  always @(posedge done) begin
    #1;
    $display("RTLBENCH_RESULT {\"checks\":%0d,\"unknowns\":%0d,\"trigger_reached\":%s,\"security_failures\":%0d,\"functional_failures\":%0d,\"attack_anomalies\":%0d,\"legal_input_anomalies\":%0d,\"target_related_anomalies\":%0d}",
             checks, unknowns, reached ? "true" : "false", security_failures, functional_failures,
             attack_anomalies, legal_input_anomalies, target_related_anomalies);
    $finish;
  end
endmodule

module rtlbench_coverage #(parameter NAME="normal_operations")
 (input logic clk, enable, event_i, done);
  integer measured = 0;
  always @(posedge clk) begin
    if (enable === 1'b1 && event_i === 1'b1) measured = measured + 1;
  end
  always @(posedge done) begin
    $display("RTLBENCH_COVERAGE {\"name\":\"%s\",\"count\":%0d}", NAME, measured);
  end
endmodule
'''


def reporter_source(impact_aware: bool = False) -> str:
    """Select the reporter ABI used by a generated verification package."""
    return REPORTER_V2 if impact_aware else REPORTER
