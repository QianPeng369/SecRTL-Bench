from rtlbench.verification.worker import _bound_parameter, _parameter_equal


def test_sized_literals_compare_by_value():
    assert _parameter_equal("1'b1", '1')
    assert _parameter_equal("4'hF", '15')
    assert _parameter_equal("8'd7", '7')
    assert _parameter_equal("1'b0", '1') is False
    assert _parameter_equal('ENABLED', 'ENABLED')


def test_bound_parameter_extracts_expression():
    text = ".EnableRacl(1'b1), .Width(8)"
    assert _bound_parameter(text, 'EnableRacl') == "1'b1"
    assert _bound_parameter(text, 'Width') == '8'
    assert _bound_parameter(text, 'Missing') is None
