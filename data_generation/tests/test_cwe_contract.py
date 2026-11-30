import pytest

from rtlbench.agents.cwe_contract import (
    ContractAssessment, ContractFeasibility, assess_contract,
)


def test_assessment_accepts_missing_capabilities_at_assessment_level():
    value = ContractAssessment(
        cwe_id='CWE-200', status='unsupported', reason='requires physical evidence',
        missing_capabilities=['gate-level timing'])
    assert value.missing_capabilities == ['gate-level timing']


def test_feasibility_joins_list_rationale():
    value = ContractFeasibility(
        controllable=True, reachable=True, observable=True, tool_supported=True,
        violation_injectable=True, rationale='bounded simulation',
        coordination_rationale=['two modules', 'shared pointer'])
    assert value.coordination_rationale == 'two modules; shared pointer'


def profile():
    return {'assets': [{'asset_id': 'asset_1', 'name': 'key_o',
                        'rtl_signals': ['key_o'], 'evidence': [],
                        'confidence': 'inferred', 'reason': 'test'}]}


def candidate():
    return {'cwe_id': 'CWE-200', 'name': 'Exposure', 'retrieval_score': 1.0}


def response(cwe='CWE-200', status='supported'):
    value = {'cwe_id': cwe, 'status': status, 'reason': 'source evidence'}
    if status == 'supported':
        value['feasibility'] = {
            'controllable': True, 'reachable': True, 'observable': True, 'tool_supported': True,
            'violation_injectable': True, 'mutation_family': 'drop a validity guard',
            'rationale': 'declared read triggers the property in bounded simulation',
        }
        value['contract'] = {
            'cwe_id': cwe, 'assets': ['asset_1'], 'threat_model': 'local requester',
            'environment_assumptions': ['normal clock'],
            'normal_behavior': ['read data'], 'trigger_conditions': ['read key'],
            'security_property': 'key is not observable',
            'observations': ['read response'], 'expected_asset_impact': 'key disclosure',
            'evidence': [{'file': 'dut.sv', 'start_line': 1, 'end_line': 1}],
            'verification_scope': 'declared reads',
        }
    return value


def setup(tmp_path):
    (tmp_path / 'dut.sv').write_text('module dut; endmodule\n')
    return tmp_path


def test_supported_contract_requires_native_asset_and_source_evidence(tmp_path):
    calls = []
    def client(*args, **kwargs):
        kwargs['consume_attempt'](); calls.append(1); return {'output': response(), 'attempts': 1, 'events': []}
    result = assess_contract({}, setup(tmp_path), profile(), candidate(), ['dut.sv'],
                            consume_attempt=lambda: calls.append('budget'), client=client)
    assert result['assessment']['status'] == 'supported'
    assert result['benchmark_admitted'] is False
    assert calls == ['budget', 1]


def test_unknown_asset_is_rejected(tmp_path):
    value = response()
    value['contract']['assets'] = ['asset_9']
    with pytest.raises(ValueError, match='unknown assets'):
        assess_contract({}, setup(tmp_path), profile(), candidate(), ['dut.sv'],
                        consume_attempt=lambda: None,
                        client=lambda *a, **k: {'output': value, 'attempts': 1, 'events': []})


def test_wrong_cwe_is_rejected(tmp_path):
    with pytest.raises(ValueError, match='outside requested'):
        assess_contract({}, setup(tmp_path), profile(), candidate(), ['dut.sv'],
                        consume_attempt=lambda: None,
                        client=lambda *a, **k: {'output': response('CWE-119'), 'attempts': 1, 'events': []})


def test_needs_context_has_no_contract(tmp_path):
    value = response(status='needs_context')
    result = assess_contract({}, setup(tmp_path), profile(), candidate(), ['dut.sv'],
                             consume_attempt=lambda: None,
                             client=lambda *a, **k: {'output': value, 'attempts': 1, 'events': []})
    assert result['assessment']['contract'] is None


@pytest.mark.parametrize('span', [
    {'file': 'other.sv', 'start_line': 1, 'end_line': 1},
    {'file': 'dut.sv', 'start_line': 1, 'end_line': 2},
    {'file': '../dut.sv', 'start_line': 1, 'end_line': 1},
])
def test_unavailable_or_out_of_range_evidence_is_rejected(tmp_path, span):
    value = response()
    value['contract']['evidence'] = [span]
    with pytest.raises(ValueError, match='source'):
        assess_contract({}, setup(tmp_path), profile(), candidate(), ['dut.sv'],
                        consume_attempt=lambda: None,
                        client=lambda *a, **k: {'output': value, 'attempts': 1, 'events': []})


def test_duplicate_assessment_verification_scope_is_accepted(tmp_path):
    value = response()
    value['verification_scope'] = value['contract']['verification_scope']
    result = assess_contract({}, setup(tmp_path), profile(), candidate(), ['dut.sv'],
                             consume_attempt=lambda: None,
                             client=lambda *a, **k: {'output': value, 'attempts': 1, 'events': []})
    assert result['assessment']['verification_scope'] == 'declared reads'


def test_conflicting_assessment_verification_scope_is_ignored(tmp_path):
    value = response()
    value['verification_scope'] = 'a different scope'
    result = assess_contract({}, setup(tmp_path), profile(), candidate(), ['dut.sv'],
                             consume_attempt=lambda: None,
                             client=lambda *a, **k: {'output': value, 'attempts': 1, 'events': []})
    assert result['assessment']['contract']['verification_scope'] == 'declared reads'


def test_assessment_verification_scope_without_contract_is_ignored(tmp_path):
    value = response(status='needs_context')
    value['verification_scope'] = 'declared reads'
    result = assess_contract({}, setup(tmp_path), profile(), candidate(), ['dut.sv'],
                             consume_attempt=lambda: None,
                             client=lambda *a, **k: {'output': value, 'attempts': 1, 'events': []})
    assert result['assessment']['contract'] is None


def test_supported_contract_requires_feasibility(tmp_path):
    value = response()
    value.pop('feasibility')
    with pytest.raises(ValueError, match='feasibility'):
        assess_contract({}, setup(tmp_path), profile(), candidate(), ['dut.sv'],
                        consume_attempt=lambda: None,
                        client=lambda *a, **k: {'output': value, 'attempts': 1, 'events': []})


def test_review_cwes_drops_duplicate_and_unknown_assessments(tmp_path):
    from rtlbench.agents.runtime import review_cwes

    root = setup(tmp_path)
    value = response()
    unknown = dict(value, cwe_id='CWE-9999', contract=None, status='not_applicable')
    analysis = {'assets': [{'asset_id': 'asset_1', 'name': 'key_o', 'evidence': []}],
                'trust_boundaries': []}
    ip = {'top_module': 'dut', 'function': 'test DUT',
          'build': {'top_module': 'dut', 'compile_files': ['dut.sv'], 'header_files': [],
                    'iverilog': {'language_mode': '2012'}}}
    result = review_cwes(
        root, ip, analysis, [candidate()], {},
        client=lambda *a, **k: {'output': {'assessments': [value, value, unknown],
                                           'preferred_cwe': 'CWE-200'}},
        consume_attempt=lambda: None)
    assert len(result['assessments']) == 1
    assert result['contract']['cwe_id'] == 'CWE-200'
    assert {item['reason'] for item in result['assessment_rejections']} == {'duplicate',
                                                                            'not_retrieved'}


def test_review_cwes_drops_an_explicitly_infeasible_contract(tmp_path):
    from rtlbench.agents.runtime import review_cwes

    root = setup(tmp_path)
    value = response()
    value['feasibility'] = {
        'controllable': True, 'reachable': False, 'observable': True, 'tool_supported': True,
        'violation_injectable': True,
        'rationale': 'the trigger depends on a disabled upstream feature',
        'missing_capabilities': ['enable feature is tied off in this configuration'],
    }
    analysis = {'assets': [{'asset_id': 'asset_1', 'name': 'key_o', 'evidence': []}],
                'trust_boundaries': []}
    ip = {'top_module': 'dut', 'function': 'test DUT',
          'build': {'top_module': 'dut', 'compile_files': ['dut.sv'], 'header_files': [],
                    'iverilog': {'language_mode': '2012'}}}
    result = review_cwes(
        root, ip, analysis, [candidate()], {},
        client=lambda *a, **k: {'output': {'assessments': [value], 'preferred_cwe': 'CWE-200'}},
        consume_attempt=lambda: None)
    assert result['contract'] is None
    assert result['contracts'] == []
    assert result['assessments'][0]['status'] == 'unsupported'
    assert result['feasibility_rejected'][0]['cwe_id'] == 'CWE-200'
    assert result['feasibility_rejected'][0]['missing_capabilities']


def test_review_cwes_compacts_prompt_candidates_without_mutating_retrieval(tmp_path):
    import json
    from rtlbench.agents.runtime import review_cwes

    root = setup(tmp_path)
    original = dict(candidate(), **{
        'demonstrative examples': 'C example\n' * 600,
        'extended_description': 'D' * 5000,
        'matched_terms': ['term'] * 500,
        'retrieval_method': 'lexical',
    })
    analysis = {'assets': [{'asset_id': 'asset_1', 'name': 'key_o', 'evidence': []}],
                'trust_boundaries': []}
    ip = {'top_module': 'dut', 'function': 'test DUT',
          'build': {'top_module': 'dut', 'compile_files': ['dut.sv'], 'header_files': [],
                    'iverilog': {'language_mode': '2012'}}}
    captured = {}

    def client(config, messages, **kwargs):
        captured['messages'] = messages
        return {'output': {'assessments': [response()], 'preferred_cwe': 'CWE-200'},
                'attempts': 1, 'events': []}

    review_cwes(root, ip, analysis, [original], {},
                client=client, consume_attempt=lambda: None)
    view = json.loads(captured['messages'][1]['content'])['candidates'][0]
    assert view['cwe_id'] == 'CWE-200'
    assert len(view['demonstrative examples']) < 1000
    assert len(view['extended_description']) < 4000
    assert 'matched_terms' not in view
    assert 'retrieval_method' not in view
    # Prompt compaction must not alter the retrieval evidence object itself.
    assert original['demonstrative examples'] == 'C example\n' * 600
    assert original['matched_terms'] == ['term'] * 500


def test_review_cwes_uses_feedback_preferred_class(tmp_path):
    from rtlbench.agents.runtime import review_cwes

    root = setup(tmp_path)
    analysis = {'assets': [{'asset_id': 'asset_1', 'name': 'key_o', 'evidence': []}],
                'trust_boundaries': []}
    ip = {'top_module': 'dut', 'function': 'test DUT',
          'build': {'top_module': 'dut', 'compile_files': ['dut.sv'], 'header_files': [],
                    'iverilog': {'language_mode': '2012'}}}
    captured = {}

    def client(config, messages, **kwargs):
        captured['messages'] = messages
        return {'output': {'assessments': [response()], 'preferred_cwe': 'CWE-200'},
                'attempts': 1, 'events': []}

    review_cwes(root, ip, analysis, [candidate()], {},
                feedback={'preferred_vulnerability_class': 'legal_input_functional_violation'},
                client=client, consume_attempt=lambda: None)
    assert 'protocol-legal trigger' in captured['messages'][0]['content']


def test_review_cwes_numbers_source_and_renames_ast_ids(tmp_path):
    import json
    from rtlbench.agents.runtime import review_cwes

    root = setup(tmp_path)
    analysis = {
        'assets': [{'asset_id': 'asset_1', 'name': 'key_o', 'evidence': []}],
        'trust_boundaries': [],
        'structure_context': {'modules': [{'name': 'dut', 'ast_id': 531}]},
    }
    ip = {'top_module': 'dut', 'function': 'test DUT',
          'build': {'top_module': 'dut', 'compile_files': ['dut.sv'], 'header_files': [],
                    'iverilog': {'language_mode': '2012'}}}
    captured = {}

    def client(config, messages, **kwargs):
        captured['messages'] = messages
        return {'output': {'assessments': [response()], 'preferred_cwe': 'CWE-200'},
                'attempts': 1, 'events': []}

    review_cwes(root, ip, analysis, [candidate()], {},
                client=client, consume_attempt=lambda: None)
    context = json.loads(captured['messages'][1]['content'])
    source = context['source_context']
    assert source['sources'][0]['content'].startswith('    1: ')
    assert source['line_counts']['dut.sv'] == 1
    assert 'ast_id' not in json.dumps(context['analysis'])
    assert 'ast_node_id' in json.dumps(context['analysis'])
    assert 'ast_node_id' in captured['messages'][0]['content']
