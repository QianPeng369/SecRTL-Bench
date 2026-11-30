"""Resolve model excerpts against source without consulting labels or guessed lines."""
from __future__ import annotations

import copy

import pytest

from eval.core.localization import resolve_localization


FILE = 'rtl/dut.v'


def resolve(output, source, *, compile_files=None, extra_sources=()):
    sources = [{'file': FILE, 'content': source}, *extra_sources]
    return resolve_localization(output, sources, compile_files or [FILE])


def candidate(excerpt, **kwargs):
    return {'file': FILE, 'source_excerpt': excerpt, **kwargs}


def coordinates(output):
    return [(item['file'], item['start_line'], item['end_line'])
            for item in output['localization']]


def assert_raw_predictions_preserved(result, original):
    """Parsed candidates may add schema defaults but must retain every reported value."""
    assert len(result['localization_raw']) == len(original['localization'])
    for raw, reported in zip(result['localization_raw'], original['localization']):
        assert {key: raw[key] for key in reported} == reported


def test_excerpt_corrects_reported_lines_and_preserves_original_prediction():
    output = {
        'localization': [candidate('  assign y = x;', start_line=35, end_line=39,
                                   description='The protected output lacks a guard.')],
        'causal_explanation': 'An untrusted request can reach the output.',
        'detection': {'has_vulnerability': True, 'cwe_ids': []},
    }
    original = copy.deepcopy(output)

    result = resolve(output, 'module dut;\n  assign y = x;\nendmodule\n')

    assert coordinates(result) == [(FILE, 2, 2)]
    assert result['localization'][0]['description'] == output['localization'][0]['description']
    assert_raw_predictions_preserved(result, output)
    assert result['causal_explanation'] == output['causal_explanation']
    assert result['detection'] == output['detection']
    assert result['localization_resolution']['method'] == 'source_excerpt'
    assert result['localization_resolution']['all_resolved'] is True
    item = result['localization_resolution']['items'][0]
    assert item['status'] == 'exact'
    assert item['candidate_count'] == 1
    assert item['resolved_start_line'] == item['resolved_end_line'] == 2
    assert output == original


@pytest.mark.parametrize('line_ending', ['\n', '\r\n'])
@pytest.mark.parametrize('trailing_newline', [False, True])
def test_multiline_excerpt_handles_source_newlines_and_eof(line_ending, trailing_newline):
    source = line_ending.join(['module dut;', '  assign y = x;', 'endmodule'])
    if trailing_newline:
        source += line_ending
    output = {'localization': [candidate('  assign y = x;\r\nendmodule\r\n')]}

    result = resolve(output, source)

    assert coordinates(result) == [(FILE, 2, 3)]
    assert result['localization_resolution']['items'][0]['status'] == 'exact'


def test_context_disambiguates_repeated_code_without_expanding_target_range():
    source = (
        'if (first_request) begin\n'
        '  assign y = x;\n'
        'end\n'
        'if (second_request) begin\n'
        '  assign y = x;\n'
        'end\n'
    )
    output = {'localization': [candidate(
        '  assign y = x;', context_before='if (second_request) begin', context_after='end'
    )]}

    result = resolve(output, source)

    assert coordinates(result) == [(FILE, 5, 5)]
    item = result['localization_resolution']['items'][0]
    assert item['status'] == 'exact'
    assert item['candidate_count'] == 1


def test_duplicate_excerpt_remains_ambiguous_despite_exact_reported_coordinate():
    output = {'localization': [candidate('  assign y = x;', start_line=4, end_line=4)]}
    source = 'module dut;\n  assign y = x;\n// another block\n  assign y = x;\nendmodule\n'

    result = resolve(output, source)

    assert result['localization'] == []
    assert_raw_predictions_preserved(result, output)
    diagnostics = result['localization_resolution']
    assert diagnostics['total'] == 1
    assert diagnostics['resolved'] == 0
    assert diagnostics['all_resolved'] is False
    assert diagnostics['items'][0]['status'] == 'ambiguous'
    assert diagnostics['items'][0]['candidate_count'] == 2


def test_context_must_be_adjacent_to_target_excerpt():
    source = '// first block\n// intervening line\n  assign y = x;\nendmodule\n'
    output = {'localization': [candidate('  assign y = x;', context_before='// first block')]}

    result = resolve(output, source)

    assert result['localization'] == []
    assert result['localization_resolution']['items'][0]['status'] == 'not_found'


def test_indentation_only_fallback_is_explicit():
    output = {'localization': [candidate('assign y = x;\nend', context_before='if (req) begin')]}
    source = '  if (req) begin\n\tassign y = x;  \n  end\n'

    result = resolve(output, source)

    assert coordinates(result) == [(FILE, 2, 3)]
    assert result['localization_resolution']['items'][0]['status'] == 'whitespace_normalized'


@pytest.mark.parametrize('excerpt', [
    'assign y=x;',  # Internal spaces are not stripped by the fallback.
    'assign y = z;',  # A changed identifier must not be fuzzily matched.
    'assign y = x; // assumed missing guard',  # Added explanation is not source.
    '2: assign y = x;',  # Model-added line numbers are not source.
    'assign y = ...;',  # Elisions are not an exact excerpt.
    'y = x;',  # Excerpts identify complete source lines, not substrings.
])
def test_changed_tokens_or_nonliteral_excerpts_are_unresolved(excerpt):
    output = {'localization': [candidate(excerpt, start_line=2, end_line=2)]}

    result = resolve(output, 'module dut;\nassign y = x;\nendmodule\n')

    assert result['localization'] == []
    assert result['localization_resolution']['all_resolved'] is False
    assert result['localization_resolution']['items'][0]['status'] == 'not_found'


def test_whitespace_normalization_does_not_choose_among_duplicate_matches():
    output = {'localization': [candidate('assign y = x;', start_line=2, end_line=2)]}
    source = 'module dut;\n  assign y = x;\n\tassign y = x;\nendmodule\n'

    result = resolve(output, source)

    assert result['localization'] == []
    assert result['localization_resolution']['items'][0]['status'] == 'ambiguous'
    assert result['localization_resolution']['items'][0]['candidate_count'] == 2


def test_exact_match_precedes_indentation_fallback():
    source = 'module dut;\n  assign y = x;\nassign y = x;\nendmodule\n'
    result = resolve({'localization': [candidate('assign y = x;')]}, source)

    assert coordinates(result) == [(FILE, 3, 3)]
    assert result['localization_resolution']['items'][0]['status'] == 'exact'


def test_only_compile_files_can_be_reported_even_if_other_source_contains_excerpt():
    output = {'localization': [
        {'file': 'rtl/header.vh', 'source_excerpt': 'assign y = x;'},
        {'file': 'rtl/missing.v', 'source_excerpt': 'assign y = x;'},
    ]}
    result = resolve(output, 'module dut;\nendmodule\n', extra_sources=[
        {'file': 'rtl/header.vh', 'content': 'assign y = x;\n'}
    ])

    assert result['localization'] == []
    assert [item['status'] for item in result['localization_resolution']['items']] == [
        'invalid_file', 'invalid_file'
    ]


def test_success_and_failure_diagnostics_retain_prediction_order():
    output = {'localization': [
        candidate('assign y = x;'),
        candidate('assign y = missing;', start_line=2, end_line=2),
        candidate('endmodule'),
    ]}

    result = resolve(output, 'module dut;\nassign y = x;\nendmodule\n')

    assert coordinates(result) == [(FILE, 2, 2), (FILE, 3, 3)]
    assert_raw_predictions_preserved(result, output)
    diagnostics = result['localization_resolution']
    assert diagnostics['total'] == 3
    assert diagnostics['resolved'] == 2
    assert diagnostics['all_resolved'] is False
    assert [item['index'] for item in diagnostics['items']] == [0, 1, 2]
    assert [item['status'] for item in diagnostics['items']] == ['exact', 'not_found', 'exact']


@pytest.mark.parametrize('raw', [
    {'localization': [candidate('assign y = x;', start_line=400, end_line=400)]},
    {'localization': [candidate('does not exist', start_line=2, end_line=2)]},
])
def test_saved_normalized_outputs_resolve_idempotently_from_raw_candidates(raw):
    source = 'module dut;\nassign y = x;\nendmodule\n'
    once = resolve(raw, source)
    before = copy.deepcopy(once)

    twice = resolve(once, source)

    assert twice == once
    assert once == before
