from pathlib import Path

from rtlbench.agents.runtime import Edit, PatchProposal, edits_to_patch
from rtlbench.agents.cwe_contract import ContractFeasibility
from rtlbench.analysis.complexity import (
    analyze_patch_complexity, select_injection_strategy, strategy_matches_complexity,
)
from rtlbench.analysis.hierarchy import analyze_hierarchy
from rtlbench.workflow.ablation import group_edits
from rtlbench.workflow.multi_agent import (
    forced_strategy_allows, baseline_retry_constraint, provider_failure_retryable,
    _is_infrastructure_failure,
)


def _write(root: Path, name: str, text: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def _build() -> dict:
    return {'top_module': 'top', 'compile_files': ['rtl/top.sv', 'rtl/child.sv'],
            'header_files': [], 'resources': []}


def _sources(root: Path) -> None:
    _write(root, 'rtl/top.sv',
           'module top(input logic a, input logic c, output logic b);\n'
           '  child u_child(.a(a), .c(c), .b(b));\n'
           'endmodule\n')
    _write(root, 'rtl/child.sv',
           'module child(input logic a, input logic c, output logic b);\n'
           '  assign b = a & c;\n'
           'endmodule\n')


def test_multi_file_edits_are_one_atomic_patch(tmp_path):
    _sources(tmp_path)
    build = _build()
    edits = [
        Edit(file='rtl/top.sv', old='.a(a), .c(c), .b(b)',
             new='.a(c), .c(c), .b(b)', site_id='s1'),
        Edit(file='rtl/child.sv', old='assign b = a & c;',
             new='assign b = a | c;', site_id='s2'),
    ]
    patch = edits_to_patch(tmp_path, build, edits)
    assert patch.count('+++ b/') == 2
    result = analyze_patch_complexity(tmp_path, build, patch)
    assert result['patch_scope'] == 'multi_file'
    assert result['edit_site_count'] == 2
    assert result['modified_module_count'] == 2
    assert result['structural_cross_module'] is True


def test_feasibility_scope_defaults_and_multi_site(tmp_path):
    _sources(tmp_path)
    base = dict(controllable=True, reachable=True, observable=True,
                tool_supported=True, violation_injectable=True,
                mutation_family='qualifier_removal', rationale='grounded')
    single = ContractFeasibility(**base)
    assert single.edit_scope == 'single_site'
    assert single.site_count == 1
    multi = ContractFeasibility(**base, edit_scope='multi_module')
    assert multi.site_count == 2
    assert multi.coordination_required is False


def test_strategy_hint_uses_contract_evidence_and_hierarchy(tmp_path):
    _sources(tmp_path)
    hierarchy = analyze_hierarchy(tmp_path, _build())
    contract = {'cwe_id': 'CWE-1', 'evidence': [
        {'file': 'rtl/top.sv', 'start_line': 1, 'end_line': 1},
        {'file': 'rtl/child.sv', 'start_line': 1, 'end_line': 1},
    ]}
    analysis = {'structure_context': {'hierarchy': hierarchy}}
    hint = select_injection_strategy(contract, {'feasibility': {}}, analysis, _build(), tmp_path)
    assert hint['strategy'] == 'multi_module'
    assert hint['fallback'] == 'single_site'


def test_formatting_only_file_is_not_multi_file(tmp_path):
    _sources(tmp_path)
    patch = edits_to_patch(tmp_path, _build(), [
        Edit(file='rtl/top.sv', old='.a(a), .c(c), .b(b)',
             new='.a(c), .c(c), .b(b)', site_id='s1'),
        Edit(file='rtl/child.sv', old='assign b = a & c;',
             new='assign b = a & c; // comment only', site_id='s2'),
    ])
    result = analyze_patch_complexity(tmp_path, _build(), patch)
    assert result['modified_file_count'] == 2      # physical diff
    assert result['semantic_modified_file_count'] == 1
    assert result['patch_scope'] == 'single_line'
    assert result['formatting_only_site_count'] == 1


def test_forced_strategy_cannot_downgrade_scope():
    assert forced_strategy_allows('multi_module', 'multi_module')
    assert not forced_strategy_allows('multi_module', 'multi_site_single_module')
    assert not forced_strategy_allows('multi_module', 'single_site')
    assert forced_strategy_allows('cross_file', 'coordinated_multi_file')
    assert not forced_strategy_allows('cross_file', 'multi_module')


def test_strategy_must_match_actual_patch_structure():
    single = {'edit_site_count': 1, 'modified_module_count': 1, 'modified_file_count': 1}
    multi_module = {'edit_site_count': 2, 'modified_module_count': 2, 'modified_file_count': 1}
    multi_file = {'edit_site_count': 2, 'modified_module_count': 2, 'modified_file_count': 2}
    assert strategy_matches_complexity('single_site', single)
    assert not strategy_matches_complexity('multi_module', single)
    assert strategy_matches_complexity('multi_module', multi_module)
    assert not strategy_matches_complexity('cross_file', multi_module)
    assert strategy_matches_complexity('coordinated_multi_file', multi_file)


def test_group_edits_by_site():
    groups = group_edits([
        {'file': 'a', 'site_id': 's1'}, {'file': 'b', 'site_id': 's2'},
        {'file': 'c', 'site_id': 's1'}])
    assert sorted(groups) == ['s1', 's2']
    assert len(groups['s1']) == 2


def test_baseline_retry_constraint_prioritizes_normal_function():
    text = baseline_retry_constraint([
        'c_normal_function_not_preserved', 'baseline_property_not_clean'])
    assert 'First make the normal phase' in text
    assert 'Do not add more attack stimulus' in text
    assert 'do not weaken' in text
    fallback = baseline_retry_constraint(['baseline_not_completed'])
    assert 'Revise only the baseline package' in fallback


def test_deterministic_provider_rejection_is_not_infrastructure_retry():
    assert not provider_failure_retryable('provider_stream_invalid_request_error')
    assert not provider_failure_retryable('provider_http_400')
    assert provider_failure_retryable('transport_connection_error')
    assert provider_failure_retryable('provider_empty_response')
    rejected = {
        'failure_reason': 'provider_stream_invalid_request_error',
        'failure_category': 'provider_request_rejected',
    }
    assert not _is_infrastructure_failure(rejected)
    assert _is_infrastructure_failure({'failure_reason': 'transport_connection_error'})
    assert _is_infrastructure_failure({
        'failure_reason': 'provider_empty_response',
        'failure_category': 'infrastructure_or_provider_response',
    })
