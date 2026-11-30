from pathlib import Path

from rtlbench.schemas import Contract, RunResult
from rtlbench.workflow import ablation


CONTRACT = {
    'cwe_id': 'CWE-1', 'assets': ['asset_1'], 'threat_model': 'x',
    'environment_assumptions': ['x'], 'normal_behavior': ['x'],
    'trigger_conditions': ['x'], 'security_property': 'x', 'observations': ['x'],
    'expected_asset_impact': 'x', 'evidence': [{'file': 'a.sv', 'start_line': 1, 'end_line': 1}],
    'verification_scope': 'x',
}


def _full(violated=True):
    return {'execution_status': 'completed', 'property_result':
            'violated' if violated else 'no_violation_observed',
            'functional_result': 'passed', 'trigger_reached': True,
            'checks': 1, 'unknowns': 0}


def _run(tmp_path, monkeypatch, behavior):
    def probe(package, c_root, build, contract, tools, root, edits, revision, timeout,
              **kwargs):
        name = Path(root).name
        value = behavior(name, edits)
        return {'variant': name, 'site_ids': [e.get('site_id') for e in edits],
                'modified_files': ['a.sv'], 'execution_status': 'completed',
                'property_result': 'violated' if value else 'no_violation_observed',
                'functional_result': 'passed', 'normal_functional_result': 'passed',
                'functional_impact_type': 'none', 'trigger_reached': True,
                'checks': 1, 'unknowns': 0, 'active': True, 'violated': value,
                'valid_violation': value,
                'report': 'package_result.json', 'benchmark_admitted': False}
    monkeypatch.setattr(ablation, '_probe', probe)
    return ablation.run_ablation(
        package=tmp_path / 'pkg', c_root=tmp_path, build={'compile_files': ['a.sv']},
        contract=CONTRACT, tools=tmp_path, edits=[
            {'file': 'a.sv', 'old': 'x', 'new': 'y', 'site_id': 's1'},
            {'file': 'a.sv', 'old': 'z', 'new': 'w', 'site_id': 's2'}],
        full_result=_full(), output=tmp_path / 'out', expected_revision='r',
        max_variants=4, structural_cross_module=False)


def test_ablation_verified_coordination(tmp_path, monkeypatch):
    def behavior(name, edits):
        return name == 'full'
    result = _run(tmp_path, monkeypatch, behavior)
    # Full result is supplied separately; no single/drop probe violates.
    assert result['coordination_status'] == 'coordinated_verified'
    assert result['coordination_required'] is True


def test_ablation_single_site_sufficient(tmp_path, monkeypatch):
    def behavior(name, edits):
        return name == 'single_s1'
    result = _run(tmp_path, monkeypatch, behavior)
    assert result['coordination_status'] == 'single_site_sufficient'
    assert result['coordination_required'] is False


def test_ablation_redundant_site(tmp_path, monkeypatch):
    def behavior(name, edits):
        return name == 'drop_s2'
    result = _run(tmp_path, monkeypatch, behavior)
    assert result['coordination_status'] == 'redundant_sites'
    assert result['coordination_required'] is False


def test_contract_aware_subset_allows_verified_legal_input_anomaly():
    c = RunResult(execution_status='completed', property_result='no_violation_observed',
                  functional_result='passed', normal_functional_result='passed',
                  trigger_reached=True, checks=1, unknowns=0)
    v = RunResult(execution_status='completed', property_result='violated',
                  functional_result='failed', normal_functional_result='failed',
                  functional_impact_type='target_related_anomaly',
                  trigger_reached=True, checks=1, unknowns=0,
                  target_related_functional_anomalies=1,
                  legal_input_anomalies=1, legal_input_anomaly_observed=True,
                  target_related_claimed=True)
    contract = Contract.model_validate(dict(
        CONTRACT, vulnerability_class='legal_input_functional_violation'))
    patch = ('--- a/a.sv\n+++ b/a.sv\n@@ -1 +1 @@\n-x\n+y\n')
    valid, causality, reasons = ablation._v_validity(c, v, contract, patch, None)
    assert valid is True
    assert causality['status'] == 'verified'
    assert reasons == []
