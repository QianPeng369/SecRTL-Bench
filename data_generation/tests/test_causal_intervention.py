from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from rtlbench.verification.generator import generate_package
from rtlbench.verification.worker import run_package
from rtlbench.workflow.causal_intervention import (
    resume_causal_intervention,
    run_causal_intervention,
)


TOOLS = Path('/root/Project/oss-cad-suite/bin')
CONTRACT = {
    'cwe_id': 'CWE-123', 'assets': ['asset_1'],
    'threat_model': 'Authorized local intervention test.',
    'environment_assumptions': ['The harness drives the DUT.'],
    'normal_behavior': ['The module runs.'], 'trigger_conditions': ['A sample executes.'],
    'security_property': 'No unauthorized exposure.',
    'observations': ['The output is observed.'], 'expected_asset_impact': 'None.',
    'evidence': [{'file': 'dut.sv', 'start_line': 1, 'end_line': 1}],
    'verification_scope': 'Bounded simulation.',
}
SPEC = {
    'top_module': 'dut', 'normal_scope': ['reset'], 'security_scope': ['output'],
    'checker_entry': 'checker.sv', 'testbench_entry': 'testbench.sv',
    'sampling': ['posedge clk'],
}
BUILD = {'top_module': 'dut', 'compile_files': ['dut.sv'],
         'iverilog': {'language_mode': '2012'}}
BASE = (
    'module dut; initial begin\n'
    '$display("RTLBENCH_RESULT {\\"checks\\":1,\\"unknowns\\":0,\\"trigger_reached\\":true,\\"security_failures\\":0,\\"functional_failures\\":0}");\n'
    '$finish; end endmodule\n'
)
VULNERABLE = BASE.replace('\\"security_failures\\":0', '\\"security_failures\\":1')


def _patch(old: str, new: str) -> str:
    return ('--- a/dut.sv\n+++ b/dut.sv\n@@ -2,1 +2,1 @@\n'
            f'-{old.splitlines()[1]}\n+{new.splitlines()[1]}\n')


def _setup(tmp_path: Path):
    package_root = tmp_path / 'package'
    package = generate_package(
        package_root, CONTRACT, SPEC, 'module checker_module; endmodule\n',
        testbench='module testbench; endmodule\n',
        test_plan={'normal': ['reset'], 'security': ['output'], 'simulation_top': 'dut'},
    )
    roots = {}
    reports = {}
    for role, content in (('C', BASE), ('V', VULNERABLE)):
        root = tmp_path / role
        root.mkdir()
        (root / 'dut.sv').write_text(content)
        roots[role] = root
        reports[role] = run_package(
            package_root, root, BUILD, TOOLS, tmp_path / f'{role}-logs',
            expected_revision=package.package_revision,
        )
    return package_root, package.package_revision, roots, reports


def _op(kind: str, source: Path):
    target_hash = hashlib.sha256((source / 'dut.sv').read_bytes()).hexdigest()
    return {
        'kind': kind, 'target_file': 'dut.sv', 'target_sha256': target_hash,
        'witness_sha256': 'b' * 64, 'active_dependency_sha256': 'c' * 64,
        'evidence_refs': [f'{kind}-witness'],
    }


@pytest.mark.parametrize(('kind', 'role', 'source_content', 'output_content'), [
    ('rollback', 'V', VULNERABLE, BASE),
    ('forward', 'C', BASE, VULNERABLE),
])
def test_intervention_executes_directionally_and_binds_hashes(
    tmp_path, kind, role, source_content, output_content,
):
    package_root, revision, roots, reports = _setup(tmp_path)
    source = roots[role]
    output = tmp_path / f'{kind}-output'
    case = tmp_path / f'{kind}-case'
    record = run_causal_intervention(
        package_root, source, output, reports[role], _op(kind, source),
        _patch(source_content, output_content), BUILD, {'dut.sv'}, TOOLS, case,
        intervention_id=f'{kind}-1', source_role=role,
        expected_revision=revision,
    )

    assert record['kind'] == kind
    assert record['package_revision'] == revision
    assert record['report']['package_verified'] is True
    assert record['report']['benchmark_admitted'] is False
    assert record['report']['variant_hashes']['source'] == record['source_variant_sha256']
    assert record['report']['variant_hashes']['output'] == record['output_variant_sha256']
    assert record['report']['input_hashes_before'] == record['report']['input_hashes_after']
    assert (output / 'dut.sv').read_text() == output_content
    assert (source / 'dut.sv').read_text() == source_content
    assert (case / 'attempts/attempt-000001').is_dir()
    assert resume_causal_intervention(
        package_root, source, output, reports[role], _op(kind, source),
        _patch(source_content, output_content), BUILD, {'dut.sv'}, TOOLS, case,
        intervention_id=f'{kind}-1', source_role=role,
        expected_revision=revision,
    ) == record


def test_intervention_rejects_source_report_input_tampering_before_outputs(tmp_path):
    package_root, revision, roots, reports = _setup(tmp_path)
    source = roots['V']
    changed = dict(reports['V'])
    changed['input_hashes'] = {'dut.sv': '0' * 64}
    with pytest.raises(ValueError, match='inputs'):
        run_causal_intervention(
            package_root, source, tmp_path / 'output', changed, _op('rollback', source),
            _patch(VULNERABLE, BASE), BUILD, {'dut.sv'}, TOOLS, tmp_path / 'case',
            intervention_id='rollback-1', source_role='V', expected_revision=revision,
        )
    assert not (tmp_path / 'output').exists()
    assert not (tmp_path / 'case').exists()


def test_intervention_resume_rejects_changed_output(tmp_path):
    package_root, revision, roots, reports = _setup(tmp_path)
    source = roots['V']
    from rtlbench.workflow import causal_intervention

    original = causal_intervention.run_package
    def interrupted(*args, **kwargs):
        raise KeyboardInterrupt()
    causal_intervention.run_package = interrupted
    args = (
        package_root, source, tmp_path / 'output', reports['V'], _op('rollback', source),
        _patch(VULNERABLE, BASE), BUILD, {'dut.sv'}, TOOLS, tmp_path / 'case',
    )
    kwargs = {'intervention_id': 'rollback-1', 'source_role': 'V',
              'expected_revision': revision}
    with pytest.raises(KeyboardInterrupt):
        run_causal_intervention(*args, **kwargs)
    (tmp_path / 'output/dut.sv').write_text('tampered\n')
    with pytest.raises(ValueError, match='changed'):
        resume_causal_intervention(*args, **kwargs)
    causal_intervention.run_package = original
