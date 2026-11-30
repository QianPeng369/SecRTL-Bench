import json
from pathlib import Path

import pytest

from rtlbench import cli
from rtlbench.verification.generator import generate_package
from rtlbench.workflow.case_runner import CaseRunner
from rtlbench.workflow.controller import Controller


CONTRACT = {
    'cwe_id': 'CWE-123', 'assets': ['asset_1'],
    'threat_model': 'Authorized local test.',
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
TOOLS = Path('/root/Project/oss-cad-suite/bin')


def make_case_inputs(tmp_path):
    package_root = tmp_path / 'package'
    package = generate_package(
        package_root, CONTRACT, SPEC, 'module checker_module; endmodule\n',
        testbench='module testbench; endmodule\n',
        test_plan={'normal': ['reset'], 'security': ['output'], 'simulation_top': 'dut'},
    )
    roots = {}
    for stage, dirname in (('C', 'original'), ('V', 'vulnerable'), ('R', 'repaired')):
        root = tmp_path / dirname
        root.mkdir()
        (root / 'dut.sv').write_text(
            'module dut; initial begin '
            '$display("RTLBENCH_RESULT {\\"checks\\":1,\\"unknowns\\":0,'
            f'\\"trigger_reached\\":true,\\"security_failures\\":{int(stage == "V")},'
            '\\"functional_failures\\":0}"); $finish; end endmodule\n'
        )
        roots[stage] = root
    build_path = tmp_path / 'build.json'
    build_path.write_text(json.dumps(BUILD))
    return package, package_root, roots, build_path


def run_args(package, package_root, roots, build_path, case_dir):
    return [
        '--package-root', str(package_root), '--case-dir', str(case_dir),
        '--c-root', str(roots['C']), '--v-root', str(roots['V']), '--r-root', str(roots['R']),
        '--build', str(build_path), '--tools', str(TOOLS),
        '--expected-revision', package.package_revision,
    ]


def test_case_run_and_resume_cli(tmp_path, capsys, monkeypatch):
    package, package_root, roots, build_path = make_case_inputs(tmp_path)
    case_dir = tmp_path / 'case'

    assert cli.main(['case', 'run', *run_args(package, package_root, roots, build_path, case_dir)]) == 0
    first = json.loads(capsys.readouterr().out)
    assert first['benchmark_admitted'] is False

    def unexpected(*args, **kwargs):
        raise AssertionError('completed phases should be reused on CLI resume')

    monkeypatch.setattr('rtlbench.workflow.case_runner.run_package', unexpected)
    assert cli.main(['case', 'resume', *run_args(package, package_root, roots, build_path, case_dir)]) == 0
    second = json.loads(capsys.readouterr().out)
    assert second == first


def test_case_status_is_read_only_and_reports_phases(tmp_path, capsys):
    package, package_root, roots, build_path = make_case_inputs(tmp_path)
    case_dir = tmp_path / 'case'
    CaseRunner(case_dir).run(package_root, roots, BUILD, TOOLS,
                             expected_revision=package.package_revision)
    budget = case_dir / 'budget.json'
    budget.write_text('{"A2": 2}\n')
    before = budget.read_bytes()

    assert cli.main(['case', 'status', '--case-dir', str(case_dir)]) == 0
    status = json.loads(capsys.readouterr().out)
    assert status['status'] == 'passed'
    assert all(status['phases'][stage]['present'] for stage in 'CVR')
    assert status['benchmark_admitted'] is False
    assert budget.read_bytes() == before


def test_intervention_cli_executes_and_resumes_candidate_evidence(tmp_path, capsys):
    package, package_root, roots, build_path = make_case_inputs(tmp_path)
    source = roots['V']
    source_result = CaseRunner(tmp_path / 'source-case').run(
        package_root, {'C': roots['C'], 'V': roots['V'], 'R': roots['R']},
        BUILD, TOOLS, expected_revision=package.package_revision,
    )
    source_report = source_result['V']['report']
    operation = {
        'kind': 'rollback', 'target_file': 'dut.sv',
        'target_sha256': __import__('hashlib').sha256((source / 'dut.sv').read_bytes()).hexdigest(),
        'witness_sha256': 'a' * 64, 'active_dependency_sha256': 'b' * 64,
        'evidence_refs': ['local-test'],
    }
    operation_path = tmp_path / 'operation.json'
    operation_path.write_text(json.dumps(operation))
    report_path = tmp_path / 'source-report.json'
    report_path.write_text(json.dumps(source_report))
    patch_path = tmp_path / 'rollback.patch'
    patch_path.write_text(
        '--- a/dut.sv\n+++ b/dut.sv\n@@ -1 +1 @@\n'
        f'-{(source / "dut.sv").read_text().rstrip()}\n'
        f'+{(roots["C"] / "dut.sv").read_text().rstrip()}\n'
    )
    args = [
        'intervention', 'run', '--package-root', str(package_root),
        '--source-root', str(source), '--output-root', str(tmp_path / 'intervention-output'),
        '--source-report', str(report_path), '--operation', str(operation_path),
        '--patch', str(patch_path), '--build', str(build_path), '--allowed-files', 'dut.sv',
        '--tools', str(TOOLS), '--case-dir', str(tmp_path / 'intervention-case'),
        '--intervention-id', 'rollback-cli', '--source-role', 'V',
        '--expected-revision', package.package_revision,
    ]
    assert cli.main(args) == 0
    first = json.loads(capsys.readouterr().out)
    assert first['kind'] == 'rollback'
    assert first['report']['benchmark_admitted'] is False
    assert cli.main(['intervention', 'resume', *args[2:]]) == 0
    assert json.loads(capsys.readouterr().out) == first


def test_construction_cli_run_and_resume_candidate_evidence(tmp_path, capsys):
    package, package_root, roots, build_path = make_case_inputs(tmp_path)
    c_rtl = (roots['C'] / 'dut.sv').read_text().rstrip()
    v_rtl = (roots['V'] / 'dut.sv').read_text().rstrip()
    contract_path = tmp_path / 'contract.json'
    contract_path.write_text(json.dumps(CONTRACT))
    patch_path = tmp_path / 'construction.patch'
    patch_path.write_text(
        '--- a/dut.sv\n+++ b/dut.sv\n@@ -1 +1 @@\n'
        f'-{c_rtl}\n+{v_rtl}\n'
    )
    args = [
        'construction', 'run', '--package-root', str(package_root),
        '--c-root', str(roots['C']), '--v-root', str(tmp_path / 'construction-v'),
        '--contract', str(contract_path), '--build', str(build_path),
        '--allowed-files', 'dut.sv', '--patch', str(patch_path), '--tools', str(TOOLS),
        '--case-dir', str(tmp_path / 'construction-case'),
        '--expected-revision', package.package_revision,
    ]

    assert cli.main(args) == 0
    first = json.loads(capsys.readouterr().out)
    assert first['status'] == 'cv_candidate'
    assert first['benchmark_admitted'] is False
    assert cli.main(['construction', 'resume', *args[2:]]) == 0
    assert json.loads(capsys.readouterr().out) == first


def test_repair_cli_runs_and_resumes_hash_bound_repair(tmp_path, capsys):
    package, package_root, roots, build_path = make_case_inputs(tmp_path)
    contract_path = tmp_path / 'contract.json'
    contract_path.write_text(json.dumps(CONTRACT))
    construction_patch = tmp_path / 'construction.patch'
    c_rtl = (roots['C'] / 'dut.sv').read_text().rstrip()
    v_rtl = (roots['V'] / 'dut.sv').read_text().rstrip()
    construction_patch.write_text(
        '--- a/dut.sv\n+++ b/dut.sv\n@@ -1 +1 @@\n'
        f'-{c_rtl}\n+{v_rtl}\n'
    )
    v_root = tmp_path / 'repair-v'
    a4_dir = tmp_path / 'a4'
    construction_args = [
        'construction', 'run', '--package-root', str(package_root),
        '--c-root', str(roots['C']), '--v-root', str(v_root),
        '--contract', str(contract_path), '--build', str(build_path),
        '--allowed-files', 'dut.sv', '--patch', str(construction_patch),
        '--tools', str(TOOLS), '--case-dir', str(a4_dir),
        '--expected-revision', package.package_revision,
    ]
    assert cli.main(construction_args) == 0
    assert json.loads(capsys.readouterr().out)['status'] == 'cv_candidate'

    phase = json.loads((a4_dir / 'phase_results/V.json').read_text())
    diagnostic = dict(phase['report']['result'], failure_kind='property_violation')
    diagnostic_path = tmp_path / 'diagnostic.json'
    diagnostic_path.write_text(json.dumps(diagnostic))
    repair_patch = tmp_path / 'repair.patch'
    repair_patch.write_text(
        '--- a/dut.sv\n+++ b/dut.sv\n@@ -1 +1 @@\n'
        f'-{v_rtl}\n+{c_rtl}\n'
    )
    repair_args = [
        'repair', 'run', '--package-root', str(package_root),
        '--a4-case-dir', str(a4_dir), '--v-root', str(v_root),
        '--r-root', str(tmp_path / 'repair-r'), '--contract', str(contract_path),
        '--build', str(build_path), '--allowed-files', 'dut.sv',
        '--diagnostic', str(diagnostic_path), '--patch', str(repair_patch),
        '--tools', str(TOOLS), '--case-dir', str(tmp_path / 'a5'),
        '--expected-revision', package.package_revision,
    ]

    assert cli.main(repair_args) == 0
    first = json.loads(capsys.readouterr().out)
    assert first['status'] == 'repair_success'
    assert first['benchmark_admitted'] is False
    assert cli.main(['repair', 'resume', *repair_args[2:]]) == 0
    assert json.loads(capsys.readouterr().out) == first


def test_repair_cli_loads_evidence_and_dispatches_resume(tmp_path, capsys, monkeypatch):
    paths = {}
    for name, value in {
        'build': BUILD, 'contract': CONTRACT,
        'diagnostic': {'execution_status': 'completed', 'failure_kind': 'property_violation'},
    }.items():
        path = tmp_path / f'{name}.json'
        path.write_text(json.dumps(value))
        paths[name] = path
    patch = tmp_path / 'repair.patch'
    patch.write_text('--- a/dut.sv\n+++ b/dut.sv\n')
    calls = []

    def fake_repair(*args, **kwargs):
        calls.append((args, kwargs))
        return {'status': 'repair_success', 'benchmark_admitted': False}

    monkeypatch.setattr(cli, 'run_repair_evaluation', fake_repair)
    args = [
        'repair', 'resume', '--package-root', str(tmp_path / 'package'),
        '--a4-case-dir', str(tmp_path / 'a4'), '--v-root', str(tmp_path / 'V'),
        '--r-root', str(tmp_path / 'R'), '--contract', str(paths['contract']),
        '--build', str(paths['build']), '--allowed-files', 'dut.sv',
        '--diagnostic', str(paths['diagnostic']), '--patch', str(patch),
        '--tools', str(TOOLS), '--case-dir', str(tmp_path / 'a5'),
        '--expected-revision', 'a' * 64,
    ]
    assert cli.main(args) == 0
    assert json.loads(capsys.readouterr().out)['status'] == 'repair_success'
    assert calls[0][1]['resume'] is True
    assert calls[0][0][6] == {'dut.sv'}
    assert calls[0][0][7] == json.loads(paths['diagnostic'].read_text())
    assert calls[0][0][8] == patch.read_text()


def test_pipeline_cli_loads_inputs_and_dispatches_run_and_resume(tmp_path, capsys, monkeypatch):
    values = {
        'contract': CONTRACT,
        'build': BUILD,
        'rollback-operation': {'kind': 'rollback'},
        'forward-operation': {'kind': 'forward'},
        'localization': {'causal_status': 'synthetic'},
        'reviewer': {'reviewer_id': 'synthetic-reviewer'},
        'contributors': ['synthetic-contributor'],
    }
    paths = {}
    for name, value in values.items():
        path = tmp_path / f'{name}.json'
        path.write_text(json.dumps(value))
        paths[name] = path
    patches = {}
    for name in ('construction', 'repair', 'rollback', 'forward'):
        path = tmp_path / f'{name}.patch'
        path.write_text(f'{name}-patch\n')
        patches[name] = path
    calls = []

    def fake_pipeline(**kwargs):
        calls.append(kwargs)
        return {'status': 'task_views_candidate', 'benchmark_admitted': False}

    monkeypatch.setattr(cli, 'run_candidate_pipeline', fake_pipeline)
    inputs = [
        '--package-root', str(tmp_path / 'package'), '--c-root', str(tmp_path / 'C'),
        '--contract', str(paths['contract']), '--build', str(paths['build']),
        '--allowed-files', 'dut.sv', '--construction-patch', str(patches['construction']),
        '--repair-patch', str(patches['repair']),
        '--rollback-operation', str(paths['rollback-operation']),
        '--rollback-patch', str(patches['rollback']),
        '--forward-operation', str(paths['forward-operation']),
        '--forward-patch', str(patches['forward']),
        '--localization', str(paths['localization']),
        '--reviewer-evidence', str(paths['reviewer']),
        '--contributors', str(paths['contributors']), '--tools', str(TOOLS),
        '--case-dir', str(tmp_path / 'pipeline'), '--public-root', str(tmp_path / 'public'),
        '--private-root', str(tmp_path / 'private'), '--expected-revision', 'a' * 64,
    ]

    for action, expected_resume in (('run', False), ('resume', True)):
        assert cli.main(['pipeline', action, *inputs]) == 0
        assert json.loads(capsys.readouterr().out)['benchmark_admitted'] is False
        assert calls[-1]['resume'] is expected_resume
        assert calls[-1]['allowed_files'] == {'dut.sv'}
        assert calls[-1]['construction_patch'] == 'construction-patch\n'
        assert calls[-1]['repair_patch'] == 'repair-patch\n'
        assert calls[-1]['rollback_operation'] == values['rollback-operation']
        assert calls[-1]['forward_operation'] == values['forward-operation']
        assert calls[-1]['reviewer_evidence'] == values['reviewer']
        assert calls[-1]['contributor_ids'] == values['contributors']


def test_ground_truth_review_cli_loads_bound_evidence(tmp_path, capsys, monkeypatch):
    values = {
        'candidate': {'status': 'candidate'}, 'cvr': {}, 'repair': {},
        'interventions': [], 'reviewer': {'reviewer_id': 'independent'},
        'contributors': ['author'],
    }
    paths = {}
    for name, value in values.items():
        path = tmp_path / f'{name}.json'
        path.write_text(json.dumps(value))
        paths[name] = path
    calls = []

    def fake_review(candidate, **kwargs):
        calls.append((candidate, kwargs))
        return {'status': 'reviewed_candidate', 'benchmark_admitted': False}

    monkeypatch.setattr(cli, 'review_ground_truth_candidate', fake_review)
    args = [
        'ground-truth', 'review', '--package-root', str(tmp_path / 'package'),
        '--expected-revision', 'a' * 64, '--candidate', str(paths['candidate']),
        '--cvr-evidence', str(paths['cvr']), '--repair-evidence', str(paths['repair']),
        '--interventions', str(paths['interventions']),
        '--reviewer-evidence', str(paths['reviewer']),
        '--contributors', str(paths['contributors']), '--output', str(tmp_path / 'review.json'),
    ]
    assert cli.main(args) == 0
    assert json.loads(capsys.readouterr().out)['status'] == 'reviewed_candidate'
    assert calls[0][0] == values['candidate']
    assert calls[0][1]['interventions'] == []
    assert calls[0][1]['contributor_ids'] == ['author']


def test_case_cli_rejects_bad_json_and_partial_evidence(tmp_path, capsys):
    package, package_root, roots, build_path = make_case_inputs(tmp_path)
    bad_build = tmp_path / 'bad.json'
    bad_build.write_text('[]')
    base = run_args(package, package_root, roots, build_path, tmp_path / 'case')
    base[base.index('--build') + 1] = str(bad_build)
    assert cli.main(['case', 'run', *base]) == 1
    assert json.loads(capsys.readouterr().err)['message'] == 'Build declaration JSON must contain an object'

    base = run_args(package, package_root, roots, build_path, tmp_path / 'case')
    base.extend(['--localization', str(tmp_path / 'missing.json')])
    assert cli.main(['case', 'run', *base]) == 1
    assert json.loads(capsys.readouterr().err)['message'] == (
        'Localization and repair evidence must be provided together'
    )


def test_case_cli_rejects_missing_state_and_stale_revision(tmp_path, capsys):
    package, package_root, roots, build_path = make_case_inputs(tmp_path)
    args = run_args(package, package_root, roots, build_path, tmp_path / 'case')
    args[args.index('--expected-revision') + 1] = 'wrong'
    assert cli.main(['case', 'run', *args]) == 1
    assert 'revision' in json.loads(capsys.readouterr().err)['message']

    assert cli.main(['case', 'resume', *run_args(
        package, package_root, roots, build_path, tmp_path / 'absent-case'
    )]) == 1
    assert 'without persisted state' in json.loads(capsys.readouterr().err)['message']


def test_case_status_missing_or_malformed_state_is_error(tmp_path, capsys):
    absent = tmp_path / 'absent'
    assert cli.main(['case', 'status', '--case-dir', str(absent)]) == 1
    assert 'does not exist' in json.loads(capsys.readouterr().err)['message']

    malformed = tmp_path / 'malformed'
    malformed.mkdir()
    (malformed / 'state.json').write_text('{')
    assert cli.main(['case', 'status', '--case-dir', str(malformed)]) == 1
    assert json.loads(capsys.readouterr().err)['error'] == 'JSONDecodeError'


def test_task_view_eligibility_cli_fails_closed_without_writing(tmp_path, capsys):
    package = tmp_path / 'missing-package'
    paths = {}
    for name, value in {
        'candidate': {}, 'cvr': {}, 'repair': {}, 'review': {}, 'reviewer': {},
    }.items():
        path = tmp_path / f'{name}.json'
        path.write_text(json.dumps(value))
        paths[name] = path
    interventions = tmp_path / 'interventions.json'
    interventions.write_text('[]')
    contributors = tmp_path / 'contributors.json'
    contributors.write_text('["author"]')
    args = [
        'task-views', 'eligibility', '--package-root', str(package),
        '--expected-revision', 'a' * 64, '--candidate', str(paths['candidate']),
        '--cvr-evidence', str(paths['cvr']), '--repair-evidence', str(paths['repair']),
        '--interventions', str(interventions), '--review', str(paths['review']),
        '--reviewer-evidence', str(paths['reviewer']), '--contributors', str(contributors),
    ]
    assert cli.main(args) == 0
    result = json.loads(capsys.readouterr().out)
    assert result['benchmark_admitted'] is False
    assert all(not item['eligible'] for item in result['tasks'].values())


def test_task_view_cli_rejects_malformed_contributor_json(tmp_path, capsys):
    def write(name, value):
        path = tmp_path / f'{name}.json'
        path.write_text(json.dumps(value))
        return path
    args = [
        'task-views', 'eligibility', '--package-root', str(tmp_path / 'package'),
        '--expected-revision', 'a' * 64, '--candidate', str(write('candidate', {})),
        '--cvr-evidence', str(write('cvr', {})), '--repair-evidence', str(write('repair', {})),
        '--interventions', str(write('interventions', [])), '--review', str(write('review', {})),
        '--reviewer-evidence', str(write('reviewer', {})),
        '--contributors', str(write('contributors', {})),
    ]
    assert cli.main(args) == 1
    assert 'must contain a list' in json.loads(capsys.readouterr().err)['message']
