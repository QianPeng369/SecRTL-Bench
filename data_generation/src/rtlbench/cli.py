from __future__ import annotations

import argparse
import json
import sys
import subprocess
import shutil
from pathlib import Path

from .config import load_config
from .dataset.corpus import Corpus
from .dataset.task_views import build_task_views, evaluate_eligibility
from .workflow.causal_intervention import run_causal_intervention
from .workflow.case_runner import CaseRunner
from .workflow.construction_eval import run_construction_evaluation
from .workflow.controller import Controller
from .workflow.pilot import run_analysis
from .workflow.contract import run_contract_assessment
from .workflow.repair_eval import run_repair_evaluation
from .workflow.candidate_pipeline import run_candidate_pipeline
from .verification.ground_truth_review import review_ground_truth_candidate
from .workflow.intake import select_samples, prepare_pilot
from .workflow.connection import check_connection
from .config import ROOT
from .llm import resolve_api_key
from .workflow.multi_agent import run_agents, agents_status


def _json_flag(parser):
    parser.add_argument('--json', action='store_true', default=argparse.SUPPRESS,
                        help='show structured output instead of a compact summary')


def _doctor(config):
    tools = Path(config['paths']['tools'])
    checks = {}
    for name in ('iverilog', 'vvp', 'yosys', 'verilator'):
        checks[name] = (tools / name).is_file()
    checks.update({name: shutil.which(name) is not None for name in ('g++', 'make')})
    try:
        probe = subprocess.run([str(tools / 'yosys'), '-Q', '-T', '-m', 'slang',
                                '-p', 'help read_slang'], capture_output=True, timeout=15)
        checks['slang'] = probe.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        checks['slang'] = False
    try:
        resolve_api_key(config)
        credentials = True
    except RuntimeError:
        credentials = False
    return {'package_root': str(ROOT), 'python': sys.executable,
            'isolated_environment': Path(sys.prefix).resolve() == (ROOT / '.venv').resolve(),
            'tools': checks, 'credentials_configured': credentials}


def _load_list(path: Path, label: str) -> list:
    try:
        value = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f'Unable to read {label} JSON') from exc
    if not isinstance(value, list):
        raise ValueError(f'{label} JSON must contain a list')
    return value


def _add_task_view_inputs(parser: argparse.ArgumentParser, *, build_required: bool) -> None:
    parser.add_argument('--package-root', type=Path, required=True)
    parser.add_argument('--expected-revision', required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--cvr-evidence', type=Path, required=True)
    parser.add_argument('--repair-evidence', type=Path, required=True)
    parser.add_argument('--interventions', type=Path, required=True)
    parser.add_argument('--review', type=Path, required=True)
    parser.add_argument('--reviewer-evidence', type=Path, required=True)
    parser.add_argument('--contributors', type=Path, required=True,
                        help='JSON list of contributor identities')
    if build_required:
        parser.add_argument('--build', type=Path, required=True)
        parser.add_argument('--vulnerable-root', type=Path, required=True)
        parser.add_argument('--public-root', type=Path, required=True)
        parser.add_argument('--private-root', type=Path, required=True)


def _task_view_evidence(args: argparse.Namespace) -> dict:
    return {
        'candidate': _load_object(args.candidate, 'Candidate evidence'),
        'cvr_evidence': _load_object(args.cvr_evidence, 'C/V/R evidence'),
        'repair_evidence': _load_object(args.repair_evidence, 'Repair evidence'),
        'interventions': _load_list(args.interventions, 'Interventions'),
        'review': _load_object(args.review, 'Ground Truth review'),
        'reviewer_evidence': _load_object(args.reviewer_evidence, 'Reviewer evidence'),
        'contributor_ids': _load_list(args.contributors, 'Contributors'),
    }


def _run_task_views(args: argparse.Namespace) -> dict:
    evidence = _task_view_evidence(args)
    return build_task_views(
        package_root=args.package_root, expected_revision=args.expected_revision,
        build=_load_object(args.build, 'Build declaration'),
        vulnerable_root=args.vulnerable_root, public_root=args.public_root,
        private_root=args.private_root, **evidence,
    )


def _evaluate_task_views(args: argparse.Namespace) -> dict:
    evidence = _task_view_evidence(args)
    return evaluate_eligibility(
        package_root=args.package_root, expected_revision=args.expected_revision,
        **evidence,
    )


def _positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError('must be a positive integer')
    return number


def _add_case_inputs(parser: argparse.ArgumentParser) -> None:
    parser.add_argument('--package-root', type=Path, required=True)
    parser.add_argument('--case-dir', type=Path, required=True)
    parser.add_argument('--c-root', type=Path, required=True)
    parser.add_argument('--v-root', type=Path, required=True)
    parser.add_argument('--r-root', type=Path, required=True)
    parser.add_argument('--build', type=Path, required=True,
                        help='JSON build declaration')
    parser.add_argument('--tools', type=Path, required=True,
                        help='EDA tools directory')
    parser.add_argument('--expected-revision', required=True)
    parser.add_argument('--localization', type=Path,
                        help='optional localization evidence JSON')
    parser.add_argument('--repair', type=Path,
                        help='optional repair evidence JSON')
    parser.add_argument('--timeout', type=_positive_int, default=60)


def _load_object(path: Path, label: str) -> dict:
    try:
        value = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f'Unable to read {label} JSON') from exc
    if not isinstance(value, dict):
        raise ValueError(f'{label} JSON must contain an object')
    return value


def _validate_case_paths(args: argparse.Namespace) -> None:
    values = [args.package_root.resolve(), args.case_dir.resolve(),
              args.c_root.resolve(), args.v_root.resolve(), args.r_root.resolve()]
    for index, left in enumerate(values):
        for right in values[index + 1:]:
            if left == right or left in right.parents or right in left.parents:
                raise ValueError('Package, case and C/V/R roots must be separate workspaces')
    if not args.expected_revision.strip():
        raise ValueError('Expected package revision must be nonempty')
    if (args.localization is None) != (args.repair is None):
        raise ValueError('Localization and repair evidence must be provided together')


def _run_case(args: argparse.Namespace, *, resume: bool) -> dict:
    _validate_case_paths(args)
    if resume and not (args.case_dir / 'state.json').is_file():
        raise FileNotFoundError('Cannot resume a case without persisted state')
    build = _load_object(args.build, 'Build declaration')
    localization = (_load_object(args.localization, 'Localization evidence')
                    if args.localization is not None else None)
    repair = (_load_object(args.repair, 'Repair evidence')
              if args.repair is not None else None)
    roots = {'C': args.c_root, 'V': args.v_root, 'R': args.r_root}
    runner = CaseRunner(args.case_dir)
    execute = runner.resume if resume else runner.run
    return execute(
        args.package_root, roots, build, args.tools,
        expected_revision=args.expected_revision,
        localization=localization, repair=repair, timeout=args.timeout,
    )


def _run_construction(args: argparse.Namespace, *, resume: bool) -> dict:
    build = _load_object(args.build, 'Build declaration')
    contract = _load_object(args.contract, 'Contract')
    try:
        patch = args.patch.read_text(encoding='utf-8')
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError('Unable to read construction patch') from exc
    return run_construction_evaluation(
        args.package_root, args.c_root, args.v_root, contract, build,
        set(args.allowed_files), patch, args.tools, args.case_dir,
        expected_revision=args.expected_revision, timeout=args.timeout, resume=resume,
    )


def _add_construction_inputs(parser: argparse.ArgumentParser) -> None:
    parser.add_argument('--package-root', type=Path, required=True)
    parser.add_argument('--c-root', type=Path, required=True)
    parser.add_argument('--v-root', type=Path, required=True)
    parser.add_argument('--contract', type=Path, required=True)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--allowed-files', nargs='+', required=True)
    parser.add_argument('--patch', type=Path, required=True)
    parser.add_argument('--tools', type=Path, required=True)
    parser.add_argument('--case-dir', type=Path, required=True)
    parser.add_argument('--expected-revision', required=True)
    parser.add_argument('--timeout', type=_positive_int, default=60)


def _run_repair(args: argparse.Namespace, *, resume: bool) -> dict:
    build = _load_object(args.build, 'Build declaration')
    contract = _load_object(args.contract, 'Contract')
    diagnostic = _load_object(args.diagnostic, 'Repair diagnostic')
    try:
        patch = args.patch.read_text(encoding='utf-8')
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError('Unable to read repair patch') from exc
    return run_repair_evaluation(
        args.package_root, args.a4_case_dir, args.v_root, args.r_root,
        contract, build, set(args.allowed_files), diagnostic, patch,
        args.tools, args.case_dir, expected_revision=args.expected_revision,
        timeout=args.timeout, resume=resume,
    )


def _add_repair_inputs(parser: argparse.ArgumentParser) -> None:
    parser.add_argument('--package-root', type=Path, required=True)
    parser.add_argument('--a4-case-dir', type=Path, required=True)
    parser.add_argument('--v-root', type=Path, required=True)
    parser.add_argument('--r-root', type=Path, required=True)
    parser.add_argument('--contract', type=Path, required=True)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--allowed-files', nargs='+', required=True)
    parser.add_argument('--diagnostic', type=Path, required=True)
    parser.add_argument('--patch', type=Path, required=True)
    parser.add_argument('--tools', type=Path, required=True)
    parser.add_argument('--case-dir', type=Path, required=True)
    parser.add_argument('--expected-revision', required=True)
    parser.add_argument('--timeout', type=_positive_int, default=60)


def _run_candidate_pipeline(args: argparse.Namespace, *, resume: bool) -> dict:
    build = _load_object(args.build, 'Build declaration')
    contract = _load_object(args.contract, 'Contract')
    localization = _load_object(args.localization, 'Localization evidence')
    reviewer = _load_object(args.reviewer_evidence, 'Reviewer evidence')
    contributors = _load_list(args.contributors, 'Contributors')
    operations = {
        'rollback': _load_object(args.rollback_operation, 'Rollback operation'),
        'forward': _load_object(args.forward_operation, 'Forward operation'),
    }
    patches = {}
    for label, path in (
        ('construction', args.construction_patch), ('repair', args.repair_patch),
        ('rollback', args.rollback_patch), ('forward', args.forward_patch),
    ):
        try:
            patches[label] = path.read_text(encoding='utf-8')
        except (OSError, UnicodeDecodeError) as exc:
            raise ValueError(f'Unable to read {label} patch') from exc
    return run_candidate_pipeline(
        package_root=args.package_root, c_root=args.c_root, contract=contract,
        build=build, allowed_files=set(args.allowed_files),
        construction_patch=patches['construction'], repair_patch=patches['repair'],
        rollback_operation=operations['rollback'], rollback_patch=patches['rollback'],
        forward_operation=operations['forward'], forward_patch=patches['forward'],
        localization=localization, reviewer_evidence=reviewer,
        contributor_ids=contributors, tools=args.tools, case_dir=args.case_dir,
        public_root=args.public_root, private_root=args.private_root,
        expected_revision=args.expected_revision, timeout=args.timeout, resume=resume,
    )


def _add_candidate_pipeline_inputs(parser: argparse.ArgumentParser) -> None:
    parser.add_argument('--package-root', type=Path, required=True)
    parser.add_argument('--c-root', type=Path, required=True)
    parser.add_argument('--contract', type=Path, required=True)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--allowed-files', nargs='+', required=True)
    parser.add_argument('--construction-patch', type=Path, required=True)
    parser.add_argument('--repair-patch', type=Path, required=True)
    parser.add_argument('--rollback-operation', type=Path, required=True)
    parser.add_argument('--rollback-patch', type=Path, required=True)
    parser.add_argument('--forward-operation', type=Path, required=True)
    parser.add_argument('--forward-patch', type=Path, required=True)
    parser.add_argument('--localization', type=Path, required=True)
    parser.add_argument('--reviewer-evidence', type=Path, required=True)
    parser.add_argument('--contributors', type=Path, required=True)
    parser.add_argument('--tools', type=Path, required=True)
    parser.add_argument('--case-dir', type=Path, required=True)
    parser.add_argument('--public-root', type=Path, required=True)
    parser.add_argument('--private-root', type=Path, required=True)
    parser.add_argument('--expected-revision', required=True)
    parser.add_argument('--timeout', type=_positive_int, default=60)


def _run_ground_truth_review(args: argparse.Namespace) -> dict:
    return review_ground_truth_candidate(
        _load_object(args.candidate, 'Candidate Ground Truth'),
        cvr_evidence=_load_object(args.cvr_evidence, 'C/V/R evidence'),
        repair_evidence=_load_object(args.repair_evidence, 'Repair evidence'),
        interventions=_load_list(args.interventions, 'Interventions'),
        reviewer_evidence=_load_object(args.reviewer_evidence, 'Reviewer evidence'),
        contributor_ids=_load_list(args.contributors, 'Contributors'),
        package_root=args.package_root, expected_revision=args.expected_revision,
        output=args.output,
    )


def _add_ground_truth_review_inputs(parser: argparse.ArgumentParser) -> None:
    parser.add_argument('--package-root', type=Path, required=True)
    parser.add_argument('--expected-revision', required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--cvr-evidence', type=Path, required=True)
    parser.add_argument('--repair-evidence', type=Path, required=True)
    parser.add_argument('--interventions', type=Path, required=True)
    parser.add_argument('--reviewer-evidence', type=Path, required=True)
    parser.add_argument('--contributors', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)


def _run_intervention(args: argparse.Namespace, *, resume: bool) -> dict:
    build = _load_object(args.build, 'Build declaration')
    source_report = _load_object(args.source_report, 'Intervention source report')
    operation = _load_object(args.operation, 'Intervention operation')
    try:
        patch = args.patch.read_text(encoding='utf-8')
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError('Unable to read intervention patch') from exc
    return run_causal_intervention(
        args.package_root, args.source_root, args.output_root, source_report,
        operation, patch, build, set(args.allowed_files), args.tools, args.case_dir,
        intervention_id=args.intervention_id, source_role=args.source_role,
        expected_revision=args.expected_revision, timeout=args.timeout, resume=resume,
    )


def _add_intervention_inputs(parser: argparse.ArgumentParser) -> None:
    parser.add_argument('--package-root', type=Path, required=True)
    parser.add_argument('--source-root', type=Path, required=True)
    parser.add_argument('--output-root', type=Path, required=True)
    parser.add_argument('--source-report', type=Path, required=True)
    parser.add_argument('--operation', type=Path, required=True)
    parser.add_argument('--patch', type=Path, required=True)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--allowed-files', nargs='+', required=True)
    parser.add_argument('--tools', type=Path, required=True)
    parser.add_argument('--case-dir', type=Path, required=True)
    parser.add_argument('--intervention-id', required=True)
    parser.add_argument('--source-role', choices=('C', 'V'), required=True)
    parser.add_argument('--expected-revision', required=True)
    parser.add_argument('--timeout', type=_positive_int, default=60)


def _case_status(case_dir: Path) -> dict:
    case_dir = case_dir.resolve()
    state_path = case_dir / 'state.json'
    if not case_dir.is_dir() or not state_path.is_file():
        raise FileNotFoundError('Case state does not exist')

    # Controller construction only reads the existing state, phase results and budget.
    controller = Controller(case_dir)
    state = controller.state()
    phases = {}
    for stage in 'CVR':
        value = controller.phase_result(stage)
        report = value.get('report') if isinstance(value, dict) else None
        result = report.get('result') if isinstance(report, dict) else None
        phases[stage] = {
            'present': value is not None,
            'execution_status': result.get('execution_status') if isinstance(result, dict) else None,
            'property_result': result.get('property_result') if isinstance(result, dict) else None,
            'functional_result': result.get('functional_result') if isinstance(result, dict) else None,
        }
    diagnostics_path = case_dir / 'diagnostics.jsonl'
    diagnostics_count = (len(diagnostics_path.read_text().splitlines())
                         if diagnostics_path.is_file() else 0)
    return {
        'status': state['status'],
        'stage': state.get('stage'),
        'failure_reason': state.get('failure_reason'),
        'phases': phases,
        'diagnostics_count': diagnostics_count,
        'benchmark_admitted': False,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(prog='rtlbench')
    parser.add_argument('--config', type=Path)
    parser.add_argument('--json', action='store_true')
    sub = parser.add_subparsers(dest='command', required=True)
    doctor = sub.add_parser('doctor')
    _json_flag(doctor)
    corpus = sub.add_parser('corpus')
    corpus_sub = corpus.add_subparsers(dest='action', required=True)
    listing = corpus_sub.add_parser('list')
    listing.add_argument('--source', default='opencores')
    _json_flag(listing)
    pilot = sub.add_parser('pilot')
    pilot_sub = pilot.add_subparsers(dest='action', required=True)
    select = pilot_sub.add_parser('select')
    select.add_argument('--max-ips', type=_positive_int)
    select.add_argument('--selection', type=Path)
    _json_flag(select)
    run = pilot_sub.add_parser('run')
    run.add_argument('--sample-id', required=True)
    run.add_argument('--output', type=Path, required=True)
    run.add_argument('--resume', action='store_true')
    run.add_argument('--source', default='opencores')
    _json_flag(run)
    prepare = pilot_sub.add_parser('prepare')
    prepare.add_argument('--selection', type=Path)
    prepare.add_argument('--output', type=Path)
    prepare.add_argument('--experiment', type=Path,
                         help='explicit experiment directory')
    prepare.add_argument('--experiment-root', type=Path,
                         help='base directory; a Beijing-time subdirectory is created')
    prepare.add_argument('--parent-experiment')
    prepare.add_argument('--max-ips', type=_positive_int)
    prepare.add_argument('--timeout', type=_positive_int, default=60)
    prepare.add_argument('--resume', action='store_true')
    _json_flag(prepare)
    llm = sub.add_parser('llm')
    llm_sub = llm.add_subparsers(dest='action', required=True)
    connection = llm_sub.add_parser('check')
    connection.add_argument('--output', type=Path, required=True)
    _json_flag(connection)
    agents = sub.add_parser('agents')
    agents_sub = agents.add_subparsers(dest='action', required=True)
    for action in ('run', 'resume'):
        agent_run = agents_sub.add_parser(action)
        agent_run.add_argument('--experiment', type=Path,
                               help='experiment directory created by pilot prepare')
        agent_run.add_argument('--prepared-run', type=Path)
        agent_run.add_argument('--output', type=Path)
        agent_run.add_argument('--source')
        agent_run.add_argument('--sample-id')
        agent_run.add_argument('--max-ips', type=_positive_int)
        agent_run.add_argument('--one-per-source', action='store_true')
        agent_run.add_argument('--jobs', type=_positive_int, default=1)
        agent_run.add_argument('--timeout', type=_positive_int, default=120)
        agent_run.add_argument('--no-deliver', action='store_true',
                               help='run agents without exporting/replaying candidates')
        agent_run.add_argument('--analysis-only', action='store_true',
                               help='run shared A1/A2 only; resume later for contract branches')
        _json_flag(agent_run)
    agent_status = agents_sub.add_parser('status')
    agent_status.add_argument('--experiment', type=Path)
    agent_status.add_argument('--output', type=Path)
    _json_flag(agent_status)
    benchmark = sub.add_parser('benchmark')
    benchmark_sub = benchmark.add_subparsers(dest='action', required=True)
    export = benchmark_sub.add_parser('export')
    export.add_argument('--case-dir', type=Path, required=True)
    export.add_argument('--output', type=Path, required=True)
    export.add_argument('--case-id', required=True)
    export.add_argument('--public-root', type=Path)
    export.add_argument('--batch-root', type=Path)
    export.add_argument('--sample-number', type=_positive_int, default=1)
    replay = benchmark_sub.add_parser('replay')
    replay.add_argument('--sample', type=Path, required=True)
    replay.add_argument('--output', type=Path, required=True)
    replay.add_argument('--tools', type=Path)
    replay.add_argument('--timeout', type=_positive_int, default=120)
    grade = benchmark_sub.add_parser('grade')
    grade.add_argument('--sample', type=Path, required=True)
    grade.add_argument('--submission', type=Path, required=True)
    grade.add_argument('--v-dir', type=Path)
    grade.add_argument('--variant', choices=['C', 'V'], default='V')
    grade.add_argument('--output', type=Path, required=True)
    grade.add_argument('--tools', type=Path)
    grade.add_argument('--timeout', type=_positive_int, default=120)
    assess = pilot_sub.add_parser('assess-contract')
    assess.add_argument('--analysis', type=Path, required=True)
    assess.add_argument('--cwe-id', required=True)
    assess.add_argument('--output', type=Path, required=True)

    case = sub.add_parser('case')
    case_sub = case.add_subparsers(dest='action', required=True)
    case_run = case_sub.add_parser('run')
    _add_case_inputs(case_run)
    case_resume = case_sub.add_parser('resume')
    _add_case_inputs(case_resume)
    case_status = case_sub.add_parser('status')
    case_status.add_argument('--case-dir', type=Path, required=True)

    intervention = sub.add_parser('intervention')
    intervention_sub = intervention.add_subparsers(dest='action', required=True)
    intervention_run = intervention_sub.add_parser('run')
    _add_intervention_inputs(intervention_run)
    intervention_resume = intervention_sub.add_parser('resume')
    _add_intervention_inputs(intervention_resume)

    construction = sub.add_parser('construction')
    construction_sub = construction.add_subparsers(dest='action', required=True)
    construction_run = construction_sub.add_parser('run')
    _add_construction_inputs(construction_run)
    construction_resume = construction_sub.add_parser('resume')
    _add_construction_inputs(construction_resume)

    repair = sub.add_parser('repair')
    repair_sub = repair.add_subparsers(dest='action', required=True)
    repair_run = repair_sub.add_parser('run')
    _add_repair_inputs(repair_run)
    repair_resume = repair_sub.add_parser('resume')
    _add_repair_inputs(repair_resume)

    ground_truth = sub.add_parser('ground-truth')
    ground_truth_sub = ground_truth.add_subparsers(dest='action', required=True)
    ground_truth_review = ground_truth_sub.add_parser('review')
    _add_ground_truth_review_inputs(ground_truth_review)

    task_views = sub.add_parser('task-views')
    task_views_sub = task_views.add_subparsers(dest='action', required=True)
    task_views_eligibility = task_views_sub.add_parser('eligibility')
    _add_task_view_inputs(task_views_eligibility, build_required=False)
    task_views_build = task_views_sub.add_parser('build')
    _add_task_view_inputs(task_views_build, build_required=True)

    pipeline = sub.add_parser('pipeline')
    pipeline_sub = pipeline.add_subparsers(dest='action', required=True)
    pipeline_run = pipeline_sub.add_parser('run')
    _add_candidate_pipeline_inputs(pipeline_run)
    pipeline_resume = pipeline_sub.add_parser('resume')
    _add_candidate_pipeline_inputs(pipeline_resume)

    args = parser.parse_args(argv)
    try:
        if args.command == 'benchmark':
            if args.action == 'export':
                from .export.benchmark import export_benchmark_sample, export_public_task
                from .workflow.experiment import find_experiment_root
                batch_root = args.batch_root or find_experiment_root(args.case_dir)
                sample = export_benchmark_sample(args.case_dir, args.output, args.case_id,
                                                 include_private=True, batch_root=batch_root)
                result = {'sample': str(sample), 'benchmark_admitted': False}
                if args.public_root:
                    result['public'] = str(export_public_task(sample, args.public_root, args.sample_number))
            elif args.action == 'replay':
                from .export.evaluator import self_check_sample
                result = self_check_sample(args.sample, args.output, tools=args.tools, timeout=args.timeout)
            else:
                from .export.evaluator import score_submission
                if args.output.exists():
                    raise FileExistsError('Grade output exists')
                result = score_submission(_load_object(args.submission, 'Submission'), args.sample,
                    v_dir=args.v_dir, tools=args.tools, timeout=args.timeout, variant=args.variant,
                    evidence_dir=args.output.parent / (args.output.stem + '_execution'))
                args.output.parent.mkdir(parents=True, exist_ok=True)
                args.output.write_text(json.dumps(result, indent=2) + '\n')
            print(json.dumps(result, indent=2))
            return 0
        if args.command == 'case':
            if args.action == 'status':
                result = _case_status(args.case_dir)
                print(json.dumps(result, indent=2))
                return 0
            result = _run_case(args, resume=args.action == 'resume')
            print(json.dumps(result, indent=2))
            return 0

        if args.command == 'intervention':
            result = _run_intervention(args, resume=args.action == 'resume')
            print(json.dumps(result, indent=2))
            return 0

        if args.command == 'construction':
            result = _run_construction(args, resume=args.action == 'resume')
            print(json.dumps(result, indent=2))
            return 0

        if args.command == 'repair':
            result = _run_repair(args, resume=args.action == 'resume')
            print(json.dumps(result, indent=2))
            return 0

        if args.command == 'ground-truth':
            result = _run_ground_truth_review(args)
            print(json.dumps(result, indent=2))
            return 0

        if args.command == 'task-views':
            result = (_evaluate_task_views(args) if args.action == 'eligibility'
                      else _run_task_views(args))
            print(json.dumps(result, indent=2))
            return 0

        if args.command == 'pipeline':
            result = _run_candidate_pipeline(args, resume=args.action == 'resume')
            print(json.dumps(result, indent=2))
            return 0

        config = load_config(args.config)
        if args.command == 'agents':
            if args.action == 'status':
                target = args.experiment or args.output
                if target is None:
                    raise ValueError('agents status requires --experiment or --output')
                result = agents_status(target)
                if args.json:
                    print(json.dumps(result, indent=2))
                elif 'branches' in result:
                    for item in result['branches']:
                        print(f"[{item.get('baseline_id')}] {item.get('cwe_id') or '-'} "
                              f"{item.get('status')} at {item.get('failure_stage') or 'complete'}; "
                              f"replay={item.get('replay_status') or 'not_run'}")
                    if not result['branches']:
                        for item in result.get('samples', []):
                            print(f"[{item.get('baseline_id')}] {item.get('status')} "
                                  f"(no contract branch recorded)")
                else:
                    for item in result['samples']:
                        print(f"[{item['source']}/{item['top_module']}] {item['status']} at {item['stage']}; {item['llm_calls']} calls")
                return 0
            if args.experiment:
                result = run_agents(config, args.experiment, experiment=args.experiment,
                                    resume=args.action == 'resume', source=args.source,
                                    sample_id=args.sample_id, max_ips=args.max_ips,
                                    jobs=args.jobs, timeout=args.timeout,
                                    one_per_source=args.one_per_source,
                                    deliver=not args.no_deliver,
                                    analysis_only=args.analysis_only,
                                    progress=None if args.json else lambda message: print(message, flush=True))
                counts = result.get('counts', {})
                if args.json:
                    print(json.dumps(result, indent=2))
                else:
                    print(f"Experiment {result.get('experiment_id')}: "
                          f"{counts.get('cvr_candidates', 0)} C/V/R candidates, "
                          f"{counts.get('failed', 0)} failed, "
                          f"{counts.get('skipped', 0)} skipped branches")
                failures = [item for item in result.get('branches', [])
                            if item.get('status') == 'failed']
                return 0 if not failures else 1
            if not args.prepared_run or not args.output:
                raise ValueError('agents run requires --experiment, or --prepared-run with --output')
            result = run_agents(config, args.prepared_run, args.output,
                                resume=args.action == 'resume', source=args.source,
                                sample_id=args.sample_id, max_ips=args.max_ips,
                                jobs=args.jobs, timeout=args.timeout,
                                one_per_source=args.one_per_source,
                                progress=None if args.json else lambda message: print(message, flush=True))
            print(json.dumps(result, indent=2) if args.json else
                  f"Finished {len(result['samples'])}: {result['counts']['passed']} C/V/R candidates, "
                  f"{result['counts']['skipped']} skipped, {result['counts']['failed']} failed")
            return 0 if not result['counts']['failed'] else 1
        if args.command == 'doctor':
            result = _doctor(config)
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                print('Workspace: ' + result['package_root'])
                print('Environment: ' + ('isolated' if result['isolated_environment'] else 'external'))
                print('Tools: ' + ', '.join(name + '=' + ('ready' if ready else 'missing')
                                          for name, ready in result['tools'].items()))
                print('Credentials: ' + ('configured' if result['credentials_configured'] else 'missing'))
            return 0 if all(result['tools'].values()) and result['credentials_configured'] else 1
        if args.command == 'corpus':
            rows = Corpus(Path(config['paths']['corpus'])).list(args.source)
            if not args.json:
                print(f'{args.source}: {len(rows)} configurations')
            else:
                print(json.dumps({'source': args.source, 'count': len(rows), 'samples': rows}, indent=2))
            return 0
        if args.command == 'pilot' and args.action == 'select':
            selected = select_samples(config, args.selection, max_ips=args.max_ips)
            if args.json:
                print(json.dumps({'selected': selected, 'count': len(selected)}, indent=2))
            else:
                for item in selected:
                    print(f"{item['source']}/{item['top_module']}: {item['compile_file_count']} files")
                multi = sum(item['compile_file_count'] > 1 for item in selected)
                print(f'{len(selected)} selected: {multi} multi-file, {len(selected) - multi} single-file')
            return 0
        if args.command == 'pilot' and args.action == 'prepare':
            target = args.experiment or args.output
            if args.experiment_root:
                from .workflow.experiment import default_experiment_root
                target = default_experiment_root(args.experiment_root)
            if target is None:
                raise ValueError('pilot prepare requires --experiment, --experiment-root or --output')
            def progress(item):
                if not args.json:
                    suffix = ' reused' if item.get('reused') else ''
                    reason = ': ' + item['failure_reason'].split(';')[0][:120] if item.get('failure_reason') else ''
                    print(f"[{item['source']}/{item['top_module']}] {item.get('backend', 'intake')} {item['status']}{suffix}{reason}", flush=True)
            result = prepare_pilot(config, target, selection=args.selection,
                                   max_ips=args.max_ips, resume=args.resume,
                                   timeout=args.timeout, progress=progress,
                                   parent_experiment=args.parent_experiment)
            if args.json:
                print(json.dumps(dict(result, experiment=str(target.resolve())), indent=2))
            else:
                print(f"Prepared {len(result['samples'])}: {result['counts'].get('passed', 0)} passed, "
                      f"{result['counts'].get('failed', 0)} failed, "
                      f"{result['counts'].get('skipped', 0)} skipped")
                print(f"Experiment: {target.resolve()}")
            return 0 if result['status'] == 'passed' else 1
        if args.command == 'llm':
            result = check_connection(config, args.output)
            print(json.dumps(result, indent=2) if args.json else
                  f"LLM {result['status']}; {result['transport_attempts']} request(s)" +
                  (f"; {result['failure_reason']}" if result.get('failure_reason') else ''))
            return 0 if result['status'] == 'passed' else 1
        if args.command == 'pilot' and args.action == 'assess-contract':
            result = run_contract_assessment(config, args.analysis, args.cwe_id, args.output)
            print(json.dumps(result, indent=2))
            return 0
        if args.command == 'pilot' and args.action == 'run':
            result = run_analysis(config, args.sample_id, args.output, resume=args.resume, source=args.source)
            print(json.dumps(result, indent=2) if args.json else
                  f"[{args.source}/{args.sample_id}] {result['status']}: structural analysis and build only")
            return 0 if result['status'] != 'failed' else 1
        return 2
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        print(json.dumps({'error': type(exc).__name__, 'message': str(exc)}), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
