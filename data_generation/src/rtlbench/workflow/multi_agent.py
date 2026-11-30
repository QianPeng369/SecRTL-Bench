"""Sequential role orchestration with durable calls, isolated grading and A6 routing."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager, nullcontext
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil

from rtlbench.agents import runtime
from rtlbench.agents.arbiter import assess_failure
from rtlbench.agents.construction import apply_construction
from rtlbench.analysis.cwe_retrieval import CWEIndex
from rtlbench.analysis.context import semantic_query, structure_context, bind_asset_ids
from rtlbench.analysis.complexity import (
    analyze_patch_complexity, merge_ablation, select_injection_strategy,
    strategy_matches_complexity,
)
from rtlbench.analysis.hierarchy import analyze_hierarchy
from rtlbench.dataset.corpus import contained, sha256
from rtlbench.llm import complete_json, LLMError
from rtlbench.schemas import RunResult
from rtlbench.utils.build import normalize_build, select_backend
from rtlbench.utils.eda import compile_rtl
from rtlbench.verification.generator import generate_package, VerificationSpec
from rtlbench.verification.functional_calibration import (
    run_functional_mutation_calibration,
)
from rtlbench.verification.structural_coverage import measure_structural_coverage
from rtlbench.verification.package import verify_package
from rtlbench.verification.reporter import reporter_source
from rtlbench.verification.impact import functional_reasons, impact_record
from rtlbench.verification.worker import (
    run_package, run_package_calibration, _hash_input_tree,
)
from rtlbench.workflow.construction_eval import run_construction_evaluation
from rtlbench.workflow.ablation import run_ablation
from rtlbench.workflow.intake import _verify_workspace
from rtlbench.workflow.repair_eval import run_repair_evaluation, _diagnostic_projection
from rtlbench.workflow.retry import Budget
from rtlbench.workflow.feedback import ALLOWED
from rtlbench.workflow.repair_context import role_feedback, execution_context
from rtlbench.workflow.experiment import (
    Experiment, branch_name, contract_id as make_contract_id, sample_id as make_sample_id,
    isoformat, sanitize_config, sha256_json,
)
from rtlbench.config import ROOT

ROLES = ('A1', 'A2', 'A3', 'A4', 'A5')

_FORCED_STRATEGY_ALLOWED = {
    'multi_site_single_module': {'multi_site_single_module'},
    'multi_module': {'multi_module'},
    'cross_file': {'cross_file', 'coordinated_multi_file'},
    'coordinated_multi_file': {'coordinated_multi_file'},
}

# A deterministic provider rejection cannot be fixed by retrying the identical
# request.  Keep transient gateway/transport failures on the existing
# infinite-retry path, but surface request/auth/permission rejections as a
# branch failure instead of looping until the retry counter reaches 1000.
_NON_RETRYABLE_PROVIDER_CODES = {
    'provider_quota_exhausted',
    'provider_model_unavailable',
    'provider_stream_invalid_request_error',
    'provider_stream_authentication_error',
    'provider_stream_permission_error',
    'provider_http_400',
    'provider_http_401',
    'provider_http_403',
    'provider_http_404',
    'provider_http_413',
    'provider_http_415',
    'provider_http_422',
}


def provider_failure_retryable(code: str) -> bool:
    """True for transient provider failures; false for deterministic rejection."""
    return str(code) not in _NON_RETRYABLE_PROVIDER_CODES

# A3 baseline failures that mean the generated package is not a valid clean
# observer.  The retry must repair normal functionality before adding any
# security stimulus; otherwise the model tends to add more stimulus while the
# baseline functional expectations are still wrong.
_BASELINE_FUNCTIONAL_REASONS = {
    'c_normal_function_not_preserved',
    'c_unrelated_functional_damage',
    'c_functional_anomaly_in_baseline',
    'c_functional_impact_inconclusive',
    'baseline_function_not_passed',
    'baseline_property_not_clean',
}


def baseline_retry_constraint(reasons: list[str]) -> str:
    """Return a deterministic, actionable baseline retry instruction."""
    functional = any(str(reason) in _BASELINE_FUNCTIONAL_REASONS for reason in reasons)
    if functional:
        return (
            'The clean baseline failed. First make the normal phase and every functional '
            'expected value pass on clean RTL: drive clock/reset and every DUT input to known '
            'values, derive expected outputs from the clean RTL rather than assumptions, remove '
            'incorrect functional expectations, and ensure the security checker does not assert '
            'security_fail on clean normal traffic. Do not add more attack stimulus until the '
            'normal phase passes. Preserve the security property, legal trigger, coverage '
            'thresholds and all existing checks; do not weaken them to make the baseline pass.'
        )
    return (
        'Revise only the baseline package. Keep challenge_edits empty; challenge '
        'calibration is not attempted until this baseline is accepted. Fix compile, '
        'interface, reset, functional expectation, checker sampling or coverage issues.'
    )


_BASELINE_DIAGNOSTIC_REQUIREMENTS = [
    'The package must compile and instantiate the actual DUT as instance_dut with all declared ports.',
    'Clock and reset must be driven explicitly; reset must be asserted for at least two cycles before normal traffic.',
    'Every DUT input must be initialized and driven to a known value; never leave control inputs X.',
    'Normal functional expected values must be derived from clean RTL behavior, not from assumptions about the attack.',
    'security_fail/trigger must not assert on clean normal traffic; a trigger-only or constant-one checker is invalid.',
    'Add attack stimulus only after the normal phase passes; keep the security property and coverage thresholds unchanged.',
    'Use a bounded watchdog so done is asserted even if a handshake stalls, and emit the concrete RTLBENCH_FAIL diagnostic on the first real mismatch.',
]


def forced_strategy_allows(required: str | None, returned: str) -> bool:
    """A forced exploration must not silently downgrade to a weaker scope."""
    if required not in _FORCED_STRATEGY_ALLOWED:
        return True
    return returned in _FORCED_STRATEGY_ALLOWED[required]


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + '.tmp')
    with temp.open('w') as handle:
        json.dump(value, handle, indent=2, ensure_ascii=False)
        handle.write('\n')
        handle.flush()
        os.fsync(handle.fileno())
    temp.replace(path)


@contextmanager
def case_lock(root):
    root.mkdir(parents=True, exist_ok=True)
    with (root / '.run.lock').open('a') as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError('This case already has an active Controller') from None
        yield


def diagnostic(report, *, include_logs):
    """Public results for repair; bounded tool diagnostics only for other roles."""
    result = {'result': report.get('result'), 'coverage': report.get('coverage'),
              'semantics': report.get('semantics'),
              'classification_reasons': report.get('classification_reasons', [])}
    if include_logs:
        logs = []
        for key in ('compile', 'simulation'):
            tool = report.get(key) or {}
            for stream in ('stderr', 'stdout'):
                path = Path(tool.get(stream, '/nonexistent'))
                if path.is_file():
                    logs.append(path.read_text(errors='replace')[-6000:])
        result['tool_diagnostics'] = logs
    return result


class AgentController:
    def __init__(self, config, c_root, case_dir, *, client=complete_json, timeout=120, progress=None,
                 contract_seed=None, stop_after=None):
        self.config, self.c_root, self.root = config, Path(c_root).resolve(), Path(case_dir).resolve()
        self.client, self.timeout, self.progress = client, timeout, progress
        self.contract_seed = contract_seed
        if stop_after not in (None, *ROLES):
            raise ValueError('stop_after must be a role name or None')
        self.stop_after = stop_after
        self.ip = json.loads((self.c_root / 'ip.json').read_text())
        self.ip['build'] = normalize_build(self.ip['build'])
        self.tools = Path(config['paths']['tools']).resolve()
        self.limit = config.get('retry', {}).get('default_max_attempts', 5)
        self.a3_limit = config.get('retry', {}).get('a3_max_attempts', 10)
        self.total = config.get('retry', {}).get('max_total_case_llm_calls', 50)
        if type(self.limit) is not int or self.limit < 1 or type(timeout) is not int or timeout < 1:
            raise ValueError('Attempt and execution limits must be positive integers')
        self.budget = Budget(self.root / 'budget.json', max_attempts=self.total, total=self.total)
        if self.c_root == self.root or self.c_root in self.root.parents or self.root in self.c_root.parents:
            raise ValueError('Case state must be separate from the prepared DUT')
        self.signature = digest({
            'c_root': str(self.c_root), 'ip': self.ip, 'timeout': timeout,
            'limits': [self.limit, self.a3_limit, self.total], 'model': config['llm']['model'],
            'endpoint': (config['llm'].get('base_url') or 'https://api.openai.com/v1'),
            'cwe': sha256(Path(config['paths']['cwe'])),
            'top_k': config.get('cwe', {}).get('top_k', 20),
            'context_chars': config.get('agents', {}).get('context_chars', 120000),
            'tools': {name: sha256(self.tools / name) for name in ('iverilog', 'vvp', 'verilator')},
            'contract_seed': digest(contract_seed) if contract_seed else None,
            'pipeline_revision': digest({str(p.relative_to(ROOT / 'src')): sha256(p)
                                        for p in (ROOT / 'src').rglob('*.py')}),
        })

    def save(self):
        self.state['llm_calls'] = self.total - self.budget.remaining_total()
        execution_records = list((self.root / 'executions').glob('**/run.json'))
        self.state['eda_executions'] = {
            'compile': sum(path.parent.name in ('compile', 'public_compile') for path in execution_records),
            'simulation': sum(path.parent.name == 'run' for path in execution_records)}
        write_json(self.root / 'case.json', self.state)

    def announce(self, role, text):
        if self.progress:
            self.progress(f"[{self.ip['source']}/{self.ip['top_module']}] {role}: {text}")

    def stage_limit(self, role):
        return self.a3_limit if role == 'A3' else self.limit

    def provider_failure(self, role, exc):
        code = str(exc)
        if not (code.startswith(('provider_', 'transport_', 'invalid_provider_', 'missing_api_', 'invalid_api_'))
                and all(char.islower() or char.isdigit() or char == '_' for char in code)):
            code = 'provider_failure'
        retryable = provider_failure_retryable(code)
        self.state.update(status='failed', active=None,
            failure_reason=code,
            failure_category=('infrastructure_or_provider_response'
                              if retryable else 'provider_request_rejected'),
            retryable_after_external_recovery=retryable)
        self.save()
        if retryable:
            self.announce(role, 'provider failure; no semantic A6 routing')
        else:
            self.announce(role, 'provider rejected the request; no retry of the identical request')

    def journal_client(self, config, messages, *, consume_attempt=None):
        """Cache complete provider responses before schema validation, without secrets."""
        key = digest({'messages': messages, 'stage': self.call_stage,
                      'attempt': self.call_attempt, 'signature': self.signature})
        path = self.root / 'calls.jsonl'
        if path.exists():
            raw = path.read_bytes()
            # A killed append may leave an incomplete last line. Its request was
            # already reserved; discard only that fragment and preserve the ledger.
            if raw and not raw.endswith(b'\n'):
                raw = raw[:raw.rfind(b'\n') + 1]
                path.write_bytes(raw)
            contents = raw.decode()
            for line in contents.splitlines():
                entry = json.loads(line)
                if entry['key'] == key:
                    return entry['response']
        before = self.budget.remaining_total()

        def reserve():
            self.budget.consume(self.call_stage)

        # The default gateway can serialize requests across processes. For a
        # bounded multi-IP run, operators may allow the configured worker count
        # to overlap; the LLM client still retries gateway concurrency errors.
        serialize = config.get('llm', {}).get('serialize_requests', True)
        lock_path = ROOT / 'data' / '.model.lock'
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        use_lock = self.client is complete_json and serialize
        call_config = config
        if self.client is complete_json:
            # Per-case transport diagnostics make provider stalls and retry
            # storms visible while a run is in progress, without recording the
            # prompt, API key or model response.
            llm_config = dict(config.get('llm', {}))
            llm_config.setdefault(
                'transport_diagnostics_file',
                str(self.root / 'transport_events.jsonl'))
            call_config = {**config, 'llm': llm_config}
        with (lock_path.open('a') if use_lock else nullcontext(None)) as lock:
            if lock is not None:
                fcntl.flock(lock, fcntl.LOCK_EX)
            response = self.client(call_config, messages, consume_attempt=reserve)
        used = before - self.budget.remaining_total()
        if used != 1:
            raise ValueError('Provider did not reserve exactly one semantic attempt')
        entry = {'key': key, 'role': self.call_stage, 'attempt': self.call_attempt,
                 'transport_attempts': response.get('attempts', 1),
                 'messages': messages, 'response': response}
        with path.open('a') as handle:
            handle.write(json.dumps(entry, ensure_ascii=False) + '\n')
            handle.flush()
            os.fsync(handle.fileno())
        return response

    def output(self, role):
        record = self.state['outputs'][role]
        path = self.root / record['file']
        if sha256(path) != record['hash']:
            raise ValueError('Persisted role output changed')
        return json.loads(path.read_text())

    def accept(self, role, value):
        path = self.attempt_dir / 'result.json'
        write_json(path, value)
        self.state['outputs'][role] = {'file': str(path.relative_to(self.root)), 'hash': sha256(path)}
        self.state['active'] = None
        self.state['feedback'].pop(role, None)
        if self.stop_after and role == self.stop_after:
            # Shared-analysis controllers stop cleanly after A2; contract
            # branches are seeded with these accepted outputs.
            self.state.update(status='analysis_complete', stage='complete')
        else:
            self.state['stage'] = ROLES[ROLES.index(role) + 1] if role != 'A5' else 'complete'
            if role == 'A5':
                self.state.update(status='passed', result='cvr_candidate', checker_validated=False)
        self.save()
        self.announce(role, 'passed' if role != 'A5' else 'C/V/R candidate passed')

    def validate_resume(self):
        _verify_workspace(self.c_root, self.ip)
        for role in self.state['outputs']:
            value = self.output(role)
            if role == 'A3':
                verify_package(self.root / value['package'], value['revision'])
                if sha256(self.root / value['evidence']) != value['evidence_hash']:
                    raise ValueError('Persisted calibration evidence changed')
                if value.get('baseline_evidence') and (
                        sha256(self.root / value['baseline_evidence']) != value['baseline_evidence_hash']):
                    raise ValueError('Persisted baseline evidence changed')
            elif role in ('A4', 'A5'):
                root = self.root / value['dut']
                if _hash_input_tree(root, self.ip['build']) != value['input_hashes']:
                    raise ValueError('Persisted constructed or repaired DUT changed')
                evidence = self.root / value['evidence']
                if sha256(evidence) != value['evidence_hash']:
                    raise ValueError('Persisted execution evidence changed')

    def execute(self, *, resume=False):
        with case_lock(self.root):
            path = self.root / 'case.json'
            if resume:
                if not path.is_file():
                    raise FileNotFoundError('No multi-agent case to resume')
                self.state = json.loads(path.read_text())
                if self.state['signature'] != self.signature:
                    raise ValueError('Case configuration, inputs or tools changed')
            else:
                if path.exists():
                    raise FileExistsError('Case exists; use agents resume')
                self.state = {'signature': self.signature, 'source': self.ip['source'],
                              'sample_id': self.ip['sample_id'], 'top_module': self.ip['top_module'],
                              'status': 'running', 'stage': 'A1', 'attempts': {}, 'outputs': {},
                              'feedback': {}, 'active': None, 'pending_failure': None,
                              'refinements': 0, 'history': [], 'benchmark_admitted': False}
                self.state['baseline'] = {'root': str(self.c_root), 'build': self.ip['build'],
                                          'input_hashes': _hash_input_tree(self.c_root, self.ip['build']),
                                          'ip_sha256': sha256(self.c_root / 'ip.json')}
                if self.contract_seed:
                    seed = self.contract_seed
                    if seed['input_hashes'] != self.state['baseline']['input_hashes']:
                        raise ValueError('Contract branch baseline differs from shared analysis')
                    if seed['build_sha256'] != digest(self.ip['build']):
                        raise ValueError('Shared analysis build/configuration differs from this case')
                    for seed_role, seed_value in [('A1', seed['analysis']), ('A2', seed['assessment'])]:
                        seed_path = self.root / 'roles' / f'{seed_role}_shared' / 'result.json'
                        write_json(seed_path, seed_value)
                        self.state['outputs'][seed_role] = {
                            'file': str(seed_path.relative_to(self.root)), 'hash': sha256(seed_path)}
                    self.state.update(stage='A3', analysis_reused_from=seed['source_case'])
                    if seed.get('initial_feedback'):
                        self.state['feedback']['A3'] = seed['initial_feedback']
                        self.state['imported_repair_context'] = seed['initial_feedback']
                self.save()
            self.validate_resume()
            if resume and self.state.get('status') == 'failed' and (
                    self.state.get('failure_category') == 'infrastructure_or_provider_response'
                    or self.state.get('retryable_after_external_recovery')):
                # Provider/transport failures are external.  Retry the failed
                # role in place, refund its semantic reservation, and preserve
                # all accepted upstream evidence.
                failed_role = self.state.get('stage') or (self.state.get('active') or {}).get('role')
                if failed_role:
                    attempts = self.state.setdefault('attempts', {})
                    if attempts.get(failed_role, 0) > 0:
                        attempts[failed_role] -= 1
                        self.budget.refund(failed_role)
                    resumes = self.state.setdefault('provider_resumes', [])
                    resumes.append({'at': isoformat(), 'stage': failed_role,
                                    'failure_reason': self.state.get('failure_reason')})
                    del resumes[:-20]
                self.state.update(status='running', active=None, pending_failure=None)
                for key in ('failure_reason', 'failure_category',
                            'retryable_after_external_recovery'):
                    self.state.pop(key, None)
                self.save()
            while self.state['status'] == 'running':
                if self.state['pending_failure']:
                    self.resolve_failure()
                    continue
                role = self.state['stage']
                if not self.state['active']:
                    attempt = self.state['attempts'].get(role, 0) + 1
                    role_limit = self.stage_limit(role)
                    if attempt > role_limit:
                        self.state.update(status='failed',
                                          failure_reason=f'{role}_attempt_limit_exhausted',
                                          failure_category='agent_attempt_limit')
                        self.save()
                        break
                    if self.budget.remaining_total() < 1:
                        self.state.update(status='failed', failure_reason='budget_exhausted',
                                          failure_category='case_budget_exhausted')
                        self.save()
                        break
                    self.state['attempts'][role] = attempt
                    self.state['active'] = {'role': role, 'attempt': attempt}
                    self.save()
                self.call_stage = role
                self.call_attempt = self.state['active']['attempt']
                self.attempt_dir = self.root / 'roles' / f'{role}_{self.call_attempt}'
                self.attempt_dir.mkdir(parents=True, exist_ok=True)
                self.announce(role, f'attempt {self.call_attempt}')
                try:
                    value = self.run_role(role)
                    self.accept(role, value)
                except LLMError as exc:
                    # Provider/transport/response failures cannot establish any
                    # RTL root cause. The client already spent bounded retries.
                    self.provider_failure(role, exc)
                except (OSError, ValueError, RuntimeError, KeyError) as exc:
                    # Do not include private execution files or model request text in A5 diagnostics.
                    detail = getattr(exc, 'diagnostic', {'error': str(exc)[:3000]})
                    if role in ('A3', 'A4', 'A5') and (self.root / 'calls.jsonl').exists():
                        # Fresh role contexts still need their own last draft to repair
                        # it. A5 receives only A5 proposals, never another role's draft.
                        own = [json.loads(line) for line in (self.root / 'calls.jsonl').read_text().splitlines()
                               if line.endswith('}')]
                        proposals = [entry['response']['output'] for entry in own
                                     if entry['role'] == role and entry['attempt'] == self.call_attempt]
                        if proposals:
                            detail['own_previous_proposal'] = proposals[-1]
                    self.state['pending_failure'] = {'stage': role, 'diagnostic': detail,
                                                    'attempt': self.call_attempt}
                    self.state['active'] = None
                    self.save()
                    self.announce(role, 'feedback required')
            self.save()
            return self.state

    def _prepare_verification_package(self, draft, contract, build, root, package):
        """Validate an A3 draft and freeze its verification package.

        Ordinary and staged A3 use this same admission logic, so the baseline
        checkpoint cannot accept a package with weaker coverage or functional
        requirements than a full-package calibration would enforce.
        """
        if draft.status != 'ready':
            raise RoleFailure({'status': draft.status, 'reason': draft.reason,
                               'requested_files': draft.requested_files,
                               'requested_spans': [span.model_dump() for span in draft.requested_spans]})
        if draft.requires_four_state:
            contract_text = ' '.join(str(contract.get(key, '')) for key in (
                'normal_behavior', 'trigger_conditions', 'security_property',
                'observations', 'verification_scope')).lower()
            explicit = any(token in contract_text for token in (
                'x/z', 'unknown', 'four-state', 'four state', 'metastab', 'don\'t care'))
            if not explicit:
                raise RoleFailure({'reason': 'requires_four_state is not justified by the contract. '
                                   'Do not upgrade ordinary digital protocol checks to X/Z. Regenerate '
                                   'with two-state Verilator unless the contract explicitly requires '
                                   'X/Z, unknown-state or metastability semantics.'})
            if not build.get('iverilog', {}).get('used_for_acceptance', True):
                raise RoleFailure({'reason': 'The contract declares four-state semantics, but Icarus is '
                                   'not an acceptance frontend for this IP. This branch needs a different '
                                   'contract or an available four-state backend; do not rewrite the '
                                   'immutable DUT to satisfy a diagnostic backend.'})
        functional_files, functional_scenarios = _functional_sources(draft)
        if not functional_files:
            raise RoleFailure({'reason': 'A ready verification draft has no functional test source'})
        if self._impact_aware(contract) and not _has_failure_diagnostic(
                [draft.testbench_source, draft.checker_source, *functional_files.values()]):
            raise RoleFailure({
                'reason': 'Impact-aware verification package must emit at least one concrete '
                          '$display("RTLBENCH_FAIL {\\"signal\\":\\"...\\",\\"expected\\":\\"...\\",'
                          '\\"observed\\":\\"...\\",\\"input\\":\\"...\\"}"); on the first functional '
                          'or legal-input mismatch. The repair role needs measured signal values; '
                          'generic mismatch prose or a comment is insufficient.'})
        for scenario in functional_scenarios:
            if not re.search(r'\b' + re.escape(scenario['module']) + r'\b',
                             draft.testbench_source):
                raise RoleFailure({'reason': f"Functional test module {scenario['module']} is not "
                                   'instantiated or referenced by testbench.sv. Integrate every '
                                   'functional checker into the single testbench.'})
        coverage_requirements = dict(draft.coverage_requirements)
        if functional_scenarios:
            minimum_checked = sum(item['checked_vectors'] for item in functional_scenarios)
            coverage_requirements['checked_vectors'] = max(
                coverage_requirements.get('checked_vectors', 0), minimum_checked)
        if self.config.get('agents', {}).get('require_multi_functional', False):
            checked = sum(item['checked_vectors'] for item in functional_scenarios) if functional_scenarios \
                else coverage_requirements.get('checked_vectors', 0)
            if checked < 2:
                raise RoleFailure({'reason': 'This benchmark requires at least two checked expected-result '
                                   'vectors (known-answer, boundary, reset recovery or back-to-back). '
                                   'A single module may hold both checks when the IP has one interface; '
                                   'split into multiple functional_tests files only when scenarios are '
                                   'genuinely independent. A transaction completion alone is not a check.'})
        if self.config.get('agents', {}).get('require_operation_coverage', False):
            required = coverage_requirements
            if required.get('normal_operations', 0) < 2 or required.get('security_observations', 0) < 1:
                raise RoleFailure({'reason': 'Declare measured normal_operations>=2 and security_observations>=1 '
                                   'using rtlbench_coverage monitors; clock sample counts are insufficient.'})
            if functional_scenarios and required.get('checked_vectors', 0) < 1:
                raise RoleFailure({'reason': 'Declare a checked_vectors coverage monitor wired to '
                                   'functional tests that compare expected results.'})
        if draft.requires_four_state and 'iverilog' not in build:
            raise RoleFailure({'reason': 'Four-state property requires Icarus backend but DUT build lacks iverilog configuration'})
        spec = VerificationSpec(top_module=build['top_module'], normal_scope=contract['normal_behavior'],
                                security_scope=[contract['security_property']], checker_entry='checker.sv',
                                testbench_entry='testbench.sv',
                                functional_entries=list(functional_files),
                                sampling=draft.sampling,
                                timeout_seconds=self.timeout, dut_parameters=draft.dut_parameters,
                                requires_four_state=draft.requires_four_state,
                                semantics_rationale=draft.semantics_rationale,
                                coverage_requirements=coverage_requirements)
        test_plan = {'simulation_top': 'rtlbench_tb', 'normal': contract['normal_behavior'],
                     'security': [contract['security_property']],
                     'functional_basis': [item.model_dump() for item in draft.functional_basis]}
        if functional_scenarios:
            test_plan['functional_scenarios'] = functional_scenarios
        if package.exists():
            revision = json.loads((package / 'frozen.json').read_text())['revision']
            verify_package(package, revision)
            expected_sources = {'checker.sv': draft.checker_source,
                                'testbench.sv': draft.testbench_source,
                                'rtlbench_reporter.sv': self._reporter(contract),
                                **functional_files}
            if any(not (package / name).is_file()
                   or (package / name).read_text() != source
                   for name, source in expected_sources.items()):
                raise ValueError('Persisted package differs from the recorded proposal')
        else:
            revision = generate_package(package, contract, spec, draft.checker_source,
                testbench=draft.testbench_source, functional_tests=functional_files,
                test_plan=test_plan,
                support_files={'rtlbench_reporter.sv': self._reporter(contract)}).package_revision
        return revision, functional_files, functional_scenarios

    def run_role(self, role):
        if (role == 'A1' and self.state['attempts'].get('A1', 0) == 1
                and self.config.get('agents', {}).get('analysis_seed_file')):
            seeded_path = Path(self.config['agents']['analysis_seed_file'])
            seeded = json.loads(seeded_path.read_text())
            if not isinstance(seeded, dict) or not isinstance(seeded.get('assets'), list):
                raise ValueError('A1 analysis seed has no assets')
            self.announce('A1', 'seeded source-grounded analysis')
            return seeded
        if (role == 'A2' and self.state['attempts'].get('A2', 0) == 1
                and self.config.get('agents', {}).get('contract_seed_file')):
            seeded_path = Path(self.config['agents']['contract_seed_file'])
            seeded = json.loads(seeded_path.read_text())
            contract = seeded.get('contract')
            if not isinstance(contract, dict):
                raise ValueError('A2 contract seed has no contract')
            a1 = self.output('A1')
            assets = {item['asset_id'] for item in a1.get('assets', [])}
            if not set(contract.get('assets') or []).issubset(assets):
                raise ValueError('A2 contract seed references assets absent from A1')
            self.announce('A2', 'seeded source-grounded contract')
            return seeded
        if (role == 'A3' and self.state['attempts'].get('A3', 0) == 1
                and self.config.get('agents', {}).get('verification_seed_file')):
            seeded_path = Path(self.config['agents']['verification_seed_file'])
            seeded_package = Path(self.config['agents']['verification_seed_package'])
            seeded = json.loads(seeded_path.read_text())
            if not seeded_package.is_dir():
                raise ValueError('A3 verification seed package is missing')
            destination = self.root / 'packages' / 'seeded_A3'
            if not destination.exists():
                shutil.copytree(seeded_package, destination)
            seeded = dict(seeded)
            seeded['package'] = str(destination.relative_to(self.root))
            self.announce('A3', 'seeded source-grounded verification package')
            return seeded
        latest = self.state['feedback'].get(role)
        imported = self.state.get('imported_repair_context') if role == 'A3' else None
        if imported:
            latest = {**imported, **(latest or {}), 'diagnostic': {
                **imported.get('diagnostic', {}), **(latest or {}).get('diagnostic', {})}}
        feedback = role_feedback(self.state['history'], role,
                                 latest, self.root)
        if role == 'A2' and self.state['attempts'].get('A2', 0) > 1:
            # A4 can discover that a function-preserving contract has no valid
            # variant while a protocol-legal trigger does violate the security
            # property.  Re-assessment gets a class lens, not a new policy:
            # A2 may still return no contract or keep its original class.
            conflict_text = json.dumps(self.state['feedback'].get('A2', {}),
                                       ensure_ascii=False).lower()
            if any(token in conflict_text for token in (
                    'function_preservation', 'function-preservation',
                    'functional_preservation', 'normal_function_not_preserved',
                    'unrelated_functional')):
                feedback = {**(feedback if isinstance(feedback, dict) else {}),
                            'preferred_vulnerability_class': 'legal_input_functional_violation'}
        kwargs = {'client': self.journal_client, 'consume_attempt': lambda: None,
                  'feedback': feedback}
        build, root = self.ip['build'], self.c_root
        if role == 'A1':
            structure = structure_context(root, build, tools=self.tools, output=self.root / 'structure')
            write_json(self.root / 'structure_context.json', structure)
            self.ip['structure_context'] = structure
            profile = runtime.analyze_semantics(root, self.ip, self.config, **kwargs)
            registry_path = self.root / 'asset_registry.json'
            previous = json.loads(registry_path.read_text()) if registry_path.exists() else None
            profile, registry = bind_asset_ids(profile, previous)
            write_json(registry_path, registry)
            revision_path = self.root / 'analysis_revisions' / (profile['catalog_revision'] + '.json')
            if not revision_path.exists():
                write_json(revision_path, profile)
            return profile
        analysis = self.output('A1')
        if role == 'A2':
            query_record = semantic_query(analysis)
            candidates = CWEIndex(Path(self.config['paths']['cwe'])).retrieve(
                query_record['query'], self.config.get('cwe', {}).get('top_k', 20))
            result = runtime.review_cwes(root, self.ip, analysis, candidates, self.config, **kwargs)
            write_json(self.attempt_dir / 'retrieval.json', candidates)
            write_json(self.attempt_dir / 'retrieval_query.json', dict(
                query_record, catalog_sha256=sha256(Path(self.config['paths']['cwe']))))
            result['context_requests'] = [item for item in result['assessments']
                                          if item['status'] == 'needs_context']
            write_json(self.attempt_dir / 'result.json', result)
            ensemble_passes = self.config.get('agents', {}).get('a2_ensemble_passes', 0)
            if (type(ensemble_passes) is not int or ensemble_passes < 0):
                raise ValueError('a2_ensemble_passes must be a nonnegative integer')
            if (ensemble_passes >= 2
                    and not self.state.get('a2_ensemble_done')):
                # Independent second assessment over the same frozen retrieval.
                # Only source-grounded, schema-valid contracts survive review.
                for pass_number in range(2, ensemble_passes + 1):
                    second_kwargs = dict(kwargs)
                    second_kwargs['feedback'] = {
                        'phase': f'a2_ensemble_pass_{pass_number}',
                        'reason': ['independent contract recall pass'],
                        'constraint': 'Assess only the supplied source-grounded candidates. '
                                      'Do not invent policy, assets, interfaces, or triggers. '
                                      'Return every supported contract that passes the same '
                                      'feasibility and evidence rules; a second opinion must '
                                      'not weaken the contract.',
                    }
                    try:
                        second = runtime.review_cwes(root, self.ip, analysis, candidates,
                                                     self.config, **second_kwargs)
                    except (LLMError, ValueError, RuntimeError, OSError) as exc:
                        # The extra opinion is optional.  A schema/provider failure in
                        # a later pass must not discard a valid primary assessment.
                        errors = self.state.setdefault('a2_ensemble_errors', [])
                        errors.append({'pass': pass_number, 'error': str(exc)[:1000],
                                       'primary_contract_retained': bool(result.get('contract'))})
                        del errors[:-8]
                        if result.get('contract'):
                            break
                        raise
                    second['context_requests'] = [
                        item for item in second['assessments']
                        if item['status'] == 'needs_context']
                    write_json(self.attempt_dir / f'result_ensemble_{pass_number}.json', second)
                    result = _merge_a2_results(result, second)
                    write_json(self.attempt_dir / 'result.json', result)
                self.state['a2_ensemble_done'] = True
            if (not result['contract']
                    and self.config.get('agents', {}).get('a2_retry_no_contract', False)
                    and self.state['attempts'].get('A2', 0) == 1):
                # One bounded self-consistency pass.  It uses the same frozen
                # retrieval and evidence rules; it cannot invent a contract.
                second_kwargs = dict(kwargs)
                second_kwargs['feedback'] = {
                    'phase': 'a2_second_pass',
                    'reason': ['first pass returned no supported contract'],
                    'constraint': 'Re-examine only the supplied source-grounded candidates. '
                                  'Do not invent missing policy, assets, or interfaces. Return '
                                  'a supported contract only if the source establishes a feasible '
                                  'security invariant; otherwise preserve the no-contract outcome.',
                }
                second = runtime.review_cwes(root, self.ip, analysis, candidates,
                                             self.config, **second_kwargs)
                second['context_requests'] = [
                    item for item in second['assessments']
                    if item['status'] == 'needs_context']
                write_json(self.attempt_dir / 'result_second_pass.json', second)
                if second.get('contract'):
                    result = second
                    write_json(self.attempt_dir / 'result.json', result)
            if not result['contract']:
                raise RoleFailure({'reason': 'No design-grounded supported CWE contract',
                                   'assessments': result['assessments']})
            return result
        a2_result = self.output('A2')
        contract = a2_result['contract']
        assessment = next((item for item in a2_result.get('assessments', [])
                           if item.get('cwe_id') == contract.get('cwe_id')), None)
        analysis_for_patch = dict(analysis, contract_assessment=assessment)
        strategy_hint = None
        if role == 'A4':
            multi_settings = self.config.get('agents', {}).get('multi_granularity', {})
            if multi_settings.get('enabled', False):
                strategy_hint = select_injection_strategy(
                    contract, assessment, analysis, build, root,
                    allow_contract_evidence=multi_settings.get('use_contract_evidence', True))
                forced = multi_settings.get('force_strategy')
                if forced in {'multi_site_single_module', 'multi_module', 'cross_file',
                              'coordinated_multi_file'}:
                    strategy_hint = {
                        'strategy': forced,
                        'reason': 'Explicit multi-granularity exploration requested by configuration.',
                        'source': 'config_force',
                        'force': True,
                        'fallback': 'unsupported',
                    }
                elif self.state.get('a4_single_site_fallback'):
                    strategy_hint = {
                        'strategy': 'single_site',
                        'reason': 'A prior multi-site A4 attempt failed; use the preserved single-site fallback.',
                        'source': 'failure_fallback',
                        'fallback': 'single_site',
                    }
            else:
                strategy_hint = {
                    'strategy': 'single_site',
                    'reason': 'Multi-granularity injection is disabled for this configuration.',
                    'source': 'config_default',
                    'fallback': 'single_site',
                }
            analysis_for_patch['injection_strategy_hint'] = strategy_hint
        if role == 'A4' and self.state['attempts'].get('A4', 0) >= 2:
            a3_result = self.output('A3')
            if a3_result.get('challenge_sites'):
                analysis_for_patch['calibration_sites'] = a3_result['challenge_sites']
        label = f'{role}_{self.call_attempt}'
        package = self.root / 'packages' / label
        logs = self.root / 'executions' / label
        if role == 'A3':
            if self.config.get('agents', {}).get('staged_a3', False):
                return self._run_a3_staged(analysis, contract, build, package, logs, kwargs)
            proposal_file = self.attempt_dir / 'proposal.json'
            evidence_file = self.root / 'roles' / 'A3_evidence.json'

            # Load accumulated evidence from prior attempts
            prior_evidence = None
            if evidence_file.exists():
                prior_evidence = json.loads(evidence_file.read_text())

            if proposal_file.exists():
                draft = runtime.VerificationDraft.model_validate(json.loads(proposal_file.read_text()))
            else:
                draft = runtime.propose_verification(root, self.ip, analysis, contract, self.config,
                                                    prior_evidence=prior_evidence, **kwargs)
                write_json(proposal_file, draft.model_dump())

            # Persist accumulated evidence for next attempt
            if draft.evidence_accumulated:
                write_json(evidence_file, draft.evidence_accumulated.model_dump())

            if draft.status != 'ready':
                raise RoleFailure({'status': draft.status, 'reason': draft.reason,
                                   'requested_files': draft.requested_files,
                                   'requested_spans': [span.model_dump() for span in draft.requested_spans]})
            revision, _, _ = self._prepare_verification_package(
                draft, contract, build, root, package)
            challenge = self.root / 'workspaces' / ('challenge_' + label)
            patch = runtime.edits_to_patch(root, build, draft.challenge_edits)
            if not challenge.exists():
                apply_construction(challenge, contract, {name: contained(root, name).read_text()
                                   for name in build['compile_files']}, patch,
                                   allowed_files=set(build['compile_files']))
                for name in build.get('header_files', []) + build.get('resources', []):
                    target = contained(challenge, name)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(contained(root, name), target)
            # A completed calibration can be reused; interrupted EDA gets a fresh execution directory.
            complete = sorted(logs.glob('run_*/calibration.json'))
            if complete:
                evidence = complete[-1]
                report = json.loads(evidence.read_text())
                if (report['baseline_input_hashes'] != _hash_input_tree(root, build)
                        or report['challenge_input_hashes'] != _hash_input_tree(challenge, build)
                        or report['package_revision'] != revision):
                    raise ValueError('Calibration inputs changed')
            else:
                index = len(list(logs.glob('run_*'))) + 1
                execution = logs / f'run_{index:03d}'
                report = run_package_calibration(package, root, challenge, build, self.tools, execution,
                                                expected_revision=revision, timeout=self.timeout)
                evidence = execution / 'calibration.json'
            if not report['calibration']['execution_calibrated']:
                failure = {'reason': report['calibration']['reasons'],
                           'baseline': diagnostic(report['baseline'], include_logs=True),
                           'challenge': diagnostic(report['challenge'], include_logs=True)}
                if (report['baseline']['result']['property_result'] == 'violated'
                        and report['baseline']['result']['functional_result'] == 'passed'):
                    failure['classification'] = 'baseline_already_violates_candidate'
                    failure['constraint'] = 'Keep the contract intact. Establish a checker defect or skip C/V/R; do not weaken the property to make the baseline clean.'
                raise RoleFailure(failure)
            return {'package': str(package.relative_to(self.root)), 'revision': revision,
                    'calibration': report['calibration'], 'evidence': str(evidence.relative_to(self.root)),
                    'evidence_hash': sha256(evidence), 'benchmark_admitted': False}
        verification = self.output('A3')
        package, revision = self.root / verification['package'], verification['revision']
        a4 = self.output('A4') if role == 'A5' else None
        root = self.root / a4['dut'] if a4 else root
        public_diagnostic = a4['diagnostic'] if a4 else None
        proposal_file = self.attempt_dir / 'proposal.json'
        if (role == 'A4' and not proposal_file.exists()
                and self.config.get('agents', {}).get('construction_seed_file')):
            seed_path = Path(self.config['agents']['construction_seed_file'])
            shutil.copyfile(seed_path, proposal_file)
        if proposal_file.exists():
            proposal = runtime.PatchProposal.model_validate(json.loads(proposal_file.read_text()))
            patch = runtime.edits_to_patch(root, build, proposal.edits) if proposal.status == 'ready' else None
        else:
            proposal, patch = runtime.propose_patch(role, root, self.ip, contract, self.config,
                                                  diagnostic=public_diagnostic,
                                                  analysis=analysis_for_patch,
                                                  strategy_hint=strategy_hint, **kwargs)
            write_json(proposal_file, proposal.model_dump())
        if proposal.status != 'ready':
            raise RoleFailure({'status': proposal.status, 'reason': proposal.reason,
                               'requested_files': proposal.requested_files,
                               'requested_spans': [span.model_dump() for span in proposal.requested_spans]})
        if role == 'A4' and isinstance(strategy_hint, dict) and strategy_hint.get('force'):
            required = strategy_hint.get('strategy')
            if not forced_strategy_allows(required, proposal.strategy):
                raise RoleFailure({
                    'reason': 'forced multi-granularity exploration returned a weaker strategy',
                    'required_strategy': required,
                    'strategy': proposal.strategy,
                    'constraint': 'Return a patch whose actual structure satisfies the required '
                                  'strategy (multi_module means >=2 modified modules; cross_file '
                                  'means >=2 semantic files) or unsupported; do not silently '
                                  'downgrade to single-site or multi-site-single-module.'})
        (self.attempt_dir / 'patch.diff').write_text(patch)
        dut = self.root / 'workspaces' / label
        if role == 'A4':
            self._strategy_audit = None
            # The declared strategy is a structural claim.  Check it against the
            # actual diff before spending C/V/ablation executions, so a model
            # cannot label a single-site edit as multi-module (or vice versa).
            try:
                precheck = analyze_patch_complexity(root, build, patch)
            except (ValueError, OSError):
                precheck = None
            if precheck is not None:
                declared_strategy = proposal.strategy
                strategy = declared_strategy
                inferred_strategy = False
                consistent = strategy_matches_complexity(strategy, precheck)
                if (strategy == 'single_site' and not consistent
                        and precheck['edit_site_count'] > 0):
                    # A non-forced model may omit the strategy label while
                    # actually editing multiple logical sites.  Deterministic
                    # complexity is authoritative; label the real structure and
                    # let ablation decide whether coordination is necessary.
                    if precheck['modified_module_count'] >= 2:
                        strategy = 'multi_module'
                    elif precheck.get('semantic_modified_file_count', 0) >= 2:
                        strategy = 'cross_file'
                    else:
                        strategy = 'multi_site_single_module'
                    proposal.strategy = strategy
                    inferred_strategy = True
                    consistent = strategy_matches_complexity(strategy, precheck)
                rationale_sites = {item.site_id for item in proposal.site_rationale}
                edit_sites = {edit.site_id for edit in proposal.edits}
                if (not consistent
                        or (strategy != 'single_site' and not inferred_strategy
                            and (len(rationale_sites) < 2 or len(edit_sites) < 2))):
                    raise RoleFailure({
                        'reason': 'proposal strategy is inconsistent with the actual patch structure',
                        'declared_strategy': declared_strategy,
                        'strategy': strategy,
                        'complexity': precheck,
                        'site_rationale_sites': sorted(rationale_sites),
                        'edit_site_ids': sorted(edit_sites),
                        'constraint': 'Report the strategy that describes the actual edit set. '
                                      'multi_module requires at least two modified module definitions; '
                                      'multi_site_single_module requires at least two logical sites in '
                                      'one module; cross_file requires at least two files; '
                                      'coordinated_multi_file requires both. Multi-site strategies '
                                      'require site_rationale for at least two distinct site_ids. '
                                      'Do not relabel a single-site edit.',
                    })
                self._strategy_audit = {
                    'declared': declared_strategy, 'effective': strategy,
                    'inferred': inferred_strategy, 'complexity': precheck,
                    'edit_site_ids': sorted(edit_sites),
                    'rationale_site_ids': sorted(rationale_sites),
                }
            report = run_construction_evaluation(package, root, dut, contract, build,
                set(build['compile_files']), patch, self.tools, logs, expected_revision=revision,
                timeout=self.timeout, resume=(logs / 'request.json').exists(),
                analysis=analysis_for_patch)
            evidence = logs / 'construction_eval.json'
            if report['status'] != 'cv_candidate':
                failure = {'reason': report['classification_reasons'],
                           'C': diagnostic(report['C'], include_logs=True),
                           'V': diagnostic(report.get('V') or {}, include_logs=True),
                           'causality': report.get('causality'),
                           'functional_failure_class': report.get(
                               'functional_failure_class', 'none'),
                           'causality_status': report.get('causality_status',
                                                          'not_applicable')}
                try:
                    impact = impact_record(RunResult.model_validate(report['V']['result']), contract)
                    failure.update(impact)
                    failure['contract_vulnerability_class'] = contract.get(
                        'vulnerability_class', 'function_preserving')
                    failure['unrelated_damage'] = (
                        impact['functional_impact_type'] == 'unrelated_damage')
                    failure['impact_guidance'] = (
                        'Unrelated functional damage: the normal workload failed without a '
                        'target-related anomaly. Do not relabel it as a security anomaly; '
                        'preserve normal behavior or choose another contract.'
                        if failure['unrelated_damage'] else
                        'Target-related functional anomalies are allowed only when the contract '
                        'class is security_functional_anomaly or legal_input_functional_violation '
                        'and the anomaly is measured by the matching anomaly counter; the '
                        'property must still be violated, and the Controller verifies causality '
                        'independently.')
                except (KeyError, TypeError, ValueError):
                    pass
                failure['strategy'] = proposal.strategy
                failure['strategy_audit'] = getattr(self, '_strategy_audit', None)
                try:
                    failure['complexity'] = analyze_patch_complexity(root, build, patch)
                except (ValueError, OSError):
                    pass
                if proposal.strategy != 'single_site':
                    failure['route_hint'] = (
                        'The multi-site/cross-module hypothesis did not produce an accepted V. '
                        'A4 may retry with fewer sites or the single_site fallback; do not '
                        'relabel the failure as an A3 trigger defect unless security_observations '
                        'are zero or the trigger is unreached.')
                raise RoleFailure(failure)
            # Deterministic complexity labels are computed from the executed
            # patch, never accepted from the model.  Multi-site patches get a
            # bounded counterfactual probe before A5 sees the candidate.
            hierarchy = analyze_hierarchy(root, build)
            complexity = analyze_patch_complexity(root, build, patch, hierarchy)
            multi_settings = self.config.get('agents', {}).get('multi_granularity', {})
            ablation = None
            ablation_path = logs / 'ablation' / 'ablation.json'
            if ablation_path.is_file():
                ablation = json.loads(ablation_path.read_text())
            elif (complexity['edit_site_count'] > 1
                  and multi_settings.get('ablation_enabled', False)
                  and len({edit.site_id for edit in proposal.edits}) > 1):
                try:
                    ablation_edits = []
                    for edit in proposal.edits:
                        item = edit.model_dump()
                        ablation_edits.append(item)
                    ablation = run_ablation(
                        package=package, c_root=root, build=build, contract=contract,
                        tools=self.tools, edits=ablation_edits,
                        full_result=report['V']['result'], output=logs / 'ablation',
                        expected_revision=revision, timeout=self.timeout,
                        max_variants=int(multi_settings.get('ablation_max_variants', 4)),
                        structural_cross_module=complexity['structural_cross_module'],
                        c_result=report['C']['result'], analysis=analysis_for_patch)
                except Exception as exc:
                    ablation = {
                        'status': 'failed', 'coordination_status': 'unverified',
                        'coordination_required': False,
                        'cross_module_causality_verified': False,
                        'cross_module_impact_observed': False,
                        'rationale': f'{type(exc).__name__}: {exc}'[:1000],
                        'benchmark_admitted': False,
                    }
            report['complexity'] = merge_ablation(complexity, ablation)
            report['strategy_audit'] = getattr(self, '_strategy_audit', None)
            if complexity['structural_cross_module']:
                report['complexity']['cross_module_impact_observed'] = True
            report['ablation'] = ablation
            write_json(evidence, report)
            public_diagnostic = _diagnostic_projection(report['V'], report.get('causality'))
        else:
            report = run_repair_evaluation(package, self.root / a4['evaluation'], root, dut, contract,
                build, set(build['compile_files']), public_diagnostic, patch, self.tools, logs,
                expected_revision=revision, timeout=self.timeout, resume=(logs / 'request.json').exists())
            evidence = logs / 'repair_eval.json'
            if report['status'] != 'repair_success':
                # Deliberately no tool stdout, checker text, clean RTL or construction metadata.
                feedback = {'reason': report['classification_reasons'],
                            'V': diagnostic(report['V'], include_logs=False),
                            'R': diagnostic(report.get('R') or {}, include_logs=False),
                            'own_edits': [edit.model_dump() for edit in proposal.edits]}
                if (report.get('R') or {}).get('result', {}).get('execution_status') != 'completed':
                    public_compile = logs / 'public_compile'
                    if not public_compile.exists():
                        compile_rtl(self.tools, dut, build, public_compile, timeout=self.timeout)
                    # This separate compilation contains only A5's own RTL, no hidden tests.
                    stderr = public_compile / 'stderr.log'
                    feedback['own_dut_compile'] = stderr.read_text(errors='replace')[-6000:] if stderr.exists() else ''
                raise RoleFailure(feedback)
        return {'dut': str(dut.relative_to(self.root)), 'evaluation': str(logs.relative_to(self.root)),
                'evidence': str(evidence.relative_to(self.root)), 'evidence_hash': sha256(evidence),
                'input_hashes': _hash_input_tree(dut, build), 'diagnostic': public_diagnostic,
                'strategy': proposal.strategy, 'complexity': report.get('complexity'),
                'ablation': report.get('ablation'),
                'result': report['status'], 'benchmark_admitted': False}

    def _impact_aware(self, contract=None) -> bool:
        """Use the V2 reporter when the contract needs measured anomaly evidence."""
        if not self.config.get('agents', {}).get('functional_impact_model', False):
            return False
        if contract is None:
            return True
        if isinstance(contract, dict):
            value = contract.get('vulnerability_class')
        else:
            value = getattr(contract, 'vulnerability_class', None)
        return value in {'security_functional_anomaly', 'legal_input_functional_violation'}

    def _reporter(self, contract=None) -> str:
        return reporter_source(self._impact_aware(contract))

    def _functional_mutation_refinement(self, package, build, revision, baseline_report,
                                        analysis, contract, logs, draft, mutation,
                                        kwargs) -> dict | None:
        """Feed undetected functional mutants back to A3 once, bounded.

        The refinement may only strengthen functional tests/testbench; the
        contract, security checker and security property remain frozen.  The
        revised package is accepted only if its own baseline and mutation run
        beat the original calibrated score.
        """
        settings = self.config.get('agents', {})
        if not settings.get('functional_mutation_refine', False):
            return None
        score = mutation.get('mutation_score')
        minimum = settings.get('functional_mutation_min_score', 0.6)
        if score is None or score >= minimum:
            return None
        attempts = settings.get('functional_mutation_refine_attempts', 1)
        if type(attempts) is not int or attempts < 1:
            return None
        try:
            full = json.loads((self.root / mutation['evidence']).read_text())
        except (KeyError, OSError, ValueError):
            return None
        survivors = [
            {'file': item['site']['file'], 'line': item['site']['line'],
             'old': item['site']['old'], 'new': item['site']['new'],
             'kind': item['site'].get('kind')}
            for item in full.get('mutants', [])
            if item.get('classification') == 'survived'
        ]
        if not survivors:
            return None
        feedback = {
            'phase': 'functional_calibration',
            'reason': ['undetected_functional_mutants'],
            'diagnostic': {
                'mutation_score': score,
                'mutation_score_grade': mutation.get('mutation_score_grade'),
                'survived_mutants': survivors[:12],
                'functional_scenario_coverage': full.get(
                    'functional_scenario_coverage', {}),
            },
            'previous_executable_draft': draft.model_dump(),
            'constraint': 'Revise only functional tests/testbench to detect the listed '
                          'single-site mutants with expected-result checks. Keep the '
                          'contract, security checker, property and normal-workload scope '
                          'unchanged. Do not hardcode DUT outputs or weaken checks.',
        }
        proposal_path = self.attempt_dir / 'baseline_proposal_fm.json'
        try:
            if proposal_path.exists():
                refined = runtime.VerificationDraft.model_validate(
                    json.loads(proposal_path.read_text()))
            else:
                refined = runtime.propose_verification(
                    self.c_root, self.ip, analysis, contract, self.config,
                    prior_evidence=(draft.evidence_accumulated.model_dump()
                                    if draft.evidence_accumulated else None),
                    staged=True, validate_challenge=False, feedback=feedback,
                    client=self.journal_client, consume_attempt=lambda: None,
                )
                write_json(proposal_path, refined.model_dump())
        except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
            return {'accepted': False,
                    'reasons': ['functional_refinement_provider_or_validation_failure'],
                    'error': str(exc)[:2000]}
        if refined.status != 'ready':
            return {'accepted': False, 'reasons': ['functional_refinement_not_ready'],
                    'status': refined.status, 'reason': refined.reason}
        refined_package = package.with_name(package.name + '_fm')
        try:
            refined_revision, _, _ = self._prepare_verification_package(
                refined, contract, build, self.c_root, refined_package)
            refined_report, refined_evidence = self._run_baseline_package(
                refined_package, build, refined_revision, logs, force_new=True)
        except (OSError, ValueError, RuntimeError) as exc:
            return {'accepted': False, 'reasons': ['functional_refinement_execution_error'],
                    'error': str(exc)[:2000]}
        reasons = self._baseline_reasons(refined_report, contract)
        if reasons:
            return {'accepted': False, 'reasons': reasons,
                    'status': 'baseline_rejected'}
        refined_mutation = self._functional_mutation_calibration(
            refined_package, build, refined_revision, refined_report, tag='_refine')
        refined_score = refined_mutation.get('mutation_score')
        improved = (refined_score is not None
                    and (score is None or refined_score > score))
        return {
            'accepted': improved,
            'package': refined_package,
            'revision': refined_revision,
            'report': refined_report,
            'evidence': refined_evidence,
            'mutation': refined_mutation,
            'original_score': score,
            'refined_score': refined_score,
            'diagnostic': feedback['diagnostic'],
            'reasons': [] if improved else ['functional_refinement_not_better'],
        }

    def _structural_coverage(self, package, build, revision) -> dict:
        """Measure line/branch coverage separately from functional scenarios."""
        settings = self.config.get('agents', {})
        output = self.attempt_dir / 'structural_coverage.json'
        if not settings.get('structural_coverage_enabled', False):
            return {'status': 'disabled', 'benchmark_admitted': False}
        if output.is_file():
            report = json.loads(output.read_text())
        else:
            report = measure_structural_coverage(
                package, self.c_root, build, self.tools,
                self.attempt_dir / 'structural_coverage_run',
                expected_revision=revision,
                timeout=settings.get('structural_coverage_timeout', 120),
            )
        if not output.is_file():
            return {
                'status': report.get('status', 'not_run'),
                'reason': report.get('reason'),
                'fsm_coverage': report.get('fsm_coverage'),
                'error': report.get('error'),
                'evidence': None,
                'benchmark_admitted': False,
            }
        return {
            'status': report.get('status'),
            'reason': report.get('reason'),
            'line_coverage': report.get('line_coverage'),
            'branch_coverage': report.get('branch_coverage'),
            'line_counts': report.get('line_counts'),
            'branch_counts': report.get('branch_counts'),
            'fsm_coverage': report.get('fsm_coverage'),
            'evidence': str(output.relative_to(self.root)),
            'evidence_hash': sha256(output) if output.is_file() else None,
            'benchmark_admitted': False,
        }

    def _functional_mutation_calibration(self, package, build, revision,
                                         baseline_report, *, tag='') -> dict:
        """Run bounded functional mutants after the baseline package is accepted.

        The calibration is evidence about the functional checker, not a candidate
        sample.  A weak score is reported for pilot threshold analysis; it does not
        retroactively alter the frozen baseline or the security package.
        """
        settings = self.config.get('agents', {})
        evidence_path = self.attempt_dir / f'functional_mutation{tag}' / 'functional_mutation.json'
        if not settings.get('functional_mutation_enabled', False):
            return {'status': 'disabled', 'benchmark_admitted': False}
        if evidence_path.is_file():
            report = json.loads(evidence_path.read_text())
        else:
            run_dir = evidence_path.parent
            if run_dir.exists():
                # Preserve an interrupted attempt and calibrate in a fresh directory.
                run_dir = run_dir.with_name(run_dir.name + '_retry')
                evidence_path = run_dir / 'functional_mutation.json'
            try:
                report = run_functional_mutation_calibration(
                    package, self.c_root, build, self.tools,
                    run_dir,
                    expected_revision=revision,
                    baseline_report=baseline_report,
                    budget=settings.get('functional_mutation_budget', 8),
                    timeout=settings.get('functional_mutation_timeout', 60),
                    max_total_seconds=settings.get(
                        'functional_mutation_max_seconds', 900),
                )
            except Exception as exc:
                report = {
                    'status': 'not_run', 'error': str(exc)[:2000],
                    'benchmark_admitted': False,
                }
                run_dir.mkdir(parents=True, exist_ok=True)
                evidence_path.write_text(json.dumps(report, indent=2) + '\n')
        return {
            'status': report.get('status', 'not_run'),
            'evidence': str(evidence_path.relative_to(self.root)),
            'evidence_hash': sha256(evidence_path),
            'mutation_score': report.get('mutation_score'),
            'mutation_score_grade': report.get('mutation_score_grade'),
            'classification_counts': report.get('classification_counts', {}),
            'executed_mutants': report.get('executed_mutants', 0),
            'valid_executed': report.get('valid_executed', 0),
            'budget_exhausted': report.get('budget_exhausted', False),
            'error': report.get('error'),
            'benchmark_admitted': False,
        }

    @staticmethod
    def _baseline_reasons(report, contract=None):
        """Accept a baseline only when it executed and established a clean normal run."""
        result = report.get('result') or {}
        reasons = []
        if result.get('execution_status') != 'completed':
            reasons.append('baseline_not_completed')
        try:
            from rtlbench.schemas import RunResult
            parsed = RunResult.model_validate(result)
            reasons.extend(functional_reasons(parsed, contract, 'C'))
        except (TypeError, ValueError):
            if result.get('functional_result') != 'passed':
                reasons.append('baseline_function_not_passed')
        # Preserve the historical reason label for downstream routing and tests.
        if result.get('functional_result') != 'passed':
            reasons.append('baseline_function_not_passed')
        if result.get('property_result') != 'no_violation_observed':
            reasons.append('baseline_property_not_clean')
        if int(result.get('checks') or 0) <= 0:
            reasons.append('baseline_has_no_checks')
        coverage = report.get('coverage')
        if coverage is not None and not coverage.get('passed'):
            reasons.append('baseline_coverage_not_met')
        return reasons

    def _run_baseline_package(self, package, build, revision, logs, *, force_new=False):
        """Execute the baseline package once, reusing complete evidence after a resume."""
        expected_hashes = _hash_input_tree(self.c_root, build)
        if not force_new:
            for result_file in sorted(logs.glob('baseline_*/package_result.json')):
                report = json.loads(result_file.read_text())
                if (report.get('package_revision') == revision
                        and report.get('package_verified') is True
                        and report.get('input_hashes') == expected_hashes):
                    return report, result_file
        index = len(list(logs.glob('baseline_*'))) + 1
        execution = logs / f'baseline_{index:03d}'
        report = run_package(package, self.c_root, build, self.tools, execution,
                             expected_revision=revision, timeout=self.timeout)
        return report, execution / 'package_result.json'

    def _run_or_reuse_challenge_calibration(self, package, challenge, build, revision, logs,
                                            baseline_report):
        """Run one challenge workspace, reusing a completed matching calibration."""
        challenge_hashes = _hash_input_tree(challenge, build)
        baseline_hashes = _hash_input_tree(self.c_root, build)
        for result_file in sorted(logs.glob('challenge_*/calibration.json')):
            report = json.loads(result_file.read_text())
            if (report.get('package_revision') == revision
                    and report.get('package_hashes') == baseline_report.get('package_hashes')
                    and report.get('baseline_input_hashes') == baseline_hashes
                    and report.get('challenge_input_hashes') == challenge_hashes):
                return result_file.parent, report
        index = len(list(logs.glob('challenge_*'))) + 1
        execution = logs / f'challenge_{index:03d}'
        report = run_package_calibration(
            package, self.c_root, challenge, build, self.tools, execution,
            expected_revision=revision, timeout=self.timeout, baseline_report=baseline_report)
        return execution, report

    def _run_a3_staged(self, analysis, contract, build, package, logs, kwargs):
        """Two-checkpoint A3: freeze an accepted baseline, then retry only challenge edits."""
        evidence_file = self.root / 'roles' / 'A3_evidence.json'
        prior_evidence = json.loads(evidence_file.read_text()) if evidence_file.exists() else None
        baseline_attempts = self.config.get('agents', {}).get('a3_baseline_attempts', 2)
        if type(baseline_attempts) is not int or baseline_attempts < 1:
            raise ValueError('a3_baseline_attempts must be a positive integer')
        baseline_report = baseline_evidence = checkpoint = None
        revision = None
        feedback = kwargs.get('feedback')

        def retry_feedback(value, report, reasons, error=None):
            diagnostic_value = (diagnostic(report, include_logs=True)
                                if report is not None else {'error': error or 'baseline execution failed'})
            diagnostic_value['reason'] = reasons
            if report is not None:
                result = report.get('result') or {}
                # Surface the deterministic failure facts instead of burying
                # them in a long log; the full report remains available.
                diagnostic_value.update({
                    'failure_context': (result.get('failure_context') or [])[:8],
                    'unknowns': result.get('unknowns'),
                    'checks': result.get('checks'),
                    'property_result': result.get('property_result'),
                    'normal_functional_result': (result.get('normal_functional_result')
                                                 or result.get('functional_result')),
                    'coverage': report.get('coverage'),
                    'semantics': report.get('semantics'),
                })
            return {
                'phase': 'baseline',
                'reason': reasons,
                'diagnostic': diagnostic_value,
                'previous_executable_draft': value.model_dump(),
                'constraint': baseline_retry_constraint(reasons),
                'baseline_requirements': list(_BASELINE_DIAGNOSTIC_REQUIREMENTS),
            }

        for baseline_attempt in range(1, baseline_attempts + 1):
            suffix = '' if baseline_attempt == 1 else f'_{baseline_attempt:02d}'
            proposal_file = self.attempt_dir / f'baseline_proposal{suffix}.json'
            if proposal_file.exists():
                draft = runtime.VerificationDraft.model_validate(
                    json.loads(proposal_file.read_text()))
                if draft.evidence_accumulated:
                    write_json(evidence_file, draft.evidence_accumulated.model_dump())
                    prior_evidence = draft.evidence_accumulated.model_dump()
                prior_checkpoint = self.attempt_dir / f'baseline_checkpoint{suffix}.json'
                if prior_checkpoint.exists():
                    prior = json.loads(prior_checkpoint.read_text())
                    if not prior.get('accepted'):
                        prior_report = None
                        if prior.get('evidence') and (self.root / prior['evidence']).is_file():
                            prior_report = json.loads((self.root / prior['evidence']).read_text())
                        feedback = retry_feedback(draft, prior_report, prior.get('reasons', []),
                                                  prior.get('error'))
            else:
                call_kwargs = dict(kwargs)
                call_kwargs['feedback'] = feedback
                draft = runtime.propose_verification(
                    self.c_root, self.ip, analysis, contract, self.config,
                    prior_evidence=prior_evidence, staged=True, validate_challenge=False,
                    **call_kwargs)
                write_json(proposal_file, draft.model_dump())
                if draft.evidence_accumulated:
                    write_json(evidence_file, draft.evidence_accumulated.model_dump())
                    prior_evidence = draft.evidence_accumulated.model_dump()
            if draft.status != 'ready':
                if draft.status == 'needs_context' and baseline_attempt < baseline_attempts:
                    feedback = {
                        'phase': 'baseline',
                        'reason': draft.reason,
                        'diagnostic': {'requested_files': draft.requested_files,
                                       'requested_spans': [span.model_dump()
                                                           for span in draft.requested_spans]},
                        'constraint': 'Use the supplied source windows and return a ready baseline '
                                      'package; do not add challenge edits yet.',
                    }
                    continue
                raise RoleFailure({'status': draft.status, 'reason': draft.reason,
                                   'requested_files': draft.requested_files,
                                   'requested_spans': [span.model_dump()
                                                       for span in draft.requested_spans]})
            attempt_package = package if baseline_attempt == 1 else package.with_name(
                f'{package.name}_b{baseline_attempt:02d}')
            revision, _, _ = self._prepare_verification_package(
                draft, contract, build, self.c_root, attempt_package)
            report, evidence = None, None
            error = None
            try:
                report, evidence = self._run_baseline_package(
                    attempt_package, build, revision, logs, force_new=baseline_attempt > 1)
            except (OSError, ValueError, RuntimeError) as exc:
                error = str(exc)[:3000]
            baseline_reasons = (self._baseline_reasons(report, contract) if report is not None
                                else ['baseline_execution_error'])
            checkpoint = {
                'phase': 'baseline',
                'baseline_attempt': baseline_attempt,
                'package': str(attempt_package.relative_to(self.root)),
                'revision': revision,
                'package_hashes': (report or {}).get('package_hashes'),
                'baseline_input_hashes': (report or {}).get('input_hashes'),
                'evidence': str(evidence.relative_to(self.root)) if evidence else None,
                'evidence_hash': sha256(evidence) if evidence else None,
                'reasons': baseline_reasons,
                'error': error,
                'accepted': not baseline_reasons,
                'benchmark_admitted': False,
            }
            write_json(self.attempt_dir / f'baseline_checkpoint{suffix}.json', checkpoint)
            write_json(self.attempt_dir / 'baseline_checkpoint.json', checkpoint)
            if not baseline_reasons:
                break
            if baseline_attempt < baseline_attempts:
                feedback = retry_feedback(draft, report, baseline_reasons, error)
                self.announce('A3', f'baseline rejected; local revision {baseline_attempt + 1}')
                continue
            raise RoleFailure({
                'phase': 'baseline',
                'reason': baseline_reasons,
                'baseline': (diagnostic(report, include_logs=True) if report is not None
                             else {'error': error or 'baseline execution failed'}),
                'baseline_attempts': baseline_attempts,
                'constraint': 'The baseline package is not accepted after local revisions. Fix interface '
                              'binding, reset, functional expectations, checker sampling or measured '
                              'coverage. Do not propose challenge edits yet.',
            })
        baseline_report, baseline_evidence = report, evidence
        # The accepted baseline may be a locally revised package; challenge
        # calibration and the final A3 result must use that exact revision.
        package = attempt_package
        functional_mutation = self._functional_mutation_calibration(
            package, build, revision, baseline_report)
        checkpoint['functional_mutation'] = functional_mutation
        refinement = self._functional_mutation_refinement(
            package, build, revision, baseline_report, analysis, contract,
            logs, draft, functional_mutation, kwargs)
        if refinement is not None:
            checkpoint['functional_mutation_refinement'] = {
                key: value for key, value in refinement.items()
                if key not in {'package', 'report', 'evidence'}
            }
            if refinement.get('accepted'):
                package = refinement['package']
                revision = refinement['revision']
                baseline_report = refinement['report']
                baseline_evidence = refinement['evidence']
                functional_mutation = refinement['mutation']
                checkpoint.update({
                    'package': str(package.relative_to(self.root)),
                    'revision': revision,
                    'package_hashes': baseline_report.get('package_hashes'),
                    'baseline_input_hashes': baseline_report.get('input_hashes'),
                    'evidence': str(baseline_evidence.relative_to(self.root)),
                    'evidence_hash': sha256(baseline_evidence),
                    'functional_mutation': functional_mutation,
                })
        structural_coverage = self._structural_coverage(package, build, revision)
        checkpoint['structural_coverage'] = structural_coverage
        write_json(self.attempt_dir / 'baseline_checkpoint.json', checkpoint)
        self.announce('A3', 'baseline accepted; generating challenge edits')

        attempts = self.config.get('agents', {}).get('a3_challenge_attempts', 3)
        if type(attempts) is not int or attempts < 1:
            raise ValueError('a3_challenge_attempts must be a positive integer')
        challenge_feedback = None
        last_failure = None
        for attempt in range(1, attempts + 1):
            proposal_path = self.attempt_dir / f'challenge_proposal_{attempt:03d}.json'
            if proposal_path.exists():
                proposal = runtime.ChallengeProposal.model_validate(
                    json.loads(proposal_path.read_text()))
            else:
                proposal = runtime.propose_challenge(
                    self.c_root, self.ip, contract, package, self.config,
                    client=self.journal_client, consume_attempt=lambda: None,
                    diagnostic=last_failure, feedback=challenge_feedback, analysis=analysis)
                write_json(proposal_path, proposal.model_dump())
            if proposal.status != 'ready':
                if proposal.status == 'needs_context' and attempt < attempts:
                    requested = {'requested_files': proposal.requested_files,
                                 'requested_spans': [span.model_dump()
                                                     for span in proposal.requested_spans]}
                    last_failure = {'phase': 'challenge', 'reason': proposal.reason,
                                    'requested_files': proposal.requested_files,
                                    'requested_spans': requested['requested_spans']}
                    challenge_feedback = {'phase': 'challenge', 'reason': [proposal.reason],
                                          'diagnostic': requested,
                                          'constraint': 'Use the supplied source windows; the baseline '
                                                        'package remains frozen.'}
                    continue
                raise RoleFailure({
                    'phase': 'challenge', 'status': proposal.status, 'reason': proposal.reason,
                    'requested_files': proposal.requested_files,
                    'requested_spans': [span.model_dump() for span in proposal.requested_spans],
                    'baseline_evidence': checkpoint['evidence'],
                    'constraint': 'The baseline package is frozen and accepted; only DUT challenge edits '
                                  'may change.',
                })
            try:
                patch = runtime.edits_to_patch(self.c_root, build, proposal.edits)
            except ValueError as exc:
                last_failure = {'phase': 'challenge',
                                'reason': [f'invalid_challenge_edit: {exc}'],
                                'baseline': diagnostic(baseline_report, include_logs=False)}
                challenge_feedback = {
                    'phase': 'challenge',
                    'reason': ['invalid_challenge_edit'],
                    'validation_error': str(exc)[:3000],
                    'previous_edits': [edit.model_dump() for edit in proposal.edits],
                    'constraint': 'Every old text must match exactly once in a declared compile file, '
                                  'and new text must change logic without adding modules.',
                }
                continue
            (self.attempt_dir / f'challenge_{attempt:03d}.diff').write_text(patch)
            challenge = self.root / 'workspaces' / f'challenge_{package.name}_{attempt:03d}'
            if not challenge.exists():
                apply_construction(challenge, contract, {
                    name: contained(self.c_root, name).read_text()
                    for name in build['compile_files']}, patch,
                    allowed_files=set(build['compile_files']))
                for name in build.get('header_files', []) + build.get('resources', []):
                    target = contained(challenge, name)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(contained(self.c_root, name), target)
            execution, report = None, None
            try:
                execution, report = self._run_or_reuse_challenge_calibration(
                    package, challenge, build, revision, logs, baseline_report)
            except (ValueError, RuntimeError) as exc:
                last_failure = {'phase': 'challenge',
                                'reason': ['challenge_execution_error'],
                                'error': str(exc)[:3000],
                                'baseline': diagnostic(baseline_report, include_logs=False)}
                challenge_feedback = {
                    'phase': 'challenge',
                    'reason': ['challenge_execution_error'],
                    'validation_error': str(exc)[:3000],
                    'previous_edits': [edit.model_dump() for edit in proposal.edits],
                    'constraint': 'The frozen baseline package is valid; keep the verifier untouched and '
                                  'propose DUT edits that preserve compilation and normal operations.',
                }
                continue
            if report['calibration']['execution_calibrated']:
                evidence = execution / 'calibration.json'
                challenge_sites = [
                    {'file': edit.file,
                     'identifiers': sorted({token for token in re.findall(
                         r'[A-Za-z_][A-Za-z0-9_]*', edit.old + ' ' + edit.new)
                         if len(token) > 2})[:24]}
                    for edit in proposal.edits]
                return {
                    'package': str(package.relative_to(self.root)),
                    'revision': revision,
                    'calibration': report['calibration'],
                    'evidence': str(evidence.relative_to(self.root)),
                    'evidence_hash': sha256(evidence),
                    'baseline_evidence': checkpoint['evidence'],
                    'baseline_evidence_hash': checkpoint['evidence_hash'],
                    'staged': True,
                    'challenge_attempts': attempt,
                    'challenge_sites': challenge_sites,
                    'functional_mutation': functional_mutation,
                    'structural_coverage': structural_coverage,
                    'benchmark_admitted': False,
                }
            reasons = report['calibration']['reasons']
            if any(reason.startswith('baseline_') for reason in reasons):
                raise RoleFailure({
                    'phase': 'baseline',
                    'reason': reasons,
                    'baseline': diagnostic(report['baseline'], include_logs=True),
                    'constraint': 'Baseline evidence changed after the checkpoint. Do not retry '
                                  'challenge edits against a stale package.',
                })
            last_failure = {
                'phase': 'challenge',
                'reason': reasons,
                'challenge': diagnostic(report['challenge'], include_logs=True),
                'baseline': diagnostic(report['baseline'], include_logs=False),
            }
            challenge_feedback = {
                'phase': 'challenge',
                'reason': reasons,
                'challenge': last_failure['challenge'],
                'previous_edits': [edit.model_dump() for edit in proposal.edits],
                'constraint': 'The baseline package is frozen. Change only DUT challenge edits; do not '
                              'weaken or rewrite checker, functional tests, testbench, coverage or contract. '
                              'Normal operations must pass; a target-related anomaly is allowed only '
                              'when the contract declares security_functional_anomaly or '
                              'legal_input_functional_violation.',
            }
        raise RoleFailure({
            'phase': 'challenge',
            'reason': (last_failure or {}).get('reason', ['challenge_not_detected']),
            'challenge': (last_failure or {}).get('challenge'),
            'error': (last_failure or {}).get('error'),
            'validation_error': (last_failure or {}).get('validation_error'),
            'baseline': diagnostic(baseline_report, include_logs=False),
            'challenge_attempts': attempts,
            'constraint': 'Do not modify the frozen verification package. Provide a different minimal '
                          'DUT edit that reaches the security observation while normal operations pass. '
                          'A target-related anomaly is acceptable only for a '
                          'security_functional_anomaly or legal_input_functional_violation contract; '
                          'unrelated functional damage is not.',
        })

    def resolve_failure(self):
        failure = self.state['pending_failure']
        self.call_stage, self.call_attempt = 'A6', len(self.state['history']) + 1
        self.announce('A6', f"route {failure['stage']} failure")
        # A5 arbitration has its own safe history. Other roles' text cannot flow into A5.
        history = [item for item in self.state['history'] if item['stage'] == failure['stage']]
        if 'arbiter_context' not in failure:
            eligible = []
            for role in sorted(ALLOWED[failure['stage']]):
                role_limit = self.stage_limit(role)
                if (self.state['attempts'].get(role, 0) < role_limit
                        and all(prior in self.state['outputs'] for prior in ROLES[:ROLES.index(role)])):
                    eligible.append(role)
            failure['arbiter_context'] = {
                'remaining': self.budget.remaining_total(), 'history': history,
                'eligible': eligible,
                'refinements': sum(max(0, self.stage_limit(role)
                                     - self.state['attempts'].get(role, 0)) for role in eligible)}
            self.save()
        snapshot = failure['arbiter_context']
        try:
            arbiter_diagnostic = dict(failure['diagnostic'])
            if failure['stage'] == 'A3' and failure['diagnostic'].get('status') == 'unsupported':
                arbiter_diagnostic['route_hint'] = (
                    'The current contract has no source-supported injected violation. Route to A2 '
                    'when A2 attempts remain so a different feasible contract can be selected; '
                    'otherwise skip this branch.')
            if failure['stage'] == 'A3':
                baseline_text = json.dumps(failure['diagnostic'], ensure_ascii=False).lower()
                if any(token in baseline_text for token in (
                        'baseline_property_not_clean', 'baseline_security_property_violation',
                        'baseline_already_violates')):
                    arbiter_diagnostic['route_hint'] = (
                        'The C baseline already violates the contract property. Changing '
                        'vulnerability_class does not clean the baseline and must not be used to '
                        'excuse it. Skip this branch, or route A2 only to select a different '
                        'source-grounded contract whose C baseline is clean. Do not weaken the '
                        'property, checker, trigger or coverage.')
            if failure['stage'] == 'A4':
                evidence = _trigger_evidence(failure.get('diagnostic'))
                if evidence:
                    arbiter_diagnostic['trigger_evidence'] = evidence
                    hint = _trigger_route_hint(evidence)
                    if hint:
                        arbiter_diagnostic['route_hint'] = hint
            if failure.get('arbiter_errors'):
                arbiter_diagnostic['controller_rejections'] = failure['arbiter_errors']
            result = assess_failure(self.config, failure['stage'], arbiter_diagnostic, snapshot['history'],
                remaining_calls=snapshot['remaining'], package_frozen='A3' in self.state['outputs'],
                remaining_refinements=snapshot['refinements'], allow_new_revision=True,
                eligible_agents=snapshot.get('eligible'),
                execution_context=execution_context(self.ip, failure['stage']),
                client=self.journal_client, consume_attempt=lambda: None)
            decision = result['decision']
            target, action = decision['responsible_agent'], decision['recommended_action']
            # A coordinated patch can compile and reach the trigger while an A3
            # checker still computes its expected value from the unmodified
            # arbitration/priority rule.  In that specific case the checker is
            # the observation gap, not A4.  Route A3 once before falling back to
            # a simpler A4 mutation; the prompt alone is not reliable here.
            if (failure['stage'] == 'A4' and target == 'A4' and action == 'refine'
                    and 'v_target_violation_not_observed'
                    in json.dumps(failure.get('diagnostic') or {}).lower()
                    and (failure.get('strategy') not in (None, 'single_site')
                         or (failure.get('diagnostic') or {}).get('strategy')
                         not in (None, 'single_site'))
                    and 'A3' in (snapshot.get('eligible') or [])
                    and self.state['attempts'].get('A3', 0) < self.stage_limit('A3')
                    and not self.state.get('a4_observation_a3_retry')):
                decision = dict(decision)
                decision.update({
                    'responsible_agent': 'A3',
                    'recommended_action': 'refine',
                    'failure_type': 'checker_observation_gap_for_coordinated_patch',
                    'feedback': 'The coordinated patch compiled and reached the trigger, but V '
                                'observed no property violation. Re-derive the checker/testbench '
                                'expected and observed values from the patched effective selection/'
                                'arbitration path. If the patch changes selection only when two '
                                'request sources are asserted together, the legal stimulus must '
                                'assert both simultaneously (for example we && de) and the checker '
                                'must compute expected values from the effective selected value, not '
                                'the old priority. Preserve contract, trigger and normal behavior.',
                })
                self.state['a4_observation_a3_retry'] = True
                target, action = 'A3', 'refine'
            target_index = ROLES.index(target)
            if action == 'refine' and (any(role not in self.state['outputs'] for role in ROLES[:target_index])
                                       or self.state['attempts'].get(target, 0) >= self.stage_limit(target)):
                raise ValueError('A6 route lacks prerequisites or target attempts')
            self.state['history'].append({key: failure[key] for key in ('stage', 'diagnostic', 'attempt')}
                                         | {'decision': decision})
            self.state['pending_failure'] = None
            if action == 'refine':
                if target == 'A4' and failure.get('strategy') not in (None, 'single_site'):
                    self.state['a4_single_site_fallback'] = True
                active_package = None
                if target == 'A3' and 'A3' in self.state['outputs']:
                    accepted = self.output('A3')
                    package = self.root / accepted['package']
                    verify_package(package, accepted['revision'])
                    spec = json.loads((package / 'spec.json').read_text())
                    functional_names = spec.get('functional_entries') or ['functional_tests.sv']
                    functional_sources = {name: (package / name).read_text()
                                          for name in functional_names
                                          if (package / name).is_file()}
                    active_package = {'package_revision': accepted['revision'],
                        'checker_source': (package / 'checker.sv').read_text(),
                        'functional_sources': functional_sources,
                        'testbench_source': (package / 'testbench.sv').read_text(),
                        'spec': spec,
                        'test_plan': json.loads((package / 'test_plan.json').read_text())}
                    if 'functional_tests.sv' in functional_sources:
                        active_package['functional_source'] = functional_sources['functional_tests.sv']
                for role in ROLES[target_index:]:
                    self.state['outputs'].pop(role, None)
                    self.state['feedback'].pop(role, None)
                self.state['feedback'][target] = {'decision': decision, 'diagnostic': failure['diagnostic']}
                if (target == 'A3' and failure.get('stage') == 'A4'
                        and 'v_target_violation_not_observed'
                        in json.dumps(failure.get('diagnostic') or {}).lower()):
                    self.state['feedback'][target]['checker_observation_requirements'] = [
                        'Re-derive expected and observed values from the patched effective '
                        'selection/arbitration path; do not reuse a hard-coded old priority.',
                        'Compute expected_err_update as (effective_selected_value != ~staged_q), '
                        'using the contract complement convention; do not compare effective_value '
                        'directly to staged_q.',
                        'Use two distinguishable sequences. Control (software mismatch): '
                        'phase 0 wd=X; phase 1 wd=Z != X with de=0; the clean design must '
                        'assert err_update=1 and keep q unchanged, which detects an '
                        'err_update=0 challenge. Coordinated path: phase 0 wd=X; phase 1 '
                        'assert we=de, keep wd=X (equal to ~staged_q) and set d=Y != X. '
                        'The clean design selects wd=X, asserts no error and commits X; '
                        'the patched design selects d=Y, so the actual effective value '
                        'differs from ~staged_q. The checker must derive the actual '
                        'effective value (for example instance_dut.wr_data) and flag '
                        'err_update=0 or a q change. Do not hardcode we ? wd : d and do '
                        'not expect an error on the clean coordinated path.',
                        'If the patch changes behavior only when two request sources are asserted '
                        'together, the legal stimulus must assert both simultaneously '
                        '(for example we && de) and must not use a software-only sequence.',
                        'Preserve the contract, legal trigger, normal workload and coverage '
                        'thresholds; do not weaken the property or remove checks.',
                    ]
                if active_package:
                    self.state['feedback'][target]['active_verification_package'] = active_package
                self.state.update(stage=target, active=None)
                self.state['refinements'] += 1
                self.announce('A6', 'refine ' + target + (' with new package revision' if target == 'A3' else ''))
            else:
                self.state.update(status='skipped' if action == 'skip' else 'failed',
                                  failure_reason=decision['failure_type'] + ': ' + decision['feedback'])
                self.state['diagnosis_provenance'] = 'A6 model suggestion, not a tool-established root cause'
                self.announce('A6', action)
        except LLMError as exc:
            self.provider_failure('A6', exc)
        except (ValueError, RuntimeError, OSError, KeyError) as exc:
            errors = failure.setdefault('arbiter_errors', [])
            errors.append(str(exc)[:1000])
            if len(errors) < self.limit and self.budget.remaining_total() > 0:
                failure.pop('arbiter_context', None)
                self.announce('A6', 'correct rejected route')
            else:
                self.state.update(status='failed', failure_reason='A6: ' + str(exc)[:1000])
        self.save()


class RoleFailure(ValueError):
    def __init__(self, diagnostic):
        self.diagnostic = diagnostic
        super().__init__(str(diagnostic.get('reason', diagnostic.get('status', 'role_failed'))))


def run_agents(config, prepared, output=None, *, experiment=None, resume=False, source=None,
               sample_id=None, max_ips=None, jobs=1, timeout=120, client=complete_json,
               progress=None, one_per_source=False, deliver=True, analysis_only=False):
    """Run an experiment (new layout) or a legacy prepared run.

    New experiments are detected by ``run.json`` carrying ``experiment_id`` and a
    sibling ``baselines/`` directory.  The legacy path remains for old fixtures
    and explicit ``--prepared-run/--output`` invocations.
    """
    target = Path(experiment or prepared).resolve()
    if experiment is not None and output is not None and Path(output).resolve() != target:
        raise ValueError('Experiment mode does not accept a separate agent output directory')
    run_path = target / 'run.json'
    is_experiment = run_path.is_file() and (target / 'baselines').is_dir()
    if is_experiment:
        run = json.loads(run_path.read_text())
        if 'experiment_id' in run:
            return run_experiment(config, target, resume=resume, source=source,
                                  sample_id=sample_id, max_ips=max_ips, jobs=jobs,
                                  timeout=timeout, client=client, progress=progress,
                                  one_per_source=one_per_source, deliver=deliver,
                                  analysis_only=analysis_only)
    if output is None:
        raise ValueError('Legacy prepared runs require --output')
    return _run_prepared(config, prepared, output, resume=resume, source=source,
                         sample_id=sample_id, max_ips=max_ips, jobs=jobs,
                         timeout=timeout, client=client, progress=progress,
                         one_per_source=one_per_source)


def _run_prepared(config, prepared, output, *, resume=False, source=None, sample_id=None,
                  max_ips=None, jobs=1, timeout=120, client=complete_json, progress=None,
                  one_per_source=False):
    prepared, output = Path(prepared).resolve(), Path(output).resolve()
    if output == prepared or output in prepared.parents or prepared in output.parents:
        raise ValueError('Agent output must be separate from preparation')
    with case_lock(output):
        return _run_agents(config, prepared, output, resume=resume, source=source, sample_id=sample_id,
                           max_ips=max_ips, jobs=jobs, timeout=timeout, client=client,
                           progress=progress, one_per_source=one_per_source)


def _run_agents(config, prepared, output, *, resume=False, source=None, sample_id=None,
                max_ips=None, jobs=1, timeout=120, client=complete_json, progress=None,
                one_per_source=False):
    """Different IPs may overlap; dependencies within each IP always remain sequential."""
    if type(jobs) is not int or jobs < 1:
        raise ValueError('jobs must be positive')
    prepared, output = Path(prepared).resolve(), Path(output).resolve()
    if output == prepared or output in prepared.parents or prepared in output.parents:
        raise ValueError('Agent output must be separate from preparation')
    selected = [item for item in json.loads((prepared / 'run.json').read_text())['samples']
                if item['status'] == 'passed' and (not source or item['source'] == source)
                and (not sample_id or item['sample_id'] == sample_id)]
    if one_per_source:
        per_source = {}
        for item in selected:
            per_source.setdefault(item['source'], item)
        selected = list(per_source.values())
    if max_ips is not None:
        if type(max_ips) is not int or max_ips < 1:
            raise ValueError('max_ips must be positive')
        selected = selected[:max_ips]
    if not selected:
        raise ValueError('No matching prepared samples')
    request = {'prepared': str(prepared), 'samples': [[x['source'], x['sample_id']] for x in selected],
               'timeout': timeout}
    path = output / 'run.json'
    output.mkdir(parents=True, exist_ok=True)
    if resume:
        if not path.exists() or json.loads(path.read_text())['request'] != request:
            raise ValueError('Run selection changed or no run to resume')
    elif path.exists():
        raise FileExistsError('Run already exists; use agents resume')
    previous = json.loads(path.read_text()).get('samples', []) if resume else []
    state = {'request': request, 'status': 'running', 'samples': previous, 'benchmark_admitted': False}
    write_json(path, state)

    case_paths = {(item['source'], item['sample_id']):
                  case_path(output, item['source'], item['sample_id'], number)
                  for number, item in enumerate(selected, 1)}

    def run_one(item):
        case = case_paths[(item['source'], item['sample_id'])]
        try:
            controller = AgentController(config, prepared / item['workspace'], case,
                                         client=client, timeout=timeout, progress=progress)
            result = controller.execute(resume=resume and (case / 'case.json').exists())
            branches = []
            if config.get('agents', {}).get('expand_contracts', False) and 'A2' in result.get('outputs', {}):
                assessment, analysis = controller.output('A2'), controller.output('A1')
                contracts = assessment.get('contracts', [])
                preferred = assessment['contract']
                limit = config.get('agents', {}).get('max_contracts_per_ip', len(contracts))
                for contract in [c for c in contracts if c != preferred][:max(0, limit - 1)]:
                    branch = case / 'contracts' / digest(contract)[:12]
                    seed = {'analysis': analysis, 'assessment': dict(assessment, contract=contract),
                            'input_hashes': _hash_input_tree(controller.c_root, controller.ip['build']),
                            'build_sha256': digest(controller.ip['build']),
                            'source_case': str(case)}
                    child = AgentController(config, controller.c_root, branch, client=client,
                                            timeout=timeout, progress=progress, contract_seed=seed)
                    value = child.execute(resume=resume and (branch / 'case.json').exists())
                    branches.append({k: value.get(k) for k in ('status', 'stage', 'result', 'failure_reason',
                                                              'failure_category', 'retryable_after_external_recovery')}
                                    | {'case': str(branch.relative_to(output)), 'cwe_id': contract['cwe_id']})
                if branches:
                    result = dict(result, contract_cases=branches)
        except (OSError, ValueError, RuntimeError, TypeError) as exc:
            result = {key: item.get(key) for key in ('source', 'sample_id', 'top_module')}
            result.update(status='failed', stage='intake_or_resume', failure_reason=str(exc)[:1000],
                          llm_calls=sum(json.loads((case / 'budget.json').read_text()).values())
                          if (case / 'budget.json').exists() else 0)
            if progress:
                progress(f"[{item['source']}/{item['top_module']}] Controller: failed input/resume check")
        return {key: result.get(key) for key in ('source', 'sample_id', 'top_module', 'status',
                                                'stage', 'result', 'failure_reason', 'llm_calls', 'contract_cases',
                                                'failure_category', 'retryable_after_external_recovery')} | {
                                                    'case': str(case.relative_to(output))}

    # Persist each finished case, including when a later case is interrupted.
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        futures = [pool.submit(run_one, item) for item in selected]
        for future in as_completed(futures):
            record = future.result()
            state['samples'] = [item for item in state['samples']
                                if (item['source'], item['sample_id']) != (record['source'], record['sample_id'])]
            state['samples'].append(record)
            write_json(path, state)
    order = {(item['source'], item['sample_id']): index for index, item in enumerate(selected)}
    state['samples'].sort(key=lambda item: order[(item['source'], item['sample_id'])])
    state['counts'] = {status: sum(item['status'] == status for item in state['samples'])
                       for status in ('passed', 'failed', 'skipped')}
    state['status'] = 'completed'
    write_json(path, state)
    return state


def _move_case(source: Path, destination: Path) -> Path:
    """Move a failed trajectory without losing any of its attempts."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    if not destination.exists():
        source.rename(destination)
        return destination
    for suffix in range(1, 1000):
        candidate = destination.with_name(f'{destination.name}_{suffix:02d}')
        if not candidate.exists():
            source.rename(candidate)
            return candidate
    raise RuntimeError('Unable to move failed trajectory')


_INFRA_REASON_TOKENS = (
    'provider_', 'transport_', 'invalid_provider_', 'missing_api_',
    'invalid_api_', 'provider_stream_', 'transport_connection_error',
)


def _is_infrastructure_failure(value: dict | None) -> bool:
    """Provider/transport failures are retried without touching semantic state."""
    if not isinstance(value, dict):
        return False
    if value.get('failure_category') == 'provider_request_rejected':
        return False
    if value.get('failure_category') == 'infrastructure_or_provider_response':
        return True
    text = str(value.get('failure_reason') or value.get('reason') or '').lower()
    return any(token in text for token in _INFRA_REASON_TOKENS)


def _retry_attempts(root: Path, pattern: str) -> int:
    return len(list(root.glob(pattern))) if root.is_dir() else 0


def _has_failure_diagnostic(sources: list[str]) -> bool:
    """True when a source actually emits the structured repair diagnostic."""
    return any(re.search(r'\$display\s*\(\s*"RTLBENCH_FAIL',
                         runtime._strip_verilog_comments(source or ''))
               for source in sources)


def _trigger_evidence(diagnostic) -> dict:
    """Summarize measured trigger facts for A4 routing without over-reading samples."""
    if not isinstance(diagnostic, dict):
        return {}
    c_result = ((diagnostic.get('C') or {}).get('result') or {})
    coverage = ((diagnostic.get('C') or {}).get('coverage') or {})
    counts = coverage.get('counts') or {}
    if not c_result and not counts:
        return {}
    reached = c_result.get('trigger_reached')
    if isinstance(reached, str):
        reached = reached.strip().lower() == 'true'
    evidence = {
        'trigger_reached': reached,
        'security_observations': counts.get('security_observations'),
        'normal_operations': counts.get('normal_operations'),
        'sample_trace_scope': 'first 20 reporter checks plus bounded trigger/anomaly samples',
    }
    return evidence


def _trigger_route_hint(evidence: dict) -> str:
    """Return an A6 hint grounded in measured trigger evidence."""
    if not evidence:
        return ''
    reached = evidence.get('trigger_reached')
    observations = evidence.get('security_observations')
    try:
        observations = int(observations or 0)
    except (TypeError, ValueError):
        observations = 0
    if reached and observations > 0:
        return ('Measured trigger evidence: trigger_reached=true and '
                f'security_observations={observations}. The trigger WAS exercised at measured '
                'target observations; do not classify the failure as '
                'trigger_stimulus_not_exercised or send the branch back to A3 solely because '
                'the visible sample prefix shows trigger=0. The target violation was not observed '
                'in V, so refine the mutation or the stimulus distinguishability in A4, or skip '
                'the branch if no valid mutation exists.')
    if reached and observations == 0:
        return ('Measured trigger evidence: trigger_reached=true but '
                'security_observations=0. The package reports a trigger that was never measured '
                'at a target observation; route A3 to fix trigger sampling/reporting before more '
                'A4 mutation attempts.')
    if reached is False:
        return ('Measured trigger evidence: trigger_reached=false. The trigger was not reached; '
                'route A3 to fix the stimulus/trigger condition rather than repeating A4.')
    return ''


def _functional_sources(draft) -> tuple[dict[str, str], list[dict]]:
    """Return package-local functional files and their scenario metadata."""
    if draft.functional_tests:
        files, scenarios = {}, []
        for index, item in enumerate(draft.functional_tests, 1):
            name = f'functional_tests_{index}.sv'
            files[name] = item.source
            scenarios.append({'file': name, 'module': item.module,
                              'scenario': item.scenario,
                              'checked_vectors': item.checked_vectors})
        return files, scenarios
    if draft.functional_source.strip():
        return {'functional_tests.sv': draft.functional_source}, []
    return {}, []


def _merge_a2_results(primary: dict, secondary: dict) -> dict:
    """Union independently recalled contracts without weakening validation."""
    merged = dict(primary)
    assessments, order = {}, []
    for item in [*primary.get('assessments', []), *secondary.get('assessments', [])]:
        cwe = item.get('cwe_id')
        if cwe not in assessments:
            order.append(cwe)
            assessments[cwe] = item
        elif (assessments[cwe].get('status') != 'supported'
              and item.get('status') == 'supported'):
            # A later independent pass can supply the source-grounded assessment
            # that the first pass missed; never downgrade a supported entry.
            assessments[cwe] = item
    merged['assessments'] = [assessments[cwe] for cwe in order]
    contracts, seen = [], set()
    for source in (primary, secondary):
        candidates = [source.get('contract'), *(source.get('contracts') or [])]
        for contract in candidates:
            if not isinstance(contract, dict):
                continue
            cwe = contract.get('cwe_id')
            if cwe in seen:
                continue
            seen.add(cwe)
            contracts.append(contract)
    if contracts:
        merged['contract'] = contracts[0]
        merged['contracts'] = contracts
    merged['context_requests'] = [item for item in merged['assessments']
                                  if item.get('status') == 'needs_context']
    return merged


def _final_contract(case_dir: Path, fallback: dict) -> dict:
    """Resolve the contract actually used by the latest A3 package or A2 pass.

    A2 may reclassify a contract after an A3/A4 failure.  The branch directory
    keeps its original name for traceability, but records/indexes must refer to
    the contract that produced the evidence.
    """
    try:
        state = json.loads((case_dir / 'case.json').read_text())
    except (OSError, ValueError):
        return fallback
    outputs = state.get('outputs') or {}
    a3 = outputs.get('A3') or {}
    if a3.get('file'):
        try:
            result = json.loads((case_dir / a3['file']).read_text())
            package = case_dir / result['package']
            contract = json.loads((package / 'contract.json').read_text())
            if isinstance(contract, dict) and contract.get('cwe_id'):
                return contract
        except (OSError, ValueError, KeyError, TypeError):
            pass
    a2 = outputs.get('A2') or {}
    if a2.get('file'):
        try:
            result = json.loads((case_dir / a2['file']).read_text())
            contract = result.get('contract')
            if isinstance(contract, dict) and contract.get('cwe_id'):
                return contract
        except (OSError, ValueError):
            pass
    return fallback


def _contract_list(assessment: dict, config: dict) -> list[dict]:
    contracts = []
    preferred = assessment.get('contract')
    if preferred:
        contracts.append(preferred)
    if config.get('agents', {}).get('expand_contracts', False):
        for contract in assessment.get('contracts', []):
            if contract and contract not in contracts:
                contracts.append(contract)
    limit = config.get('agents', {}).get('max_contracts_per_ip', len(contracts))
    # Stable class priority: target-related/legal classes are usually more
    # directly testable than a function-preserving variant that may conflict
    # with normal behavior.  Every contract still runs; only its slot order
    # changes, so this is scheduling, not admission.
    priority = {'legal_input_functional_violation': 0,
                'security_functional_anomaly': 1,
                'function_preserving': 2}
    contracts.sort(key=lambda item: priority.get(item.get('vulnerability_class'), 3))
    return contracts[:max(0, limit)]


def _branch_contract_id(case_dir: Path) -> str | None:
    """Read the stable contract identity from a branch, including interrupted ones."""
    try:
        state = json.loads((case_dir / 'case.json').read_text())
        if state.get('contract_id'):
            return state['contract_id']
    except (OSError, ValueError, KeyError):
        pass
    try:
        seed = json.loads((case_dir / 'roles/A2_shared/result.json').read_text())
        contract = seed.get('contract')
        if isinstance(contract, dict):
            return make_contract_id(contract)
    except (OSError, ValueError, KeyError):
        pass
    return None


def _branch_name(runs_root: Path, number: int, contract: dict, cid: str) -> str:
    for case in sorted(runs_root.glob('samples_*')):
        if case.is_dir() and _branch_contract_id(case) == cid:
            return case.name
    base = branch_name(number, contract.get('cwe_id'), cid)
    if not (runs_root / base).exists():
        return base
    candidate = f'{base}__{cid[-4:]}'
    return candidate


def _seed_for(analysis_dir: Path, analysis: dict, assessment: dict,
              contract: dict, baseline: Path, build: dict) -> dict:
    return {
        'analysis': analysis,
        'assessment': dict(assessment, contract=contract),
        'input_hashes': _hash_input_tree(baseline, build),
        'build_sha256': digest(build),
        'source_case': str(analysis_dir),
    }


def _contract_record(baseline_record: dict, contract: dict, *, cid: str, sid: str,
                     status: str, failure_stage: str | None, failure_reason: str | None,
                     trajectory: str, benchmark: str = '') -> dict:
    return {
        'source': baseline_record['source'],
        'ip': baseline_record['top_module'],
        'configuration': baseline_record.get('configuration', 'default'),
        'baseline_id': baseline_record['baseline_id'],
        'sample_id': sid,
        'contract_id': cid,
        'cwe_id': contract.get('cwe_id', ''),
        'status': status,
        'failure_stage': failure_stage or '',
        'failure_reason': failure_reason or '',
        'trajectory_path': trajectory,
        'benchmark_path': benchmark,
        'replay_status': 'not_run',
        'review_status': 'unreviewed',
    }


def run_experiment(config, experiment, *, resume=False, source=None, sample_id=None,
                   max_ips=None, jobs=1, timeout=120, client=complete_json,
                   progress=None, one_per_source=False, deliver=True,
                   analysis_only=False):
    """Run shared A1/A2 analysis and independent A3–A5 contract branches."""
    import threading
    from rtlbench.workflow.delivery import deliver_results

    exp = Experiment.open(experiment)
    run = exp.load()
    if sanitize_config(config) != run.get('config'):
        raise ValueError('Active configuration differs from the experiment record; create a new experiment')
    if run.get('status') == 'completed' and not resume:
        raise FileExistsError('Experiment already completed; use agents resume or a new timestamp')
    if resume:
        exp.verify_resume(config, run.get('selection', []))
        run.setdefault('resumed_at', []).append(isoformat())
        exp.save(run)
    selected = [item for item in run.get('samples', [])
                if item.get('status') == 'passed'
                and (not source or item.get('source') == source)
                and (not sample_id or item.get('sample_id') == sample_id)]
    if one_per_source:
        per_source = {}
        for item in selected:
            per_source.setdefault(item['source'], item)
        selected = list(per_source.values())
    if max_ips is not None:
        if type(max_ips) is not int or max_ips < 1:
            raise ValueError('max_ips must be positive')
        selected = selected[:max_ips]
    if not selected:
        raise ValueError('No matching prepared baselines')
    if not resume and (exp.root / 'runs').is_dir():
        existing = [p for p in (exp.root / 'runs').rglob('case.json')]
        if existing:
            raise FileExistsError('Experiment already has trajectories; use agents resume')
    lock = threading.Lock()
    infra_retries = config.get('agents', {}).get('infrastructure_retries', 0)
    if type(infra_retries) is not int or infra_retries < 0:
        raise ValueError('infrastructure_retries must be a nonnegative integer')
    infra_forever = bool(config.get('agents', {}).get('infrastructure_retry_forever', False))
    run.update(status='running', stage='agents', ended_at=None)
    exp.save(run)
    exp.log(f"agents started for {len(selected)} baselines")

    def update_branch(record: dict) -> None:
        with lock:
            state = exp.load()
            branches = [item for item in state.get('branches', [])
                        if (item.get('baseline_id'), item.get('contract_id'), item.get('sample_id'))
                        != (record.get('baseline_id'), record.get('contract_id'), record.get('sample_id'))]
            branches.append(record)
            state['branches'] = branches
            state['counts'] = {
                'baselines': len(state.get('samples', [])),
                'branches': len(branches),
                'cvr_candidates': sum(item.get('status') == 'cvr_candidate' for item in branches),
                'failed': sum(item.get('status') == 'failed' for item in branches),
                'skipped': sum(item.get('status') == 'skipped' for item in branches),
            }
            exp.save(state)
            exp.upsert_index(record)

    def run_one(item):
        bid = item['baseline_id']
        baseline = exp.root / item['baseline_path']
        build = normalize_build(item['build']) if 'build' in item else normalize_build(
            json.loads((baseline / 'build.json').read_text()))
        runs_root = exp.root / 'runs' / bid
        analysis_dir = runs_root / 'analysis'
        failed_analysis = exp.root / 'logs' / 'failed' / bid / 'analysis'
        retries_root = exp.root / 'logs' / 'retries' / bid
        if resume and not analysis_dir.joinpath('case.json').is_file() \
                and failed_analysis.joinpath('case.json').is_file():
            failed_state = json.loads((failed_analysis / 'case.json').read_text())
            if (infra_retries
                    and _is_infrastructure_failure(failed_state)
                    and _retry_attempts(retries_root, 'analysis_attempt*') < infra_retries):
                _move_case(failed_analysis,
                           retries_root / f'analysis_attempt{_retry_attempts(retries_root, "analysis_attempt*") + 1:02d}')
            else:
                # This analysis already stopped; keep its recorded failure.
                return bid
        raw_failures = [item for item in run.get('branches', [])
                        if item.get('baseline_id') == bid
                        and item.get('status') in ('failed', 'skipped')]
        previous_failures = {
            item.get('contract_id') for item in raw_failures
            if not (infra_retries and _is_infrastructure_failure(item))}
        if progress:
            progress(f"[{item['source']}/{item['top_module']}] analysis")
        controller = None
        if analysis_dir.joinpath('case.json').is_file() and resume:
            state = json.loads((analysis_dir / 'case.json').read_text())
            if state.get('status') == 'analysis_complete':
                controller = AgentController(config, baseline, analysis_dir,
                                             client=client, timeout=timeout, progress=progress)
                controller.execute(resume=True)
            else:
                controller = None
        if controller is None and not analysis_dir.joinpath('case.json').exists():
            controller = AgentController(config, baseline, analysis_dir, client=client,
                                         timeout=timeout, progress=progress, stop_after='A2')
            state = controller.execute(resume=False)
        elif controller is None:
            state = json.loads((analysis_dir / 'case.json').read_text())
        else:
            state = json.loads((analysis_dir / 'case.json').read_text())
        # Retry only provider/transport failures. Semantic A1/A2 failures are
        # preserved exactly and never re-interpreted as infrastructure noise.
        # With infrastructure_retry_forever, preserve the case in place and make
        # one resume attempt per supervisor invocation; provider outages never
        # become a terminal semantic branch.
        retries_this_run = 0
        while (state.get('status') != 'analysis_complete'
               and infra_retries
               and _is_infrastructure_failure(state)
               and (infra_forever or _retry_attempts(retries_root, 'analysis_attempt*') < infra_retries)
               and (not infra_forever or retries_this_run < 1)):
            if infra_forever:
                if progress:
                    progress(f"[{item['source']}/{item['top_module']}] retry A1/A2 after "
                             f"provider failure (in-place, supervisor loop)")
                controller = AgentController(config, baseline, analysis_dir, client=client,
                                             timeout=timeout, progress=progress, stop_after='A2')
                state = controller.execute(resume=True)
                retries_this_run += 1
            else:
                index = _retry_attempts(retries_root, 'analysis_attempt*') + 1
                _move_case(analysis_dir, retries_root / f'analysis_attempt{index:02d}')
                if progress:
                    progress(f"[{item['source']}/{item['top_module']}] retry A1/A2 after "
                             f"provider failure ({index}/{infra_retries})")
                controller = AgentController(config, baseline, analysis_dir, client=client,
                                             timeout=timeout, progress=progress, stop_after='A2')
                state = controller.execute(resume=False)
        if state.get('status') != 'analysis_complete':
            if infra_forever and _is_infrastructure_failure(state):
                if progress:
                    progress(f"[{item['source']}/{item['top_module']}] provider still unavailable; "
                             f"checkpoint preserved for supervisor retry")
                return item['baseline_id']
            failed = _move_case(analysis_dir, exp.root / 'logs' / 'failed' / bid / 'analysis')
            reason = state.get('failure_reason') or 'A1/A2 analysis did not complete'
            record = _contract_record(item, {}, cid='', sid=item['sample_id'],
                                      status=state.get('status', 'failed'),
                                      failure_stage=state.get('stage', 'A1'),
                                      failure_reason=reason,
                                      trajectory=exp.relative(failed))
            update_branch(record)
            if progress:
                progress(f"[{item['source']}/{item['top_module']}] {state.get('status')} at "
                         f"{state.get('stage')}: {reason[:160]}")
            return item['baseline_id']
        analysis = controller.output('A1')
        assessment = controller.output('A2')
        contracts = _contract_list(assessment, config)
        if not contracts:
            failed = _move_case(analysis_dir, exp.root / 'logs' / 'failed' / bid / 'analysis')
            reason = 'No design-grounded supported CWE contract'
            record = _contract_record(item, {}, cid='', sid=item['sample_id'],
                                      status='skipped',
                                      failure_stage='A2', failure_reason=reason,
                                      trajectory=exp.relative(failed))
            update_branch(record)
            if progress:
                progress(f"[{item['source']}/{item['top_module']}] no supported contract")
            return item['baseline_id']
        with lock:
            # The prepared row is replaced by one row per supported contract
            # once branches actually start. Analysis-only keeps the prepared row.
            if not analysis_only:
                exp.remove_index(baseline_id=bid, contract_id='', sample_id=item['sample_id'])
            if analysis_only:
                state = exp.load()
                for record in state.get('samples', []):
                    if record.get('baseline_id') == bid:
                        record['analysis_contracts'] = [
                            {'contract_id': make_contract_id(c), 'cwe_id': c.get('cwe_id')}
                            for c in contracts]
                exp.save(state)
                if progress:
                    progress(f"[{item['source']}/{item['top_module']}] "
                             f"analysis complete: {len(contracts)} supported contract(s)")
                return bid
        for number, contract in enumerate(contracts, 1):
            cid = make_contract_id(contract)
            if resume and cid in previous_failures:
                continue
            sid = make_sample_id(bid, cid)
            name = _branch_name(runs_root, number, contract, cid)
            branch = runs_root / name
            seed = _seed_for(analysis_dir, analysis, assessment, contract, baseline, build)
            case_path = branch / 'case.json'
            existing = json.loads(case_path.read_text()) if case_path.is_file() else None
            if (existing is not None
                    and existing.get('status') in ('passed', 'failed', 'skipped')
                    and not (infra_retries and _is_infrastructure_failure(existing))):
                # Semantic or successful branch: reuse it instead of creating a duplicate.
                result = existing
                if existing.get('contract_id'):
                    cid = existing['contract_id']
                if existing.get('sample_id'):
                    sid = existing['sample_id']
            else:
                result = None
                resumable = existing is not None and case_path.is_file()
                for attempt in range(0, infra_retries + 1):
                    if progress:
                        progress(f"[{item['source']}/{item['top_module']}] {name}"
                                 + (f" resume/retry {attempt}/{infra_retries}"
                                    if attempt or resumable else ''))
                    child = AgentController(config, baseline, branch, client=client,
                                            timeout=timeout, progress=progress,
                                            contract_seed=seed)
                    if resumable:
                        try:
                            result = child.execute(resume=True)
                        except (FileNotFoundError, ValueError):
                            # Preserve an unusable trajectory and start fresh.
                            _move_case(branch, retries_root / f'{name}_resume_failed_{attempt + 1:02d}')
                            resumable = False
                            continue
                    else:
                        result = child.execute(resume=False)
                    case_path = branch / 'case.json'
                    resumable = True
                    # Bind the stable internal identity and corpus identity together.
                    if case_path.is_file():
                        value = json.loads(case_path.read_text())
                        value.update(sample_id=sid, corpus_sample_id=item['sample_id'],
                                     contract_id=cid, cwe_id=contract.get('cwe_id'),
                                     baseline_id=bid)
                        write_json(case_path, value)
                    if (result.get('status') == 'passed'
                            and result.get('result') == 'cvr_candidate'):
                        break
                    if (not _is_infrastructure_failure(result)
                            or attempt >= infra_retries):
                        break
                    # Provider/transport failure: retry in place on the next loop.
                    # Upstream accepted evidence and semantic attempts are reused.
            success = (result.get('status') == 'passed'
                       and result.get('result') == 'cvr_candidate')
            record_contract, record_cid, record_sid = contract, cid, sid
            reclassified_from = None
            final_contract = _final_contract(branch, contract)
            final_cid = make_contract_id(final_contract)
            if final_cid != cid:
                reclassified_from = {
                    'contract_id': cid,
                    'cwe_id': contract.get('cwe_id'),
                    'vulnerability_class': contract.get('vulnerability_class'),
                }
                record_contract, record_cid = final_contract, final_cid
                record_sid = make_sample_id(bid, final_cid)
                if case_path.is_file():
                    value = json.loads(case_path.read_text())
                    value.update(sample_id=record_sid, contract_id=record_cid,
                                 cwe_id=record_contract.get('cwe_id'),
                                 reclassified_from=reclassified_from)
                    write_json(case_path, value)
            trajectory = exp.relative(branch)
            if not success:
                failed = _move_case(branch, exp.root / 'logs' / 'failed' / bid / name)
                trajectory = exp.relative(failed)
            record = _contract_record(
                item, record_contract, cid=record_cid, sid=record_sid,
                status='cvr_candidate' if success else result.get('status', 'failed'),
                failure_stage=None if success else result.get('stage'),
                failure_reason=None if success else result.get('failure_reason'),
                trajectory=trajectory)
            if reclassified_from:
                record['reclassified_from'] = reclassified_from
            update_branch(record)
            if progress:
                progress(f"[{item['source']}/{item['top_module']}] {name}: {record['status']} "
                         f"at {record['failure_stage'] or 'complete'}")
        return item['baseline_id']

    with ThreadPoolExecutor(max_workers=jobs) as pool:
        futures = [pool.submit(run_one, item) for item in selected]
        for future in as_completed(futures):
            future.result()
    blocked = []
    if infra_forever:
        for item in selected:
            case_path = exp.root / 'runs' / item['baseline_id'] / 'analysis' / 'case.json'
            if case_path.is_file():
                value = json.loads(case_path.read_text())
                if _is_infrastructure_failure(value):
                    blocked.append({
                        'baseline_id': item['baseline_id'],
                        'stage': value.get('stage'),
                        'failure_reason': value.get('failure_reason'),
                    })
    if blocked and not analysis_only:
        state = exp.load()
        state.update(status='running', stage='agents', ended_at=None,
                     blocked_on_provider={
                         'at': isoformat(), 'baselines': blocked,
                         'policy': 'infrastructure failures are not semantic branches; keep retrying'})
        exp.save(state)
        exp.log(f"agents blocked on provider for {len(blocked)} baseline(s); checkpoint preserved")
        return state
    if analysis_only:
        state = exp.load()
        state['status'] = 'analysis_complete'
        state['stage'] = 'analysis'
        state['analysis_completed_at'] = isoformat()
        exp.save(state)
        exp.log(f"analysis completed for {len(selected)} baselines")
        return state
    if deliver:
        try:
            deliver_results(config, exp, timeout=timeout, progress=progress)
        except (OSError, ValueError, RuntimeError, KeyError, TypeError) as exc:
            state = exp.load()
            state['delivery'] = {'error': str(exc)[:1000], 'delivered': 0,
                                 'replayed': 0, 'benchmark_admitted': 0}
            exp.save(state)
            exp.log(f'delivery failed: {str(exc)[:500]}')
    state = exp.load()
    state['status'] = 'completed'
    state['stage'] = 'delivered' if deliver else 'agents'
    state['ended_at'] = isoformat()
    exp.save(state)
    exp.log('agents completed')
    return state


def experiment_status(experiment):
    exp = Experiment.open(experiment)
    run = exp.load()
    rows = exp.read_index()
    counts = {
        'baselines': len(run.get('samples', [])),
        'branches': len(run.get('branches', [])),
        'cvr_candidates': sum(item.get('status') == 'cvr_candidate' for item in run.get('branches', [])),
        'failed': sum(item.get('status') == 'failed' for item in run.get('branches', [])),
        'skipped': sum(item.get('status') == 'skipped' for item in run.get('branches', [])),
    }
    return {**run, 'counts': counts, 'index': rows}


def agents_status(output):
    target = Path(output).resolve()
    run_path = target / 'run.json'
    if run_path.is_file() and (target / 'baselines').is_dir():
        return experiment_status(target)
    return _legacy_agents_status(output)


def _legacy_agents_status(output):
    output = Path(output).resolve()
    run = json.loads((output / 'run.json').read_text())
    records = {(item['source'], item['sample_id']): item for item in run['samples']}
    for number, (source, sample) in enumerate(run['request']['samples'], 1):
        case = case_path(output, source, sample, number)
        if (case / 'case.json').exists():
            value = json.loads((case / 'case.json').read_text())
            records[(source, sample)] = {key: value.get(key) for key in (
                'source', 'sample_id', 'top_module', 'status', 'stage', 'result', 'failure_reason', 'llm_calls')}
            if (case / 'budget.json').exists():
                records[(source, sample)]['llm_calls'] = sum(json.loads((case / 'budget.json').read_text()).values())
            records[(source, sample)]['case'] = str(case.relative_to(output))
    run['samples'] = [records[(source, sample)] for source, sample in run['request']['samples']
                      if (source, sample) in records]
    return run


def case_path(output, source, sample, number):
    # Reuse early development runs; new runs use readable short directory names.
    legacy = output / 'cases' / digest([source, sample])[:12]
    return legacy if legacy.exists() else output / 'cases' / f'ip_{number:02d}'
