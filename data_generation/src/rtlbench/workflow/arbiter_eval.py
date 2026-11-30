"""Durable, advisory A6 Arbiter evaluation lifecycle."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

from rtlbench.agents.arbiter import assess_failure as _assess_failure
from rtlbench.verification.package import verify_package
from rtlbench.workflow.controller import Controller, _canonical_hash
from rtlbench.workflow.feedback import ALLOWED

MAX_CONTEXT_BYTES = 1_048_576
LIMITATIONS = [
    'Arbiter routing is advisory and is not verification proof.',
    'This result is not Ground Truth and does not establish benchmark admission.',
]


def _canonical(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(',', ':'),
                          ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValueError('Arbiter context must be bounded JSON data') from exc


def _context_hash(value):
    encoded = _canonical(value).encode('utf-8')
    if len(encoded) > MAX_CONTEXT_BYTES:
        raise ValueError('Arbiter context exceeds the size limit')
    return hashlib.sha256(encoded).hexdigest()


def _request(stage, diagnostic, history, package_revision, package_frozen,
             max_refinements, max_transport_attempts, max_attempts, max_total):
    if stage not in ALLOWED:
        raise ValueError('Unknown Arbiter stage')
    if not isinstance(diagnostic, dict):
        raise TypeError('Arbiter diagnostic must be an object')
    if (not isinstance(history, list)
            or any(not isinstance(item, dict) for item in history)):
        raise TypeError('Arbiter history must be a list of objects')
    if (not isinstance(package_revision, str) or len(package_revision) != 64
            or any(char not in '0123456789abcdef' for char in package_revision)):
        raise ValueError('Invalid package revision')
    if type(package_frozen) is not bool:
        raise TypeError('package_frozen must be a boolean')
    if type(max_refinements) is not int or max_refinements < 0:
        raise ValueError('max_refinements must be a nonnegative integer')
    if type(max_transport_attempts) is not int or max_transport_attempts < 1:
        raise ValueError('max_transport_attempts must be a positive integer')
    if (type(max_attempts) is not int or max_attempts < 1
            or type(max_total) is not int or max_total < 1):
        raise ValueError('Budget limits must be positive integers')

    diagnostic_hash = _context_hash(diagnostic)
    history_hash = _context_hash(history)
    return {
        'stage': stage,
        'package_revision': package_revision,
        'package_frozen': package_frozen,
        'diagnostic_sha256': diagnostic_hash,
        'history_sha256': history_hash,
        'max_refinements': max_refinements,
        'max_transport_attempts': max_transport_attempts,
        'max_attempts': max_attempts,
        'max_total': max_total,
    }


def _result(record, remaining_refinements=None):
    request = record['request']
    return {
        'status': record['status'],
        'request_signature': record['request_signature'],
        'package_revision': request['package_revision'],
        'diagnostic_sha256': request['diagnostic_sha256'],
        'history_sha256': request['history_sha256'],
        'decision': record.get('decision'),
        'attempts': record.get('attempts', []),
        'remaining_refinements': remaining_refinements,
        'benchmark_admitted': False,
        'checker_validated': False,
        'limitations': list(LIMITATIONS),
    }


def _remaining_refinements(controller, request):
    used = controller.budget.counts.get('A6_refine', 0)
    return min(max(0, request['max_refinements'] - used),
               controller.budget.remaining_stage('A6_refine'))


def _run(controller, request, diagnostic, history, *, config, client,
         package_frozen):
    record = controller.arbiter_request(request)
    signature = record['request_signature']
    if record['status'] in {'decided', 'skipped', 'stopped', 'failed'}:
        return _result(record, _remaining_refinements(controller, request))

    remaining_refinements = _remaining_refinements(controller, request)
    remaining_total = controller.budget.remaining_total()
    remaining_transport = min(
        max(0, request['max_transport_attempts'] - sum(
            attempt.get('transport_attempts', 0)
            for attempt in record.get('attempts', [])
        )),
        controller.budget.remaining_stage('A6_transport'),
        remaining_total,
    )
    if (record.get('attempts')
            and record['attempts'][-1].get('status') == 'requesting'):
        # A crash may happen after reserving an attempt but before receiving its
        # response; that reservation is spent even if no response was recorded.
        remaining_transport = min(
            max(0, request['max_transport_attempts']
                - controller.budget.counts.get('A6_transport', 0)),
            controller.budget.remaining_stage('A6_transport'),
            remaining_total,
        )
    if remaining_transport < 1:
        failed = controller.finish_arbiter(
            signature, 'failed', reason='transport_budget_exhausted')
        return _result(failed, remaining_refinements)

    # assess_failure subtracts this call's transport reservations before deciding
    # whether a refine route still has capacity. The ledger is authoritative below.
    available_for_decision = remaining_transport
    effective_config = copy.deepcopy(config)
    llm = effective_config.setdefault('llm', {})
    if not isinstance(llm, dict):
        raise TypeError('LLM configuration must be an object')
    llm['max_transport_attempts'] = min(
        remaining_transport,
        max(1, request['max_transport_attempts']),
    )

    attempts = list(record.get('attempts', []))
    index = len(attempts)
    controller.arbiter_attempt(signature, {
        'attempt': index + 1,
        'status': 'requesting',
        'transport_attempts': 0,
        'retry_events': [],
    })

    transport_count = 0

    def reserve_transport():
        nonlocal transport_count
        controller.budget.consume('A6_transport')
        transport_count += 1
        controller.update_arbiter_attempt(signature, index, {
            'transport_attempts': transport_count,
            'status': 'requesting',
        })

    try:
        outcome = _assess_failure(
            effective_config, request['stage'], diagnostic, history,
            remaining_calls=remaining_transport,
            remaining_refinements=remaining_refinements,
            package_frozen=package_frozen,
            consume_attempt=reserve_transport,
            **({'client': client} if client is not None else {}),
        )
        decision = outcome['decision']
        action = decision['recommended_action']
        if action == 'refine':
            # Recheck the shared ledger after transport to handle concurrent users.
            if (_remaining_refinements(controller, request) < 1
                    or controller.budget.remaining_total() < 1):
                raise RuntimeError('refinement_budget_exhausted')
            controller.budget.consume('A6_refine')
            status = 'decided'
        elif action == 'skip':
            status = 'skipped'
        else:
            status = 'stopped'
        attempt_update = {
            'status': 'accepted',
            'proposal': decision,
            'proposal_sha256': _context_hash(decision),
            'decision': decision,
            'transport_attempts': transport_count,
            'retry_events': outcome['retry_events'],
            'remaining_refinements': _remaining_refinements(controller, request),
        }
        controller.update_arbiter_attempt(signature, index, attempt_update)
        finished = controller.finish_arbiter(
            signature, status, decision=decision)
        return _result(finished, _remaining_refinements(controller, request))
    except Exception as exc:
        # Never persist arbitrary exception text from an injected client/provider.
        failure = ('refinement_budget_exhausted'
                   if isinstance(exc, RuntimeError)
                   and str(exc) == 'refinement_budget_exhausted'
                   else 'invalid_or_unavailable_arbiter_response')
        controller.update_arbiter_attempt(signature, index, {
            'status': 'failed',
            'transport_attempts': transport_count,
            'retry_events': [],
            'failure_reason': failure,
        })
        failed = controller.finish_arbiter(signature, 'failed', reason=failure)
        return _result(failed, _remaining_refinements(controller, request))


def run_arbiter_evaluation(
    case_dir: Path,
    *,
    stage: str,
    diagnostic: dict,
    history: list[dict],
    package_revision: str,
    package_frozen: bool,
    config: dict,
    max_refinements: int,
    max_transport_attempts: int,
    max_attempts: int = 5,
    max_total: int = 50,
    package_root: Path | None = None,
    client= None,
) -> dict:
    """Run or reuse one immutable A6 request without admitting benchmark data."""
    if (not isinstance(config, dict)
            or ('llm' in config and not isinstance(config['llm'], dict))):
        raise TypeError('LLM configuration must be an object')
    if (any(key in config for key in ('max_attempts', 'max_total', 'max_refinements'))
            or any(key in config.get('llm', {})
                   for key in ('max_attempts', 'max_total', 'max_refinements'))):
        raise ValueError('LLM configuration cannot override Arbiter budgets')
    request = _request(stage, diagnostic, history, package_revision,
                       package_frozen, max_refinements, max_transport_attempts,
                       max_attempts, max_total)
    if package_root is not None:
        verify_package(Path(package_root), package_revision)
    controller = Controller(Path(case_dir), max_attempts, max_total)
    return _run(controller, request, diagnostic, history, config=config,
                client=client, package_frozen=package_frozen)


def resume_arbiter_evaluation(
    case_dir: Path,
    *,
    stage: str,
    diagnostic: dict,
    history: list[dict],
    package_revision: str,
    package_frozen: bool,
    config: dict,
    max_refinements: int,
    max_transport_attempts: int,
    max_attempts: int = 5,
    max_total: int = 50,
    package_root: Path | None = None,
    client=None,
) -> dict:
    """Resume only the exact persisted request; changed context is rejected."""
    if (not isinstance(config, dict)
            or ('llm' in config and not isinstance(config['llm'], dict))):
        raise TypeError('LLM configuration must be an object')
    if (any(key in config for key in ('max_attempts', 'max_total', 'max_refinements'))
            or any(key in config.get('llm', {})
                   for key in ('max_attempts', 'max_total', 'max_refinements'))):
        raise ValueError('LLM configuration cannot override Arbiter budgets')
    request = _request(stage, diagnostic, history, package_revision,
                       package_frozen, max_refinements, max_transport_attempts,
                       max_attempts, max_total)
    if package_root is not None:
        verify_package(Path(package_root), package_revision)
    controller = Controller(Path(case_dir), max_attempts, max_total)
    signature = _canonical_hash(request)
    if controller.arbiter_record(signature) is None:
        raise ValueError('No matching persisted Arbiter request to resume')
    return _run(controller, request, diagnostic, history, config=config,
                client=client, package_frozen=package_frozen)
