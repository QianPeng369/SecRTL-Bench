"""Role-scoped repair history and explicit build/tool context.

History is evidence supplied to a fresh request, not model conversation memory.
"""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path


def _fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def _excerpt(value: str, size: int = 2000) -> str:
    if len(value) <= size:
        return value
    return value[:size // 2] + '\n[excerpt omitted; original digest retained]\n' + value[-size // 2:]


def _diagnostic(value):
    result = {}
    for key, item in value.items():
        if key in {'own_previous_proposal', 'previous_executable_draft', 'active_verification_package'}:
            continue
        if key == 'tool_diagnostics':
            result[key] = [{'sha256': hashlib.sha256(text.encode()).hexdigest(),
                            'excerpt': _excerpt(text), 'characters': len(text)}
                           for text in item if isinstance(text, str)]
        elif isinstance(item, dict):
            result[key] = _diagnostic(item)
        else:
            result[key] = copy.deepcopy(item)
    return result


def role_feedback(history: list[dict], role: str, latest: dict | None, root: Path) -> dict | None:
    """Every prior failed attempt is explicit; full own draft appears only once.

    A5 is restricted to A5 history, whose original diagnostics are already public
    projections. Never pull A3/A4 drafts or private tool reports into A5 context.
    """
    scoped = [item for item in history if item['stage'] == role]
    if not latest and not scoped:
        return None
    feedback = copy.deepcopy(latest or {})
    feedback['diagnostic'] = _diagnostic(feedback.get('diagnostic', {}))
    attempts = []
    last_ready = None
    for item in scoped:
        diagnostic = item['diagnostic']
        proposal = diagnostic.get('own_previous_proposal')
        entry = {'stage': role, 'attempt': item['attempt'],
                 'diagnostic': _diagnostic(diagnostic),
                 'decision': copy.deepcopy(item.get('decision'))}
        if proposal:
            entry['proposal'] = {'status': proposal.get('status'),
                                 'sha256': _fingerprint(proposal)}
            path = root / 'roles' / f'{role}_{item["attempt"]}' / 'proposal.json'
            if path.is_file():
                entry['proposal']['file'] = path.relative_to(root).as_posix()
                entry['proposal']['file_sha256'] = hashlib.sha256(path.read_bytes()).hexdigest()
            if proposal.get('status') == 'ready':
                last_ready = {'attempt': item['attempt'], 'own_previous_proposal': copy.deepcopy(proposal)}
        if role != 'A5':
            execution = root / 'executions' / f'{role}_{item["attempt"]}'
            entry['execution_evidence'] = [
                {'file': p.relative_to(root).as_posix(), 'sha256': hashlib.sha256(p.read_bytes()).hexdigest()}
                for p in sorted(execution.rglob('*.json'))
                if p.name in {'calibration.json', 'construction_eval.json', 'repair_eval.json'}]
        attempts.append(entry)
    feedback['attempt_history'] = attempts
    if last_ready:
        feedback['previous_executable_draft'] = last_ready
    feedback['history_scope'] = ('All recorded failures for this role; excerpts are bounded and '
                                 'the original diagnostics remain in the case ledger. No other role drafts.')
    return feedback


def execution_context(ip: dict, stage: str) -> dict:
    build = ip['build']
    backends = {name: {key: value for key, value in build.get(name, {}).items()
                       if key in {'language_mode', 'defines', 'parameter_overrides', 'used_for_acceptance',
                                  'result_returncode', 'role', 'extra_flags'}}
                for name in ('iverilog', 'verilator')}
    return {'top_module': build['top_module'], 'backend_declarations': backends,
            'compile_files': build['compile_files'], 'header_files': build.get('header_files', []),
            'parameters': build.get('parameters', {}), 'stage': stage,
            'ownership': {'baseline_C': 'immutable prepared input; A3 must not edit it',
                          'workspace/rtl': 'DUT or dependency source, not generated checker/testbench',
                          'workspace/package': 'generated verification package',
                          'A3': 'checker, functional tests, testbench and declared calibration challenge'},
            'limitations': ['Prepared acceptance/diagnostic metadata is not proof of every simulator feature.',
                            'A compiler rejection does not by itself prove the original RTL is invalid.']}
