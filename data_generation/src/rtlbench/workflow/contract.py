"""Persist a single A2 candidate assessment with input provenance and budgets."""
import json
from pathlib import Path

from rtlbench.agents.cwe_contract import assess_contract
from rtlbench.dataset.corpus import contained, sha256
from rtlbench.llm import complete_json
from rtlbench.workflow.pilot import save_json
from rtlbench.workflow.retry import Budget


def run_contract_assessment(config: dict, analysis_root: Path, cwe_id: str,
                            output: Path, *, client=complete_json) -> dict:
    if output.exists():
        raise FileExistsError('Assessment output already exists; preserve previous evidence')
    ip = json.loads((analysis_root / 'ip.json').read_text())
    profile = json.loads((analysis_root / 'assets.json').read_text())
    retrieval = json.loads((analysis_root / 'cwe_candidates.json').read_text())
    candidates = [item for item in retrieval['candidates'] if item['cwe_id'] == cwe_id]
    if len(candidates) != 1:
        raise ValueError('Requested CWE is not a unique retrieved candidate')
    root = analysis_root / 'rtl'
    for name, digest in ip['payload_hashes'].items():
        if sha256(contained(root, name)) != digest:
            raise ValueError('Workspace input changed since analysis')
    sources = list(dict.fromkeys(ip['build']['compile_files'] + ip['build'].get('header_files', [])))
    binding = {name: sha256(contained(root, name)) for name in sources}
    metadata = {name: sha256(analysis_root / name) for name in
                ['ip.json', 'assets.json', 'cwe_candidates.json']}
    output.mkdir(parents=True)
    retry = config.get('retry', {})
    # One shared transport ledger per analysis root, retained across assessments.
    total = retry.get('max_total_case_llm_calls', 50)
    budget = Budget(analysis_root / 'a2_transport_budget.json', max_attempts=total, total=total)
    save_json(output / 'state.json', {'status': 'running', 'cwe_id': cwe_id,
                                     'benchmark_admitted': False})
    try:
        result = assess_contract(config, root, profile, candidates[0], sources,
                                 consume_attempt=lambda: budget.consume('A2_transport'),
                                 client=client)
        if any(sha256(contained(root, name)) != digest for name, digest in binding.items()):
            raise ValueError('Sources changed during assessment')
        if any(sha256(analysis_root / name) != digest for name, digest in metadata.items()):
            raise ValueError('Analysis metadata changed during assessment')
        result['source_hashes'] = binding
        result['analysis_hashes'] = metadata
        save_json(output / 'assessment.json', result)
        state = {'status': 'passed', 'cwe_id': cwe_id,
                 'assessment_status': result['assessment']['status'],
                 'benchmark_admitted': False}
    except Exception as exc:
        # Provider contents and credentials must never appear in persisted errors.
        save_json(output / 'state.json', {'status': 'failed', 'cwe_id': cwe_id,
                                         'error_type': type(exc).__name__,
                                         'benchmark_admitted': False})
        raise
    save_json(output / 'state.json', state)
    return state
