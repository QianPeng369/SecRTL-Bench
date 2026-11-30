"""Persistent read-only analysis pilot; no security verdict from compilation."""
from __future__ import annotations

import json
from pathlib import Path

from ..agents.rtl_security import run_a1
from ..agents.cwe_contract import build_query
from ..analysis.cwe_retrieval import CWEIndex
from ..dataset.corpus import Corpus, sha256
from ..schemas import Analysis
from ..utils.eda import compile_rtl
from ..utils.build import select_backend


def save_json(path: Path, value: dict | list) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + '.tmp')
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n')
    temporary.replace(path)


def run_analysis(config: dict, sample_id: str, output: Path, *, resume: bool = False, source='opencores') -> dict:
    output = output.resolve()
    state_path = output / 'analysis_state.json'
    if output.exists() and not resume:
        raise FileExistsError('Analysis exists; use pilot resume')
    corpus = Corpus(Path(config['paths']['corpus']), source)
    workspace = output / 'rtl'
    if workspace.exists():
        if not resume or not (workspace / 'ip.json').is_file():
            raise ValueError('Incomplete materialization; use a new output directory')
        ip = json.loads((workspace / 'ip.json').read_text())
        if ip['sample_id'] != sample_id or ip.get('source', 'opencores') != source:
            raise ValueError('Resume sample identity mismatch')
        for name, digest in ip['payload_hashes'].items():
            if sha256(workspace / name) != digest:
                raise ValueError('Resume workspace bytes changed')
        for name, digest in ip['source_hashes'].items():
            if sha256(Path(name)) != digest:
                raise ValueError('Resume source bytes changed')
    else:
        ip = corpus.materialize(sample_id, workspace)
    save_json(output / 'ip.json', ip)
    state = {'status': 'running', 'stage': 'structural_analysis', 'sample_id': sample_id,
             'mode': 'defensive_analysis_only', 'failure_reason': None}
    save_json(state_path, state)
    try:
        from ..analysis.yosys_ast import analyze_yosys
        graph = analyze_yosys(workspace, ip['build'], Path(config['paths']['tools']) / 'yosys',
                              output / 'verification/logs/ast')
    except (RuntimeError, ValueError, OSError) as error:
        from ..analysis.rtl_graph import analyze_files
        graph = analyze_files(workspace, ip['build']['compile_files'], ip['top_module'])
        graph['frontend'] = 'regex_fallback'
        graph['limitations'].append(str(error))
    graph, profile = run_a1(workspace, ip['build'], graph=graph)
    # Corpus function documentation is evidence, not an inferred HDL specification.
    profile['function'] = ip['function']['summary']
    Analysis.model_validate(profile)
    save_json(output / 'rtl_graph.json', graph)
    save_json(output / 'assets.json', profile)
    index = CWEIndex(Path(config['paths']['cwe']))
    candidates = index.retrieve(build_query(profile, graph), int(config['cwe']['top_k']))
    save_json(output / 'cwe_candidates.json', {
        'knowledge_sha256': sha256(index.path), 'candidates': candidates,
        'catalog_ids': [entry['cwe_id'] for entry in index.entries],
        'unretrieved_status': 'not_evaluated', 'applicability_confirmed': False,
    })
    # Resume only reuses a completed build with the same payload and executable.
    executable = Path(config['paths']['tools']) / select_backend(ip['build'])
    binding = {'payload_hashes': ip['payload_hashes'], 'build': ip['build'],
               'tool_sha256': sha256(executable)}
    build_path = output / 'build_result.json'
    previous = json.loads(build_path.read_text()) if resume and build_path.exists() else {}
    if previous.get('binding') == binding and previous.get('execution_status') == 'completed':
        build = previous
    else:
        build = compile_rtl(executable.parent, workspace, ip['build'], output / 'verification/logs/build')
        build.update(binding=binding, evidence_level='build_only',
                     property_result='not_run', functional_result='not_run')
        save_json(build_path, build)
    state.update(status='passed' if build['execution_status'] == 'completed' else 'failed',
                 stage='analysis_complete', failure_reason=None if build['execution_status'] == 'completed' else 'rtl_build_failure',
                 asset_candidates=len(profile['assets']), cwe_candidates=len(candidates),
                 benchmark_admitted=False,
                 limitations=['No LLM semantic assessment or Security Contract has been executed.',
                              'Compilation is not functional or security verification.',
                              *graph['limitations']])
    save_json(state_path, state)
    return state
