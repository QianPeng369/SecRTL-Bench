"""Six-source preparation into a timestamped experiment layout.

One experiment owns ``baselines/`` (shared C and preprocessing), ``runs/``
(successful trajectories), ``benchmarks/`` (delivered samples) and ``logs/``.
Preparation never runs a semantic agent.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import yaml

from rtlbench.analysis.yosys_ast import analyze_yosys
from rtlbench.config import ROOT
from rtlbench.dataset.corpus import Corpus, contained, sha256
from rtlbench.utils.build import normalize_build, select_backend
from rtlbench.utils.eda import compile_rtl
from rtlbench.workflow.experiment import (
    Experiment, baseline_id, isoformat, sha256_file, sha256_json, write_json,
)
from rtlbench.workflow.configuration import configure_native, configuration_id


def select_samples(config: dict, path: Path | None = None, *, max_ips: int | None = None) -> list[dict]:
    if max_ips is not None and (type(max_ips) is not int or max_ips < 1):
        raise ValueError('max_ips must be positive')
    path = path or Path(config.get('pilot', {}).get('selection_file', 'configs/full_corpus_sources.yaml'))
    if not path.is_absolute():
        path = ROOT / path
    selection = yaml.safe_load(path.read_text())
    if not isinstance(selection, dict) or not isinstance(selection.get('samples'), list):
        raise ValueError('Selection must contain a samples list')
    corpus_root = Path(config['paths']['corpus']).resolve()
    if 'corpus_root' in selection and Path(selection['corpus_root']).resolve() != corpus_root:
        raise ValueError('Selection corpus_root differs from the active configuration')
    corpus, indexes, seen, result = Corpus(corpus_root), {}, set(), []
    for item in selection['samples']:
        if not isinstance(item, dict):
            raise ValueError('Selected sample must be an object')
        source, sid = item.get('source'), item.get('sample_id')
        Corpus._source(source)
        if (source, sid) in seen:
            raise ValueError('Duplicate selected source/sample identity')
        seen.add((source, sid))
        if source not in indexes:
            indexes[source] = {row['sample_id']: row for row in corpus.list(source)}
        if sid not in indexes[source]:
            raise ValueError('Selected sample is absent from its source index')
        row = indexes[source][sid]
        manifest = corpus.read_manifest(source, row['manifest'])
        record = {'source': source, 'sample_id': sid, 'top_module': row['top_module'],
                  'compile_file_count': len(manifest['build']['compile_files']),
                  'focus': item.get('focus', '')}
        for key in ('native_overrides', 'rationale'):
            if key in item:
                record[key] = item[key]
        result.append(record)
    if not result:
        raise ValueError('Selection is empty')
    multi = sum(item['compile_file_count'] > 1 for item in result)
    if multi < selection.get('min_multi_file_samples', 0):
        raise ValueError('Selection has too few multi-file samples')
    if len(result) - multi > selection.get('max_single_file_samples', len(result)):
        raise ValueError('Selection has too many single-file samples')
    return result[:max_ips] if max_ips is not None else result


def _verify_workspace(workspace: Path, ip: dict) -> None:
    for name, digest in ip['payload_hashes'].items():
        if sha256(contained(workspace, name)) != digest:
            raise ValueError('Prepared workspace input changed')
    for name, digest in ip['source_hashes'].items():
        if sha256(Path(name)) != digest:
            raise ValueError('Corpus input changed since preparation')


def _tool_fingerprints(tools: Path) -> dict:
    fingerprints = {name: sha256(tools / name) if (tools / name).is_file() else None
                    for name in ('iverilog', 'vvp', 'verilator', 'verilator_bin', 'yosys', 'yosys_bin')}
    plugin = tools.parent / 'share/yosys/plugins/slang.so'
    fingerprints['slang'] = sha256(plugin) if plugin.is_file() else None
    return fingerprints


def _graph_summary(graph: dict) -> dict:
    return {
        'frontend': graph.get('frontend'),
        'top_module': graph.get('top_module'),
        'counts': {key: len(graph.get(key, [])) for key in
                   ('modules', 'cells', 'ports', 'registers', 'assignments',
                    'data_dependencies', 'control_dependencies', 'sequential_dependencies')},
        'modules': graph.get('modules', []),
        'ports': graph.get('ports', []),
        'registers': graph.get('registers', []),
        'cells': graph.get('cells', []),
        'limitations': graph.get('limitations', []),
    }


def _dependencies(graph: dict, build: dict) -> dict:
    return {
        'files': list(build.get('compile_files', [])),
        'header_files': list(build.get('header_files', [])),
        'resources': list(build.get('resources', [])),
        'include_dirs': list(build.get('include_dirs', [])),
        'modules': graph.get('modules', []),
        'module_dependencies': graph.get('module_dependencies', []),
        'data_dependencies': graph.get('data_dependencies', []),
        'control_dependencies': graph.get('control_dependencies', []),
        'sequential_dependencies': graph.get('sequential_dependencies', []),
    }


def _write_preprocess(experiment: Experiment, baseline: Path, build: dict, ip: dict,
                      compiled: dict, graph: dict | None, structure_error: str | None,
                      logs: Path, tool_fingerprints: dict) -> dict:
    preprocess = baseline / 'preprocess'
    preprocess.mkdir(parents=True, exist_ok=True)
    if graph is not None:
        write_json(preprocess / 'structure.json', _graph_summary(graph))
        write_json(preprocess / 'dependencies.json', _dependencies(graph, build))
        write_json(preprocess / 'elaborated.json', graph)
    else:
        write_json(preprocess / 'structure.json', {'frontend': None, 'counts': {},
                                                    'modules': [], 'ports': [],
                                                    'registers': [], 'cells': [],
                                                    'limitations': [structure_error or 'unavailable']})
        write_json(preprocess / 'dependencies.json', _dependencies({}, build))
    report = {
        'status': 'passed' if graph is not None else 'partial',
        'top_module': build['top_module'],
        'frontend': (graph or {}).get('frontend'),
        'compile': {'backend': compiled.get('backend'),
                    'execution_status': compiled.get('execution_status')},
        'structure': 'available' if graph is not None else 'unavailable',
        'limitations': list((graph or {}).get('limitations', []))
                       + ([structure_error] if structure_error else []),
        'logs': {
            'build': experiment.relative(logs / 'build'),
            'structure': experiment.relative(logs / 'structure'),
        },
        'completed_at': isoformat(),
    }
    write_json(preprocess / 'report.json', report)
    inputs = dict(ip.get('payload_hashes', {}))
    inputs['build.json'] = sha256_file(baseline / 'build.json')
    output_files = [p for p in preprocess.iterdir() if p.is_file()]
    manifest = {
        'version': 1,
        'build': build,
        'inputs': inputs,
        'tools': tool_fingerprints,
        'outputs': {p.name: sha256_file(p) for p in sorted(output_files)},
        'log_paths': report['logs'],
        'created_at': isoformat(),
    }
    write_json(preprocess / 'manifest.json', manifest)
    return report


def prepare_pilot(config: dict, output: Path, *, selection: Path | None = None,
                  max_ips: int | None = None, resume=False, timeout=60, progress=None,
                  parent_experiment: str | None = None) -> dict:
    if type(timeout) is not int or timeout < 1:
        raise ValueError('timeout must be positive')
    samples = select_samples(config, selection, max_ips=max_ips)
    experiment, reused = Experiment.open_or_create(
        Path(output), config, samples, resume=resume, parent_experiment=parent_experiment)
    corpus_root = Path(config['paths']['corpus']).resolve()
    if experiment.root == corpus_root or experiment.root in corpus_root.parents or corpus_root in experiment.root.parents:
        raise ValueError('Preparation output must be separate from the corpus')
    tools = Path(config['paths']['tools']).resolve()
    fingerprints = _tool_fingerprints(tools)
    run = experiment.load()
    run.setdefault('preparation', {})['tool_fingerprints'] = fingerprints
    run['preparation']['timeout'] = timeout
    experiment.save(run)
    records = {(item['source'], item['sample_id']): item for item in run.get('samples', [])}
    corpus = Corpus(corpus_root)
    for number, selected in enumerate(samples, 1):
        identity = (selected['source'], selected['sample_id'])
        base_id = baseline_id(selected['source'], selected['sample_id'], selected['top_module'])
        configured = bool(selected.get('native_overrides'))
        bid = base_id
        record = records.get(identity, dict(selected, status='queued', attempts=0,
                                             baseline_id=bid,
                                             baseline_path=f'baselines/{bid}'))
        baseline = experiment.root / 'baselines' / bid
        try:
            if baseline.exists():
                ip = json.loads((baseline / 'ip.json').read_text())
                if ip.get('source') != selected['source'] or ip['sample_id'].split('--config-')[0] != selected['sample_id']:
                    raise ValueError('Prepared baseline identity mismatch')
                _verify_workspace(baseline, ip)
            else:
                parent = experiment.root / 'baselines' / base_id
                if configured:
                    if not parent.exists():
                        corpus.materialize(selected['sample_id'], parent, source=selected['source'])
                    parent_ip = json.loads((parent / 'ip.json').read_text())
                    config_id = configuration_id(parent_ip, selected['native_overrides'])
                    bid = f'{base_id}__cfg_{config_id[:8]}'
                    baseline = experiment.root / 'baselines' / bid
                    if not baseline.exists():
                        ip = configure_native(parent, baseline, selected['native_overrides'],
                                              rationale=selected.get('rationale', ''))
                    record['configuration'] = config_id
                else:
                    ip = corpus.materialize(selected['sample_id'], baseline, source=selected['source'])
            # Native configuration identity is stable even when the configured
            # destination was created on an earlier attempt.
            if configured:
                config_id = ip['configuration']['id']
                bid = f'{base_id}__cfg_{config_id[:8]}'
                baseline = experiment.root / 'baselines' / bid
                record['configuration'] = config_id
            build = normalize_build(ip['build'])
            write_json(baseline / 'build.json', build)
            record.update(baseline_id=bid, baseline_path=f'baselines/{bid}',
                          workspace=f'baselines/{bid}', configuration=record.get('configuration', 'default'))
            if record.get('preprocess', {}).get('status') == 'passed' and not configured:
                if progress:
                    progress(dict(record, reused=True))
                records[identity] = record
                run['samples'] = list(records.values())
                experiment.save(run)
                experiment.upsert_index({
                    'source': selected['source'], 'ip': selected['top_module'],
                    'configuration': record['configuration'], 'contract_id': '',
                    'cwe_id': '', 'status': 'prepared', 'failure_stage': '',
                    'failure_reason': '', 'trajectory_path': '', 'benchmark_path': '',
                    'replay_status': 'not_run', 'review_status': 'unreviewed',
                    'baseline_id': bid, 'sample_id': selected['sample_id'],
                })
                continue
            record.update(status='running', attempts=record.get('attempts', 0) + 1)
            records[identity] = record
            run['samples'] = list(records.values())
            experiment.save(run)
            logs = experiment.root / 'logs' / 'tools' / 'prepare' / bid / f"attempt_{record['attempts']}"
            compiled = compile_rtl(tools, baseline, build, logs / 'build', timeout=timeout)
            structure_error = None
            graph = None
            try:
                graph = analyze_yosys(baseline, build, tools / 'yosys', logs / 'structure',
                                      timeout=timeout)
            except (RuntimeError, ValueError, OSError) as exc:
                structure_error = str(exc)[:1000]
            report = _write_preprocess(experiment, baseline, build, ip, compiled, graph,
                                       structure_error, logs, fingerprints)
            record.update(backend=compiled['backend'], build_status=compiled['execution_status'],
                          property_result='not_run', functional_result='not_run',
                          evidence_level='build_only', preprocess={
                              'status': report['status'],
                              'structure': report['structure'],
                              'report': experiment.relative(baseline / 'preprocess/report.json'),
                          })
            record['status'] = ('passed' if compiled['execution_status'] == 'completed' else
                                'skipped' if compiled['execution_status'] == 'unsupported' else 'failed')
            record['failure_reason'] = compiled.get('reason') if record['status'] != 'passed' else None
        except (OSError, ValueError, RuntimeError, KeyError) as error:
            record.update(status='failed', failure_reason=str(error)[:1000])
        records[identity] = record
        run['samples'] = list(records.values())
        experiment.save(run)
        experiment.upsert_index({
            'source': selected['source'], 'ip': selected['top_module'],
            'configuration': record.get('configuration', 'default'), 'contract_id': '',
            'cwe_id': '', 'status': 'prepared' if record['status'] == 'passed' else record['status'],
            'failure_stage': '' if record['status'] == 'passed' else 'prepare',
            'failure_reason': record.get('failure_reason') or '',
            'trajectory_path': record.get('baseline_path', ''),
            'benchmark_path': '', 'replay_status': 'not_run', 'review_status': 'unreviewed',
            'baseline_id': record.get('baseline_id', bid), 'sample_id': selected['sample_id'],
        })
        if progress:
            progress(record)
    state = experiment.load()
    state['samples'] = list(records.values())
    state['counts'] = {status: sum(item['status'] == status for item in state['samples'])
                       for status in ('passed', 'failed', 'skipped')}
    state['preparation_status'] = 'passed' if all(
        item['status'] == 'passed' for item in state['samples']) else 'failed'
    state['stage'] = 'prepared'
    experiment.save(state)
    experiment.log(f"preparation {state['preparation_status']}: {state['counts']}")
    result = dict(state, status=state['preparation_status'])
    return result
