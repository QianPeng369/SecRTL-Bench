"""Bounded structural evidence and semantic retrieval inputs for the active build."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from rtlbench.dataset.corpus import sha256
from rtlbench.analysis.hierarchy import analyze_hierarchy


def _bounded_hierarchy(hierarchy: dict, *, edge_limit: int = 80,
                       unresolved_limit: int = 24) -> dict:
    """Keep hierarchy evidence bounded while preserving module counts/edges."""
    return {
        'top_module': hierarchy.get('top_module'),
        'modules': hierarchy.get('modules', [])[:80],
        'module_files': hierarchy.get('module_files', {}),
        'file_modules': hierarchy.get('file_modules', {}),
        'edges': hierarchy.get('edges', [])[:edge_limit],
        'unresolved_instances': hierarchy.get('unresolved_instances', [])[:unresolved_limit],
        'reachable_modules': hierarchy.get('reachable_modules', []),
        'confidence': hierarchy.get('confidence', 'unknown'),
        'counts': {
            'modules': len(hierarchy.get('modules', [])),
            'module_edges': len(hierarchy.get('edges', [])),
            'unresolved_instances': len(hierarchy.get('unresolved_instances', [])),
        },
        'limitations': hierarchy.get('limitations', []),
    }


def structure_context(root: Path, build: dict, *, tools: Path | None = None,
                      output: Path | None = None) -> dict:
    """Reuse prepared elaboration; source text remains authoritative for semantics."""
    preprocess = root / 'preprocess'
    structure_path = preprocess / 'structure.json'
    if structure_path.is_file():
        summary = json.loads(structure_path.read_text())
        elaborated_path = preprocess / 'elaborated.json'
        graph = json.loads(elaborated_path.read_text()) if elaborated_path.is_file() else {}
        hierarchy = _bounded_hierarchy(analyze_hierarchy(root, build))
        return {
            'status': 'available',
            'frontend': summary.get('frontend') or graph.get('frontend'),
            'provenance': {'artifact': str(structure_path.resolve()),
                           'sha256': sha256(structure_path)},
            'input_hashes': {n: sha256(root / n)
                             for n in build['compile_files'] + build.get('header_files', [])},
            'counts': summary.get('counts') or {
                k: len(graph.get(k, [])) for k in ('modules', 'cells', 'registers', 'data_dependencies')},
            'modules': (summary.get('modules') or graph.get('modules', []))[:40],
            'ports': (summary.get('ports') or graph.get('ports', []))[:100],
            'state_examples': (summary.get('registers') or graph.get('registers', []))[:100],
            'cell_examples': (summary.get('cells') or graph.get('cells', []))[:80],
            'dependency_examples': (summary.get('data_dependencies')
                                    or graph.get('data_dependencies', []))[:60],
            'hierarchy': hierarchy,
            'parameters': build.get('parameters', {}),
            'limitations': summary.get('limitations', []) + hierarchy.get('limitations', []) + [
                'Examples are bounded, not an exhaustive inventory; flattened cells do not recover source hierarchy.',
                'Structural dependencies neither prove security impact nor model analog metastability.'],
        }
    candidates = sorted((root.parent / 'logs').glob('attempt_*/structure/elaborated.json'))
    if candidates:
        path = max(candidates, key=lambda p: int(p.parents[1].name.split('_')[-1]))
        from rtlbench.analysis.slang_graph import parse_elaborated
        graph = parse_elaborated(json.loads(path.read_text()), root, build)
        provenance = {'artifact': str(path.resolve()), 'sha256': sha256(path)}
    elif tools is not None and output is not None:
        from rtlbench.analysis.yosys_ast import analyze_yosys
        try:
            graph = analyze_yosys(root, build, tools / 'yosys', output, timeout=120)
            provenance = {'artifact': str(output.resolve())}
        except (ValueError, RuntimeError, OSError) as exc:
            return {'status': 'unavailable', 'reason': str(exc)[:400],
                    'limitations': ['Structural analysis failure is not evidence that a mechanism is absent.']}
    else:
        return {'status': 'unavailable', 'limitations': ['No prepared elaboration is available.']}
    hierarchy = _bounded_hierarchy(analyze_hierarchy(root, build))
    return {
        'status': 'available', 'frontend': graph.get('frontend'), 'provenance': provenance,
        'input_hashes': {n: sha256(root / n) for n in build['compile_files'] + build.get('header_files', [])},
        'counts': {k: len(graph.get(k, [])) for k in ('modules', 'cells', 'registers', 'data_dependencies')},
        'modules': graph.get('modules', [])[:40], 'ports': graph.get('ports', [])[:100],
        'state_examples': graph.get('registers', [])[:100],
        'cell_examples': graph.get('cells', [])[:80],
        'dependency_examples': graph.get('data_dependencies', [])[:60],
        'hierarchy': hierarchy,
        'parameters': build.get('parameters', {}),
        'limitations': graph.get('limitations', []) + hierarchy.get('limitations', []) + [
            'Examples are bounded, not an exhaustive inventory; flattened cells do not recover source hierarchy.',
            'Structural dependencies neither prove security impact nor model analog metastability.'],
    }


def semantic_query(profile: dict) -> dict:
    """Exclude citation line numbers, IDs, paths and negative boilerplate from BM25."""
    fields = {'function': profile.get('function', '')}
    for i, asset in enumerate(profile.get('assets', [])):
        fields[f'asset_{i}_meaning'] = ' '.join(str(asset.get(k, '')) for k in ('name', 'meaning'))
    for i, mechanism in enumerate(profile.get('mechanisms', [])):
        fields[f'mechanism_{i}'] = ' '.join(str(mechanism.get(k, '')) for k in ('name', 'kind', 'description'))
    for i, boundary in enumerate(profile.get('trust_boundaries', [])):
        if isinstance(boundary, dict) and boundary.get('confidence') == 'supported':
            fields[f'boundary_{i}'] = ' '.join(str(boundary.get(k, '')) for k in ('subject', 'protected_region'))
    query = '\n'.join(value for value in fields.values() if value)
    return {'method': 'semantic_fields_v1', 'fields': fields, 'query': query,
            'query_sha256': hashlib.sha256(query.encode()).hexdigest(),
            'limitations': ['Retrieval rank is not applicability; unreturned CWEs remain not_evaluated.']}


def bind_asset_ids(profile: dict, registry: dict | None = None) -> tuple[dict, dict]:
    """Never assign an existing ID to a different asset when an analysis is refined."""
    bindings = dict((registry or {}).get('bindings', {}))
    next_id = max([int(x.split('_')[-1]) for x in bindings.values()] + [0]) + 1
    mapping = {}
    for asset in profile['assets']:
        identity = json.dumps([asset['name'].casefold(), sorted(asset['rtl_signals'])], sort_keys=True)
        key = hashlib.sha256(identity.encode()).hexdigest()
        if key not in bindings:
            bindings[key] = f'asset_{next_id}'
            next_id += 1
        mapping[asset['asset_id']] = bindings[key]
    for asset in profile['assets']:
        asset['asset_id'] = mapping[asset['asset_id']]
    for mechanism in profile.get('mechanisms', []):
        mechanism['protects_assets'] = [mapping[x] for x in mechanism['protects_assets']]
    profile.pop('catalog_revision', None)
    revision = hashlib.sha256(json.dumps(profile, sort_keys=True).encode()).hexdigest()
    profile['catalog_revision'] = revision
    return profile, {'bindings': bindings, 'latest_revision': revision}
