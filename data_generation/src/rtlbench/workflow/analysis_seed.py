"""Reuse accepted source analysis with explicit payload and build identity."""
from __future__ import annotations

import json
from pathlib import Path

from rtlbench.dataset.corpus import contained, sha256
from rtlbench.utils.build import normalize_build
from rtlbench.verification.worker import _hash_input_tree


def load_analysis_seed(case_dir: Path, baseline: Path) -> dict:
    state_path = case_dir / 'case.json'
    state = json.loads(state_path.read_text())
    ip = json.loads((baseline / 'ip.json').read_text())
    build = normalize_build(ip['build'])
    if state['baseline']['build'] != build:
        raise ValueError('Cannot reuse analysis under a different build/configuration')
    hashes = _hash_input_tree(baseline, build)
    if state['baseline']['input_hashes'] != hashes:
        raise ValueError('Cannot reuse analysis of different RTL inputs')
    values, refs = {}, {}
    for role in ('A1', 'A2'):
        ref = state['outputs'][role]
        path = contained(case_dir, ref['file'])
        if sha256(path) != ref['hash']:
            raise ValueError('Accepted analysis artifact changed')
        values[role] = json.loads(path.read_text())
        refs[role] = dict(ref)
    if not values['A2'].get('contract'):
        raise ValueError('Shared analysis has no supported contract')
    # Controller's digest uses the same canonical separators with ASCII encoding.
    import hashlib
    build_hash = hashlib.sha256(json.dumps(build, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return {'analysis': values['A1'], 'assessment': values['A2'],
            'input_hashes': hashes, 'build_sha256': build_hash,
            'source_case': str(case_dir.resolve()), 'source_case_sha256': sha256(state_path),
            'accepted_analysis_refs': refs}
