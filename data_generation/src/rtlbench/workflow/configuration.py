"""Explicit native-parameter configurations; upstream payloads are never modified."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil

from rtlbench.dataset.corpus import contained, sha256
from rtlbench.utils.build import normalize_build


def configuration_id(ip: dict, overrides: dict[str, str]) -> str:
    """Stable identity for a native parameter configuration."""
    payload = ip.get('payload_hashes', {})
    return hashlib.sha256(json.dumps({'parent': ip['sample_id'], 'parameters': overrides,
                                      'payload': payload}, sort_keys=True).encode()).hexdigest()


def configure_native(baseline: Path, destination: Path, overrides: dict[str, str], *, rationale: str) -> dict:
    if not rationale.strip() or not overrides:
        raise ValueError('Native configuration requires explicit parameters and rationale')
    ip = json.loads((baseline / 'ip.json').read_text())
    build = normalize_build(ip['build'])
    declared = build.get('parameters', {}).get('source_default_declarations', {})
    if any(name not in declared for name in overrides):
        raise ValueError('Only documented native top-level parameters can be configured')
    if destination.exists():
        raise FileExistsError('Configuration output exists')
    parent_hashes = {n: sha256(contained(baseline, n)) for n in ip['payload_hashes']}
    if parent_hashes != ip['payload_hashes']:
        raise ValueError('Upstream baseline changed')
    identity = configuration_id(ip, overrides)
    destination.mkdir(parents=True)
    for name in parent_hashes:
        target = contained(destination, name)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(contained(baseline, name), target)
    for backend in ('iverilog', 'verilator', 'yosys'):
        existing = dict(item.split('=', 1) for item in build[backend]['parameter_overrides'])
        existing.update(overrides)
        build[backend]['parameter_overrides'] = [name + '=' + value for name, value in existing.items()]
    build['parameters'] = dict(build.get('parameters', {}), mode='explicit_native_configuration',
                               explicit_overrides=overrides, configuration_id=identity)
    ip['build'] = build
    ip['parent_sample_id'] = ip['sample_id']
    ip['sample_id'] += '--config-' + identity[:12]
    ip['configuration'] = {'id': identity, 'parent_root': str(baseline.resolve()),
                           'overrides': overrides, 'rationale': rationale,
                           'payload_unchanged': True}
    (destination / 'ip.json').write_text(json.dumps(ip, indent=2) + '\n')
    return ip
