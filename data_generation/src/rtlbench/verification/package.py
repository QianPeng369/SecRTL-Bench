"""Content-bound verification packages, independent of DUT revisions."""
import hashlib
import json
from pathlib import Path

from rtlbench.dataset.corpus import contained, sha256


REQUIRED = {'contract.json', 'spec.json', 'test_plan.json'}


def _revision(files):
    encoded = json.dumps(files, sort_keys=True, separators=(',', ':')).encode()
    return hashlib.sha256(encoded).hexdigest()


def freeze_package(root: Path, files: list[str]) -> dict:
    """Freeze explicit package inputs, not a security admission decision."""
    root = root.resolve()
    manifest = contained(root, 'frozen.json')
    if manifest.exists():
        raise FileExistsError('Package already frozen')
    if len(files) != len(set(files)) or not REQUIRED.issubset(files):
        raise ValueError('Package requires unique contract, spec and test plan paths')
    if not any(name.endswith(('.v', '.sv')) for name in files):
        raise ValueError('Package requires HDL verification sources')
    hashes = {}
    for name in sorted(files):
        if name == 'frozen.json':
            raise ValueError('Manifest cannot hash itself')
        path = contained(root, name)
        if not path.is_file():
            raise ValueError('Package input must be a file')
        hashes[name] = sha256(path)
    value = {'format_version': 1, 'revision': _revision(hashes), 'files': hashes,
             'benchmark_admitted': False}
    # Exclusive creation prevents replacing an existing freeze record.
    with manifest.open('x') as handle:
        json.dump(value, handle, indent=2)
        handle.write('\n')
    return value


def verify_package(root: Path, expected_revision: str) -> dict:
    root = root.resolve()
    manifest = contained(root, 'frozen.json')
    value = json.loads(manifest.read_text())
    if (not isinstance(value, dict) or value.get('format_version') != 1
            or not isinstance(value.get('files'), dict)):
        raise ValueError('Invalid package manifest')
    hashes = value['files']
    if not REQUIRED.issubset(hashes) or 'frozen.json' in hashes:
        raise ValueError('Invalid package inputs')
    revision = _revision(hashes)
    if revision != expected_revision or value.get('revision') != revision:
        raise ValueError('Package revision mismatch; previous evidence is stale')
    for name, digest in hashes.items():
        path = contained(root, name)
        if not path.is_file() or sha256(path) != digest:
            raise ValueError('Package changed; previous evidence is stale')
    return value
