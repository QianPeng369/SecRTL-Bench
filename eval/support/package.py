"""Check the content and revision of a frozen verification package."""
import hashlib
import json
from pathlib import Path
from eval.support.files import contained, sha256

REQUIRED = {'contract.json', 'spec.json', 'test_plan.json'}


def _revision(files):
    encoded = json.dumps(files, sort_keys=True, separators=(',', ':')).encode()
    return hashlib.sha256(encoded).hexdigest()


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
