import json
from pathlib import Path


_FORBIDDEN_PUBLIC_NAMES = {
    'ground_truth.json', 'injection.diff', 'repair.diff', 'reference.patch',
    'hidden_tests', 'hidden_truth', 'private_causal_labels',
}
_FORBIDDEN_PUBLIC_KEYS = {
    'cwe', 'cwe_id', 'cwe_ids', 'ground_truth', 'injection', 'repair',
    'reference', 'hidden', 'role', 'agent', 'target_line', 'causal',
    'private', 'internal_path', 'source_hash',
}


def _public_json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def _assert_public(value: object) -> None:
    serialized = _public_json(value).lower()
    if any(token.lower() in serialized for token in _FORBIDDEN_PUBLIC_NAMES):
        raise ValueError('public export contains private benchmark material')
    if isinstance(value, dict):
        keys = {str(key).lower() for key in value}
        if keys & _FORBIDDEN_PUBLIC_KEYS:
            raise ValueError('public export contains private benchmark fields')
        for item in value.values():
            _assert_public(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _assert_public(item)


def write_ground_truth(case_dir: Path, value: dict):
    if not isinstance(value, dict):
        raise TypeError('ground truth must be an object')
    path = case_dir / 'ground_truth.json'
    if path.exists():
        raise FileExistsError('ground truth already exists')
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n')
    return path


def export_public(case_dir: Path, output: Path, task: dict, build: dict, rtl_root: Path):
    """Write the public task without private labels or source paths."""
    if not isinstance(task, dict) or not isinstance(build, dict):
        raise TypeError('public task and build must be objects')
    _assert_public(task)
    _assert_public(build)
    if output.exists():
        raise FileExistsError('public export already exists')
    output.mkdir(parents=True)
    (output / 'rtl').mkdir()
    (output / 'task.json').write_text(json.dumps(task, indent=2) + '\n')
    (output / 'build.json').write_text(json.dumps(build, indent=2) + '\n')
    (output / 'submission.schema.json').write_text(json.dumps({
        'type': 'object',
        'required': ['is_vulnerable', 'cwe_ids', 'locations', 'reason'],
    }, indent=2) + '\n')
    for path in rtl_root.rglob('*'):
        if path.is_file() and path.suffix in {'.v', '.sv', '.vh'}:
            rel = path.relative_to(rtl_root)
            destination = output / 'rtl' / rel
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(path.read_bytes())
    return output
