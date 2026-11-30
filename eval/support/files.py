"""Portable, contained file access and streaming artifact hashes."""
from pathlib import Path, PurePosixPath
import hashlib


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def contained(root: Path, name: str) -> Path:
    relative = PurePosixPath(name)
    if not name or relative.is_absolute() or '..' in relative.parts or '\\' in name:
        raise ValueError('Unsafe source path')
    path = root / name
    if not path.resolve().is_relative_to(root.resolve()):
        raise ValueError('Source path escapes package')
    if any(p.is_symlink() for p in [path, *path.parents] if p.is_relative_to(root)):
        raise ValueError('Symlinks are not portable inputs')
    return path
