#!/usr/bin/env python3
"""Safely reset generated experiment data while preserving credentials.

Only direct children of ``SecRTL-Bench/data_generation/data`` are removed.
Symlinks are unlinked, never followed. Source code and corpus data outside the
guarded root are never touched.
"""
from __future__ import annotations

import argparse
import os
import shutil
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
DATA_ROOT = (PROJECT / 'data').resolve()
PRESERVE = {'.credentials', '.model.lock'}


def _guard(root: Path) -> None:
    if root != DATA_ROOT or root.name != 'data' or PROJECT not in root.parents:
        raise SystemExit(f'Refusing to clean unexpected directory: {root}')
    if not root.is_dir():
        raise SystemExit(f'Data directory does not exist: {root}')


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--dry-run', action='store_true')
    args = parser.parse_args()
    _guard(DATA_ROOT)
    removed = []
    for child in sorted(DATA_ROOT.iterdir(), key=lambda item: item.name):
        if child.name in PRESERVE:
            continue
        if child.is_symlink():
            removed.append((child.name, 'symlink'))
            if not args.dry_run:
                child.unlink()
        elif child.is_dir():
            removed.append((child.name, 'directory'))
            if not args.dry_run:
                shutil.rmtree(child)
        else:
            removed.append((child.name, 'file'))
            if not args.dry_run:
                child.unlink()
    for name, kind in removed:
        print(f'{kind}: {name}')
    print(f'{"would remove" if args.dry_run else "removed"} {len(removed)} entries')
    print('remaining:', sorted(path.name for path in DATA_ROOT.iterdir()))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
