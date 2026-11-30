"""Read local .env as data without executing shell code or overwriting exports."""
from __future__ import annotations

import os
from pathlib import Path
import re
import shlex

from .common import ROOT


def load_environment(path=None, environ=None):
    environ = os.environ if environ is None else environ
    if path is None:
        path = environ.get('RTLBENCH_EVAL_ENV_FILE') or ROOT / 'eval/.env'
    path = Path(path).expanduser()
    if not path.is_absolute():
        path = ROOT / path
    if not path.is_file():
        return
    settings = {}
    for number, raw in enumerate(path.read_text(encoding='utf-8-sig').splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        if line.startswith('export '):
            line = line[7:].lstrip()
        name, separator, value = line.partition('=')
        name = name.strip()
        if not separator or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', name):
            raise ValueError(f'Invalid .env assignment at line {number}')
        try:
            parts = shlex.split(value.strip(), comments=True, posix=True)
        except ValueError:
            raise ValueError(f'Invalid .env quoting at line {number}') from None
        if len(parts) > 1:
            raise ValueError(f'Quote .env values containing spaces at line {number}')
        settings[name] = parts[0] if parts else ''
    for name, value in settings.items():
        environ.setdefault(name, value)
