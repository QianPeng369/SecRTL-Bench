"""Evaluation-only configuration; credentials are not stored in run manifests."""
from __future__ import annotations

from copy import deepcopy
from pathlib import Path
import os
import math
import yaml

from .common import ROOT
from .environment import load_environment


def load_config(path=None, *, defaults_path=None, overrides=None, environment_overrides=True):
    """Layer defaults and explicit overrides, optionally applying model/URL env values.

    Batch runs disable model/URL environment overrides to isolate each profile;
    environment credentials are still loaded for both entry points.
    """
    load_environment()
    default_path = ROOT / 'eval/configs/default.yaml'
    if not default_path.is_file():
        default_path = ROOT / 'eval/configs/default.example.yaml'
    default = yaml.safe_load(default_path.read_text())
    config = deepcopy(default)
    supplied_layers = [yaml.safe_load(Path(p).read_text())
                       for p in (defaults_path, path) if p]
    if overrides is not None:
        supplied_layers.append(overrides)
    for supplied in supplied_layers:
        if not isinstance(supplied, dict):
            raise ValueError('Configuration must be a mapping')
        for key, value in supplied.items():
            if isinstance(value, dict) and isinstance(config.get(key), dict):
                config[key].update(value)
            else:
                config[key] = value
    if environment_overrides:
        for variable, key in [('RTLBENCH_MODEL', 'model'), ('RTLBENCH_BASE_URL', 'base_url')]:
            if os.environ.get(variable):
                config['llm'][key] = os.environ[variable]
    for key in ('dataset', 'output_root'):
        config[key] = str(resolve_path(config[key]))
    config['knowledge']['path'] = str(resolve_path(config['knowledge']['path']))
    tools = config['evaluation'].get('tools') or os.environ.get('RTLBENCH_EDA_BIN')
    config['evaluation']['tools'] = str(resolve_path(tools)) if tools else None
    if config['llm'].get('api_key_file'):
        config['llm']['api_key_file'] = str(resolve_path(config['llm']['api_key_file']))
    for section, key in [('evaluation', 'max_context_chars'),
                         ('evaluation', 'timeout_seconds')]:
        if type(config[section][key]) is not int or config[section][key] < 1:
            raise ValueError(f'{section}.{key} must be a positive integer')
    if config['knowledge']['mode'] not in {'full', 'bm25'}:
        raise ValueError('knowledge.mode must be full or bm25')
    if config['knowledge']['mode'] == 'bm25':
        config['knowledge'].setdefault('top_k', 20)
        if type(config['knowledge']['top_k']) is not int or config['knowledge']['top_k'] < 1:
            raise ValueError('knowledge.top_k must be a positive integer')
    else:
        config['knowledge'].pop('top_k', None)
    validate_endpoint(config['llm']['base_url'])
    validate_retries(config['llm'])
    return config


def validate_retries(llm):
    attempts = llm['max_transport_attempts']
    if type(attempts) is not int or attempts < 1:
        raise ValueError('llm.max_transport_attempts must be a positive integer')
    for key in ('timeout_seconds', 'request_deadline_seconds', 'backoff_seconds',
                'concurrency_backoff_seconds', 'max_backoff_seconds'):
        value = llm[key]
        if type(value) not in (int, float) or not math.isfinite(value) or value < 0 or (
                key in {'timeout_seconds', 'request_deadline_seconds'} and value == 0):
            raise ValueError('Invalid llm.' + key)


def validate_endpoint(base_url):
    from urllib.parse import urlsplit
    endpoint = urlsplit(base_url)
    if endpoint.scheme not in {'http', 'https'} or not endpoint.netloc or endpoint.username or endpoint.password or endpoint.query or endpoint.fragment:
        raise ValueError('base_url must be an HTTP(S) URL without embedded credentials/query')


def resolve_path(path):
    path = Path(path).expanduser()
    return path.resolve() if path.is_absolute() else (ROOT / path).resolve()


def public_config(config):
    # Allowlist: never serialize api_key, API-key file contents, or auth headers.
    result = {
        'dataset': config['dataset'], 'output_root': config['output_root'],
        'llm': {k: config['llm'].get(k) for k in (
            'model', 'base_url', 'stream', 'timeout_seconds', 'request_deadline_seconds',
            'max_transport_attempts', 'backoff_seconds', 'concurrency_backoff_seconds',
            'max_backoff_seconds', 'temperature', 'top_p', 'max_tokens',
            'max_completion_tokens', 'seed', 'reasoning_effort', 'thinking_budget')},
        'knowledge': dict(config['knowledge']), 'evaluation': dict(config['evaluation']),
    }
    return result
