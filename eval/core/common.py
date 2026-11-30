"""Local persistence, hashing and direct API calls (no agent tools)."""
from __future__ import annotations

import hashlib
import json
import time
from uuid import uuid4
from datetime import datetime, timezone, timedelta
from pathlib import Path

from eval.support.llm import LLMError, complete_json, safe_error_code

ROOT = Path(__file__).resolve().parents[2]
LEVELS = {
    'detection': ('D0', 'D1'),
    'localization': ('L0', 'L1', 'L2'),
    'repair': ('R0',),
    'end_to_end': ('E0', 'E1'),
}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                                     allow_nan=False).encode()).hexdigest()


def read_json(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + '.tmp')
    temporary.write_text(json.dumps(value, indent=2, ensure_ascii=False,
                                   allow_nan=False) + '\n', encoding='utf-8')
    temporary.replace(path)


def now():
    return datetime.now(timezone(timedelta(hours=8))).isoformat()


class StageError(RuntimeError):
    pass


class Calls:
    """Persist each fixed stage before proceeding; retries are transport-only."""

    def __init__(self, config, directory, client=None, resume=False):
        self.config = config
        self.directory = Path(directory)
        self.client = client or complete_json
        self.records = []
        self.resume = resume
        self.current_stage = None

    def __call__(self, stage, messages, *, response_format=None):
        self.current_stage = stage
        destination = self.directory / 'stages' / stage
        write_json(destination / 'messages.json', messages)
        size = sum(len(m['content']) for m in messages)
        if size > self.config['evaluation']['max_context_chars']:
            write_json(destination / 'response.json', {
                'error': 'context_limit_exceeded', 'characters': size,
            })
            raise StageError('context_limit_exceeded')
        start = time.monotonic()
        # This is a per-job private output folder, never part of model input.
        request_id = uuid4().hex[:12]
        config = {**self.config, 'llm': {**self.config['llm'],
                  'diagnostics_request_id': request_id,
                  'response_diagnostics_dir': str(destination / 'raw' / request_id),
                  'transport_diagnostics_file': str(destination / 'transport.jsonl')}}
        if response_format is not None:
            config['llm']['response_format'] = response_format
            write_json(destination / 'response_format.json', response_format)
        try:
            result = self.client(config, messages)
        except Exception as exc:
            # Do not persist provider exception strings which may contain secrets.
            record = {'stage': stage, 'seconds': time.monotonic() - start,
                      'usage': exc.usage if isinstance(exc, LLMError) else {},
                      'usage_complete': False, 'request_id': request_id,
                      'status': 'api_error', 'error_type': type(exc).__name__,
                      'error_code': safe_error_code(exc)}
            if isinstance(exc, LLMError):
                record.update(transport_attempts=exc.attempts, transport_events=exc.events,
                              retryable=exc.retryable, usage_complete=exc.usage_complete)
            self.record(record)
            write_json(destination / 'response.json', record)
            raise StageError('api_error:' + record['error_code']) from None
        record = {'stage': stage, 'seconds': time.monotonic() - start,
                  'usage': result.get('usage') or {}, 'status': 'completed',
                  'usage_complete': result.get('usage_complete', bool(result.get('usage'))),
                  'request_id': request_id,
                  'transport_attempts': result.get('attempts'),
                  'transport_events': result.get('events', [])}
        self.record(record)
        write_json(destination / 'response.json', {**record, 'output': result.get('output')})
        if not isinstance(result.get('output'), dict):
            raise StageError('invalid_output:expected_json_object')
        return result['output']

    def record(self, record):
        self.records.append(record)
        self.directory.mkdir(parents=True, exist_ok=True)
        with (self.directory / 'llm_cost.jsonl').open('a', encoding='utf-8') as stream:
            stream.write(json.dumps(record, ensure_ascii=False) + '\n')

    def cost(self):
        journal = self.directory / 'llm_cost.jsonl'
        records = [json.loads(line) for line in journal.read_text().splitlines()] if journal.exists() else self.records
        usage = {}
        for record in records:
            for key, value in record['usage'].items():
                if isinstance(value, (int, float)) and not isinstance(value, bool):
                    usage[key] = usage.get(key, 0) + value
        return {'llm_seconds': sum(r['seconds'] for r in records),
                'usage': usage, 'usage_complete': bool(records) and all(
                    r.get('usage_complete', bool(r['usage'])) for r in records)}
