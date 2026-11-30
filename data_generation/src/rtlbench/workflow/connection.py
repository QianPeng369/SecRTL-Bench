"""A bounded real provider connectivity check without RTL or private answers."""
from copy import deepcopy
from pathlib import Path
import time

from rtlbench.llm import complete_json
from rtlbench.workflow.pilot import save_json


def check_connection(config: dict, output: Path, *, client=complete_json) -> dict:
    if output.exists():
        raise FileExistsError('Connection check already exists; preserve it and choose a new output')
    effective = deepcopy(config)
    options = effective.setdefault('llm', {})
    options['max_transport_attempts'] = min(2, max(1, int(options.get('max_transport_attempts', 2))))
    options['timeout_seconds'] = min(30, float(options.get('timeout_seconds', 30)))
    record = {'status': 'running', 'model': options.get('model'), 'transport_attempts': 0}
    save_json(output, record)

    def reserve():
        if record['transport_attempts'] >= options['max_transport_attempts']:
            raise RuntimeError('connection_budget_exhausted')
        record['transport_attempts'] += 1
        save_json(output, record)

    started = time.monotonic()
    try:
        response = client(effective, [
            {'role': 'system', 'content': 'This is a connectivity check. Return only the JSON object {"ok":true}.'},
            {'role': 'user', 'content': 'Confirm JSON response availability.'},
        ], consume_attempt=reserve)
        if response['output'].get('ok') is not True:
            raise ValueError('invalid_connection_response')
        record['status'] = 'passed'
        record['retry_events'] = response.get('events', [])
        usage = response.get('usage')
        if isinstance(usage, dict):
            record['usage'] = {name: value for name, value in usage.items()
                               if name in {'prompt_tokens', 'completion_tokens', 'total_tokens',
                                           'input_tokens', 'output_tokens'}
                               and type(value) is int and value >= 0}
    except (RuntimeError, ValueError, OSError) as error:
        # The package client provides fixed sanitized reasons, not provider bodies.
        record.update(status='failed', failure_reason=(str(error) if type(error).__module__.startswith('rtlbench')
                                                       else type(error).__name__))
    record['duration_seconds'] = round(time.monotonic() - started, 3)
    save_json(output, record)
    return record
