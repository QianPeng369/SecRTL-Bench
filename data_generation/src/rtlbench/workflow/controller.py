import hashlib
import json
from pathlib import Path
from .retry import Budget


STAGES = {
    name: name for name in (
        'A1', 'A2', 'A3', 'calibration', 'A4', 'C', 'V', 'A5', 'R',
        'A6', 'A6_refine', 'A6_transport', 'ground_truth', 'export',
    )
}
TERMINAL = {'passed', 'failed', 'skipped'}


def _canonical_hash(value):
    return hashlib.sha256(json.dumps(
        value, sort_keys=True, separators=(',', ':'), ensure_ascii=False,
    ).encode()).hexdigest()


def _atomic_write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + '.tmp')
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')
    temporary.replace(path)


class Controller:
    def __init__(self,case_dir:Path,max_attempts=5,max_total=50):
        self.case_dir=case_dir; self.case_dir.mkdir(parents=True,exist_ok=True)
        self.state_path=case_dir/'state.json'; self.budget=Budget(case_dir/'budget.json',max_attempts,max_total)

    def _arbiter_path(self, signature):
        if (not isinstance(signature, str) or len(signature) != 64
                or any(char not in '0123456789abcdef' for char in signature)):
            raise ValueError('Invalid Arbiter request signature')
        return self.case_dir / 'arbiter' / 'requests' / f'{signature}.json'

    def arbiter_record(self, signature):
        path = self._arbiter_path(signature)
        if not path.exists():
            return None
        value = json.loads(path.read_text())
        if (not isinstance(value, dict) or value.get('request_signature') != signature
                or not isinstance(value.get('request'), dict)
                or _canonical_hash(value['request']) != signature
                or value.get('benchmark_admitted') is not False):
            raise ValueError('Invalid persisted Arbiter record')
        return value

    def save_arbiter_record(self, signature, record):
        if not isinstance(record, dict):
            raise TypeError('Arbiter record must be an object')
        if (record.get('request_signature') != signature
                or not isinstance(record.get('request'), dict)
                or _canonical_hash(record['request']) != signature):
            raise ValueError('Arbiter request signature mismatch')
        if record.get('benchmark_admitted') is not False:
            raise ValueError('Arbiter admission must remain false')
        current = self.arbiter_record(signature)
        if current is not None:
            if current.get('request') != record['request']:
                raise RuntimeError('Arbiter request cannot change')
            old_attempts = current.get('attempts', [])
            new_attempts = record.get('attempts', [])
            if not isinstance(old_attempts, list) or not isinstance(new_attempts, list):
                raise RuntimeError('Invalid Arbiter attempt history')
            if len(new_attempts) < len(old_attempts):
                raise RuntimeError('Arbiter attempts cannot be removed')
            if new_attempts[:max(0, len(old_attempts) - 1)] != old_attempts[:max(0, len(old_attempts) - 1)]:
                raise RuntimeError('Arbiter attempts cannot be rewritten')
            if old_attempts:
                previous = old_attempts[-1]
                updated = new_attempts[len(old_attempts) - 1]
                if previous.get('status') != 'requesting':
                    if updated != previous:
                        raise RuntimeError('Completed Arbiter attempt cannot change')
                elif (updated.get('attempt') != previous.get('attempt')
                      or updated.get('transport_attempts', 0)
                      < previous.get('transport_attempts', 0)):
                    raise RuntimeError('Invalid Arbiter attempt update')
        if current is not None and current.get('status') in {
            'routed', 'decided', 'skipped', 'stopped', 'failed',
        } and current != record:
            raise RuntimeError('Final Arbiter record cannot change')
        _atomic_write(self._arbiter_path(signature), record)
        return record

    def arbiter_request(self, request):
        """Persist or validate the immutable A6 request envelope."""
        if not isinstance(request, dict):
            raise TypeError('Arbiter request must be an object')
        state=self.state()
        required = ('stage', 'package_revision', 'diagnostic_sha256',
                    'history_sha256', 'max_refinements', 'max_transport_attempts')
        if any(key not in request for key in required):
            raise ValueError('Arbiter request is incomplete')
        signature = _canonical_hash(request)
        existing = self.arbiter_record(signature)
        if existing is not None:
            if existing.get('request') != request:
                raise ValueError('Arbiter request changed; previous evidence is stale')
            return existing
        if state['status'] in TERMINAL:
            raise RuntimeError('Cannot start Arbiter evaluation for a terminal case')
        value = {
            'request': request,
            'request_signature': signature,
            'status': 'queued',
            'decision': None,
            'attempts': [],
            'benchmark_admitted': False,
        }
        self.save_arbiter_record(signature, value)
        self.set_state(status='running', stage='A6')
        return value

    def arbiter_attempt(self, signature, attempt):
        """Append an immutable A6 proposal/decision attempt."""
        if not isinstance(attempt, dict):
            raise TypeError('Arbiter attempt must be an object')
        record = self.arbiter_record(signature)
        if record is None:
            raise ValueError('Arbiter request is not initialized')
        if record.get('status') in {'routed', 'decided', 'skipped', 'stopped', 'failed'}:
            raise RuntimeError('Cannot append to terminal Arbiter state')
        attempts = list(record.get('attempts', []))
        if attempts and attempts[-1].get('status') != 'requesting':
            raise RuntimeError('Previous Arbiter attempt is not resumable')
        attempts.append(dict(attempt, benchmark_admitted=False))
        record['attempts'] = attempts
        record['status'] = 'running'
        self.save_arbiter_record(signature, record)
        return record

    def update_arbiter_attempt(self, signature, index, values):
        if not isinstance(values, dict):
            raise TypeError('Arbiter attempt update must be an object')
        record = self.arbiter_record(signature)
        if record is None or record.get('status') in {
            'decided', 'skipped', 'stopped', 'failed',
        }:
            raise RuntimeError('Arbiter attempt cannot be updated')
        attempts = list(record.get('attempts', []))
        if type(index) is not int or not 0 <= index < len(attempts):
            raise IndexError('Unknown Arbiter attempt')
        attempts[index] = {**attempts[index], **values,
                           'benchmark_admitted': False}
        record['attempts'] = attempts
        if attempts[index].get('status') in {'accepted', 'failed'}:
            record['status'] = 'attempted'
        self.save_arbiter_record(signature, record)
        return record

    def finish_arbiter(self, signature, status, *, decision=None, reason=None):
        if status not in {'decided', 'skipped', 'stopped', 'failed'}:
            raise ValueError('Invalid Arbiter terminal status')
        record = self.arbiter_record(signature)
        if record is None:
            raise ValueError('Arbiter request is not initialized')
        terminal = {'decided', 'skipped', 'stopped', 'failed'}
        current = record.get('status')
        if current in terminal:
            if (status != current or decision != record.get('decision')
                    or reason != record.get('failure_reason')):
                raise RuntimeError('Terminal Arbiter state cannot change')
            if status == 'skipped':
                self.finish('skipped', stage='A6', failure_reason=reason or 'arbiter_skip')
            elif status in {'stopped', 'failed'}:
                self.finish('failed', stage='A6',
                            failure_reason=reason or f'arbiter_{status}')
            return record
        record['status'] = status
        record['decision'] = decision
        record['failure_reason'] = reason
        record['benchmark_admitted'] = False
        self.save_arbiter_record(signature, record)
        if status == 'skipped':
            self.finish('skipped', stage='A6',
                        failure_reason=reason or 'arbiter_skip')
        elif status in {'stopped', 'failed'}:
            self.finish('failed', stage='A6',
                        failure_reason=reason or f'arbiter_{status}')
        return record

    def state(self):
        if not self.state_path.exists():
            return {'status':'queued','stage':'A1','failure_reason':None}
        state=json.loads(self.state_path.read_text())
        if not isinstance(state,dict) or state.get('status') not in {'queued','running',*TERMINAL}:
            raise ValueError('Invalid case state')
        return state

    def set_state(self,**values):
        state=self.state()
        if state['status'] in TERMINAL:
            if any(state.get(key) != value for key, value in values.items()):
                raise RuntimeError('Terminal state cannot change')
            return state
        state.update(values)
        if state.get('status') not in {'queued','running',*TERMINAL}:
            raise ValueError('Invalid case status')
        if state.get('stage') not in STAGES:
            raise ValueError('Unknown stage')
        temporary = self.state_path.with_suffix('.json.tmp')
        temporary.write_text(json.dumps(state,indent=2)+'\n')
        temporary.replace(self.state_path)
        return state

    def record(self,stage,output):
        if stage not in STAGES: raise ValueError('Unknown stage')
        state=self.state()
        if state['status'] in TERMINAL: raise RuntimeError('Cannot attempt terminal case')
        self.budget.consume(stage)
        path=self.case_dir/'attempts.jsonl'
        with path.open('a') as f: f.write(json.dumps({'stage':stage,'output':output})+'\n')
        return self.set_state(status='running',stage=stage)

    def resume(self):
        state=self.state()
        if state['status'] in TERMINAL: return state
        return self.set_state(status='running')

    def finish(self,status,stage=None,failure_reason=None):
        if status not in TERMINAL: raise ValueError('Finish requires terminal status')
        state=self.state()
        if state['status'] in TERMINAL:
            if state['status'] != status:
                raise RuntimeError('Terminal state cannot change')
            if stage is not None and stage != state.get('stage'):
                raise RuntimeError('Terminal state cannot change')
            if failure_reason is not None and failure_reason != state.get('failure_reason'):
                raise RuntimeError('Terminal state cannot change')
            return state
        values={'status':status,'failure_reason':failure_reason}
        if stage is not None: values['stage']=stage
        return self.set_state(**values)

    def phase_result(self, stage):
        if stage not in {'C', 'V', 'R'}:
            raise ValueError('Unknown execution phase')
        path = self.case_dir / 'phase_results' / f'{stage}.json'
        if not path.exists():
            return None
        value = json.loads(path.read_text())
        if not isinstance(value, dict):
            raise ValueError('Invalid persisted phase result')
        return value

    def save_phase_result(self, stage, output):
        if stage not in {'C', 'V', 'R'}:
            raise ValueError('Unknown execution phase')
        if not isinstance(output, dict):
            raise TypeError('Phase result must be an object')
        path = self.case_dir / 'phase_results' / f'{stage}.json'
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix('.json.tmp')
        temporary.write_text(json.dumps(output, indent=2) + '\n')
        temporary.replace(path)
        return output

    def record_diagnostic(self, stage, diagnostic):
        if stage not in STAGES:
            raise ValueError('Unknown stage')
        if not isinstance(diagnostic, dict):
            raise TypeError('Diagnostic must be an object')
        path = self.case_dir / 'diagnostics.jsonl'
        with path.open('a') as handle:
            handle.write(json.dumps({'stage': stage, 'diagnostic': diagnostic}) + '\n')

    def begin_phase(self, stage, output=None):
        if stage not in STAGES:
            raise ValueError('Unknown stage')
        state = self.state()
        if state['status'] in TERMINAL:
            raise RuntimeError('Cannot begin a phase for a terminal case')
        if output is not None:
            self.record(stage, output)
        else:
            self.set_state(status='running', stage=stage)
        return self.state()

    def advance(self, stage, *, next_stage=None, failure_reason=None):
        if stage not in STAGES:
            raise ValueError('Unknown stage')
        state = self.state()
        if state['status'] in TERMINAL:
            raise RuntimeError('Cannot advance a terminal case')
        return self.set_state(
            status='running',
            stage=next_stage or stage,
            failure_reason=failure_reason,
        )

    def unsupported_construction(self):
        self.record('A4',{'status':'unsupported','reason':'controlled construction is not enabled'})
        return self.finish('skipped',stage='A4',failure_reason='unsupported_controlled_mutation')
