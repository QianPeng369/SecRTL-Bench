"""Timestamped experiment layout, metadata and the attempt index.

One directory in ``data/`` represents one experiment.  The directory name is a
Beijing-time timestamp and never changes; resume writes back into the same
directory.  Every artifact inside it uses paths relative to that directory so a
whole experiment can be moved without rewriting references.
"""
from __future__ import annotations

import csv
import hashlib
import json
import re
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from rtlbench.config import ROOT

BEIJING = ZoneInfo('Asia/Shanghai')
INDEX_FIELDS = (
    'source', 'ip', 'configuration', 'contract_id', 'cwe_id', 'status',
    'failure_stage', 'failure_reason', 'trajectory_path', 'benchmark_path',
    'replay_status', 'review_status', 'baseline_id', 'sample_id',
)
_EXPERIMENT_RE = re.compile(r'^\d{8}_\d{6}$')


def now() -> datetime:
    return datetime.now(BEIJING)


def timestamp(value: datetime | None = None) -> str:
    return (value or now()).strftime('%Y%m%d_%H%M%S')


def isoformat(value: datetime | None = None) -> str:
    return (value or now()).isoformat(timespec='seconds')


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_json(value) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()
    return hashlib.sha256(encoded).hexdigest()


def code_identity() -> dict:
    """Hash the active Python sources, not the whole repository or data."""
    files = {p.relative_to(ROOT / 'src').as_posix(): sha256_file(p)
             for p in sorted((ROOT / 'src').rglob('*.py'))}
    version = (ROOT / 'src/rtlbench/__init__.py')
    try:
        text = version.read_text()
        match = re.search(r"__version__\s*=\s*'([^']+)'", text)
        package_version = match.group(1) if match else None
    except OSError:
        package_version = None
    return {'source_sha256': sha256_json(files), 'files': files,
            'version': package_version}


def sanitize_config(value):
    """Recursively redact credentials; paths and model settings stay auditable."""
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            lowered = key.lower()
            if lowered in {'api_key', 'apikey', 'token', 'password', 'secret'}:
                result[key] = '<redacted>'
            elif lowered == 'api_key_file':
                result[key] = '<credential-file>'
            else:
                result[key] = sanitize_config(item)
        return result
    if isinstance(value, list):
        return [sanitize_config(item) for item in value]
    return value


def safe_name(value: str) -> str:
    cleaned = re.sub(r'[^A-Za-z0-9_.-]+', '_', str(value)).strip('._-')
    if not cleaned or cleaned in {'.', '..'}:
        raise ValueError('Cannot build a safe artifact name')
    return cleaned


def baseline_id(source: str, sample_id: str, top_module: str) -> str:
    digest = hashlib.sha256(str(sample_id).encode()).hexdigest()[:8]
    return safe_name(f'{source}_{top_module}__{digest}')


def contract_id(contract: dict) -> str:
    return 'ctr_' + sha256_json(contract)[:12]


def sample_id(baseline: str, contract: str) -> str:
    return 'smp_' + hashlib.sha256(f'{baseline}:{contract}'.encode()).hexdigest()[:12]


def branch_name(number: int, cwe_id: str | None, contract: str) -> str:
    label = safe_name(cwe_id or 'no-cwe')
    base = f'samples_{number:02d}_{label}'
    return base


def write_json(path: Path, value) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + '.tmp')
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n')
    temporary.replace(path)


def read_json(path: Path):
    return json.loads(Path(path).read_text())


def _is_experiment_dir(path: Path) -> bool:
    return path.is_dir() and (path / 'run.json').is_file() and (path / 'baselines').is_dir()


def find_experiment_root(path: Path) -> Path | None:
    """Walk up from a case/sample path to the containing experiment."""
    path = Path(path).resolve()
    for candidate in [path, *path.parents]:
        if _is_experiment_dir(candidate):
            return candidate
    return None


class Experiment:
    def __init__(self, root: Path):
        self.root = Path(root).resolve()
        self.run_path = self.root / 'run.json'
        self.index_path = self.root / 'index.csv'

    def load(self) -> dict:
        return read_json(self.run_path)

    def save(self, run: dict) -> None:
        write_json(self.run_path, run)

    def log(self, message: str) -> None:
        path = self.root / 'logs/pipeline.log'
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('a') as handle:
            handle.write(f'[{isoformat()}] {message}\n')

    @classmethod
    def create(cls, root: Path, config: dict, selection: list[dict], *,
               parent_experiment: str | None = None) -> 'Experiment':
        root = Path(root).resolve()
        if root.exists() and any(root.iterdir()):
            raise FileExistsError('Experiment directory is not empty')
        root.mkdir(parents=True, exist_ok=True)
        for name in ('baselines', 'runs', 'benchmarks', 'logs/failed',
                     'logs/tools', 'logs/replays'):
            (root / name).mkdir(parents=True, exist_ok=True)
        experiment = cls(root)
        identity = code_identity()
        run = {
            'experiment_id': root.name,
            'status': 'running',
            'stage': 'preparing',
            'started_at': isoformat(),
            'resumed_at': [],
            'ended_at': None,
            'code': identity,
            'config': sanitize_config(config),
            'model': (config.get('llm') or {}).get('model'),
            'selection': selection,
            'parent_experiment': parent_experiment,
            'request_signature': sha256_json({'config': sanitize_config(config),
                                              'selection': selection,
                                              'code': identity['source_sha256']}),
            'samples': [],
            'branches': [],
            'counts': {},
            'benchmark_admitted': False,
        }
        experiment.save(run)
        experiment.write_index([])
        experiment.log(f'experiment created: {root.name}')
        return experiment

    @classmethod
    def open(cls, root) -> 'Experiment':
        if isinstance(root, cls):
            return root
        root = Path(root).resolve()
        if not _is_experiment_dir(root):
            raise FileNotFoundError('Not an experiment directory (run pilot prepare first)')
        return cls(root)

    @classmethod
    def open_or_create(cls, root: Path, config: dict, selection: list[dict],
                       *, resume: bool = False, parent_experiment: str | None = None):
        root = Path(root).resolve()
        if _is_experiment_dir(root):
            if not resume:
                raise FileExistsError('Experiment exists; use --resume or a new timestamp')
            experiment = cls(root)
            run = experiment.load()
            signature = sha256_json({'config': sanitize_config(config),
                                     'selection': selection,
                                     'code': code_identity()['source_sha256']})
            if run.get('request_signature') != signature:
                raise ValueError('Code, configuration or selection changed; create a new experiment')
            run.setdefault('resumed_at', []).append(isoformat())
            experiment.save(run)
            experiment.log('experiment resumed')
            return experiment, True
        return cls.create(root, config, selection,
                          parent_experiment=parent_experiment), False

    def verify_resume(self, config: dict, selection: list[dict]) -> None:
        run = self.load()
        signature = sha256_json({'config': sanitize_config(config),
                                 'selection': selection,
                                 'code': code_identity()['source_sha256']})
        if run.get('request_signature') != signature:
            raise ValueError('Code, configuration or selection changed; create a new experiment')

    def finish(self, status: str = 'completed', stage: str | None = None) -> dict:
        run = self.load()
        run['status'] = status
        if stage:
            run['stage'] = stage
        run['ended_at'] = isoformat()
        self.save(run)
        self.log(f'experiment finished: {status}')
        return run

    def write_index(self, rows: list[dict]) -> None:
        self.index_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.index_path.with_name(self.index_path.name + '.tmp')
        with temporary.open('w', newline='') as handle:
            writer = csv.DictWriter(handle, fieldnames=INDEX_FIELDS, extrasaction='ignore',
                                    lineterminator='\n')
            writer.writeheader()
            for row in rows:
                writer.writerow({name: row.get(name, '') for name in INDEX_FIELDS})
        temporary.replace(self.index_path)

    def read_index(self) -> list[dict]:
        if not self.index_path.is_file():
            return []
        with self.index_path.open(newline='') as handle:
            return list(csv.DictReader(handle))

    def upsert_index(self, row: dict) -> None:
        """One row per (baseline, contract, sample); all attempts are retained."""
        rows = self.read_index()
        key = (row.get('baseline_id', ''), row.get('contract_id', ''), row.get('sample_id', ''))
        replaced = False
        for number, current in enumerate(rows):
            current_key = (current.get('baseline_id', ''), current.get('contract_id', ''),
                           current.get('sample_id', ''))
            if current_key == key:
                rows[number] = {**current, **row}
                replaced = True
                break
        if not replaced:
            rows.append(dict(row))
        rows.sort(key=lambda item: (item.get('baseline_id', ''), item.get('cwe_id', ''),
                                    item.get('sample_id', '')))
        self.write_index(rows)

    def remove_index(self, *, baseline_id: str, contract_id: str = '',
                     sample_id: str | None = None) -> None:
        rows = [row for row in self.read_index()
                if not (row.get('baseline_id') == baseline_id
                        and row.get('contract_id', '') == contract_id
                        and (sample_id is None or row.get('sample_id') == sample_id))]
        self.write_index(rows)

    def relative(self, path: Path) -> str:
        return Path(path).resolve().relative_to(self.root).as_posix()


def default_experiment_root(base: Path, value: datetime | None = None) -> Path:
    """Return base/YYYYMMDD_HHMMSS, adding a numeric suffix only on collision."""
    base = Path(base).resolve()
    base.mkdir(parents=True, exist_ok=True)
    candidate = base / timestamp(value)
    if not candidate.exists():
        return candidate
    for suffix in range(1, 1000):
        candidate = base / f'{timestamp(value)}_{suffix:02d}'
        if not candidate.exists():
            return candidate
    raise RuntimeError('Unable to allocate a unique experiment directory')
