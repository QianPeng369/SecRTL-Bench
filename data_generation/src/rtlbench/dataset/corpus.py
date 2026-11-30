"""Read-only multi-source corpus ingress with verified resource recovery."""
from pathlib import Path, PurePosixPath
import hashlib
import json
import re
import shutil

from rtlbench.utils.build import normalize_build

SOURCES = ('fusesoc', 'opencores', 'opentitan', 'pulp', 'vexriscv', 'xiangshan',
           'caliptra', 'cheriot', 'cv32e40s', 'cva6', 'Ibex')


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


class Corpus:
    """Read either the packaged SecRTL-Bench layout or the audited source layout.

    Packaged layout:  <root>/<source>/index.jsonl + <root>/<source>/<sample_id>/
    Audited layout:   <root>/<source>/normalized_clean/index.jsonl plus a
                      parallel <root>/<source>/normalized/ audit tree.
    """
    def __init__(self, root: Path, source: str = 'opencores'):
        self.root = root.resolve()
        self.source = self._source(source)

    @property
    def clean(self) -> Path:
        return self._layout(self.source)[0]

    @staticmethod
    def _source(source: str) -> str:
        if source not in SOURCES:
            raise ValueError('Unsupported corpus source')
        return source

    def _layout(self, source: str) -> tuple[Path, Path | None, str]:
        base = self.root / source
        if (base / 'normalized_clean' / 'index.jsonl').is_file():
            return base / 'normalized_clean', base / 'normalized', 'audit'
        if (base / 'index.jsonl').is_file():
            return base, None, 'packaged'
        raise ValueError(f'Corpus source layout not found: {source}')

    def read_manifest(self, source: str, reference: str) -> dict:
        clean, _, _ = self._layout(self._source(source))
        return json.loads(contained(clean, reference).read_text())

    def list(self, source: str | None = None) -> list[dict]:
        source = self._source(source or self.source)
        clean, _, layout = self._layout(source)
        rows, seen = [], set()
        for line in contained(clean, 'index.jsonl').read_text().splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            sid = row['sample_id']
            if not re.fullmatch(r'[A-Za-z0-9_.-]+', sid) or sid in {'.', '..'} or sid in seen:
                raise ValueError('Invalid or duplicate sample identity')
            expected = (f'samples/{sid}/manifest.json' if layout == 'audit'
                        else f'{sid}/manifest.json')
            if row['manifest'] != expected:
                raise ValueError('Noncanonical manifest path')
            seen.add(sid)
            manifest = json.loads(contained(clean, row['manifest']).read_text())
            if manifest['sample_id'] != sid or manifest['top_module'] != row['top_module']:
                raise ValueError('Index identity mismatch')
            rows.append(dict(row, source=source))
        return rows

    def materialize(self, sample_id: str, destination: Path, *, source: str | None = None) -> dict:
        source = self._source(source or self.source)
        clean, audit, layout = self._layout(source)
        row = next((r for r in self.list(source) if r['sample_id'] == sample_id), None)
        if row is None:
            raise KeyError(sample_id)
        destination = destination.resolve()
        if destination.is_relative_to(self.root) or self.root.is_relative_to(destination):
            raise ValueError('Workspace and Corpus must be separate')
        if destination.exists():
            raise FileExistsError(destination)
        sample = contained(clean, row['manifest']).parent
        manifest = json.loads((sample / 'manifest.json').read_text())
        full = None
        if audit is not None:
            audit_sample = contained(audit, f'samples/{sample_id}')
            full = json.loads(contained(audit_sample, 'manifest.json').read_text())
            if full['sample_id'] != sample_id or full['identity']['top_module'] != manifest['top_module']:
                raise ValueError('Audit identity mismatch')
            for key, value in manifest['build'].items():
                if full['build'].get(key) != value:
                    raise ValueError(f'Build metadata mismatch: {key}')
        build = normalize_build(manifest['build'])
        names = build['compile_files'] + build.get('header_files', []) + build.get('resources', [])
        names += [p.relative_to(sample).as_posix() for p in (sample / 'rtl').rglob('*') if p.is_file()]
        copies, inputs, recovered = {}, {}, []
        for name in dict.fromkeys(names):
            src = contained(sample, name)
            if full is not None:
                original = contained(audit_sample, name)
                if not src.is_file():
                    src = original
                    recovered.append(name)
                digest = sha256(src)
                if digest != sha256(original):
                    raise ValueError(f'Clean and audit bytes differ: {name}')
                expected = full.get('integrity', {}).get('payload_hashes', {}).get(name)
                if expected and digest != expected:
                    raise ValueError(f'Payload integrity mismatch: {name}')
            else:
                if not src.is_file():
                    raise FileNotFoundError(f'Corpus input missing: {source}/{sample_id}/{name}')
                digest = sha256(src)
            copies[name] = src
            inputs[str(src)] = digest
        copies['manifest.json'] = sample / 'manifest.json'
        if full is not None:
            for name in ('manifest.json', 'source_map.json'):
                path = contained(audit_sample, name)
                if path.is_file():
                    copies['provenance/' + name] = path
        for path in copies.values():
            inputs[str(path)] = sha256(path)
        destination.mkdir(parents=True)
        for name, src in copies.items():
            dst = contained(destination, name)
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
            if sha256(dst) != inputs[str(src)]:
                raise RuntimeError('Copy integrity mismatch')
        if any(sha256(Path(path)) != digest for path, digest in inputs.items()):
            raise RuntimeError('Input changed during materialization')
        result = {
            'source': source, 'ip_id': f'{source}/{sample_id}',
            'sample_id': sample_id, 'top_module': manifest['top_module'], 'build': build,
            'function': manifest['function'],
            'provenance': (full['provenance'] if full is not None else
                           {'manifest': row['manifest'], 'scope': 'packaged_clean_corpus'}),
            'identity': (full['identity'] if full is not None else
                         {'sample_id': sample_id, 'top_module': manifest['top_module']}),
            'historical_validation': (full.get('validation', {}) if full is not None else {}),
            'source_hashes': inputs, 'payload_hashes': {name: sha256(destination / name) for name in copies},
            'resources_recovered': recovered, 'source_unchanged': True,
            'source_protection_scope': 'copied input files before/after SHA256, not entire corpus',
        }
        (destination / 'ip.json').write_text(json.dumps(result, indent=2) + '\n')
        return result
