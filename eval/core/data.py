"""Read verified V capsules and construct explicit, level-dependent context."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from eval.support.cwe_retrieval import CWEIndex
from eval.support.files import contained
from eval.support.benchmark import portable_build, validate_sample
from .common import LEVELS, digest, read_json
from .requirements import get_requirement


@dataclass
class Sample:
    path: Path
    manifest: dict
    build: dict
    contract: dict
    assets: dict
    truth: dict
    sources: list

    @classmethod
    def load(cls, path):
        path = Path(path).resolve()
        manifest = validate_sample(path)
        build = read_json(path / 'build.json')
        truth = read_json(path / 'ground_truth.json')
        if truth['detection']['label'] not in {'candidate_positive', 'known_positive'}:
            raise ValueError('This protocol requires a positive V instance')
        sources = []
        for name in dict.fromkeys(build['compile_files'] + build.get('header_files', [])
                                  + build.get('resources', [])):
            content = contained(path, name).read_text(encoding='utf-8')
            sources.append({'file': name, 'content': content})
        return cls(path, manifest, build, read_json(path / 'contract.json'),
                   read_json(path / 'assets.json'), truth, sources)

    @property
    def identity(self):
        return digest({'sample_id': self.manifest['sample_id'],
                       'contract_id': self.manifest['contract_id']})[:16]

    @property
    def binding(self):
        return digest({'manifest': self.manifest, 'build': self.build,
                       'contract': self.contract, 'assets': self.assets, 'truth': self.truth})

    def context(self, level, catalog=None):
        if not any(level in levels for levels in LEVELS.values()):
            raise ValueError('Invalid task level: ' + str(level))
        requested_level = level
        # Detection and the first end-to-end stage share exactly the same inputs.
        level = {'D0': 'E0', 'D1': 'E1'}.get(level, level)
        public = {'build': portable_build(self.build), 'sources': self.sources,
                  'normal_function_specification': self.assets['function']}
        # F uses general functionality; Q is a separately generated abstraction.
        if level in {'L1', 'L2', 'R0'}:
            public['security_requirement'] = get_requirement(self.contract)
        if level in {'L2', 'R0'}:
            if catalog is None:
                raise ValueError('CWE catalog required for this level')
            public['known_cwe'] = catalog.definition(self.contract['cwe_id'])
        if level == 'R0':
            public['known_locations'] = [{k: span[k] for k in (
                'file', 'start_line', 'end_line')}
                for span in self.truth['localization']['causal_spans']]
        if level == 'E1':
            if catalog is None:
                raise ValueError(f'CWE catalog required for {requested_level}')
            # D1/E1 always use the full catalog regardless of legacy BM25 settings.
            public['cwe_knowledge'] = catalog.all_definitions()
        return public


class Catalog:
    def __init__(self, path, top_k=20, *, mode='full'):
        if mode not in {'full', 'bm25'}:
            raise ValueError('knowledge.mode must be full or bm25')
        self.path = Path(path)
        self.mode = mode
        # Full-catalog inputs do not construct or invoke a BM25 index.
        entries = read_json(self.path)['weakness']
        self.entries = {entry['cwe_id']: entry for entry in entries}
        if len(self.entries) != len(entries):
            raise ValueError('Duplicate CWE')
        self.index = None
        self.top_k = top_k

    @classmethod
    def from_config(cls, settings):
        # Accept legacy settings; D1/E1 still request all_definitions explicitly.
        return cls(settings['path'], settings.get('top_k', 20),
                   mode=settings.get('mode', 'bm25'))

    @staticmethod
    def clean(entry):
        return {key: entry.get(key, '') for key in ('cwe_id', 'name', 'description')}

    def definition(self, cwe_id):
        if cwe_id not in self.entries:
            raise ValueError('CWE absent from configured catalog: ' + cwe_id)
        return self.clean(self.entries[cwe_id])

    def all_definitions(self):
        entries = sorted(self.entries.values(), key=lambda entry: int(entry['cwe_id'].split('-')[1]))
        return {'method': 'full_catalog', 'entry_count': len(entries),
                'entries': [self.clean(entry) for entry in entries]}

    def retrieve(self, public):
        import json
        if self.index is None:
            self.index = CWEIndex(self.path)
        query = public['build']['top_module'] + '\n' + json.dumps({
            'function': public.get('normal_function_specification'),
            'security_requirement': public.get('security_requirement'),
        }, ensure_ascii=False)
        # Query uses only model-visible information, never target CWE or spans.
        query += '\n' + '\n'.join(s['content'] for s in public['sources'])[:12000]
        entries = self.index.retrieve(query, self.top_k)
        return {'method': 'bm25', 'query': query, 'top_k': self.top_k,
                'candidates': [self.clean(entry) for entry in entries]}


def discover(dataset):
    root = Path(dataset).resolve()
    samples = sorted({p.parent for pattern in ('*/*/manifest.json', 'benchmarks/*/*/manifest.json')
                      for p in root.glob(pattern)})
    if not samples:
        raise ValueError('No delivered samples found under ' + str(root))
    return samples
