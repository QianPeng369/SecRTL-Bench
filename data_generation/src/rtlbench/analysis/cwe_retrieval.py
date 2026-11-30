"""Fixed local CWE catalog with explainable BM25 retrieval."""
import json
import math
import re
from collections import Counter
from pathlib import Path


def _tokens(text):
    return re.findall(r'[a-z0-9]+', text.lower())


def _flatten(value):
    if isinstance(value, dict):
        return ' '.join(_flatten(v) for v in value.values())
    if isinstance(value, list):
        return ' '.join(_flatten(v) for v in value)
    return str(value) if value is not None else ''


class CWEIndex:
    def __init__(self, path: Path):
        self.path = path
        self.data = json.loads(path.read_text())
        self.entries = self.data['weakness']
        if len({x['cwe_id'] for x in self.entries}) != len(self.entries):
            raise ValueError('Duplicate CWE')
        fields = ['name', 'description', 'extended_description', 'potential mitigations', 'demonstrative examples']
        self.docs = [Counter(_tokens(' '.join(_flatten(entry.get(field, '')) for field in fields)))
                     for entry in self.entries]
        self.df = Counter(term for doc in self.docs for term in doc)
        self.n = len(self.docs)
        self.lengths = [sum(doc.values()) for doc in self.docs]
        self.average_length = sum(self.lengths) / max(self.n, 1)

    def retrieve(self, query, top_k=20):
        if type(top_k) is not int or top_k < 1:
            raise ValueError('top_k must be a positive integer')
        query_terms = set(_tokens(query))
        scored = []
        k1, b = 1.2, 0.75
        for i, doc in enumerate(self.docs):
            contributions = {}
            for term in sorted(query_terms & doc.keys()):
                idf = math.log(1 + (self.n - self.df[term] + 0.5) / (self.df[term] + 0.5))
                tf = doc[term]
                norm = k1 * (1 - b + b * self.lengths[i] / max(self.average_length, 1))
                contributions[term] = idf * tf * (k1 + 1) / (tf + norm)
            scored.append((sum(contributions.values()), self.entries[i], contributions))
        return [dict(entry, retrieval_score=round(score, 6), retrieval_method='bm25',
                     matched_terms={term: round(value, 6) for term, value in contributions.items()})
                for score, entry, contributions in sorted(scored, key=lambda item: (-item[0], item[1]['cwe_id']))[:top_k]]
