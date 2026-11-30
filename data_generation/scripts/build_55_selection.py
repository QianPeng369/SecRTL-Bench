#!/usr/bin/env python3
"""Build the V3.5 55-IP selection (5 per corpus, multi-file preferred).

The corpus layout is ``<root>/<corpus>/normalized_clean/{index.jsonl,samples/}``.
Selection is deterministic: within each corpus, prefer 2-12 compile files, then
2-30, then single-file, taking the smallest of each tier so the test remains
bounded.  The generated YAML is consumed by ``pilot prepare --selection``.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import yaml

CORPORA = ('fusesoc', 'opencores', 'opentitan', 'pulp', 'vexriscv',
           'xiangshan', 'caliptra', 'cheriot', 'cv32e40s', 'cva6', 'Ibex')

# Security-relevant naming signals.  The first V3.5 selection ranked only by
# file count and produced several trivial IPs with no design-grounded contract;
# this scoring prioritizes IPs with a plausible security mechanism while still
# requiring a compilable, bounded multi-file configuration.
SECURITY_TOKENS = {
    'aes': 6, 'sha': 6, 'cipher': 6, 'crypto': 6, 'hmac': 6, 'rsa': 5, 'ecc': 5,
    'key': 5, 'secret': 5, 'trng': 5, 'entropy': 5, 'otp': 5, 'csrng': 5, 'kmac': 5,
    'access': 5, 'auth': 5, 'permission': 5, 'privilege': 5, 'lock': 4, 'racl': 6,
    'debug': 5, 'jtag': 5, 'dmi': 5, 'shadow': 5, 'alert': 5, 'security': 6,
    'fifo': 4, 'cdc': 5, 'async': 4, 'buffer': 4, 'sram': 5, 'ram': 4, 'cache': 5,
    'tlb': 5, 'mmu': 5, 'icache': 4, 'dcache': 4,
    'tlul': 5, 'axi': 4, 'ahb': 4, 'apb': 4, 'wishbone': 4, 'wb_': 4, 'bus': 3,
    'xbar': 4, 'interconnect': 4,
    'parity': 4, 'ecc_': 4, 'crc': 4, 'checksum': 4, 'valid': 2, 'ready': 2,
    'handshake': 4, 'overflow': 4, 'underflow': 4,
    'clock': 2, 'reset': 2, 'clear': 2, 'watchdog': 5, 'timer': 4, 'counter': 4,
    'div': 3, 'mult': 3,
}

TRIVIAL_TOKENS = {'mux', 'decoder', 'encoder', 'arbiter', 'prioarbiter', 'cc561',
                  'lfsr', 'counter'}


def security_score(row: dict) -> int:
    text = f"{row.get('sample_id', '')} {row.get('top_module', '')}".lower()
    score = sum(weight for token, weight in SECURITY_TOKENS.items() if token in text)
    if any(token in text for token in TRIVIAL_TOKENS):
        score -= 2
    return max(score, 0)


def rows_for(corpus_root: Path, corpus: str) -> list[dict]:
    base = corpus_root / corpus
    root = base / 'normalized_clean' if (base / 'normalized_clean' / 'index.jsonl').is_file() else base
    rows = []
    for line in (root / 'index.jsonl').read_text().splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        manifest = json.loads((root / row['manifest']).read_text())
        files = manifest.get('build', {}).get('compile_files', [])
        rows.append({
            'source': corpus,
            'sample_id': row['sample_id'],
            'top_module': row['top_module'],
            'compile_file_count': len(files),
            'multi_file': len(files) > 1,
            'security_score': security_score({
                'sample_id': row['sample_id'], 'top_module': row['top_module']}),
        })
    return rows


def _bounded_tier(row: dict) -> int:
    count = row['compile_file_count']
    if 2 <= count <= 20:
        return 0
    if 21 <= count <= 40:
        return 1
    if count > 40:
        return 2
    return 3


def pick(rows: list[dict], count: int = 5) -> list[dict]:
    ordered = sorted(rows, key=lambda item: (
        -item['security_score'], _bounded_tier(item),
        item['compile_file_count'], item['sample_id']))
    chosen = ordered[:count]
    # If a corpus has no security-scored samples, fill deterministically.
    if len(chosen) < count:
        chosen += [row for row in ordered if row not in chosen][:count - len(chosen)]
    return chosen


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--corpus-root', type=Path,
                        default=Path('/root/Project/2.RTLBenchmark/SecRTL-Bench/data/rtl_ip_corpus'))
    parser.add_argument('--output', type=Path, default=Path('configs/pilot_sources_55.yaml'))
    args = parser.parse_args()
    selected = []
    for corpus in CORPORA:
        rows = rows_for(args.corpus_root, corpus)
        chosen = pick(rows)
        if len(chosen) < 5:
            raise SystemExit(f'{corpus}: only {len(chosen)} samples available')
        selected.extend(chosen)
        multi = sum(item['multi_file'] for item in chosen)
        print(f'{corpus:12s} {len(rows):4d} available, selected {len(chosen)} '
              f'({multi} multi-file): {[(item["top_module"], item["compile_file_count"],
                                          item["security_score"]) for item in chosen]}')
    document = {
        'version': 1,
        'status': 'selected',
        'corpus_root': str(args.corpus_root),
        'samples_per_source': 5,
        'min_multi_file_samples': 44,
        'max_single_file_samples': 11,
        'stages': ['intake_and_tool_check', 'a1_a2', 'a3_when_contract_supported',
                   'cvr_when_baseline_calibrated'],
        'samples': [{
            'source': item['source'],
            'sample_id': item['sample_id'],
            'focus': f"V3.5 55-IP impact-aware run ({item['compile_file_count']} compile files)",
        } for item in selected],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(yaml.safe_dump(document, sort_keys=False, allow_unicode=True))
    multi = sum(item['multi_file'] for item in selected)
    print(f'wrote {args.output}: {len(selected)} samples, {multi} multi-file, '
          f'{len(selected) - multi} single-file')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
