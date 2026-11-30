#!/usr/bin/env python3
"""Build the non-vexriscv 50-IP selection from the validated V3.5 55-IP set.

The user explicitly excluded the vexriscv corpus for this round.  All other
selection metadata is preserved so the 50-IP run is a strict subset.
"""
from __future__ import annotations

import argparse
from pathlib import Path

import yaml


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', type=Path,
                        default=Path('configs/pilot_sources_55_v3.yaml'))
    parser.add_argument('--output', type=Path,
                        default=Path('configs/pilot_sources_50.yaml'))
    args = parser.parse_args()
    document = yaml.safe_load(args.source.read_text())
    samples = [item for item in document.get('samples', [])
               if item.get('source') != 'vexriscv']
    if len(samples) != 50:
        raise SystemExit(f'expected 50 non-vexriscv samples, got {len(samples)}')
    document['samples'] = samples
    document['max_single_file_samples'] = 50
    args.output.write_text(yaml.safe_dump(document, sort_keys=False, allow_unicode=True))
    print(f'wrote {args.output}: {len(samples)} samples')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
