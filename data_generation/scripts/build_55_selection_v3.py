#!/usr/bin/env python3
"""Build the V3.5 historical-success-guided 55-IP selection.

For the six original corpora, prefer IPs that produced contracts or candidates in
the V3.4 rounds (wb_ram/simple_spi/i2c/wb_cdc, aes/uart/mmu, sha3/tlul/debug,
cdc_fifo/timer/dmi, xiangshan cache/CLINT/TLB, VexRiscv configs).  For the five
new corpora, reuse the security-ranked V2 selection.  This is a deliberate
benchmark-construction selection, not a claim that the other corpus IPs are
unusable.
"""
from __future__ import annotations

import argparse
from pathlib import Path

import yaml

HISTORICAL = {
    'fusesoc': [
        'wb_ram_1.1-r1--wb_ram--0a115d4aa31010ee',
        'simple_spi_1.6.1--simple_spi--490a37491665faf0',
        'i2c_1.15--i2c_master_top--7a20f581cbfad1de',
        'wb_intercon_1.4.1--wb_cdc--31b2593f1102924d',
        'wb_sdram_ctrl_0-r4--wb_sdram_ctrl--688a7843bedb244e',
    ],
    'opencores': [
        'aes_core--aes_cipher_top--9272f736ee7bedc0',
        'tiny_aes--aes_128--d524d5510048695b',
        'uart16550--uart_top--76930661abc61154',
        'i2c--i2c_master_top--05cbdecfc5e665d9',
        'mmu180--mmu180--073be3df50663487',
    ],
    'opentitan': [
        'kmac--sha3--ece17dd2b106d6cd',
        'soc_dbg_ctrl--soc_dbg_ctrl_decode--602e6661c934d765',
        'tlul--tlul_adapter_reg--28e9344c7d951159',
        'tlul--tlul_adapter_reg_racl--00806e586d06a3e6',
        'usbdev--usb_fs_nb_pe--d5117f548fd4d56c',
    ],
    'pulp': [
        'common_cells--cdc_fifo_gray_clearable--db38632dadb58f31',
        'register_interface--prim_subreg_shadow--6db4713cf435537d',
        'timer_unit--timer_unit--2c54cdc07f607ea5',
        'riscv-dbg--dmi_jtag--a8735da127b5ca32',
        'common_cells--cdc_2phase_clearable--d2108afaabf988f6',
    ],
    'vexriscv': [
        'vexriscv_RvcDecompressor--Decompressor--3859e0cbfe9014c9',
        'vexriscv_GenSecure--VexRiscv--9fb708a66bcf0ded',
        'vexriscv_GenSmallest--VexRiscv--e686090365a36286',
        'vexriscv_GenFull--VexRiscv--fea0db2674873e05',
        'vexriscv_GenCustomCsr--VexRiscv--569fdf5775f69d68',
    ],
    'xiangshan': [
        'xiangshan_MinimalConfig_LoadQueueRAR--LoadQueueRAR--c86701197b549bc6',
        'xiangshan_CLINT_axi4--StandAloneCLINT--97e0bb98cbe45538',
        'xiangshan_MinimalConfig_TLB--TLB--378b77fe3af0a99c',
        'xiangshan_MinimalConfig_BranchUnit--BranchUnit--fb0d49555ace7448',
        'xiangshan_MinimalConfig_InstrUncache--InstrUncache--763104c99fef68d9',
    ],
}
NEW_CORPORA = ('caliptra', 'cheriot', 'cv32e40s', 'cva6', 'Ibex')


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--security-selection', type=Path,
                        default=Path('configs/pilot_sources_55_v2.yaml'))
    parser.add_argument('--output', type=Path,
                        default=Path('configs/pilot_sources_55_v3.yaml'))
    parser.add_argument('--corpus-root', type=Path,
                        default=Path('/root/Project/2.RTLBenchmark/SecRTL-Bench/data/rtl_ip_corpus'))
    args = parser.parse_args()
    security = yaml.safe_load(args.security_selection.read_text())
    by_source = {}
    for item in security['samples']:
        by_source.setdefault(item['source'], []).append(item['sample_id'])
    samples = []
    for source, ids in HISTORICAL.items():
        for sid in ids:
            samples.append({'source': source, 'sample_id': sid,
                            'focus': f'V3.5 historical-success-guided run ({source})'})
    for source in NEW_CORPORA:
        ids = by_source.get(source, [])
        if len(ids) < 5:
            raise SystemExit(f'{source}: V2 selection has only {len(ids)} samples')
        for sid in ids[:5]:
            samples.append({'source': source, 'sample_id': sid,
                            'focus': f'V3.5 security-ranked run ({source})'})
    if len(samples) != 55:
        raise SystemExit(f'expected 55 samples, got {len(samples)}')
    document = {
        'version': 1, 'status': 'selected', 'corpus_root': str(args.corpus_root),
        'samples_per_source': 5, 'min_multi_file_samples': 1,
        'max_single_file_samples': 55,
        'stages': ['intake_and_tool_check', 'a1_a2', 'a3_when_contract_supported',
                   'cvr_when_baseline_calibrated'],
        'samples': samples,
    }
    args.output.write_text(yaml.safe_dump(document, sort_keys=False, allow_unicode=True))
    print(f'wrote {args.output}: {len(samples)} samples')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
