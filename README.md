# SecRTL-Bench

SecRTL-Bench is a benchmark for evaluating security awareness and security-relevant
reasoning on real IP-level RTL designs. It is built around reproducible C/V/R packages:
a clean baseline (**C**), a contract-violating variant (**V**), and an independently
repaired variant (**R**), each backed by a frozen checker/testbench and replayable
evidence.

**Paper:** [SecRTL-Bench: Benchmarking LLMs on IP-Level RTL Vulnerability Detection, Localization, and Repair](https://arxiv.org/abs/2611.35437)  
**Authors:** Qian Peng, Zhenwei Guo, Sibo Ma, and Li Kuang  
**Publication:** arXiv preprint arXiv:2611.35437 (2026)

See [Citation](#citation) for the BibTeX entry.

## Overview

SecRTL-Bench consists of two components:

1. **Evaluation System** (`eval/`) — the harness for evaluating models on the
   released benchmark samples, with direct model calls and offline grading of
   external answers. It is independent of the data-generation Python package.
2. **Data Generation System** (`data_generation/`) — the contract-guided
   multi-agent pipeline that constructs C/V/R packages from real RTL IP.

The repository includes the Hardware CWE catalog. The benchmark dataset and the
RTL IP corpus used by the generator are distributed separately via Google Drive;
see [Benchmark data](#benchmark-data) for download and extraction instructions.
After data preparation, these resources use the following layout:

```text
data/rtl_ip_corpus/                 # packaged RTL IP corpus
hardware_design_cwe/
  cwe_1194_v4.20.json               # Hardware CWE catalog
data/SecRTL-Bench_Data/             # released benchmark packages
```

## Repository Layout

The data directories shown below are populated by extracting the downloaded
archives.

```text
SecRTL-Bench/
├── README.md
├── requirements.txt                # evaluation, generation, and test dependencies
├── data/
│   ├── rtl_ip_corpus/              # packaged RTL IP corpus
│   └── SecRTL-Bench_Data/          # benchmark packages
├── hardware_design_cwe/
│   └── cwe_1194_v4.20.json
├── data_generation/                # multi-agent C/V/R construction pipeline
│   ├── configs/                    # production and smoke configurations
│   ├── src/rtlbench/               # Python package
│   ├── scripts/                    # operational helpers
│   ├── tests/
│   └── README.md
└── eval/                            # standalone evaluation harness
    ├── core/                        # configuration, inputs, execution and recovery
    ├── tasks/                       # detection, localization, repair, end-to-end
    ├── evaluation/                  # scoring and aggregation
    ├── support/                     # evaluation-only model and EDA utilities
    ├── configs/                     # sanitized configuration templates
    ├── examples/                    # external submission JSON templates
    ├── tests/
    └── README.md
```

## Quick Start

### Prerequisites

- Python **3.11+**, Linux/POSIX, and Bash.
- Repair/end-to-end grading: `iverilog` + `vvp` and/or Verilator **5+**, as
  required by the selected sample. Verilator also requires `g++` and `make`.
- Data generation additionally requires `yosys` with the `slang` plugin
  (`read_slang` support).

Detection/localization grading and input previews do not execute EDA tools.

### Python environment

```bash
git clone <repository-url>
cd SecRTL-Bench

python3 -m venv .venv
. .venv/bin/activate
python -m pip install -U pip
python -m pip install -r requirements.txt

# Optional: install this only to construct new benchmark data.
python -m pip install -e ./data_generation
```

Evaluation alone needs only `python -m pip install -r eval/requirements.txt`;
it does not import or require the generator package. EDA executables are found
on `PATH` by default. Set `RTLBENCH_EDA_BIN`, `evaluation.tools`, or `--tools` to
select a fixed evaluation installation. Data generation uses `paths.tools`.

Run generation commands from `data_generation/`. Its shipped configurations
use repository-relative corpus/CWE paths; set `paths.tools` for your own EDA
installation before running. Evaluation paths resolve from the repository root.

### Benchmark data

The benchmark dataset and RTL IP corpus are hosted on Google Drive.

| Archive | Download | Extraction directory |
| --- | --- | --- |
| `SecRTL-Bench_Data.zip` | [Google Drive](https://drive.google.com/file/d/1KmP3hTVZHlFufQlfZRXe5HYb6Acvi9kj/view?usp=sharing) | `data/SecRTL-Bench_Data/` |
| `rtl_ip_corpus.zip` | [Google Drive](https://drive.google.com/file/d/18AQa3vSHNnbeb8sMntlJ68JMJoBLl50F/view?usp=sharing) | `data/rtl_ip_corpus/` |

Download both archives and save them in `data/`. From the repository root, extract
them into their respective subdirectories (requires `unzip`):

```bash
mkdir -p data/SecRTL-Bench_Data data/rtl_ip_corpus
unzip data/SecRTL-Bench_Data.zip -d data/SecRTL-Bench_Data
unzip data/rtl_ip_corpus.zip -d data/rtl_ip_corpus
```

The archives contain the contents of each dataset directory, without a wrapping
`SecRTL-Bench_Data/` or `rtl_ip_corpus/` folder. If extracting with a graphical
archive manager, select the corresponding extraction directory from the table
above. The resulting layout should be:

```text
data/
├── SecRTL-Bench_Data/
│   └── <baseline_id>/
│       └── samples_01/
└── rtl_ip_corpus/
    └── <source>/
        ├── index.jsonl
        └── <sample_id>/
```

### API keys

For data generation, provide an OpenAI-compatible endpoint/key through the
process environment. `data_generation/.env.example` is a template, not an
automatically loaded file:

```bash
export RTLBENCH_API_KEY="your_api_key"
# Edit data_generation/configs/full_corpus.yaml for llm.base_url / llm.model.
```

For direct evaluation, copy `eval/configs/default.example.yaml` to
`eval/configs/local.yaml`, set your endpoint/model, and export the same API-key
variable. `eval/.env.example` is an optional local template. External-answer
grading requires no model configuration or API key.

## Evaluation

The [evaluation guide](eval/README.md) documents installation, model configuration,
batch runs, recovery and outputs. The [task protocol](eval/DOWNSTREAM_EVALUATION_PROTOCOL.md)
defines allowed inputs and answer formats; [external submissions](eval/EXTERNAL_SUBMISSIONS.md)
explains how to grade answers from other methods.

### Standard Evaluation

From the repository root, first inspect the available samples and public input:

```bash
bash eval/list_samples.sh
bash eval/run_end_to_end.sh --level E1 --limit 1 --dry-run \
  --output eval/outputs/preview
```

For direct model evaluation, configure `eval/configs/local.yaml` and credentials:

```bash
export RTLBENCH_API_KEY="your_api_key"
bash eval/run_detection.sh --config eval/configs/local.yaml --level D0,D1 --limit 1
bash eval/run_localization.sh --config eval/configs/local.yaml --level L0,L1,L2 --limit 1
bash eval/run_repair.sh --config eval/configs/local.yaml --level R0 --limit 1
bash eval/run_end_to_end.sh --config eval/configs/local.yaml --level E0,E1 --limit 1
bash eval/run_all.sh --config eval/configs/local.yaml --limit 1
```

Remove `--limit` for a full run. Repeating the same command continues unfinished
jobs; add `--retry-failed` to retry process failures. Batch profiles use
`bash eval/run_batch.sh --config eval/configs/batch.example.yaml` after replacing
the template model/API settings.

To grade external answers without calling a model:

```bash
bash eval/evaluate.sh --submission /path/to/results.json \
  --output eval/outputs/external_method
```

For a single raw answer, also provide `--sample` and `--level`. See the external
submission guide for schemas and examples. Default data and CWE paths point at
the packaged `data/SecRTL-Bench_Data` and `hardware_design_cwe` directories.

### Evaluation Metrics

Reports separate detection/CWE ranking, line-level localization, frozen-package
repair acceptance and end-to-end outcomes. `summary.json.groups` contains each
task/level's results, macro averages and failure counts. The task protocol defines
the denominator rules and label limitations. Verification concerns each package's
declared finite scope.

### Security Hints

| Level | Public information beyond RTL, portable build settings and normal function F |
| --- | --- |
| D0 | None |
| D1 | Full hardware CWE catalog |
| L0 | Told a security issue exists |
| L1 | L0 + abstract security requirement Q |
| L2 | L1 + correct CWE definition |
| R0 | Q, correct CWE definition and labeled locations |
| E0 | The model's own previous-stage answers |
| E1 | E0 + full hardware CWE catalog throughout |

Detection/end-to-end tasks receive no oracle Q, CWE or location hints. Frozen
verification sources and reference patches remain with the grader. Released
samples already contain Q; `prepare_requirements.sh` is an optional preparation
step for new datasets and changes their manifest bindings.

## Data Generation

The data-generation pipeline is documented in
[`data_generation/README.md`](data_generation/README.md) and
[`data_generation/docs/PIPELINE_ONBOARDING.md`](data_generation/docs/PIPELINE_ONBOARDING.md).
The normal workflow is:

### 1. Check the environment

```bash
cd data_generation
rtlbench --config configs/full_corpus.yaml doctor
```

### 2. Prepare clean baselines

```bash
rtlbench --config configs/full_corpus.yaml pilot prepare \
  --selection configs/full_corpus_sources.yaml \
  --experiment data/<timestamp>
```

### 3. Run A1–A6 and deliver results

```bash
rtlbench --config configs/full_corpus.yaml agents run \
  --experiment data/<timestamp> --jobs 8
```

If the run is interrupted, resume it without rerunning completed cases:

```bash
rtlbench --config configs/full_corpus.yaml agents resume \
  --experiment data/<timestamp> --jobs 8
```

For long runs:

```bash
python scripts/supervise_experiment.py \
  --config configs/full_corpus.yaml \
  --experiment data/<timestamp> \
  --jobs 8 --timeout 120 --sleep 60 --max-restarts 0
```

The pipeline supports both the packaged corpus layout in `data/rtl_ip_corpus/`
and the original audited corpus layout with `normalized_clean/` and a parallel
`normalized/` tree. Failed branches are routed through A6 arbitration; the
controller, not the model, retains final authority over retry and delivery.

For a bounded one-sample smoke run before the full corpus (from
`data_generation/`):

```bash
rtlbench --config configs/smoke.yaml pilot prepare \
  --selection configs/smoke_selection.yaml \
  --experiment data/smoke
rtlbench --config configs/smoke.yaml agents run \
  --experiment data/smoke --jobs 1
```

This validates the toolchain and artifact layout; use `full_corpus.yaml` for a
real run.

## Benchmark Data

After [downloading and extracting the dataset](#benchmark-data), the benchmark
packages live under:

```text
data/SecRTL-Bench_Data/<baseline_id>/
  samples_01/
  samples_02/
  ...
```

Each sample directory has the following structure:

```text
samples_XX/
├── assets.json                 # Assets and security-relevant signals
├── baseline_ref.json           # Reference to the clean baseline
├── build.json                  # Build configuration
├── case.json                   # Case identity and source metadata
├── contract.json               # Contract and CWE binding
├── ground_truth.json           # Detection/localization/repair/causality labels
├── manifest.json               # Package manifest and C/V/R hashes
├── evidence/
│   ├── construction.json       # A4 construction evidence
│   ├── controller.json         # Controller/arbitration evidence
│   └── repair.json             # A5 repair evidence
├── patches/
│   ├── injection.diff          # C -> V
│   └── repair.diff             # V -> C/R
├── rtl/                        # RTL files for the V variant
└── verification/
    ├── checker.sv              # Security checker
    ├── testbench.sv            # Frozen testbench
    ├── functional_tests_*.sv   # Functional checks
    ├── contract.json           # Contract snapshot
    ├── spec.json               # Verification specification
    ├── test_plan.json          # Test plan
    ├── frozen.json             # Frozen package revision/hash
    └── rtlbench_reporter.sv    # Reporter used during replay
```

`rtl/` contains the **V** variant. `patches/injection.diff` describes the C -> V
change, and `patches/repair.diff` restores the repaired implementation.
`manifest.json` records the C/V/R hashes and binds the verification package.

Not every package is necessarily benchmark-admitted. Check
`ground_truth.json` (`status` and `benchmark_admitted`) before treating a
candidate as an admitted benchmark sample.

## API Configuration

Data generation reads credentials from the environment:

```bash
export RTLBENCH_API_KEY="your_api_key"
```

The model and endpoint are configured in `data_generation/configs/full_corpus.yaml`
(`llm.model`, `llm.base_url`). Do not commit `.env` files or API keys.

Evaluation uses `eval/configs/local.yaml` (`llm.model`, `llm.base_url`,
`llm.api_key_env`) and may read `eval/.env`. `RTLBENCH_MODEL` and
`RTLBENCH_BASE_URL` override YAML for a single run; CLI arguments take precedence.
Only blank/placeholder credential templates are shipped. Generated results,
local profiles and environment files are ignored by Git.

## Reproduction Checklist

For evaluation, install the evaluation requirements, configure any needed tools
and model, list samples, preview one input with `--dry-run`, then run the selected
levels. Save the configuration and complete output directory with your results.
Run `python -m pytest eval/tests -q` to check the harness (requires `pytest>=8`).

Use this order when reproducing a data-generation run:

1. Install the EDA tools and confirm `iverilog`, `verilator`, `yosys`, and the
   Yosys `slang` plugin are available.
2. Create the Python environment and install the root requirements plus the
   editable `data_generation` package.
3. Set `RTLBENCH_API_KEY` and update `llm.base_url` / `llm.model` in
   `data_generation/configs/full_corpus.yaml`.
4. Run `rtlbench --config configs/full_corpus.yaml doctor` from
   `data_generation/` and resolve any missing tools or credentials.
5. Run the one-sample smoke configuration to validate the artifact layout.
6. Prepare the full selection, then launch `agents run` (or the supervisor).
7. Verify the generated `benchmarks/<baseline_id>/samples_*/` packages and
   inspect `manifest.json` / `ground_truth.json` before treating them as
   benchmark-admitted samples.

## Known Limitations

- Evaluation currently covers positive V instances; detection results do not
  establish a false-positive rate.
- Localization uses labeled injection spans, which are not independent proof of
  all possible semantic root causes.
- `data/SecRTL-Bench_Data/` currently contains candidate packages. The
  authoritative admission state is recorded in each `ground_truth.json`.
- Generated data and the RTL corpus are external artifacts; check their own
  licenses and redistribution terms before publishing derived datasets.

## Citation

If you use SecRTL-Bench in your research, please cite:

```bibtex
@misc{peng2026secrtlbenchbenchmarkingllmsiplevel,
      title={SecRTL-Bench: Benchmarking LLMs on IP-Level RTL Vulnerability Detection, Localization, and Repair},
      author={Qian Peng and Zhenwei Guo and Sibo Ma and Li Kuang},
      year={2026},
      eprint={2611.35437},
      archivePrefix={arXiv},
      primaryClass={cs.CR},
      url={https://arxiv.org/abs/2611.35437},
}
```

## License

The original SecRTL-Bench evaluation and data-generation code, scripts, and
documentation are licensed under the [MIT License](LICENSE).

Original benchmark annotations, labels, contracts, and evaluation metadata
created by the SecRTL-Bench authors are licensed under
[Creative Commons Attribution 4.0 International (CC BY 4.0)](https://creativecommons.org/licenses/by/4.0/).
When sharing or adapting this material, credit the SecRTL-Bench authors, link to
the license, and indicate any changes. The paper citation above provides the
recommended attribution.

Third-party materials are excluded from these project-level license grants:

- **RTL corpus and derived RTL:** Files in [data/rtl_ip_corpus/](data/rtl_ip_corpus/)
  retain their upstream licenses and copyright notices. Those terms also apply
  to the corresponding RTL and derivative patches in
  [data/SecRTL-Bench_Data/](data/SecRTL-Bench_Data/). The corpus includes files
  carrying Apache-2.0, Solderpad Hardware License, MIT, GPL/LGPL, and
  CERN-OHL-W-2.0 notices; this is not an exhaustive per-file license inventory.
  Consult each file's notices and the license for its upstream source revision,
  preserve required attribution, and comply with any applicable redistribution
  and source-disclosure obligations. A missing header does not imply an MIT or
  CC BY 4.0 license.
- **Hardware CWE catalog:** [hardware_design_cwe/](hardware_design_cwe/) contains
  material derived from MITRE's Common Weakness Enumeration (CWE), subject to the
  [CWE Terms of Use](https://cwe.mitre.org/about/termsofuse.html).
- **External dependencies and EDA tools:** These remain subject to their own
  licenses.
