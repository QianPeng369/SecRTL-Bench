# SecRTL-Bench Data Generation

Contract-guided multi-agent RTL security benchmark data-generation pipeline.

This directory is the open-source data-generation component of SecRTL-Bench. It
builds C/V/R (clean / vulnerable / repaired) RTL benchmark samples from the
packaged RTL IP corpus:

1. prepare clean baselines from the corpus;
2. discover source-grounded CWE contracts with A1/A2;
3. build and calibrate a frozen checker/testbench with A3;
4. construct a vulnerable RTL variant with A4;
5. construct an independent repair with A5;
6. export and replay an inspectable benchmark package.

The runtime data (`data/`), exported artifacts (`exports/`), virtual environment,
and credentials are intentionally not part of this source tree.

## Requirements

- Python **3.11+** (tested with 3.12)
- `pydantic>=2,<3`
- `PyYAML>=6`
- `pytest>=8` (test extra)
- External EDA tools:
  - `iverilog` / `vvp`
  - `verilator`
  - `yosys`
  - Yosys `slang` plugin (`read_slang`)
  - `g++` / `make`

Install:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -U pip
python -m pip install -e '.[test]'
```

`requirements.txt`:

```text
# Runtime dependencies
pydantic>=2,<3
PyYAML>=6

# Test dependencies
pytest>=8

# Build backend required by pyproject.toml / `pip install -e .`
setuptools>=68
wheel
```

## Corpus and CWE catalog

This checkout expects the dataset resources outside the code tree:

```text
../data/rtl_ip_corpus/
  <source>/
    index.jsonl
    <sample_id>/
      manifest.json
      rtl/...
      filelist.f

../hardware_design_cwe/cwe_1194_v4.20.json
```

The loader also accepts the original audited corpus layout, where each source
has `normalized_clean/index.jsonl` and a parallel `normalized/` audit tree.

The default configuration in `configs/full_corpus.yaml` points at:

```text
../data/rtl_ip_corpus
../hardware_design_cwe/cwe_1194_v4.20.json
```

Run commands from `data_generation/` so these relative paths resolve correctly.
Set `paths.tools` to your EDA installation; update the corpus/CWE paths and selection
`corpus_root` only when using different input data. `configs/full_corpus_sources.yaml` contains the full-corpus
sample selection (675 samples) and lists only sources present in the released
SecRTL-Bench corpus; samples from Ibex and cheriot that are absent from this
release are intentionally omitted.

## Configuration

The main configuration is `configs/full_corpus.yaml`. It controls:

- corpus and CWE paths
- EDA tools directory
- model and OpenAI-compatible endpoint
- retry budgets
- A3 calibration, functional mutation and structural coverage
- `max_contracts_per_ip`

| File | Purpose |
|---|---|
| `configs/full_corpus.yaml` | Production configuration for the full released corpus |
| `configs/full_corpus_sources.yaml` | 675-sample selection used by the full run |
| `configs/smoke.yaml` | Optional one-sample integration check |
| `configs/smoke_selection.yaml` | Sample used by the smoke check |

Credentials are read from `RTLBENCH_API_KEY`; an API-key file can be configured
with `api_key_file` but should never be committed. See `.env.example`. Set
`llm.base_url` and `llm.model` for your OpenAI-compatible provider; the reference
run used the provider model id `gpt-6.1-sol`. Some hosted endpoints may reject
security-construction prompts, so use an endpoint authorized for defensive
security research.

## Run

```bash
# check tools and credentials
rtlbench --config configs/full_corpus.yaml doctor

# prepare clean baselines and experiment layout
rtlbench --config configs/full_corpus.yaml pilot prepare \
  --selection configs/full_corpus_sources.yaml \
  --experiment data/<timestamp>

# run A1-A6 (A6 handles failures) with delivery/replay
rtlbench --config configs/full_corpus.yaml agents run \
  --experiment data/<timestamp> --jobs 8

# resume an interrupted experiment without rerunning completed cases
rtlbench --config configs/full_corpus.yaml agents resume \
  --experiment data/<timestamp> --jobs 8

# inspect
rtlbench --config configs/full_corpus.yaml agents status \
  --experiment data/<timestamp>
```

For long runs, use the supervisor:

```bash
python scripts/supervise_experiment.py \
  --config configs/full_corpus.yaml \
  --experiment data/<timestamp> \
  --jobs 8 --timeout 120 --sleep 60 --max-restarts 0
```

### Optional bounded smoke run

Before preparing the full corpus, the packaged one-sample smoke configuration can
verify the toolchain, model endpoint, and artifact layout quickly:

```bash
rtlbench --config configs/smoke.yaml pilot prepare \
  --selection configs/smoke_selection.yaml \
  --experiment data/smoke
rtlbench --config configs/smoke.yaml agents run \
  --experiment data/smoke --jobs 1
```

This is a bounded integration check, not a capability measurement; use
`configs/full_corpus.yaml` for real runs.

## Output layout

```text
data/<timestamp>/
  run.json
  index.csv
  baselines/<baseline_id>/
  runs/<baseline_id>/
    analysis/
    samples_*/
  benchmarks/<baseline_id>/
  logs/
```

`benchmarks/<baseline_id>/samples_*` is the inspectable benchmark package. Its
`rtl/` tree is the vulnerable V variant; `patches/repair.diff` restores the
clean/repaired implementation. `manifest.json` records C/V/R hashes and the
frozen verification package.

## Tests

```bash
python -m pytest -q
```

The tests use fake model clients for most paths. Tests that exercise real EDA
tools use the local `oss-cad-suite` path recorded in their `TOOLS` constants;
update those paths (or omit the EDA-dependent tests) if your toolchain lives
elsewhere. `tests/test_real_simulation.py` is the smallest real-EDA smoke test.

## Source map

- `src/rtlbench/cli.py` — CLI entry point
- `src/rtlbench/workflow/intake.py` — selection and baseline preparation
- `src/rtlbench/workflow/multi_agent.py` — A1-A6 orchestration
- `src/rtlbench/agents/` — role prompts and model-output schemas
- `src/rtlbench/verification/` — checker/testbench, EDA calibration, C/V/R
- `src/rtlbench/export/` — benchmark export and replay/grade
- `tests/` — pytest suite
- `scripts/` — operational helpers (not imported by the package)
- `docs/PIPELINE_ONBOARDING.md` — detailed developer/onboarding guide

## License and data

The RTL corpus, CWE catalog, EDA binaries, and generated benchmark data are
external artifacts and may have their own licenses. Do not commit runtime data,
credentials, or generated exports to this source directory.
