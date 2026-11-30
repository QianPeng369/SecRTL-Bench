# SecRTL-Bench Evaluation

Evaluate detection, localization, repair, and a fixed detection → localization →
repair workflow. Submit answers from an external method, or let the harness call
an OpenAI-compatible model endpoint. The evaluator runs independently of
`data_generation/`; installing the generator is unnecessary.

- [Task protocol](DOWNSTREAM_EVALUATION_PROTOCOL.md): allowed inputs, answer formats,
  and metrics.
- [External submissions](EXTERNAL_SUBMISSIONS.md): single/batch JSON and offline grading.

Run the following commands from the **SecRTL-Bench repository root**. Bash
launchers also work from other directories; relative arguments are always
resolved against the repository root.

## Installation

Use Python 3.11+ on Linux or another POSIX environment with Bash and `fcntl`.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r eval/requirements.txt
```

Repair and end-to-end grading also require Icarus Verilog (`iverilog`, `vvp`)
and/or Verilator **5+**, according to the sample's backend. Verilator additionally
requires `g++` and `make`. Four-state packages require Icarus. Put executables on
`PATH`, or set `RTLBENCH_EDA_BIN` to their directory. `evaluation.tools` in YAML
or `--tools` can select an explicit installation. Detection/localization grading
and `--dry-run` do not execute EDA tools.

The launchers use `.venv/bin/python` by default. Set `RTLBENCH_PYTHON` to use
another interpreter.

## Start with an existing answer

Offline grading needs no model or API key:

```bash
bash eval/list_samples.sh
bash eval/evaluate.sh --submission /path/to/answer.json \
  --sample YOUR_SAMPLE_ID --level R0 --output eval/outputs/external_method
```

Replace the placeholders and use a real answer for that sample. The files under
[`examples/`](examples/) illustrate the format. A batch JSON can declare each
sample and level itself:

```bash
bash eval/evaluate.sh --submission /path/to/results.json \
  --output eval/outputs/external_batch
```

See [external submissions](EXTERNAL_SUBMISSIONS.md) for complete examples.

## Model configuration

Defaults come from [`configs/default.example.yaml`](configs/default.example.yaml).
An optional local `configs/default.yaml` takes precedence when present:

```yaml
dataset: data/SecRTL-Bench_Data
output_root: eval/outputs
llm:
  model: YOUR_MODEL_NAME
  base_url: https://api.example.com/v1
  api_key_env: RTLBENCH_API_KEY
knowledge:
  path: hardware_design_cwe/cwe_1194_v4.20.json
  mode: full
evaluation:
  tools: null
  timeout_seconds: 240
  max_context_chars: 2000000
```

Create a local override from [`configs/default.example.yaml`](configs/default.example.yaml):

```bash
cp eval/configs/default.example.yaml eval/configs/local.yaml
# Edit the model, endpoint, and any tool settings in local.yaml.
export RTLBENCH_API_KEY="your_api_key"
```

Alternatively copy `.env.example` to `eval/.env` and fill in the variables.
The environment file is parsed as data; shell substitutions are never executed.
`RTLBENCH_EVAL_ENV_FILE` selects another environment file. Existing exported
variables take precedence. Credentials may also come from `llm.api_key_file`.
Keep credentials and local profiles outside version control.

Configuration order is defaults → selected YAML → `RTLBENCH_MODEL` /
`RTLBENCH_BASE_URL` → command-line overrides. Paths in YAML are relative to the
repository root. Batch entries keep their own model and endpoint, unaffected by
those two global model variables. Runtime manifests omit credentials; generated
outputs and verification evidence are local artifacts.

## Preview and run

```bash
bash eval/run_end_to_end.sh --config eval/configs/local.yaml \
  --level E1 --limit 1 --dry-run --output eval/outputs/preview

bash eval/run_detection.sh --config eval/configs/local.yaml --level D0,D1 --limit 1
bash eval/run_localization.sh --config eval/configs/local.yaml --level L0,L1,L2 --limit 1
bash eval/run_repair.sh --config eval/configs/local.yaml --level R0 --limit 1
bash eval/run_end_to_end.sh --config eval/configs/local.yaml --level E0,E1 --limit 1
bash eval/run_all.sh --config eval/configs/local.yaml --limit 1
```

Omitting `--level` runs all supported levels for that task. All tasks together
create eight jobs per sample. `--sample` may be repeated with a sample ID,
`baseline_id/samples_XX`, or sample path. Remove `--limit` to run the full
selection; use a new output directory when changing the selection.

`--dry-run` (equivalently `--mode prepare`) saves the exact public context and
initial messages without model requests or EDA execution. `--mode generate`
saves model answers without grading; the default `--mode run` does both.

```bash
bash eval/run_repair.sh --config eval/configs/local.yaml --level R0 \
  --mode generate --output eval/outputs/my_run
bash eval/evaluate.sh --run-dir eval/outputs/my_run
bash eval/summarize.sh --run-dir eval/outputs/my_run
```

`evaluate` never calls a model. `summarize` only rebuilds reports. The equivalent
Python entry is `python -m eval.core.cli`; use each subcommand's `--help` for all
options.

## Resume and batch runs

Repeat the original command to continue unfinished or interrupted jobs. Completed
jobs are reused after input validation. Failed jobs are preserved unless
`--retry-failed` is provided. Normal wrong answers or rejected patches are scored
outcomes and do not trigger another model attempt.

```bash
bash eval/run_detection.sh --config eval/configs/local.yaml --level D0,D1 \
  --output eval/outputs/my_detection --retry-failed
bash eval/run_batch.sh --config eval/configs/batch.example.yaml --dry-run
bash eval/run_batch.sh --config eval/configs/batch.example.yaml --workers 2
```

Edit the batch template's models, endpoints, credential variable names and output
paths before a real run. Each run has an independent output directory. A repeated
batch command resumes the same directories. OS file locks prevent concurrent
writers. Run-directory lock files are removed after normal completion, handled
exceptions, or Ctrl+C. Forced termination (such as `kill -9`) can leave a lock
file; the OS releases its ownership, and the next operation reuses and cleans it.
Changing a model, sample, input context, or verification configuration
requires a separate output directory.

Transport failures can retry up to `llm.max_transport_attempts` per stage.
`--api-timeout` and `--request-deadline` control request timing. Invalid model
answers, low scores and context overflows do not trigger semantic retries.

## Optional security requirement preparation

L1/L2/R0 require `contract.json.security_requirement` (Q). The released samples
already contain Q; ordinary evaluation reuses it. For a new dataset:

```bash
bash eval/prepare_requirements.sh --config eval/configs/local.yaml --dry-run
bash eval/prepare_requirements.sh --config eval/configs/local.yaml
```

This is a separate, model-assisted preparation step. It derives Q from
`threat_model` and `security_property`, independently reviews the abstraction,
and updates the sample contract and its manifest hash. Generation and review
records stay outside the dataset. Existing valid Q is reused unless `--force`
is set. Use new evaluation output directories after changing Q.

## Outputs and tests

Each run contains `run.json`, `summary.json`, `index.csv`, and per-job contexts,
answers, results and verification evidence under `jobs/`. Batch runs also save
`launcher.log`. Compilation binaries and temporary workspaces are cleaned after
verification; reports, hashes, commands and logs are retained. Do not provide an
entire run directory as model input: it includes private grading evidence.

Inspect `summary.json.groups` for each task/level. Infrastructure/format failures
are excluded from metric denominators and reported separately; wrong answers,
rejected patches and negative-detection early stops remain in the denominator.
Incomplete groups have null final metrics. See the protocol for aggregation and
candidate-label limitations. A successful process exit indicates completed
execution, not a successful repair.

```bash
python -m pip install 'pytest>=8'
python -m pytest eval/tests -q
```

Tests use temporary samples and fake model clients, plus real backend checks when
the required tools are available. They never call a paid API. Release checks also
copy `eval/` into an isolated checkout and run it with pipeline imports blocked.
