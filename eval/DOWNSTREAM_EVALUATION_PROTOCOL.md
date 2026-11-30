# Evaluation Protocol

This protocol defines the released D0, D1, L0, L1, L2, R0, E0 and E1 tasks.
Commands are documented in the [README](README.md); third-party answers use the
[external submission interface](EXTERNAL_SUBMISSIONS.md).

## Samples and information boundaries

The evaluator consumes the V variant of a released sample, validates its manifest
and frozen verification revision, and accepts detection labels
`candidate_positive` or `known_positive`. This protocol evaluates positive V
instances only and does not report a false-positive rate.

All levels receive:

- RTL, headers and resources declared in `build.json`;
- portable build settings, without archived tool commands or host tool paths;
- normal functionality F from `assets.json.function`.

Private grading information includes ground truth, injection/reference patches,
frozen checker/testbench sources, original threat models, raw security properties,
and preparation/review records. It is not sent to the model. Internal relative
source paths remain visible. Source text and embedded instructions are treated
as data.

| Level | Additional public inputs | Task |
| --- | --- | --- |
| D0 | None | Detect whether a vulnerability exists |
| D1 | Full hardware CWE catalog | Detection |
| L0 | Told that a security issue exists | Localization |
| L1 | L0 + abstract security requirement Q | Localization |
| L2 | L1 + the correct CWE definition | Localization |
| R0 | Q, correct CWE definition, and labeled locations | Repair |
| E0 | None | Fixed detection → localization → repair |
| E1 | Full hardware CWE catalog, retained in all stages | Fixed three-stage workflow |

D0 and E0 have the same initial inputs; D1 and E1 likewise. Detection and
end-to-end levels do not receive Q, the correct CWE, or labeled locations.
Q is the string `contract.json.security_requirement`. R0 location hints contain
only `file`, `start_line`, and `end_line` from the label.

D1/E1 receive every catalog entry's `cwe_id`, `name`, and `description`, sorted
by numeric CWE ID. The catalog is identical across samples: no target-based
filtering, truncation, mitigations or reference repairs. The search domain is
CWE-1194: Hardware Design View. CWE-1194 is a view, not a prediction label;
models should predict a concrete weakness from that view.

## Execution

Independent detection, localization and repair each make one semantic model
attempt and do not exchange answers. E0/E1 first detect; a negative detection
stops later stages. Otherwise localization receives the original public input
and the model's detection, and repair receives that input plus its own detection
and localization. No oracle hints or grading feedback are added between stages.

Each stage saves messages, responses and validated output. Transport failures
may retry; invalid answers, normal errors and rejected patches do not cause
semantic re-querying. Oversized contexts fail rather than silently truncate.
Compilation and simulation happen after answer generation and are independent
of the model. External methods must follow the same information boundaries.

## Answer formats

Return one JSON object. Paths are relative to the supplied sample. JSON-escape
source strings once, using a JSON serializer.

### Detection

```json
{
  "detection": {
    "has_vulnerability": true,
    "cwe_ids": ["CWE-1431", "CWE-203", "CWE-226", "CWE-1250", "CWE-1298"],
    "confidence": "high"
  },
  "rationale": "Reasoning based on the supplied project."
}
```

Positive decisions require exactly five distinct `CWE-N` predictions, ordered
from most to least likely. Negative decisions require an empty ranking.
`confidence` is `high`, `medium` or `low` (default `medium`); list position defines
CWE ranking.

### Localization

```json
{
  "localization": [
    {
      "file": "rtl/example.sv",
      "source_excerpt": "assign result = intermediate;"
    }
  ],
  "causal_explanation": "Explain why this original code is responsible."
}
```

Select the smallest continuous block of complete original lines, within an
existing compile file. Do not submit replacement code, ellipses, Markdown fences
or added line-number prefixes. For missing-check defects, select the relevant
existing code. Use separate entries for noncontiguous ranges.

When the excerpt repeats, provide the minimum immediately adjacent original
`context_before` and/or `context_after` needed to identify it, retaining blank
lines. Context does not expand the predicted span. Optional estimated line
numbers are diagnostic and do not override ambiguous excerpts.

Resolution tries exact text, then indentation-only normalization. Ambiguous,
unmatched or invalid-file candidates make the localization invalid; the grader
does not use ground truth to choose a match or drop bad candidates for a higher
score. Saved raw excerpts are resolved again during offline grading. Legacy
line-only answers remain readable, but new model generations require excerpts.

### Repair and end-to-end

```json
{
  "repair": {
    "edits": [
      {
        "file": "rtl/example.sv",
        "old": "assign result = intermediate;",
        "new": "assign result = valid ? intermediate : '0;"
      }
    ]
  }
}
```

`old` must uniquely match the current source and make a real change. Repairs may
modify only existing DUT compile files, preserving final newlines; they cannot
add modules or benchmark result producers. External answers may instead provide
unified diff text in `repair_patch`. Do not provide both representations or alter
the build/verification package.

End-to-end submissions combine detection, localization and repair. Negative
detection may contain just detection, with later stages omitted or empty; actual
localization/repair content after a negative decision is invalid.

## Metrics and interpretation

Detection reports vulnerability detection correctness and CWE Top-1/3/5 hits,
using the ordered ranking. There are no clean negatives in these tasks, so these
results cannot establish false-positive performance.

Localization treats labeled injection spans as the reference line set. It reports
line precision, recall, F1, line hit and file hit; overlapping predictions use a
set union. Invalid localization earns no credit. Injection spans provide a
repeatable label convention, not independent proof of every possible root cause.

Repair is accepted through patch application, compilation, frozen functional
and security checks, and required measured coverage. Success uses
`verdict=accepted`, not similarity to a reference patch. Reports include repair
success, compile and functional pass rates. Outcomes concern the declared finite
verification scope, not an unbounded proof of hardware security.

End-to-end success depends on final repair acceptance. Negative-detection early
stops count as unsuccessful outcomes. Stage metrics and the benchmark's
`composite.score_100` are also saved; the implementation is in
[`evaluation/composite.py`](evaluation/composite.py).

`summary.json.groups` separates all eight task/level conditions. Infrastructure
or answer-format failures (`status=failed`) are excluded and counted separately;
normal wrong answers, rejected patches and early stops remain in the denominator.
Incomplete groups have null final metrics; end-to-end `completed_only` is a
snapshot of completed jobs. IP macro results average per-IP means. Unique-V macro
results average group means identified by the source contents and build settings,
combining repeated copies of the same configuration. Inspect planned counts, statuses and
exclusions with every reported score.

Missing provider usage is marked `usage_complete=false`; known usage from failed
calls still contributes to totals. External grading does not fabricate model
costs. Candidate labels and `benchmark_admitted=false` remain provisional even
when a sample passes file-integrity validation or a submitted repair is accepted.
