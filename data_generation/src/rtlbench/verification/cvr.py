"""Deterministic C/V/R execution against one frozen package."""
from __future__ import annotations

import json
from pathlib import Path

from rtlbench.ground_truth import build_ground_truth
from rtlbench.schemas import Contract
from rtlbench.verification.worker import run_package


_LABELS = (('c', 'original_root'), ('v', 'vulnerable_root'), ('r', 'repaired_root'))


def _distinct_roots(package_root: Path, logs: Path, roots: list[Path]) -> None:
    values = [path.resolve() for path in [package_root, logs, *roots]]
    for index, left in enumerate(values):
        for right in values[index + 1:]:
            if left == right or left in right.parents or right in left.parents:
                raise ValueError('C/V/R roots and logs must be separate workspaces')


def run_cvr(
    package_root: Path,
    original_root: Path,
    vulnerable_root: Path,
    repaired_root: Path,
    build: dict,
    tools: Path,
    logs: Path,
    *,
    expected_revision: str,
    localization: dict | None = None,
    repair: dict | None = None,
    candidate: bool = True,
    causality: dict | None = None,
    timeout: int = 60,
) -> dict:
    """Run original, vulnerable and repaired copies with one frozen package.

    The worker owns compilation, execution and evidence parsing.  This wrapper
    only fixes the C/V/R order, separates workspaces, and optionally assembles
    candidate Ground Truth.  It never turns finite simulation into proof or
    sets ``benchmark_admitted``.
    """
    package_root = package_root.resolve()
    original_root = original_root.resolve()
    vulnerable_root = vulnerable_root.resolve()
    repaired_root = repaired_root.resolve()
    logs = logs.resolve()
    _distinct_roots(package_root, logs,
                     [original_root, vulnerable_root, repaired_root])
    if logs.exists():
        raise FileExistsError('C/V/R log workspace already exists')

    roots = {'c': original_root, 'v': vulnerable_root, 'r': repaired_root}
    executions = {}
    for label in ('c', 'v', 'r'):
        executions[label] = run_package(
            package_root,
            roots[label],
            build,
            tools,
            logs / label,
            expected_revision=expected_revision,
            timeout=timeout,
        )

    result = {
        'package_revision': expected_revision,
        'c': executions['c'],
        'v': executions['v'],
        'r': executions['r'],
        'benchmark_admitted': False,
    }
    if localization is not None or repair is not None:
        if not isinstance(localization, dict) or not isinstance(repair, dict):
            raise TypeError('C/V/R localization and repair evidence must be objects')
        contract_path = package_root / 'contract.json'
        contract = Contract.model_validate(json.loads(contract_path.read_text()))
        result['ground_truth'] = build_ground_truth(
            contract=contract.model_dump(),
            c_result=executions['c']['result'],
            v_result=executions['v']['result'],
            r_result=executions['r']['result'],
            localization=localization,
            repair=repair,
            candidate=candidate,
            causality=causality,
        )
    logs.mkdir(parents=True, exist_ok=True)
    (logs / 'cvr.json').write_text(json.dumps(result, indent=2) + '\n')
    return result
