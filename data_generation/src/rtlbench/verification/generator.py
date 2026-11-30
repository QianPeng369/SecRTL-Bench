"""A3 package writer: declarative inputs only, no mutation or repair context."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import Field

from rtlbench.schemas import Contract, StrictModel
from rtlbench.verification.package import freeze_package


class VerificationSpec(StrictModel):
    top_module: str = Field(pattern=r'^[A-Za-z_][A-Za-z0-9_$]*$')
    normal_scope: list[str] = Field(min_length=1)
    security_scope: list[str] = Field(min_length=1)
    checker_entry: str
    testbench_entry: str | None = None
    functional_entries: list[str] = Field(default_factory=list)
    sampling: list[str] = Field(min_length=1)
    timeout_seconds: int = Field(default=60, gt=0)
    dut_parameters: dict[str, str] = Field(default_factory=dict)
    requires_four_state: bool = Field(default=False)
    semantics_rationale: str = ''
    coverage_requirements: dict[str, int] = Field(default_factory=dict)


class VerificationPackage(StrictModel):
    package_revision: str
    files: list[str]
    contract_cwe: str
    frozen: bool
    benchmark_admitted: bool = False


def _write_new(path: Path, content: str) -> None:
    if path.exists():
        raise FileExistsError(f'Package file exists: {path.name}')
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x') as handle:
        handle.write(content)


def generate_package(root: Path, contract: Contract | dict[str, Any],
                     spec: VerificationSpec | dict[str, Any], checker: str,
                     *, testbench: str | None = None,
                     functional_tests: str | list[tuple[str, str]] | dict[str, str] | None = None,
                     test_plan: dict[str, Any] | None = None,
                     support_files: dict[str, str] | None = None) -> VerificationPackage:
    """Freeze one candidate revision; separate execution determines eligibility."""
    # Validate every declarative input before creating the destination.  A rejected
    # draft must not leave an output directory that blocks a later corrected draft.
    contract = Contract.model_validate(contract)
    spec = VerificationSpec.model_validate(spec)
    if not isinstance(checker, str) or not checker.strip():
        raise ValueError('Checker source is required')
    if spec.checker_entry not in {'checker.sv', 'checker.v'}:
        raise ValueError('Checker entry must be a package-local HDL file')
    if spec.testbench_entry and spec.testbench_entry != 'testbench.sv':
        raise ValueError('Testbench entry must be package-local')
    if testbench is None and spec.testbench_entry is not None:
        raise ValueError('Declared testbench is missing')
    if testbench is not None and not isinstance(testbench, str):
        raise TypeError('Testbench source must be text')
    if test_plan is not None and not isinstance(test_plan, dict):
        raise TypeError('Test plan must be an object')
    if isinstance(functional_tests, str):
        functional_files = {'functional_tests.sv': functional_tests}
    elif isinstance(functional_tests, dict):
        functional_files = dict(functional_tests)
    elif isinstance(functional_tests, list):
        functional_files = dict(functional_tests)
    elif functional_tests is None:
        functional_files = {}
    else:
        raise TypeError('Functional tests must be text, a name/source mapping, or a list of pairs')
    if any(not name.endswith(('.v', '.sv')) or '/' in name or '\\' in name
           or not isinstance(source, str) or not source.strip()
           for name, source in functional_files.items()):
        raise ValueError('Each functional test must be a package-local HDL file with source')
    if len(functional_files) != len(set(functional_files)):
        raise ValueError('Functional test file names must be unique')
    expected_functional = set(spec.functional_entries)
    if expected_functional and expected_functional != set(functional_files):
        raise ValueError('functional_entries must match the supplied functional test files')
    support_files = support_files or {}
    if any(name != 'rtlbench_reporter.sv' or not isinstance(source, str) or not source.strip()
           for name, source in support_files.items()):
        raise ValueError('Only the trusted reporter support file is accepted')

    root = root.resolve()
    root.mkdir(parents=True, exist_ok=False)
    files = ['contract.json', 'spec.json', 'test_plan.json', spec.checker_entry]
    if testbench is not None:
        files.append(spec.testbench_entry or 'testbench.sv')
    files.extend(functional_files)
    files.extend(support_files)
    _write_new(root / 'contract.json', json.dumps(contract.model_dump(), indent=2) + '\n')
    _write_new(root / 'spec.json', json.dumps(spec.model_dump(), indent=2) + '\n')
    _write_new(root / 'test_plan.json',
               json.dumps(test_plan or {'normal': spec.normal_scope,
                                        'security': spec.security_scope}, indent=2) + '\n')
    _write_new(root / spec.checker_entry, checker)
    if testbench is not None:
        _write_new(root / (spec.testbench_entry or 'testbench.sv'), testbench)
    for name, source in functional_files.items():
        _write_new(root / name, source)
    for name, source in support_files.items():
        _write_new(root / name, source)
    frozen = freeze_package(root, files)
    return VerificationPackage(package_revision=frozen['revision'], files=files,
                               contract_cwe=contract.cwe_id, frozen=True,
                               benchmark_admitted=False)
