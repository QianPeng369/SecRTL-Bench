from __future__ import annotations

import json
from pathlib import Path

from rtlbench.schemas import Contract, StrictModel
from rtlbench.utils.patch import apply_unified_diff


class ConstructionRequest(StrictModel):
    """Public A4 inputs; hidden truth and repair material are intentionally absent."""

    allowed_files: list[str]
    base_files: dict[str, str]
    patch: str
    contract: Contract | dict


def apply_construction(
    root: Path,
    contract: Contract | dict,
    base_files: dict[str, str],
    patch: str,
    *,
    allowed_files: set[str],
) -> dict:
    """Apply one strict, local construction patch without changing corpus inputs.

    A4 receives a frozen Contract and a copied workspace only.  The patch format is
    deliberately narrower than a general repository patch: existing allowed compile
    files may be modified, while creation, deletion, rename, and path traversal are
    rejected by the patch worker.
    """
    contract = Contract.model_validate(contract)
    if not isinstance(root, Path):
        raise TypeError('Construction root must be a path')
    root = root.resolve()
    if root.exists():
        raise FileExistsError('Construction workspace already exists')
    if not isinstance(base_files, dict) or not base_files:
        raise ValueError('Construction requires copied source files')
    if not isinstance(patch, str) or not patch.strip():
        raise ValueError('Construction patch is required')
    if not allowed_files or not allowed_files.issubset(base_files):
        raise ValueError('Allowed files must be copied compile files')
    changed = apply_unified_diff(base_files, patch, allowed_files)
    root.mkdir(parents=True)
    for name, content in changed.items():
        destination = root / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(content)
    (root / 'construction.json').write_text(json.dumps({
        'contract_cwe': contract.cwe_id,
        'modified_files': sorted(name for name in changed if changed[name] != base_files[name]),
        'benchmark_admitted': False,
    }, indent=2) + '\n')
    return json.loads((root / 'construction.json').read_text())
