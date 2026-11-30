"""Deterministic patch complexity and module-scope classification.

This module deliberately does not trust an LLM's complexity claim.  It derives
edit sites from the actual unified diff, ignores whitespace/comment-only
rewrites, and maps changed source lines to source module definitions.  Dynamic
security impact must still be supplied by execution/ablation evidence; the
default is ``unverified``.
"""
from __future__ import annotations

import re
from pathlib import Path

from rtlbench.analysis.hierarchy import analyze_hierarchy, module_for_line
from rtlbench.utils.hdl import strip_verilog_comments

_HUNK = re.compile(r'^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@')
_TOKEN = re.compile(
    r'"[^"\n]*"|\d+\'[sS]?[bBoOdDhH][0-9a-fA-FxXzZ_?]+|'
    r'[A-Za-z_$][\w$]*|\d+|[^\s]')


def _tokens(text: str) -> tuple[str, ...]:
    return tuple(_TOKEN.findall(strip_verilog_comments(text)))


def _site(file: str, old_start: int, new_start: int,
          old_lines: list[str], new_lines: list[str]) -> dict:
    old_text = ''.join(old_lines)
    new_text = ''.join(new_lines)
    old_tokens, new_tokens = _tokens(old_text), _tokens(new_text)
    return {
        'file': file,
        'old_start_line': old_start,
        'new_start_line': new_start,
        'old_end_line': old_start + max(len(old_lines), 1) - 1,
        'new_end_line': new_start + max(len(new_lines), 1) - 1,
        'added_lines': len(new_lines),
        'removed_lines': len(old_lines),
        'formatting_only': old_tokens == new_tokens,
        'token_change_count': (
            0 if old_tokens == new_tokens
            else sum(1 for tag, _, _, _, _ in _opcodes(old_tokens, new_tokens)
                     if tag != 'equal')
        ),
        'old_excerpt': old_text[:500],
        'new_excerpt': new_text[:500],
    }


def _opcodes(left: tuple[str, ...], right: tuple[str, ...]):
    import difflib
    return difflib.SequenceMatcher(a=left, b=right, autojunk=False).get_opcodes()


def parse_patch(patch: str) -> dict:
    """Parse a unified diff into files, hunks, and semantic edit sites."""
    if not isinstance(patch, str) or not patch.strip():
        raise ValueError('Patch is empty')
    files: list[str] = []
    hunks: list[dict] = []
    current_file = None
    hunk = None
    old_line = new_line = 0

    def finish_hunk():
        nonlocal hunk
        if hunk is None:
            return
        # A hunk is split into sites whenever context separates changed lines.
        block_old: list[str] = []
        block_new: list[str] = []
        block_old_start = block_new_start = 0
        sites = []

        def flush():
            nonlocal block_old, block_new, block_old_start, block_new_start
            if not block_old and not block_new:
                return
            sites.append(_site(current_file, block_old_start or hunk['old_start'],
                               block_new_start or hunk['new_start'],
                               block_old, block_new))
            block_old, block_new = [], []
            block_old_start = block_new_start = 0

        for kind, text, old_no, new_no in hunk['lines']:
            if kind == 'context':
                flush()
                continue
            if not block_old and not block_new:
                block_old_start, block_new_start = old_no, new_no
            if kind in {'remove', 'context'}:
                block_old.append(text)
            if kind in {'add', 'context'}:
                block_new.append(text)
        flush()
        hunk['sites'] = sites
        hunks.append(hunk)
        hunk = None

    for line in patch.splitlines(keepends=True):
        if line.startswith('+++ b/'):
            finish_hunk()
            current_file = line[6:].strip()
            if current_file not in files:
                files.append(current_file)
            continue
        if line.startswith('--- a/'):
            finish_hunk()
            continue
        match = _HUNK.match(line)
        if match:
            finish_hunk()
            old_start, old_count, new_start, new_count = match.groups()
            old_line, new_line = int(old_start), int(new_start)
            hunk = {
                'file': current_file,
                'old_start': old_line,
                'old_count': int(old_count or 1),
                'new_start': new_line,
                'new_count': int(new_count or 1),
                'lines': [],
            }
            continue
        if hunk is None:
            continue
        if line.startswith('+'):
            hunk['lines'].append(('add', line[1:], old_line, new_line))
            new_line += 1
        elif line.startswith('-'):
            hunk['lines'].append(('remove', line[1:], old_line, new_line))
            old_line += 1
        elif line.startswith(' '):
            hunk['lines'].append(('context', line[1:], old_line, new_line))
            old_line += 1
            new_line += 1
        elif line.startswith('\\'):
            continue
        else:
            raise ValueError(f'Unsupported diff line: {line[:40]!r}')
    finish_hunk()
    if not files or not hunks:
        raise ValueError('Patch has no file/hunk changes')
    sites = [site for hunk in hunks for site in hunk['sites']]
    if not sites:
        raise ValueError('Patch has no changed lines')
    return {
        'files': files,
        'hunks': hunks,
        'sites': sites,
        'physical_added': sum(1 for h in hunks for k, _, _, _ in h['lines'] if k == 'add'),
        'physical_removed': sum(1 for h in hunks for k, _, _, _ in h['lines'] if k == 'remove'),
        'hunk_count': len(hunks),
    }


def _module_for_site(hierarchy: dict, site: dict) -> str | None:
    # Prefer the post-image line; deletions have no post-image line, so use the
    # old-image line.  A site spanning a module declaration boundary is marked
    # unknown rather than guessed.
    names = {module_for_line(hierarchy, site['file'], site['new_start_line']),
             module_for_line(hierarchy, site['file'], site['old_start_line'])}
    names.discard(None)
    if len(names) == 1:
        return next(iter(names))
    return None if not names else sorted(names)[0]


def _declared_ids(site: dict) -> set[str]:
    text = strip_verilog_comments(site.get('new_excerpt', ''))
    return set(re.findall(
        r'\b(?:reg|logic|wire|bit|integer|genvar|assign)\s+'
        r'(?:\[[^\]]*\]\s*)?([A-Za-z_$][\w$]*)', text))


def _identifiers(site: dict) -> set[str]:
    text = strip_verilog_comments(site.get('old_excerpt', '') + '\n' + site.get('new_excerpt', ''))
    return set(re.findall(r'[A-Za-z_$][\w$]*', text))


def _merge_declaration_uses(sites: list[dict]) -> list[list[dict]]:
    """Merge a new declaration/assignment with its same-module use site.

    A declaration plus the logic that consumes it is one logical mutation, even
    when the two diff blocks are separated by context.  Duplicate changes in
    separate FSM branches have no introduced identifier and remain distinct.
    Cross-module sites are never merged by this rule.
    """
    parent = list(range(len(sites)))

    def find(value):
        while parent[value] != value:
            parent[value] = parent[parent[value]]
            value = parent[value]
        return value

    def union(left, right):
        left, right = find(left), find(right)
        if left != right:
            parent[right] = left

    for i, left in enumerate(sites):
        introduced = _declared_ids(left)
        if not introduced:
            continue
        for j, right in enumerate(sites):
            if i == j or left['file'] != right['file'] or left.get('module') != right.get('module'):
                continue
            if introduced & _identifiers(right):
                union(i, j)
    groups = {}
    for index, site in enumerate(sites):
        groups.setdefault(find(index), []).append(site)
    return list(groups.values())


def analyze_patch_complexity(root: Path, build: dict, patch: str,
                             hierarchy: dict | None = None) -> dict:
    """Compute physical and logical edit scope from an actual patch."""
    root = Path(root).resolve()
    parsed = parse_patch(patch)
    hierarchy = hierarchy or analyze_hierarchy(root, build)
    top = build.get('top_module') or hierarchy.get('top_module')
    semantic_sites = [site for site in parsed['sites'] if not site['formatting_only']]
    for site in parsed['sites']:
        site['module'] = _module_for_site(hierarchy, site)
    logical_groups = _merge_declaration_uses(semantic_sites)
    modules = sorted({site['module'] for site in semantic_sites if site.get('module')})
    semantic_files = sorted({site['file'] for site in semantic_sites})
    files = parsed['files']
    module_scope = ('unknown' if not modules else
                    'single_module' if len(modules) == 1 else
                    'multiple_modules_same_file' if len(semantic_files) == 1 else
                    'multiple_modules_cross_file')
    semantic_count = len(logical_groups)
    diff_block_count = len(semantic_sites)
    if not semantic_count:
        patch_scope = 'formatting_only'
    elif len(semantic_files) > 1:
        patch_scope = 'multi_file'
    elif semantic_count > 1:
        patch_scope = 'multi_site_single_file'
    elif max(sum(site['added_lines'] for site in logical_groups[0]),
             sum(site['removed_lines'] for site in logical_groups[0])) > 1:
        patch_scope = 'multi_line_single_site'
    else:
        patch_scope = 'single_line'
    modified_modules = [{
        'module': site.get('module'),
        'file': site['file'],
        'new_start_line': site['new_start_line'],
        'new_end_line': site['new_end_line'],
        'formatting_only': site['formatting_only'],
    } for site in parsed['sites']]
    structural_cross_module = bool(top and any(
        site.get('module') and site['module'] != top for site in semantic_sites))
    crossings = []
    if structural_cross_module:
        parent = {edge['child']: edge['parent'] for edge in hierarchy.get('edges', [])}
        for module in modules:
            if module == top:
                continue
            path = [module]
            seen = {module}
            current = module
            while current in parent and parent[current] not in seen and len(path) <= 16:
                current = parent[current]
                path.append(current)
                seen.add(current)
            if path[-1] == top:
                crossings.append({'from': module, 'to': top, 'path': path})
    return {
        'patch_scope': patch_scope,
        'modified_file_count': len(files),
        'modified_files': files,
        'semantic_modified_file_count': len(semantic_files),
        'semantic_modified_files': semantic_files,
        'modified_line_count': parsed['physical_added'] + parsed['physical_removed'],
        'physical_added_lines': parsed['physical_added'],
        'physical_removed_lines': parsed['physical_removed'],
        'hunk_count': parsed['hunk_count'],
        'edit_site_count': semantic_count,
        'diff_change_block_count': diff_block_count,
        'raw_edit_site_count': len(parsed['sites']),
        'logical_site_groups': [{
            'files': sorted({site['file'] for site in group}),
            'modules': sorted({site.get('module') for site in group if site.get('module')}),
            'diff_change_blocks': len(group),
            'new_start_lines': [site['new_start_line'] for site in group],
        } for group in logical_groups],
        'formatting_only_site_count': len(parsed['sites']) - len(semantic_sites),
        'formatting_only': semantic_count == 0,
        'modified_module_count': len(modules),
        'modified_modules': modules,
        'modified_module_sites': modified_modules,
        'module_scope': module_scope,
        'top_module': top,
        'structural_cross_module': structural_cross_module,
        'module_paths': crossings,
        'security_impact_scope': 'unverified',
        'coordination_required': False,
        'cross_module_causality_verified': False,
        'cross_module_impact_observed': False,
        'complexity_evidence': [
            f'{semantic_count} logical edit site(s) after declaration/use grouping',
            f'{diff_block_count} semantic diff change block(s) before grouping',
            f'{len(files)} modified file(s), {len(modules)} modified module definition(s)',
            ('modified module is not the top module' if structural_cross_module
             else 'modified modules are at the top level or could not be resolved'),
        ],
        'limitations': list(hierarchy.get('limitations', [])) + [
            'Complexity is source/diff evidence, not proof of coordination or security impact.',
        ],
    }


def merge_ablation(complexity: dict, ablation: dict | None) -> dict:
    """Attach bounded ablation evidence without upgrading structural guesses."""
    if not isinstance(ablation, dict):
        return complexity
    value = dict(complexity)
    status = ablation.get('coordination_status', 'unverified')
    value['ablation_status'] = status
    value['coordination_required'] = status == 'coordinated_verified'
    value['cross_module_causality_verified'] = (
        bool(ablation.get('cross_module_causality_verified'))
        and status == 'coordinated_verified')
    value['cross_module_impact_observed'] = bool(
        ablation.get('cross_module_impact_observed'))
    if value['cross_module_causality_verified']:
        value['security_impact_scope'] = 'cross_module'
    elif complexity.get('modified_module_count', 0) == 1 and not complexity.get('structural_cross_module'):
        value['security_impact_scope'] = 'intra_module'
    else:
        value['security_impact_scope'] = 'unverified'
    value['complexity_evidence'] = list(complexity.get('complexity_evidence', [])) + [
        'ablation: ' + str(ablation.get('rationale', status)),
    ]
    value['ablation'] = ablation
    return value


def strategy_matches_complexity(strategy: str, complexity: dict) -> bool:
    """Whether a model-declared strategy matches the actual patch structure."""
    semantic_files = complexity.get(
        'semantic_modified_file_count', complexity.get('modified_file_count', 0))
    return {
        'single_site': complexity.get('edit_site_count') == 1,
        'multi_site_single_module': (
            complexity.get('edit_site_count', 0) >= 2
            and complexity.get('modified_module_count') == 1),
        'multi_module': complexity.get('modified_module_count', 0) >= 2,
        'cross_file': semantic_files >= 2,
        'coordinated_multi_file': (
            semantic_files >= 2
            and complexity.get('edit_site_count', 0) >= 2),
    }.get(strategy, False)


def select_injection_strategy(contract: dict, assessment: dict | None,
                              analysis: dict | None, build: dict,
                              root: Path, *, allow_contract_evidence: bool = True) -> dict:
    """Return a conservative strategy hint; single-site remains the default."""
    feasibility = (assessment or {}).get('feasibility') or {}
    declared = feasibility.get('edit_scope')
    if declared in {'multi_site_single_module', 'multi_module', 'cross_file',
                    'coordinated_multi_file'}:
        return {
            'strategy': declared,
            'reason': 'A2 feasibility explicitly declares a multi-site/cross-module hypothesis.',
            'source': 'a2_feasibility',
            'fallback': 'single_site',
        }
    if not allow_contract_evidence:
        return {
            'strategy': 'single_site',
            'reason': 'A2 did not declare a multi-site requirement; contract-evidence exploration is disabled.',
            'source': 'config_conservative',
            'fallback': 'single_site',
        }
    hierarchy = ((analysis or {}).get('structure_context') or {}).get('hierarchy') or {}
    evidence_files = sorted({span.get('file') for span in (contract or {}).get('evidence', [])
                             if span.get('file')})
    file_modules = hierarchy.get('file_modules') or {}
    evidence_modules = sorted({m for file in evidence_files for m in file_modules.get(file, [])})
    top = build.get('top_module')
    if len(evidence_modules) > 1 and top in evidence_modules:
        return {
            'strategy': 'multi_module',
            'reason': ('Contract evidence spans modules ' + ', '.join(evidence_modules[:6])
                       + '; explore a coordinated edit only if each site is necessary.'),
            'source': 'contract_evidence',
            'fallback': 'single_site',
            'evidence_modules': evidence_modules,
        }
    return {
        'strategy': 'single_site',
        'reason': 'No source-grounded multi-site/cross-module requirement was established.',
        'source': 'default',
        'fallback': 'single_site',
    }
