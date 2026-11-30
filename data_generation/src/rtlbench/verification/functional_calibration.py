"""Bounded functional-mutation calibration for A3 (V3.5).

A3's functional checker is only as trustworthy as its ability to detect real
functional changes.  This module creates a small, deterministic set of
single-site RTL mutants of the clean baseline, runs the frozen functional
package against each, and reports which mutants the functional checker kills.

The result calibrates the checker; mutants are never exported as CWE samples and
never enter C/V/R evidence.  Only a mutant that compiles, executes and produces a
measured functional failure counts as an effective detection.  Compile failures,
tool failures, security-only effects and surviving mutants are reported
separately.  Mutation score is ``killed / (killed + survived)`` over valid,
executed mutants; equivalence is not proven.
"""
from __future__ import annotations

import json
import re
import shutil
import time
from pathlib import Path
from typing import Any

from rtlbench.dataset.corpus import contained, sha256
from rtlbench.verification.worker import run_package


_OPERATORS = (
    ('==', '!='), ('!=', '=='), ('&&', '||'), ('||', '&&'),
    ("1'b0", "1'b1"), ("1'b1", "1'b0"),
)
_SIMPLE = {'<': '<=', '>': '>='}


def _code_part(line: str, in_block: bool) -> tuple[str, bool]:
    """Return the code prefix of a line, tracking block-comment state."""
    text = line.rstrip('\n')
    if in_block:
        end = text.find('*/')
        if end < 0:
            return '', True
        text = ' ' * (end + 2) + text[end + 2:]
        in_block = False
    while True:
        start = text.find('/*')
        if start < 0:
            break
        end = text.find('*/', start + 2)
        if end < 0:
            text = text[:start]
            in_block = True
            break
        text = text[:start] + ' ' * (end + 2 - start) + text[end + 2:]
    comment = text.find('//')
    if comment >= 0:
        text = text[:comment]
    return text, in_block


def proposal_sites(files: dict[str, str]) -> list[dict[str, Any]]:
    """Build deterministic single-occurrence mutation sites from DUT source."""
    sites: list[dict[str, Any]] = []
    for name in sorted(files):
        in_block = False
        for line_number, line in enumerate(files[name].splitlines(keepends=True), 1):
            code, in_block = _code_part(line, in_block)
            stripped = code.strip()
            if (not stripped or stripped.startswith(('`', 'module ', 'endmodule',
                                                       'input ', 'output ', 'inout ',
                                                       'parameter ', 'localparam '))):
                continue
            for old, new in _OPERATORS:
                if code.count(old) == 1:
                    sites.append({'file': name, 'line': line_number,
                                  'old': old, 'new': new,
                                  'kind': 'operator', 'original': line})
            for old, new in _SIMPLE.items():
                # Skip <=, >=, <<, >> and non-comparison uses.  A single '<' is a
                # comparison site; changing it is a small, usually compilable edit.
                for match in re.finditer(r'(?<![<>=!])' + re.escape(old) + r'(?![<>=])', code):
                    if code.count(old) == 1:
                        sites.append({'file': name, 'line': line_number,
                                      'old': old, 'new': new,
                                      'kind': 'comparison', 'original': line})
                    break
            # Conservative arithmetic mutation: only data assignments, never loop
            # controls, event controls, delays or indexed part-selects.
            if ('assign' in code or '<=' in code or re.search(r'(?<![<>=!])=(?!=)', code)) \
                    and not re.search(r'\b(for|while|repeat|always)\b|#|\+\s*:|\-\s*:', code):
                for old, new in (('+', '-'), ('-', '+')):
                    if code.count(old) == 1:
                        sites.append({'file': name, 'line': line_number,
                                      'old': old, 'new': new,
                                      'kind': 'arithmetic', 'original': line})
    # Deduplicate exact (file, line, old, new) sites and spread selection.
    unique, seen = [], set()
    for site in sorted(sites, key=lambda item: (item['file'], item['line'],
                                                item['old'], item['new'])):
        key = (site['file'], site['line'], site['old'], site['new'])
        if key not in seen:
            seen.add(key)
            unique.append(site)
    return unique


def select_mutants(sites: list[dict[str, Any]], budget: int) -> list[dict[str, Any]]:
    """Round-robin across files so a large file cannot consume the whole budget."""
    if type(budget) is not int or budget < 1:
        raise ValueError('Mutation budget must be a positive integer')
    by_file: dict[str, list[dict[str, Any]]] = {}
    for site in sites:
        by_file.setdefault(site['file'], []).append(site)
    queues = [list(by_file[name]) for name in sorted(by_file)]
    selected = []
    while queues and len(selected) < budget:
        for queue in list(queues):
            if queue and len(selected) < budget:
                selected.append(queue.pop(0))
            if not queue:
                queues.remove(queue)
    return selected


def _apply(files: dict[str, str], site: dict[str, Any]) -> dict[str, str]:
    text = files[site['file']]
    lines = text.splitlines(keepends=True)
    index = site['line'] - 1
    if index >= len(lines):
        raise ValueError('Mutation site exceeds source file')
    line = lines[index]
    if line.count(site['old']) != 1:
        raise ValueError('Mutation site no longer has exactly one match')
    lines[index] = line.replace(site['old'], site['new'], 1)
    changed = dict(files)
    changed[site['file']] = ''.join(lines)
    if changed[site['file']] == text:
        raise ValueError('Mutation did not change source')
    return changed


def _counts(report: dict | None) -> dict[str, int]:
    coverage = (report or {}).get('coverage') or {}
    return {str(key): int(value) for key, value in (coverage.get('counts') or {}).items()
            if isinstance(value, int)}


def _classify(report: dict, baseline_report: dict) -> dict[str, Any]:
    result = report.get('result') or {}
    compile_status = (report.get('compile') or {}).get('execution_status')
    simulation_status = (report.get('simulation') or {}).get('execution_status')
    if compile_status != 'completed':
        classification = 'compile_failure'
        if (report.get('compile') or {}).get('execution_status') == 'timeout':
            classification = 'infrastructure_failure'
    elif simulation_status != 'completed' or result.get('execution_status') != 'completed':
        classification = 'infrastructure_failure'
    else:
        normal_failures = int(result.get('normal_functional_failures') or 0)
        functional_failed = (
            result.get('normal_functional_result') == 'failed'
            or result.get('functional_result') == 'failed'
            or normal_failures > 0
        )
        base_counts, mutant_counts = _counts(baseline_report), _counts(report)
        coverage_drop = {
            name: [base_counts.get(name, 0), mutant_counts.get(name, 0)]
            for name in ('normal_operations', 'checked_vectors')
            if base_counts.get(name, 0) > 0
            and mutant_counts.get(name, 0) < base_counts.get(name, 0)
        }
        if functional_failed:
            classification = 'killed'
        elif result.get('property_result') == 'violated':
            classification = 'security_only'
        elif coverage_drop:
            classification = 'coverage_anomaly'
        else:
            classification = 'survived'
    equivalent_suspected = (
        classification == 'survived'
        and (report.get('result') or {}).get('property_result')
        == (baseline_report.get('result') or {}).get('property_result')
        and _counts(report) == _counts(baseline_report)
    )
    return {
        'classification': classification,
        'equivalent_suspected': equivalent_suspected,
        'compile_status': compile_status,
        'simulation_status': simulation_status,
        'result': result,
        'coverage_counts': _counts(report),
    }


def _copy_inputs(source: Path, destination: Path, names: list[str]) -> None:
    for name in names:
        source_path = contained(source, name)
        if not source_path.is_file():
            raise FileNotFoundError(f'Missing declared RTL input: {name}')
        target = contained(destination, name)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source_path, target)


def run_functional_mutation_calibration(
    package_root: Path,
    c_root: Path,
    build: dict,
    tools: Path,
    logs: Path,
    *,
    expected_revision: str,
    baseline_report: dict | None = None,
    budget: int = 8,
    timeout: int = 60,
    max_total_seconds: int = 900,
) -> dict:
    """Run bounded mutations of the clean baseline against the frozen package."""
    package_root, c_root, tools, logs = (
        Path(package_root).resolve(), Path(c_root).resolve(),
        Path(tools).resolve(), Path(logs).resolve())
    if logs.exists():
        raise FileExistsError('Functional mutation log directory already exists')
    logs.mkdir(parents=True)
    compile_files = list(build.get('compile_files') or [])
    names = list(dict.fromkeys(
        compile_files + list(build.get('header_files') or [])
        + list(build.get('resources') or [])))
    if not compile_files:
        raise ValueError('Mutation calibration requires DUT compile files')
    if baseline_report is None:
        baseline_report = run_package(
            package_root, c_root, build, tools, logs / 'baseline',
            expected_revision=expected_revision, timeout=timeout)
    files = {name: contained(c_root, name).read_text() for name in compile_files}
    sites = proposal_sites(files)
    selected = select_mutants(sites, budget)
    mutant_results = []
    started = time.monotonic()
    budget_exhausted = False
    for index, site in enumerate(selected, 1):
        if time.monotonic() - started > max_total_seconds:
            budget_exhausted = True
            break
        workspace = logs / 'mutants' / f'mutant_{index:03d}'
        workspace.mkdir(parents=True)
        try:
            changed = _apply(files, site)
            _copy_inputs(c_root, workspace, names)
            (contained(workspace, site['file'])).write_text(changed[site['file']])
            report = run_package(
                package_root, workspace, build, tools,
                logs / 'mutants' / f'mutant_{index:03d}_run',
                expected_revision=expected_revision, timeout=timeout)
            outcome = _classify(report, baseline_report)
        except (OSError, ValueError, RuntimeError) as exc:
            outcome = {
                'classification': 'infrastructure_failure',
                'equivalent_suspected': False,
                'error': str(exc)[:2000],
                'result': {},
                'coverage_counts': {},
            }
        mutant_results.append({
            'mutant_id': f'mutant_{index:03d}',
            'site': {key: site[key] for key in (
                'file', 'line', 'old', 'new', 'kind')},
            'source_sha256': sha256(contained(workspace, site['file']))
            if contained(workspace, site['file']).is_file() else None,
            **outcome,
        })
    counts: dict[str, int] = {}
    for item in mutant_results:
        counts[item['classification']] = counts.get(item['classification'], 0) + 1
    killed = counts.get('killed', 0)
    survived = counts.get('survived', 0)
    valid = killed + survived + counts.get('security_only', 0)
    score = (killed / (killed + survived)) if (killed + survived) else None
    baseline_counts = _counts(baseline_report)
    spec = json.loads((package_root / 'spec.json').read_text())
    requirements = spec.get('coverage_requirements') or {}
    scenario_coverage = {
        str(name): {
            'required': int(value),
            'observed': baseline_counts.get(str(name), 0),
            'passed': baseline_counts.get(str(name), 0) >= int(value),
        }
        for name, value in requirements.items()
        if isinstance(value, int)
    }
    if score is None:
        grade = 'insufficient_evidence'
    elif score >= 0.8:
        grade = 'strong'
    elif score >= 0.6:
        grade = 'adequate'
    elif score >= 0.4:
        grade = 'weak'
    else:
        grade = 'poor'
    baseline_result = baseline_report.get('result') or {}
    baseline_functional = baseline_result.get('normal_functional_result')
    if baseline_functional in {None, 'not_run'}:
        baseline_functional = baseline_result.get('functional_result')
    report = {
        'status': 'completed',
        'package_revision': expected_revision,
        'baseline_functional_result': baseline_functional,
        'baseline_coverage_counts': baseline_counts,
        'functional_scenario_coverage': scenario_coverage,
        'functional_scenario_coverage_passed': (
            all(item['passed'] for item in scenario_coverage.values())
            if scenario_coverage else None),
        'functional_scenarios': [
            name for name in (spec.get('functional_entries') or [])
            if name],
        'coverage_thresholds': {
            'line_tentative': 0.75, 'branch_tentative': 0.65,
            'fsm': 'not_measured',
            'note': ('Tentative pilot bands only. Key functional scenarios and mutation '
                     'detection are evaluated separately; no sample is rejected solely '
                     'by a uniform structural percentage.'),
        },
        'candidate_sites': len(sites),
        'selected_mutants': len(selected),
        'executed_mutants': len(mutant_results),
        'budget_exhausted': budget_exhausted,
        'mutants': mutant_results,
        'classification_counts': counts,
        'valid_executed': valid,
        'mutation_score': score,
        'mutation_score_grade': grade,
        'thresholds': {
            'score_strong': 0.8, 'score_adequate': 0.6, 'score_weak': 0.4,
            'note': ('Tentative per-IP calibration band; no sample is rejected solely by '
                     'this score.  Distribution across the pilot IPs determines the final '
                     'tiered thresholds.'),
        },
        'limitations': [
            'Single-site textual mutants do not cover every functional behavior.',
            'Surviving mutants are undetected, not proven equivalent.',
            'Compile and infrastructure failures do not count as functional detections.',
            'Mutation score calibrates the functional checker; mutants are never samples.',
            'Line/branch/FSM coverage is not inferred from functional scenario counters.',
        ],
        'benchmark_admitted': False,
    }
    (logs / 'functional_mutation.json').write_text(json.dumps(report, indent=2) + '\n')
    return report
