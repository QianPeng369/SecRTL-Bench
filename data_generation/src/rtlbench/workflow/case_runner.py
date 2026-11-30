"""Durable deterministic C/V/R case coordination."""
from __future__ import annotations

import json
from pathlib import Path

from rtlbench.ground_truth import build_ground_truth
from rtlbench.schemas import RunResult
from rtlbench.verification.package import verify_package
from rtlbench.verification.worker import run_package
from rtlbench.workflow.controller import Controller, TERMINAL


_PHASES = ('C', 'V', 'R')


def _path(value: Path | str) -> Path:
    return Path(value).resolve()


def _separate(package_root: Path, case_dir: Path, roots: dict[str, Path]) -> None:
    values = [package_root.resolve(), case_dir.resolve(),
              *(path.resolve() for path in roots.values())]
    for index, left in enumerate(values):
        for right in values[index + 1:]:
            if left == right or left in right.parents or right in left.parents:
                raise ValueError('Package, case and C/V/R roots must be separate workspaces')


def _result_usable(report: dict) -> bool:
    result = report.get('result') if isinstance(report, dict) else None
    if not isinstance(result, dict):
        return False
    try:
        validated = RunResult.model_validate(result)
    except Exception:
        return False
    if validated.execution_status != 'completed':
        return False
    return (
        validated.property_result not in {'inconclusive', 'not_run'}
        and validated.functional_result not in {'inconclusive', 'not_run'}
    )


class CaseRunner:
    """Run deterministic C/V/R phases while preserving durable case state."""

    def __init__(self, case_dir: Path, *, max_attempts=5, max_total=50):
        self.case_dir = _path(case_dir)
        self.controller = Controller(self.case_dir, max_attempts=max_attempts,
                                     max_total=max_total)

    def _write_json(self, name: str, value: dict) -> None:
        path = self.case_dir / name
        temporary = path.with_suffix(path.suffix + '.tmp')
        temporary.write_text(json.dumps(value, indent=2) + '\n')
        temporary.replace(path)

    def _persist_metadata(self, package_revision: str) -> None:
        current = self.controller.state()
        saved = current.get('package_revision')
        if saved is not None and saved != package_revision:
            raise ValueError('Case package revision changed')
        if saved is None:
            self.controller.set_state(package_revision=package_revision,
                                      benchmark_admitted=False)

    def _allocate_phase_attempt(self, stage: str) -> Path:
        attempts = self.case_dir / 'verification' / stage.lower() / 'attempts'
        attempts.mkdir(parents=True, exist_ok=True)
        index = 1
        while True:
            attempt = attempts / f'attempt-{index:06d}'
            try:
                attempt.mkdir()
                return attempt
            except FileExistsError:
                index += 1

    def _phase(self, stage: str, package_root: Path, dut_root: Path, build: dict,
               tools: Path, expected_revision: str, timeout: int) -> dict:
        if stage not in _PHASES:
            raise ValueError('Unknown execution phase')
        existing = self.controller.phase_result(stage)
        if existing is not None:
            if existing.get('package_revision') != expected_revision:
                raise ValueError('Persisted phase package revision mismatch')
            report = existing.get('report')
            if not _result_usable(report):
                raise RuntimeError(f'Persisted {stage} phase is incomplete')
            return existing
        self.controller.begin_phase(stage)
        attempt_logs = self._allocate_phase_attempt(stage)
        try:
            report = run_package(
                package_root, dut_root, build, tools, attempt_logs,
                expected_revision=expected_revision, timeout=timeout,
            )
            self.controller.save_phase_result(stage, {
                'package_revision': expected_revision,
                'report': report,
                'benchmark_admitted': False,
            })
            if not _result_usable(report):
                result = report.get('result') if isinstance(report, dict) else None
                execution_status = result.get('execution_status') if isinstance(result, dict) else None
                self.controller.record_diagnostic(stage, {
                    'execution_status': execution_status,
                    'reason': 'phase_execution_incomplete',
                })
                self.controller.finish('failed', stage=stage,
                                       failure_reason='phase_execution_incomplete')
                raise RuntimeError('C/V/R phase execution incomplete')
            return self.controller.phase_result(stage)
        except Exception as exc:
            if self.controller.state()['status'] not in TERMINAL:
                self.controller.record_diagnostic(stage, {
                    'error_type': type(exc).__name__, 'reason': str(exc),
                })
                self.controller.finish('failed', stage=stage,
                                       failure_reason=type(exc).__name__)
            raise

    def run(
        self,
        package_root: Path,
        roots: dict[str, Path],
        build: dict,
        tools: Path,
        *,
        expected_revision: str,
        localization: dict | None = None,
        repair: dict | None = None,
        candidate: bool = True,
        causality: dict | None = None,
        timeout: int = 60,
    ) -> dict:
        """Execute missing C/V/R phases and optionally assemble candidate truth."""
        if set(roots) != set(_PHASES):
            raise ValueError('C/V/R roots must contain exactly C, V and R')
        package_root = _path(package_root)
        roots = {key: _path(value) for key, value in roots.items()}
        _separate(package_root, self.case_dir, roots)
        verify_package(package_root, expected_revision)
        self._persist_metadata(expected_revision)

        phase_values = {}
        for stage in _PHASES:
            value = self._phase(
                stage, package_root, roots[stage], build, _path(tools),
                expected_revision, timeout,
            )
            phase_values[stage] = value
            if stage != 'R' and self.controller.state()['status'] not in TERMINAL:
                self.controller.advance(stage, next_stage=_PHASES[_PHASES.index(stage) + 1])

        result = {
            'package_revision': expected_revision,
            'C': phase_values['C'], 'V': phase_values['V'], 'R': phase_values['R'],
            'benchmark_admitted': False,
        }
        if localization is not None or repair is not None:
            if not isinstance(localization, dict) or not isinstance(repair, dict):
                raise TypeError('Localization and repair evidence must be objects')
            contract = json.loads((package_root / 'contract.json').read_text())
            result['ground_truth'] = build_ground_truth(
                contract=contract,
                c_result=phase_values['C']['report']['result'],
                v_result=phase_values['V']['report']['result'],
                r_result=phase_values['R']['report']['result'],
                localization=localization, repair=repair, candidate=candidate,
                causality=causality,
            )
            self._write_json('ground_truth.json', result['ground_truth'])
        self._write_json('case_result.json', result)
        self.controller.finish('passed', stage='R')
        return result

    def resume(self, *args, **kwargs) -> dict:
        return self.run(*args, **kwargs)
