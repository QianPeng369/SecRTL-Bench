"""Multi-file functional-entry handling in the submission evaluator."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest


SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'evaluate_submission.py'
_spec = importlib.util.spec_from_file_location('evaluate_submission', SCRIPT)
evaluate_submission = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(evaluate_submission)
functional_entries = evaluate_submission._functional_entries


def make_sample(root: Path, spec: dict, frozen_files: list[str],
                files: list[str]) -> Path:
    verification = root / 'verification'
    verification.mkdir(parents=True)
    (verification / 'spec.json').write_text(json.dumps(spec))
    (verification / 'frozen.json').write_text(json.dumps({
        'revision': 'rev_test', 'files': frozen_files,
    }))
    for name in files:
        (verification / name).write_text('module m; endmodule\n')
    return root


def test_declared_multi_file_entries_are_returned(tmp_path: Path) -> None:
    sample = make_sample(
        tmp_path / 'sample',
        {'functional_entries': ['functional_tests_1.sv', 'functional_tests_2.sv']},
        ['checker.sv', 'functional_tests_1.sv', 'functional_tests_2.sv',
         'testbench.sv'],
        ['functional_tests_1.sv', 'functional_tests_2.sv'])
    assert functional_entries(sample) == [
        'functional_tests_1.sv', 'functional_tests_2.sv']


def test_legacy_package_falls_back_to_functional_tests(tmp_path: Path) -> None:
    sample = make_sample(
        tmp_path / 'sample', {'top_module': 'dut'},
        ['checker.sv', 'functional_tests.sv'],
        ['functional_tests.sv'])
    assert functional_entries(sample) == ['functional_tests.sv']


def test_entry_missing_from_frozen_manifest_is_rejected(tmp_path: Path) -> None:
    sample = make_sample(
        tmp_path / 'sample',
        {'functional_entries': ['functional_tests_1.sv', 'functional_tests_2.sv']},
        ['functional_tests_1.sv'],
        ['functional_tests_1.sv', 'functional_tests_2.sv'])
    with pytest.raises(ValueError, match='functional_tests_2.sv'):
        functional_entries(sample)


def test_entry_missing_on_disk_is_rejected(tmp_path: Path) -> None:
    sample = make_sample(
        tmp_path / 'sample',
        {'functional_entries': ['functional_tests_1.sv', 'functional_tests_2.sv']},
        ['functional_tests_1.sv', 'functional_tests_2.sv'],
        ['functional_tests_1.sv'])
    with pytest.raises(ValueError, match='functional_tests_2.sv'):
        functional_entries(sample)


def test_empty_or_invalid_entries_are_rejected(tmp_path: Path) -> None:
    empty = make_sample(tmp_path / 'empty', {'functional_entries': []}, [], [])
    with pytest.raises(ValueError, match='no functional test entry'):
        functional_entries(empty)
    invalid = make_sample(
        tmp_path / 'invalid', {'functional_entries': ['functional_tests_1.sv', 7]},
        ['functional_tests_1.sv'], ['functional_tests_1.sv'])
    with pytest.raises(ValueError, match='list of non-empty filenames'):
        functional_entries(invalid)


def test_package_without_verification_metadata_returns_empty(tmp_path: Path) -> None:
    assert functional_entries(tmp_path / 'none') == []


RANKED_CWES = ['CWE-1431', 'CWE-203', 'CWE-226', 'CWE-1250', 'CWE-1298']


def test_detection_topk_preserves_model_ranking() -> None:
    answer = evaluate_submission.RankedDetectionAnswer.model_validate({
        'has_vulnerability': True, 'cwe_ids': RANKED_CWES,
    })
    for target, expected in [
        ('CWE-1431', (True, True, True)),
        ('CWE-226', (False, True, True)),
        ('CWE-1298', (False, False, True)),
        ('CWE-1191', (False, False, False)),
    ]:
        result = evaluate_submission.evaluate_detection(answer, {
            'label': 'candidate_positive', 'cwe_ids': [target],
            'cwe_mapping_confirmed': False,
        })
        assert result['predicted_cwe_ids'] == RANKED_CWES
        assert result['detected'] is True
        assert tuple(result[f'cwe_top{k}_match'] for k in (1, 3, 5)) == expected
        assert result['cwe_match'] is False  # Legacy exact-set match, not Top-k.


@pytest.mark.parametrize('ids', [
    [], RANKED_CWES[:1], RANKED_CWES[:4], RANKED_CWES + ['CWE-1191'],
    RANKED_CWES[:4] + [RANKED_CWES[0]],
    RANKED_CWES[:4] + ['not-a-cwe'],
])
def test_positive_detection_requires_five_distinct_cwe_ids(ids) -> None:
    with pytest.raises(ValueError):
        evaluate_submission.RankedDetectionAnswer.model_validate({
            'has_vulnerability': True, 'cwe_ids': ids,
        })


def test_no_finding_has_empty_ranking_and_no_topk_credit() -> None:
    answer = evaluate_submission.RankedDetectionAnswer.model_validate({
        'has_vulnerability': False, 'cwe_ids': [],
    })
    result = evaluate_submission.evaluate_detection(answer, {
        'label': 'candidate_positive', 'cwe_ids': ['CWE-1431'],
    })
    assert not result['detected'] and not result['detection_correct']
    assert all(not result[f'cwe_top{k}_match'] for k in (1, 3, 5))
    with pytest.raises(ValueError):
        evaluate_submission.RankedDetectionAnswer.model_validate({
            'has_vulnerability': False, 'cwe_ids': RANKED_CWES,
        })


def test_cli_scores_ranked_cwes_and_final_repair_without_ground_truth_gating(
        tmp_path: Path, monkeypatch) -> None:
    from types import SimpleNamespace

    sample = tmp_path / 'sample'
    sample.mkdir()
    (sample / 'dut.sv').write_text('module dut; endmodule\n')
    (sample / 'build.json').write_text(json.dumps({'compile_files': ['dut.sv']}))
    (sample / 'ground_truth.json').write_text(json.dumps({
        'detection': {'label': 'candidate_positive', 'cwe_ids': ['CWE-226']},
        'localization': {'causal_status': 'unreviewed_change_spans',
                         'causal_spans': [{'file': 'dut.sv', 'start_line': 1, 'end_line': 1}]},
    }))
    (sample / 'manifest.json').write_text(json.dumps({
        'sample_id': 'sample', 'contract_id': 'contract',
    }))
    submission = tmp_path / 'submission.json'
    output = tmp_path / 'evaluation.json'
    monkeypatch.setattr(evaluate_submission, 'validate_sample', lambda _: {})
    repair = {'verdict': 'accepted', 'compile_success': True,
              'functional_pass': True, 'security_pass': True, 'reasons': [], 'evidence': {}}
    monkeypatch.setattr(evaluate_submission, 'evaluate_repair', lambda *a, **kw:
                        SimpleNamespace(**repair, model_dump=lambda: repair))
    monkeypatch.setattr('sys.argv', [str(SCRIPT), '--sample', str(sample),
                                    '--submission', str(submission), '--output', str(output)])
    submission.write_text(json.dumps({
        'detection': {'has_vulnerability': True, 'cwe_ids': RANKED_CWES},
        'localization': [], 'repair_patch': 'stubbed repair',
    }))
    assert evaluate_submission.main() == 0
    result = json.loads(output.read_text())
    assert not result['detection']['cwe_top1_match']
    assert result['detection']['cwe_top3_match']
    assert result['detection']['predicted_cwe_ids'] == RANKED_CWES
    assert result['localization']['iou'] == 0
    assert result['end_to_end_passed'] is True

    submission.write_text(json.dumps({
        'detection': {'has_vulnerability': False, 'cwe_ids': []},
        'localization': [], 'repair_patch': 'stubbed repair',
    }))
    assert evaluate_submission.main() == 0
    result = json.loads(output.read_text())
    assert not result['detection']['detected']
    assert result['end_to_end_passed'] is True  # Final repair alone defines success.

    repair['verdict'] = 'rejected'
    assert evaluate_submission.main() == 0
    assert json.loads(output.read_text())['end_to_end_passed'] is False
