import csv
import json
from pathlib import Path

from scripts.summarize_experiment import classify, failure_bucket


def write_experiment(root: Path) -> None:
    (root / 'baselines' / 'b1').mkdir(parents=True)
    (root / 'baselines' / 'b1' / 'manifest.json').write_text(
        json.dumps({'sample_id': 'ip-one'}))
    rows = [
        {'source': 'src', 'ip': 'one', 'configuration': 'default', 'contract_id': 'ctr_1',
         'cwe_id': 'CWE-1', 'status': 'cvr_candidate', 'failure_stage': '',
         'failure_reason': '', 'trajectory_path': 'runs/one', 'benchmark_path': 'bench',
         'replay_status': 'passed', 'review_status': 'unreviewed', 'baseline_id': 'b1',
         'sample_id': 'smp_1'},
        {'source': 'src', 'ip': 'two', 'configuration': 'default', 'contract_id': 'ctr_2',
         'cwe_id': 'CWE-2', 'status': 'failed', 'failure_stage': 'A3',
         'failure_reason': 'challenge_not_detected', 'trajectory_path': 'logs/failed/two',
         'benchmark_path': '', 'replay_status': 'not_run', 'review_status': 'unreviewed',
         'baseline_id': 'b2', 'sample_id': 'smp_2'},
    ]
    with (root / 'index.csv').open('w', newline='') as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    (root / 'run.json').write_text(json.dumps({'samples': [
        {'source': 'src', 'sample_id': 'ip-one', 'top_module': 'one'},
        {'source': 'src', 'sample_id': 'ip-two', 'top_module': 'two'},
    ]}))


def test_summary_counts_ip_level_and_branch_level(tmp_path):
    write_experiment(tmp_path)
    rows = list(csv.DictReader((tmp_path / 'index.csv').open()))
    report = classify(rows, json.loads((tmp_path / 'run.json').read_text())['samples'], tmp_path)
    assert report['total_ips'] == 2
    assert report['successful_ips'] == 1
    assert report['ip_success_rate'] == 0.5
    assert report['contract_branches'] == 2
    assert report['contract_successes'] == 1
    assert report['failure_buckets']['A3_challenge_checkpoint'] == 1


def test_failure_bucket_separates_baseline_and_challenge():
    assert failure_bucket('A3', 'baseline_function_not_passed') == 'A3_baseline_checkpoint'
    assert failure_bucket('A3', 'challenge_not_detected') == 'A3_challenge_checkpoint'
    assert failure_bucket('A4', 'no_functionally_preserving_mutation_available') == \
        'A4_no_valid_mutation'
