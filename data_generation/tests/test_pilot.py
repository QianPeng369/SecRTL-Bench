"""Integration checks use actual local RTL, without mutating corpus inputs."""
import json
from pathlib import Path

import pytest

from rtlbench.config import load_config
from rtlbench.workflow.pilot import run_analysis

SID = 'systemcaes--wb_aes_controller--56bb51de445de14c'


def test_pilot_build_and_resume(tmp_path):
    config = load_config()
    output = tmp_path / 'analysis'
    state = run_analysis(config, SID, output)
    assert state['status'] == 'passed'
    assert not state['benchmark_admitted']
    build = json.loads((output / 'build_result.json').read_text())
    assert build['evidence_level'] == 'build_only'
    assert build['property_result'] == 'not_run'
    assert build['functional_result'] == 'not_run'
    before = (output / 'verification/logs/build/run.json').read_bytes()
    resumed = run_analysis(config, SID, output, resume=True)
    assert resumed == state
    assert (output / 'verification/logs/build/run.json').read_bytes() == before
    catalog = json.loads((output / 'cwe_candidates.json').read_text())
    assert len(catalog['catalog_ids']) == 110
    assert catalog['unretrieved_status'] == 'not_evaluated'


def test_resume_rejects_changed_rtl(tmp_path):
    config = load_config()
    output = tmp_path / 'analysis'
    run_analysis(config, SID, output)
    source = output / 'rtl/rtl/wb_aescontroller.v'
    source.write_text(source.read_text() + '\n// changed test workspace\n')
    with pytest.raises(ValueError, match='workspace bytes changed'):
        run_analysis(config, SID, output, resume=True)
