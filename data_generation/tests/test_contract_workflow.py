import json
import pytest

from rtlbench.dataset.corpus import sha256
from rtlbench.workflow.contract import run_contract_assessment


def setup(root):
    workspace = root / 'rtl'
    workspace.mkdir()
    (workspace / 'dut.sv').write_text('module dut; endmodule\n')
    values = {
        'ip.json': {'payload_hashes': {'dut.sv': sha256(workspace / 'dut.sv')},
                    'build': {'compile_files': ['dut.sv']}},
        'assets.json': {'assets': []},
        'cwe_candidates.json': {'candidates': [{'cwe_id': 'CWE-200'}]},
    }
    for name, value in values.items():
        (root / name).write_text(json.dumps(value))


def client(*args, **kwargs):
    kwargs['consume_attempt']()
    return {'output': {'cwe_id': 'CWE-200', 'status': 'needs_context',
                       'reason': 'No supported contract'}, 'attempts': 1, 'events': []}


def test_assessment_is_persisted_without_admission(tmp_path):
    setup(tmp_path)
    output = tmp_path / 'assessment'
    state = run_contract_assessment({}, tmp_path, 'CWE-200', output, client=client)
    assert state['assessment_status'] == 'needs_context'
    assert state['benchmark_admitted'] is False
    assert json.loads((tmp_path / 'a2_transport_budget.json').read_text()) == {'A2_transport': 1}
    saved = json.loads((output / 'assessment.json').read_text())
    assert saved['source_hashes']['dut.sv'] == sha256(tmp_path / 'rtl/dut.sv')
    with pytest.raises(FileExistsError):
        run_contract_assessment({}, tmp_path, 'CWE-200', output, client=client)


def test_changed_source_is_rejected_before_request(tmp_path):
    setup(tmp_path)
    (tmp_path / 'rtl/dut.sv').write_text('changed')
    with pytest.raises(ValueError, match='changed'):
        run_contract_assessment({}, tmp_path, 'CWE-200', tmp_path / 'assessment', client=client)
    assert not (tmp_path / 'a2_transport_budget.json').exists()


def test_failure_state_does_not_store_provider_contents(tmp_path):
    setup(tmp_path)
    def failed(*args, **kwargs):
        kwargs['consume_attempt']()
        raise RuntimeError('secret provider contents')
    output = tmp_path / 'assessment'
    with pytest.raises(RuntimeError):
        run_contract_assessment({}, tmp_path, 'CWE-200', output, client=failed)
    text = (output / 'state.json').read_text()
    assert 'secret' not in text
    assert json.loads(text)['status'] == 'failed'
