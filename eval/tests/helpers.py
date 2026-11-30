"""Shared evaluation capsules and fake clients; no external services."""
from __future__ import annotations

import copy
import json
from types import SimpleNamespace

from eval.core.common import read_json, write_json
from eval.core.configuration import load_config

CWES = ['CWE-1431', 'CWE-203', 'CWE-226', 'CWE-1250', 'CWE-1298']
DETECTION = {'detection': {'has_vulnerability': True, 'cwe_ids': CWES, 'confidence': 'high'}}
LOCATION = {'localization': [{'file': 'rtl/dut.v', 'start_line': 2, 'end_line': 2}]}
REPAIR = {'repair': {'edits': [{'file': 'rtl/dut.v', 'old': 'assign y = x;',
                              'new': 'assign y = x & enabled;'}]}}
ABSTRACT_REQUIREMENT = (
    'The memory interface shall preserve stored data unless a valid accepted write '
    'requests a change, and each accepted update shall affect only its intended '
    'storage scope.'
)
PRIVATE_REQUIREMENT_FIELDS = ('normal_behavior', 'security_property', 'threat_model',
                              'environment_assumptions', 'verification_scope')
PRIVATE_REQUIREMENT_VALUES = ('SECRET_NORMAL_BEHAVIOR', 'SECRET_TARGET_REQUIREMENT',
                              'SECRET_THREAT_MODEL', 'SECRET_ENVIRONMENT', 'SECRET_SCOPE')


def add_prepared_requirement(contract, text=ABSTRACT_REQUIREMENT):
    """Add the public requirement used by model-visible contexts."""
    from eval.core.requirements import FIELD
    contract[FIELD] = text
    return contract


def assert_private_requirement_fields_absent(value):
    text = json.dumps(value)
    for field in PRIVATE_REQUIREMENT_FIELDS:
        assert '"' + field + '"' not in text
    for secret in PRIVATE_REQUIREMENT_VALUES:
        assert secret not in text
    assert '"provenance"' not in text
    assert '/private/preparation-artifacts' not in text


def capsule(tmp_path, monkeypatch):
    root = tmp_path / 'dataset'
    s = root / 'benchmarks' / 'ip' / 'branch'
    (s / 'rtl').mkdir(parents=True)
    (s / 'rtl/dut.v').write_text('module dut;\nassign y = x;\nendmodule\n')
    build = {'top_module': 'dut', 'compile_files': ['rtl/dut.v'], 'header_files': [],
             'resources': [], 'include_dirs': ['rtl'], 'languages': ['Verilog'],
             'parameters': {}, 'simulation_backend': 'iverilog', 'iverilog': {}, 'verilator': {}}
    contract = add_prepared_requirement({
        'cwe_id': 'CWE-1431', 'normal_behavior': ['SECRET_NORMAL_BEHAVIOR'],
        'security_property': 'SECRET_TARGET_REQUIREMENT', 'threat_model': 'SECRET_THREAT_MODEL',
        'environment_assumptions': ['SECRET_ENVIRONMENT'], 'verification_scope': 'SECRET_SCOPE'})
    truth = {'detection': {'label': 'candidate_positive', 'cwe_ids': ['CWE-1431']},
             'localization': {'causal_status': 'unreviewed_change_spans',
                              'causal_spans': LOCATION['localization']}}
    for name, obj in [('manifest.json', {'sample_id': 'sample', 'contract_id': 'contract'}),
                      ('build.json', build), ('contract.json', contract),
                      ('assets.json', {'function': 'NORMAL_FUNCTION'}), ('ground_truth.json', truth)]:
        write_json(s / name, obj)
    monkeypatch.setattr('eval.core.data.validate_sample', lambda path: read_json(path / 'manifest.json'))
    catalog = tmp_path / 'cwes.json'
    write_json(catalog, {'weakness': [
        {'cwe_id': cwe, 'name': 'Hardware ' + cwe, 'description': 'dut normal threat',
         'potential mitigations': 'PRIVATE_MITIGATION'} for cwe in CWES]})
    config = load_config()
    config.update(dataset=str(root), output_root=str(tmp_path / 'outputs'))
    config['knowledge'] = {'path': str(catalog), 'mode': 'full'}
    config['llm'].update(model='mock-model', api_key='SECRET_API_KEY')
    return s, config


class FakeLLM:
    def __init__(self, no_finding=False, bad_stage=None):
        self.requests = []
        self.no_finding = no_finding
        self.bad_stage = bad_stage

    def __call__(self, config, messages):
        payload = json.loads(messages[1]['content'])
        title = payload['output_schema']['title']
        stage = {'DetectionOutput': 'detection', 'LocalizationOutput': 'localization',
                 'RepairOutput': 'repair'}[title]
        self.requests.append((stage, payload))
        if stage == self.bad_stage:
            raise RuntimeError('provider error containing SECRET_API_KEY')
        output = copy.deepcopy({'detection': DETECTION, 'localization': LOCATION,
                                'repair': REPAIR}[stage])
        if stage == 'localization':
            output['localization'][0].update(source_excerpt='assign y = x;',
                                             start_line=1, end_line=1)
        if self.no_finding and stage == 'detection':
            output = {'detection': {'has_vulnerability': False, 'cwe_ids': []}}
        return {'output': output, 'usage': {'prompt_tokens': 10, 'completion_tokens': 5}, 'attempts': 1}


def repair_ok(*args, **kwargs):
    d = {'verdict': 'accepted', 'compile_success': True, 'functional_pass': True,
         'security_pass': True, 'patch_applied': True, 'evidence': {}}
    return SimpleNamespace(model_dump=lambda: d)
