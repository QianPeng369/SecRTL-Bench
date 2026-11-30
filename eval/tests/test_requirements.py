"""Abstract requirements are prepared offline and never fall back to private inputs."""
from __future__ import annotations

import copy
import hashlib
import json

import pytest

from eval.core.common import read_json, write_json
from eval.core.data import Catalog, Sample
from eval.core.requirements import (
    FIELD, VERSION, get_requirement, prepare_requirements,
    source_digest, source_fields,
)
from eval.tests.helpers import (
    ABSTRACT_REQUIREMENT, PRIVATE_REQUIREMENT_VALUES, add_prepared_requirement, capsule,
)


class RequirementLLM:
    def __init__(self, approved=True, text=ABSTRACT_REQUIREMENT, rejection_reason='Too specific.'):
        self.requests = []
        self.approved = approved
        self.text = text
        self.rejection_reason = rejection_reason

    def __call__(self, config, messages):
        payload = json.loads(messages[1]['content'])
        self.requests.append((copy.deepcopy(messages), payload))
        if 'proposed_requirement' in payload:
            output = {'approved': self.approved,
                      'reason': ('Supported asset and observable security behavior without code locations.'
                                 if self.approved else self.rejection_reason)}
        else:
            output = {'security_requirement': self.text}
        return {'output': output, 'usage': {'prompt_tokens': 10, 'completion_tokens': 4}}


def preparation_capsule(tmp_path, monkeypatch, prepared=False):
    sample, config = capsule(tmp_path, monkeypatch)
    contract = read_json(sample / 'contract.json')
    if not prepared:
        contract.pop(FIELD)
        write_json(sample / 'contract.json', contract)
    manifest = read_json(sample / 'manifest.json')
    manifest['files'] = {
        name: hashlib.sha256((sample / name).read_bytes()).hexdigest()
        for name in ('contract.json', 'build.json', 'assets.json', 'ground_truth.json', 'rtl/dut.v')
    }
    write_json(sample / 'manifest.json', manifest)

    def validate_hashes(path):
        manifest = read_json(path / 'manifest.json')
        for name, sha in manifest['files'].items():
            assert hashlib.sha256((path / name).read_bytes()).hexdigest() == sha
        return manifest

    monkeypatch.setattr('eval.core.requirements.validate_sample', validate_hashes)
    return sample, config


def dataset_bytes(sample):
    return {p.relative_to(sample).as_posix(): p.read_bytes()
            for p in sample.rglob('*') if p.is_file()}


def test_preparation_uses_only_two_sources_and_stores_reviewed_requirement(tmp_path, monkeypatch):
    sample, config = preparation_capsule(tmp_path, monkeypatch)
    original = read_json(sample / 'contract.json')
    previous_manifest = read_json(sample / 'manifest.json')
    fake = RequirementLLM()
    output = prepare_requirements(config, output=tmp_path / 'prepare', client=fake)
    report = read_json(output / 'report.json')
    assert report['samples'][0]['status'] == 'completed'
    assert len(fake.requests) == 2
    for messages, payload in fake.requests:
        assert payload['source'] == {key: original[key]
                                     for key in ('threat_model', 'security_property')}
        encoded = json.dumps(messages)
        for secret in (PRIVATE_REQUIREMENT_VALUES[0], *PRIVATE_REQUIREMENT_VALUES[3:],
                       'rtl/dut.v', 'CWE-1431', 'NORMAL_FUNCTION'):
            assert secret not in encoded
    assert fake.requests[1][1]['proposed_requirement'] == ABSTRACT_REQUIREMENT
    contract = read_json(sample / 'contract.json')
    assert get_requirement(contract) == ABSTRACT_REQUIREMENT
    assert {key: value for key, value in contract.items()
            if key != FIELD} == original
    assert FIELD == 'security_requirement'
    assert 'evaluation_security_requirement' not in contract
    assert 'evaluation_security_requirement_provenance' not in contract
    artifact = output / 'samples' / 'ip__branch'
    saved = read_json(artifact / 'requirement.json')
    assert saved[FIELD] == ABSTRACT_REQUIREMENT
    provenance = saved['provenance']
    assert provenance['version'] == VERSION
    assert VERSION == 'abstract-security-requirement-v3'
    assert provenance['model'] == 'mock-model'
    assert provenance['generated_at']
    assert provenance['review_passed'] is True
    assert provenance['source_sha256'] == source_digest(original)
    assert provenance['artifact_dir'] == str(artifact)
    assert (artifact / 'stages/security_requirement/messages.json').is_file()
    assert (artifact / 'stages/requirement_review/messages.json').is_file()
    manifest = read_json(sample / 'manifest.json')
    assert manifest['files']['contract.json'] == hashlib.sha256(
        (sample / 'contract.json').read_bytes()).hexdigest()
    assert manifest['files']['contract.json'] != previous_manifest['files']['contract.json']
    previous_manifest['files']['contract.json'] = manifest['files']['contract.json']
    assert manifest == previous_manifest
    assert 'SECRET_API_KEY' not in (output / 'report.json').read_text()


@pytest.mark.parametrize('reason', [
    'Too specific.',
    'The requirement is interchangeable and omits a discriminating security obligation.',
    'The requirement invents requester privileges absent from the two source fields.',
])
def test_rejected_requirement_keeps_entire_capsule_unchanged(tmp_path, monkeypatch, reason):
    sample, config = preparation_capsule(tmp_path, monkeypatch)
    before = dataset_bytes(sample)
    fake = RequirementLLM(approved=False, rejection_reason=reason)
    output = prepare_requirements(config, output=tmp_path / 'rejected', client=fake)
    record = read_json(output / 'report.json')['samples'][0]
    assert record['status'] == 'failed'
    assert 'rejected' in record['error']
    assert len(fake.requests) == 6
    for _, payload in fake.requests[2::2]:
        assert payload['revision_feedback'] == {
            'previous_requirement': ABSTRACT_REQUIREMENT, 'rejection_reason': reason}
    assert dataset_bytes(sample) == before


def test_local_rejection_is_revised_before_review_and_persistence(tmp_path, monkeypatch):
    sample, config = preparation_capsule(tmp_path, monkeypatch)
    original = read_json(sample / 'contract.json')
    before = dataset_bytes(sample)
    rejected_text = 'The memory interface shall protect the secret_register value.'

    class RevisedRequirementLLM(RequirementLLM):
        def __call__(self, config, messages):
            assert dataset_bytes(sample) == before
            self.text = rejected_text if not self.requests else ABSTRACT_REQUIREMENT
            return super().__call__(config, messages)

    fake = RevisedRequirementLLM()
    output = prepare_requirements(config, output=tmp_path / 'revised', client=fake)
    record = read_json(output / 'report.json')['samples'][0]
    assert record['status'] == 'completed'
    assert record['generation_attempts'] == 2
    assert len(fake.requests) == 3
    assert 'revision_feedback' not in fake.requests[0][1]
    feedback = fake.requests[1][1]['revision_feedback']
    assert feedback['previous_requirement'] == rejected_text
    assert feedback['rejection_reason']
    assert fake.requests[2][1]['proposed_requirement'] == ABSTRACT_REQUIREMENT
    for _, payload in fake.requests:
        assert payload['source'] == {key: original[key]
                                     for key in ('threat_model', 'security_property')}
    artifacts = output / 'samples/ip__branch/stages'
    assert (artifacts / 'security_requirement_2/messages.json').is_file()
    assert (artifacts / 'requirement_review_2/messages.json').is_file()
    assert not (artifacts / 'requirement_review').exists()
    assert get_requirement(read_json(sample / 'contract.json')) == ABSTRACT_REQUIREMENT


@pytest.mark.parametrize('failure', ['api', 'format'])
def test_api_and_format_errors_do_not_retry_semantic_generation(tmp_path, monkeypatch, failure):
    sample, config = preparation_capsule(tmp_path, monkeypatch)
    before = dataset_bytes(sample)
    requests = []

    def failing_client(config, messages):
        requests.append(messages)
        if failure == 'api':
            raise RuntimeError('Provider failed')
        return {'output': {'security_requirement': []}, 'usage': {'prompt_tokens': 10}}

    output = prepare_requirements(config, output=tmp_path / failure, client=failing_client)
    assert read_json(output / 'report.json')['samples'][0]['status'] == 'failed'
    assert len(requests) == 1
    assert dataset_bytes(sample) == before


def test_dry_run_writes_reviewable_prompt_without_api_or_dataset_changes(tmp_path, monkeypatch):
    sample, config = preparation_capsule(tmp_path, monkeypatch)
    before = dataset_bytes(sample)
    fake = RequirementLLM()
    output = prepare_requirements(config, output=tmp_path / 'dry', dry_run=True, client=fake)
    record = read_json(output / 'report.json')['samples'][0]
    assert record['status'] == 'prepared'
    assert not fake.requests
    assert list(output.glob('samples/*/initial_messages.json'))
    assert dataset_bytes(sample) == before


def test_prepared_requirement_cache_skips_api_unless_forced(tmp_path, monkeypatch):
    sample, config = preparation_capsule(tmp_path, monkeypatch, prepared=True)
    before = dataset_bytes(sample)
    fake = RequirementLLM()
    skipped = prepare_requirements(config, output=tmp_path / 'cached', client=fake)
    assert read_json(skipped / 'report.json')['samples'][0]['status'] == 'skipped'
    assert not fake.requests
    assert dataset_bytes(sample) == before
    regenerated = prepare_requirements(config, output=tmp_path / 'forced', force=True, client=fake)
    assert read_json(regenerated / 'report.json')['samples'][0]['status'] == 'completed'
    assert len(fake.requests) == 2
    assert get_requirement(read_json(sample / 'contract.json')) == ABSTRACT_REQUIREMENT


def test_changed_sources_keep_cached_requirement_until_forced(tmp_path, monkeypatch):
    sample, config = preparation_capsule(tmp_path, monkeypatch, prepared=True)
    contract = read_json(sample / 'contract.json')
    contract['security_property'] = 'CHANGED_PRIVATE_SECURITY_PROPERTY'
    write_json(sample / 'contract.json', contract)
    manifest = read_json(sample / 'manifest.json')
    manifest['files']['contract.json'] = hashlib.sha256((sample / 'contract.json').read_bytes()).hexdigest()
    write_json(sample / 'manifest.json', manifest)
    assert get_requirement(contract) == ABSTRACT_REQUIREMENT
    before = dataset_bytes(sample)
    fake = RequirementLLM()
    output = prepare_requirements(config, output=tmp_path / 'cached_changed', client=fake)
    assert read_json(output / 'report.json')['samples'][0]['status'] == 'skipped'
    assert not fake.requests
    assert dataset_bytes(sample) == before
    forced = prepare_requirements(config, output=tmp_path / 'forced_changed', force=True, client=fake)
    assert read_json(forced / 'report.json')['samples'][0]['status'] == 'completed'
    assert len(fake.requests) == 2
    assert fake.requests[0][1]['source']['security_property'] == contract['security_property']
    saved = read_json(forced / 'samples/ip__branch/requirement.json')
    assert saved['provenance']['source_sha256'] == source_digest(contract)
    assert get_requirement(read_json(sample / 'contract.json')) == ABSTRACT_REQUIREMENT


def test_failed_post_write_validation_restores_contract_and_manifest(tmp_path, monkeypatch):
    sample, config = preparation_capsule(tmp_path, monkeypatch)
    before = dataset_bytes(sample)
    validations = []

    def reject_updated_contract(path):
        validations.append(path)
        if FIELD in read_json(path / 'contract.json'):
            raise ValueError('Post-write validation rejected sample')
        return read_json(path / 'manifest.json')

    monkeypatch.setattr('eval.core.requirements.validate_sample', reject_updated_contract)
    output = prepare_requirements(config, output=tmp_path / 'rollback', client=RequirementLLM())
    assert read_json(output / 'report.json')['samples'][0]['status'] == 'failed'
    assert len(validations) >= 3
    assert dataset_bytes(sample) == before


@pytest.mark.parametrize('mutation', [
    lambda c: c.pop(FIELD),
    lambda c: c.update({FIELD: None}),
    lambda c: c.update({FIELD: []}),
    lambda c: c.update({FIELD: ''}),
    lambda c: c.update({FIELD: '   '}),
    lambda c: c.update({FIELD: 'CWE-1431 must be prevented.'}),
    lambda c: c.update({FIELD: 'The memory interface shall protect secret_register.'}),
])
def test_context_never_falls_back_to_raw_requirements(tmp_path, monkeypatch, mutation):
    sample, config = capsule(tmp_path, monkeypatch)
    loaded = Sample.load(sample)
    mutation(loaded.contract)
    catalog = Catalog.from_config(config['knowledge'])
    for level in ('L1', 'L2', 'R0'):
        with pytest.raises(ValueError):
            loaded.context(level, catalog)
    for level in ('D0', 'D1', 'L0', 'E0', 'E1'):
        assert 'security_requirement' not in loaded.context(level, catalog)


def test_requirement_cache_accepts_public_text_without_private_source_fields():
    assert get_requirement({FIELD: ABSTRACT_REQUIREMENT}) == ABSTRACT_REQUIREMENT


@pytest.mark.parametrize('text', [
    'The comparator shall report unordered for NaN operands.',
    'Every rejected TileLink request shall produce an observable denial response.',
])
def test_requirement_accepts_public_terms_with_mixed_capitalization(text):
    assert get_requirement({FIELD: text}) == text


@pytest.mark.parametrize('identifier', ['recFN', 'dataBuffer', 'TileLinkPort', 'NaNFlag'])
def test_public_terms_do_not_allow_other_mixed_case_identifiers(identifier):
    with pytest.raises(ValueError, match='concrete code or label reference'):
        get_requirement({FIELD: f'The interface shall protect the {identifier} value.'})


def test_requirement_source_digest_ignores_unrelated_private_fields():
    contract = {'threat_model': 'actor', 'security_property': 'policy'}
    add_prepared_requirement(contract)
    before = source_digest(contract)
    contract.update(cwe_id='CWE-1431', normal_behavior=['changed'],
                    environment_assumptions=['changed'], verification_scope='changed')
    assert source_fields(contract) == {'threat_model': 'actor', 'security_property': 'policy'}
    assert source_digest(contract) == before
    assert get_requirement(contract) == ABSTRACT_REQUIREMENT


@pytest.mark.parametrize('text', [
    'CWE-1431 must be prevented.',
    'Protect rtl/dut.v against unauthorized use.',
    'Ensure the secret_register value is protected.',
    'The memory interface shall protect the dataBuffer value.',
    'The memory controller must protect data at line 42.',
    'The memory controller must reject a write to address 0x17.',
    'The memory controller must not change bit 7 during reset.',
    'The component shall maintain trustworthy behavior within the stated threat model.',
    'The component shall preserve confidentiality, integrity, and availability.',
    ' '.join(['memory'] * 121),
])
def test_location_leakage_or_invalid_text_exhausts_revisions_without_writing(tmp_path, monkeypatch, text):
    sample, config = preparation_capsule(tmp_path, monkeypatch)
    before = dataset_bytes(sample)
    fake = RequirementLLM(text=text)
    output = prepare_requirements(config, output=tmp_path / 'concrete', client=fake)
    assert read_json(output / 'report.json')['samples'][0]['status'] == 'failed'
    assert len(fake.requests) == 3
    for _, payload in fake.requests[1:]:
        assert payload['revision_feedback']['previous_requirement'] == text
        assert payload['revision_feedback']['rejection_reason']
    assert dataset_bytes(sample) == before


@pytest.mark.parametrize('text', [
    'The controller must distinguish successful completion from failure.',
    'The cryptographic interface shall protect confidential data from observable timing.',
    'Reads and reset events must not change stored memory data.',
    'The interface shall report detected errors accurately through externally visible status.',
    'The memory interface shall permit writes only when the requester is authorized.',
])
def test_useful_behavioral_requirements_pass_local_validation_and_independent_review(tmp_path, monkeypatch, text):
    sample, config = preparation_capsule(tmp_path, monkeypatch)
    fake = RequirementLLM(text=text)
    output = prepare_requirements(config, output=tmp_path / 'behavioral', client=fake)
    record = read_json(output / 'report.json')['samples'][0]
    assert record['status'] == 'completed'
    assert record['generation_attempts'] == 1
    assert len(fake.requests) == 2
    assert fake.requests[1][1]['proposed_requirement'] == text
    assert get_requirement(read_json(sample / 'contract.json')) == text
