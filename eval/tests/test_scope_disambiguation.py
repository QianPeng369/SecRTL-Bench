"""The hardware View constrains scope without becoming a predicted weakness."""
from __future__ import annotations

import copy
import json
import re

import pytest

from eval.core.common import LEVELS
from eval.core.data import Catalog, Sample
from eval.core.prompts import messages
from eval.tests.helpers import (
    DETECTION, LOCATION, assert_private_requirement_fields_absent, capsule,
)


def assert_scope_is_unambiguous(instruction):
    assert 'CWE-1194: Hardware Design View' in instruction
    assert 'View used only to define the search scope' in instruction
    assert 'not a specific weakness type or the target CWE label' in instruction
    assert 'select specific weakness types within this view' in instruction
    assert 'do not include CWE-1194 in cwe_ids' in instruction
    assert 'does not imply that a vulnerability exists' in instruction
    # The scope names one View, without furnishing a list of candidate answers.
    assert set(re.findall(r'CWE-\d+', instruction)) == {'CWE-1194'}


@pytest.mark.parametrize('task,level', [
    (task, level) for task, levels in LEVELS.items() for level in levels
])
def test_scope_disambiguation_follows_actual_level_inputs(tmp_path, monkeypatch, task, level):
    path, config = capsule(tmp_path, monkeypatch)
    sample = Sample.load(path)
    catalog = Catalog(config['knowledge']['path'], 5)
    context = sample.context(level, catalog)
    stage = 'detection' if task == 'end_to_end' else task
    payload = json.loads(messages(stage, context)[1]['content'])
    instruction = payload['instruction']

    if level in {'L2', 'R0'}:
        assert context['known_cwe']['cwe_id'] == 'CWE-1431'
        assert 'CWE-1194' not in instruction
    else:
        assert 'known_cwe' not in context
        assert_scope_is_unambiguous(instruction)
    if stage == 'detection':
        assert 'Do not assume one exists.' in instruction
        assert 'exactly five distinct CWE-N IDs' in instruction
    assert payload['project'] == context
    assert_private_requirement_fields_absent(payload)


@pytest.mark.parametrize('stage', ['localization', 'repair'])
@pytest.mark.parametrize('level', ['E0', 'E1'])
def test_end_to_end_history_keeps_scope_disambiguation_without_oracle_hints(
        tmp_path, monkeypatch, stage, level):
    path, config = capsule(tmp_path, monkeypatch)
    sample = Sample.load(path)
    context = sample.context(level, Catalog(config['knowledge']['path'], 5))
    history = copy.deepcopy(DETECTION)
    if stage == 'repair':
        history.update(copy.deepcopy(LOCATION))
    payload = json.loads(messages(stage, context, history=history)[1]['content'])

    assert_scope_is_unambiguous(payload['instruction'])
    assert payload['instruction'].startswith('Based only on your ')
    assert 'known to exist' not in payload['instruction']
    assert payload['your_previous_outputs'] == history
    assert payload['project'] == context
    assert set(context) == ({'build', 'sources', 'normal_function_specification'}
                            | ({'cwe_knowledge'} if level == 'E1' else set()))
    assert_private_requirement_fields_absent(payload)
