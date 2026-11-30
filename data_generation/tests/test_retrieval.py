import json
import pytest
from rtlbench.analysis.cwe_retrieval import CWEIndex


def test_bm25_rewards_frequency_and_reports_terms(tmp_path):
    path = tmp_path / 'knowledge.json'
    path.write_text(json.dumps({'weakness': [
        {'cwe_id': 'CWE-1', 'name': 'secret', 'description': 'secret secret'},
        {'cwe_id': 'CWE-2', 'name': 'public', 'description': 'public public'},
    ]}))
    index = CWEIndex(path)
    result = index.retrieve('secret', 2)
    assert result[0]['cwe_id'] == 'CWE-1'
    assert result[0]['retrieval_method'] == 'bm25'
    assert result[0]['matched_terms']['secret'] > 0
    assert result[1]['retrieval_score'] == 0
    with pytest.raises(ValueError):
        index.retrieve('secret', -1)
