import json
import os
from pathlib import Path
from rtlbench.analysis.cwe_retrieval import CWEIndex
from rtlbench.dataset.corpus import Corpus
from rtlbench.schemas import RunResult

ROOT = Path(os.environ.get('RTLBENCH_DATA_ROOT',
                           '/root/Project/2.RTLBenchmark/SecRTL-Bench'))
CORPUS = Path(os.environ.get('RTLBENCH_CORPUS', ROOT / 'data/rtl_ip_corpus'))
CWE = Path(os.environ.get('RTLBENCH_CWE',
                          ROOT / 'hardware_design_cwe/cwe_1194_v4.20.json'))
SID = os.environ.get('RTLBENCH_TEST_SAMPLE',
                     'caliptra--aes--aes_cipher_core--92c777793bf4aec3')

def test_cwe_index_top_k():
    index=CWEIndex(CWE); assert len(index.entries)==110; assert len(index.retrieve('secret key register access control',7))==7

def test_corpus_is_read_only_and_materializes(tmp_path):
    corpus=Corpus(CORPUS, 'caliptra'); before=(corpus.clean/'index.jsonl').read_bytes()
    result=corpus.materialize(SID,tmp_path/'ip')
    assert result['source_unchanged'] is True
    assert (corpus.clean/'index.jsonl').read_bytes()==before
    assert (tmp_path/'ip'/'ip.json').exists()

def test_timeout_has_no_property_result():
    result=RunResult(execution_status='timeout')
    assert result.property_result=='not_run'

def test_asset_ids_are_stable():
    from rtlbench.schemas import Asset, Span
    item=Asset(asset_id='asset_1',name='key',rtl_signals=['key_o'],evidence=[Span(file='a.v',start_line=1,end_line=1)],confidence='inferred',reason='review')
    assert item.asset_id=='asset_1'

def test_reversed_span_is_normalized():
    from rtlbench.schemas import Span
    span=Span(file='a.v',start_line=9,end_line=3)
    assert span.start_line==3
    assert span.end_line==9

def test_schema_metadata_is_ignored_but_unknown_fields_are_rejected():
    from rtlbench.schemas import Span
    span = Span.model_validate({'file': 'a.v', 'start_line': 1, 'end_line': 1,
                                '$defs': {'Span': {}}})
    assert span.file == 'a.v'
    try:
        Span.model_validate({'file': 'a.v', 'start_line': 1, 'end_line': 1,
                             'unknown_field': True})
    except Exception as exc:
        assert 'unknown_field' in str(exc)
    else:
        raise AssertionError('unknown data field must be rejected')
