import io
import json

import pytest

from rtlbench.llm import _decode_output, complete_json, LLMError


def test_pretty_unquoted_json_string_envelope_preserves_hdl():
    expected = {'status': 'ready', 'source': 'module d;\n initial $display("literal\\n");\nendmodule\n'}
    pretty = json.dumps(expected, indent=2)
    assert _decode_output(json.dumps(pretty)[1:-1]) == expected
    with pytest.raises(ValueError):
        _decode_output('{"source": broken JSON}')


@pytest.mark.parametrize('valid', [True, False])
def test_response_diagnostics_bind_output_without_auth_headers(tmp_path, valid):
    expected = {'source': 'module dut; endmodule\n'}
    content = json.dumps(json.dumps(expected, indent=2))[1:-1] if valid else '{"source":'
    provider = {'choices': [{'message': {'content': content}, 'finish_reason': 'stop'}], 'usage': {}}
    class Response(io.BytesIO):
        status = 200
    def opener(request, timeout):
        assert 'Authorization' in request.headers
        return Response(json.dumps(provider).encode())
    config = {'llm': {'base_url': 'http://test', 'api_key': 'fixture-only-private-value',
                      'response_diagnostics_dir': str(tmp_path)}}
    if valid:
        assert complete_json(config, [], opener=opener)['output'] == expected
    else:
        with pytest.raises(LLMError, match='invalid_provider_response'):
            complete_json(config, [], opener=opener)
    path, = tmp_path.glob('*.json')
    value = json.loads(path.read_text())
    assert value['assistant_content'] == content
    assert value['finish_reason'] == 'stop'
    assert len(value['request_sha256']) == 64
    assert 'fixture-only-private-value' not in path.read_text()
    assert path.stat().st_mode & 0o777 == 0o600
