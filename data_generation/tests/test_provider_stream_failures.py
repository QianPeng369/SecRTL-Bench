import io
import json

import pytest

from test_multi_agent_runtime import fixture, Model
from rtlbench.llm import complete_json, LLMError
from rtlbench.workflow.multi_agent import AgentController


def stream(events):
    return ''.join('data: ' + json.dumps(event) + '\n\n' for event in events).encode() + b'data: [DONE]\n\n'


def test_http_200_stream_overload_retries_without_becoming_invalid_json(tmp_path):
    responses = [stream([{'choices': [{'delta': {'role': 'assistant'}}]},
                         {'error': {'type': 'upstream_error', 'message': 'Our servers are overloaded.'}}]),
                 stream([{'choices': [{'delta': {'content': '{"ok":true}'}, 'finish_reason': 'stop'}]}])]
    reservations, delays = [], []
    class Response(io.BytesIO):
        status = 200
    def opener(request, timeout):
        return Response(responses.pop(0))
    result = complete_json({'llm': {'api_key': 'fixture-private', 'base_url': 'http://test', 'stream': True,
                                   'max_transport_attempts': 2, 'response_diagnostics_dir': str(tmp_path)}},
                           [], opener=opener, consume_attempt=lambda: reservations.append(1),
                           sleep=delays.append, rng=lambda: 0)
    assert result['output'] == {'ok': True}
    assert result['attempts'] == 2
    assert len(reservations) == 1
    assert result['events'][0]['status'] == 'provider_stream_overloaded'
    assert delays[0] >= 15
    records = [json.loads(p.read_text()) for p in tmp_path.glob('*.json')]
    assert any(r['provider_error'] == {'type': 'upstream_error', 'overloaded': True} for r in records)


def test_empty_stream_is_an_explicit_bounded_provider_failure():
    class Response(io.BytesIO):
        status = 200
    reservations = []
    with pytest.raises(LLMError, match='provider_empty_response'):
        complete_json({'llm': {'api_key': 'fixture', 'base_url': 'http://test', 'stream': True,
                               'max_transport_attempts': 1}}, [],
                      opener=lambda request, timeout: Response(stream([{'choices': []}])),
                      consume_attempt=lambda: reservations.append(1))
    assert len(reservations) == 1


def test_stream_invalid_request_falls_back_to_non_streaming_once():
    responses = [
        stream([{'error': {'type': 'invalid_request_error', 'message': 'bad streamed request'}}]),
        b'{"choices":[{"message":{"content":"{\\"ok\\":true}"}}]}',
    ]
    payloads, reservations = [], []

    class Response(io.BytesIO):
        status = 200

    def opener(request, timeout):
        payloads.append(json.loads(request.data))
        return Response(responses.pop(0))

    result = complete_json(
        {'llm': {'api_key': 'fixture', 'base_url': 'http://test', 'stream': True,
                 'max_transport_attempts': 1}}, [],
        opener=opener, consume_attempt=lambda: reservations.append(1),
        sleep=lambda delay: None, rng=lambda: 0)

    assert result['output'] == {'ok': True}
    assert len(payloads) == 2
    assert payloads[0].get('stream') is True
    assert not payloads[1].get('stream')
    assert len(reservations) == 1


def test_stream_quota_error_is_fatal_and_not_retried():
    class Response(io.BytesIO):
        status = 200

    with pytest.raises(LLMError, match='provider_quota_exhausted'):
        complete_json(
            {'llm': {'api_key': 'fixture', 'base_url': 'http://test', 'stream': True,
                     'max_transport_attempts': 5}}, [],
            opener=lambda request, timeout: Response(stream([
                {'error': {'type': 'rate_limit_error',
                           'message': 'You exceeded your current quota: insufficient_quota'}}])),
            sleep=lambda delay: None, rng=lambda: 0)




@pytest.mark.parametrize('failure_role', ['A3', 'A6'])
def test_provider_failure_does_not_trigger_semantic_arbitration_loop(tmp_path, failure_role):
    config, baseline = fixture(tmp_path)
    class Overloaded(Model):
        def __call__(self, config, messages, *, consume_attempt):
            result = super().__call__(config, messages, consume_attempt=consume_attempt)
            role = messages[0]['content'].split('You are ')[1].split(',')[0].split(' ')[0]
            if role == failure_role:
                raise LLMError('provider_stream_overloaded')
            return result
    model = Overloaded(bad_a3=failure_role == 'A6')
    state = AgentController(config, baseline, tmp_path / 'case', client=model, timeout=20).execute()
    assert state['status'] == 'failed'
    assert state['failure_category'] == 'infrastructure_or_provider_response'
    assert state['failure_reason'] == 'provider_stream_overloaded'
    assert state['retryable_after_external_recovery'] is True
    assert model.counts.get('A6', 0) == (1 if failure_role == 'A6' else 0)
    assert state['attempts']['A3'] == 1
