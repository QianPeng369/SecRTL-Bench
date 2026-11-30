import json
import pytest
from rtlbench.workflow.retry import Budget
from rtlbench.llm import complete_json

class FakeResponse:
    def __init__(self,status,body): self.status=status; self._body=body.encode()
    def read(self): return self._body
    def __enter__(self): return self
    def __exit__(self,*args): pass

def test_gateway_concurrency_retries_with_slow_backoff(monkeypatch):
    monkeypatch.setenv('RTLBENCH_API_KEY','test-only')
    responses=iter([
        FakeResponse(422,'{"error":{"type":"gateway_concurrency_limit","message":"Concurrency limit exceeded for user"}}'),
        FakeResponse(200,'{"choices":[{"message":{"content":"{\\"ok\\":true}"}}]}'),
    ])
    delays=[]
    result=complete_json({'llm':{'base_url':'https://example.test/v1','max_transport_attempts':3,'concurrency_backoff_seconds':8}},[],opener=lambda *args,**kwargs:next(responses),sleep=delays.append,rng=lambda:0)
    assert result['output']=={'ok':True}
    assert delays == [8]
    assert result['events'][0]['status']==422

def test_no_key_is_safe(monkeypatch):
    monkeypatch.delenv('RTLBENCH_API_KEY', raising=False)
    try: complete_json({'llm':{'base_url':'https://example.test/v1'}},[])
    except Exception as exc: assert 'key' in str(exc)
    else: raise AssertionError('missing key was accepted')


def test_transport_retries_do_not_consume_extra_budget(monkeypatch, tmp_path):
    monkeypatch.setenv('RTLBENCH_API_KEY', 'test-only')
    path = tmp_path / 'budget.json'
    budget = Budget(path, max_attempts=10, total=2)
    calls = []

    def opener(*args, **kwargs):
        calls.append(1)
        return FakeResponse(422, 'gateway_concurrency_limit')

    with pytest.raises(Exception, match='provider_http_422'):
        complete_json({'llm': {'base_url': 'https://example.test/v1',
                              'max_transport_attempts': 5}}, [],
                      opener=opener, sleep=lambda delay: None, rng=lambda: 0,
                      consume_attempt=lambda: budget.consume('A2_transport'))
    assert len(calls) == 5
    assert Budget(path, max_attempts=10, total=2).counts == {'A2_transport': 1}


def test_missing_key_does_not_consume_budget(monkeypatch):
    monkeypatch.delenv('RTLBENCH_API_KEY', raising=False)
    reservations = []
    with pytest.raises(Exception, match='missing_api_key'):
        complete_json({'llm': {'base_url': 'https://example.test/v1'}}, [],
                      consume_attempt=lambda: reservations.append(1))
    assert reservations == []


@pytest.mark.parametrize('body', [
    'invalid JSON containing test-only', '{}', '{"choices":[]}',
    '{"choices":[{"message":{"content":"[]"}}]}',
])
def test_invalid_provider_response_is_sanitized(monkeypatch, body):
    monkeypatch.setenv('RTLBENCH_API_KEY', 'test-only')
    with pytest.raises(Exception, match='^invalid_provider_response$'):
        complete_json({'llm': {'base_url': 'https://example.test/v1'}}, [],
                      opener=lambda *args, **kwargs: FakeResponse(200, body))


def test_streamed_json_and_disconnect_retries_keep_reservations(tmp_path):
    from io import BytesIO
    class Stream(BytesIO):
        status = 200
    disconnected = Stream(b'data: {"choices":[{"delta":{"content":"{"}}]}\n\n')
    successful = Stream(
        b'data: {"choices":[{"delta":{"content":"{\\"ok\\":"}}]}\n\n'
        b'data: {"choices":[{"delta":{"content":"true}"}}]}\n\n'
        b'data: [DONE]\n\n')
    responses = iter([disconnected, successful])
    budget = Budget(tmp_path / 'budget.json', max_attempts=2, total=2)
    result = complete_json({'llm': {'api_key': 'test-only', 'base_url': 'http://test',
                                   'stream': True, 'max_transport_attempts': 2}}, [],
                           opener=lambda *a, **k: next(responses), sleep=lambda x: None,
                           consume_attempt=lambda: budget.consume('A1'), rng=lambda: 0)
    assert result['output'] == {'ok': True} and result['attempts'] == 2
    assert budget.remaining_total() == 1


def test_whole_fenced_json_is_normalized_without_accepting_free_text():
    valid = FakeResponse(200, json.dumps({'choices': [{'message': {'content': '```json\n{"ok":true}\n```'}}]}))
    result = complete_json({'llm': {'api_key': 'test-only', 'base_url': 'http://test'}}, [],
                           opener=lambda *a, **k: valid)
    assert result['output'] == {'ok': True}
    invalid = FakeResponse(200, json.dumps({'choices': [{'message': {'content': 'Explanation {"ok":true}'}}]}))
    with pytest.raises(Exception, match='invalid_provider_response'):
        complete_json({'llm': {'api_key': 'test-only', 'base_url': 'http://test'}}, [],
                      opener=lambda *a, **k: invalid)


def test_sampling_and_output_budget_are_forwarded_without_changing_defaults():
    seen = []

    def opener(request, **kwargs):
        seen.append(json.loads(request.data))
        return FakeResponse(200, json.dumps({'choices': [{'message': {'content': '{"ok":true}'}}]}))

    config = {'llm': {'api_key': 'test-only', 'base_url': 'https://example.test/v1',
                      'temperature': 0.2, 'max_completion_tokens': 1000, 'seed': 42}}
    complete_json(config, [], opener=opener)
    assert seen[0]['temperature'] == 0.2
    assert seen[0]['max_completion_tokens'] == 1000
    assert seen[0]['seed'] == 42
    assert 'api_key' not in seen[0]
    complete_json({'llm': {'api_key': 'test-only', 'base_url': 'https://example.test/v1'}},
                  [], opener=opener)
    assert all(k not in seen[1] for k in ['temperature', 'max_tokens', 'max_completion_tokens', 'seed'])


def test_exhausted_errors_keep_safe_diagnostics_and_incremental_journal(tmp_path):
    from io import BytesIO
    from urllib.error import HTTPError
    from rtlbench.llm import LLMError
    journal = tmp_path / 'transport.jsonl'
    seen, delays = [], []

    def opener(*args, **kwargs):
        seen.append(1)
        raise HTTPError('https://test', 502, 'SECRET_API_KEY', {}, BytesIO(b'SECRET_API_KEY'))

    with pytest.raises(LLMError, match='^provider_http_502$') as caught:
        complete_json({'llm': {'api_key': 'SECRET_API_KEY', 'base_url': 'https://test',
                               'max_transport_attempts': 3,
                               'transport_diagnostics_file': str(journal)}}, [],
                      opener=opener, sleep=delays.append, rng=lambda: 0)
    error = caught.value
    assert len(seen) == error.attempts == 3
    assert delays == [2, 4]
    assert [event['retry'] for event in error.events] == [True, True, False]
    assert error.retryable and not error.usage_complete
    assert len(journal.read_text().splitlines()) == 3
    assert 'SECRET_API_KEY' not in journal.read_text()


def test_authentication_failure_is_not_retried():
    from rtlbench.llm import LLMError
    seen = []
    def opener(*args, **kwargs):
        seen.append(1)
        return FakeResponse(401, 'do not persist provider body')
    with pytest.raises(LLMError, match='provider_http_401') as caught:
        complete_json({'llm': {'api_key': 'secret', 'base_url': 'https://test',
                               'max_transport_attempts': 5}}, [], opener=opener)
    assert len(seen) == 1 and not caught.value.retryable


@pytest.mark.parametrize('first', [
    {'choices': [{'message': {'content': None}}], 'usage': {'total_tokens': 4}},
    {'choices': [{'message': {'content': ''}}], 'usage': {'total_tokens': 4}},
    {'error': {'type': 'upstream_error', 'message': 'private gateway detail'}},
])
def test_empty_and_transient_envelopes_retry_without_feedback(first):
    seen = []
    responses = iter([FakeResponse(200, json.dumps(first)), FakeResponse(200, json.dumps({
        'choices': [{'message': {'content': '{"ok":true}'}}], 'usage': {'total_tokens': 6}}))])
    def opener(request, **kwargs):
        seen.append(request.data)
        return next(responses)
    result = complete_json({'llm': {'api_key': 'secret', 'base_url': 'https://test',
                                    'max_transport_attempts': 2}}, [], opener=opener,
                           sleep=lambda _: None, rng=lambda: 0)
    assert result['attempts'] == 2 and result['output'] == {'ok': True}
    assert seen[0] == seen[1]
    assert result['usage']['total_tokens'] == (10 if 'usage' in first else 6)
    assert result['usage_complete'] == ('usage' in first)


def test_timeout_recovery_marks_unknown_attempt_cost():
    seen = []
    def opener(request, **kwargs):
        seen.append(1)
        if len(seen) == 1:
            raise TimeoutError('may contain credentials')
        return FakeResponse(200, json.dumps({'choices': [{'message': {'content': '{"ok":true}'}}],
                                            'usage': {'total_tokens': 6}}))
    result = complete_json({'llm': {'api_key': 'secret', 'base_url': 'https://test'}}, [],
                           opener=opener, sleep=lambda _: None, rng=lambda: 0)
    assert result['output'] == {'ok': True} and not result['usage_complete']


def test_resolve_api_key_reads_dotenv_file(tmp_path, monkeypatch):
    from rtlbench.llm import resolve_api_key
    monkeypatch.delenv('RTLBENCH_API_KEY', raising=False)
    path = tmp_path / '.env'
    path.write_text('OTHER=1\nRTLBENCH_API_KEY="sk-test-value"\n')
    assert resolve_api_key({'llm': {'api_key_file': str(path)}}) == 'sk-test-value'


def test_request_sets_gateway_safe_headers(monkeypatch):
    monkeypatch.setenv('RTLBENCH_API_KEY', 'test-only')
    captured = {}
    def opener(request, timeout=0):
        captured['user_agent'] = request.headers.get('User-agent')
        captured['accept'] = request.headers.get('Accept')
        return FakeResponse(200, '{"choices":[{"message":{"content":"{\\"ok\\":true}"}}]}')
    complete_json({'llm': {'base_url': 'https://example.test/v1',
                           'max_transport_attempts': 1}}, [],
                  opener=opener, sleep=lambda _: None, rng=lambda: 0)
    assert captured['user_agent'] == 'rtlbench-v3.5/0.2'
    assert captured['accept'] == 'application/json'
