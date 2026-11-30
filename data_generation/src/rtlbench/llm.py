from __future__ import annotations
import copy
import json
import hashlib
import http.client
import os
from pathlib import Path
import random
import re
import time
import urllib.error
import urllib.request
import uuid
from typing import Any

class LLMError(RuntimeError):
    def __init__(self, message, *, attempts=0, events=None, usage=None,
                 usage_complete=False, retryable=False):
        super().__init__(message)
        self.attempts = attempts
        self.events = events or []
        self.usage = usage or {}
        self.usage_complete = usage_complete
        self.retryable = retryable


def safe_error_code(error):
    """Only client-owned codes can be persisted; never expose provider text."""
    code = str(error)
    allowed = (r'provider_http_[0-9]{3}|transport_(?:failure|timeout|url_error|connection_error|protocol_error)|retry_budget_exhausted|'
               r'missing_api_key|invalid_api_key_configuration|invalid_provider_response|'
               r'provider_empty_response|provider_quota_exhausted|provider_model_unavailable|'
               r'provider_stream_(?:deadline_exceeded|invalid_event|'
               r'overloaded|unknown|upstream_error|server_error|api_error|rate_limit_error|'
               r'rate_limit_exceeded|invalid_request_error|authentication_error|permission_error)')
    return code if isinstance(error, LLMError) and re.fullmatch(allowed, code) else 'unexpected_client_error'


def _quota_exhausted(text: str) -> bool:
    lowered = text.lower()
    return any(marker in lowered for marker in (
        'insufficient_quota', 'quota exceeded', 'exceeded your current quota',
        'billing hard limit', 'out of quota', 'quota has been exhausted',
    ))

class RetryableLLMError(LLMError):
    pass


def _concurrency_limit(status: int | None, body: str) -> bool:
    text = body.lower()
    return status == 422 and ('gateway_concurrency_limit' in text or 'concurrency limit exceeded' in text)


def _retryable(status: int | None, body: str) -> bool:
    return _concurrency_limit(status, body) or status in {408, 425, 429, 500, 502, 503, 504,
                                                        520, 521, 522, 523, 524, 529}


def _delay(llm: dict[str, Any], attempt: int, body: str, rng) -> float:
    # A gateway concurrency response needs a slower retry than a formatting error.
    base = float(llm.get('concurrency_backoff_seconds', 8) if 'concurrency' in body.lower()
                 else llm.get('backoff_seconds', 2))
    cap = float(llm.get('max_backoff_seconds', 120))
    return min(cap, base * (2 ** (attempt - 1))) + float(rng())


def resolve_api_key(config: dict[str, Any]) -> str:
    """Support explicit keys, the user's literal api_key_env, and env names."""
    llm = config.get('llm', config)
    direct = llm.get('api_key')
    setting = llm.get('api_key_env', 'RTLBENCH_API_KEY')
    if direct is not None:
        if not isinstance(direct, str) or not direct.strip():
            raise LLMError('invalid_api_key_configuration')
        key = direct.strip()
    elif isinstance(setting, str) and setting.startswith('sk-'):
        key = setting.strip()
    elif isinstance(setting, str) and setting:
        key = os.environ.get(setting, '')
        if not key and llm.get('api_key_file'):
            try:
                raw = Path(llm['api_key_file']).read_text().strip()
            except OSError:
                raise LLMError('missing_api_key') from None
            # A local dotenv file is a common container-friendly credential
            # source.  Prefer an explicit API-key variable; otherwise preserve
            # the historical behavior of treating the file as the bare key.
            match = re.search(
                r'^(?:export\s+)?(?:RTLBENCH_API_KEY|OPENAI_API_KEY|API_KEY)\s*=\s*(.+)$',
                raw, re.M)
            key = (match.group(1).strip().strip('"').strip("'")
                   if match else raw)
    else:
        raise LLMError('invalid_api_key_configuration')
    if not key:
        raise LLMError('missing_api_key')
    return key


def _decode_output(content: Any) -> dict:
    """Decode JSON/fenced JSON and one explicit gateway JSON-string envelope."""
    if not isinstance(content, str):
        raise ValueError('Assistant content must be JSON text')
    content = content.strip()
    fenced = re.fullmatch(r'```(?:json)?\s*\n([\s\S]*?)\n```', content)
    if fenced:
        content = fenced[1]
    try:
        output = json.loads(content)
    except json.JSONDecodeError:
        # Some compatible gateways expose an escaped object without its outer
        # string quotes. Decode a JSON string only; never execute/rewrite code.
        if not (content.startswith('{') and content.endswith('}')):
            raise
        output = json.loads(json.loads('"' + content + '"'))
    if isinstance(output, str):
        output = json.loads(output)
    if not isinstance(output, dict):
        raise ValueError('Expected JSON object')
    return output


def _record_response(llm, body, content, finish_reason, usage, error=None, provider_error=None):
    """Optional local assistant-output diagnostics; never persist auth headers."""
    directory = llm.get('response_diagnostics_dir')
    if not directory:
        return
    root = Path(directory)
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = root / (uuid.uuid4().hex + '.json')
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as handle:
        json.dump({'request_sha256': hashlib.sha256(body).hexdigest(),
                   'assistant_content': content if isinstance(content, str) else None,
                   'finish_reason': finish_reason, 'usage': usage, 'error': error,
                   'provider_error': provider_error}, handle,
                  ensure_ascii=False, indent=2)
        handle.write('\n')


def complete_json(config: dict[str, Any], messages: list[dict[str,str]], *, opener=None, sleep=time.sleep, rng=random.random, consume_attempt=None) -> dict[str, Any]:
    """Small OpenAI-compatible client with bounded low-concurrency retries.

    API keys may come from local configuration or an environment variable and are
    never included in errors. Concurrency responses are retried slowly and finitely.
    """
    llm=config.get('llm',config)
    key=resolve_api_key(config)
    endpoint=str(llm.get('base_url') or 'https://api.openai.com/v1').rstrip('/')+'/chat/completions'
    payload = {'model':llm.get('model','gpt-6.1-sol'),'messages':messages,'response_format':{'type':'json_object'}}
    for option in ('temperature', 'top_p', 'max_tokens', 'max_completion_tokens',
                   'seed', 'reasoning_effort'):
        if option in llm and llm[option] is not None:
            payload[option] = llm[option]
    if llm.get('stream', False):
        payload['stream'] = True
    body=json.dumps(payload,ensure_ascii=False).encode()
    retries=int(llm.get('max_transport_attempts',5))
    if retries < 1:
        raise ValueError('max_transport_attempts must be positive')
    open_fn=opener or urllib.request.urlopen
    events=[]
    known_usage = {}
    usage_complete = True

    def save_event(event):
        event = {**event, 'recorded_at': time.time()}
        if llm.get('diagnostics_request_id'):
            event['request_id'] = llm['diagnostics_request_id']
        if event['status'] != 'completed':
            events.append(event)
        # Write immediately, including the final failure, rather than only on success.
        journal = llm.get('transport_diagnostics_file')
        if journal:
            path = Path(journal)
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open('a', encoding='utf-8') as handle:
                handle.write(json.dumps(event, ensure_ascii=False) + '\n')

    def account(usage):
        nonlocal usage_complete
        if not isinstance(usage, dict) or not usage:
            usage_complete = False
            return
        for name, value in usage.items():
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                known_usage[name] = known_usage.get(name, 0) + value

    def failure(code, attempt, retryable, usage, retry_hint=None):
        account(usage)
        retry = retryable and attempt < retries
        delay = _delay(llm, attempt, retry_hint or code, rng) if retry else 0
        if retry and 'overloaded' in code:
            delay = max(delay, float(llm.get('overload_backoff_seconds', 15)))
        status = int(code.rsplit('_', 1)[1]) if code.startswith('provider_http_') else code
        save_event({'attempt': attempt, 'status': status, 'error_code': code, 'retry': retry,
                    'delay_seconds': delay})
        if retry:
            sleep(delay)
            return
        raise LLMError(code, attempts=attempt, events=list(events), usage=known_usage,
                       usage_complete=usage_complete, retryable=retryable) from None
    deadline_seconds=float(llm.get('request_deadline_seconds', max(60.0, float(llm.get('timeout_seconds', 120)) * 2)))
    for attempt in range(1,retries+1):
        usage = {}
        # Reserve exactly one semantic attempt; transport retries caused by
        # gateway/proxy failures must not consume the agent's revision budget.
        if consume_attempt is not None and attempt == 1:
            consume_attempt()
        attempt_deadline = time.monotonic() + deadline_seconds
        req=urllib.request.Request(endpoint,data=body,headers={
            'Authorization':'Bearer '+key,
            'Content-Type':'application/json',
            'Accept':'application/json',
            # Some gateways front the API with Cloudflare browser-integrity
            # checks; the default Python-urllib user agent is rejected with
            # HTTP 403/error 1010.  Keep an explicit, stable client identity.
            'User-Agent':'rtlbench/0.2',
        },method='POST')
        try:
            with open_fn(req,timeout=float(llm.get('timeout_seconds',120))) as response:
                status=getattr(response,'status',200)
                if payload.get('stream') and status < 400:
                    content, usage, done, finish_reason = [], {}, False, None
                    for line in response:
                        if time.monotonic() > attempt_deadline:
                            raise RetryableLLMError('provider_stream_deadline_exceeded')
                        line = line.decode(errors='replace').strip()
                        if not line.startswith('data:'):
                            continue
                        record = line[5:].strip()
                        if record == '[DONE]':
                            done = True
                            break
                        try:
                            event = json.loads(record)
                        except (ValueError, TypeError):
                            _record_response(llm, body, ''.join(content), finish_reason, usage,
                                             'provider_stream_invalid_event')
                            raise RetryableLLMError('provider_stream_invalid_event') from None
                        if not isinstance(event, dict):
                            raise RetryableLLMError('provider_stream_invalid_event')
                        if event.get('error'):
                            error = event['error']
                            kind = error.get('type', '') if isinstance(error, dict) else ''
                            message = error.get('message', '') if isinstance(error, dict) else ''
                            kind = kind if isinstance(kind, str) else ''
                            safe_kind = kind if kind in {'upstream_error', 'server_error', 'api_error',
                                'rate_limit_error', 'rate_limit_exceeded', 'invalid_request_error',
                                'authentication_error', 'permission_error'} else 'unknown'
                            if isinstance(message, str) and _quota_exhausted(message):
                                _record_response(llm, body, ''.join(content), finish_reason, usage,
                                                 'provider_quota_exhausted')
                                raise LLMError('provider_quota_exhausted')
                            overloaded = isinstance(message, str) and 'overload' in message.lower()
                            code = 'provider_stream_overloaded' if overloaded else 'provider_stream_' + safe_kind
                            _record_response(llm, body, ''.join(content), finish_reason, usage, code,
                                             {'type': safe_kind, 'overloaded': overloaded})
                            if overloaded or kind in {'upstream_error', 'server_error', 'api_error',
                                                       'rate_limit_error', 'rate_limit_exceeded'}:
                                raise RetryableLLMError(code)
                            raise LLMError(code)
                        usage = event.get('usage') or usage
                        for choice in event.get('choices', []):
                            finish_reason = choice.get('finish_reason') or finish_reason
                            chunk = choice.get('delta', {}).get('content')
                            if isinstance(chunk, str):
                                content.append(chunk)
                    if not done:
                        raise ConnectionError('Incomplete provider stream')
                    if not ''.join(content).strip():
                        _record_response(llm, body, '', finish_reason, usage, 'provider_empty_response')
                        raise RetryableLLMError('provider_empty_response')
                    raw = json.dumps({'choices': [{'message': {'content': ''.join(content)},
                                                   'finish_reason': finish_reason}], 'usage': usage})
                else:
                    raw=response.read().decode(errors='replace')
                if time.monotonic() > attempt_deadline:
                    raise RetryableLLMError('provider_stream_deadline_exceeded')
            if status >= 400:
                if _retryable(status, raw):
                    error = RetryableLLMError(f'provider_http_{status}')
                    error.retry_hint = 'concurrency' if _concurrency_limit(status, raw) else None
                    raise error
                raise LLMError(f'provider_http_{status}')
            content, finish_reason, usage = None, None, {}
            try:
                result = json.loads(raw)
                # Some compatible gateways send a transient error envelope with HTTP 200.
                if isinstance(result, dict) and result.get('error'):
                    error = result['error']
                    kind = error.get('type', '') if isinstance(error, dict) else ''
                    message = error.get('message', '') if isinstance(error, dict) else ''
                    kind = kind if isinstance(kind, str) else ''
                    if isinstance(message, str) and _quota_exhausted(message):
                        _record_response(llm, body, None, None, {}, 'provider_quota_exhausted')
                        raise LLMError('provider_quota_exhausted')
                    if kind in {'upstream_error', 'server_error', 'api_error',
                                'rate_limit_error', 'rate_limit_exceeded'}:
                        _record_response(llm, body, None, None, {}, 'provider_stream_' + kind)
                        raise RetryableLLMError('provider_stream_' + kind)
                content = result['choices'][0]['message']['content']
                finish_reason = result['choices'][0].get('finish_reason')
                usage = result.get('usage', {})
                if content is None or isinstance(content, str) and not content.strip():
                    _record_response(llm, body, content, finish_reason, usage, 'provider_empty_response')
                    raise RetryableLLMError('provider_empty_response')
                output = _decode_output(content)
            except (ValueError, KeyError, TypeError, IndexError):
                _record_response(llm, body, content, finish_reason, usage, 'invalid_provider_response')
                raise LLMError('invalid_provider_response') from None
            _record_response(llm, body, content, finish_reason, usage)
            account(usage)
            save_event({'attempt': attempt, 'status': 'completed', 'retry': False,
                        'delay_seconds': 0})
            return {'output': output, 'attempts': attempt, 'events': events,
                    'usage': known_usage, 'usage_complete': usage_complete}
        except RetryableLLMError as exc:
            failure(safe_error_code(exc), attempt, True, usage, getattr(exc, 'retry_hint', None))
        except urllib.error.HTTPError as exc:
            raw=exc.read().decode(errors='replace')
            if _quota_exhausted(raw):
                failure('provider_quota_exhausted', attempt, False, usage)
            failure(f'provider_http_{exc.code}', attempt, _retryable(exc.code, raw), usage,
                    'concurrency' if _concurrency_limit(exc.code, raw) else None)
        except (TimeoutError, urllib.error.URLError, ConnectionError, http.client.HTTPException) as exc:
            if isinstance(exc, TimeoutError) or (isinstance(exc, urllib.error.URLError)
                                                and isinstance(exc.reason, TimeoutError)):
                code = 'transport_timeout'
            elif isinstance(exc, urllib.error.URLError):
                code = 'transport_url_error'
            elif isinstance(exc, ConnectionError):
                code = 'transport_connection_error'
            else:
                code = 'transport_protocol_error'
            failure(code, attempt, True, usage)
        except LLMError as exc:
            code = safe_error_code(exc)
            if (payload.get('stream')
                    and code == 'provider_stream_invalid_request_error'
                    and not llm.get('_stream_fallback')):
                # Some compatible gateways reject a streamed request that the
                # same model accepts without streaming.  Retry this one request
                # in non-streaming mode; it is still one semantic attempt, so do
                # not reserve the agent budget twice.
                fallback = copy.deepcopy(config)
                fallback_llm = fallback.get('llm', fallback)
                fallback_llm['stream'] = False
                fallback_llm['_stream_fallback'] = True
                fallback_llm['timeout_seconds'] = max(
                    float(fallback_llm.get('timeout_seconds', 60)), 300)
                return complete_json(fallback, messages, opener=opener, sleep=sleep,
                                     rng=rng, consume_attempt=None)
            failure(code, attempt, False, usage)
    raise LLMError('retry_budget_exhausted')
