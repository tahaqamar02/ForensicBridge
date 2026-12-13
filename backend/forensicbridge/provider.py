"""OpenAI-compatible model transport with explicit evidence egress approval."""
from __future__ import annotations

import json
import os
import re
import stat
import time
import zlib
from dataclasses import dataclass
from pathlib import Path
from threading import Lock
from urllib.parse import urlparse

import httpx
from .model_slots import MAX_CONCURRENT_MODEL_REQUESTS, ModelCapacityError, ModelSlotError, model_slot

NVIDIA_BASE_URL = 'https://integrate.api.nvidia.com/v1'
DEFAULT_MODEL = 'nvidia/nemotron-3-ultra-550b-a55b'
MAX_CREDENTIAL_BYTES = 4096
MAX_RESPONSE_BYTES = 2 * 1024 * 1024


class ProviderError(RuntimeError):
    pass


def public_provider_error(error: ProviderError) -> str:
    """Allow only application-authored messages across an error boundary."""
    message = str(error)
    allowed = {
        'Model credential file must be an owner-only regular file (mode 400 or 600)',
        'Model credential file exceeds the size limit',
        'Model credential file could not be read securely',
        'Model credential must be a single printable ASCII token',
        'Explicit authorization is required before sending investigation content to a model provider',
        'Model credential is not configured',
        'Model request exceeds configured message or tool limits',
        'Model provider request timed out',
        'Model provider is unavailable',
        'Model provider rate limit reached; retry later',
        'Model provider returned a pending response; asynchronous polling is not supported',
        'Model response was truncated before completion',
        'Model provider returned an invalid response',
        'Model provider response exceeds the size limit',
        'Model provider returned unsupported content encoding',
        'Model request capacity is full; wait for active requests to finish and retry',
        'Model request capacity control is unavailable',
    }
    if message in allowed or re.fullmatch(r'Model provider rejected authorization \(HTTP (?:401|403)\); check the credential and model access', message) or re.fullmatch(r'Model provider returned HTTP [1-5][0-9]{2}', message):
        return message
    return 'Model provider request failed'


@dataclass(frozen=True)
class ProviderConfig:
    base_url: str = NVIDIA_BASE_URL
    model: str = DEFAULT_MODEL
    api_key_env: str | None = 'NVIDIA_API_KEY'
    timeout_seconds: float = 60.0
    api_key_file: Path | None = None

    def __post_init__(self):
        parsed = urlparse(self.base_url)
        if parsed.scheme != 'https' or not parsed.netloc or parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError('Model provider URL must be an HTTPS base URL without credentials, query, or fragment')
        if not self.model or len(self.model) > 200 or (self.api_key_env is not None and not self.api_key_env):
            raise ValueError('Invalid model configuration')

    @classmethod
    def from_environment(cls) -> 'ProviderConfig':
        base_url = os.environ.get('FORENSICBRIDGE_MODEL_BASE_URL', NVIDIA_BASE_URL)
        key_env = os.environ.get('FORENSICBRIDGE_MODEL_KEY_ENV', 'NVIDIA_API_KEY')
        key_path = os.environ.get('FORENSICBRIDGE_MODEL_KEY_FILE')
        if key_path:
            key_file = Path(key_path).expanduser()
        elif base_url.rstrip('/') == NVIDIA_BASE_URL and key_env == 'NVIDIA_API_KEY':
            key_file = Path.home() / '.config' / 'forensicbridge' / 'nvidia-api-key'
        else:
            key_file = None
        return cls(base_url=base_url, model=os.environ.get('FORENSICBRIDGE_MODEL', DEFAULT_MODEL),
                   api_key_env=key_env, api_key_file=key_file)


class OpenAICompatibleProvider:
    def __init__(self, config: ProviderConfig, transport: httpx.BaseTransport | None = None, *, capacity_root: Path | None = None):
        self.config, self.transport, self.capacity_root = config, transport, capacity_root
        self._probe_lock = Lock()
        self._last_probe: dict | None = None

    def _credential(self) -> str | None:
        key = os.environ.get(self.config.api_key_env) if self.config.api_key_env else None
        if not key and self.config.api_key_file is not None:
            try:
                fd = os.open(self.config.api_key_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, 'rb') as stream:
                    info = os.fstat(stream.fileno())
                    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                            or stat.S_IMODE(info.st_mode) not in (0o400, 0o600)):
                        raise ProviderError('Model credential file must be an owner-only regular file (mode 400 or 600)')
                    contents = stream.read(MAX_CREDENTIAL_BYTES + 1)
                    if len(contents) > MAX_CREDENTIAL_BYTES:
                        raise ProviderError('Model credential file exceeds the size limit')
                    key = contents.decode('ascii').strip()
            except FileNotFoundError:
                return None
            except (OSError, UnicodeError):
                raise ProviderError('Model credential file could not be read securely') from None
        if key and (len(key) > MAX_CREDENTIAL_BYTES or any(not 33 <= ord(char) <= 126 for char in key)):
            raise ProviderError('Model credential must be a single printable ASCII token')
        return key or None

    def availability(self) -> dict:
        with self._probe_lock:
            probe = dict(self._last_probe) if self._last_probe else None
        error = None
        try:
            configured = bool(self._credential())
        except ProviderError as exc:
            configured, error = False, str(exc)
        return {'provider': self.config.base_url, 'model': self.config.model, 'credential_configured': configured,
                'max_concurrent_requests':MAX_CONCURRENT_MODEL_REQUESTS if self.capacity_root else None,
                'credential_error': error, 'connectivity_tested': probe is not None, 'last_probe': probe}

    def probe(self) -> dict:
        """Send only a fixed synthetic prompt and inspect a proposed tool call; never execute it."""
        messages = [{'role':'system','content':'For this connectivity test, call the available function with the exact nonce supplied. Do not provide explanations.'},
                    {'role':'user','content':'Call the function with nonce forensicbridge-connectivity-check.'}]
        tools = [{'type':'function','function':{'name':'forensicbridge_probe','description':'Synthetic connectivity test; no forensic data or action.',
                 'parameters':{'type':'object','properties':{'nonce':{'type':'string'}},'required':['nonce'],'additionalProperties':False}}}]
        try:
            response = self.complete(messages, tools, evidence_egress_approved=True)
        except ProviderError as exc:
            result = {'completion_ok':False, 'tool_call_valid':False, 'message':public_provider_error(exc)}
        else:
            valid = False
            calls = response.get('tool_calls')
            if isinstance(calls, list) and len(calls) == 1 and isinstance(calls[0], dict) and calls[0].get('type') == 'function' and isinstance(calls[0].get('id'), str) and calls[0]['id']:
                function = calls[0].get('function')
                if isinstance(function, dict) and function.get('name') == 'forensicbridge_probe':
                    try:
                        args = json.loads(function.get('arguments', ''))
                        valid = args == {'nonce':'forensicbridge-connectivity-check'}
                    except (ValueError, TypeError):
                        pass
            result = {'completion_ok':True, 'tool_call_valid':valid,
                      'message':'Synthetic tool call matched the expected schema.' if valid else 'The endpoint responded, but did not return the expected synthetic tool call.'}
        with self._probe_lock:
            self._last_probe = result
        return result

    def complete(self, messages: list[dict], tools: list[dict], *, evidence_egress_approved: bool) -> dict:
        if not evidence_egress_approved:
            raise ProviderError('Explicit authorization is required before sending investigation content to a model provider')
        key = self._credential()
        if not key:
            raise ProviderError('Model credential is not configured')
        if not messages or len(messages) > 100 or len(tools) > 100:
            raise ProviderError('Model request exceeds configured message or tool limits')
        payload = {'model': self.config.model, 'messages': messages, 'stream': False, 'max_tokens': 4096}
        if self.config.model == DEFAULT_MODEL and self.config.base_url.rstrip('/') == NVIDIA_BASE_URL:
            # Keep the hosted Ultra request budget available for tool arguments and the final answer.
            payload['chat_template_kwargs'] = {'enable_thinking': False}
        if tools:
            payload['tools'] = tools
        if self.capacity_root is None:
            return self._send(payload, key)
        try:
            with model_slot(self.capacity_root):
                return self._send(payload, key)
        except ModelCapacityError as exc:
            raise ProviderError('Model request capacity is full; wait for active requests to finish and retry') from exc
        except ModelSlotError as exc:
            raise ProviderError('Model request capacity control is unavailable') from exc

    def _send(self, payload: dict, key: str) -> dict:
        try:
            with httpx.Client(timeout=self.config.timeout_seconds, transport=self.transport, follow_redirects=False) as client:
                started = time.monotonic()
                with client.stream('POST', self.config.base_url.rstrip('/') + '/chat/completions',
                                   headers={'Authorization': 'Bearer ' + key, 'Accept-Encoding':'identity'}, json=payload) as response:
                    if response.status_code in (401, 403):
                        raise ProviderError(f'Model provider rejected authorization (HTTP {response.status_code}); check the credential and model access')
                    if response.status_code == 429:
                        raise ProviderError('Model provider rate limit reached; retry later')
                    if response.status_code == 202:
                        raise ProviderError('Model provider returned a pending response; asynchronous polling is not supported')
                    if response.status_code != 200:
                        raise ProviderError(f'Model provider returned HTTP {response.status_code}')
                    encoding = response.headers.get('Content-Encoding', 'identity').lower().strip()
                    if encoding not in {'identity', 'gzip'}:
                        raise ProviderError('Model provider returned unsupported content encoding')
                    declared = response.headers.get('Content-Length', '')
                    if declared.isascii() and declared.isdigit() and (len(declared) > 10 or int(declared) > MAX_RESPONSE_BYTES):
                        raise ProviderError('Model provider response exceeds the size limit')
                    body, wire_bytes = bytearray(), 0
                    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS) if encoding == 'gzip' else None
                    chunks = response.iter_raw() if decoder else response.iter_bytes()
                    for chunk in chunks:
                        if time.monotonic() - started > self.config.timeout_seconds:
                            raise ProviderError('Model provider request timed out')
                        wire_bytes += len(chunk)
                        if wire_bytes > MAX_RESPONSE_BYTES:
                            raise ProviderError('Model provider response exceeds the size limit')
                        if decoder is None:
                            if len(body) + len(chunk) > MAX_RESPONSE_BYTES:
                                raise ProviderError('Model provider response exceeds the size limit')
                            body.extend(chunk)
                            continue
                        pending = chunk
                        try:
                            while pending:
                                if decoder.eof:
                                    raise ProviderError('Model provider returned an invalid response')
                                part = decoder.decompress(pending, MAX_RESPONSE_BYTES - len(body) + 1)
                                if len(body) + len(part) > MAX_RESPONSE_BYTES:
                                    raise ProviderError('Model provider response exceeds the size limit')
                                body.extend(part)
                                if decoder.unused_data:
                                    raise ProviderError('Model provider returned an invalid response')
                                tail = decoder.unconsumed_tail
                                if tail and len(tail) == len(pending) and not part:
                                    raise ProviderError('Model provider returned an invalid response')
                                pending = tail
                        except zlib.error as exc:
                            raise ProviderError('Model provider returned an invalid response') from exc
                    if time.monotonic() - started > self.config.timeout_seconds:
                        raise ProviderError('Model provider request timed out')
                    if decoder is not None and not decoder.eof:
                        raise ProviderError('Model provider returned an invalid response')
        except httpx.TimeoutException as exc:
            raise ProviderError('Model provider request timed out') from exc
        except httpx.RequestError as exc:
            raise ProviderError('Model provider is unavailable') from exc
        try:
            content = json.loads(body)
            choice = content['choices'][0]
            if not isinstance(choice, dict):
                raise ValueError('Unexpected response')
            if choice.get('finish_reason') == 'length':
                raise ProviderError('Model response was truncated before completion')
            message = choice['message']
            if not isinstance(message, dict):
                raise ValueError('Unexpected response')
            return message
        except (ValueError, KeyError, IndexError, TypeError, RecursionError) as exc:
            raise ProviderError('Model provider returned an invalid response') from exc


def public_provider_failure(error: BaseException) -> str | None:
    """Extract only a uniform sanitized provider failure from nested task groups."""
    if isinstance(error, ProviderError):
        return public_provider_error(error)
    if isinstance(error, BaseExceptionGroup):
        messages = [public_provider_failure(part) for part in error.exceptions]
        if messages and messages[0] is not None and all(message == messages[0] for message in messages):
            return messages[0]
    return None
