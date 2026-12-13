"""Owner-only, local model configuration and credential rotation.

The settings file contains no secret. Each newly supplied key receives a unique
file name so a crash cannot silently associate a different key with the old
configuration. The active settings file is replaced only after that key exists.
"""
from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path
from uuid import uuid4

from .provider import MAX_CREDENTIAL_BYTES, NVIDIA_BASE_URL, ProviderConfig


_KEY_NAME = re.compile(r'^[0-9a-f]{32}\.key$')
_MAX_SETTINGS_BYTES = 4096


class ModelSettings:
    def __init__(self, root: Path, fallback: ProviderConfig):
        self.root = root.resolve()
        self.fallback = fallback
        self.path = self.root / '.model-provider.json'
        self.key_dir = self.root / '.model-keys'

    def _read(self) -> dict | None:
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            return None
        except OSError:
            raise ValueError('Model settings file could not be read securely') from None
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) not in (0o400, 0o600)):
                raise ValueError('Model settings file must be owner-only')
            raw = stream.read(_MAX_SETTINGS_BYTES + 1)
        if len(raw) > _MAX_SETTINGS_BYTES:
            raise ValueError('Model settings file exceeds the size limit')
        try:
            value = json.loads(raw)
        except (ValueError, UnicodeError):
            raise ValueError('Model settings file is invalid') from None
        if not isinstance(value, dict) or set(value) != {'base_url', 'model', 'credential_source', 'key_file'}:
            raise ValueError('Model settings file is invalid')
        if (not isinstance(value['base_url'], str) or not isinstance(value['model'], str)
                or len(value['base_url']) > 512 or value['credential_source'] not in ('managed', 'fallback', 'none')
                or (value['credential_source'] == 'managed') != bool(value['key_file'])):
            raise ValueError('Model settings file is invalid')
        if value['key_file'] is not None and (not isinstance(value['key_file'], str) or not _KEY_NAME.fullmatch(value['key_file'])):
            raise ValueError('Model settings file is invalid')
        if value['credential_source'] == 'fallback' and value['base_url'] != self.fallback.base_url:
            raise ValueError('Model settings file is invalid')
        return value

    def _config(self, value: dict | None) -> ProviderConfig:
        if value is None:
            return self.fallback
        source = value['credential_source']
        if source == 'fallback':
            return ProviderConfig(base_url=value['base_url'], model=value['model'],
                                  api_key_env=self.fallback.api_key_env,
                                  api_key_file=self.fallback.api_key_file)
        if source == 'managed':
            try:
                info = self.key_dir.lstat()
            except FileNotFoundError:
                pass
            else:
                if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                        or stat.S_IMODE(info.st_mode) != 0o700):
                    raise ValueError('Managed credential directory must be owner-only')
        return ProviderConfig(base_url=value['base_url'], model=value['model'], api_key_env=None,
                              api_key_file=self.key_dir / value['key_file'] if source == 'managed' else None)

    def current(self) -> ProviderConfig:
        return self._config(self._read())

    def public(self) -> dict:
        value = self._read()
        config = self._config(value)
        return {'base_url':config.base_url, 'model':config.model,
                'provider_kind':'nvidia' if config.base_url.rstrip('/') == NVIDIA_BASE_URL else 'openai_compatible',
                'credential_source':value['credential_source'] if value else 'deployment',
                'deployment_base_url':self.fallback.base_url, 'deployment_model':self.fallback.model}

    @staticmethod
    def _write_new(path: Path, data: bytes) -> None:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
        except BaseException:
            path.unlink(missing_ok=True)
            raise

    def save(self, base_url: str, model: str, api_key: str | None = None,
             *, clear_credential: bool = False) -> ProviderConfig:
        if not isinstance(base_url, str) or len(base_url) > 512 or not isinstance(model, str):
            raise ValueError('Invalid model configuration')
        # Validate the endpoint and model before touching either file.
        ProviderConfig(base_url=base_url, model=model, api_key_env=None)
        if clear_credential and api_key is not None:
            raise ValueError('Cannot replace and remove a model credential in one request')
        if api_key is not None:
            if (not isinstance(api_key, str) or not 1 <= len(api_key) <= MAX_CREDENTIAL_BYTES
                    or any(not 33 <= ord(char) <= 126 for char in api_key)):
                raise ValueError('Model credential must be a single printable ASCII token')
        previous = self._read()
        new_key: Path | None = None
        if api_key is not None:
            self.key_dir.mkdir(mode=0o700, exist_ok=True)
            info = self.key_dir.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise ValueError('Managed credential directory must be owner-only')
            key_name = uuid4().hex + '.key'
            new_key = self.key_dir / key_name
            self._write_new(new_key, api_key.encode('ascii'))
            source = 'managed'
        elif clear_credential:
            key_name = None
            source = 'none'
        elif previous and previous['base_url'] == base_url and previous['credential_source'] == 'managed':
            key_name = previous['key_file']
            source = 'managed'
        elif base_url == self.fallback.base_url:
            key_name = None
            source = 'fallback'
        else:
            key_name = None
            source = 'none'
        value = {'base_url':base_url, 'model':model, 'credential_source':source, 'key_file':key_name}
        config = self._config(value)
        temporary = self.root / ('.model-provider-' + uuid4().hex + '.tmp')
        try:
            self._write_new(temporary, json.dumps(value, separators=(',', ':')).encode('utf-8'))
            os.replace(temporary, self.path)
        except BaseException:
            temporary.unlink(missing_ok=True)
            if new_key is not None:
                new_key.unlink(missing_ok=True)
            raise
        if previous and previous['credential_source'] == 'managed' and previous['key_file'] != key_name:
            (self.key_dir / previous['key_file']).unlink(missing_ok=True)
        return config
