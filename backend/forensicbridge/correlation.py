"""Conservative entity extraction from known DFIR-OGRE output fields.

A matching value is a lead, not proof that events share an actor, file or cause.
"""
from __future__ import annotations

import re
from typing import Any


def extract_entities(data_type: str, row: dict[str, Any]) -> list[dict[str, str]]:
    entries: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()

    def add(kind: str, value: Any, field: str, derivation: str = 'direct') -> None:
        if not isinstance(value, str):
            return
        if not value.strip() or len(value) > 2048 or any(ord(c) < 32 for c in value):
            return
        normalized = value if kind == 'url' else value.casefold()
        key = (kind, normalized, field)
        if key not in seen:
            seen.add(key)
            entries.append({'kind':kind, 'normalized':normalized, 'value':value, 'field':field, 'derivation':derivation})

    meta = row.get('ogre_md') if isinstance(row.get('ogre_md'), dict) else (row.get('fb_md') if isinstance(row.get('fb_md'), dict) else {})
    meta_field = 'ogre_md.computer' if isinstance(row.get('ogre_md'), dict) else 'fb_md.computer'
    add('host', meta.get('computer'), meta_field, 'collection metadata')
    if data_type == 'network_packets':
        add('ip_address', row.get('src_ip'), 'src_ip')
        add('ip_address', row.get('dst_ip'), 'dst_ip')
    elif data_type == 'lnk_shortcut':
        base = row.get('local_base_path') if isinstance(row.get('local_base_path'), str) else ''
        add('path', base, 'local_base_path')
        if base:
            add('file_name', re.split(r'[\\/]', base)[-1], 'local_base_path', 'basename extracted from LNK target path')
        add('path', row.get('working_directory'), 'working_directory')
    if data_type == 'windows_events':
        system = row.get('system') if isinstance(row.get('system'), dict) else {}
        add('host', system.get('computer'), 'system.computer')
        security = system.get('security') if isinstance(system.get('security'), dict) else {}
        add('user_sid', security.get('user_id'), 'system.security.user_id')
    elif data_type == 'prefetch':
        add('file_name', row.get('executable'), 'executable')
        hints = row.get('path_hints') if isinstance(row.get('path_hints'), list) else []
        for value in hints[:100]:
            add('path', value, 'path_hints')
    elif data_type == 'ntfsinfo':
        add('file_name', row.get('file_name'), 'file_name')
        add('path', row.get('file_path'), 'file_path')
    elif data_type == 'browser_history':
        add('url', row.get('url'), 'url')
    elif data_type == 'explorer_search_history':
        security = row.get('key_security') if isinstance(row.get('key_security'), dict) else {}
        add('user_sid', security.get('owner_sid'), 'key_security.owner_sid')
    elif data_type.startswith('srum_'):
        add('user_sid', row.get('user_id'), 'user_id')
        # This extracts a literal token only for the observed upstream fixture form.
        # It does not establish that same-named binaries are the same file.
        app_id = row.get('app_id')
        if isinstance(app_id, str):
            match = re.fullmatch(r'!!([^!\\/]+)!.*', app_id)
            if match:
                add('file_name', match.group(1), 'app_id', 'token extracted from SRUM app_id')
    return entries
