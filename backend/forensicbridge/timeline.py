"""Deterministic timeline projections from supported DFIR-OGRE record fields."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any
from uuid import UUID, uuid5

ISO = re.compile(r'^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$')
NTFS_FIELDS = {
    'fn_creation_date': 'File name creation time', 'fn_lastmod_date': 'File name modification time',
    'fn_lastaccess_date': 'File name access time', 'fn_lastchange_date': 'File name metadata change time',
    'si_creation_date': 'Standard information creation time', 'si_lastmod_date': 'Standard information modification time',
    'si_lastaccess_date': 'Standard information access time', 'si_lastchange_date': 'Standard information metadata change time',
}


def normalize_timestamp(value: str) -> str | None:
    """Normalize explicitly offset timestamps to UTC, retaining up to nine fractional digits."""
    if not isinstance(value, str):
        return None
    match = ISO.fullmatch(value)
    if not match:
        return None
    base, fraction, offset = match.groups()
    try:
        dt = datetime.fromisoformat(base + ('+00:00' if offset == 'Z' else offset)).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None
    date = f'{dt.year:04d}-{dt.month:02d}-{dt.day:02d}T{dt.hour:02d}:{dt.minute:02d}:{dt.second:02d}'
    return f"{date}.{(fraction or '').ljust(9, '0')}Z"


def project(record_id: str, data_type: str, row: dict[str, Any]) -> list[dict[str, str]]:
    """Return only defined timestamp meanings; missing/naive dates are not guessed."""
    candidates: list[tuple[str, str, str]] = []
    if data_type == 'windows_events':
        system = row.get('system') if isinstance(row.get('system'), dict) else {}
        candidates.append(('timestamp', 'Windows event generation time', f"Event ID {system.get('event_id', 'unknown')}"))
    elif data_type == 'prefetch':
        candidates.append(('run_date', 'Prefetch recorded run time', f"Executable: {row.get('executable', 'unknown')}"))
    elif data_type == 'browser_history':
        candidates.append(('visit_date', 'Browser history visit time', f"URL: {row.get('url', 'unknown')}"))
    elif data_type == 'explorer_search_history':
        candidates.append(('key_modif_time', 'Registry key last-write time', f"Explorer search: {row.get('search_request', 'unknown')}"))
    elif data_type == 'ntfsinfo':
        candidates.extend((field, meaning, f"Path: {row.get('file_path', 'unknown')}") for field, meaning in NTFS_FIELDS.items())
    elif data_type.startswith('srum_'):
        candidates.append(('timestamp', 'SRUM aggregate record time', f"SRUM {data_type}; aggregated telemetry, not an individual action"))
    elif data_type == 'network_packets':
        candidates.append(('timestamp', 'Network packet capture time', str(row.get('info', 'network packet'))))
    elif data_type == 'lnk_shortcut':
        target = row.get('local_base_path') or row.get('relative_path') or row.get('name_string') or 'shortcut target'
        candidates.extend([
            ('target_creation_time', 'LNK target creation time', f"Shortcut target: {target}"),
            ('target_modification_time', 'LNK target modification time', f"Shortcut target: {target}"),
            ('target_access_time', 'LNK target access time', f"Shortcut target: {target}"),
        ])
    meta = row.get('ogre_md') if isinstance(row.get('ogre_md'), dict) else (row.get('fb_md') if isinstance(row.get('fb_md'), dict) else {})
    host = str(meta.get('computer') or '')[:256]
    events = []
    for field, meaning, description in candidates:
        original = row.get(field)
        normalized = normalize_timestamp(original)
        if normalized is None:
            continue
        events.append({'id': str(uuid5(UUID(record_id), field)), 'timestamp_utc': normalized,
                       'timestamp_original': original, 'timestamp_field': field, 'meaning': meaning,
                       'description': description[:1000], 'host': host})
    return events
