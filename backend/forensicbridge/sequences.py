"""Deterministic review leads from DFIR-OGRE Windows Security audit records."""
from __future__ import annotations

from collections import defaultdict, deque
from datetime import datetime, timezone
from ipaddress import IPv6Address, ip_address
from itertools import groupby

MIN_FAILURES = 3
WINDOW_SECONDS = 600
MAX_SCAN = 5000
MAX_FAILURE_REFERENCES = 5
RULE = 'windows_network_logon_failure_then_success'


def _nonempty(value: object) -> str:
    if not isinstance(value, str) or len(value) > 256:
        return ''
    value = value.strip()
    return value if value not in {'', '-'} and all(char.isprintable() for char in value) else ''


def _source_address(value: object) -> str:
    text = _nonempty(value)
    if not text or '%' in text:
        return ''
    try:
        address = ip_address(text)
    except ValueError:
        return ''
    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    if address.is_unspecified or address.is_loopback or address.is_multicast:
        return ''
    return str(address)


def _nanoseconds(timestamp: str) -> int:
    base = datetime.fromisoformat(timestamp[:19]).replace(tzinfo=timezone.utc)
    return int(base.timestamp()) * 1_000_000_000 + int(timestamp[20:-1])


def find_logon_sequences(rows: list[dict], limit: int) -> tuple[list[dict], bool]:
    """Match records ordered by normalized time, preserving their source references."""
    recent: dict[tuple, deque] = defaultdict(deque)
    seen = set()
    found: deque = deque(maxlen=limit)
    count = 0
    lookback = WINDOW_SECONDS * 1_000_000_000

    for timestamp, group in groupby(rows, key=lambda row: row['timestamp_utc']):
        tick = _nanoseconds(timestamp)
        # Same-timestamp failures are not evidence of an earlier action.
        for row in sorted(group, key=lambda row: row['event_id']):
            host = _nonempty(row['event_host'])
            username = _nonempty(row['username'])
            domain = _nonempty(row['domain'])
            address = _source_address(row['source_address'])
            logon_type = row['logon_type']
            event_number = row['event_record_number']
            if (not all((host, username, domain, address)) or logon_type not in (3, 10)
                    or not isinstance(event_number, int) or event_number < 1):
                continue
            event_id = row['event_id']
            match = (host.casefold(), domain.casefold(), username.casefold(), address, logon_type)
            identity = (match, event_number, tick, event_id)
            if identity in seen:
                continue
            seen.add(identity)
            reference = {key: row[key] for key in
                         ('record_id', 'evidence_id', 'run_id', 'output_file', 'line', 'timestamp_utc', 'event_id')}
            reference['event_record_number'] = event_number
            if event_id == 4625:
                recent[match].append((tick, reference))
                continue
            failures = recent.pop(match, deque())
            while failures and failures[0][0] < tick - lookback:
                failures.popleft()
            if len(failures) < MIN_FAILURES:
                continue
            count += 1
            sample = list(failures)[-MAX_FAILURE_REFERENCES:]
            found.append({
                'rule_id': RULE,
                'host': host, 'domain': domain, 'username': username, 'source_ip': address,
                'logon_type': logon_type, 'failure_count': len(failures),
                'first_failure_at': failures[0][1]['timestamp_utc'],
                'failure_references_truncated': len(failures) > MAX_FAILURE_REFERENCES,
                'failures': [ref for _, ref in sample],
                'success': reference,
            })
    return list(reversed(found)), count > limit
