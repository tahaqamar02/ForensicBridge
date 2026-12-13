"""Resource-limited Windows Shell Link (.lnk) parser.

Extracts the target MAC timestamps, size, attributes and string data of a single
shortcut file. This is process isolation and resource limiting, not an OS
security sandbox. Input is read from a parent-supplied descriptor.
"""
import json
import os
import resource
import stat
import struct
import sys
from datetime import datetime, timedelta, timezone

MAX_INPUT = 16 * 1024 * 1024
HEADER_GUID = b'\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46'
EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
ATTRS = [(0x1, 'readonly'), (0x2, 'hidden'), (0x4, 'system'), (0x20, 'archive'),
         (0x80, 'normal'), (0x100, 'temporary'), (0x400, 'reparse_point'), (0x800, 'compressed')]
SHOW = {1: 'normal', 3: 'maximized', 7: 'minimized'}


def filetime_iso(value: int) -> str | None:
    if value <= 0 or value > 2_650_467_744_000_000_000:
        return None
    try:
        dt = EPOCH + timedelta(microseconds=value // 10)
    except (OverflowError, ValueError):
        return None
    ns = (value % 10_000_000) * 100
    return f'{dt.year:04d}-{dt.month:02d}-{dt.day:02d}T{dt.hour:02d}:{dt.minute:02d}:{dt.second:02d}.{ns:09d}Z'


def read_string(data: bytes, pos: int, unicode: bool) -> tuple:
    if pos + 2 > len(data):
        return '', pos
    count = struct.unpack_from('<H', data, pos)[0]
    pos += 2
    if unicode:
        raw = data[pos:pos + count * 2]
        pos += count * 2
        return raw.decode('utf-16-le', 'replace'), pos
    raw = data[pos:pos + count]
    pos += count
    return raw.decode('latin-1', 'replace'), pos


def parse_link_info(data: bytes, start: int) -> str:
    if start + 4 > len(data):
        return ''
    size = struct.unpack_from('<I', data, start)[0]
    block = data[start:start + size]
    if len(block) < 32:
        return ''
    flags = struct.unpack_from('<I', block, 8)[0]
    if flags & 0x1:
        base_offset = struct.unpack_from('<I', block, 16)[0]
        if 0 < base_offset < len(block):
            end = block.find(b'\x00', base_offset)
            return block[base_offset:end if end > 0 else len(block)].decode('latin-1', 'replace')
    return ''


def main():
    resource.setrlimit(resource.RLIMIT_AS, (128 * 1024 * 1024, 128 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_CPU, (20, 20))
    resource.setrlimit(resource.RLIMIT_FSIZE, (4 * 1024 * 1024, 4 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    input_fd, output_dir, host = int(sys.argv[1]), sys.argv[2], sys.argv[3]
    with os.fdopen(input_fd, 'rb') as source:
        st = os.fstat(source.fileno())
        if not stat.S_ISREG(st.st_mode) or not 76 <= st.st_size <= MAX_INPUT:
            raise ValueError('Invalid shortcut file')
        data = source.read(MAX_INPUT + 1)
    if len(data) > MAX_INPUT:
        raise ValueError('Shortcut exceeds size limit')
    if struct.unpack_from('<I', data, 0)[0] != 0x4C or data[4:20] != HEADER_GUID:
        raise ValueError('Not a Windows Shell Link file')
    link_flags, file_attributes = struct.unpack_from('<II', data, 20)
    creation, access, write = struct.unpack_from('<QQQ', data, 28)
    file_size, icon_index, show_command = struct.unpack_from('<III', data, 52)
    record = {
        'data_type': 'lnk_shortcut',
        'target_file_size': file_size,
        'show_command': SHOW.get(show_command, show_command),
        'file_attributes': [name for bit, name in ATTRS if file_attributes & bit],
        'target_creation_time': filetime_iso(creation),
        'target_access_time': filetime_iso(access),
        'target_modification_time': filetime_iso(write),
        'fb_md': {'computer': host, 'source_format': 'windows_lnk', 'data_type': 'lnk_shortcut'},
    }
    pos = 76
    unicode = bool(link_flags & 0x80)
    if link_flags & 0x1:  # HasLinkTargetIDList
        if pos + 2 <= len(data):
            idlist_size = struct.unpack_from('<H', data, pos)[0]
            pos += 2 + idlist_size
    if link_flags & 0x2:  # HasLinkInfo
        record['local_base_path'] = parse_link_info(data, pos)
        if pos + 4 <= len(data):
            pos += struct.unpack_from('<I', data, pos)[0]
    for bit, field in ((0x4, 'name_string'), (0x8, 'relative_path'), (0x10, 'working_directory'),
                       (0x20, 'command_line_arguments'), (0x40, 'icon_location')):
        if link_flags & bit:
            value, pos = read_string(data, pos, unicode)
            record[field] = value
    name = 'lnk.lnk_shortcut.jsonl'
    fd = os.open(os.path.join(output_dir, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as out:
        out.write(json.dumps(record, ensure_ascii=False, separators=(',', ':')) + '\n')
    manifest = {'parser': 'Lnk', 'files': [name], 'record_count': 1}
    mfd = os.open(os.path.join(output_dir, 'run.json'), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(mfd, 'w', encoding='utf-8') as manifest_file:
        json.dump(manifest, manifest_file)


if __name__ == '__main__':
    try:
        main()
    except Exception:
        raise SystemExit(1)
