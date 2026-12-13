"""Resource-limited memory-image triage worker.

Identifies the dump format and records an overview. Deep plugin analysis (process
and network listing) requires Volatility 3 and matching symbol tables; when those
are unavailable the worker records that limitation rather than guessing. This is
process isolation and resource limiting, not an OS security sandbox.
"""
import importlib.util
import json
import os
import resource
import stat
import struct
import sys

MAX_INPUT = 64 * 1024 * 1024 * 1024


def detect(head: bytes) -> tuple:
    """Return (format, signature, note) from the leading bytes."""
    if head[0:8] == b'PAGEDU64':
        return 'windows_crashdump_64', 'PAGEDU64', 'Microsoft 64-bit kernel crash dump.'
    if head[0:8] == b'PAGEDUMP':
        return 'windows_crashdump_32', 'PAGEDUMP', 'Microsoft 32-bit kernel crash dump.'
    if head[0:4] == b'EMiL':
        return 'lime', 'EMiL', 'LiME (Linux Memory Extractor) format.'
    if head[0:4] in (b'hibr', b'HIBR', b'wake', b'WAKE'):
        return 'windows_hibernation', head[0:4].decode('latin-1'), 'Windows hibernation file.'
    if head[0:4] == b'\x7fELF':
        return 'elf_core', '\\x7fELF', 'ELF core / crash dump.'
    if head[0:5] == b'REGF\x00' or head[0:4] == b'regf':
        return 'not_memory_registry', 'regf', 'This is a registry hive, not a memory image.'
    return 'raw', None, 'Unstructured (raw) physical memory image; format not self-describing.'


def crashdump_fields(data: bytes) -> dict:
    out = {}
    if len(data) >= 0x40 and data[0:8] in (b'PAGEDU64', b'PAGEDUMP'):
        try:
            major, minor = struct.unpack_from('<II', data, 8)
            out['dump_major_version'] = major
            out['dump_minor_version'] = minor
            out['directory_table_base'] = struct.unpack_from('<Q', data, 0x18)[0]
        except struct.error:
            pass
    return out


def main():
    resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024, 256 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_CPU, (30, 30))
    resource.setrlimit(resource.RLIMIT_FSIZE, (4 * 1024 * 1024, 4 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    input_fd, output_dir, host = int(sys.argv[1]), sys.argv[2], sys.argv[3]
    with os.fdopen(input_fd, 'rb') as source:
        st = os.fstat(source.fileno())
        if not stat.S_ISREG(st.st_mode) or not 64 <= st.st_size <= MAX_INPUT:
            raise ValueError('Invalid memory image')
        head = source.read(4096)
    fmt, signature, note = detect(head)
    if fmt == 'not_memory_registry':
        raise ValueError('Input is a registry hive, not a memory image')
    volatility_available = importlib.util.find_spec('volatility3') is not None
    record = {
        'data_type': 'memory_overview',
        'format': fmt,
        'signature': signature,
        'image_size_bytes': st.st_size,
        'detection_note': note,
        'volatility3_available': volatility_available,
        'deep_analysis_note': (
            'Process and network plugin analysis requires Volatility 3 and symbol '
            'tables matching the captured OS build; configure them to enable it.'
            if not volatility_available else
            'Volatility 3 is installed; plugin analysis still requires symbol tables '
            'matching the captured OS build.'
        ),
        'fb_md': {'computer': host, 'source_format': 'memory_image', 'data_type': 'memory_overview'},
    }
    record.update(crashdump_fields(head))
    name = 'mem.memory_overview.jsonl'
    fd = os.open(os.path.join(output_dir, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as out:
        out.write(json.dumps(record, ensure_ascii=False, separators=(',', ':')) + '\n')
    manifest = {'parser': 'Memory', 'files': [name], 'record_count': 1}
    mfd = os.open(os.path.join(output_dir, 'run.json'), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(mfd, 'w', encoding='utf-8') as manifest_file:
        json.dump(manifest, manifest_file)


if __name__ == '__main__':
    try:
        main()
    except Exception:
        raise SystemExit(1)
