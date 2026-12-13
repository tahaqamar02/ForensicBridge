"""Resource-limited raw disk-image partition analyzer.

Reads the MBR and (when present) GPT partition structures and probes each
partition's first sectors for a filesystem signature. It does not mount, modify,
or extract file contents. This is process isolation and resource limiting, not an
OS security sandbox. Input is read from a parent-supplied descriptor.
"""
import json
import os
import resource
import stat
import struct
import sys

MAX_INPUT = 64 * 1024 * 1024 * 1024
SECTOR = 512
MAX_GPT_ENTRIES = 256
PROBE = 8192

MBR_TYPES = {0x07: 'NTFS/exFAT/HPFS', 0x0B: 'FAT32 (CHS)', 0x0C: 'FAT32 (LBA)',
             0x06: 'FAT16', 0x0E: 'FAT16 (LBA)', 0x83: 'Linux', 0x82: 'Linux swap',
             0x05: 'Extended (CHS)', 0x0F: 'Extended (LBA)', 0xEE: 'GPT protective',
             0xEF: 'EFI System', 0x27: 'Windows recovery', 0xAF: 'HFS/HFS+'}
GPT_TYPES = {
    'c12a7328-f81f-11d2-ba4b-00a0c93ec93b': 'EFI System',
    'e3c9e316-0b5c-4db8-817d-f92df00215ae': 'Microsoft Reserved',
    'ebd0a0a2-b9e5-4433-87c0-68b6b72699c7': 'Microsoft Basic Data',
    'de94bba4-06d1-4d40-a16a-bfd50179d6ac': 'Windows Recovery',
    '0fc63daf-8483-4772-8e79-3d69d8477de4': 'Linux filesystem',
    '0657fd6d-a4ab-43c4-84e5-0933c84b4f4f': 'Linux swap',
    '21686148-6449-6e6f-744e-656564454649': 'BIOS boot',
}


def guid_le(raw: bytes) -> str:
    a, b, c = struct.unpack_from('<IHH', raw, 0)
    d = raw[8:10]
    e = raw[10:16]
    return f'{a:08x}-{b:04x}-{c:04x}-{d.hex()}-{e.hex()}'


def filesystem_hint(probe: bytes) -> str:
    if len(probe) >= 11 and probe[3:11] == b'NTFS    ':
        return 'NTFS'
    if len(probe) >= 8 and probe[3:8] == b'EXFAT':
        return 'exFAT'
    if len(probe) >= 87 and probe[82:87] == b'FAT32':
        return 'FAT32'
    if len(probe) >= 59 and probe[54:59] in (b'FAT16', b'FAT12', b'FAT  '):
        return 'FAT'
    if len(probe) >= 0x440 and probe[0x438:0x43A] == b'\x53\xEF':
        return 'ext2/3/4'
    if len(probe) >= 0x10040 and probe[0x10000:0x10002] == b'\x53\xEF':
        return 'ext2/3/4'
    if len(probe) >= 4 and probe[0:4] == b'XFSB':
        return 'XFS'
    return 'unknown'


def probe_fs(source, start_lba: int, size: int) -> str:
    offset = start_lba * SECTOR
    if offset <= 0 or offset >= size:
        return 'unknown'
    try:
        source.seek(offset)
        return filesystem_hint(source.read(PROBE))
    except OSError:
        return 'unknown'


def read_gpt(source, size: int) -> list:
    source.seek(SECTOR)
    header = source.read(SECTOR)
    if header[0:8] != b'EFI PART':
        return []
    entry_lba, = struct.unpack_from('<Q', header, 72)
    num_entries, entry_size = struct.unpack_from('<II', header, 80)
    if not 0 < num_entries <= MAX_GPT_ENTRIES or not 0 < entry_size <= 512:
        raise ValueError('Invalid GPT entry array')
    records = []
    source.seek(entry_lba * SECTOR)
    table = source.read(num_entries * entry_size)
    for index in range(num_entries):
        entry = table[index * entry_size:(index + 1) * entry_size]
        if len(entry) < 56 or entry[0:16] == b'\x00' * 16:
            continue
        type_guid = guid_le(entry[0:16])
        first_lba, last_lba = struct.unpack_from('<QQ', entry, 32)
        name = entry[56:128].decode('utf-16-le', 'replace').split('\x00', 1)[0]
        records.append({
            'scheme': 'gpt', 'index': index + 1, 'type': type_guid,
            'type_name': GPT_TYPES.get(type_guid, 'unknown'), 'name': name,
            'start_lba': first_lba, 'end_lba': last_lba,
            'sector_count': max(0, last_lba - first_lba + 1),
            'size_bytes': max(0, (last_lba - first_lba + 1)) * SECTOR,
            'filesystem_hint': probe_fs(source, first_lba, size),
        })
    return records


def read_mbr(source, size: int) -> tuple:
    source.seek(0)
    mbr = source.read(SECTOR)
    if len(mbr) < SECTOR or mbr[510:512] != b'\x55\xAA':
        raise ValueError('No valid MBR boot signature')
    records = []
    gpt_present = False
    for index in range(4):
        entry = mbr[446 + index * 16:446 + (index + 1) * 16]
        ptype = entry[4]
        start_lba, sectors = struct.unpack_from('<II', entry, 8)
        if ptype == 0 or sectors == 0:
            continue
        if ptype == 0xEE:
            gpt_present = True
        records.append({
            'scheme': 'mbr', 'index': index + 1, 'type': f'0x{ptype:02X}',
            'type_name': MBR_TYPES.get(ptype, 'unknown'), 'bootable': entry[0] == 0x80,
            'start_lba': start_lba, 'sector_count': sectors,
            'end_lba': start_lba + sectors - 1, 'size_bytes': sectors * SECTOR,
            'filesystem_hint': probe_fs(source, start_lba, size),
        })
    return records, gpt_present


def main():
    resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024, 256 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
    resource.setrlimit(resource.RLIMIT_FSIZE, (16 * 1024 * 1024, 16 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    input_fd, output_dir, host = int(sys.argv[1]), sys.argv[2], sys.argv[3]
    with os.fdopen(input_fd, 'rb') as source:
        st = os.fstat(source.fileno())
        if not stat.S_ISREG(st.st_mode) or not SECTOR <= st.st_size <= MAX_INPUT:
            raise ValueError('Invalid disk image')
        size = st.st_size
        head = source.read(16)
        if head[0:4] in (b'EVF\x09', b'\x45\x56\x46\x09') or head[0:3] == b'EVF':
            raise ValueError('Expert Witness (E01) images are not supported; convert to raw first')
        if head[0:3] in (b'QFI',) or head[0:4] == b'KDMV':
            raise ValueError('Container image formats (qcow2/vmdk) are not supported; convert to raw first')
        fb_md = {'computer': host, 'source_format': 'raw_disk_image', 'data_type': 'disk_partitions'}
        records, gpt_present = read_mbr(source, size)
        if gpt_present:
            records = [r for r in records if r['type'] != '0xEE'] + read_gpt(source, size)
        overview = {'scheme': 'gpt' if gpt_present else 'mbr', 'sector_size': SECTOR,
                    'image_size_bytes': size, 'partition_count': len(records),
                    'data_type': 'disk_image_overview', 'fb_md': dict(fb_md, data_type='disk_image_overview')}
        name = 'disk.disk_partitions.jsonl'
        overview_name = 'disk.disk_image_overview.jsonl'
        count = 0
        for fname, rows in ((overview_name, [overview]), (name, records)):
            fd = os.open(os.path.join(output_dir, fname), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'w', encoding='utf-8') as out:
                for row in rows:
                    row.setdefault('fb_md', fb_md)
                    out.write(json.dumps(row, ensure_ascii=False, separators=(',', ':')) + '\n')
                    count += 1
        manifest = {'parser': 'DiskImage', 'files': [overview_name, name], 'record_count': count}
        mfd = os.open(os.path.join(output_dir, 'run.json'), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(mfd, 'w', encoding='utf-8') as manifest_file:
            json.dump(manifest, manifest_file)


if __name__ == '__main__':
    try:
        main()
    except Exception:
        raise SystemExit(1)
