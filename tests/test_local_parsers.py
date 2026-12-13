"""Tests for the built-in (non-OGRE) evidence-format parsers.

Covers pcap/pcapng network captures, raw disk images (MBR and GPT), Windows LNK
shortcuts, and memory-image triage, using synthetic fixtures generated in-test.
Each format is checked for parsing, timeline/correlation integration, output
verification, validation and error handling, and case isolation.
"""
import struct
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))
from forensicbridge.store import Store
from forensicbridge.evidence import EvidenceStore
from forensicbridge.processing import Processing


def classic_pcap() -> bytes:
    """One UDP/IPv4 packet in a little-endian microsecond classic pcap (Ethernet)."""
    udp = struct.pack('>HHHH', 1024, 53, 8, 0)
    ipv4 = struct.pack('>BBHHHBBH', 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0)
    ipv4 += bytes([192, 168, 1, 10]) + bytes([8, 8, 8, 8])
    frame = b'\xaa\xbb\xcc\xdd\xee\xff' + b'\x11\x22\x33\x44\x55\x66' + struct.pack('>H', 0x0800) + ipv4 + udp
    header = struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    packet = struct.pack('<IIII', 1600000000, 500000, len(frame), len(frame)) + frame
    return header + packet


def pcapng() -> bytes:
    """A minimal pcapng with a section header, one Ethernet IDB, and one packet."""
    shb = struct.pack('<III', 0x0A0D0D0A, 28, 0x1A2B3C4D) + struct.pack('<HHq', 1, 0, -1) + struct.pack('<I', 28)
    idb_body = struct.pack('<HHI', 1, 0, 0) + struct.pack('<I', 0)  # linktype 1 (Ethernet), snaplen 0, opt end
    idb = struct.pack('<II', 1, 12 + len(idb_body)) + idb_body + struct.pack('<I', 12 + len(idb_body))
    udp = struct.pack('>HHHH', 2000, 80, 8, 0)
    ipv4 = struct.pack('>BBHHHBBH', 0x45, 0, 20 + len(udp), 2, 0, 64, 17, 0) + bytes([10, 0, 0, 1]) + bytes([10, 0, 0, 2])
    frame = b'\x00' * 12 + struct.pack('>H', 0x0800) + ipv4 + udp
    cap_len = len(frame)
    pad = (4 - cap_len % 4) % 4
    epb_body = struct.pack('<IIII', 0, 0, 0, cap_len) + struct.pack('<I', cap_len) + frame + b'\x00' * pad
    epb = struct.pack('<II', 6, 12 + len(epb_body)) + epb_body + struct.pack('<I', 12 + len(epb_body))
    return shb + idb + epb


def mbr_disk(size: int = 2 * 1024 * 1024) -> bytes:
    image = bytearray(size)
    entry = bytes([0x80, 0, 0, 0, 0x07, 0, 0, 0]) + struct.pack('<II', 2048, 1024)  # NTFS, start 2048, 1024 sectors
    image[446:446 + 16] = entry
    image[510:512] = b'\x55\xAA'
    image[2048 * 512:2048 * 512 + 11] = b'\xeb\x52\x90NTFS    '  # NTFS boot signature at partition start
    return bytes(image)


def gpt_disk(size: int = 2 * 1024 * 1024) -> bytes:
    image = bytearray(size)
    image[446:446 + 16] = bytes([0, 0, 0, 0, 0xEE, 0, 0, 0]) + struct.pack('<II', 1, (size // 512) - 1)
    image[510:512] = b'\x55\xAA'
    header = bytearray(92)
    header[0:8] = b'EFI PART'
    struct.pack_into('<Q', header, 72, 2)   # partition entry array LBA
    struct.pack_into('<II', header, 80, 1, 128)  # one entry, 128 bytes each
    image[512:512 + len(header)] = header
    type_guid = bytes.fromhex('a2a0d0eb') + bytes.fromhex('e5b9') + bytes.fromhex('3344') + bytes.fromhex('87c0') + bytes.fromhex('68b6b72699c7')
    entry = bytearray(128)
    entry[0:16] = type_guid
    entry[16:32] = b'\x11' * 16
    struct.pack_into('<QQ', entry, 32, 34, 2000)
    entry[56:56 + len('Basic') * 2] = 'Basic'.encode('utf-16-le')
    image[1024:1024 + 128] = entry
    return bytes(image)


def lnk_file(when: datetime) -> tuple[bytes, str]:
    ft = int((when - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds()) * 10_000_000
    iso = f'{when.year:04d}-{when.month:02d}-{when.day:02d}T{when.hour:02d}:{when.minute:02d}:{when.second:02d}.000000000Z'
    guid = b'\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46'
    flags = 0x4 | 0x8 | 0x80  # HasName, HasRelativePath, IsUnicode
    header = struct.pack('<I', 0x4C) + guid + struct.pack('<II', flags, 0x20)
    header += struct.pack('<QQQ', ft, ft, ft) + struct.pack('<III', 4321, 0, 1) + struct.pack('<H', 0) + b'\x00' * 10
    name = 'Report'.encode('utf-16-le')
    rel = '..\\report.txt'.encode('utf-16-le')
    body = struct.pack('<H', len('Report')) + name + struct.pack('<H', len('..\\report.txt')) + rel
    return header + body, iso


class LocalParserTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.store = Store(self.root / 'db')
        self.evidence = EvidenceStore(self.store, self.root / 'evidence')
        self.case = self.store.create_case('Case', '', '')['id']
        self.other = self.store.create_case('Other', '', '')['id']
        self.engine = Processing(self.store, self.evidence, self.root, None)

    def _register(self, data: bytes, category: str, case: str | None = None) -> str:
        path = self.root / ('src-' + uuid4().hex)
        path.write_bytes(data)
        return self.evidence.register_file(case or self.case, path, source='synthetic', category=category)['id']

    def _records(self, run_id: str) -> list[dict]:
        return self.engine.records(self.case, run_id=run_id, limit=500)['records']

    # ---- capabilities ----
    def test_capabilities_lists_builtin_parsers(self):
        caps = self.engine.capabilities()
        names = {p['name'] for p in caps['parsers']}
        self.assertTrue({'pcap', 'disk_image', 'lnk', 'memory'} <= names)
        builtin = {p['name'] for p in caps['parsers'] if p.get('engine') == 'builtin'}
        self.assertEqual(builtin, {'pcap', 'disk_image', 'lnk', 'memory'})
        self.assertIn('available', caps['memory_deep_analysis'])

    # ---- pcap ----
    def test_classic_pcap_parses_and_builds_timeline(self):
        evidence_id = self._register(classic_pcap(), 'pcap')
        run = self.engine.process_local(self.case, evidence_id, 'sensor-1', 'pcap')
        self.assertEqual(run['status'], 'completed')
        self.assertEqual(run['record_count'], 1)
        record = self._records(run['id'])[0]['record']
        self.assertEqual(record['data_type'], 'network_packets')
        self.assertEqual(record['protocol'], 'udp')
        self.assertEqual(record['src_ip'], '192.168.1.10')
        self.assertEqual(record['dst_ip'], '8.8.8.8')
        self.assertEqual(record['dst_port'], 53)
        timeline = self.engine.timeline(self.case, data_type='network_packets')['events']
        self.assertEqual(len(timeline), 1)
        self.assertEqual(timeline[0]['timestamp_utc'], '2020-09-13T12:26:40.500000000Z')
        self.assertEqual(timeline[0]['host'], 'sensor-1')

    def test_pcapng_parses_packet(self):
        evidence_id = self._register(pcapng(), 'pcapng')
        run = self.engine.process_local(self.case, evidence_id, 'sensor-2', 'pcap')
        self.assertEqual(run['record_count'], 1)
        record = self._records(run['id'])[0]['record']
        self.assertEqual(record['src_ip'], '10.0.0.1')
        self.assertEqual(record['dst_port'], 80)

    def test_pcap_endpoints_indexed_as_entities(self):
        evidence_id = self._register(classic_pcap(), 'pcap')
        run = self.engine.process_local(self.case, evidence_id, 'sensor-1', 'pcap')
        with self.store.connect() as db:
            addresses = {row['normalized'] for row in db.execute(
                "SELECT normalized FROM artifact_entities WHERE kind='ip_address' AND run_id=?", (run['id'],))}
        self.assertEqual(addresses, {'192.168.1.10', '8.8.8.8'})

    # ---- disk image ----
    def _by_type(self, run_id: str) -> dict:
        grouped: dict[str, list] = {}
        for item in self._records(run_id):
            grouped.setdefault(item['data_type'], []).append(item['record'])
        return grouped

    def test_mbr_disk_image_partitions(self):
        evidence_id = self._register(mbr_disk(), 'disk_image')
        run = self.engine.process_local(self.case, evidence_id, 'host-a', 'disk_image')
        self.assertEqual(run['status'], 'completed')
        grouped = self._by_type(run['id'])
        overview = grouped['disk_image_overview'][0]
        partition = grouped['disk_partitions'][0]
        self.assertEqual(overview['scheme'], 'mbr')
        self.assertEqual(overview['partition_count'], 1)
        self.assertEqual(partition['type'], '0x07')
        self.assertTrue(partition['bootable'])
        self.assertEqual(partition['filesystem_hint'], 'NTFS')
        self.assertEqual(partition['start_lba'], 2048)

    def test_gpt_disk_image_partitions(self):
        evidence_id = self._register(gpt_disk(), 'disk_image')
        run = self.engine.process_local(self.case, evidence_id, 'host-b', 'disk_image')
        grouped = self._by_type(run['id'])
        self.assertEqual(grouped['disk_image_overview'][0]['scheme'], 'gpt')
        gpt = grouped['disk_partitions']
        self.assertEqual(len(gpt), 1)
        self.assertEqual(gpt[0]['type_name'], 'Microsoft Basic Data')
        self.assertEqual(gpt[0]['name'], 'Basic')

    # ---- lnk ----
    def test_lnk_shortcut_times_and_strings(self):
        data, iso = lnk_file(datetime(2021, 6, 15, 8, 30, 0, tzinfo=timezone.utc))
        evidence_id = self._register(data, 'lnk')
        run = self.engine.process_local(self.case, evidence_id, 'workstation', 'lnk')
        self.assertEqual(run['record_count'], 1)
        record = self._records(run['id'])[0]['record']
        self.assertEqual(record['data_type'], 'lnk_shortcut')
        self.assertEqual(record['target_file_size'], 4321)
        self.assertEqual(record['target_modification_time'], iso)
        self.assertEqual(record['name_string'], 'Report')
        self.assertEqual(record['relative_path'], '..\\report.txt')
        events = self.engine.timeline(self.case, data_type='lnk_shortcut')['events']
        self.assertEqual(len(events), 3)  # creation, modification, access all present

    # ---- memory ----
    def test_memory_crashdump_overview(self):
        data = b'PAGEDU64' + struct.pack('<II', 15, 1) + b'\x00' * 8 + struct.pack('<Q', 0x1AB000) + b'\x00' * 4096
        evidence_id = self._register(data, 'memory')
        run = self.engine.process_local(self.case, evidence_id, 'server-x', 'memory')
        self.assertEqual(run['record_count'], 1)
        record = self._records(run['id'])[0]['record']
        self.assertEqual(record['data_type'], 'memory_overview')
        self.assertEqual(record['format'], 'windows_crashdump_64')
        self.assertIn('volatility3_available', record)
        self.assertEqual(record['dump_major_version'], 15)

    def test_memory_raw_overview(self):
        evidence_id = self._register(b'\x00' * 4096, 'memory')
        run = self.engine.process_local(self.case, evidence_id, 'server-y', 'memory')
        record = self._records(run['id'])[0]['record']
        self.assertEqual(record['format'], 'raw')

    # ---- validation & error handling ----
    def test_wrong_format_is_rejected_before_a_run(self):
        evidence_id = self._register(b'not a capture at all', 'pcap')
        with self.assertRaises(ValueError):
            self.engine.process_local(self.case, evidence_id, 'sensor', 'pcap')
        self.assertEqual(self.engine.list_runs(self.case), [])

    def test_registry_hive_rejected_as_memory(self):
        evidence_id = self._register(b'regf' + b'\x00' * 200, 'memory')
        with self.assertRaises(ValueError):
            self.engine.process_local(self.case, evidence_id, 'host', 'memory')

    def test_corrupt_capture_after_valid_magic_fails_run(self):
        # Valid classic magic + global header, then a packet claiming an oversized length.
        header = struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
        bad = header + struct.pack('<IIII', 1, 0, 9_000_000, 9_000_000) + b'\x00' * 32
        evidence_id = self._register(bad, 'pcap')
        with self.assertRaises(RuntimeError):
            self.engine.process_local(self.case, evidence_id, 'sensor', 'pcap')
        run = self.engine.list_runs(self.case)[0]
        self.assertEqual(run['status'], 'failed')

    def test_unknown_parser_rejected(self):
        evidence_id = self._register(classic_pcap(), 'pcap')
        with self.assertRaises(ValueError):
            self.engine.process_local(self.case, evidence_id, 'sensor', 'bogus')

    def test_invalid_host_rejected(self):
        evidence_id = self._register(classic_pcap(), 'pcap')
        with self.assertRaises(ValueError):
            self.engine.process_local(self.case, evidence_id, 'bad host!', 'pcap')

    def test_cross_case_evidence_rejected(self):
        evidence_id = self._register(classic_pcap(), 'pcap', case=self.other)
        with self.assertRaises(KeyError):
            self.engine.process_local(self.case, evidence_id, 'sensor', 'pcap')

    # ---- output verification & integrity ----
    def test_output_is_verifiable_after_processing(self):
        evidence_id = self._register(classic_pcap(), 'pcap')
        run = self.engine.process_local(self.case, evidence_id, 'sensor-1', 'pcap')
        outputs = self.engine.outputs(self.case, run['id'])
        self.assertTrue(outputs)
        result = self.engine.verify_output(self.case, run['id'], outputs[0]['output_file'])
        self.assertTrue(result['match'])


if __name__ == '__main__':
    unittest.main()
