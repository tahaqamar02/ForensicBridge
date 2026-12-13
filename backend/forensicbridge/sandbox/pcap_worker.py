"""Resource-limited network capture (pcap / pcapng) reader.

Parses packet metadata only (timestamps and network/transport headers); packet
payloads are never written out. This is process isolation and resource limiting,
not an OS security sandbox. Input is read from a parent-supplied descriptor.
"""
import json
import os
import resource
import stat
import struct
import sys
from datetime import datetime, timezone

MAX_INPUT = 1024 * 1024 * 1024
MAX_PACKETS = 500_000
MAX_CAPLEN = 262_144
SNAP_READ = 262_144

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_IPV6 = 0x86DD
ETHERTYPE_VLAN = 0x8100
PROTO = {1: 'icmp', 6: 'tcp', 17: 'udp', 58: 'icmpv6'}
TCP_FLAGS = [(0x01, 'FIN'), (0x02, 'SYN'), (0x04, 'RST'), (0x08, 'PSH'),
             (0x10, 'ACK'), (0x20, 'URG'), (0x40, 'ECE'), (0x80, 'CWR')]


def filetime_iso(seconds: int, fraction_ns: int) -> str | None:
    try:
        dt = datetime.fromtimestamp(seconds, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None
    return f'{dt.year:04d}-{dt.month:02d}-{dt.day:02d}T{dt.hour:02d}:{dt.minute:02d}:{dt.second:02d}.{fraction_ns % 1_000_000_000:09d}Z'


def ipv4(data: bytes) -> dict:
    if len(data) < 20:
        return {}
    ihl = (data[0] & 0x0F) * 4
    proto = data[9]
    src = '.'.join(str(b) for b in data[12:16])
    dst = '.'.join(str(b) for b in data[16:20])
    out = {'ip_version': 4, 'protocol': PROTO.get(proto, str(proto)), 'protocol_number': proto, 'src_ip': src, 'dst_ip': dst}
    transport(out, proto, data[ihl:] if 20 <= ihl <= len(data) else b'')
    return out


def ipv6(data: bytes) -> dict:
    if len(data) < 40:
        return {}
    nxt = data[6]
    src = ':'.join(f'{data[8+i]:02x}{data[9+i]:02x}' for i in range(0, 16, 2))
    dst = ':'.join(f'{data[24+i]:02x}{data[25+i]:02x}' for i in range(0, 16, 2))
    out = {'ip_version': 6, 'protocol': PROTO.get(nxt, str(nxt)), 'protocol_number': nxt, 'src_ip': src, 'dst_ip': dst}
    transport(out, nxt, data[40:])
    return out


def transport(out: dict, proto: int, data: bytes) -> None:
    if proto in (6, 17) and len(data) >= 4:
        out['src_port'], out['dst_port'] = struct.unpack_from('>HH', data, 0)
        if proto == 6 and len(data) >= 14:
            flags = data[13]
            out['tcp_flags'] = ','.join(name for bit, name in TCP_FLAGS if flags & bit)
    elif proto in (1, 58) and len(data) >= 2:
        out['icmp_type'], out['icmp_code'] = data[0], data[1]


def decode_link(link_type: int, data: bytes) -> dict:
    """Return network-layer fields for the supported link types."""
    ether_type = None
    payload = b''
    if link_type == 1 and len(data) >= 14:  # Ethernet
        ether_type = struct.unpack_from('>H', data, 12)[0]
        offset = 14
        while ether_type == ETHERTYPE_VLAN and len(data) >= offset + 4:
            ether_type = struct.unpack_from('>H', data, offset + 2)[0]
            offset += 4
        payload = data[offset:]
    elif link_type in (101, 12, 14):  # raw IP
        if data:
            ether_type = ETHERTYPE_IPV4 if (data[0] >> 4) == 4 else ETHERTYPE_IPV6 if (data[0] >> 4) == 6 else None
            payload = data
    elif link_type == 113 and len(data) >= 16:  # Linux cooked (SLL)
        ether_type = struct.unpack_from('>H', data, 14)[0]
        payload = data[16:]
    out = {'link_type': link_type}
    if ether_type is not None:
        out['ether_type'] = ether_type
    if ether_type == ETHERTYPE_IPV4:
        out.update(ipv4(payload))
    elif ether_type == ETHERTYPE_IPV6:
        out.update(ipv6(payload))
    return out


def summary(rec: dict) -> str:
    proto = rec.get('protocol', 'frame')
    src = rec.get('src_ip', '?')
    dst = rec.get('dst_ip', '?')
    if 'src_port' in rec:
        return f"{proto.upper()} {src}:{rec['src_port']} -> {dst}:{rec['dst_port']}"
    return f"{proto.upper()} {src} -> {dst}"


def iter_classic(source, byte_order: str, nano: bool):
    while header := source.read(16):
        if len(header) < 16:
            break
        ts_sec, ts_frac, incl_len, _orig = struct.unpack(byte_order + 'IIII', header)
        if incl_len > MAX_CAPLEN:
            raise ValueError('Packet exceeds capture-length limit')
        data = source.read(incl_len)
        if len(data) < incl_len:
            break
        frac_ns = ts_frac if nano else ts_frac * 1000
        yield ts_sec, frac_ns, 1, data


def iter_pcapng(source):
    """Yield enhanced/simple packets, tracking interface link types and resolutions."""
    interfaces: list[tuple[int, int]] = []
    source.seek(0)
    while head := source.read(8):
        if len(head) < 8:
            break
        block_type = struct.unpack('<I', head[0:4])[0]
        # Section Header Block carries the byte-order magic; support little-endian captures.
        if block_type == 0x0A0D0D0A:
            rest = source.read(4)
            total = struct.unpack('<I', head[4:8])[0]
            if rest != b'\x4d\x3c\x2b\x1a' and rest != b'\x1a\x2b\x3c\x4d':
                raise ValueError('Unsupported pcapng byte order')
            body = source.read(total - 12)
            if len(body) < total - 12:
                break
            interfaces = []
            continue
        total = struct.unpack('<I', head[4:8])[0]
        if total < 12 or total > MAX_CAPLEN + 1024:
            raise ValueError('Invalid pcapng block length')
        body = source.read(total - 8)
        if len(body) < total - 8:
            break
        if block_type == 1:  # Interface Description Block
            link_type = struct.unpack_from('<H', body, 0)[0]
            tsresol = 6
            pos = 8
            while pos + 4 <= len(body) - 4:
                code, length = struct.unpack_from('<HH', body, pos)
                pos += 4
                if code == 0:
                    break
                if code == 9 and length >= 1:
                    raw = body[pos]
                    tsresol = (raw & 0x7F) if not (raw & 0x80) else raw & 0x7F
                pos += length + ((4 - length % 4) % 4)
            interfaces.append((link_type, tsresol))
        elif block_type == 6 and len(body) >= 20:  # Enhanced Packet Block
            iface, ts_high, ts_low, cap_len = struct.unpack_from('<IIII', body, 0)
            if cap_len > MAX_CAPLEN:
                raise ValueError('Packet exceeds capture-length limit')
            data = body[20:20 + cap_len]
            link_type, tsresol = interfaces[iface] if iface < len(interfaces) else (1, 6)
            ticks = (ts_high << 32) | ts_low
            unit = 10 ** -tsresol if tsresol <= 18 else 1e-6
            total_seconds = ticks * unit
            sec = int(total_seconds)
            yield sec, int(round((total_seconds - sec) * 1e9)), link_type, data
        elif block_type == 3 and len(body) >= 4:  # Simple Packet Block
            link_type = interfaces[0][0] if interfaces else 1
            orig_len = struct.unpack_from('<I', body, 0)[0]
            data = body[4:4 + min(orig_len, MAX_CAPLEN)]
            yield 0, 0, link_type, data


def main():
    resource.setrlimit(resource.RLIMIT_AS, (768 * 1024 * 1024, 768 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_CPU, (90, 90))
    resource.setrlimit(resource.RLIMIT_FSIZE, (256 * 1024 * 1024, 256 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    input_fd, output_dir, host = int(sys.argv[1]), sys.argv[2], sys.argv[3]
    with os.fdopen(input_fd, 'rb') as source:
        st = os.fstat(source.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_INPUT or st.st_size < 24:
            raise ValueError('Invalid capture file')
        magic = source.read(4)
        classic = {b'\xa1\xb2\xc3\xd4': ('>', False), b'\xd4\xc3\xb2\xa1': ('<', False),
                   b'\xa1\xb2\x3c\x4d': ('>', True), b'\x4d\x3c\xb2\xa1': ('<', True)}
        fb_md = {'computer': host, 'source_format': 'pcap', 'data_type': 'network_packets'}
        name = 'cap.network_packets.jsonl'
        path = os.path.join(output_dir, name)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        count = 0
        with os.fdopen(fd, 'w', encoding='utf-8') as out:
            if magic in classic:
                byte_order, nano = classic[magic]
                source.seek(0)
                global_header = source.read(24)
                link_type_global = struct.unpack(byte_order + 'I', global_header[20:24])[0]
                packets = ((s, f, link_type_global, d) for (s, f, _lt, d) in iter_classic(source, byte_order, nano))
            elif magic == b'\x0a\x0d\x0d\x0a':
                packets = iter_pcapng(source)
            else:
                raise ValueError('Unrecognized capture format')
            for frame_index, (sec, frac_ns, link_type, data) in enumerate(packets, start=1):
                if count >= MAX_PACKETS:
                    raise ValueError('Capture exceeds the packet limit')
                rec = {'data_type': 'network_packets', 'frame_number': frame_index, 'frame_length': len(data), 'fb_md': fb_md}
                ts = filetime_iso(sec, frac_ns)
                if ts is not None:
                    rec['timestamp'] = ts
                rec.update(decode_link(link_type, data))
                rec['info'] = summary(rec)
                out.write(json.dumps(rec, ensure_ascii=False, separators=(',', ':')) + '\n')
                count += 1
        manifest = {'parser': 'Pcap', 'files': [name], 'record_count': count}
        mfd = os.open(os.path.join(output_dir, 'run.json'), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(mfd, 'w', encoding='utf-8') as manifest_file:
            json.dump(manifest, manifest_file)


if __name__ == '__main__':
    try:
        main()
    except Exception:
        raise SystemExit(1)
