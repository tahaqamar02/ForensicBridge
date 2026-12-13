"""Resource-limited ZIP reader; file descriptors are supplied by the parent.

This is process isolation and resource limiting, not an OS security sandbox.
"""
import json
import os
import resource
import stat
import struct
import sys
import zipfile

MAX_MEMBER = 128 * 1024 * 1024
MAX_DIRECTORY = 2 * 1024 * 1024
MAX_ENTRIES = 5000


def allowed(info):
    name = info.filename
    parts = name.split('/')
    kind = stat.S_IFMT(info.external_attr >> 16)
    return (not info.is_dir() and bool(name) and len(name) <= 1024 and '\\' not in name
            and all(part not in ('', '.', '..') for part in parts)
            and not any(ord(char) < 32 or ord(char) == 127 for char in name)
            and ':' not in parts[0] and kind in (0, stat.S_IFREG)
            and not (info.flag_bits & 1) and info.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
            and info.file_size <= MAX_MEMBER
            and (info.file_size == 0 or info.compress_size > 0 and info.file_size <= info.compress_size * 1000))


def main():
    resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024, 256 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_CPU, (20, 20))
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_MEMBER, MAX_MEMBER))
    resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    operation, archive_fd, output_fd, index = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
    if operation not in {'list', 'extract'}:
        raise ValueError('Invalid worker operation')
    with os.fdopen(archive_fd, 'rb') as source:
        st = os.fstat(source.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > 64 * 1024 * 1024:
            raise ValueError('Invalid archive')
        source.seek(max(0, st.st_size - 65557))
        tail = source.read()
        offset = tail.rfind(b'PK\x05\x06')
        if offset < 0 or len(tail) - offset < 22:
            raise ValueError('Invalid ZIP end record')
        _, disk, central_disk, disk_count, count, directory_size, directory_offset, comment_length = struct.unpack_from('<4s4H2LH', tail, offset)
        if (offset + 22 + comment_length != len(tail) or disk or central_disk or disk_count != count
                or count == 0xffff or directory_size == 0xffffffff or directory_offset == 0xffffffff
                or count > MAX_ENTRIES or directory_size > MAX_DIRECTORY
                or directory_offset + directory_size > st.st_size):
            raise ValueError('Unsupported or oversized ZIP directory')
        source.seek(0)
        with zipfile.ZipFile(source) as archive:
            infos = archive.infolist()
            if len(infos) != count or len(infos) > MAX_ENTRIES:
                raise ValueError('Invalid ZIP directory count')
            if operation == 'list':
                value = {'members':[{'index':i,'name':info.filename,'size':info.file_size,'compressed_size':info.compress_size,'importable':allowed(info)} for i,info in enumerate(infos)]}
            else:
                if index < 0 or index >= len(infos) or not allowed(infos[index]):
                    raise ValueError('ZIP member unavailable or unsupported')
                info = infos[index]
                count = 0
                with archive.open(info, 'r') as member, os.fdopen(output_fd, 'wb') as output:
                    while chunk := member.read(1024 * 1024):
                        count += len(chunk)
                        if count > MAX_MEMBER or count > info.file_size:
                            raise ValueError('ZIP member exceeds declared size')
                        output.write(chunk)
                if count != info.file_size:
                    raise ValueError('ZIP member size mismatch')
                value = {'index':index,'name':info.filename,'size':count}
            print(json.dumps(value, ensure_ascii=False, separators=(',', ':')))


if __name__ == '__main__':
    try:
        main()
    except Exception:
        # Do not copy evidence-controlled exception messages to logs.
        raise SystemExit(1)
