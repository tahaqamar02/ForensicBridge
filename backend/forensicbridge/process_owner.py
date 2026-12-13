"""Conservative Linux process ownership checks for recoverable local work."""
import os
import socket
from pathlib import Path


def process_identity(pid: int) -> dict | None:
    """Identify a Linux process within its boot and PID namespace, or return unknown."""
    try:
        if int(Path('/proc/self/stat').read_text().split(' ', 1)[0]) != os.getpid():
            return None  # The proc mount does not describe this PID namespace.
        boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        namespace = os.stat('/proc/self/ns/pid').st_ino
        stat_text = Path(f'/proc/{pid}/stat').read_text()
        fields = stat_text[stat_text.rfind(')') + 2:].split()
        return {'host':socket.gethostname(), 'boot':boot, 'namespace':namespace, 'pid':pid,
                'start':fields[19], 'state':fields[0]}
    except (OSError, IndexError, ValueError):
        return None


def owner_is_gone(owner: dict, current: dict | None) -> bool:
    """Only conclude death when the original PID namespace is visible and comparable."""
    if not current or any(owner.get(k) != current.get(k) for k in ('host','boot','namespace')):
        return False
    pid = owner.get('pid')
    if isinstance(pid, bool) or not isinstance(pid, int) or not 0 < pid <= 2**31 - 1 or not isinstance(owner.get('start'), str):
        return False
    actual = process_identity(pid)
    if actual is not None:
        return actual['start'] != owner['start'] or actual['state'] in {'Z', 'X'}
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except (OSError, ValueError):
        pass
    return False

