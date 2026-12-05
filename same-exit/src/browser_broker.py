#!/Library/Frameworks/Python.framework/Versions/3.12/bin/python3
"""Launch one dedicated Chrome profile outside Claude's inherited Seatbelt.

The local socket accepts URLs, never executable names or command-line options.
No request URL, authentication parameter, or browser output is logged.
"""
from __future__ import annotations

import ctypes
import errno
import json
import os
from pathlib import Path
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
from urllib.parse import urlsplit

GUARD = (Path.home() / '.claude-guard')
SOCKET_PATH = GUARD / 'browser.sock'
PROFILE = GUARD / 'login-browser-profile'
CHROME = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'
PROXY = 'http://127.0.0.1:19199'
MAX_REQUEST = 16 * 1024
FLAGS = (
    '--user-data-dir=' + str(PROFILE),
    '--proxy-server=' + PROXY,
    '--proxy-bypass-list=localhost;127.0.0.1;[::1]',
    '--disable-quic',
    '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-sync',
)
STOP = threading.Event()
LAUNCH_LOCK = threading.Lock()


class RequestRejected(Exception):
    """Messages are fixed diagnostic labels, never interpolated request data."""


def validate_request(data: object) -> list[str]:
    if not isinstance(data, dict) or set(data) != {'urls'}:
        raise RequestRejected('invalid_request')
    urls = data['urls']
    if not isinstance(urls, list) or not 1 <= len(urls) <= 8:
        raise RequestRejected('invalid_url_count')
    for url in urls:
        if not isinstance(url, str) or not url or len(url) > MAX_REQUEST:
            raise RequestRejected('invalid_url')
        if any(ord(c) < 33 or ord(c) == 127 or c.isspace() for c in url) or '\\' in url:
            raise RequestRejected('invalid_url_characters')
        try:
            url.encode('utf-8', errors='strict')
            parsed = urlsplit(url)
            host = parsed.hostname
            port = parsed.port
            if not host or parsed.username is not None or parsed.password is not None:
                raise ValueError()
            if port is not None and not 1 <= port <= 65535:
                raise ValueError()
            if parsed.scheme == 'https':
                continue
            if parsed.scheme == 'http' and host in {'localhost', '127.0.0.1', '::1'}:
                continue
        except (ValueError, UnicodeError):
            pass
        raise RequestRejected('unsupported_url')
    return urls


def decode_request(payload: bytes) -> list[str]:
    if not payload or len(payload) > MAX_REQUEST:
        raise RequestRejected('request_size')
    try:
        data = json.loads(payload.decode('utf-8', errors='strict'))
    except (UnicodeError, ValueError):
        raise RequestRejected('invalid_json') from None
    return validate_request(data)


def check_gate() -> None:
    try:
        with socket.create_connection(('127.0.0.1', 19200), timeout=3) as peer:
            peer.settimeout(32)
            peer.sendall(b'CHECK\n')
            result = b''
            while b'\n' not in result and len(result) < 2048:
                chunk = peer.recv(256)
                if not chunk:
                    break
                result += chunk
        if result.strip() == b'OK':
            return
    except OSError:
        pass
    raise RequestRejected('residential_gate_unavailable')


def process_argv(pid: int) -> list[str]:
    """Read exact Darwin argv; ps's printable output loses argument boundaries."""
    if sys.platform != 'darwin':
        raise RequestRejected('unsupported_platform')
    libc = ctypes.CDLL('/usr/lib/libSystem.B.dylib', use_errno=True)
    libc.sysctl.argtypes = (
        ctypes.POINTER(ctypes.c_int), ctypes.c_uint, ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p, ctypes.c_size_t,
    )
    libc.sysctl.restype = ctypes.c_int
    mib = (ctypes.c_int * 3)(1, 49, pid)  # CTL_KERN, KERN_PROCARGS2, pid
    size = ctypes.c_size_t(1024 * 1024)
    buffer = ctypes.create_string_buffer(size.value)
    if libc.sysctl(mib, 3, buffer, ctypes.byref(size), None, 0) != 0:
        if ctypes.get_errno() in {errno.ESRCH, errno.ENOENT}:
            return []
        raise RequestRejected('cannot_inspect_existing_chrome')
    data = buffer.raw[:size.value]
    if len(data) < ctypes.sizeof(ctypes.c_int):
        raise RequestRejected('invalid_process_arguments')
    argc = int.from_bytes(data[:4], byteorder=sys.byteorder, signed=True)
    if not 1 <= argc <= 65536:
        raise RequestRejected('invalid_process_arguments')
    executable_end = data.find(b'\0', 4)
    if executable_end < 0:
        raise RequestRejected('invalid_process_arguments')
    position = executable_end + 1
    while position < len(data) and data[position] == 0:
        position += 1
    args = data[position:].split(b'\0', argc)
    if len(args) < argc:
        raise RequestRejected('invalid_process_arguments')
    try:
        return [arg.decode('utf-8', errors='strict') for arg in args[:argc]]
    except UnicodeError:
        raise RequestRejected('invalid_process_arguments') from None


def option_values(args: list[str], name: str) -> list[str]:
    values = []
    for index, arg in enumerate(args):
        if arg.startswith(name + '='):
            values.append(arg[len(name) + 1:])
        elif arg == name:
            values.append(args[index + 1] if index + 1 < len(args) else '')
    return values


def validate_profile_arguments(args: list[str]) -> bool:
    """Return False for an unrelated profile; reject unsafe dedicated instances."""
    profiles = option_values(args, '--user-data-dir')
    wanted = str(PROFILE)
    if not any(os.path.normpath(value) == wanted for value in profiles):
        return False
    if len(profiles) != 1:
        raise RequestRejected('existing_profile_has_conflicting_options')
    unsafe = (
        '--no-proxy-server', '--proxy-auto-detect', '--proxy-pac-url',
        '--no-sandbox', '--disable-setuid-sandbox', '--disable-web-security',
        '--ignore-certificate-errors', '--ignore-certificate-errors-spki-list',
    )
    if any(arg == option or arg.startswith(option + '=') for arg in args for option in unsafe):
        raise RequestRejected('existing_profile_has_unsafe_options')
    for flag in FLAGS:
        name, sep, value = flag.partition('=')
        if sep:
            if option_values(args, name) != [value]:
                raise RequestRejected('existing_profile_missing_protection')
        elif flag not in args:
            raise RequestRejected('existing_profile_missing_protection')
    return True


def protected_chrome_pids() -> list[int]:
    try:
        rows = subprocess.check_output(
            ['/bin/ps', '-axo', 'uid=,pid=,comm='],
            text=True, errors='replace', timeout=4,
        ).splitlines()
    except (OSError, subprocess.SubprocessError):
        raise RequestRejected('cannot_inspect_existing_chrome') from None
    found = []
    for row in rows:
        fields = row.strip().split(None, 2)
        if len(fields) != 3 or fields[0] != str(os.getuid()):
            continue
        if fields[2] not in {CHROME, 'Google Chrome'}:
            continue
        try:
            pid = int(fields[1])
        except ValueError:
            continue
        args = process_argv(pid)
        if args and validate_profile_arguments(args[1:]):
            found.append(pid)
    return found


def chrome_environment() -> dict[str, str]:
    env = dict(os.environ)
    for key in list(env):
        if key.startswith(('ANTHROPIC_', 'CLAUDE_')) or key.lower() in {
            'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy',
        }:
            env.pop(key, None)
    for key in ('BASH_ENV', 'BROWSER', 'NODE_EXTRA_CA_CERTS', 'SSL_CERT_FILE',
                'REQUESTS_CA_BUNDLE', 'DYLD_INSERT_LIBRARIES', 'DYLD_LIBRARY_PATH'):
        env.pop(key, None)
    # Chrome's fixed command-line proxy is authoritative. These cover helpers
    # that respect environment proxies; no secret is embedded in the address.
    for key in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY',
                'http_proxy', 'https_proxy', 'all_proxy'):
        env[key] = PROXY
    env['NO_PROXY'] = env['no_proxy'] = 'localhost,127.0.0.1,::1'
    return env


def open_browser(urls: list[str]) -> None:
    with LAUNCH_LOCK:
        check_gate()
        protected_chrome_pids()  # Refuses an existing unprotected dedicated profile.
        if not Path(CHROME).is_file():
            raise RequestRejected('chrome_not_installed')
        PROFILE.mkdir(mode=0o700, exist_ok=True)
        if PROFILE.is_symlink() or PROFILE.stat().st_uid != os.getuid():
            raise RequestRejected('invalid_dedicated_profile')
        child = subprocess.Popen(
            ['/usr/bin/open', '-n', '-a', '/Applications/Google Chrome.app', '--args',
             *FLAGS, '--new-window', *urls], env=chrome_environment(),
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, start_new_session=True,
        )
        deadline = time.monotonic() + 4
        while time.monotonic() < deadline:
            if protected_chrome_pids():
                return
            if child.poll() not in (None, 0):
                raise RequestRejected('chrome_start_failed')
            time.sleep(0.1)
        raise RequestRejected('chrome_start_unverified')


def receive_request(peer: socket.socket) -> list[str]:
    peer.settimeout(3)
    payload = bytearray()
    while True:
        chunk = peer.recv(min(4096, MAX_REQUEST + 1 - len(payload)))
        if not chunk:
            break
        payload.extend(chunk)
        if len(payload) > MAX_REQUEST:
            raise RequestRejected('request_size')
    return decode_request(bytes(payload))


def handle(peer: socket.socket) -> None:
    response = {'ok': False, 'error': 'request_failed'}
    try:
        urls = receive_request(peer)
        open_browser(urls)
        response = {'ok': True}
        print('browser broker: protected browser request accepted', flush=True)
    except RequestRejected as exc:
        response = {'ok': False, 'error': str(exc)}
    except Exception:
        # Do not log exception strings: future subprocess errors might include URLs.
        response = {'ok': False, 'error': 'broker_internal_error'}
    try:
        peer.settimeout(2)
        peer.sendall(json.dumps(response).encode('utf-8') + b'\n')
    except OSError:
        pass
    finally:
        peer.close()


def main() -> int:
    os.umask(0o077)
    if not GUARD.is_dir() or GUARD.is_symlink():
        print('browser broker: invalid private directory', file=sys.stderr)
        return 78
    info = GUARD.stat()
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
        print('browser broker: private directory permissions required', file=sys.stderr)
        return 78
    if SOCKET_PATH.exists() or SOCKET_PATH.is_symlink():
        info = SOCKET_PATH.lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid():
            print('browser broker: unexpected socket path', file=sys.stderr)
            return 78
        with socket.socket(socket.AF_UNIX) as probe:
            probe.settimeout(1)
            try:
                probe.connect(str(SOCKET_PATH))
            except OSError as exc:
                if exc.errno not in {errno.ECONNREFUSED, errno.ENOENT}:
                    return 78
            else:
                print('browser broker: already running', file=sys.stderr)
                return 78
        SOCKET_PATH.unlink(missing_ok=True)
    server = socket.socket(socket.AF_UNIX)
    bound_inode = None
    try:
        server.bind(str(SOCKET_PATH))
        SOCKET_PATH.chmod(0o600)
        bound_inode = SOCKET_PATH.stat().st_ino
        server.listen(16)
        server.settimeout(1)
        signal.signal(signal.SIGTERM, lambda *_: STOP.set())
        signal.signal(signal.SIGINT, lambda *_: STOP.set())
        print('browser broker: ready', flush=True)
        while not STOP.is_set():
            try:
                peer, _ = server.accept()
            except socket.timeout:
                continue
            threading.Thread(target=handle, args=(peer,), daemon=True).start()
    finally:
        server.close()
        if bound_inode is not None:
            try:
                if SOCKET_PATH.lstat().st_ino == bound_inode:
                    SOCKET_PATH.unlink()
            except FileNotFoundError:
                pass
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
