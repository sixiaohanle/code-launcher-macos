#!/Library/Frameworks/Python.framework/Versions/3.12/bin/python3
"""Claude-only launch environment; no system proxy or normal browser changes."""
import os
from pathlib import Path
import socket
import subprocess
import sys

H = Path.home()
G = H / '.claude-guard'
PROXY = 'http://127.0.0.1:19199'
DESKTOP_FLAGS = (
    '--proxy-server=' + PROXY,
    '--disable-quic',
    '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
)
PROTECTED_OPTIONS = tuple(flag.partition('=')[0] for flag in DESKTOP_FLAGS)
UNSAFE_OPTIONS = (
    '--no-proxy-server', '--proxy-pac-url', '--proxy-auto-detect', '--proxy-bypass-list',
    '--enable-quic', '--host-resolver-rules', '--host-rules',
)

def ready():
    try:
        with socket.create_connection(('127.0.0.1', 19200), timeout=3) as s:
            s.settimeout(32)
            s.sendall(b'CHECK\n')
            response = s.recv(1024)
        if response.strip() == b'OK':
            return
    except OSError:
        pass
    print('Claude 住宅保护：出口尚未通过验证，已阻止启动。请稍后重试。', file=sys.stderr)
    raise SystemExit(78)

def environment():
    env = dict(os.environ)
    for k in list(env):
        if k.startswith(('ANTHROPIC_', 'CLAUDE_')) or k.lower() in (
                'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy'):
            env.pop(k, None)
    for k in ('HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','http_proxy','https_proxy','all_proxy'):
        env[k] = PROXY
    env['NO_PROXY'] = env['no_proxy'] = 'localhost,127.0.0.1,::1'
    env['BROWSER'] = str(G / 'bin/claude-login-browser')
    env['PATH'] = str(G / 'bin') + ':' + env.get('PATH', '/usr/bin:/bin')
    # The previous session supplied a shared CA override. Use macOS defaults in
    # this clean Claude environment without changing any other application.
    for k in ('NODE_EXTRA_CA_CERTS','SSL_CERT_FILE','REQUESTS_CA_BUNDLE'):
        env.pop(k, None)
    return env

def main():
    mode = sys.argv[1]
    args = sys.argv[2:]
    if mode != 'desktop':
        return 64
    if any(arg.partition('=')[0] in PROTECTED_OPTIONS + UNSAFE_OPTIONS for arg in args):
        return 64
    ready()
    env = environment()
    cmd = ['/Applications/Claude.app/Contents/MacOS/Claude', *DESKTOP_FLAGS, *args]
    # Electron applies its own sandbox; use the fixed proxy without nesting Seatbelt.
    os.execve(cmd[0], cmd, env)

if __name__ == '__main__':
    raise SystemExit(main())
