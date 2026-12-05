#!/Library/Frameworks/Python.framework/Versions/3.12/bin/python3
"""BROWSER helper: request the fixed protected Chrome instance; never fall back."""
from __future__ import annotations

import json
import socket
import sys

from browser_broker import MAX_REQUEST, SOCKET_PATH, RequestRejected, validate_request


def main(args: list[str] | None = None) -> int:
    urls = sys.argv[1:] if args is None else args
    try:
        validate_request({'urls': urls})
        payload = json.dumps({'urls': urls}, ensure_ascii=False).encode('utf-8')
        if len(payload) > MAX_REQUEST:
            raise RequestRejected('request_size')
        with socket.socket(socket.AF_UNIX) as peer:
            peer.settimeout(3)
            peer.connect(str(SOCKET_PATH))
            peer.sendall(payload)
            peer.shutdown(socket.SHUT_WR)
            peer.settimeout(45)
            response = bytearray()
            while b'\n' not in response and len(response) <= 2048:
                chunk = peer.recv(512)
                if not chunk:
                    break
                response.extend(chunk)
        result = json.loads(bytes(response).decode('utf-8'))
        if result == {'ok': True}:
            return 0
    except (OSError, ValueError, UnicodeError, RequestRejected):
        pass
    print('Claude 登录保护：专用 Chrome 未能安全打开。请检查住宅连接后重试；没有切换普通浏览器。', file=sys.stderr)
    return 78


if __name__ == '__main__':
    raise SystemExit(main())
