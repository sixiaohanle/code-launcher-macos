"""Opt-in anonymous real-network checks with bounded local candidate-failure injection.

Run only while the dedicated entry is closed and Claude Desktop is not using it.
No server, system proxy, account, Cookie or application data is changed.
"""
from __future__ import annotations
import argparse
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time
import uuid

RUNTIME = Path.home() / '.claude-guard/runtime'
sys.path.insert(0, str(RUNTIME))
import ccg_gate as gate
import ccg_guard as guard
from entry_preflight import gate_request, save_report
from session_policy import FIXED_IP, FIXED_REGION

ROOT = Path.home() / '.claude-guard'
DOMAIN = f'gui/{os.getuid()}'
CORE = 'org.example.claude-residential-core'


def command(*args):
    return subprocess.run(args, capture_output=True, text=True, timeout=10)


def run(output):
    ps = command('/bin/ps', '-axo', 'comm=')
    if '/Applications/Claude专用入口.app/Contents/MacOS/ClaudeEntry' in ps.stdout.splitlines():
        raise RuntimeError('Close the dedicated entry before the opt-in check.')
    for port in (19198, 19199, 19200, 19201, 19202):
        with socket.socket() as peer:
            if peer.connect_ex(('127.0.0.1', port)) == 0:
                raise RuntimeError('Dedicated ports must be closed before the opt-in check.')
    state = json.loads((ROOT / 'state.json').read_text())
    if not state.get('same_exit_failover'):
        raise RuntimeError('The deployed route does not enable pinned same-exit protocols.')
    result = {'version': 1, 'kind': 'real-network-with-local-candidate-failure-injection',
              'expected_ip': FIXED_IP, 'expected_region': FIXED_REGION, 'stages': []}
    session_id, token = uuid.uuid4().hex, uuid.uuid4().hex
    stopped = threading.Event()
    disabled = set()
    original_guard = gate.run_guard
    def injected_guard(mode, timeout, route=None):
        if route in disabled:
            return False, 'local diagnostic candidate failure injection'
        return original_guard(mode, timeout, route)
    def permit():
        while not stopped.is_set():
            save_report(ROOT/'session-permit.json', {'version': 1, 'active': True, 'pid': os.getpid(),
                'expires': time.time()+12, 'phase': 'checking', 'session_id': session_id, 'probe_token': token})
            stopped.wait(2)
    def accept_loop(server, handler):
        while not gate.stop_event.is_set():
            try: peer, _ = server.accept()
            except socket.timeout: continue
            except OSError: return
            threading.Thread(target=handler, args=(peer,), daemon=True).start()
    def record(stage, expected):
        snapshot = gate.route_snapshot()
        route = snapshot[0] if snapshot else None
        item = {'stage': stage, 'route': route, 'injected_unavailable': sorted(disabled)}
        if route not in expected: raise RuntimeError(f'{stage}: unexpected selected protocol {route}')
        if route is not None:
            status, _, trace = gate_request('www.cloudflare.com', '/cdn-cgi/trace', guard.TLS_CONTEXT, token)
            values = dict(line.split('=', 1) for line in trace.splitlines() if '=' in line)
            item.update(http=status, ip=values.get('ip'), region=values.get('loc'))
            if status != 200 or item['ip'] != FIXED_IP or item['region'] != FIXED_REGION:
                raise RuntimeError(f'{stage}: actual egress mismatch')
        else:
            peer = socket.create_connection(('127.0.0.1', 19199), timeout=2)
            try:
                peer.settimeout(2)
                peer.sendall(b'CONNECT www.cloudflare.com:443 HTTP/1.1\r\n\r\n')
                try: reply = peer.recv(128)
                except ConnectionResetError: reply = b''
                if b' 200 ' in reply: raise RuntimeError('Blocked gate accepted CONNECT')
                item['connect_blocked'] = True
            finally: peer.close()
        result['stages'].append(item)
        return route
    try:
        save_report(ROOT/'entry-authorization.json', {'version':1, 'active':False})
        save_report(ROOT/'entry-pending.json', {'version':1, 'status':'inactive'})
        threading.Thread(target=permit, daemon=True).start()
        for _ in range(30):
            if (ROOT/'session-permit.json').exists():
                try:
                    if json.loads((ROOT/'session-permit.json').read_text()).get('pid') == os.getpid(): break
                except ValueError: pass
            time.sleep(.1)
        command('/bin/launchctl', 'enable', f'{DOMAIN}/{CORE}')
        boot = command('/bin/launchctl', 'bootstrap', DOMAIN, str(Path.home()/'Library/LaunchAgents'/f'{CORE}.plist'))
        if boot.returncode: raise RuntimeError('Dedicated core did not start')
        deadline = time.monotonic()+8
        while not guard.tcp_open('127.0.0.1',19198) and time.monotonic()<deadline: time.sleep(.1)
        gate.same_exit_route_ports = {route: policy.port for route,policy in guard.DEDICATED_ROUTES.items()}
        gate.run_guard = injected_guard
        gate.listener = gate.serve(('127.0.0.1',19199),None)
        gate.control_listener = gate.serve(('127.0.0.1',19200),None)
        threading.Thread(target=accept_loop,args=(gate.listener,lambda peer: gate.relay(peer,('127.0.0.1',19198))),daemon=True).start()
        threading.Thread(target=accept_loop,args=(gate.control_listener,gate.handle_control),daemon=True).start()
        gate.same_exit_probe_cycle()
        current = record('initial_validated_route', set(gate.same_exit_route_ports))
        while current is not None:
            disabled.add(current)
            gate.same_exit_probe_cycle()
            record(current+'_revoked', {None})
            candidates = set(gate.same_exit_route_ports) - disabled
            if not candidates:
                gate.same_exit_probe_cycle()
                record('fallback_blocked', {None})
                break
            # The losing backup may still be finishing its bounded check. Use
            # the same recheck interval as the runtime to validate the survivor.
            deadline = time.monotonic() + 35
            while time.monotonic() < deadline:
                gate.same_exit_probe_cycle()
                if gate.route_snapshot() is not None:
                    break
                time.sleep(2)
            current = record('fallback_after_'+current, candidates)
        disabled.clear()
        gate.same_exit_probe_cycle()
        record('recovery_validated_route', set(gate.same_exit_route_ports))
        result['ok'] = True
    except Exception as error:
        result['ok'] = False
        result['error_type'] = type(error).__name__
        # Explicit stage-only errors contain no credentials or request data.
        if isinstance(error,RuntimeError): result['message'] = str(error)
    finally:
        gate.stop_event.set(); gate.close_all_active()
        for server in (gate.listener,gate.control_listener):
            if server is not None: gate.close_socket(server)
        command('/bin/launchctl','disable',f'{DOMAIN}/{CORE}')
        command('/bin/launchctl','bootout',f'{DOMAIN}/{CORE}')
        stopped.set()
        time.sleep(.1)
        save_report(ROOT/'session-permit.json', {'version':1,'active':False,'expires':0,'pid':os.getpid()})
        save_report(ROOT/'entry-authorization.json', {'version':1,'active':False})
        save_report(ROOT/'entry-pending.json', {'version':1,'status':'inactive'})
        gate.run_guard = original_guard
        output.parent.mkdir(parents=True,exist_ok=True)
        output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
        output.chmod(0o600)
    return result


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run',action='store_true',required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    result=run(args.output)
    print(json.dumps(result,ensure_ascii=False))
    raise SystemExit(0 if result.get('ok') else 1)
