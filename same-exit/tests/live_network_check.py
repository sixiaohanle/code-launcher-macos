"""Opt-in live diagnostics. No account requests, tokens, or network mutations."""
import concurrent.futures
import datetime
import http.client
import json
from pathlib import Path
import socket
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "artifacts"
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from ccg_guard import TLS_CONTEXT
from session_backend import status

def stamp(): return datetime.datetime.now().astimezone().isoformat()

def request(port, host, path):
    conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=10, context=TLS_CONTEXT)
    conn.set_tunnel(host, 443)
    try:
        conn.request("GET", path, headers={"Connection": "close"})
        response = conn.getresponse(); body = response.read(8192).decode("utf-8", "replace")
        if host == "api.ipify.org": result = json.loads(body)
        else: result = dict(line.split("=", 1) for line in body.splitlines() if "=" in line)
        return {"http": response.status, "ip": result.get("ip"), "region": result.get("loc")}
    except Exception as error: return {"error": type(error).__name__}
    finally: conn.close()

def measure(stage):
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        residential = pool.submit(request, 19199, "www.cloudflare.com", "/cdn-cgi/trace")
        ordinary = pool.submit(request, 7890, "api.ipify.org", "/?format=json")
        result = {"stage": stage, "time": stamp(), "residential": residential.result(), "ordinary": ordinary.result()}
    result["session"] = status()
    result["system_proxy"] = subprocess.check_output(["/usr/sbin/scutil", "--proxy"], text=True)
    process = subprocess.check_output(["/bin/ps", "-axo", "pid=,comm="], text=True)
    result["ordinary_app_processes"] = [line.strip() for line in process.splitlines() if "/FlClash.app/" in line]
    (OUT / ("live-stage-" + stage + ".json")).write_text(json.dumps(result, ensure_ascii=False, indent=2))
    return result

def hold():
    output = OUT / "live-tunnel-history.jsonl"
    stream = None; identifier = 0
    started = time.monotonic()
    with output.open("w") as log:
        while time.monotonic() - started < 420:
            stage_file = OUT / "live-current-stage.txt"
            stage = stage_file.read_text().strip() if stage_file.exists() else "baseline"
            if stage == "finished": break
            result = {"time": stamp(), "stage": stage, "stream": identifier}
            try:
                if stream is None:
                    raw = socket.create_connection(("127.0.0.1", 19199), timeout=8)
                    raw.sendall(b"CONNECT www.cloudflare.com:443 HTTP/1.1\r\nHost: www.cloudflare.com:443\r\n\r\n")
                    header = b""
                    while b"\r\n\r\n" not in header and len(header) < 8192:
                        chunk = raw.recv(1)
                        if not chunk: raw.close(); raise EOFError("gate closed")
                        header += chunk
                    if not header.startswith(b"HTTP/1.1 200"): raw.close(); raise OSError("proxy refused")
                    stream = TLS_CONTEXT.wrap_socket(raw, server_hostname="www.cloudflare.com")
                    stream.settimeout(8); identifier += 1; result["stream"] = identifier
                stream.sendall(b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: www.cloudflare.com\r\nConnection: keep-alive\r\n\r\n")
                response = http.client.HTTPResponse(stream); response.begin()
                body = response.read(8192).decode("utf-8", "replace")
                trace = dict(line.split("=", 1) for line in body.splitlines() if "=" in line)
                result.update(http=response.status, ip=trace.get("ip"), region=trace.get("loc"))
            except Exception as error:
                result["error"] = type(error).__name__
                if stream:
                    stream.close(); stream = None
            log.write(json.dumps(result, ensure_ascii=False) + "\n"); log.flush()
            time.sleep(3)
    if stream: stream.close()
    return {"history": str(output)}

if __name__ == "__main__":
    print(json.dumps(hold() if sys.argv[1] == "hold" else measure(sys.argv[1]), ensure_ascii=False))
