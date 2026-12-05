"""Prepare a new local deployment directory without starting any services."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import shlex
import shutil
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
sys.path.insert(0, str(SRC))
from ccg_guard import DEDICATED_ROUTES, state_for_route, valid_dedicated_config
from route_pins import FIXED_IP, FIXED_REGION, INTERFACE, SERVER_IP, TLS_NAME


def substitute(value, bindings):
    if isinstance(value, dict):
        return {key: substitute(item, bindings) for key, item in value.items()}
    if isinstance(value, list):
        return [substitute(item, bindings) for item in value]
    if isinstance(value, str):
        for key, text in bindings.items():
            value = value.replace(key, text)
    return value


def build_payload(folder, nodes, mihomo):
    home = Path.home()
    guard = home / ".claude-guard"
    python = "/Library/Frameworks/Python.framework/Versions/3.12/bin/python3"
    bindings = {"__HOME__": str(home), "__PYTHON__": python, "__MIHOMO__": str(mihomo),
                "__EXPECTED_IP__": FIXED_IP, "__REGION__": FIXED_REGION}
    state = substitute(json.loads((ROOT / "templates/state.json").read_text()), bindings)
    core = {"mixed-port": 0, "allow-lan": False, "bind-address": "127.0.0.1", "mode": "rule",
            "log-level": "warning", "ipv6": False, "interface-name": INTERFACE, "tun": {"enable": False},
            "external-controller-unix": state["controller"]["path"], "profile": {"store-selected": False},
            "proxies": [], "listeners": [], "rules": ["MATCH,REJECT"]}
    allowed = {"hy2": {"password", "obfs", "obfs-password", "alpn"},
               "reality": {"uuid", "servername", "client-fingerprint", "flow", "reality-opts"},
               "tls": {"uuid", "client-fingerprint"}}
    if set(nodes) != set(allowed):
        raise ValueError("Expected hy2, reality and tls settings")
    for key, route in DEDICATED_ROUTES.items():
        options = nodes[key]
        if not isinstance(options, dict) or set(options) - allowed[key]:
            raise ValueError(f"Unexpected options for {key}")
        proxy = dict(options, name=route.node, type=route.transport, server=SERVER_IP, port=route.server_port)
        proxy.update({"interface-name": INTERFACE, "skip-cert-verify": False})
        if key == "hy2":
            proxy["sni"] = TLS_NAME
        else:
            proxy.update(tls=True, network="tcp", udp=False)
            if key == "tls":
                proxy["servername"] = TLS_NAME
        core["proxies"].append(proxy)
        core["listeners"].append(dict(name=route.listener, type="http", listen="127.0.0.1",
                                      port=route.port, udp=False, proxy=route.node))
    if not all(valid_dedicated_config(state_for_route(state, key), core) for key in nodes):
        raise ValueError("Generated configuration does not match the gate policy")
    for name in ("runtime", "bin", "logs", "mihomo", "LaunchAgents"):
        (folder / name).mkdir()
    for module in ("ccg_detect", "ccg_failover", "ccg_guard", "ccg_gate", "browser_broker", "browser_client",
                   "session_policy", "session_backend", "entry_preflight", "launch", "route_pins", "dns_probe"):
        shutil.copyfile(SRC / (module + ".py"), folder / "runtime" / (module + ".py"))
    shutil.copyfile(SRC / "route-pins.json", folder / "runtime/route-pins.json")
    config = folder / "mihomo/config.json"
    config.write_text(json.dumps(core, ensure_ascii=False, indent=2) + "\n")
    state["config_sha256"] = hashlib.sha256(config.read_bytes()).hexdigest()
    (folder / "state.json").write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n")
    for template in (ROOT / "templates").glob("*.plist"):
        job = substitute(plistlib.loads(template.read_bytes()), bindings)
        (folder / "LaunchAgents" / template.name).write_bytes(plistlib.dumps(job))
    for name, args in (("claude-desktop", ["launch.py", "desktop"]), ("claude-login-browser", ["browser_client.py"])):
        wrapper = folder / "bin" / name
        command = [python, str(guard / "runtime" / args[0]), *args[1:]]
        wrapper.write_text('#!/bin/sh\nexec ' + shlex.join(command) + ' "$@"\n')
        wrapper.chmod(0o700)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nodes", required=True, type=Path)
    parser.add_argument("--mihomo", required=True, type=Path)
    parser.add_argument("--output", type=Path, default=ROOT / "prepared")
    args = parser.parse_args()
    os.umask(0o077)
    if not args.mihomo.is_absolute() or args.output.exists() or args.output.is_symlink():
        parser.error("Provide an absolute Mihomo path and a new output directory")
    with tempfile.TemporaryDirectory(dir=args.output.parent) as temporary:
        stage = Path(temporary) / "payload"
        stage.mkdir()
        build_payload(stage, json.loads(args.nodes.read_text()), args.mihomo)
        stage.rename(args.output)
