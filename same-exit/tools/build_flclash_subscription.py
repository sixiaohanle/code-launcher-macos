#!/usr/bin/env python3
"""Build a private FlClash profile from the verified server node inventory."""
import argparse
import copy
import json
import os
from pathlib import Path

import yaml


def build(inventory):
    server = inventory["expected_ip"]
    labels = {"hy2": "台湾-HY2", "reality": "台湾-Reality", "tls": "台湾-VLESS-TLS"}
    nodes = []
    for key, name in labels.items():
        node = copy.deepcopy(inventory["proxies"][key])
        if node["server"] != server or node.get("skip-cert-verify", False):
            raise ValueError("Nodes must use the verified server and valid TLS certificates")
        node["name"] = name
        # Let each importing device choose its network interface.
        node.pop("interface-name", None)
        nodes.append(node)

    auto = "台湾自动切换"
    select = "台湾线路"
    return {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "warning",
        "ipv6": False,
        "profile": {"store-selected": True},
        "dns": {
            "enable": True,
            "ipv6": False,
            "enhanced-mode": "fake-ip",
            "nameserver": [
                f"https://1.1.1.1/dns-query#{auto}",
                f"https://1.0.0.1/dns-query#{auto}",
            ],
        },
        "proxies": nodes,
        "proxy-groups": [
            {
                "name": select,
                "type": "select",
                "proxies": [auto, *labels.values()],
                "empty-fallback": "REJECT",
            },
            {
                "name": auto,
                "type": "fallback",
                "proxies": list(labels.values()),
                "url": "https://www.gstatic.com/generate_204",
                "expected-status": "204",
                "empty-fallback": "REJECT",
                "interval": 30,
                "timeout": 5000,
                "max-failed-times": 1,
                "lazy": False,
            },
        ],
        "rules": [f"MATCH,{select}"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    profile = build(json.loads(args.inventory.read_text()))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as stream:
        stream.write("# 台湾线路：HY2 优先，故障时依次切换 Reality、VLESS TLS。\n")
        yaml.safe_dump(profile, stream, allow_unicode=True, sort_keys=False)
    os.chmod(args.output, 0o600)
    print(f"Built {args.output}; 3 nodes, ordered automatic fallback")


if __name__ == "__main__":
    main()
