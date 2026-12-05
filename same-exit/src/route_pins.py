"""Independent deployment pins shared with the signed application's resources."""
import ipaddress
import json
from pathlib import Path
import re
from zoneinfo import ZoneInfo

pins = json.loads(Path(__file__).with_name("route-pins.json").read_text())
FIXED_IP = str(ipaddress.IPv4Address(pins["expected_ip"]))
SERVER_IP = str(ipaddress.IPv4Address(pins["server_ip"]))
FIXED_REGION = pins["expected_region"]
INTERFACE = pins["interface"]
TLS_NAME = pins["tls_name"]
if not re.fullmatch(r"[A-Z]{2}", FIXED_REGION) or not re.fullmatch(r"en[0-9]+", INTERFACE):
    raise ValueError("Invalid pinned region or physical network interface")
if not isinstance(TLS_NAME, str) or not TLS_NAME or len(TLS_NAME) > 253:
    raise ValueError("Missing TLS certificate name")
ZoneInfo(pins["timezone"])
