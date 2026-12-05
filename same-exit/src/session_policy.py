"""Short-lived local permission for the two-button application; no credentials."""
import json
import os
import stat
import time
import hmac
from pathlib import Path
LEASE_SECONDS = 12
from route_pins import FIXED_IP, FIXED_REGION
ASSET_PROBE_HOST = "assets-proxy.anthropic.com"

def fixed_destination(state):
    return state.get("expected_ip") == FIXED_IP and state.get("expected_region") == FIXED_REGION

def private_json(path, *, max_bytes=8192):
    # The GUI atomically replaces its heartbeat file. Check and read the same
    # open file so a replacement cannot change which permit we validate.
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as source:
        info = os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_size > max_bytes):
            raise ValueError("unsafe state file")
        data = source.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError("oversized state file")
        value = json.loads(data)
    if not isinstance(value, dict):
        raise ValueError("invalid state")
    return value


def live_session(state):
    if not fixed_destination(state): return {}
    failover = state.get("failover")
    if isinstance(failover, dict) and failover.get("enabled"):
        return {}
    try:
        value = validated_permit(state)
        if value.get("phase") not in ("checking", "awaiting", "confirming", "entered"): return {}
        for key in ("session_id", "probe_token"):
            token = value.get(key)
            if not isinstance(token, str) or len(token) != 32 or any(c not in "0123456789abcdef" for c in token): return {}
        return value
    except (OSError, ValueError, TypeError): return {}

def application_access(state):
    session = live_session(state)
    if session.get("phase") not in ("confirming", "entered"): return False
    try:
        approval = private_json(Path.home() / ".claude-guard/entry-authorization.json")
        return (approval.get("version") == 1 and approval.get("active") is True
                and approval.get("session_id") == session.get("session_id")
                and approval.get("owner_pid") == session.get("pid")
                and ("probe_token" not in approval or approval["probe_token"] == session["probe_token"])
                and approval.get("ip") == FIXED_IP and approval.get("region") == FIXED_REGION)
    except (OSError, ValueError, TypeError): return False

def probe_access(state, token, host):
    session = live_session(state)
    return (bool(session) and host in ("www.cloudflare.com", "claude.ai", "api.anthropic.com", ASSET_PROBE_HOST)
            and isinstance(token, str) and hmac.compare_digest(token, session["probe_token"]))

def validated_permit(state, *, now=None, alive=None):
    policy = state.get("session_control")
    if not isinstance(policy, dict) or policy.get("enabled") is not True:
        raise ValueError("session control required")
    expected = Path.home() / ".claude-guard" / "session-permit.json"
    if policy.get("permit_path") != str(expected):
        raise ValueError("unexpected permit path")

    value = private_json(expected, max_bytes=4096)
    clock = time.time() if now is None else now
    expiry, pid = value.get("expires"), value.get("pid")
    if type(value.get("version")) is not int or value["version"] != 1 or value.get("active") is not True:
        raise ValueError("inactive")
    if type(pid) is not int or not 1 < pid <= 2147483647:
        raise ValueError("invalid pid")
    if type(expiry) not in (int, float) or not clock < expiry <= clock + LEASE_SECONDS + 3:
        raise ValueError("expired or implausible lease")
    if alive is None:
        os.kill(pid, 0)
    elif not alive(pid):
        raise ValueError("owner exited")
    return value


def check_session_permission(state, *, now=None, alive=None):
    # Standalone, unconfigured legacy tools have no session. The pinned desktop
    # and same-exit routes always require the local GUI's current lease.
    if ("session_control" not in state and not fixed_destination(state)
            and state.get("same_exit_failover") is not True):
        return None
    try:
        validated_permit(state, now=now, alive=alive)
        return None
    except (OSError, ValueError, TypeError):
        return "Claude 专用入口：当前会话许可无效或已过期，网络已阻断。"
