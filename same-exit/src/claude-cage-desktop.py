"""Connect the dedicated entry to the existing Cage macOS guest."""
from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path
import plistlib
import secrets
import stat
import subprocess
import sys
import tempfile
import time

HOME = Path.home()
GUARD = HOME / ".claude-guard"
CAGE_HOME = HOME / ".claude-cage"
CAGE_APP = "/Applications/Cage.app"
CAGE = CAGE_APP + "/Contents/Resources/cage"
CAGE_CONFIG = CAGE_HOME / "config.json"
MOUNT = Path("/Volumes/Cage VM")
IMAGE = Path("/Volumes/Example/Cage VM.asif")
ROUTE = GUARD / "cage-route.json"
SESSION = GUARD / "cage-entry-session.json"
FIXED_IP = "203.0.113.17"
FIXED_REGION = "ID"
PREFLIGHT = {"status": "passed", "ip": FIXED_IP, "region": FIXED_REGION}


class EntryError(Exception):
    pass


def reply(state, message, *, ok=True, preflight=False, **extra):
    result = {"ok": ok, "state": state, "message": message, **extra}
    if preflight:
        result["preflight"] = PREFLIGHT
    return result


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate field")
        result[key] = value
    return result


def open_private(path, flags=os.O_RDONLY):
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        os.close(fd)
        raise EntryError("专用入口的本地文件权限异常。")
    return fd


def private_json(path):
    with os.fdopen(open_private(path), "rb") as stream:
        raw = stream.read(4097)
    if len(raw) > 4096:
        raise ValueError("file too large")
    return json.loads(raw, object_pairs_hook=unique_fields)


def dedicated_node():
    try:
        data = private_json(ROUTE)
        if isinstance(data, dict) and set(data) == {"node_id"}:
            node = data["node_id"]
            if isinstance(node, str) and 0 < len(node) <= 128 and node == node.strip():
                return node
    except (OSError, ValueError):
        pass
    raise EntryError("印尼专用节点尚未配置，已阻止进入。")


def session():
    try:
        value = private_json(SESSION)
        return value if isinstance(value, dict) else {}
    except FileNotFoundError:
        return {}


def save_session(value):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=GUARD, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            json.dump(value, stream)
            stream.flush()
            os.replace(temporary, SESSION)
        finally:
            temporary.unlink(missing_ok=True)


def execute(args, *, payload=None, timeout=8):
    try:
        return subprocess.run(
            args, input=json.dumps(payload) if payload is not None else "",
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=timeout,
            env={**os.environ, "CLAUDE_CAGE_CONFIG": str(CAGE_CONFIG)},
        )
    except (OSError, subprocess.TimeoutExpired):
        raise EntryError("Cage 暂时无法响应，请查看 Cage 窗口。") from None


def cage(*args, payload=None, timeout=8):
    result = execute([CAGE, "agent", *args], payload=payload, timeout=timeout)
    try:
        output = json.loads(result.stdout)
        if (result.returncode == 0 and output.get("status") == "completed"
                and output.get("config_path") == str(CAGE_CONFIG)):
            data = output.get("data")
            if isinstance(data, dict):
                return data
    except (ValueError, AttributeError):
        pass
    raise EntryError("Cage 尚未完成操作，请在窗口查看登录或网络检查状态。")


def call(operation, payload=None, *, wait=None, timeout=8):
    args = ["call", operation]
    if payload is not None:
        args += ["--input", "-"]
    if wait is not None:
        args += ["--wait", wait]
    return cage(*args, payload=payload, timeout=timeout)


def foreground(*, background=False):
    args = ["/usr/bin/open"]
    if background:
        args.append("-g")
    if execute([*args, "-a", CAGE_APP]).returncode:
        raise EntryError("无法打开 Cage。")


def vm_mounted():
    expected_state = MOUNT / "环境" / "state"
    return (MOUNT.is_mount() and expected_state.is_dir()
            and (CAGE_HOME / "state").resolve() == expected_state)


def mount_vm():
    if not vm_mounted():
        if not IMAGE.is_file() or MOUNT.exists():
            raise EntryError("Cage 的外置虚拟机磁盘不可用。")
        try:
            with os.fdopen(open_private(CAGE_HOME / "cage-vm-image.key"), "rb") as key:
                attached = subprocess.run(
                    ["/usr/sbin/diskutil", "image", "attach", "--stdinpass",
                     "--mountOptions", "owners,nobrowse", "--mountPoint", str(MOUNT), str(IMAGE)],
                    stdin=key, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=25,
                )
        except (OSError, subprocess.TimeoutExpired):
            raise EntryError("无法挂载 Cage 的外置虚拟机磁盘。") from None
        if attached.returncode or not vm_mounted():
            raise EntryError("无法确认 Cage 的外置虚拟机磁盘。")
    info = execute(["/usr/sbin/diskutil", "info", "-plist", str(MOUNT)])
    if info.returncode or plistlib.loads(info.stdout.encode()).get("GlobalPermissionsEnabled") is not True:
        raise EntryError("Cage 客机磁盘未启用文件所有权，已阻止启动。")


def guest_status():
    status = call("status")
    if status.get("guest_system") != "macos" or not isinstance(status.get("vm_running"), bool):
        raise EntryError("无法确认这是已安装的 Cage macOS 客机。")
    return status


def connect_controller():
    try:
        return guest_status()
    except EntryError:
        foreground(background=True)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        time.sleep(0.5)
        try:
            return guest_status()
        except EntryError:
            pass
    raise EntryError("Cage 尚未就绪，请打开 Cage 并解锁后重试。")


def selected_proxy(node):
    proxy = call("proxy.status")
    revision = proxy.get("revision")
    if (proxy.get("selected") != node or proxy.get("route") != [node]
            or proxy.get("route_error") != "" or proxy.get("active") is not True
            or not isinstance(revision, str) or not revision):
        raise EntryError("Cage 的当前线路与印尼专用节点不一致，已阻止进入。")
    return proxy


def fixed_settings():
    settings = call("settings.get")
    policy = settings.get("exit_policy")
    if not isinstance(policy, dict) or policy.get("mode") != "static" or policy.get("ip") != FIXED_IP:
        raise EntryError("Cage 未锁定指定的印尼 IPv4，已阻止进入。")
    return settings


def verify_exit(node):
    proxy = selected_proxy(node)
    settings = fixed_settings()
    location = call("settings.probe", settings, timeout=40)
    if location.get("ip") != FIXED_IP or location.get("country_code") != FIXED_REGION:
        raise EntryError("实测出口与指定的印尼线路不一致，已阻止进入。")
    if selected_proxy(node)["revision"] != proxy["revision"] or fixed_settings() != settings:
        raise EntryError("出口检查期间 Cage 设置发生变化，请重新检查。")
    return proxy["revision"]


def pause_network():
    guest = guest_status()
    try:
        paused = call("network.pause", timeout=15)
    except EntryError:
        # Before the guest starts, Cage saves the pause intent even without a live gate.
        if guest["vm_running"] is False and guest_status()["vm_running"] is False:
            intent = private_json(CAGE_HOME / "network-intent.json")
            if isinstance(intent, dict) and intent.get("paused") is True:
                return
        raise
    if paused.get("paused") is not True:
        raise EntryError("Cage 未确认断开网络，请在 Cage 窗口重试。")
    guest = guest_status()
    gate = (guest.get("safety") or {}).get("gate") or {}
    if guest["vm_running"] and gate.get("mode") != "closed":
        raise EntryError("Cage 未确认网络闸门已关闭。")


def prepare():
    node = dedicated_node()
    mount_vm()
    connect_controller()
    selected_proxy(node)
    fixed_settings()
    pause_network()
    SESSION.unlink(missing_ok=True)
    revision = verify_exit(node)
    expires = time.time() + 60
    save_session({"state": "awaiting", "node": node, "revision": revision,
                  "token": secrets.token_hex(16), "expires": expires})
    return reply("awaiting", "已核对印尼固定出口，请确认进入。", preflight=True, expires=expires)


def pending_valid(current, node):
    expires = current.get("expires")
    token = current.get("token")
    return (current.get("state") == "awaiting" and current.get("node") == node
            and isinstance(token, str) and len(token) == 32
            and type(expires) in (int, float) and 0 < expires - time.time() <= 60)


def guest_window(action, timeout=8):
    response = cage("request", "POST", "/api/macos/claude/window", "--input", "-",
                    payload={"action": action}, timeout=timeout)
    body = response.get("body")
    if response.get("http_status") != 200 or not isinstance(body, dict):
        raise EntryError("无法确认客机里的 Claude 窗口。")
    return body


def ready_guest():
    guest = guest_status()
    if not guest["vm_running"]:
        try:
            call("environment.start", wait="120s", timeout=125)
        except EntryError:
            # Cage can boot the VM before its browser reconnects, then recover
            # the connection in a separate job.
            if not guest_status()["vm_running"]:
                raise
    deadline = time.monotonic() + 55
    while True:
        guest = guest_status()
        if guest["vm_running"] and guest.get("ready") is True:
            if not (guest.get("job") or {}).get("running"):
                return guest
        if not guest["vm_running"] or time.monotonic() >= deadline:
            raise EntryError("虚拟 Mac 尚未就绪，请在 Cage 核对客机状态后重试。")
        time.sleep(1)


def confirm():
    node = dedicated_node()
    current = session()
    if not pending_valid(current, node):
        raise EntryError("确认已过期，请重新检查专用线路。")
    SESSION.unlink()
    if verify_exit(node) != current.get("revision"):
        raise EntryError("检查后线路发生变化，请重新检查。")
    if current["expires"] <= time.time():
        raise EntryError("确认已过期，请重新检查专用线路。")
    save_session({"state": "confirming", "node": node})
    try:
        ready_guest()
        fixed_settings()
        # Recheck the selected core without changing the guest's proxy revision.
        if selected_proxy(node).get("network_open") is not True:
            call("network.check", wait="180s", timeout=185)
        revision = verify_exit(node)
        guest = guest_status()
        if (selected_proxy(node).get("network_open") is not True or
                (guest.get("safety") or {}).get("exit_ip") != FIXED_IP):
            raise EntryError("Cage 客机未通过联网隔离检查，请在 Cage 查看失败项。")
        if guest_window("launch", timeout=60).get("ok") is not True:
            raise EntryError("客机未打开 Claude，请在 Cage 核对安装与客机登录。")
        foreground()
        save_session({"state": "on", "node": node, "revision": revision})
        return reply("on", "已通过印尼专用线路打开虚拟 Mac 内的 Claude。", preflight=True)
    except (EntryError, OSError, ValueError):
        pause_network()
        SESSION.unlink(missing_ok=True)
        raise


def status():
    current = session()
    phase = current.get("state")
    if phase == "awaiting":
        node = dedicated_node()
        if pending_valid(current, node):
            proxy = selected_proxy(node)
            if proxy["revision"] == current.get("revision") and proxy.get("network_open") is False:
                fixed_settings()
                return reply("awaiting", "已核对印尼固定出口，请确认进入。",
                             preflight=True, expires=current["expires"])
        SESSION.unlink(missing_ok=True)
    elif phase in {"on", "confirming"}:
        try:
            node = dedicated_node()
            proxy = selected_proxy(node)
            fixed_settings()
            if phase != "on" or current.get("node") != node or current.get("revision") != proxy["revision"]:
                raise EntryError("Cage 路线发生变化，已取消本次连接。")
        except EntryError:
            stop()
            raise
        if proxy.get("network_open") is True:
            return reply("on", "印尼专用线路已连接。", preflight=True)
        return reply("blocked", "Cage 网络已被阻断，客机和窗口仍保留。", ok=False)
    return reply("off", "尚未连接印尼专用线路。")


def stop():
    if vm_mounted() or session():
        pause_network()
    SESSION.unlink(missing_ok=True)
    return reply("off", "已断开专用网络，客机和任务仍保留。")


def main():
    actions = {"status": status, "prepare": prepare, "confirm": confirm, "stop": stop}
    try:
        if len(sys.argv) != 2 or sys.argv[1] not in actions:
            raise EntryError("未知的专用入口操作。")
        with os.fdopen(open_private(GUARD / "cage-entry.lock", os.O_CREAT | os.O_RDWR)) as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            result = actions[sys.argv[1]]()
    except EntryError as error:
        result = reply("blocked", str(error), ok=False)
    except (OSError, ValueError, AttributeError, TypeError, KeyError):
        result = reply("blocked", "无法核对专用入口或 Cage 状态，请重新检查。", ok=False)
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
