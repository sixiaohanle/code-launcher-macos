"""Fixed local operations. Never logs URLs, secrets or chats."""
from __future__ import annotations
import fcntl
import errno
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time
import uuid
import hashlib
GUARD = Path.home() / ".claude-guard"
RUNTIME = GUARD / "runtime"
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from browser_broker import process_argv, option_values, validate_profile_arguments
from session_policy import check_session_permission, live_session, application_access, private_json, FIXED_IP, FIXED_REGION
from entry_preflight import PreflightError, check as preflight_check, gate_request, current_exit, load_report, save_report
from launch import DESKTOP_FLAGS, UNSAFE_OPTIONS
LABELS = ("org.example.claude-residential-core", "org.example.claude-residential-gate", "org.example.claude-residential-browser")
DOMAIN = f"gui/{os.getuid()}"
CLAUDE = "/Applications/Claude.app/Contents/MacOS/Claude"
CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
PROFILE = str(GUARD / "login-browser-profile")
LEGACY_PORTS = (19198, 19199, 19200)
BACKUP_PORTS = (19201, 19202)
ROUTE_RECOVERY_WAIT = 34
STARTUP_TIMEOUT = 60
STAGE_LABELS = {"route": "验证专用协议", "dns": "核验专线 DNS",
                "backup": "验证备用协议", "services": "检查出口与 Claude 服务"}


def remaining_budget(deadline, stage="route"):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise RuntimeError(f"启动检查已超时（{STAGE_LABELS[stage]}），通道保持关闭。")
    return remaining


def attempt_tag(session):
    # Avoid copying a diagnostic proxy credential into reports or process arguments.
    return hashlib.sha256(session.get("probe_token", "").encode()).hexdigest()


def control_reply(command, timeout):
    deadline = time.monotonic() + timeout
    with socket.create_connection(("127.0.0.1", 19200), timeout=timeout) as peer:
        peer.settimeout(max(0, deadline - time.monotonic()))
        peer.sendall(command.encode("ascii") + b"\n")
        raw = bytearray()
        while len(raw) < 512 and b"\n" not in raw:
            peer.settimeout(max(0, deadline - time.monotonic()))
            piece = peer.recv(512 - len(raw))
            if not piece:
                break
            raw.extend(piece)
    return bytes(raw).strip() if raw.endswith(b"\n") else b""


def gate_progress(timeout=.3):
    try:
        value = json.loads(control_reply("PROGRESS", timeout))
        if isinstance(value, dict) and value.get("stage") in ("route", "dns", "backup"):
            return value["stage"]
    except (OSError, ValueError):
        pass
    return "route"


def check_final_route(state, report, deadline):
    if state.get("same_exit_failover") is True:
        route, generation = report.get("route_id"), report.get("route_generation")
        if route in ("hy2", "reality", "tls") and type(generation) is int:
            try:
                if control_reply("ROUTE", min(1, remaining_budget(deadline, "services"))) == (
                        f"OK\t{route}\t{generation}".encode("ascii")):
                    return
            except OSError:
                pass
        raise RuntimeError("检查完成时线路已变化或凭据已失效，请重新检查。")


def progress(session_id):
    state = state_value()
    session = live_session(state)
    if not session_id or session.get("session_id") != session_id or session.get("phase") != "checking":
        return {"ok": True}
    report = load_report(GUARD / "entry-preflight.json")
    stage = ("services" if report.get("attempt_tag") == attempt_tag(session)
             and report.get("status") in ("checking", "passed") else gate_progress())
    current = live_session(state)
    if (current.get("session_id"), current.get("probe_token"), current.get("phase")) != (
            session_id, session.get("probe_token"), "checking"):
        return {"ok": True}
    return {"ok": True, "stage": stage}


def state_value():
    return json.loads((GUARD / "state.json").read_text())

def audit(event, report=None):
    session = live_session(state_value())
    item = {"time": time.time(), "event": event, "session_id": session.get("session_id"), "expected_ip": FIXED_IP}
    for key in ("check_id", "ip", "upstream_ip", "region", "status", "login", "login_http", "route_id", "message", "timings_ms"):
        if key in (report or {}): item[key] = report[key]
    descriptor = os.open(GUARD / "entry-audit.jsonl", os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try: os.write(descriptor, (json.dumps(item, ensure_ascii=False) + "\n").encode())
    finally: os.close(descriptor)

def invalidate():
    save_report(GUARD / "entry-authorization.json", {"version": 1, "active": False})
    save_report(GUARD / "entry-pending.json", {"version": 1, "status": "inactive"})

def dns_for_snapshot(state, snapshot):
    try:
        with socket.create_connection(("127.0.0.1", int(state["control_port"])), timeout=.6) as peer:
            peer.sendall(b"DNS\n")
            with peer.makefile("rb") as data:
                value = json.loads(data.readline(8193))
        if (isinstance(value, dict) and
                (value.get("route"), value.get("generation")) == snapshot and
                value.get("status") in ("checking", "verified", "unavailable")):
            return value
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return {"status": "checking"}

def bounded_service_check(deadline, session):
    # TLS, HTTP responses and the parallel asset/login requests can outlive a
    # socket idle timeout. Supervise their whole lifetime with one deadline.
    # This child only runs probes. The caller owns the lock, receipts and cleanup.
    try:
        reply = subprocess.run(
            [sys.executable, str(HERE / "session_backend.py"), "probe-services", session["session_id"]],
            input=json.dumps({"attempt": attempt_tag(session), "deadline": deadline}), capture_output=True, text=True,
            timeout=remaining_budget(deadline, "services"))
    except subprocess.TimeoutExpired as error:
        raise RuntimeError("启动检查已超时（检查出口与 Claude 服务），通道保持关闭。") from error
    remaining_budget(deadline, "services")
    try:
        result = json.loads(reply.stdout)
    except ValueError:
        raise RuntimeError("未能完成启动服务检查，通道保持关闭。") from None
    if not isinstance(result, dict):
        raise RuntimeError("未能读取启动服务检查结果。")
    if isinstance(result.get("preflight"), dict):
        if reply.returncode == 0 and result.get("ok") is True and result["preflight"].get("status") == "passed":
            return result["preflight"]
        if result["preflight"].get("status") == "failed":
            raise PreflightError(result["preflight"])
    raise RuntimeError(result.get("message") or "启动服务检查未通过。")


def preflight(receipt=None, *, deadline=None, session=None):
    if deadline is not None:
        return bounded_service_check(deadline, session)
    from ccg_guard import check_full, check_fast, TLS_CONTEXT
    state = state_value()
    expected_session = session
    session = live_session(state)
    if not session or (expected_session and any(session.get(key) != expected_session.get(key)
            for key in ("session_id", "probe_token", "phase"))):
        raise RuntimeError("没有有效的本次检查许可，已阻止进入。")
    same_exit_failover = state.get("same_exit_failover") is True
    if same_exit_failover:
        from ccg_guard import read_active_route, state_for_route
    recovery_deadline = None
    session_id = session.get("session_id")

    def same_session():
        current = live_session(state)
        return (bool(session_id) and current.get("session_id") == session_id
                and current.get("probe_token") == session.get("probe_token"))

    def verified_snapshot():
        nonlocal recovery_deadline
        if not same_session():
            raise RuntimeError("本次操作已取消，通道保持关闭。")
        snapshot = read_active_route(state)
        if snapshot is not None:
            return snapshot
        if recovery_deadline is None:
            recovery_deadline = time.monotonic() + ROUTE_RECOVERY_WAIT
        while same_session():
            remaining = recovery_deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(.25, remaining))
            snapshot = read_active_route(state)
            if snapshot is not None and time.monotonic() <= recovery_deadline and same_session():
                return snapshot
        raise RuntimeError("专用通道尚未完成验证，已阻止进入。")

    # This short-lived verifier process must not inherit a NO_PROXY bypass.
    # Explicit proxy environment also prevents urllib's macOS system bypass list
    # from being consulted. The gate probes below use numeric CONNECT directly.
    for key in list(os.environ):
        if key.lower() in ("http_proxy", "https_proxy", "all_proxy", "no_proxy"):
            del os.environ[key]

    for attempt in range(2 if same_exit_failover else 1):
        snapshot = verified_snapshot() if same_exit_failover else None
        if snapshot is not None:
            try:
                route_state = state_for_route(state, snapshot[0])
            except ValueError as error:
                raise RuntimeError("专用通道配置不一致，已阻止进入。") from error
            port = route_state["upstream_port"]
        else:
            route_state = state
            port = state.get("upstream_port") or state.get("bind_port") or 19198
        proxy = f"http://127.0.0.1:{int(port)}"
        os.environ.update(http_proxy=proxy, https_proxy=proxy, no_proxy="")
        verified_services = None
        if (snapshot is not None and receipt is not None
                and snapshot == (receipt.get("route_id"), receipt.get("route_generation"))
                and receipt.get("expires", 0) > time.time()):
            verified_services = receipt.get("services")

        route_interrupted = False

        def same_route():
            nonlocal route_interrupted
            if snapshot is None:
                return True
            current = read_active_route(state)
            if current != snapshot or not same_session():
                route_interrupted = True
                return False
            return True

        def request(host, path):
            if not same_route():
                raise ConnectionAbortedError("dedicated route became unavailable before probe")
            try:
                return gate_request(host, path, TLS_CONTEXT, session["probe_token"])
            finally:
                if not same_route():
                    raise ConnectionAbortedError("dedicated route became unavailable during probe")

        def full_check(candidate_state, *, use_cache, require_anthropic):
            if not same_route():
                raise ConnectionAbortedError("dedicated route became unavailable before validation")
            # The running gate continuously repeats the upstream proof. Reuse
            # its live proof at startup or when confirming the same generation.
            reuse_upstream = snapshot is not None and (receipt is None or verified_services)
            measurement = current_exit(candidate_state, gate_state()) if reuse_upstream else {}
            if measurement:
                result = check_fast(candidate_state), measurement
            else:
                result = check_full(candidate_state, use_cache=use_cache, require_anthropic=require_anthropic)
            if not same_route():
                raise ConnectionAbortedError("dedicated route became unavailable during validation")
            return result

        def still_safe():
            return (same_route() and check_fast(route_state) is None
                    and gate_state() and same_route())

        def publish(report):
            report["attempt_tag"] = attempt_tag(session)
            if snapshot is not None:
                report["route_id"], report["route_generation"] = snapshot
                if report.get("status") == "passed":
                    report["dns"] = dns_for_snapshot(state, snapshot)
            save_report(GUARD / "entry-preflight.json", report)

        try:
            report = preflight_check(route_state, full_check=full_check,
                request=request, still_safe=still_safe, publish=publish,
                parallel_services=snapshot is not None, verified_services=verified_services)
        except PreflightError:
            if attempt == 0 and route_interrupted:
                continue
            raise
        if not same_route():
            if attempt == 0:
                continue
            raise RuntimeError("检查期间专用线路发生变化，已阻止进入。")
        if snapshot is not None:
            report["route_id"], report["route_generation"] = snapshot
            report["dns"] = dns_for_snapshot(state, snapshot)
        return report

def run(argv, timeout=8):
    return subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True, timeout=timeout)

def classify(args):
    if not args: return None
    if args[0] == CLAUDE: return "desktop"
    if args[0] == CHROME and option_values(args[1:], "--user-data-dir") == [PROFILE]:
        return "browser"
    return None

def inventory(timeout=8):
    rows = {}
    snapshot = run(["/bin/ps", "-axo", "uid=,pid=,ppid=,comm="], timeout=timeout)
    if snapshot.returncode:
        raise RuntimeError("暂时无法读取进程状态，专用窗口保持不变。")
    for row in snapshot.stdout.splitlines():
        f = row.strip().split(None, 3)
        if len(f) == 4 and f[0] == str(os.getuid()):
            rows[int(f[1])] = {"parent": int(f[2]), "comm": f[3]}
    roots = {}
    for pid, row in rows.items():
        if row["comm"] not in (CLAUDE, CHROME, "Claude", "Google Chrome"): continue
        try:
            args = process_argv(pid)
            kind = classify(args)
            if kind: roots[pid] = {"kind": kind, "args": args}
        except Exception:
            raise RuntimeError("无法确认 Claude 进程，请稍后再试。") from None
    return rows, roots

def descendants(rows, roots):
    found = set(roots)
    while True:
        new = found | {p for p, r in rows.items() if r["parent"] in found}
        if new == found: return found
        found = new

def protected_desktop_arguments(args):
    return (set(DESKTOP_FLAGS).issubset(args)
            and option_values(args, "--proxy-server") == ["http://127.0.0.1:19199"]
            and option_values(args, "--force-webrtc-ip-handling-policy") == ["disable_non_proxied_udp"]
            and not any(arg.partition("=")[0] in UNSAFE_OPTIONS for arg in args))


def ordinary_desktop_pids(roots):
    return sorted(pid for pid, target in roots.items()
                  if target["kind"] == "desktop" and not protected_desktop_arguments(target["args"][1:]))


def validate_existing_targets(roots, *, allow_ordinary_desktop=False):
    conflicts = ordinary_desktop_pids(roots)
    if conflicts and not allow_ordinary_desktop:
        raise RuntimeError("当前 Claude 的专用启动参数无法确认，已阻止联网；请自行检查该窗口。")
    for target in roots.values():
        if target["kind"] == "browser" and not validate_profile_arguments(target["args"][1:]):
            raise RuntimeError("当前专用浏览器的保护参数无法确认，已阻止联网。")
    return conflicts

def gate_state(command="STATE", timeout=2):
    try:
        return control_reply(command, timeout) == b"OK"
    except OSError:
        return False

def session_allowed():
    return check_session_permission(json.loads((GUARD / "state.json").read_text())) is None

def stop_services():
    failures = []
    for label in LABELS:
        if run(["/bin/launchctl", "disable", f"{DOMAIN}/{label}"]).returncode:
            failures.append(label)
    for label in (LABELS[1], LABELS[2], LABELS[0]):
        run(["/bin/launchctl", "bootout", f"{DOMAIN}/{label}"])
    if failures:
        raise RuntimeError("专用服务的自动启动尚未完全关闭，请再次点击退出。")

def close_targets():
    rows, roots = inventory()
    identities = {}
    for pid in descendants(rows, roots):
        try: identities[pid] = process_argv(pid)
        except Exception: pass
    for pid in roots:
        try:
            if process_argv(pid) == identities.get(pid):
                os.kill(pid, signal.SIGTERM)
        except Exception: pass
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline:
        if not inventory()[1]: break
        time.sleep(.2)
    for pid, identity in identities.items():
        try:
            if identity and process_argv(pid) == identity:
                os.kill(pid, signal.SIGKILL)
        except Exception: pass
    time.sleep(.3)
    if inventory()[1]:
        raise RuntimeError("网络已关闭，但 Claude 或专用浏览器尚未完全退出。")

def stop(*, preserve_gui_permit=False):
    # Legacy GUI versions use this command for both automatic failures and exit.
    # Keep the operation network-only so either caller preserves running work.
    errors = []
    try: audit("disconnect")
    except Exception: pass
    try: invalidate()
    except Exception as exc: errors.append(exc)
    if not preserve_gui_permit:
        try:
            save_report(GUARD / "session-permit.json", {"version": 1, "active": False, "expires": 0, "pid": os.getpid()})
        except Exception as exc: errors.append(exc)
    try: stop_services()
    except Exception as exc: errors.append(exc)
    # launchctl bootout can return before the listeners finish shutting down.
    # Only a refused connection proves a port is closed; inspection errors do not.
    try:
        ports = LEGACY_PORTS + BACKUP_PORTS if state_value().get("same_exit_failover") is True else LEGACY_PORTS
    except (OSError, ValueError, AttributeError):
        ports = LEGACY_PORTS + BACKUP_PORTS
    deadline = time.monotonic() + 3
    while True:
        closed = True
        for port in ports:
            try:
                with socket.socket() as peer:
                    peer.settimeout(.3)
                    if peer.connect_ex(("127.0.0.1", port)) != errno.ECONNREFUSED:
                        closed = False
            except OSError:
                closed = False
        if closed:
            break
        if time.monotonic() >= deadline:
            raise RuntimeError("专用通道仍在关闭中，请再次点击断开通道；Claude 窗口已保留。")
        time.sleep(.1)
    if errors:
        raise RuntimeError("专用监听已关闭，部分保护状态未能保存；请重试断开通道。")
    return {"ok": True, "state": "off", "message": "通道已断开，Claude 窗口和任务已保留"}

def emergency_stop():
    try:
        stop()
    finally:
        close_targets()
    return {"ok": True, "state": "off", "message": "已断开通道并紧急关闭 Claude"}

def prepare(deadline=None):
    if deadline is None:
        deadline = time.monotonic() + STARTUP_TIMEOUT
    started = deadline - STARTUP_TIMEOUT
    if not session_allowed(): raise RuntimeError("请从 Claude 专用入口点击进入。")
    state = state_value()
    initial_session = live_session(state)
    if initial_session.get("phase") != "checking": raise RuntimeError("请先点击检查网络。")
    invalidate()
    validate_existing_targets(inventory(timeout=min(8, remaining_budget(deadline)))[1], allow_ordinary_desktop=True)
    library = Path.home() / "Library/Application Support/Claude-3p/configLibrary"
    meta = json.loads((library / "_meta.json").read_text())
    identifier = str(uuid.UUID(meta["appliedId"]))
    cfg = json.loads((library / (identifier + ".json")).read_text())
    if cfg.get("egressProxyUrl") != "http://127.0.0.1:19199" or cfg.get("egressProxyPacUrl"):
        raise RuntimeError("Claude 的固定出口设置有变化，已阻止启动。")
    for label in LABELS:
        if not session_allowed(): raise RuntimeError("进入已取消，通道保持关闭。")
        if run(["/bin/launchctl", "enable", f"{DOMAIN}/{label}"], timeout=min(8, remaining_budget(deadline))).returncode:
            raise RuntimeError("暂时无法启动专用服务。")
        if run(["/bin/launchctl", "print", f"{DOMAIN}/{label}"], timeout=min(8, remaining_budget(deadline))).returncode:
            plist = Path.home() / "Library/LaunchAgents" / (label + ".plist")
            if run(["/bin/launchctl", "bootstrap", DOMAIN, str(plist)], timeout=min(8, remaining_budget(deadline))).returncode:
                raise RuntimeError("暂时无法启动专用服务。")
    started_route = time.monotonic()
    last_stage = "route"
    while True:
        if not session_allowed(): raise RuntimeError("进入已取消，通道保持关闭。")
        available = remaining_budget(deadline, last_stage)
        if gate_state(timeout=min(2, available)):
            break
        if state.get("same_exit_failover") is True:
            last_stage = gate_progress(min(.3, remaining_budget(deadline, last_stage)))
        time.sleep(min(.6, remaining_budget(deadline, last_stage)))
    services_started = time.monotonic()
    report = preflight(deadline=deadline, session=initial_session)
    _, roots = inventory(timeout=min(8, remaining_budget(deadline, "services")))
    desktop_conflicts = validate_existing_targets(roots, allow_ordinary_desktop=True)
    session = live_session(state_value())
    if (session.get("phase") != "checking" or session.get("session_id") != initial_session.get("session_id")
            or session.get("probe_token") != initial_session.get("probe_token")):
        raise RuntimeError("本次检查已取消。")
    receipt = {"version": 1, "status": "pending", "check_id": report["check_id"],
        "owner_pid": session["pid"], "session_id": session["session_id"],
        "ip": report["ip"], "region": report["region"], "expires": time.time() + 60,
        "state_sha256": hashlib.sha256((GUARD / "state.json").read_bytes()).hexdigest()}
    if "probe_token" in session:
        receipt["probe_token"] = session["probe_token"]
    if "route_generation" in report:
        receipt.update(route_id=report["route_id"], route_generation=report["route_generation"],
                       services={key: report[key] for key in ("asset_http", "login_http", "login")})
    check_final_route(state, report, deadline)
    remaining_budget(deadline, "services")
    report.setdefault("timings_ms", {}).update(
        route_dns=round(1000 * (services_started - started_route)),
        startup=round(1000 * (time.monotonic() - started)))
    save_report(GUARD / "entry-pending.json", receipt)
    remaining_budget(deadline, "services")
    audit("awaiting_user_confirmation", report)
    return {"ok": True, "state": "awaiting", "preflight": report, "expires": receipt["expires"],
            "desktop_conflicts": desktop_conflicts}

def same_pending_receipt(receipt, session, state_digest):
    return (receipt.get("status") == "pending" and session.get("phase") == "confirming"
        and receipt.get("owner_pid") == session.get("pid")
        and receipt.get("session_id") == session.get("session_id")
        and ("probe_token" not in receipt or receipt["probe_token"] == session.get("probe_token"))
        and receipt.get("state_sha256") == state_digest
        and receipt.get("ip") == FIXED_IP and receipt.get("region") == FIXED_REGION
        and type(receipt.get("expires")) in (int, float) and 0 < receipt["expires"] < float("inf"))

def validate_pending(receipt, session, state_digest, now):
    return same_pending_receipt(receipt, session, state_digest) and now < receipt["expires"] <= now + 65

def confirm(deadline=None):
    if deadline is None:
        deadline = time.monotonic() + STARTUP_TIMEOUT
    state = state_value()
    receipt = private_json(GUARD / "entry-pending.json")
    session = live_session(state)
    digest = hashlib.sha256((GUARD / "state.json").read_bytes()).hexdigest()
    now = time.time()
    if session and same_pending_receipt(receipt, session, digest) and receipt["expires"] <= now:
        invalidate()
        audit("confirmation_expired")
        return {"ok": False, "state": "confirmation_expired", "message": "检查结果已过期，需要重新检查并确认。"}
    if not session or not validate_pending(receipt, session, digest, now):
        raise RuntimeError("检查结果已过期或不是本次检查，请重新检查后再确认。")
    validate_existing_targets(inventory(timeout=min(8, remaining_budget(deadline, "services")))[1])
    receipt["status"] = "consumed"
    save_report(GUARD / "entry-pending.json", receipt)
    audit("user_confirmed")
    # Confirming always measures the live local gate again.
    report = preflight(receipt, deadline=deadline, session=session)
    if report.get("ip") != receipt["ip"] or report.get("region") != receipt["region"]:
        raise RuntimeError("确认时的出口与刚才检查结果不一致，已阻止进入。")
    current = live_session(state)
    if (current.get("phase") != "confirming" or current.get("session_id") != session["session_id"]
            or current.get("probe_token") != session.get("probe_token")):
        raise RuntimeError("本次操作已取消，通道保持关闭。")
    validate_existing_targets(inventory(timeout=min(8, remaining_budget(deadline, "services")))[1])
    check_final_route(state, report, deadline)
    remaining_budget(deadline, "services")
    save_report(GUARD / "entry-authorization.json", {"version": 1, "active": True,
        "session_id": session["session_id"], "owner_pid": session["pid"], "probe_token": session.get("probe_token"),
        "ip": report["ip"], "region": report["region"], "check_id": report["check_id"]})
    result = launch_desktop(report)
    audit("entered", report)
    return result

def launch_desktop(report):
    # No process may be opened or adopted without this attempt's successful check.
    if report.get("status") != "passed" or not application_access(state_value()) or not gate_state():
        raise RuntimeError("进入前检查未通过，已阻止打开 Claude。")
    _, roots = inventory()
    validate_existing_targets(roots)
    desktop = [r for r in roots.values() if r["kind"] == "desktop"]
    if not desktop:
        child = subprocess.Popen([str(GUARD / "bin/claude-desktop")], stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        started_at = None
        for _ in range(40):
            if not session_allowed(): raise RuntimeError("进入已取消，通道保持关闭。")
            exit_code = child.poll()
            if exit_code is not None:
                raise RuntimeError(f"Claude 在启动时退出（退出码 {exit_code}），已关闭通道。")
            _, launched_roots = inventory()
            validate_existing_targets(launched_roots)
            if launched_roots.get(child.pid, {}).get("kind") == "desktop":
                now = time.monotonic()
                if started_at is None:
                    started_at = now
                elif now - started_at >= 1 and child.poll() is None:
                    break
            else:
                started_at = None
            time.sleep(.25)
        else: raise RuntimeError("Claude 未能打开，请退出后重试。")
    if not application_access(state_value()) or not gate_state():
        raise RuntimeError("打开 Claude 时专用通道已失效，已关闭通道。")
    return {"ok": True, "state": "on", "message": "已进入，固定使用专用通道", "preflight": report}

def status(*, legacy=False):
    # Unknown process/state information is a blocked status, never an instruction
    # for the legacy GUI to terminate Claude or report an unmeasured IP as ready.
    state = {}
    route_id = None
    dns = {}
    phase = None
    try:
        state = state_value()
        session = live_session(state)
        phase = session.get("phase")
        route_ready = gate_state() and bool(session)
        if state.get("same_exit_failover") is True:
            from ccg_guard import read_active_route, state_for_route
            snapshot = read_active_route(state) if session else None
            if snapshot is None:
                route_ready = False
                measurement = {}
            else:
                measurement = current_exit(state_for_route(state, snapshot[0]), True)
                dns = dns_for_snapshot(state, snapshot)
                if read_active_route(state) != snapshot:
                    route_ready = False
                    dns = {}
                if route_ready:
                    route_id = snapshot[0]
                else:
                    measurement = {}
        else:
            measurement = current_exit(state, route_ready)
        ready = (route_ready and application_access(state)
                 and measurement.get("ip") == FIXED_IP and measurement.get("region") == FIXED_REGION)
    except Exception:
        route_ready = ready = False
        measurement = {}
        route_id = None
        dns = {}
    try:
        _, roots = inventory()
        desktop = any(r["kind"] == "desktop" for r in roots.values())
        browser = any(r["kind"] == "browser" for r in roots.values())
        desktop_conflicts = ordinary_desktop_pids(roots)
    except Exception:
        desktop = browser = None
        roots = None
        desktop_conflicts = []
    ready = ready and roots is not None and not desktop_conflicts
    # v1.2 treated any open window during its awaiting phase as unauthorized and
    # cancelled the check. Expose preserved, validated windows separately for
    # that legacy UI only. Confirmation still inspects the real process list.
    preserved = {"desktop": desktop, "browser": browser}
    if not legacy and phase != "entered" and desktop is False:
        # A reply started during confirmation may be delivered after entry.
        # An empty pre-launch inventory cannot establish that Claude exited.
        desktop = None
    if legacy and roots is not None:
        try:
            if phase == "awaiting":
                validate_existing_targets(roots)
                desktop = browser = False
        except Exception:
            pass
    return {"ok": True, "desktop": desktop, "browser": browser, "ready": bool(ready),
            "route_ready": route_ready, "route_id": route_id, "exit": measurement, "dns": dns,
            "preserved_windows": preserved, "desktop_conflicts": desktop_conflicts,
            "preflight": load_report(GUARD / "entry-preflight.json")}

def permit_session_id():
    try:
        return private_json(GUARD / "session-permit.json").get("session_id")
    except (OSError, ValueError):
        return None


def failure_result(exc):
    message = str(exc) if isinstance(exc, RuntimeError) else "操作未完成，通道保持关闭；请退出后重试。"
    result = {"ok": False, "message": message}
    if isinstance(exc, PreflightError):
        result["preflight"] = exc.report
    return result


def locked_operation(mode, requested_session):
    # An older GUI can omit the ID. Snapshot its owner before waiting for the
    # operation lock so a queued failure or stop cannot tear down a newer entry.
    deadline = time.monotonic() + STARTUP_TIMEOUT if mode in ("prepare", "confirm") else None
    target = requested_session or permit_session_id()
    with (GUARD / "session-operation.lock").open("a") as lock:
        os.fchmod(lock.fileno(), 0o600)
        if deadline is None:
            fcntl.flock(lock, fcntl.LOCK_EX)
        else:
            while True:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    time.sleep(min(.05, remaining_budget(deadline)))
        current = permit_session_id()
        if current != target and (current is not None or mode in ("prepare", "confirm")):
            return {"ok": False, "state": "superseded", "message": "此操作属于上一次检查。"}
        if mode == "stop":
            # The current GUI writes its inactive permit before requesting stop.
            # In that case, never overwrite a new GUI's concurrent heartbeat.
            return stop(preserve_gui_permit=requested_session is not None)
        if mode == "emergency-stop":
            return emergency_stop()
        try:
            return prepare(deadline=deadline) if mode == "prepare" else confirm(deadline=deadline)
        except Exception as exc:
            result = failure_result(exc)
            if deadline is not None:
                elapsed = round(1000 * (time.monotonic() - (deadline - STARTUP_TIMEOUT)))
                if "preflight" in result:
                    result["preflight"].setdefault("timings_ms", {})["startup"] = elapsed
                result["timings_ms"] = {"startup": elapsed}
            if permit_session_id() != target:
                return {"ok": False, "state": "superseded", "message": "此操作属于上一次检查。"}
            try: audit("blocked", result.get("preflight") or result)
            except Exception: pass
            try:
                # Authorization, pending receipt and services are revoked under
                # this same lock. Only the owning GUI writes its scoped permit.
                if target is None:
                    stop()
                else:
                    stop(preserve_gui_permit=True)
            except Exception:
                result["message"] += " 请点击断开通道，完成网络阻断。"
            return result


def main():
    if len(sys.argv) not in (2, 3):
        return 64
    mode = sys.argv[1]
    requested_session = sys.argv[2] if len(sys.argv) == 3 else None
    if requested_session is not None:
        if (mode not in ("prepare", "confirm", "stop", "progress", "probe-services") or len(requested_session) != 32
                or any(c not in "0123456789abcdef" for c in requested_session)):
            return 64
    try:
        if mode == "progress" and requested_session:
            result = progress(requested_session)
        elif mode == "probe-services" and requested_session:
            session = live_session(state_value())
            request = json.loads(sys.stdin.read(513))
            if (not isinstance(request, dict) or session.get("phase") not in ("checking", "confirming")
                    or session.get("session_id") != requested_session or request.get("attempt") != attempt_tag(session)):
                raise RuntimeError("本次检查已取消。")
            deadline = request.get("deadline")
            remaining = deadline - time.monotonic() if type(deadline) in (float, int) else 0
            if not 0 < remaining <= STARTUP_TIMEOUT:
                raise RuntimeError("启动检查已超时。")
            # Also bound orphaned probe workers if their parent exits mid-handshake.
            signal.setitimer(signal.ITIMER_REAL, remaining)
            receipt = None
            if session["phase"] == "confirming":
                receipt = private_json(GUARD / "entry-pending.json")
                if (receipt.get("status") != "consumed" or receipt.get("session_id") != requested_session
                        or (receipt.get("probe_token") is not None and receipt["probe_token"] != session["probe_token"])):
                    raise RuntimeError("本次确认已取消。")
            result = {"ok": True, "preflight": preflight(receipt, session=session)}
        elif mode in ("status", "status-v2"):
            result = status(legacy=mode == "status")
        elif mode in ("prepare", "confirm", "stop", "emergency-stop"):
            result = locked_operation(mode, requested_session)
        else:
            return 64
    except Exception as exc:
        result = failure_result(exc)
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
