#!/usr/bin/env python3
"""Apply a prepared local update after the entry and its network have stopped."""
from __future__ import annotations

import argparse
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import time
import tempfile

GUARD = Path.home() / ".claude-guard"
APP = Path("/Applications/Claude专用入口.app")
LABELS = tuple("org.example.claude-residential-" + name for name in ("core", "gate", "browser"))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def idle():
    result = subprocess.run(["/bin/ps", "-axo", "comm="], capture_output=True, text=True, timeout=5)
    processes = {line.strip() for line in result.stdout.splitlines()}
    protected = {str(APP / "Contents/MacOS/ClaudeEntry"), "/Applications/Claude.app/Contents/MacOS/Claude"}
    if result.returncode or not processes.isdisjoint(protected):
        return False
    try:
        permit = json.loads((GUARD / "session-permit.json").read_text())
        state = json.loads((GUARD / "state.json").read_text())
        if permit.get("active") is not False:
            return False
    except (OSError, ValueError):
        return False
    domain = f"gui/{os.getuid()}"
    disabled = subprocess.run(["/bin/launchctl", "print-disabled", domain], capture_output=True, text=True, timeout=5)
    if disabled.returncode or any(not re.search(r'(?m)^\s*"' + re.escape(label) + r'"\s*=>\s*(?:true|disabled)\s*;?\s*$', disabled.stdout)
                                  for label in LABELS):
        return False
    for label in LABELS:
        job = subprocess.run(["/bin/launchctl", "print", domain + "/" + label], capture_output=True, text=True, timeout=5)
        if job.returncode == 0 or "Could not find service" not in job.stderr:
            return False
    ports = (19198, 19199, 19200)
    if state.get("same_exit_failover") is True:
        ports += (19201, 19202)
    for port in ports:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=.2):
                return False
        except ConnectionRefusedError:
            pass
        except OSError:
            # A timeout or inspection error is not evidence of a closed port.
            return False
    return True


def result_file(folder, status, message):
    path = folder / "update-status.json"
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps({"status": status, "message": message, "time": time.time()}, ensure_ascii=False))
    temporary.chmod(0o600)
    os.replace(temporary, path)


def apply(folder):
    manifest = json.loads((folder / "manifest.json").read_text())
    for relative, expected in manifest["payload_hashes"].items():
        if digest(folder / relative) != expected:
            raise RuntimeError("待更新文件摘要不一致，保留当前安装。")
    for target, expected in manifest["installed_hashes"].items():
        if digest(Path(target)) != expected:
            raise RuntimeError("已安装文件有新的变化，需要重新核对更新。")
    incoming_app = folder / "Claude专用入口.app"
    verify_app(incoming_app)
    backup = folder / "applied-backup"
    if backup.exists():
        raise RuntimeError("本次更新已保留回退副本，请核对本次安装记录。")
    # Both application locations are on the same startup volume. The previous
    # bundle remains visible at one path throughout replacement and rollback.
    with tempfile.TemporaryDirectory(dir=folder, prefix=".apply-") as temporary:
        work = Path(temporary)
        staged = work / "previous-entry.app"
        shutil.copytree(incoming_app, staged, symlinks=True)
        verify_app(staged)
        runtime = GUARD / "runtime"
        for name in manifest["runtime_files"]:
            if not name or Path(name).name != name:
                raise ValueError("无效的后台文件名。")
            shutil.copy2(runtime / name, work / name)
        replaced = []
        swapped = False
        try:
            for name in manifest["runtime_files"]:
                target = runtime / name
                replacement = work / (name + ".update")
                shutil.copy2(folder / "runtime" / name, replacement)
                os.replace(replacement, target)
                replaced.append(name)
            exchange_app(APP, staged)
            swapped = True
            verify_app(APP)
            for relative, expected in manifest["payload_hashes"].items():
                location = Path(relative)
                if location.parts[0] == "runtime":
                    installed = runtime.joinpath(*location.parts[1:])
                elif location.parts[0] == incoming_app.name:
                    installed = APP.joinpath(*location.parts[1:])
                else:
                    raise ValueError("未知的更新文件位置。")
                if digest(installed) != expected:
                    raise RuntimeError("安装后文件摘要不一致。")
            os.rename(work, backup)
        except BaseException:
            if swapped:
                exchange_app(APP, staged)
            for name in reversed(replaced):
                os.replace(work / name, runtime / name)
            raise


def verify_app(path):
    result = subprocess.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", str(path)],
                            capture_output=True)
    if result.returncode:
        raise RuntimeError("入口或内置扩展签名验证失败。")


def exchange_app(current, staged):
    rename = ctypes.CDLL(None, use_errno=True).renamex_np
    rename.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(os.fsencode(current), os.fsencode(staged), 2) != 0:  # RENAME_SWAP
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--watch", action="store_true")
    args = parser.parse_args()
    folder = args.folder.resolve()
    if folder.parent != (GUARD / "updates").resolve():
        raise SystemExit("仅接受专用更新目录。")
    while True:
        if idle():
            with (GUARD / "session-app.lock").open("a") as app_lock, \
                 (GUARD / "session-operation.lock").open("a") as operation_lock:
                try:
                    fcntl.flock(app_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    fcntl.flock(operation_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    pass
                else:
                    if idle():
                        try:
                            apply(folder)
                            result_file(folder, "applied", "更新已完成，下次打开专用入口使用新版。")
                        except Exception as error:
                            result_file(folder, "needs_review", type(error).__name__)
                        return
        if not args.watch:
            result_file(folder, "waiting", "正在使用，保留当前程序和通道。")
            return
        time.sleep(15)


if __name__ == "__main__":
    main()
