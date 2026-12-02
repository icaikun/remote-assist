"""Remote Assist CLI controller for operators and AI agents.

Usage examples:
  python assist.py start                           # Start server + cpolar tunnel in background
  python assist.py start --tunnel localhost.run    # Use free overseas SSH HTTPS tunnel
  python assist.py start --tunnel none             # Local-only test (no external tunnel)
  python assist.py status                          # Show join commands & connected clients
  python assist.py ping                            # Measure live E2EE roundtrip latency
  python assist.py exec "python --version" --desc "检查 Python 版本"
  python assist.py exec --stdin --desc "批量排查网络" < check.ps1
  python assist.py read "C:\\app\\.env"            # Read remote file
  python assist.py write "C:\\app\\fix.py" --file local_fix.py
  python assist.py screenshot --out shot.png       # Capture remote screen
  python assist.py disconnect                      # Gracefully disconnect remote client
  python assist.py stop                            # Stop local server & tunnel
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
STATE_DIR = BASE_DIR / "state"
SESSION_FILE = STATE_DIR / "session.json"
SERVER_LOG = STATE_DIR / "server.log"

# Bypass system HTTP proxies when talking to local admin API (127.0.0.1)
_LOCAL_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def load_session() -> dict[str, Any]:
    if not SESSION_FILE.exists():
        print("[ERROR] Remote Assist 服务未运行。请先执行: python assist.py start", file=sys.stderr)
        sys.exit(1)
    return json.loads(SESSION_FILE.read_text(encoding="utf-8"))


def admin_request(method: str, path: str, payload: dict[str, Any] | None = None, timeout: int = 90) -> dict[str, Any]:
    sess = load_session()
    url = f"http://127.0.0.1:{sess['admin_port']}{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"X-Admin-Key": sess["admin_key"]}
    if data is not None:
        headers["Content-Type"] = "application/json; charset=utf-8"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with _LOCAL_OPENER.open(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            return json.loads(raw)
        except Exception:
            return {"ok": False, "error": f"HTTP {e.code}: {raw}"}
    except Exception as e:
        return {"ok": False, "error": str(e)}


def is_server_alive() -> bool:
    if not SESSION_FILE.exists():
        return False
    res = admin_request("GET", "/admin/status", timeout=3)
    return bool(res.get("ok"))


def print_join_banner(info: dict[str, Any]) -> None:
    join = info.get("join", {})
    brand = info.get("brand", "Remote Assist")
    print("============================================================")
    print(f"  {brand} — 远程协助会话已就绪 (AES-256 E2EE)")
    print("============================================================")
    print(f"  公网地址: {info.get('public_url')}")
    print("")
    print("  [Windows PowerShell 一行接入 (默认弹出实时监控小窗)]")
    print(f"    {join.get('windows')}")
    print("")
    print("  [macOS / Linux 终端一行接入]")
    print(f"    {join.get('mac_linux')}")
    print("")
    print("  [高安全确认模式 (每步操作前弹窗/按 Y 确认)]")
    print(f"    Win: {join.get('windows_confirm')}")
    print(f"    Mac: {join.get('mac_linux_confirm')}")
    print("============================================================")


def cmd_start(args: argparse.Namespace) -> None:
    if is_server_alive():
        print("[INFO] 已有运行中的 Remote Assist 会话：")
        res = admin_request("GET", "/admin/status")
        print_join_banner(res)
        return

    STATE_DIR.mkdir(parents=True, exist_ok=True)
    if SESSION_FILE.exists():
        SESSION_FILE.unlink()

    server_cmd = [
        sys.executable,
        str(BASE_DIR / "server.py"),
        "--tunnel", args.tunnel,
        "--public-port", str(args.public_port),
        "--admin-port", str(args.admin_port),
        "--bind", args.bind,
    ]
    if args.brand:
        server_cmd += ["--brand", args.brand]
    if args.public_url:
        server_cmd += ["--public-url", args.public_url]
    if args.ssh_host:
        server_cmd += ["--ssh-host", args.ssh_host]
    if args.bridge_ip:
        server_cmd += ["--bridge-ip", args.bridge_ip]

    if args.fg:
        os.execv(sys.executable, server_cmd)
        return

    log_fp = SERVER_LOG.open("w", encoding="utf-8")
    creationflags = 0
    if os.name == "nt":
        creationflags = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS | subprocess.CREATE_NO_WINDOW

    proc = subprocess.Popen(
        server_cmd,
        cwd=str(BASE_DIR),
        stdin=subprocess.DEVNULL,
        stdout=log_fp,
        stderr=subprocess.STDOUT,
        creationflags=creationflags,
        start_new_session=(os.name != "nt"),
    )

    deadline = time.time() + 28
    while time.time() < deadline:
        if SESSION_FILE.exists():
            time.sleep(0.2)
            res = admin_request("GET", "/admin/status", timeout=5)
            if res.get("ok"):
                print_join_banner(res)
                return
        if proc.poll() is not None:
            log_fp.close()
            print("[ERROR] 服务端启动失败，日志如下：", file=sys.stderr)
            print(SERVER_LOG.read_text(encoding="utf-8", errors="replace"), file=sys.stderr)
            sys.exit(1)
        time.sleep(0.3)

    print("[ERROR] 等待隧道建立超时 (28s)。请查看日志:", SERVER_LOG, file=sys.stderr)
    sys.exit(1)


def cmd_status(args: argparse.Namespace) -> None:
    res = admin_request("GET", "/admin/status", timeout=5)
    if not res.get("ok"):
        print(f"[ERROR] 无法获取状态: {res.get('error')}", file=sys.stderr)
        sys.exit(1)
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return
    print_join_banner(res)
    clients = res.get("clients", [])
    if not clients:
        print("当前已连接客户端: (暂无，等待对方运行上方一行命令)")
    else:
        print(f"当前已连接客户端 ({len(clients)}):")
        for c in clients:
            state = "ONLINE" if c["active"] else "OFFLINE"
            print(
                f"  - [{state}] id={c['client_id']} | {c['os']} ({c['arch']}) | "
                f"{c['username']}@{c['hostname']} | cwd={c['cwd']} | idle={c['idle_sec']}s"
            )


def cmd_ping(args: argparse.Namespace) -> None:
    res = admin_request(
        "POST",
        "/admin/task",
        {"client_id": args.client, "type": "ping", "timeout": 15},
        timeout=25,
    )
    if not res.get("ok"):
        print(f"[ERROR] {res.get('error')}", file=sys.stderr)
        sys.exit(1)
    reply = base64.b64decode(res.get("body_b64", "")).decode("utf-8", errors="replace").strip()
    print(f"{reply} from client={res.get('client_id')} ({res.get('duration_ms')}ms, AES-256 E2EE)")


def cmd_exec(args: argparse.Namespace) -> None:
    if args.script:
        command = Path(args.script).read_text(encoding="utf-8")
    elif args.stdin:
        command = sys.stdin.read()
    elif args.command is not None:
        command = args.command
    else:
        print("[ERROR] 请提供命令文本，或使用 --stdin / --script <file>。", file=sys.stderr)
        sys.exit(2)

    res = admin_request(
        "POST",
        "/admin/task",
        {
            "client_id": args.client,
            "type": "exec",
            "command": command,
            "cwd": args.cwd or "",
            "desc": args.desc or "",
            "timeout": args.timeout,
        },
        timeout=args.timeout + 25,
    )
    if not res.get("ok"):
        print(f"[ERROR] {res.get('error')}", file=sys.stderr)
        sys.exit(1)

    body = base64.b64decode(res.get("body_b64", "")).decode("utf-8", errors="replace")
    if body:
        sys.stdout.write(body)
        if not body.endswith("\n"):
            sys.stdout.write("\n")
    exit_code = int(res.get("exit_code", 0))
    print(f"--- [remote exit={exit_code} | {res.get('duration_ms')}ms | client={res.get('client_id')}] ---", file=sys.stderr)
    sys.exit(exit_code if exit_code >= 0 else 1)


def cmd_read(args: argparse.Namespace) -> None:
    res = admin_request(
        "POST",
        "/admin/task",
        {
            "client_id": args.client,
            "type": "read",
            "path": args.path,
            "desc": args.desc or "",
            "timeout": 30,
        },
        timeout=50,
    )
    if not res.get("ok"):
        print(f"[ERROR] {res.get('error')}", file=sys.stderr)
        sys.exit(1)
    raw = base64.b64decode(res.get("body_b64", ""))
    if res.get("exit_code", 0) != 0:
        print(f"[ERROR] 远程读取失败: {raw.decode('utf-8', errors='replace')}", file=sys.stderr)
        sys.exit(1)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(raw)
        print(f"已保存到 {out_path} ({len(raw)} bytes)")
    else:
        sys.stdout.flush()
        sys.stdout.buffer.write(raw)
        sys.stdout.buffer.flush()


def cmd_write(args: argparse.Namespace) -> None:
    if args.file:
        data = Path(args.file).read_bytes()
    elif args.text is not None:
        data = args.text.encode("utf-8")
    else:
        data = sys.stdin.buffer.read()

    res = admin_request(
        "POST",
        "/admin/task",
        {
            "client_id": args.client,
            "type": "write",
            "path": args.path,
            "desc": args.desc or "",
            "body_b64": base64.b64encode(data).decode("ascii"),
            "timeout": 30,
        },
        timeout=50,
    )
    if not res.get("ok"):
        print(f"[ERROR] {res.get('error')}", file=sys.stderr)
        sys.exit(1)
    msg = base64.b64decode(res.get("body_b64", "")).decode("utf-8", errors="replace")
    if res.get("exit_code", 0) != 0:
        print(f"[ERROR] 远程写入失败: {msg}", file=sys.stderr)
        sys.exit(1)
    print(msg)


def cmd_screenshot(args: argparse.Namespace) -> None:
    res = admin_request(
        "POST",
        "/admin/task",
        {"client_id": args.client, "type": "screenshot", "desc": args.desc or "", "timeout": 30},
        timeout=50,
    )
    if not res.get("ok"):
        print(f"[ERROR] {res.get('error')}", file=sys.stderr)
        sys.exit(1)
    raw = base64.b64decode(res.get("body_b64", ""))
    if res.get("exit_code", 0) != 0:
        print(f"[ERROR] 远程截屏失败: {raw.decode('utf-8', errors='replace')}", file=sys.stderr)
        sys.exit(1)
    out_path = Path(args.out) if args.out else (STATE_DIR / f"screenshot_{int(time.time())}.png")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(raw)
    print(f"截图已保存: {out_path.resolve()} ({len(raw)} bytes)")


def cmd_disconnect(args: argparse.Namespace) -> None:
    res = admin_request(
        "POST",
        "/admin/task",
        {"client_id": args.client, "type": "disconnect", "timeout": 10},
        timeout=15,
    )
    if res.get("ok"):
        print(f"已通知客户端 {res.get('client_id')} 安全退出。")
    else:
        print(f"[WARN] {res.get('error')}")


def cmd_stop(_args: argparse.Namespace) -> None:
    if not SESSION_FILE.exists():
        print("Remote Assist 服务当前未运行。")
        return
    status = admin_request("GET", "/admin/status", timeout=3)
    if status.get("ok"):
        for c in status.get("clients", []):
            if c.get("active"):
                admin_request("POST", "/admin/task", {"client_id": c["client_id"], "type": "disconnect", "timeout": 5}, timeout=6)
    res = admin_request("POST", "/admin/shutdown", {}, timeout=5)
    if res.get("ok"):
        print("已发送关闭指令，服务端和隧道正在退出。")
    else:
        print(f"[WARN] 关闭请求返回: {res.get('error')}，清理残留会话文件。")
        try:
            SESSION_FILE.unlink()
        except Exception:
            pass


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")

    parser = argparse.ArgumentParser(description="Remote Assist CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_start = sub.add_parser("start", help="Start Remote Assist server + tunnel")
    p_start.add_argument(
        "--tunnel",
        choices=["cpolar", "ssh-bridge", "localhost.run", "cloudflared", "none"],
        default="cpolar",
    )
    p_start.add_argument("--brand", default="", help="Display brand name in client monitor UI")
    p_start.add_argument("--public-url", default="", help="Custom public URL (for ssh-bridge or --tunnel none)")
    p_start.add_argument("--ssh-host", default="", help="SSH host alias for ssh-bridge mode")
    p_start.add_argument("--bridge-ip", default="", help="Remote bind IP on VPS for ssh-bridge mode")
    p_start.add_argument("--public-port", type=int, default=0)
    p_start.add_argument("--admin-port", type=int, default=0)
    p_start.add_argument("--bind", default="127.0.0.1")
    p_start.add_argument("--fg", action="store_true", help="Run in foreground instead of background")
    p_start.set_defaults(func=cmd_start)

    p_status = sub.add_parser("status", help="Show tunnel URL, join commands, and connected clients")
    p_status.add_argument("--json", action="store_true")
    p_status.set_defaults(func=cmd_status)

    p_ping = sub.add_parser("ping", help="Check live E2EE roundtrip latency to client")
    p_ping.add_argument("--client", default=None)
    p_ping.set_defaults(func=cmd_ping)

    p_exec = sub.add_parser("exec", help="Run shell command on remote client")
    p_exec.add_argument("command", nargs="?", default=None, help="Command string (PowerShell on Windows, Bash on Mac/Linux)")
    p_exec.add_argument("--stdin", action="store_true", help="Read command script from stdin")
    p_exec.add_argument("--script", default="", help="Read command script from a local file")
    p_exec.add_argument("--cwd", default="", help="Working directory on remote client")
    p_exec.add_argument("--desc", default="", help="Human-readable description shown in client monitor UI")
    p_exec.add_argument("--timeout", type=int, default=60)
    p_exec.add_argument("--client", default=None, help="Target client ID (defaults to latest active)")
    p_exec.set_defaults(func=cmd_exec)

    p_read = sub.add_parser("read", help="Read file from remote client")
    p_read.add_argument("path", help="File path on remote client")
    p_read.add_argument("--out", default="", help="Save to local file instead of printing")
    p_read.add_argument("--desc", default="", help="Human-readable description shown in client monitor UI")
    p_read.add_argument("--client", default=None)
    p_read.set_defaults(func=cmd_read)

    p_write = sub.add_parser("write", help="Write file to remote client")
    p_write.add_argument("path", help="Destination path on remote client")
    p_write.add_argument("--file", default="", help="Local source file")
    p_write.add_argument("--text", default=None, help="Inline UTF-8 text content")
    p_write.add_argument("--desc", default="", help="Human-readable description shown in client monitor UI")
    p_write.add_argument("--client", default=None)
    p_write.set_defaults(func=cmd_write)

    p_shot = sub.add_parser("screenshot", help="Capture screenshot of remote client")
    p_shot.add_argument("--out", default="", help="Local PNG output path")
    p_shot.add_argument("--desc", default="", help="Human-readable description shown in client monitor UI")
    p_shot.add_argument("--client", default=None)
    p_shot.set_defaults(func=cmd_screenshot)

    p_disc = sub.add_parser("disconnect", help="Gracefully disconnect remote client")
    p_disc.add_argument("--client", default=None)
    p_disc.set_defaults(func=cmd_disconnect)

    p_stop = sub.add_parser("stop", help="Stop local server and tunnel")
    p_stop.set_defaults(func=cmd_stop)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
