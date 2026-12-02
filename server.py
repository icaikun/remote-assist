"""Remote Assist — Dual-Port End-to-End Encrypted Server & Tunnel Launcher.

Security architecture:
- Public port (exposed via cpolar / self-hosted ssh-bridge / localhost.run / cloudflared):
  ONLY exposes token-gated client join scripts and E2EE client APIs (/api/register, /api/poll, /api/result).
  No command-dispatch endpoint is ever reachable from the public internet.
- Application-layer End-to-End Encryption (AES-256-CBC + HMAC-SHA256, Encrypt-then-MAC):
  Every register/poll/result payload is encrypted with a per-session secret K pasted directly
  into the client terminal and NEVER transmitted over HTTP.
- Admin port (127.0.0.1 ONLY, never tunneled):
  Exposes local control API for assist.py / operators, gated by a separate local admin_key.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import queue
import re
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from client_templates import render_unix_sh, render_windows_ps1
from crypto_utils import decrypt_blob, encrypt_blob, pack_envelope, unpack_envelope

BASE_DIR = Path(__file__).resolve().parent
STATE_DIR = BASE_DIR / "state"
SESSION_FILE = STATE_DIR / "session.json"
AUDIT_LOG = STATE_DIR / "audit.log"


def load_dotenv(env_path: Path) -> None:
    """Load simple KEY=VALUE pairs from a local .env file without overwriting existing env vars."""
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if k and k not in os.environ:
            os.environ[k] = v


def b64_decode_str(val: str | None) -> str:
    if not val:
        return ""
    try:
        return base64.b64decode(val.strip()).decode("utf-8", errors="replace")
    except Exception:
        return val


def b64_encode_str(val: str) -> str:
    return base64.b64encode(val.encode("utf-8")).decode("ascii")


def append_audit(entry: dict[str, Any]) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    record = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), **entry}
    with AUDIT_LOG.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


@dataclass
class Task:
    task_id: str
    task_type: str
    payload: bytes = b""
    path: str = ""
    cwd: str = ""
    desc: str = ""
    timeout: int = 60
    created_at: float = field(default_factory=time.time)
    done_event: threading.Event = field(default_factory=threading.Event)
    result_exit_code: int = -1
    result_kind: str = "text"
    result_bytes: bytes = b""
    completed_at: float = 0.0


@dataclass
class ClientInfo:
    client_id: str
    os_name: str
    hostname: str
    username: str
    cwd: str
    arch: str
    connected_at: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    active: bool = True
    task_queue: queue.Queue[Task] = field(default_factory=queue.Queue)


class AssistHub:
    def __init__(
        self,
        token: str,
        e2ee_key: str,
        admin_key: str,
        public_url: str = "",
        brand: str = "Remote Assist",
    ) -> None:
        self.token = token
        self.e2ee_key = e2ee_key
        self.admin_key = admin_key
        self.public_url = public_url.rstrip("/")
        self.brand = brand
        self.clients: dict[str, ClientInfo] = {}
        self.tasks: dict[str, Task] = {}
        self.lock = threading.Lock()
        self.shutdown_event = threading.Event()

    def register_client(self, os_name: str, hostname: str, username: str, cwd: str, arch: str) -> ClientInfo:
        cid = secrets.token_hex(4)
        client = ClientInfo(
            client_id=cid,
            os_name=os_name or "unknown",
            hostname=hostname or "unknown",
            username=username or "unknown",
            cwd=cwd or "",
            arch=arch or "",
        )
        with self.lock:
            self.clients[cid] = client
        append_audit({
            "event": "client_connected",
            "client_id": cid,
            "os": client.os_name,
            "host": client.hostname,
            "user": client.username,
            "cwd": client.cwd,
        })
        print(
            f"[{time.strftime('%H:%M:%S')}] [+] 客户端已建立 E2EE 会话: id={cid} os={client.os_name} "
            f"host={client.hostname} user={client.username} cwd={client.cwd}",
            flush=True,
        )
        return client

    def get_client(self, client_id: str | None = None) -> ClientInfo | None:
        with self.lock:
            if client_id:
                return self.clients.get(client_id)
            active_clients = [c for c in self.clients.values() if c.active]
            if not active_clients:
                return None
            active_clients.sort(key=lambda c: c.last_seen, reverse=True)
            return active_clients[0]

    def list_clients(self) -> list[dict[str, Any]]:
        now = time.time()
        with self.lock:
            result = []
            for c in self.clients.values():
                idle = round(now - c.last_seen, 1)
                result.append({
                    "client_id": c.client_id,
                    "os": c.os_name,
                    "hostname": c.hostname,
                    "username": c.username,
                    "cwd": c.cwd,
                    "arch": c.arch,
                    "active": c.active and idle < 45,
                    "idle_sec": idle,
                    "connected_at": time.strftime("%H:%M:%S", time.localtime(c.connected_at)),
                })
            return result

    def dispatch_task(
        self,
        client_id: str | None,
        task_type: str,
        payload: bytes = b"",
        path: str = "",
        cwd: str = "",
        desc: str = "",
        timeout: int = 60,
    ) -> dict[str, Any]:
        client = self.get_client(client_id)
        if not client:
            return {"ok": False, "error": "No active client connected."}

        tid = secrets.token_hex(6)
        task = Task(
            task_id=tid,
            task_type=task_type,
            payload=payload,
            path=path,
            cwd=cwd,
            desc=desc,
            timeout=timeout,
        )
        with self.lock:
            self.tasks[tid] = task
        client.task_queue.put(task)

        append_audit({
            "event": "task_dispatch",
            "client_id": client.client_id,
            "task_id": tid,
            "type": task_type,
            "desc": desc,
            "path": path,
            "cmd_preview": payload.decode("utf-8", errors="replace")[:160] if task_type == "exec" else "",
        })

        wait_sec = max(timeout + 15, 25) if task_type != "disconnect" else 12
        finished = task.done_event.wait(timeout=wait_sec)
        if task_type == "disconnect":
            client.active = False

        if not finished:
            return {
                "ok": False,
                "error": f"Task {tid} timed out waiting for client response ({wait_sec}s).",
                "client_id": client.client_id,
                "task_id": tid,
            }

        duration_ms = int((task.completed_at - task.created_at) * 1000)
        append_audit({
            "event": "task_done",
            "client_id": client.client_id,
            "task_id": tid,
            "type": task_type,
            "exit_code": task.result_exit_code,
            "bytes": len(task.result_bytes),
            "duration_ms": duration_ms,
        })
        return {
            "ok": True,
            "client_id": client.client_id,
            "task_id": tid,
            "exit_code": task.result_exit_code,
            "kind": task.result_kind,
            "body_b64": base64.b64encode(task.result_bytes).decode("ascii"),
            "duration_ms": duration_ms,
        }

    def join_commands(self) -> dict[str, str]:
        base = self.public_url
        tok = self.token
        k = self.e2ee_key
        tls = "[Net.ServicePointManager]::SecurityProtocol=3072; "
        return {
            "windows": f"{tls}$k='{k}'; irm {base}/w/{tok} | iex",
            "windows_confirm": f"{tls}$k='{k}'; irm '{base}/w/{tok}?confirm=1' | iex",
            "windows_nogui": f"{tls}$k='{k}'; irm '{base}/w/{tok}?nogui=1' | iex",
            "mac_linux": f"K='{k}' bash -c \"$(curl -fsSL {base}/m/{tok})\"",
            "mac_linux_confirm": f"K='{k}' bash -c \"$(curl -fsSL '{base}/m/{tok}?confirm=1')\"",
        }


def make_public_handler(hub: AssistHub):
    class PublicHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_bytes(
            self,
            code: int,
            data: bytes,
            content_type: str = "text/plain; charset=utf-8",
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            if data:
                self.wfile.write(data)

        def _check_token(self) -> bool:
            tok = self.headers.get("X-Assist-Token", "")
            return secrets.compare_digest(tok, hub.token)

        def _effective_base_url(self) -> str:
            if hub.public_url:
                return hub.public_url
            host = self.headers.get("Host", "127.0.0.1")
            proto = self.headers.get("X-Forwarded-Proto", "http")
            return f"{proto}://{host}"

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            path = parsed.path

            if path == "/health":
                self._send_bytes(200, b"OK")
                return

            if path == f"/w/{hub.token}":
                confirm = qs.get("confirm", ["0"])[0] in ("1", "true", "yes")
                gui = qs.get("nogui", ["0"])[0] not in ("1", "true", "yes")
                script = render_windows_ps1(
                    self._effective_base_url(),
                    hub.token,
                    confirm=confirm,
                    gui=gui,
                    brand=hub.brand,
                )
                self._send_bytes(200, script.encode("utf-8"), "text/plain; charset=utf-8")
                return

            if path == f"/m/{hub.token}":
                confirm = qs.get("confirm", ["0"])[0] in ("1", "true", "yes")
                script = render_unix_sh(
                    self._effective_base_url(),
                    hub.token,
                    confirm=confirm,
                    brand=hub.brand,
                )
                script = script.replace("\r\n", "\n")
                self._send_bytes(200, script.encode("utf-8"), "text/plain; charset=utf-8")
                return

            if path == "/api/poll":
                if not self._check_token():
                    self._send_bytes(401, b"Unauthorized")
                    return
                cid = qs.get("client_id", [""])[0]
                client = hub.get_client(cid)
                if not client or not client.active:
                    self._send_bytes(404, b"Unknown client")
                    return
                client.last_seen = time.time()
                try:
                    task = client.task_queue.get(timeout=20.0)
                except queue.Empty:
                    client.last_seen = time.time()
                    self._send_bytes(204, b"")
                    return

                client.last_seen = time.time()
                env_headers = {
                    "task_id": task.task_id,
                    "type": task.task_type,
                    "timeout": str(task.timeout),
                }
                if task.path:
                    env_headers["path_b64"] = b64_encode_str(task.path)
                if task.cwd:
                    env_headers["cwd_b64"] = b64_encode_str(task.cwd)
                if task.desc:
                    env_headers["desc_b64"] = b64_encode_str(task.desc)

                plain = pack_envelope(env_headers, task.payload)
                enc = encrypt_blob(hub.e2ee_key, plain)
                self._send_bytes(200, enc, "application/octet-stream")
                return

            self._send_bytes(404, b"Not Found")

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            path = parsed.path

            if not self._check_token():
                self._send_bytes(401, b"Unauthorized")
                return

            length = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(length) if length > 0 else b""

            if path == "/api/register":
                try:
                    plain = decrypt_blob(hub.e2ee_key, body)
                    hdrs, _ = unpack_envelope(plain)
                except Exception as e:
                    print(f"[WARN] Register E2EE decrypt failed: {e}", flush=True)
                    self._send_bytes(403, b"E2EE verification failed")
                    return

                client = hub.register_client(
                    os_name=hdrs.get("os", "unknown"),
                    hostname=b64_decode_str(hdrs.get("host_b64")),
                    username=b64_decode_str(hdrs.get("user_b64")),
                    cwd=b64_decode_str(hdrs.get("cwd_b64")),
                    arch=hdrs.get("arch", ""),
                )
                resp_plain = pack_envelope({"client_id": client.client_id}, b"")
                resp_enc = encrypt_blob(hub.e2ee_key, resp_plain)
                self._send_bytes(200, resp_enc, "application/octet-stream")
                return

            if path == "/api/result":
                cid = qs.get("client_id", [""])[0]
                tid = qs.get("task_id", [""])[0]
                client = hub.get_client(cid)
                if client:
                    client.last_seen = time.time()
                with hub.lock:
                    task = hub.tasks.get(tid)
                if not task:
                    self._send_bytes(404, b"Unknown task")
                    return
                try:
                    plain = decrypt_blob(hub.e2ee_key, body)
                    hdrs, res_bytes = unpack_envelope(plain)
                except Exception as e:
                    print(f"[WARN] Result E2EE decrypt failed: {e}", flush=True)
                    self._send_bytes(403, b"E2EE verification failed")
                    return
                try:
                    task.result_exit_code = int(hdrs.get("exit_code", "0"))
                except ValueError:
                    task.result_exit_code = -1
                task.result_kind = hdrs.get("kind", "text")
                task.result_bytes = res_bytes
                task.completed_at = time.time()
                task.done_event.set()
                self._send_bytes(200, b"OK")
                return

            self._send_bytes(404, b"Not Found")

    return PublicHandler


def make_admin_handler(hub: AssistHub):
    class AdminHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, obj: Any) -> None:
            data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _check_admin(self) -> bool:
            key = self.headers.get("X-Admin-Key", "")
            return secrets.compare_digest(key, hub.admin_key)

        def do_GET(self) -> None:
            if not self._check_admin():
                self._send_json(401, {"ok": False, "error": "Unauthorized"})
                return
            if self.path == "/admin/status":
                self._send_json(200, {
                    "ok": True,
                    "brand": hub.brand,
                    "public_url": hub.public_url,
                    "e2ee": "AES-256-CBC + HMAC-SHA256",
                    "join": hub.join_commands(),
                    "clients": hub.list_clients(),
                })
                return
            self._send_json(404, {"ok": False, "error": "Not found"})

        def do_POST(self) -> None:
            if not self._check_admin():
                self._send_json(401, {"ok": False, "error": "Unauthorized"})
                return
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                data = json.loads(raw.decode("utf-8"))
            except Exception:
                data = {}

            if self.path == "/admin/shutdown":
                self._send_json(200, {"ok": True, "message": "Shutting down"})
                hub.shutdown_event.set()
                return

            if self.path == "/admin/task":
                task_type = data.get("type", "")
                client_id = data.get("client_id")
                timeout = int(data.get("timeout", 60))
                path = data.get("path", "")
                cwd = data.get("cwd", "")
                desc = data.get("desc", "")
                if "body_b64" in data and data["body_b64"] is not None:
                    payload = base64.b64decode(data["body_b64"])
                elif "command" in data and data["command"] is not None:
                    payload = str(data["command"]).encode("utf-8")
                else:
                    payload = b""

                res = hub.dispatch_task(
                    client_id=client_id,
                    task_type=task_type,
                    payload=payload,
                    path=path,
                    cwd=cwd,
                    desc=desc,
                    timeout=timeout,
                )
                self._send_json(200 if res.get("ok") else 400, res)
                return

            self._send_json(404, {"ok": False, "error": "Not found"})

    return AdminHandler


# Ephemeral TCP forwarder executed over SSH on a self-hosted VPS (ssh-bridge mode).
# Exits immediately when SSH stdin closes so zero ports stay open when idle.
_REMOTE_BRIDGE_SCRIPT = r"""
import asyncio, sys, signal

LISTEN_HOST, LISTEN_PORT = sys.argv[1], int(sys.argv[2])
TARGET_HOST, TARGET_PORT = sys.argv[3], int(sys.argv[4])

async def pipe(reader, writer):
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass

async def handle(r1, w1):
    try:
        r2, w2 = await asyncio.open_connection(TARGET_HOST, TARGET_PORT)
    except Exception:
        w1.close()
        return
    await asyncio.gather(pipe(r1, w2), pipe(r2, w1), return_exceptions=True)

async def watch_stdin(stop_evt):
    loop = asyncio.get_running_loop()
    await loop.run_in_executor(None, sys.stdin.buffer.read)
    stop_evt.set()

async def main():
    stop_evt = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        try:
            loop.add_signal_handler(sig, stop_evt.set)
        except Exception:
            pass
    srv = await asyncio.start_server(handle, LISTEN_HOST, LISTEN_PORT, reuse_address=True)
    print("BRIDGE_READY", flush=True)
    watcher = asyncio.create_task(watch_stdin(stop_evt))
    await stop_evt.wait()
    watcher.cancel()
    srv.close()
    await srv.wait_closed()

asyncio.run(main())
""".strip()


def _drain_pipe(pipe: Any) -> None:
    if pipe is None:
        return
    for _ in pipe:
        pass


def start_tunnel(
    tunnel_mode: str,
    local_port: int,
    custom_url: str = "",
    ssh_host: str = "",
    bridge_ip: str = "",
    bridge_port: int = 18765,
    reverse_port: int = 18766,
) -> tuple[str, subprocess.Popen | None]:
    if tunnel_mode == "none":
        url = custom_url.rstrip("/") if custom_url else f"http://127.0.0.1:{local_port}"
        return url, None

    if tunnel_mode == "cpolar":
        bundled = BASE_DIR / "bin" / ("cpolar.exe" if os.name == "nt" else "cpolar")
        cpolar_bin = str(bundled) if bundled.exists() else shutil.which("cpolar")
        if not cpolar_bin:
            raise RuntimeError(
                "未找到 cpolar 可执行文件。请将 cpolar 放到 bin/cpolar(.exe) 或加入系统 PATH，"
                "或改用 --tunnel localhost.run / --tunnel cloudflared。"
            )
        cfg_file = STATE_DIR / "cpolar.yml"
        if not cfg_file.exists():
            authtoken = os.environ.get("CPOLAR_AUTHTOKEN", "").strip()
            if authtoken:
                STATE_DIR.mkdir(parents=True, exist_ok=True)
                cfg_file.write_text(f"authtoken: {authtoken}\n", encoding="utf-8")

        region = os.environ.get("CPOLAR_REGION", "cn_top").strip() or "cn_top"
        cmd = [cpolar_bin, "http"]
        if cfg_file.exists():
            cmd.append(f"-config={cfg_file}")
        cmd += ["-log=stdout", f"-region={region}", f"127.0.0.1:{local_port}"]

        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        deadline = time.time() + 25
        url = ""
        output_lines: list[str] = []
        assert proc.stdout is not None
        while time.time() < deadline:
            line = proc.stdout.readline()
            if not line:
                if proc.poll() is not None:
                    break
                time.sleep(0.1)
                continue
            output_lines.append(line.strip())
            m = re.search(r"https://[a-zA-Z0-9.-]+\.cpolar\.[a-z]+", line)
            if m:
                url = m.group(0)
                break
        if not url:
            proc.terminate()
            tail = " | ".join(output_lines[-8:])
            raise RuntimeError(f"cpolar 隧道未能获取公网 URL（请检查 state/cpolar.yml 或 CPOLAR_AUTHTOKEN）。Output: {tail}")

        threading.Thread(target=_drain_pipe, args=(proc.stdout,), daemon=True).start()
        return url, proc

    if tunnel_mode == "ssh-bridge":
        eff_ssh_host = (ssh_host or os.environ.get("RA_SSH_HOST", "")).strip()
        eff_public_url = (custom_url or os.environ.get("RA_PUBLIC_URL", "")).strip().rstrip("/")
        eff_bridge_ip = (bridge_ip or os.environ.get("RA_BRIDGE_IP", "127.0.0.1")).strip()
        if not eff_ssh_host or not eff_public_url:
            raise RuntimeError(
                "ssh-bridge 模式需要配置 RA_SSH_HOST 与 RA_PUBLIC_URL（可在 .env 中设置或通过 --ssh-host / --public-url 传入）。"
            )
        b64_bridge = base64.b64encode(_REMOTE_BRIDGE_SCRIPT.encode("utf-8")).decode("ascii")
        remote_cmd = (
            f"python3 -u -c \"import base64,sys; "
            f"sys.argv=['bridge','{eff_bridge_ip}','{bridge_port}',"
            f"'127.0.0.1','{reverse_port}']; "
            f"exec(base64.b64decode('{b64_bridge}').decode())\""
        )
        cmd = [
            "ssh",
            "-T",
            "-o", "BatchMode=yes",
            "-o", "ServerAliveInterval=20",
            "-o", "ServerAliveCountMax=3",
            "-o", "ExitOnForwardFailure=yes",
            "-R", f"127.0.0.1:{reverse_port}:127.0.0.1:{local_port}",
            eff_ssh_host,
            remote_cmd,
        ]
        # Keep stdin open (PIPE) so remote bridge exits immediately when SSH closes
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        deadline = time.time() + 20
        ready = False
        output_lines = []
        assert proc.stdout is not None
        while time.time() < deadline:
            line = proc.stdout.readline()
            if not line:
                if proc.poll() is not None:
                    break
                time.sleep(0.1)
                continue
            output_lines.append(line.strip())
            if "BRIDGE_READY" in line:
                ready = True
                break
        if not ready:
            proc.terminate()
            tail = " | ".join(output_lines[-6:])
            raise RuntimeError(f"ssh-bridge 隧道启动失败。Output: {tail}")

        threading.Thread(target=_drain_pipe, args=(proc.stdout,), daemon=True).start()
        return eff_public_url, proc

    if tunnel_mode == "localhost.run":
        cmd = [
            "ssh",
            "-T",
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null" if os.name != "nt" else "UserKnownHostsFile=NUL",
            "-o", "ServerAliveInterval=30",
            "-o", "ServerAliveCountMax=3",
            "-R", f"80:127.0.0.1:{local_port}",
            "nokey@localhost.run",
        ]
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        deadline = time.time() + 25
        url = ""
        output_lines = []
        assert proc.stdout is not None
        while time.time() < deadline:
            line = proc.stdout.readline()
            if not line:
                if proc.poll() is not None:
                    break
                time.sleep(0.1)
                continue
            output_lines.append(line.strip())
            m = re.search(r"https://[a-zA-Z0-9.-]+\.lhr\.life", line)
            if m:
                url = m.group(0)
                break
        if not url:
            proc.terminate()
            tail = " | ".join(output_lines[-6:])
            raise RuntimeError(f"localhost.run tunnel failed to return URL. Output: {tail}")

        threading.Thread(target=_drain_pipe, args=(proc.stdout,), daemon=True).start()
        return url, proc

    if tunnel_mode == "cloudflared":
        cf_bin = shutil.which("cloudflared")
        if not cf_bin:
            raise RuntimeError("未找到 cloudflared，请先安装 cloudflared 并加入系统 PATH。")
        cmd = [cf_bin, "tunnel", "--no-autoupdate", "--url", f"http://127.0.0.1:{local_port}"]
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        deadline = time.time() + 25
        url = ""
        output_lines = []
        assert proc.stdout is not None
        while time.time() < deadline:
            line = proc.stdout.readline()
            if not line:
                if proc.poll() is not None:
                    break
                time.sleep(0.1)
                continue
            output_lines.append(line.strip())
            m = re.search(r"https://[a-zA-Z0-9.-]+\.trycloudflare\.com", line)
            if m:
                url = m.group(0)
                break
        if not url:
            proc.terminate()
            tail = " | ".join(output_lines[-6:])
            raise RuntimeError(f"cloudflared tunnel failed to return URL. Output: {tail}")

        threading.Thread(target=_drain_pipe, args=(proc.stdout,), daemon=True).start()
        return url, proc

    raise ValueError(f"Unsupported tunnel mode: {tunnel_mode}")


class QuietThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        exc_type, _, _ = sys.exc_info()
        if exc_type in (ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
            return
        super().handle_error(request, client_address)


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")

    load_dotenv(BASE_DIR / ".env")

    parser = argparse.ArgumentParser(description="Remote Assist Dual-Port E2EE Server")
    parser.add_argument(
        "--tunnel",
        choices=["cpolar", "ssh-bridge", "localhost.run", "cloudflared", "none"],
        default=os.environ.get("RA_TUNNEL", "cpolar"),
    )
    parser.add_argument("--brand", default=os.environ.get("RA_BRAND", "Remote Assist"), help="Display brand name in client monitor UI")
    parser.add_argument("--public-url", default="", help="Override public URL (for ssh-bridge or --tunnel none)")
    parser.add_argument("--ssh-host", default="", help="SSH host alias for ssh-bridge mode (or set RA_SSH_HOST)")
    parser.add_argument("--bridge-ip", default="", help="Remote bind IP on VPS for ssh-bridge (or set RA_BRIDGE_IP)")
    parser.add_argument("--bridge-port", type=int, default=int(os.environ.get("RA_BRIDGE_PORT", "18765")))
    parser.add_argument("--reverse-port", type=int, default=int(os.environ.get("RA_REVERSE_PORT", "18766")))
    parser.add_argument("--public-port", type=int, default=0, help="Local public-facing port (0=auto)")
    parser.add_argument("--admin-port", type=int, default=0, help="Local admin-only port (0=auto)")
    parser.add_argument("--bind", default="127.0.0.1", help="Bind address for public port")
    args = parser.parse_args()

    token = secrets.token_urlsafe(12).replace("-", "").replace("_", "")[:16]
    e2ee_key = secrets.token_hex(16)
    admin_key = secrets.token_hex(20)
    hub = AssistHub(
        token=token,
        e2ee_key=e2ee_key,
        admin_key=admin_key,
        public_url=args.public_url,
        brand=args.brand,
    )

    public_srv = QuietThreadingHTTPServer((args.bind, args.public_port), make_public_handler(hub))
    admin_srv = QuietThreadingHTTPServer(("127.0.0.1", args.admin_port), make_admin_handler(hub))

    pub_port = public_srv.server_address[1]
    adm_port = admin_srv.server_address[1]

    threading.Thread(target=public_srv.serve_forever, daemon=True).start()
    threading.Thread(target=admin_srv.serve_forever, daemon=True).start()

    tunnel_proc: subprocess.Popen | None = None
    try:
        public_url, tunnel_proc = start_tunnel(
            tunnel_mode=args.tunnel,
            local_port=pub_port,
            custom_url=args.public_url,
            ssh_host=args.ssh_host,
            bridge_ip=args.bridge_ip,
            bridge_port=args.bridge_port,
            reverse_port=args.reverse_port,
        )
        hub.public_url = public_url.rstrip("/")
    except Exception as e:
        print(f"[ERROR] 启动中转隧道失败: {e}", file=sys.stderr, flush=True)
        public_srv.shutdown()
        admin_srv.shutdown()
        sys.exit(1)

    STATE_DIR.mkdir(parents=True, exist_ok=True)
    session_info = {
        "pid": os.getpid(),
        "brand": hub.brand,
        "tunnel": args.tunnel,
        "public_url": hub.public_url,
        "public_port": pub_port,
        "admin_port": adm_port,
        "admin_key": admin_key,
        "token": token,
        "e2ee_key": e2ee_key,
        "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "join": hub.join_commands(),
    }
    SESSION_FILE.write_text(json.dumps(session_info, ensure_ascii=False, indent=2), encoding="utf-8")

    cmds = hub.join_commands()
    print("", flush=True)
    print("============================================================", flush=True)
    print(f"  {hub.brand} — 远程协助服务端已就绪 (AES-256 E2EE + 双端口隔离)", flush=True)
    print("============================================================", flush=True)
    print(f"  中转模式 : {args.tunnel} -> {hub.public_url}", flush=True)
    print(f"  本机端口 : public={pub_port} | admin={adm_port} (仅本机)", flush=True)
    print("", flush=True)
    print("  [Windows PowerShell 一行接入 (默认弹出实时监控小窗)]", flush=True)
    print(f"    {cmds['windows']}", flush=True)
    print("", flush=True)
    print("  [macOS / Linux 终端一行接入]", flush=True)
    print(f"    {cmds['mac_linux']}", flush=True)
    print("", flush=True)
    print("  [高安全确认模式 (每步操作前弹窗/按 Y 确认)]", flush=True)
    print(f"    Win: {cmds['windows_confirm']}", flush=True)
    print(f"    Mac: {cmds['mac_linux_confirm']}", flush=True)
    print("============================================================", flush=True)
    print("  等待对方接入... (按 Ctrl+C 结束服务)", flush=True)

    def _sig_handler(_signum: int, _frame: Any) -> None:
        hub.shutdown_event.set()

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)

    try:
        while not hub.shutdown_event.is_set():
            if tunnel_proc is not None and tunnel_proc.poll() is not None:
                print(f"[{time.strftime('%H:%M:%S')}] [WARN] 隧道进程已退出 (code={tunnel_proc.returncode})", flush=True)
                break
            hub.shutdown_event.wait(timeout=0.5)
    finally:
        print(f"[{time.strftime('%H:%M:%S')}] 正在关闭服务端和中转隧道...", flush=True)
        if tunnel_proc is not None:
            try:
                if tunnel_proc.stdin:
                    tunnel_proc.stdin.close()
            except Exception:
                pass
            if tunnel_proc.poll() is None:
                tunnel_proc.terminate()
                try:
                    tunnel_proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    tunnel_proc.kill()
        public_srv.shutdown()
        admin_srv.shutdown()
        try:
            if SESSION_FILE.exists():
                cur = json.loads(SESSION_FILE.read_text(encoding="utf-8"))
                if cur.get("pid") == os.getpid():
                    SESSION_FILE.unlink()
        except Exception:
            pass
        print("已清理完毕。", flush=True)


if __name__ == "__main__":
    main()
