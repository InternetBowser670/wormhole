"""End-to-end tests for Hybrid Remote Chromium (/r/<token>/capabilities, /r/<token>/ws,
loopback SSRF egress proxy, Chromium process lifecycle, and CDP bridging)."""

import base64
import hashlib
import http.client
import json
import os
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
WEB = ROOT / "web"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
FAKE_JPEG = b"\xff\xd8\xff\xe0" + b"FAKEJPEGDATA" * 10 + b"\xff\xd9"


def expect(cond, msg):
    if not cond:
        raise AssertionError(msg)


def stop_process(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def start_server(binary, args):
    proc = subprocess.Popen(
        [binary, *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    errors = []

    def drain():
        if proc.stderr is not None:
            errors.append(proc.stderr.read())

    threading.Thread(target=drain, daemon=True).start()
    line = proc.stdout.readline() if proc.stdout is not None else ""
    if not line.startswith("listening "):
        stop_process(proc)
        raise RuntimeError(f"server did not listen: {line!r} {''.join(errors)!r}")
    parts = line.split()
    return proc, parts[1], int(parts[2])


def base_args(db_path, extra):
    return [
        "--listen",
        "127.0.0.1:0",
        "--public-origin",
        "http://127.0.0.1:0",
        "--db",
        db_path,
        "--web",
        str(WEB),
        *extra,
    ]


class HttpFixtureServer:
    """Simple HTTP/1.1 fixture server for --fixture-upstream tests."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.stop_event = threading.Event()
        self.requests = []
        self.lock = threading.Lock()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop_event.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        try:
            conn.settimeout(5.0)
            data = b""
            while b"\r\n\r\n" not in data and len(data) < 65536:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            first_line = data.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
            with self.lock:
                self.requests.append(first_line)
            if "GET /bulk " in first_line:
                body = b"X" * 8000
            else:
                body = b"fixture-remote-ok"
            resp = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/plain\r\n"
                b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\n"
                b"Connection: close\r\n\r\n" + body
            )
            conn.sendall(resp)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self.stop_event.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=2)


class MockCdpServer:
    """Mock Chrome DevTools Protocol HTTP + RFC 6455 WebSocket server."""

    def __init__(self, user_agent=None):
        self.user_agent = user_agent
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.stop_event = threading.Event()
        self.lock = threading.Lock()
        self.commands = []
        self.ws_conn = None
        self.ws_send_lock = threading.Lock()
        self.history = []
        self.current_index = -1
        self.cookies = [
            {
                "name": "SID",
                "value": "google-secret-sid",
                "domain": ".google.com",
                "path": "/",
                "secure": True,
                "httpOnly": True,
                "sameSite": "None",
                "expires": 1900000000,
            },
            {
                "name": "ACCOUNT_CHOOSER",
                "value": "keep-in-chromium",
                "domain": "accounts.google.com",
                "path": "/",
                "secure": True,
                "httpOnly": True,
                "sameSite": "Lax",
                "expires": 1900000000,
            },
            {
                "name": "app_session",
                "value": "v2-app-cookie-123",
                "domain": "app.example.com",
                "path": "/",
                "secure": True,
                "httpOnly": True,
                "sameSite": "Lax",
                "expires": 1900000000,
            },
            {
                "name": "prefs",
                "value": "dark",
                "domain": ".example.com",
                "path": "/",
                "secure": False,
                "httpOnly": False,
                "sameSite": "Lax",
                "expires": 0,
            },
        ]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop_event.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _send_ws_text(self, conn, obj):
        payload = json.dumps(obj).encode("utf-8")
        header = bytearray([0x81])
        n = len(payload)
        if n <= 125:
            header.append(n)
        elif n <= 65535:
            header.append(126)
            header.extend(struct.pack("!H", n))
        else:
            header.append(127)
            header.extend(struct.pack("!Q", n))
        with self.ws_send_lock:
            try:
                conn.sendall(bytes(header) + payload)
            except OSError:
                pass

    def emit_navigation(self, url, title="Page"):
        with self.lock:
            self.history.append({"id": len(self.history) + 1, "url": url, "title": title})
            self.current_index = len(self.history) - 1
            conn = self.ws_conn
        if conn is not None:
            self._send_ws_text(
                conn,
                {
                    "method": "Page.frameNavigated",
                    "params": {"frame": {"id": "main-frame", "url": url}},
                },
            )
            self._send_ws_text(conn, {"method": "Page.loadEventFired", "params": {"timestamp": 1.0}})

    def emit_screencast_frame(self, image_bytes=FAKE_JPEG, session_id=42, width=1024, height=768):
        with self.lock:
            conn = self.ws_conn
        if conn is not None:
            self._send_ws_text(
                conn,
                {
                    "method": "Page.screencastFrame",
                    "params": {
                        "data": base64.b64encode(image_bytes).decode("ascii"),
                        "metadata": {"deviceWidth": width, "deviceHeight": height},
                        "sessionId": session_id,
                    },
                },
            )

    def _handle_conn(self, conn):
        buf = b""
        try:
            conn.settimeout(5.0)
            while b"\r\n\r\n" not in buf and len(buf) < 65536:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf += chunk
            head, rest = buf.split(b"\r\n\r\n", 1)
            lines = head.decode("ascii", errors="replace").split("\r\n")
            req_parts = lines[0].split(" ")
            path = req_parts[1] if len(req_parts) > 1 else "/"
            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            if headers.get("upgrade", "").lower() == "websocket":
                key = headers["sec-websocket-key"]
                accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode("ascii")).digest()).decode("ascii")
                resp = (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode("ascii")
                conn.sendall(resp)
                with self.lock:
                    self.ws_conn = conn
                self._serve_ws(conn, rest)
                return

            if path == "/json/list":
                body = json.dumps(
                    [
                        {
                            "id": "page-1",
                            "type": "page",
                            "url": "about:blank",
                            "webSocketDebuggerUrl": f"ws://127.0.0.1:{self.port}/devtools/page/1",
                        }
                    ]
                ).encode("utf-8")
            elif path.startswith("/json/new"):
                body = json.dumps(
                    {
                        "id": "page-1",
                        "type": "page",
                        "webSocketDebuggerUrl": f"ws://127.0.0.1:{self.port}/devtools/page/1",
                    }
                ).encode("utf-8")
            elif path == "/json/version":
                body = json.dumps(
                    {
                        "Browser": "MockChrome/1.0",
                        "webSocketDebuggerUrl": f"ws://127.0.0.1:{self.port}/devtools/browser/1",
                    }
                ).encode("utf-8")
            else:
                conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return

            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                + str(len(body)).encode("ascii")
                + b"\r\nConnection: close\r\n\r\n"
                + body
            )
        except OSError:
            pass
        finally:
            with self.lock:
                if self.ws_conn is conn:
                    self.ws_conn = None
            try:
                conn.close()
            except OSError:
                pass

    def _serve_ws(self, conn, buf):
        conn.settimeout(0.2)

        def read_exact(n):
            nonlocal buf
            while len(buf) < n:
                if self.stop_event.is_set():
                    return None
                try:
                    chunk = conn.recv(4096)
                except socket.timeout:
                    continue
                if not chunk:
                    return None
                buf += chunk
            out = buf[:n]
            buf = buf[n:]
            return out

        while not self.stop_event.is_set():
            hdr = read_exact(2)
            if hdr is None:
                break
            opcode = hdr[0] & 0x0F
            masked = (hdr[1] & 0x80) != 0
            plen = hdr[1] & 0x7F
            if plen == 126:
                ext = read_exact(2)
                if ext is None:
                    break
                plen = struct.unpack("!H", ext)[0]
            elif plen == 127:
                ext = read_exact(8)
                if ext is None:
                    break
                plen = struct.unpack("!Q", ext)[0]
            mask = read_exact(4) if masked else b"\x00\x00\x00\x00"
            if mask is None:
                break
            payload = read_exact(plen)
            if payload is None:
                break
            if masked:
                payload = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))

            if opcode == 0x8:
                break
            if opcode == 0x9:
                with self.ws_send_lock:
                    conn.sendall(bytes([0x8A, len(payload)]) + payload)
                continue
            if opcode != 0x1:
                continue

            msg = json.loads(payload.decode("utf-8"))
            with self.lock:
                self.commands.append(msg)
            cid = msg.get("id")
            method = msg.get("method", "")
            params = msg.get("params", {})

            if method == "Browser.getVersion":
                res = {"userAgent": self.user_agent} if self.user_agent else {}
                self._send_ws_text(conn, {"id": cid, "result": res})
            elif method == "Page.getNavigationHistory":
                with self.lock:
                    result = {"currentIndex": self.current_index, "entries": list(self.history)}
                self._send_ws_text(conn, {"id": cid, "result": result})
            elif method == "Network.getAllCookies":
                with self.lock:
                    result = {"cookies": list(self.cookies)}
                self._send_ws_text(conn, {"id": cid, "result": result})
            elif method == "Page.navigate":
                url = params.get("url", "")
                self._send_ws_text(conn, {"id": cid, "result": {"frameId": "main-frame"}})
                self.emit_navigation(url, title="Sign in - Google Accounts")
                self.emit_screencast_frame()
            elif method == "Page.navigateToHistoryEntry":
                eid = params.get("entryId")
                nav_url = ""
                with self.lock:
                    for idx, e in enumerate(self.history):
                        if e["id"] == eid:
                            self.current_index = idx
                            nav_url = e["url"]
                            break
                self._send_ws_text(conn, {"id": cid, "result": {}})
                if nav_url:
                    self._send_ws_text(
                        conn,
                        {"method": "Page.frameNavigated", "params": {"frame": {"id": "main-frame", "url": nav_url}}},
                    )
            else:
                self._send_ws_text(conn, {"id": cid, "result": {}})

    def close(self):
        self.stop_event.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=2)


class RemoteWsClient:
    """RFC 6455 client speaking wormhole-remote-v1 to /r/<token>/ws."""

    def __init__(self, host, port, path, extra_headers=None, subprotocol="wormhole-remote-v1"):
        self.sock = socket.create_connection((host, port), timeout=5)
        self.sock.settimeout(5)
        self.buf = b""
        self.status = 0
        self.headers = {}
        self.body = b""
        self.closed = False
        self.close_code = None
        self.close_reason = ""

        key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected_accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode("ascii")).digest()).decode("ascii")
        host_hdr = (extra_headers or {}).get("Host") or (extra_headers or {}).get("host") or f"{host}:{port}"
        req_lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {host_hdr}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {key}",
            "Sec-WebSocket-Version: 13",
        ]
        if subprotocol:
            req_lines.append(f"Sec-WebSocket-Protocol: {subprotocol}")
        for k, v in (extra_headers or {}).items():
            if k.lower() == "host":
                continue
            req_lines.append(f"{k}: {v}")
        self.sock.sendall(("\r\n".join(req_lines) + "\r\n\r\n").encode("ascii"))

        while b"\r\n\r\n" not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                break
            self.buf += chunk
        head, rest = self.buf.split(b"\r\n\r\n", 1)
        self.buf = rest
        lines = head.decode("ascii", errors="replace").split("\r\n")
        self.status = int(lines[0].split(" ", 2)[1])
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                self.headers[k.strip().lower()] = v.strip()

        if self.status == 101:
            expect(self.headers.get("sec-websocket-accept") == expected_accept, f"bad accept: {self.headers}")
        else:
            cl = int(self.headers.get("content-length", "0"))
            while len(self.buf) < cl:
                chunk = self.sock.recv(4096)
                if not chunk:
                    break
                self.buf += chunk
            self.body = self.buf[:cl]
            self.sock.close()
            self.closed = True

    def send_frame(self, opcode, payload):
        mask = os.urandom(4)
        header = bytearray([0x80 | (opcode & 0x0F)])
        n = len(payload)
        if n <= 125:
            header.append(0x80 | n)
        elif n <= 65535:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", n))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", n))
        header.extend(mask)
        masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def send_json(self, obj):
        self.send_frame(0x1, json.dumps(obj).encode("utf-8"))

    def send_close(self, code=1000, reason=""):
        try:
            self.send_frame(0x8, struct.pack("!H", code) + reason.encode("utf-8"))
        except OSError:
            pass

    def _read_exact(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(4096)
            if not chunk:
                return None
            self.buf += chunk
        out = self.buf[:n]
        self.buf = self.buf[n:]
        return out

    def recv_message(self):
        while True:
            hdr = self._read_exact(2)
            if hdr is None:
                self.closed = True
                return ("eof", None)
            opcode = hdr[0] & 0x0F
            plen = hdr[1] & 0x7F
            if plen == 126:
                ext = self._read_exact(2)
                if ext is None:
                    self.closed = True
                    return ("eof", None)
                plen = struct.unpack("!H", ext)[0]
            elif plen == 127:
                ext = self._read_exact(8)
                if ext is None:
                    self.closed = True
                    return ("eof", None)
                plen = struct.unpack("!Q", ext)[0]
            payload = self._read_exact(plen)
            if payload is None:
                self.closed = True
                return ("eof", None)
            if opcode == 0x9:
                self.send_frame(0xA, payload)
                continue
            if opcode == 0x8:
                self.closed = True
                if len(payload) >= 2:
                    self.close_code = struct.unpack("!H", payload[:2])[0]
                    self.close_reason = payload[2:].decode("utf-8", errors="replace")
                return ("close", (self.close_code, self.close_reason))
            if opcode == 0x1:
                return ("json", json.loads(payload.decode("utf-8")))
            if opcode == 0x2:
                return ("binary", payload)

    def close(self):
        if not self.closed:
            self.send_close(1000, "")
        try:
            self.sock.close()
        except OSError:
            pass
        self.closed = True


def http_get(host, port, path, headers=None):
    conn = http.client.HTTPConnection(host, port, timeout=5)
    conn.request("GET", path, headers=headers or {})
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    return resp.status, dict(resp.getheaders()), body


def wait_for_cmd(cdp, method, timeout=5.0):
    return wait_for_cmd_pred(cdp, lambda cmd: cmd.get("method") == method, f"method={method}", timeout=timeout)


def wait_for_cmd_pred(cdp, pred, desc="predicate", timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        with cdp.lock:
            for cmd in cdp.commands:
                if pred(cmd):
                    return cmd
        time.sleep(0.02)
    raise AssertionError(f"timed out waiting for CDP command ({desc})")


def parse_remote_frame(packet):
    expect(len(packet) >= 12, f"frame too short: {len(packet)}")
    magic, ver, fmt, frame_id, width, height = struct.unpack("!2sBBIHH", packet[:12])
    expect(magic == b"WH", f"bad magic: {magic!r}")
    expect(ver == 1, f"bad version: {ver}")
    return fmt, frame_id, width, height, packet[12:]


def seed_custom_domain(db_path, embedder_id, host, prefix, token=None, mode="path_rewrite", scheme="http", is_default=1):
    con = sqlite3.connect(db_path)
    try:
        con.execute(
            "INSERT OR REPLACE INTO embedder_custom_domains "
            "(embedder_id, mode, scheme, host, prefix, verified, verify_token, encode_targets, is_default, created_at) "
            "VALUES (?, ?, ?, ?, ?, 1, 'tok123', 0, ?, 1)",
            (embedder_id, mode, scheme, host.lower(), prefix, is_default),
        )
        if is_default:
            con.execute(
                "UPDATE embedders SET custom_domain_mode=?, custom_domain_scheme=?, "
                "custom_domain_host=?, custom_domain_prefix=?, custom_domain_encode_targets=0, "
                "custom_domain_verify_token='tok123', custom_domain_verified=1 WHERE id=?",
                (mode, scheme, host.lower(), prefix, embedder_id),
            )
        if token is not None:
            tok_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
            con.execute(
                "UPDATE sessions SET custom_domain_host=? WHERE token_hash=?",
                (host.lower(), tok_hash),
            )
        con.commit()
    finally:
        con.close()


def test_disabled_by_default(binary, tmp_dir):
    db_path = os.path.join(tmp_dir, "disabled.sqlite")
    proc, host, port = start_server(
        binary,
        base_args(db_path, ["--allow", "https://example.com/", "--session", "tok1,u1,e1,1000000"]),
    )
    try:
        st, _, body = http_get(host, port, "/status")
        expect(st == 200, f"/status got {st}")
        status_json = json.loads(body.decode("utf-8"))
        expect(status_json.get("remoteChromium") is False, f"expected remoteChromium=false: {status_json}")

        st, _, body = http_get(host, port, "/r/tok1/capabilities")
        expect(st == 200, f"capabilities got {st}")
        caps = json.loads(body.decode("utf-8"))
        expect(caps.get("enabled") is False, f"expected enabled=false: {caps}")

        ws = RemoteWsClient(host, port, "/r/tok1/ws")
        expect(ws.status == 503, f"expected 503 when disabled, got {ws.status} {ws.body}")
    finally:
        stop_process(proc)


def test_mock_cdp_lifecycle_and_handoff(binary, tmp_dir):
    cdp = MockCdpServer()
    db_path = os.path.join(tmp_dir, "cdp.sqlite")
    proc, host, port = start_server(
        binary,
        base_args(
            db_path,
            [
                "--allow",
                "https://accounts.google.com/",
                "--session",
                "tok1,u1,e1,1000000",
                "--remote-chromium",
                "--remote-chromium-cdp-url",
                f"http://127.0.0.1:{cdp.port}",
                "--remote-chromium-fps",
                "20",
            ],
        ),
    )
    try:
        st, _, body = http_get(host, port, "/status")
        expect(st == 200, f"/status got {st}")
        expect(json.loads(body.decode("utf-8")).get("remoteChromium") is True, "remoteChromium should be true")

        st, _, body = http_get(host, port, "/r/badtok/capabilities")
        expect(st == 401, f"expected 401 for bad token, got {st}")

        st, _, body = http_get(host, port, "/r/tok1/capabilities")
        expect(st == 200, f"capabilities got {st}")
        caps = json.loads(body.decode("utf-8"))
        expect(caps["enabled"] is True, f"caps disabled: {caps}")
        expect(caps["wsPath"] == "/r/tok1/ws", f"bad wsPath: {caps}")
        expect("accounts.google.com" in caps["origins"], f"missing accounts.google.com: {caps}")
        expect("myaccount.google.com" in caps["stayOrigins"], f"missing stayOrigins: {caps}")

        # Missing required subprotocol must return 426.
        bad_ws = RemoteWsClient(host, port, "/r/tok1/ws", subprotocol="wrong-proto")
        expect(bad_ws.status == 426, f"expected 426 for wrong subprotocol, got {bad_ws.status}")

        ws = RemoteWsClient(host, port, "/r/tok1/ws")
        expect(ws.status == 101, f"expected 101, got {ws.status} {ws.body}")
        expect(ws.headers.get("sec-websocket-protocol") == "wormhole-remote-v1", f"headers: {ws.headers}")

        ws.send_json(
            {
                "type": "init",
                "url": "https://accounts.google.com/signin",
                "width": 1024,
                "height": 768,
                "dpr": 1,
                "returnMode": "auto",
                "cookies": [
                    {
                        "name": "app_init",
                        "value": "hydrate_me",
                        "domain": "app.example.com",
                        "path": "/",
                        "secure": True,
                        "httpOnly": True,
                        "sameSite": "Lax",
                        "expires": 1900000000,
                    }
                ],
            }
        )

        got_ready = False
        got_frame = None
        got_nav = False
        for _ in range(10):
            kind, msg = ws.recv_message()
            if kind == "json" and msg.get("type") == "ready":
                got_ready = True
            elif kind == "json" and msg.get("type") == "nav":
                got_nav = True
            elif kind == "binary":
                got_frame = msg
            if got_ready and got_frame is not None and got_nav:
                break

        expect(got_ready, "did not receive ready event")
        expect(got_frame is not None, "did not receive WH\\x01 screencast frame")
        expect(got_nav, "did not receive initial nav event")

        fmt, frame_id, fw, fh, jpeg = parse_remote_frame(got_frame)
        expect(fmt == 1 and fw == 1024 and fh == 768, f"bad frame hdr: {(fmt, fw, fh)}")
        expect(jpeg == FAKE_JPEG, "screencast JPEG payload mismatch")

        set_cookies_cmd = wait_for_cmd(cdp, "Network.setCookies")
        hydrated = set_cookies_cmd["params"]["cookies"]
        expect(len(hydrated) == 1 and hydrated[0]["name"] == "app_init", f"bad hydrated cookies: {hydrated}")

        ws.send_json({"type": "ack", "frameId": frame_id})
        ack_cmd = wait_for_cmd(cdp, "Page.screencastFrameAck")
        expect(ack_cmd["params"]["sessionId"] == 42, f"bad ack: {ack_cmd}")

        ws.send_json({"type": "mouse", "action": "down", "x": 120, "y": 240, "button": "left", "buttons": 1, "clickCount": 1, "modifiers": 0})
        mouse_cmd = wait_for_cmd(cdp, "Input.dispatchMouseEvent")
        expect(mouse_cmd["params"]["type"] == "mousePressed", f"bad mouse cmd: {mouse_cmd}")

        ws.send_json({"type": "key", "action": "down", "key": "Enter", "code": "Enter", "keyCode": 13, "modifiers": 0})
        key_cmd = wait_for_cmd(cdp, "Input.dispatchKeyEvent")
        expect(key_cmd["params"]["windowsVirtualKeyCode"] == 13, f"bad key cmd: {key_cmd}")

        ws.send_json({"type": "text", "text": "alice@example.com"})
        text_cmd = wait_for_cmd(cdp, "Input.insertText")
        expect(text_cmd["params"]["text"] == "alice@example.com", f"bad text cmd: {text_cmd}")

        ws.send_json({"type": "wheel", "x": 100, "y": 150, "deltaX": 0, "deltaY": 120, "modifiers": 0})
        wait_for_cmd_pred(
            cdp,
            lambda c: c.get("method") == "Input.dispatchMouseEvent" and c.get("params", {}).get("type") == "mouseWheel",
            "mouseWheel",
        )

        ws.send_json({"type": "resize", "width": 1280, "height": 800, "dpr": 2})
        wait_for_cmd(cdp, "Page.stopScreencast")
        wait_for_cmd_pred(
            cdp,
            lambda c: c.get("method") == "Emulation.setDeviceMetricsOverride"
            and c.get("params", {}).get("width") == 1280
            and c.get("params", {}).get("height") == 800,
            "resize 1280x800",
        )

        ws.send_json({"type": "reload"})
        wait_for_cmd(cdp, "Page.reload")

        # Navigating to a stay_origin stays in Remote Chromium and emits "nav".
        cdp.emit_navigation("https://myaccount.google.com/profile", title="Google Account")
        nav_stay = None
        for _ in range(5):
            kind, msg = ws.recv_message()
            if kind == "json" and msg.get("type") == "nav":
                nav_stay = msg
                break
        expect(nav_stay is not None and nav_stay["url"] == "https://myaccount.google.com/profile", f"bad stay nav: {nav_stay}")

        # Navigating to a non-Google app URL triggers auto-handoff and strips Google cookies!
        cdp.emit_navigation("https://app.example.com/callback?code=oauth123", title="App Callback")
        handoff = None
        for _ in range(5):
            kind, msg = ws.recv_message()
            if kind == "json" and msg.get("type") == "handoff":
                handoff = msg
                break
        expect(handoff is not None, "did not receive auto-handoff event")
        expect(handoff["url"] == "https://app.example.com/callback?code=oauth123", f"bad handoff url: {handoff}")
        cookie_names = {c["name"] for c in handoff["cookies"]}
        expect(cookie_names == {"app_session", "prefs"}, f"Google cookies leaked or app cookies missing: {cookie_names}")
        ws.close()
    finally:
        stop_process(proc)
        cdp.close()


def test_custom_domain_max_sessions_and_byte_limit(binary, tmp_dir):
    cdp = MockCdpServer()
    db_path = os.path.join(tmp_dir, "limits.sqlite")
    proc, host, port = start_server(
        binary,
        base_args(
            db_path,
            [
                "--allow",
                "https://accounts.google.com/",
                "--session",
                "tok_cap,u_cap,e_cap,1000000",
                "--session",
                "tok_tiny,u_tiny,e_tiny,220",
                "--remote-chromium",
                "--remote-chromium-cdp-url",
                f"http://127.0.0.1:{cdp.port}",
                "--remote-chromium-max-sessions",
                "1",
            ],
        ),
    )
    try:
        custom_host = f"proxy.example.test:{port}"
        seed_custom_domain(db_path, "e_cap", custom_host, "/portal", token="tok_cap")

        # Custom domain allows /portal/remote-client.js and /portal/r/<token>/capabilities.
        st, _, _ = http_get(host, port, "/portal/remote-client.js", headers={"Host": custom_host})
        if (WEB / "remote-client.js").exists():
            expect(st == 200, f"expected 200 for custom domain /portal/remote-client.js, got {st}")
        else:
            expect(st == 404, f"expected 404 (not 403) for custom domain /portal/remote-client.js, got {st}")

        st, _, body = http_get(host, port, "/portal/r/tok_cap/capabilities", headers={"Host": custom_host})
        expect(st == 200, f"expected 200 for custom domain capabilities, got {st}")
        caps = json.loads(body.decode("utf-8"))
        expect(caps["wsPath"] == "/portal/r/tok_cap/ws", f"bad custom domain wsPath: {caps}")

        # Open session 1 on custom domain; second concurrent session must hit max_sessions=1 (503).
        ws1 = RemoteWsClient(host, port, "/portal/r/tok_cap/ws", extra_headers={"Host": custom_host})
        expect(ws1.status == 101, f"ws1 failed: {ws1.status} {ws1.body}")

        ws2 = RemoteWsClient(host, port, "/r/tok_tiny/ws")
        expect(ws2.status == 503, f"expected 503 MAX_SESSIONS, got {ws2.status}")
        ws1.close()
        time.sleep(0.15)

        # Tiny budget session: streaming frame + messages exceeds 450 bytes -> Close 1008 ("byte limit").
        ws_tiny = RemoteWsClient(host, port, "/r/tok_tiny/ws")
        expect(ws_tiny.status == 101, f"ws_tiny failed: {ws_tiny.status} {ws_tiny.body}")
        ws_tiny.send_json({"type": "init", "url": "https://accounts.google.com/signin", "width": 800, "height": 600})
        closed_1008 = False
        for _ in range(10):
            kind, msg = ws_tiny.recv_message()
            if kind == "close":
                expect(msg[0] == 1008, f"expected close code 1008, got {msg}")
                closed_1008 = True
                break
            if kind == "eof":
                break
        expect(closed_1008, "tiny budget session did not close with 1008")
        ws_tiny.close()

        # Re-connecting with exhausted token must return 403.
        ws_after = RemoteWsClient(host, port, "/r/tok_tiny/ws")
        expect(ws_after.status == 403, f"expected 403 after byte exhaustion, got {ws_after.status}")
    finally:
        stop_process(proc)
        cdp.close()


def build_fake_chromium_binary(tmp_dir, cdp_port, probe_file):
    """Creates a fake Chromium executable that records argv, starts nothing extra, and exposes MockCdpServer."""
    if os.name == "nt":
        src = os.path.join(tmp_dir, "fake_chromium.cpp")
        exe = os.path.join(tmp_dir, "fake_chromium.exe")
        cpp = r'''
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <windows.h>

int main(int argc, char** argv) {
  std::string probe;
  for (int i = 1; i < argc; ++i) {
    if (std::strncmp(argv[i], "--probe-out=", 12) == 0) {
      probe = argv[i] + 12;
    }
  }
  if (!probe.empty()) {
    FILE* f = std::fopen(probe.c_str(), "wb");
    if (f) {
      std::fprintf(f, "[");
      for (int i = 1; i < argc; ++i) {
        if (i > 1) std::fprintf(f, ",");
        std::fprintf(f, "\"");
        for (const char* p = argv[i]; *p; ++p) {
          if (*p == '\\' || *p == '"') std::fputc('\\', f);
          std::fputc(*p, f);
        }
        std::fprintf(f, "\"");
      }
      std::fprintf(f, "]\n");
      std::fclose(f);
    }
  }
  std::fprintf(stderr, "DevTools listening on ws://127.0.0.1:%d/devtools/browser/fake\n", ''' + str(cdp_port) + r''');
  std::fflush(stderr);
  for (;;) { Sleep(200); }
  return 0;
}
'''
        with open(src, "w", encoding="utf-8") as f:
            f.write(cpp)
        cxx = shutil.which("g++")
        if not cxx:
            return None
        res = subprocess.run([cxx, "-std=c++20", "-O2", src, "-o", exe], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if res.returncode != 0:
            raise RuntimeError(f"failed to compile fake_chromium.exe: {res.stderr.decode()}")
        return exe
    else:
        script = os.path.join(tmp_dir, "fake_chromium.py")
        with open(script, "w", encoding="utf-8") as f:
            f.write(
                "#!/usr/bin/env python3\n"
                "import json, sys, time\n"
                "for a in sys.argv[1:]:\n"
                "    if a.startswith('--probe-out='):\n"
                "        with open(a.split('=', 1)[1], 'w') as out:\n"
                "            json.dump(sys.argv[1:], out)\n"
                f"sys.stderr.write('DevTools listening on ws://127.0.0.1:{cdp_port}/devtools/browser/fake\\n')\n"
                "sys.stderr.flush()\n"
                "while True:\n"
                "    time.sleep(0.2)\n"
            )
        os.chmod(script, 0o755)
        return script


def test_process_launch_and_egress_proxy(binary, tmp_dir):
    fixture = HttpFixtureServer()
    cdp = MockCdpServer()
    probe_file = os.path.join(tmp_dir, "chromium_argv.json")
    fake_bin = build_fake_chromium_binary(tmp_dir, cdp.port, probe_file)
    if fake_bin is None:
        fixture.close()
        cdp.close()
        return

    db_path = os.path.join(tmp_dir, "egress.sqlite")
    proc, host, port = start_server(
        binary,
        base_args(
            db_path,
            [
                "--allow",
                "http://fixture.local/",
                "--fixture-upstream",
                f"http://127.0.0.1:{fixture.port}",
                "--session",
                "tok_eg,u_eg,e_eg,5000",
                "--remote-chromium",
                "--remote-chromium-bin",
                fake_bin,
                "--remote-chromium-arg",
                f"--probe-out={probe_file}",
            ],
        ),
    )
    try:
        ws = RemoteWsClient(host, port, "/r/tok_eg/ws")
        expect(ws.status == 101, f"ws failed: {ws.status} {ws.body}")
        ws.send_json({"type": "init", "url": "http://fixture.local/page", "width": 800, "height": 600})

        deadline = time.time() + 5.0
        while not os.path.exists(probe_file) and time.time() < deadline:
            time.sleep(0.05)
        expect(os.path.exists(probe_file), "fake Chromium did not run / write probe file")
        with open(probe_file, "r", encoding="utf-8") as f:
            argv = json.load(f)

        expect("--headless=new" in argv, f"missing --headless=new: {argv}")
        expect("--webrtc-ip-handling-policy=disable_non_proxied_udp" in argv, f"missing webrtc flag: {argv}")
        expect("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1" in argv, f"missing resolver flag: {argv}")
        expect("--proxy-bypass-list=" in argv, f"missing proxy-bypass-list: {argv}")

        proxy_arg = next((a for a in argv if a.startswith("--proxy-server=http://127.0.0.1:")), "")
        expect(bool(proxy_arg), f"missing --proxy-server: {argv}")
        proxy_port = int(proxy_arg.rsplit(":", 1)[1])

        udd_arg = next((a for a in argv if a.startswith("--user-data-dir=")), "")
        expect(bool(udd_arg), f"missing --user-data-dir: {argv}")
        user_data_dir = udd_arg.split("=", 1)[1]
        expect(os.path.isdir(user_data_dir), f"user-data-dir does not exist: {user_data_dir}")

        # Drain ready/frame messages from WS.
        for _ in range(3):
            ws.recv_message()

        # 1. SSRF refusal: loopback 127.0.0.1 and metadata 169.254.169.254 and self-origin must return 403.
        for blocked in [f"127.0.0.1:{fixture.port}", "169.254.169.254:80", f"{host}:{port}"]:
            s = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
            s.sendall(f"CONNECT {blocked} HTTP/1.1\r\nHost: {blocked}\r\n\r\n".encode("ascii"))
            resp = s.recv(4096)
            s.close()
            expect(b"403 Forbidden" in resp, f"expected 403 for SSRF target {blocked}, got {resp!r}")

        # 2. Plain HTTP GET and HTTPS CONNECT via --fixture-upstream must succeed and relay through fixture.
        s = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
        s.sendall(b"GET http://fixture.local/page HTTP/1.1\r\nHost: fixture.local\r\n\r\n")
        chunks = []
        while True:
            d = s.recv(4096)
            if not d:
                break
            chunks.append(d)
        s.close()
        http_resp = b"".join(chunks)
        expect(b"200 OK" in http_resp and b"fixture-remote-ok" in http_resp, f"bad proxy HTTP resp: {http_resp!r}")

        sc = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
        sc.sendall(b"CONNECT fixture.local:80 HTTP/1.1\r\nHost: fixture.local:80\r\n\r\n")
        est = b""
        while b"\r\n\r\n" not in est:
            chunk = sc.recv(4096)
            if not chunk:
                break
            est += chunk
        expect(b"200 Connection Established" in est, f"CONNECT failed: {est!r}")
        sc.sendall(b"GET /page HTTP/1.1\r\nHost: fixture.local\r\nConnection: close\r\n\r\n")
        c_chunks = []
        while True:
            d = sc.recv(4096)
            if not d:
                break
            c_chunks.append(d)
        sc.close()
        connect_resp = b"".join(c_chunks)
        expect(b"200 OK" in connect_resp and b"fixture-remote-ok" in connect_resp, f"bad CONNECT relay: {connect_resp!r}")

        # 3. Exhaust remaining session budget via egress proxy -> /r/<token>/ws must close with 1008!
        s = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
        s.sendall(b"GET http://fixture.local/bulk HTTP/1.1\r\nHost: fixture.local\r\n\r\n")
        while s.recv(4096):
            pass
        s.close()

        got_1008 = False
        ws.sock.settimeout(5)
        for _ in range(10):
            kind, msg = ws.recv_message()
            if kind == "close":
                expect(msg[0] == 1008, f"expected 1008 on egress exhaustion, got {msg}")
                got_1008 = True
                break
            if kind == "eof":
                break
        expect(got_1008, "expected /r/<token>/ws Close 1008 after egress proxy budget exhaustion")
        ws.close()

        # 4. Verify temp --user-data-dir is recursively cleaned up after session closes!
        clean_deadline = time.time() + 5.0
        while os.path.exists(user_data_dir) and time.time() < clean_deadline:
            time.sleep(0.05)
        expect(not os.path.exists(user_data_dir), f"temp user-data-dir leaked: {user_data_dir}")
    finally:
        stop_process(proc)
        cdp.close()
        fixture.close()


def test_screencast_pipelining_without_client_ack_and_ua_before_nav(binary, tmp_dir):
    cdp = MockCdpServer(
        user_agent="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/132.0.0.0 Safari/537.36"
    )
    db_path = os.path.join(tmp_dir, "pipeline.sqlite")
    proc, host, port = start_server(
        binary,
        base_args(
            db_path,
            [
                "--allow",
                "https://accounts.google.com/",
                "--session",
                "tok_pipe,u_pipe,e_pipe,1000000",
                "--remote-chromium",
                "--remote-chromium-cdp-url",
                f"http://127.0.0.1:{cdp.port}",
                "--remote-chromium-fps",
                "60",
            ],
        ),
    )
    try:
        ws = RemoteWsClient(host, port, "/r/tok_pipe/ws")
        expect(ws.status == 101, f"ws failed: {ws.status} {ws.body}")
        ws.send_json({"type": "init", "url": "https://accounts.google.com/signin", "width": 1024, "height": 768})

        # Receive initial frame without EVER sending client {"type":"ack"}.
        got_frame_1 = None
        for _ in range(10):
            kind, msg = ws.recv_message()
            if kind == "binary":
                got_frame_1 = msg
                break
        expect(got_frame_1 is not None, "did not receive initial frame")
        _, fid1, _, _, _ = parse_remote_frame(got_frame_1)
        expect(fid1 == 1, f"expected frameId=1, got {fid1}")

        # Verify Emulation.setUserAgentOverride was sent BEFORE Page.navigate.
        with cdp.lock:
            methods = [c.get("method") for c in cdp.commands]
        expect("Browser.getVersion" in methods, f"missing Browser.getVersion: {methods}")
        expect("Emulation.setUserAgentOverride" in methods, f"missing Emulation.setUserAgentOverride: {methods}")
        expect("Page.navigate" in methods, f"missing Page.navigate: {methods}")
        expect(
            methods.index("Browser.getVersion") < methods.index("Emulation.setUserAgentOverride") < methods.index("Page.navigate"),
            f"UA override must precede Page.navigate: {methods}",
        )

        # Page.screencastFrameAck for initial frame (sessionId=42) must arrive WITHOUT client paint ack.
        wait_for_cmd_pred(
            cdp,
            lambda c: c.get("method") == "Page.screencastFrameAck" and c.get("params", {}).get("sessionId") == 42,
            "screencastFrameAck sid=42 without client ack",
        )

        # Emit additional frames while client sends zero acks; server must ack Chrome promptly.
        for sid, tag in [(101, b"F101"), (102, b"F102")]:
            time.sleep(0.03)
            cdp.emit_screencast_frame(image_bytes=FAKE_JPEG + tag, session_id=sid)
            kind, pkt = ws.recv_message()
            while kind != "binary":
                kind, pkt = ws.recv_message()
            _, _, _, _, payload = parse_remote_frame(pkt)
            expect(payload == FAKE_JPEG + tag, f"unexpected payload for sid={sid}")
            wait_for_cmd_pred(
                cdp,
                lambda c, s=sid: c.get("method") == "Page.screencastFrameAck" and c.get("params", {}).get("sessionId") == s,
                f"screencastFrameAck sid={sid} without client ack",
            )
        ws.close()
    finally:
        stop_process(proc)
        cdp.close()


def test_remote_chromium_fps_cap(binary, tmp_dir):
    cdp = MockCdpServer()
    db_path = os.path.join(tmp_dir, "fps_cap.sqlite")
    proc, host, port = start_server(
        binary,
        base_args(
            db_path,
            [
                "--allow",
                "https://accounts.google.com/",
                "--session",
                "tok_fps,u_fps,e_fps,1000000",
                "--remote-chromium",
                "--remote-chromium-cdp-url",
                f"http://127.0.0.1:{cdp.port}",
                "--remote-chromium-fps",
                "5",
            ],
        ),
    )
    try:
        ws = RemoteWsClient(host, port, "/r/tok_fps/ws")
        expect(ws.status == 101, f"ws failed: {ws.status} {ws.body}")
        ws.send_json({"type": "init", "url": "https://accounts.google.com/signin", "width": 800, "height": 600})

        # Drain and ack initial frame (frameId=1), then wait for a clean pacing interval (220ms for 5fps).
        for _ in range(10):
            kind, msg = ws.recv_message()
            if kind == "binary":
                _, fid, _, _, _ = parse_remote_frame(msg)
                ws.send_json({"type": "ack", "frameId": fid})
                break
        time.sleep(0.22)

        # Burst 15 frames rapidly in ~60ms; at 5 FPS (200ms/frame), client must receive <= 3 frames,
        # coalescing superseded frames so the final delivered frame carries the newest payload.
        for i in range(15):
            cdp.emit_screencast_frame(image_bytes=FAKE_JPEG + f"BURST-{i}".encode("ascii"), session_id=200 + i)
            time.sleep(0.004)

        received = []
        ws.sock.settimeout(0.28)
        deadline = time.time() + 0.30
        while time.time() < deadline:
            try:
                kind, msg = ws.recv_message()
            except socket.timeout:
                break
            if kind == "binary":
                _, fid, _, _, payload = parse_remote_frame(msg)
                received.append((fid, payload))
                ws.send_json({"type": "ack", "frameId": fid})
            elif kind in ("close", "eof"):
                break

        expect(1 <= len(received) <= 3, f"expected 1..3 frames at 5 FPS over ~300ms, got {len(received)}")
        expect(received[-1][1] == FAKE_JPEG + b"BURST-14", f"expected coalesced latest frame BURST-14, got {received[-1][1]!r}")
        ws.close()
    finally:
        stop_process(proc)
        cdp.close()


def test_slow_client_backpressure_and_cumulative_ack(binary, tmp_dir):
    cdp = MockCdpServer()
    db_path = os.path.join(tmp_dir, "slow_client.sqlite")
    proc, host, port = start_server(
        binary,
        base_args(
            db_path,
            [
                "--allow",
                "https://accounts.google.com/",
                "--session",
                "tok_slow,u_slow,e_slow,1000000",
                "--remote-chromium",
                "--remote-chromium-cdp-url",
                f"http://127.0.0.1:{cdp.port}",
                "--remote-chromium-fps",
                "60",
            ],
        ),
    )
    try:
        ws = RemoteWsClient(host, port, "/r/tok_slow/ws")
        expect(ws.status == 101, f"ws failed: {ws.status} {ws.body}")
        ws.send_json({"type": "init", "url": "https://accounts.google.com/signin", "width": 800, "height": 600})

        received_frames = []
        ws.sock.settimeout(0.35)
        # Read initial frame (and ready/nav) WITHOUT sending any client ack.
        for _ in range(10):
            kind, msg = ws.recv_message()
            if kind == "binary":
                _, fid, _, _, payload = parse_remote_frame(msg)
                received_frames.append((fid, payload))
                break

        # Emit 20 more frames spaced by 20ms while client NEVER sends {"type":"ack"}.
        for i in range(20):
            cdp.emit_screencast_frame(image_bytes=FAKE_JPEG + f"SLOW-{i}".encode("ascii"), session_id=300 + i)
            time.sleep(0.02)

        while True:
            try:
                kind, msg = ws.recv_message()
            except socket.timeout:
                break
            if kind == "binary":
                _, fid, _, _, payload = parse_remote_frame(msg)
                received_frames.append((fid, payload))
            elif kind in ("close", "eof"):
                break

        # Unacked frames must be bounded (6 max) instead of piling up all 21 frames.
        expect(2 <= len(received_frames) <= 6, f"expected bounded 2..6 unacked frames, got {len(received_frames)}")
        last_unacked_fid = received_frames[-1][0]

        # The final held frame (sessionId=319) must NOT have Page.screencastFrameAck yet while backed up.
        with cdp.lock:
            acked_319 = any(
                c.get("method") == "Page.screencastFrameAck" and c.get("params", {}).get("sessionId") == 319
                for c in cdp.commands
            )
        expect(not acked_319, "server should withhold Page.screencastFrameAck for newest held frame while client is backed up")

        # One cumulative client ack for the latest received frameId must clear all earlier frames and flush SLOW-19.
        ws.send_json({"type": "ack", "frameId": last_unacked_fid})
        ws.sock.settimeout(2.0)
        resumed = []
        while True:
            try:
                kind, msg = ws.recv_message()
            except socket.timeout:
                break
            if kind == "binary":
                _, fid, _, _, payload = parse_remote_frame(msg)
                resumed.append((fid, payload))
                ws.sock.settimeout(0.2)
            elif kind in ("close", "eof"):
                break

        expect(len(resumed) == 1, f"expected exactly 1 coalesced resumed frame after cumulative ack, got {len(resumed)}")
        expect(resumed[0][1] == FAKE_JPEG + b"SLOW-19", f"expected latest coalesced frame SLOW-19, got {resumed[0][1]!r}")
        wait_for_cmd_pred(
            cdp,
            lambda c: c.get("method") == "Page.screencastFrameAck" and c.get("params", {}).get("sessionId") == 319,
            "screencastFrameAck sid=319 after cumulative client ack",
        )
        ws.close()
    finally:
        stop_process(proc)
        cdp.close()


def test_multi_subdomain_remote_chromium(binary, tmp_dir):
    cdp = MockCdpServer()
    db_path = os.path.join(tmp_dir, "multi_sub_remote.sqlite")
    proc, host, port = start_server(
        binary,
        base_args(
            db_path,
            [
                "--allow",
                "https://accounts.google.com/",
                "--session",
                "tok_seed,u_ms,e_ms,1000000",
                "--trust-proxy",
                "127.0.0.0/8",
                "--remote-chromium",
                "--remote-chromium-cdp-url",
                f"http://127.0.0.1:{cdp.port}",
            ],
        ),
    )
    try:
        raw_secret = "whk_remote_multi_domain_secret_0001"
        secret_hash = hashlib.sha256(raw_secret.encode("utf-8")).hexdigest()
        con = sqlite3.connect(db_path)
        try:
            con.execute(
                "UPDATE embedders SET secret_hash=?, secret_prefix='whk_remote_m' WHERE id='e_ms'",
                (secret_hash,),
            )
            con.commit()
        finally:
            con.close()

        # Seed two verified Mode 2 subdomains under the same embedder: browse.a.test (default) and browse.b.test (non-default).
        seed_custom_domain(db_path, "e_ms", "browse.a.test", "", mode="subdomain", scheme="https", is_default=1)
        seed_custom_domain(db_path, "e_ms", "browse.b.test", "", mode="subdomain", scheme="https", is_default=0)

        # Mint a session explicitly bound to the non-default subdomain browse.b.test.
        conn = http.client.HTTPConnection(host, port, timeout=5)
        conn.request(
            "POST",
            "/v1/sessions",
            body=json.dumps({"userId": "u_ms", "host": "browse.b.test"}).encode("utf-8"),
            headers={"Authorization": f"Bearer {raw_secret}", "Content-Type": "application/json"},
        )
        resp = conn.getresponse()
        sess = json.loads(resp.read().decode("utf-8"))
        conn.close()
        expect(resp.status == 201, f"mint session for browse.b.test got {resp.status} {sess}")
        tok_b = sess["token"]
        expect(sess["iframeUrl"] == f"https://browse.b.test/frame/?token={tok_b}", f"bad iframeUrl: {sess}")

        # /r/<tok_b>/capabilities succeeds on browse.b.test (Host and X-Forwarded-Host), fails 403 on browse.a.test and primary!
        st_ok, _, body_ok = http_get(host, port, f"/r/{tok_b}/capabilities", headers={"Host": "browse.b.test"})
        expect(st_ok == 200, f"capabilities on browse.b.test got {st_ok} {body_ok!r}")
        caps = json.loads(body_ok.decode("utf-8"))
        expect(caps["enabled"] is True and caps["wsPath"] == f"/r/{tok_b}/ws", f"bad caps: {caps}")

        st_fwd, _, _ = http_get(
            host, port, f"/r/{tok_b}/capabilities",
            headers={"X-Forwarded-Host": "browse.b.test", "X-Forwarded-Proto": "https"},
        )
        expect(st_fwd == 200, f"capabilities on X-Forwarded-Host browse.b.test got {st_fwd}")

        for wrong_hdrs in (
            {"Host": "browse.a.test"},
            {"X-Forwarded-Host": "browse.a.test", "X-Forwarded-Proto": "https"},
            {},
        ):
            st_bad, _, _ = http_get(host, port, f"/r/{tok_b}/capabilities", headers=wrong_hdrs)
            expect(st_bad == 403, f"capabilities for tok_b on {wrong_hdrs} expected 403, got {st_bad}")
            ws_bad = RemoteWsClient(host, port, f"/r/{tok_b}/ws", extra_headers=wrong_hdrs)
            expect(ws_bad.status == 403, f"/r/<tok_b>/ws on {wrong_hdrs} expected 403, got {ws_bad.status}")

        # Unbound primary session tok_seed must be rejected 403 on browse.b.test via X-Forwarded-Host.
        st_prim_bad, _, _ = http_get(
            host, port, "/r/tok_seed/capabilities",
            headers={"X-Forwarded-Host": "browse.b.test", "X-Forwarded-Proto": "https"},
        )
        expect(st_prim_bad == 403, f"unbound tok_seed capabilities on browse.b.test expected 403, got {st_prim_bad}")

        # Full /r/<tok_b>/ws session succeeds on the non-default subdomain browse.b.test!
        ws = RemoteWsClient(host, port, f"/r/{tok_b}/ws", extra_headers={"Host": "browse.b.test"})
        expect(ws.status == 101, f"/r/<tok_b>/ws on browse.b.test got {ws.status} {ws.body!r}")
        ws.send_json({"type": "init", "url": "https://accounts.google.com/signin", "width": 1024, "height": 768})
        got_ready = False
        got_frame = False
        for _ in range(10):
            kind, msg = ws.recv_message()
            if kind == "json" and msg.get("type") == "ready":
                got_ready = True
            elif kind == "binary":
                got_frame = True
            if got_ready and got_frame:
                break
        expect(got_ready and got_frame, f"remote chromium session on non-default subdomain failed: ready={got_ready} frame={got_frame}")
        ws.close()
    finally:
        stop_process(proc)
        cdp.close()


def main():
    if len(sys.argv) < 2:
        print("usage: remote_chromium_test.py <wormhole-binary>", file=sys.stderr)
        return 2
    binary = sys.argv[1]
    if os.path.exists(binary):
        binary = os.path.abspath(binary)
    with tempfile.TemporaryDirectory() as tmp_dir:
        test_disabled_by_default(binary, tmp_dir)
        test_mock_cdp_lifecycle_and_handoff(binary, tmp_dir)
        test_custom_domain_max_sessions_and_byte_limit(binary, tmp_dir)
        test_multi_subdomain_remote_chromium(binary, tmp_dir)
        test_process_launch_and_egress_proxy(binary, tmp_dir)
        test_screencast_pipelining_without_client_ack_and_ua_before_nav(binary, tmp_dir)
        test_remote_chromium_fps_cap(binary, tmp_dir)
        test_slow_client_backpressure_and_cumulative_ack(binary, tmp_dir)
    print("remote_chromium_test.py: all tests passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
