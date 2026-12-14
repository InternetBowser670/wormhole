"""End-to-end tests for the v2 encrypted byte tunnel (/t/<token>/<host:port>).
Boots the compiled wormhole binary against a real local TLS fixture server."""

import base64
import gzip
import hashlib
import http.client
import json
import os
import socket
import socketserver
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager, suppress
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
WEB = ROOT / "web"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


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
        raise RuntimeError("server did not listen: %r %r" % (line, "".join(errors)))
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


def generate_self_signed_cert(tmp_dir, cn="fixture.local"):
    cert_path = os.path.join(tmp_dir, "fixture.crt")
    key_path = os.path.join(tmp_dir, "fixture.key")
    cmd = [
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-keyout",
        key_path,
        "-out",
        cert_path,
        "-days",
        "1",
        "-subj",
        f"/CN={cn}",
        "-addext",
        f"subjectAltName=DNS:{cn}",
    ]
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"openssl cert generation failed: {res.stderr}")
    return cert_path, key_path


class LocalTlsFixture:
    """Real TLS server speaking HTTP/1.1 over TLS directly to the tunneled client."""

    def __init__(self, cert_path, key_path):
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.stop_event = threading.Event()
        self.lock = threading.Lock()
        self.accepted_count = 0
        self.seen_sni = []
        self.seen_requests = []
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop_event.is_set():
            try:
                raw, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self.lock:
                self.accepted_count += 1
            threading.Thread(target=self._handle_conn, args=(raw,), daemon=True).start()

    def _handle_conn(self, raw):
        sni_seen = []

        def on_sni(_ssl_sock, server_name, _ctx):
            sni_seen.append(server_name)

        self.ctx.sni_callback = on_sni
        try:
            raw.settimeout(5.0)
            with self.ctx.wrap_socket(raw, server_side=True) as tls:
                with self.lock:
                    if sni_seen:
                        self.seen_sni.append(sni_seen[-1])
                data = b""
                while b"\r\n\r\n" not in data and len(data) < 65536:
                    chunk = tls.recv(4096)
                    if not chunk:
                        return
                    data += chunk
                first_line = data.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
                with self.lock:
                    self.seen_requests.append(first_line)
                if "GET /bulk " in first_line:
                    body = b"B" * 6000
                elif "GET /hold " in first_line:
                    body = b"hold-ok"
                    time.sleep(0.5)
                else:
                    body = b"tls-e2e-secret:wormhole-never-saw-this"
                resp = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: text/plain\r\n"
                    b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\n"
                    b"Connection: close\r\n\r\n" + body
                )
                tls.sendall(resp)
        except OSError:
            pass
        finally:
            try:
                raw.close()
            except OSError:
                pass

    def reset_counts(self):
        with self.lock:
            self.accepted_count = 0
            self.seen_sni.clear()
            self.seen_requests.clear()

    def close(self):
        self.stop_event.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=2)


class RawWsClient:
    """Minimal RFC 6455 WebSocket binary client for driving the v2 tunnel."""

    def __init__(self, host, port, path, extra_headers=None, subprotocol="wormhole-tunnel-v2"):
        self.sock = socket.create_connection((host, port), timeout=5)
        self.sock.settimeout(5)
        self.buf = b""
        self.status = 0
        self.headers = {}
        self.body = b""
        self.bytes_sent = 0
        self.bytes_received = 0
        self.closed = False
        self.close_code = None
        self.close_reason = ""

        key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected_accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode("ascii")).digest()).decode("ascii")
        req_lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {host}:{port}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {key}",
            "Sec-WebSocket-Version: 13",
        ]
        if subprotocol:
            req_lines.append(f"Sec-WebSocket-Protocol: {subprotocol}")
        for k, v in (extra_headers or {}).items():
            req_lines.append(f"{k}: {v}")
        req_wire = ("\r\n".join(req_lines) + "\r\n\r\n").encode("ascii")
        self.sock.sendall(req_wire)

        while b"\r\n\r\n" not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                break
            self.buf += chunk
        if b"\r\n\r\n" not in self.buf:
            raise RuntimeError("incomplete HTTP handshake response")
        head, rest = self.buf.split(b"\r\n\r\n", 1)
        self.buf = rest
        lines = head.decode("ascii", errors="replace").split("\r\n")
        self.status = int(lines[0].split(" ", 2)[1])
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                self.headers[k.strip().lower()] = v.strip()

        if self.status == 101:
            expect(
                self.headers.get("sec-websocket-accept") == expected_accept,
                f"bad Sec-WebSocket-Accept: {self.headers}",
            )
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

    def send_binary(self, payload):
        self.send_frame(0x2, payload)
        self.bytes_sent += len(payload)

    def send_close(self, code=1000, reason=""):
        body = struct.pack("!H", code) + reason.encode("utf-8")
        try:
            self.send_frame(0x8, body)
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

    def recv_binary(self):
        while True:
            head = self._read_exact(2)
            if head is None:
                self.closed = True
                return None
            opcode = head[0] & 0x0F
            masked = (head[1] & 0x80) != 0
            length = head[1] & 0x7F
            if length == 126:
                ext = self._read_exact(2)
                if ext is None:
                    self.closed = True
                    return None
                length = struct.unpack("!H", ext)[0]
            elif length == 127:
                ext = self._read_exact(8)
                if ext is None:
                    self.closed = True
                    return None
                length = struct.unpack("!Q", ext)[0]
            mask = self._read_exact(4) if masked else None
            payload = self._read_exact(length) if length > 0 else b""
            if payload is None:
                self.closed = True
                return None
            if mask:
                payload = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
            if opcode == 0x2 or opcode == 0x0:
                self.bytes_received += len(payload)
                return payload
            if opcode == 0x9:
                self.send_frame(0xA, payload)
                continue
            if opcode == 0xA:
                continue
            if opcode == 0x8:
                self.closed = True
                if len(payload) >= 2:
                    self.close_code = struct.unpack("!H", payload[:2])[0]
                    self.close_reason = payload[2:].decode("utf-8", errors="replace")
                return None

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass
        self.closed = True


def tls_http_over_tunnel(ws, ca_cert_path, server_hostname, request_path="/secret"):
    """Runs a real client TLS handshake + HTTP/1.1 request over the WebSocket byte tunnel."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile=ca_cert_path)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED

    in_bio = ssl.MemoryBIO()
    out_bio = ssl.MemoryBIO()
    ssl_obj = ctx.wrap_bio(in_bio, out_bio, server_hostname=server_hostname)

    def flush_out():
        data = out_bio.read()
        if data:
            ws.send_binary(data)

    # 1. Perform full TLS 1.2/1.3 handshake over the Wormhole byte tunnel.
    while True:
        try:
            ssl_obj.do_handshake()
            flush_out()
            break
        except ssl.SSLWantReadError:
            flush_out()
            chunk = ws.recv_binary()
            if chunk is None:
                raise EOFError(f"tunnel closed during TLS handshake (code={ws.close_code}, reason={ws.close_reason!r})")
            in_bio.write(chunk)
        except ssl.SSLWantWriteError:
            flush_out()

    # 2. Send encrypted HTTP/1.1 request inside the end-to-end TLS session.
    http_req = (
        f"GET {request_path} HTTP/1.1\r\n"
        f"Host: {server_hostname}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii")
    ssl_obj.write(http_req)
    flush_out()

    # 3. Read decrypted response until EOF or tunnel close.
    plaintext = bytearray()
    while True:
        try:
            data = ssl_obj.read(4096)
            if not data:
                break
            plaintext.extend(data)
        except ssl.SSLWantReadError:
            flush_out()
            chunk = ws.recv_binary()
            if chunk is None:
                break
            in_bio.write(chunk)
        except ssl.SSLEOFError:
            break
    return bytes(plaintext)


def read_ledger(db_path, user_id, embedder_id):
    conn = sqlite3.connect(db_path, timeout=5)
    try:
        u = conn.execute("SELECT remaining, consumed FROM users WHERE id = ?", (user_id,)).fetchone()
        e = conn.execute("SELECT balance, unlimited, admin FROM embedders WHERE id = ?", (embedder_id,)).fetchone()
        return u, e
    finally:
        conn.close()


def wait_for_ledger_consumed(db_path, user_id, embedder_id, expected_consumed, timeout=3.0):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        u, e = read_ledger(db_path, user_id, embedder_id)
        last = (u, e)
        if u and u[1] == expected_consumed:
            return u, e
        time.sleep(0.05)
    return last


def b64url(text):
    return base64.urlsafe_b64encode(text.encode("utf-8")).decode("ascii").rstrip("=")


def test_e2e_tls_and_metering(binary):
    with tempfile.TemporaryDirectory() as tmp:
        cert_path, key_path = generate_self_signed_cert(tmp, "fixture.local")
        fixture = LocalTlsFixture(cert_path, key_path)
        db_path = os.path.join(tmp, "wormhole.sqlite")
        initial_budget = 200000
        proc, host, port = start_server(
            binary,
            base_args(
                db_path,
                [
                    "--allow",
                    "https://fixture.local/page",
                    "--session",
                    f"v2tok,u1,emb1,{initial_budget}",
                    "--fixture-upstream",
                    f"http://127.0.0.1:{fixture.port}",
                ],
            ),
        )
        try:
            # 1. Cleartext /t/<token>/fixture.local:443 end-to-end TLS exchange.
            ws = RawWsClient(host, port, "/t/v2tok/fixture.local:443")
            expect(ws.status == 101, f"expected 101, got {ws.status} {ws.body!r}")
            expect(ws.headers.get("sec-websocket-protocol") == "wormhole-tunnel-v2", f"subprotocol: {ws.headers}")
            plaintext = tls_http_over_tunnel(ws, cert_path, "fixture.local", "/secret")
            ws.send_close(1000, "done")
            ws.close()

            expect(b"tls-e2e-secret:wormhole-never-saw-this" in plaintext, f"bad TLS payload: {plaintext!r}")
            expect(ws.bytes_sent > 0 and ws.bytes_received > 0, "expected ciphertext bytes in both directions")
            total_1 = ws.bytes_sent + ws.bytes_received

            u, e = wait_for_ledger_consumed(db_path, "u1", "emb1", total_1)
            expect(u == (initial_budget - total_1, total_1), f"user ledger mismatch after run 1: {u}, want consumed={total_1}")
            expect(e[0] == initial_budget - total_1, f"embedder balance mismatch after run 1: {e}")

            with fixture.lock:
                expect("fixture.local" in fixture.seen_sni, f"TLS fixture did not see client SNI: {fixture.seen_sni}")

            # 2. Base64url encoded /t/<token>/e/<b64url> end-to-end TLS exchange.
            ws2 = RawWsClient(host, port, "/t/v2tok/e/" + b64url("fixture.local:443"))
            expect(ws2.status == 101, f"encoded tunnel expected 101, got {ws2.status} {ws2.body!r}")
            plaintext2 = tls_http_over_tunnel(ws2, cert_path, "fixture.local", "/secret2")
            ws2.send_close(1000, "done")
            ws2.close()

            expect(b"tls-e2e-secret:wormhole-never-saw-this" in plaintext2, f"encoded TLS payload mismatch: {plaintext2!r}")
            total_2 = total_1 + ws2.bytes_sent + ws2.bytes_received
            u2, e2 = wait_for_ledger_consumed(db_path, "u1", "emb1", total_2)
            expect(u2 == (initial_budget - total_2, total_2), f"user ledger mismatch after run 2: {u2}, want={total_2}")
            expect(e2[0] == initial_budget - total_2, f"embedder balance mismatch after run 2: {e2}")
        finally:
            stop_process(proc)
            fixture.close()
    print("tunnel_e2e_tls_and_metering ok")


def test_budget_exhaustion_and_zero_balance_403(binary):
    with tempfile.TemporaryDirectory() as tmp:
        cert_path, key_path = generate_self_signed_cert(tmp, "fixture.local")
        fixture = LocalTlsFixture(cert_path, key_path)
        db_path = os.path.join(tmp, "wormhole.sqlite")
        tight_budget = 2500
        proc, host, port = start_server(
            binary,
            base_args(
                db_path,
                [
                    "--allow",
                    "https://fixture.local/page",
                    "--session",
                    f"tight,u_tight,e_tight,{tight_budget}",
                    "--session",
                    "zero_u,u_zero,e_funded,0,50000",
                    "--session",
                    "zero_e,u_funded,e_zero,50000,0",
                    "--fixture-upstream",
                    f"http://127.0.0.1:{fixture.port}",
                ],
            ),
        )
        try:
            # 1. Pre-connect 403 when user balance == 0 or embedder balance == 0 (never dials fixture).
            fixture.reset_counts()
            ws_zu = RawWsClient(host, port, "/t/zero_u/fixture.local:443")
            expect(ws_zu.status == 403 and b"BYTE_LIMIT" in ws_zu.body, f"zero user got {ws_zu.status} {ws_zu.body!r}")
            ws_ze = RawWsClient(host, port, "/t/zero_e/fixture.local:443")
            expect(ws_ze.status == 403 and b"BYTE_LIMIT" in ws_ze.body, f"zero embedder got {ws_ze.status} {ws_ze.body!r}")
            with fixture.lock:
                expect(fixture.accepted_count == 0, f"zero-balance tunnel dialed fixture {fixture.accepted_count} times")

            # 2. Mid-stream budget exhaustion: TLS handshake + /bulk (6000 B) exceeds 2500 B budget -> WS 1008.
            ws = RawWsClient(host, port, "/t/tight/fixture.local:443")
            expect(ws.status == 101, f"tight budget expected 101, got {ws.status}")
            try:
                tls_http_over_tunnel(ws, cert_path, "fixture.local", "/bulk")
            except EOFError:
                pass
            # Drain until Close frame arrives if not already received.
            while not ws.closed:
                if ws.recv_binary() is None:
                    break
            ws.close()
            expect(ws.close_code == 1008, f"expected WS 1008 on budget exhaustion, got {ws.close_code} ({ws.close_reason!r})")
            u, e = wait_for_ledger_consumed(db_path, "u_tight", "e_tight", tight_budget)
            expect(u == (0, tight_budget), f"expected exact exhaustion (0, {tight_budget}), got {u}")
            expect(e[0] == 0, f"expected embedder balance floored at 0, got {e}")

            # 3. Follow-up tunnel on depleted token is blocked with HTTP 403 before dialing fixture.
            fixture.reset_counts()
            ws_after = RawWsClient(host, port, "/t/tight/fixture.local:443")
            expect(ws_after.status == 403 and b"BYTE_LIMIT" in ws_after.body, f"post-exhaustion got {ws_after.status}")
            with fixture.lock:
                expect(fixture.accepted_count == 0, "depleted token dialed fixture")

            # 4. Unlimited embedder skips embedder balance check, still enforces user balance > 0.
            conn = sqlite3.connect(db_path, timeout=5)
            try:
                conn.execute("UPDATE embedders SET unlimited = 1 WHERE id IN ('e_zero', 'e_funded')")
                conn.commit()
            finally:
                conn.close()

            ws_unlim_ok = RawWsClient(host, port, "/t/zero_e/fixture.local:443")
            expect(ws_unlim_ok.status == 101, f"unlimited embedder should pass, got {ws_unlim_ok.status}")
            ws_unlim_ok.send_close(1000)
            ws_unlim_ok.close()

            ws_unlim_user0 = RawWsClient(host, port, "/t/zero_u/fixture.local:443")
            expect(ws_unlim_user0.status == 403 and b"BYTE_LIMIT" in ws_unlim_user0.body,
                   f"unlimited embedder must still block user=0, got {ws_unlim_user0.status}")

            # 5. Saved admin (row in admins table) bypasses both balances while still recording usage.
            conn = sqlite3.connect(db_path, timeout=5)
            try:
                conn.execute("INSERT OR IGNORE INTO admins (entry) VALUES ('e_funded')")
                conn.execute("UPDATE embedders SET admin = 1 WHERE id = 'e_funded'")
                conn.commit()
            finally:
                conn.close()
            ws_admin = RawWsClient(host, port, "/t/zero_u/fixture.local:443")
            expect(ws_admin.status == 101, f"admin should bypass zero balance, got {ws_admin.status}")
            pt = tls_http_over_tunnel(ws_admin, cert_path, "fixture.local", "/secret")
            ws_admin.send_close(1000)
            ws_admin.close()
            expect(b"tls-e2e-secret" in pt, "admin tunnel failed")
            u_adm, _ = wait_for_ledger_consumed(db_path, "u_zero", "e_funded", ws_admin.bytes_sent + ws_admin.bytes_received)
            expect(u_adm[1] == ws_admin.bytes_sent + ws_admin.bytes_received, f"admin usage not recorded: {u_adm}")
        finally:
            stop_process(proc)
            fixture.close()
    print("tunnel_budget_and_403 ok")


def test_ssrf_inflight_and_v1_coexistence(binary):
    with tempfile.TemporaryDirectory() as tmp:
        cert_path, key_path = generate_self_signed_cert(tmp, "fixture.local")
        fixture = LocalTlsFixture(cert_path, key_path)
        db_path = os.path.join(tmp, "wormhole.sqlite")
        proc, host, port = start_server(
            binary,
            base_args(
                db_path,
                [
                    "--demo",
                    "--allow",
                    "https://fixture.local/page",
                    "--session",
                    "cap1,u_cap,e_cap,100000",
                    "--inflight",
                    "1",
                    "--fixture-upstream",
                    f"http://127.0.0.1:{fixture.port}",
                ],
            ),
        )
        try:
            # 1. SSRF guard refuses private, loopback, link-local, and base64url-encoded loopback targets.
            fixture.reset_counts()
            for bad_path in [
                f"/t/cap1/127.0.0.1:{fixture.port}",
                "/t/cap1/10.0.0.1:443",
                "/t/cap1/169.254.169.254:80",
                "/t/cap1/[::1]:443",
                "/t/cap1/e/" + b64url(f"127.0.0.1:{fixture.port}"),
            ]:
                ws_bad = RawWsClient(host, port, bad_path)
                expect(
                    ws_bad.status == 403 and b"ADDRESS_REFUSED" in ws_bad.body,
                    f"SSRF {bad_path} expected 403 ADDRESS_REFUSED, got {ws_bad.status} {ws_bad.body!r}",
                )
            with fixture.lock:
                expect(fixture.accepted_count == 0, f"SSRF dialed fixture {fixture.accepted_count} times")

            # 2. Missing WebSocket upgrade header -> 426 Upgrade Required; invalid session -> 401.
            c = http.client.HTTPConnection(host, port, timeout=5)
            c.request("GET", "/t/cap1/fixture.local:443")
            r = c.getresponse()
            r.read()
            expect(r.status == 426, f"missing upgrade expected 426, got {r.status}")
            c.close()

            ws_unauth = RawWsClient(host, port, "/t/nonexistent_tok/fixture.local:443")
            expect(ws_unauth.status == 401 and b"SESSION_INVALID" in ws_unauth.body,
                   f"unknown token got {ws_unauth.status}")

            # 3. Per-session in-flight stream cap (--inflight 1): 2nd concurrent tunnel -> 503 BUSY.
            ws_first = RawWsClient(host, port, "/t/cap1/fixture.local:443")
            expect(ws_first.status == 101, f"first tunnel got {ws_first.status}")
            try:
                ws_second = RawWsClient(host, port, "/t/cap1/fixture.local:443")
                expect(ws_second.status == 503 and b"BUSY" in ws_second.body,
                       f"2nd concurrent tunnel expected 503 BUSY, got {ws_second.status} {ws_second.body!r}")
            finally:
                ws_first.send_close(1000)
                ws_first.close()

            # Wait briefly for slot release, then verify a new tunnel succeeds.
            released = False
            for _ in range(30):
                ws_next = RawWsClient(host, port, "/t/cap1/fixture.local:443")
                if ws_next.status == 101:
                    released = True
                    ws_next.send_close(1000)
                    ws_next.close()
                    break
                time.sleep(0.05)
            expect(released, "in-flight slot was not released after tunnel close")
        finally:
            stop_process(proc)
            fixture.close()
    print("tunnel_ssrf_and_inflight ok")


def test_v1_coexistence_and_sessions_api(binary):
    with tempfile.TemporaryDirectory() as tmp:
        db_path = os.path.join(tmp, "wormhole.sqlite")
        proc, host, port = start_server(
            binary,
            base_args(
                db_path,
                [
                    "--demo",
                    "--session",
                    "v2sess,u_v2,e_v2,100000",
                ],
            ),
        )
        try:
            # 1. Built-in v1 demo fixture works normally alongside v2 routes.
            c = http.client.HTTPConnection(host, port, timeout=5)
            c.request("GET", "/p/demo/https://fixture.local/page")
            r = c.getresponse()
            body = r.read()
            c.close()
            expect(r.status == 200 and b"fixture-ok" in body, f"v1 demo broken alongside v2: {r.status}")

            # 2. Restricted demo token is blocked from tunneling to non-allowlisted public IP.
            ws_disallowed = RawWsClient(host, port, "/t/demo/1.1.1.1:443")
            expect(ws_disallowed.status == 403 and b"NOT_ALLOWED" in ws_disallowed.body,
                   f"restricted demo tunnel got {ws_disallowed.status} {ws_disallowed.body!r}")

            # 3. POST /v1/sessions emits both iframeUrl (v1/frame) and tunnelUrl (v2 byte tunnel).
            raw_secret = "whk_tunnel_test_secret_1234567890"
            secret_hash = hashlib.sha256(raw_secret.encode("utf-8")).hexdigest()
            conn = sqlite3.connect(db_path, timeout=5)
            try:
                conn.execute("UPDATE embedders SET secret_hash = ?, secret_prefix = 'whk_tunnel_t' WHERE id = 'e_v2'",
                             (secret_hash,))
                conn.commit()
            finally:
                conn.close()
            c = http.client.HTTPConnection(host, port, timeout=5)
            c.request("POST", "/v1/sessions", body=json.dumps({"userId": "u_v2"}),
                      headers={"Authorization": f"Bearer {raw_secret}", "Content-Type": "application/json"})
            r = c.getresponse()
            sess_json = json.loads(r.read().decode("utf-8"))
            c.close()
            expect(r.status == 201, f"/v1/sessions got {r.status} {sess_json}")
            expect("iframeUrl" in sess_json and "/frame/?token=" in sess_json["iframeUrl"],
                   f"missing iframeUrl: {sess_json}")
            expect("tunnelUrl" in sess_json and sess_json["tunnelUrl"] == f"ws://{host}:{port}/t/{sess_json['token']}",
                   f"unexpected tunnelUrl: {sess_json}")
        finally:
            stop_process(proc)
    print("tunnel_v1_coexistence_and_sessions ok")


def test_egress_ip_dial(binary):
    with tempfile.TemporaryDirectory() as tmp:
        cert_path, key_path = generate_self_signed_cert(tmp, "fixture.local")
        fixture = LocalTlsFixture(cert_path, key_path)
        db_path = os.path.join(tmp, "wormhole.sqlite")
        proc, host, port = start_server(
            binary,
            base_args(
                db_path,
                [
                    "--allow",
                    "https://fixture.local/page",
                    "--session",
                    "egtok,u_eg,e_eg,100000",
                    "--fixture-upstream",
                    f"http://127.0.0.1:{fixture.port}",
                    "--egress-ip",
                    "127.0.0.1",
                    "--egress-policy",
                    "sticky",
                ],
            ),
        )
        try:
            ws = RawWsClient(host, port, "/t/egtok/fixture.local:443")
            expect(ws.status == 101, f"egress tunnel got {ws.status} {ws.body!r}")
            pt = tls_http_over_tunnel(ws, cert_path, "fixture.local", "/secret")
            ws.send_close(1000)
            ws.close()
            expect(b"tls-e2e-secret:wormhole-never-saw-this" in pt, f"egress TLS failed: {pt!r}")
        finally:
            stop_process(proc)
            fixture.close()
    print("tunnel_egress_dial ok")


def encode_mux(type_byte, stream_id, payload=b""):
    return bytes([type_byte]) + struct.pack("!I", stream_id) + payload


def encode_open(stream_id, host, port_num):
    raw = host.encode("utf-8")
    return encode_mux(1, stream_id, struct.pack("!HH", port_num, len(raw)) + raw)


@contextmanager
def mux_peer(binary, handshake, inflight=16):
    """Loopback CONNECT peer with a controllable handshake and echo stream."""
    class Peer(socketserver.StreamRequestHandler):
        def handle(self):
            self.connection.settimeout(5)
            line = self.rfile.readline()
            expect(line.startswith(b"CONNECT "), line)
            while self.rfile.readline() not in (b"\r\n", b""):
                pass
            handshake()
            with suppress(ConnectionError):  # Reset and shutdown close the peer socket.
                self.wfile.write(b"HTTP/1.1 200 OK\r\n\r\n")
                while chunk := self.connection.recv(4096):
                    self.wfile.write(chunk)

    class Server(socketserver.ThreadingTCPServer):
        request_queue_size = 128
        daemon_threads = True

    with Server(("127.0.0.1", 0), Peer) as peer, tempfile.TemporaryDirectory() as tmp:
        threading.Thread(target=peer.serve_forever, daemon=True).start()
        try:
            args = base_args(os.path.join(tmp, "db"), [
                "--allow", "https://fixture.local/page",
                "--session", "mux,u,e,1000000",
                "--fixture-upstream", "http://127.0.0.1:9999",
                "--egress-peer", f"http://127.0.0.1:{peer.server_address[1]}",
                "--inflight", str(inflight),
            ])
            proc, host, port = start_server(binary, args)
            try:
                yield host, port
            finally:
                stop_process(proc)
        finally:
            peer.shutdown()


def test_mux_parallel_open(binary):
    entered = threading.Event()
    release = threading.Event()

    def handshake():
        if not entered.is_set():
            entered.set()
            release.wait(5)

    with mux_peer(binary, handshake, inflight=2) as endpoint:
        ws = RawWsClient(*endpoint, "/t/mux/mux", subprotocol="wormhole-tunnel-mux-v1")
        try:
            ws.sock.settimeout(2)
            ws.send_binary(encode_open(1, "fixture.local", 443))
            expect(entered.wait(2), "first handshake never reached peer")
            ws.send_binary(encode_open(2, "fixture.local", 443))
            ws.send_binary(encode_mux(4, 2, b"ping"))
            expect(ws.recv_binary() == encode_mux(2, 2), "second open blocked")
            expect(ws.recv_binary() == encode_mux(5, 2, struct.pack("!I", 4)), "missing credit")
            expect(ws.recv_binary() == encode_mux(4, 2, b"ping"), "echo blocked")
            ws.send_binary(encode_mux(7, 1))
            ws.send_binary(encode_open(3, "fixture.local", 443))
            error = ws.recv_binary()
            expect(error.startswith(encode_mux(3, 3, struct.pack("!H", 503))), error)
            release.set()
            # Wait for the cancelled dial to release its slot. A late OpenOk
            # for stream 1 would arrive before the replacement can succeed.
            deadline = time.monotonic() + 2
            while True:
                ws.send_binary(encode_open(4, "fixture.local", 443))
                reply = ws.recv_binary()
                if reply == encode_mux(2, 4):
                    break
                expect(reply.startswith(encode_mux(3, 4, struct.pack("!H", 503))), reply)
                expect(time.monotonic() < deadline, "cancelled dial retained its slot")
                time.sleep(0.01)
            ws.send_binary(encode_mux(4, 2, b"ok"))
            expect(ws.recv_binary() == encode_mux(5, 2, struct.pack("!I", 2)), "missing credit")
            expect(ws.recv_binary() == encode_mux(4, 2, b"ok"), "stream lost after reset")
        finally:
            release.set()
            ws.send_close()
            ws.close()
    print("tunnel_mux_parallel_open ok")


def test_mux_and_engine_cache(binary):
    with tempfile.TemporaryDirectory() as tmp:
        cert_path, key_path = generate_self_signed_cert(tmp, "fixture.local")
        fixture = LocalTlsFixture(cert_path, key_path)
        db_path = os.path.join(tmp, "wormhole.sqlite")
        proc, host, port = start_server(
            binary,
            base_args(
                db_path,
                [
                    "--allow",
                    "https://fixture.local/page",
                    "--session",
                    "muxtok,u_mux,e_mux,200000",
                    "--session",
                    "muxzero,u_zero,e_zero,0",
                    "--fixture-upstream",
                    f"http://127.0.0.1:{fixture.port}",
                ],
            ),
        )
        try:
            c = http.client.HTTPConnection(host, port, timeout=5)
            c.request("GET", "/rewriter-wasm.wasm")
            wasm = c.getresponse()
            wasm_body = wasm.read()
            etag = wasm.getheader("ETag")
            cache_control = wasm.getheader("Cache-Control")
            c.close()
            expect(wasm.status == 200 and len(wasm_body) > 1000, f"wasm status {wasm.status}")
            expect(cache_control == "no-cache", f"wasm cache control {cache_control}")
            expect(etag and etag.startswith('"') and len(etag) > 8, f"wasm etag {etag}")
            c = http.client.HTTPConnection(host, port, timeout=5)
            c.request("GET", "/rewriter-wasm.wasm", headers={"If-None-Match": etag})
            again = c.getresponse()
            again.read()
            c.close()
            expect(again.status == 304, f"expected 304, got {again.status}")

            # Cached engine files negotiate a representation and retain distinct validators.
            c = http.client.HTTPConnection(host, port, timeout=5)
            c.request("GET", "/rewriter-wasm.wasm", headers={"Accept-Encoding": "br, gzip;q=0.8"})
            compressed = c.getresponse()
            compressed_body = compressed.read()
            gzip_etag = compressed.getheader("ETag")
            expect(compressed.status == 200 and compressed.getheader("Content-Encoding") == "gzip", "missing gzip")
            expect(compressed.getheader("Vary") == "Accept-Encoding", "gzip must vary by encoding")
            expect(gzip_etag and gzip_etag != etag, "identity and gzip must have different ETags")
            expect(len(compressed_body) < len(wasm_body) and gzip.decompress(compressed_body) == wasm_body,
                   "gzip did not round-trip the WASM file")
            c.request("GET", "/rewriter-wasm.wasm", headers={"Accept-Encoding": "gzip;q=0, *;q=1",
                                                             "If-None-Match": gzip_etag})
            identity = c.getresponse()
            expect(identity.status == 200 and not identity.getheader("Content-Encoding") and identity.read() == wasm_body,
                   "explicit gzip rejection must override wildcard and gzip validator")
            c.request("GET", "/rewriter-wasm.wasm", headers={"Accept-Encoding": "gzip", "If-None-Match": gzip_etag})
            cached_gzip = c.getresponse()
            expect(cached_gzip.status == 304 and cached_gzip.read() == b"", "gzip validator should revalidate")
            c.request("HEAD", "/rewriter-wasm.wasm", headers={"Accept-Encoding": "gzip"})
            head = c.getresponse()
            expect(head.getheader("Content-Length") == str(len(compressed_body)) and head.read() == b"",
                   "gzip HEAD must report compressed length")
            c.close()

            c = http.client.HTTPConnection(host, port, timeout=5)
            c.request("GET", "/status")
            status = c.getresponse()
            status_body = status.read().decode("utf-8", errors="replace")
            c.close()
            expect(status.status == 200, f"/status {status.status} {status_body!r}")
            version = json.loads(status_body).get("version")
            expect(isinstance(version, str) and version, f"/status version {status_body!r}")

            c = http.client.HTTPConnection(host, port, timeout=5)
            c.request("GET", "/frame/sw.js")
            sw = c.getresponse()
            sw_body = sw.read().decode("utf-8", errors="replace")
            c.close()
            expect("{{WORMHOLE_VERSION}}" not in sw_body, "service worker still has the version placeholder")
            expect(
                f'ENGINE_CACHE_VERSION = "{version}"' in sw_body,
                f"service worker cache is not version {version}",
            )

            denied = RawWsClient(host, port, "/t/muxzero/mux", subprotocol="wormhole-tunnel-mux-v1")
            expect(denied.status == 403, f"empty balance mux upgrade got {denied.status} {denied.body!r}")

            ws = RawWsClient(host, port, "/t/muxtok/mux", subprotocol="wormhole-tunnel-mux-v1")
            expect(ws.status == 101, f"mux upgrade got {ws.status} {ws.body!r}")
            expect(ws.headers.get("sec-websocket-protocol") == "wormhole-tunnel-mux-v1", ws.headers)
            ws.send_binary(encode_open(1, "fixture.local", 443))
            ws.send_binary(encode_open(2, "10.0.0.1", 443))
            ws.send_binary(encode_open(3, "fixture.local", 443))
            seen = {}
            deadline = time.time() + 5
            while len(seen) < 3 and time.time() < deadline:
                frame = ws.recv_binary()
                expect(frame is not None and len(frame) >= 5, "mux reply missing")
                stream_id = struct.unpack("!I", frame[1:5])[0]
                seen[stream_id] = frame
            expect(seen[1][0] == 2, f"stream 1 open-ok missing: {seen.get(1)!r}")
            expect(seen[2][0] == 3, f"stream 2 should be open-err: {seen.get(2)!r}")
            err_status = struct.unpack("!H", seen[2][5:7])[0]
            expect(err_status == 403, f"refused stream status {err_status}")
            expect(seen[3][0] == 2, f"stream 3 should still open after the refusal: {seen.get(3)!r}")
            deadline = time.time() + 1
            while time.time() < deadline:
                with fixture.lock:
                    if fixture.accepted_count >= 2:
                        break
                time.sleep(0.02)
            with fixture.lock:
                expect(fixture.accepted_count == 2, f"expected two dials, got {fixture.accepted_count}")
            ws.send_close(1000, "done")
            ws.close()
        finally:
            stop_process(proc)
            fixture.close()
    print("tunnel_mux_and_engine_cache ok")


def main():
    if len(sys.argv) != 2:
        print("usage: tunnel_test.py <wormhole-binary>", file=sys.stderr)
        sys.exit(2)
    binary = str(Path(sys.argv[1]).resolve())
    test_e2e_tls_and_metering(binary)
    test_budget_exhaustion_and_zero_balance_403(binary)
    test_ssrf_inflight_and_v1_coexistence(binary)
    test_v1_coexistence_and_sessions_api(binary)
    test_egress_ip_dial(binary)
    test_mux_and_engine_cache(binary)
    test_mux_parallel_open(binary)
    print("tunnel_test.py: PASS")


if __name__ == "__main__":
    main()
