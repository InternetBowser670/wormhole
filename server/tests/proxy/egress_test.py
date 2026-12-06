"""Integration tests for Milestone 3: egress IP rotation against the compiled wormhole binary."""

import base64
import gzip
import http.client
import json
import os
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
WEB = ROOT / "web"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def expect(condition, message):
    if not condition:
        raise AssertionError(message)


def fetch(url):
    try:
        with OPENER.open(url, timeout=8) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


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
    if len(parts) != 3:
        stop_process(proc)
        raise RuntimeError("bad listen line: %r" % line)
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


class EgressFixtureHandler(BaseHTTPRequestHandler):
    seen_peers = []
    seen_paths = []
    lock = threading.Lock()

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        peer_ip = self.client_address[0]
        with self.lock:
            EgressFixtureHandler.seen_peers.append(peer_ip)
            EgressFixtureHandler.seen_paths.append(path)

        if path == "/rate-limit":
            body = ("rate-limited:" + peer_ip).encode("utf-8")
            self.send_response(429)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Retry-After", "30")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/gzip-page":
            html = b"<!doctype html><html><body><a href=\"/next\">Next</a></body></html>"
            gz = gzip.compress(html)
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(gz)))
            self.end_headers()
            self.wfile.write(gz)
            return

        if path == "/echo-headers":
            payload = {
                "accept_encoding": self.headers.get("Accept-Encoding", ""),
                "sec_fetch_mode": self.headers.get("Sec-Fetch-Mode", ""),
                "sec_ch_ua": self.headers.get("Sec-CH-UA", ""),
                "authorization": self.headers.get("Authorization", ""),
                "referer": self.headers.get("Referer", ""),
                "host": self.headers.get("Host", ""),
            }
            body = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/redirect-private":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:%d/secret" % self.server.server_address[1])
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        body = ("peer=" + peer_ip + ";path=" + path).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        return


def make_peer_handler(tag, expected_auth, events, lock):
    class PeerHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            auth = self.headers.get("Proxy-Authorization", "")
            with lock:
                events.append((tag, self.path, auth, self.headers.get("Host", "")))
            if expected_auth and auth != expected_auth:
                self.send_response(407)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            body = ("via-" + tag + ":" + self.path).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *args):
            return

    return PeerHandler


def start_fixture():
    server = ThreadingHTTPServer(("127.0.0.1", 0), EgressFixtureHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1]


def can_bind_loopback_aliases():
    try:
        for ip in ("127.0.0.2", "127.0.0.3"):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind((ip, 0))
        return True
    except OSError:
        return False


def test_per_request_rotation(binary, fixture_port):
    with EgressFixtureHandler.lock:
        EgressFixtureHandler.seen_peers.clear()
        EgressFixtureHandler.seen_paths.clear()

    with tempfile.TemporaryDirectory() as tmp:
        db_path = os.path.join(tmp, "wormhole.sqlite")
        proc, host, port = start_server(
            binary,
            base_args(
                db_path,
                [
                    "--allow",
                    "http://fixture.test",
                    "--fixture-upstream",
                    "http://127.0.0.1:%d" % fixture_port,
                    "--session",
                    "rr-tok,rr-user,emb,5000000",
                    "--egress-ip",
                    "127.0.0.2,127.0.0.3",
                    "--egress-policy",
                    "per-request",
                ],
            ),
        )
        try:
            observed = []
            for i in range(4):
                st, body = fetch("http://%s:%d/p/rr-tok/http://fixture.test/item-%d" % (host, port, i))
                expect(st == 200, "per-request fetch %d got %s %r" % (i, st, body))
                observed.append(body.decode("utf-8"))
            expect(
                observed[0].startswith("peer=127.0.0.2;") and observed[1].startswith("peer=127.0.0.3;"),
                "expected alternating 127.0.0.2 -> 127.0.0.3, got %r" % observed,
            )
            expect(
                observed[2].startswith("peer=127.0.0.2;") and observed[3].startswith("peer=127.0.0.3;"),
                "expected alternating wrap-around, got %r" % observed,
            )
        finally:
            stop_process(proc)


def test_sticky_session_and_rate_limit_failover(binary, fixture_port):
    with EgressFixtureHandler.lock:
        EgressFixtureHandler.seen_peers.clear()
        EgressFixtureHandler.seen_paths.clear()

    with tempfile.TemporaryDirectory() as tmp:
        db_path = os.path.join(tmp, "wormhole.sqlite")
        extra = [
            "--allow",
            "http://fixture.test",
            "--fixture-upstream",
            "http://127.0.0.1:%d" % fixture_port,
            "--egress-ip",
            "127.0.0.2,127.0.0.3",
            "--egress-policy",
            "sticky",
            "--egress-cooldown",
            "30",
        ]
        for i in range(10):
            extra.extend(["--session", "sticky-%d,user-%d,emb,5000000" % (i, i)])
        proc, host, port = start_server(binary, base_args(db_path, extra))
        try:
            # Verify each individual session is sticky across repeated fetches, and sessions spread across both IPs.
            session_ips = {}
            for i in range(10):
                first_ip = None
                for j in range(3):
                    st, body = fetch("http://%s:%d/p/sticky-%d/http://fixture.test/p-%d" % (host, port, i, j))
                    expect(st == 200, "sticky fetch got %s %r" % (st, body))
                    text = body.decode("utf-8")
                    peer = text.split(";")[0].split("=")[1]
                    if first_ip is None:
                        first_ip = peer
                    else:
                        expect(peer == first_ip, "session sticky-%d drifted from %s to %s" % (i, first_ip, peer))
                session_ips["sticky-%d" % i] = first_ip
            expect(set(session_ips.values()) == {"127.0.0.2", "127.0.0.3"}, "sessions did not distribute: %r" % session_ips)

            # Trigger 429 on sticky-0 -> should cool down sticky-0's primary IP and rotate sticky-0 to the other IP.
            primary_ip = session_ips["sticky-0"]
            st_rl, body_rl = fetch("http://%s:%d/p/sticky-0/http://fixture.test/rate-limit" % (host, port))
            expect(st_rl == 429, "expected 429 from fixture, got %s %r" % (st_rl, body_rl))
            expect(("rate-limited:" + primary_ip).encode("utf-8") == body_rl, "429 hit unexpected IP %r" % body_rl)

            st_after, body_after = fetch("http://%s:%d/p/sticky-0/http://fixture.test/after-rl" % (host, port))
            expect(st_after == 200, "post-429 fetch got %s %r" % (st_after, body_after))
            after_ip = body_after.decode("utf-8").split(";")[0].split("=")[1]
            expect(after_ip != primary_ip, "sticky-0 did not fail over after 429: stayed on %s" % after_ip)

            # Verify SSRF address guard still blocks private visitor targets and private redirects.
            with EgressFixtureHandler.lock:
                before_guard_count = len(EgressFixtureHandler.seen_paths)
            st_ssrf, body_ssrf = fetch("http://%s:%d/p/sticky-1/http://127.0.0.1:%d/secret" % (host, port, fixture_port))
            expect(st_ssrf == 403 and b"address refused" in body_ssrf, "SSRF guard failed: %s %r" % (st_ssrf, body_ssrf))
            with EgressFixtureHandler.lock:
                expect(len(EgressFixtureHandler.seen_paths) == before_guard_count, "SSRF target hit fixture")

            st_redir, body_redir = fetch("http://%s:%d/p/sticky-1/http://fixture.test/redirect-private" % (host, port))
            expect(st_redir == 403 and b"address refused" in body_redir, "redirect SSRF guard failed: %s %r" % (st_redir, body_redir))
        finally:
            stop_process(proc)


def test_bind_error_failover(binary, fixture_port):
    # 203.0.113.250 is TEST-NET-3 and not locally assigned -> bind() fails -> immediate failover to 127.0.0.2.
    with tempfile.TemporaryDirectory() as tmp:
        db_path = os.path.join(tmp, "wormhole.sqlite")
        proc, host, port = start_server(
            binary,
            base_args(
                db_path,
                [
                    "--allow",
                    "http://fixture.test",
                    "--fixture-upstream",
                    "http://127.0.0.1:%d" % fixture_port,
                    "--session",
                    "fail-tok,fail-user,emb,5000000",
                    "--egress-ip",
                    "203.0.113.250,127.0.0.2",
                    "--egress-policy",
                    "per-request",
                ],
            ),
        )
        try:
            st, body = fetch("http://%s:%d/p/fail-tok/http://fixture.test/failover" % (host, port))
            expect(st == 200 and b"peer=127.0.0.2;" in body, "bind failover failed: %s %r" % (st, body))
        finally:
            stop_process(proc)


def test_egress_peers_and_dead_peer_failover(binary, fixture_port):
    events = []
    lock = threading.Lock()
    expected_auth = "Basic " + base64.b64encode(b"user:pass").decode("ascii")
    peer_a = ThreadingHTTPServer(("127.0.0.1", 0), make_peer_handler("peerA", expected_auth, events, lock))
    peer_b = ThreadingHTTPServer(("127.0.0.1", 0), make_peer_handler("peerB", expected_auth, events, lock))
    threading.Thread(target=peer_a.serve_forever, daemon=True).start()
    threading.Thread(target=peer_b.serve_forever, daemon=True).start()

    # Reserve and immediately close a port to simulate a dead egress peer.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as dead_sock:
        dead_sock.bind(("127.0.0.1", 0))
        dead_port = dead_sock.getsockname()[1]

    try:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "wormhole.sqlite")
            proc, host, port = start_server(
                binary,
                base_args(
                    db_path,
                    [
                        "--allow",
                        "http://fixture.test",
                        "--fixture-upstream",
                        "http://127.0.0.1:%d" % fixture_port,
                        "--session",
                        "peer-tok,peer-user,emb,5000000",
                        "--egress-peer",
                        "http://127.0.0.1:%d,http://user:pass@127.0.0.1:%d,http://user:pass@127.0.0.1:%d"
                        % (dead_port, peer_a.server_address[1], peer_b.server_address[1]),
                        "--egress-policy",
                        "per-request",
                    ],
                ),
            )
            try:
                # Request 1 hits dead peer first, fails over immediately to peerA (cursor advances from 0 to 1).
                st1, body1 = fetch("http://%s:%d/p/peer-tok/http://fixture.test/one" % (host, port))
                expect(st1 == 200 and b"via-peerA:" in body1, "peer1 got %s %r" % (st1, body1))
                # Request 2 starts at cursor 1 (peerA, cursor advances to 2); Request 3 rotates to peerB (dead peer skipped).
                st2, body2 = fetch("http://%s:%d/p/peer-tok/http://fixture.test/two" % (host, port))
                expect(st2 == 200 and b"via-peerA:" in body2, "peer2 got %s %r" % (st2, body2))
                st3, body3 = fetch("http://%s:%d/p/peer-tok/http://fixture.test/three" % (host, port))
                expect(st3 == 200 and b"via-peerB:" in body3, "peer3 got %s %r" % (st3, body3))
                st4, body4 = fetch("http://%s:%d/p/peer-tok/http://fixture.test/four" % (host, port))
                expect(st4 == 200 and b"via-peerA:" in body4, "peer4 got %s %r" % (st4, body4))

                # SSRF guard still blocks private target before touching any peer.
                with lock:
                    count_before = len(events)
                st_ssrf, body_ssrf = fetch("http://%s:%d/p/peer-tok/http://127.0.0.1:%d/blocked" % (host, port, fixture_port))
                expect(st_ssrf == 403 and b"address refused" in body_ssrf, "peer SSRF guard failed: %s %r" % (st_ssrf, body_ssrf))
                with lock:
                    expect(len(events) == count_before, "SSRF request reached egress peer")
                    expect(all(auth == expected_auth for _, _, auth, _ in events), "missing Proxy-Authorization")
                    expect(all(h == "fixture.test" for _, _, _, h in events), "unexpected Host header to peer: %r" % events)
            finally:
                stop_process(proc)
    finally:
        peer_a.shutdown()
        peer_b.shutdown()


def test_invalid_cli_rejected(binary):
    with tempfile.TemporaryDirectory() as tmp:
        db_path = os.path.join(tmp, "wormhole.sqlite")
        bad_cases = [
            ["--demo", "--egress-ip", "not-an-ip"],
            ["--demo", "--egress-ip", "0.0.0.0"],
            ["--demo", "--egress-peer", "ftp://proxy.example:3128"],
            ["--demo", "--egress-policy", "invalid"],
            ["--demo", "--tls-profile", "unknown"],
            ["--demo", "--egress-cooldown", "0"],
            ["--demo", "--egress-max-failures", "0"],
        ]
        for flags in bad_cases:
            proc = subprocess.run(
                [binary, *base_args(db_path, flags)],
                capture_output=True,
                text=True,
                timeout=5,
            )
            expect(proc.returncode != 0, "expected non-zero exit for flags %r" % flags)


class MiniSocks5Server:
    def __init__(self, expected_user, expected_pass, target_port):
        self.expected_user = expected_user
        self.expected_pass = expected_pass
        self.target_port = target_port
        self.connections = []
        self.lock = threading.Lock()
        self.stop_ev = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop_ev.is_set():
            try:
                client, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()

    def _recv_exact(self, s, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = s.recv(n - len(buf))
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    def _handle(self, client):
        upstream = None
        try:
            hdr = self._recv_exact(client, 2)
            if not hdr or hdr[0] != 5:
                return
            methods = self._recv_exact(client, hdr[1])
            if not methods or 2 not in methods:
                client.sendall(b"\x05\xff")
                return
            client.sendall(b"\x05\x02")
            ah = self._recv_exact(client, 2)
            if not ah or ah[0] != 1:
                return
            u = self._recv_exact(client, ah[1])
            plen = self._recv_exact(client, 1)
            if u is None or not plen:
                return
            p = self._recv_exact(client, plen[0])
            if p is None:
                return
            if u.decode("utf-8") != self.expected_user or p.decode("utf-8") != self.expected_pass:
                client.sendall(b"\x01\x01")
                return
            client.sendall(b"\x01\x00")

            req = self._recv_exact(client, 4)
            if not req or req[0] != 5 or req[1] != 1:
                return
            atyp = req[3]
            if atyp == 1:
                addr = socket.inet_ntop(socket.AF_INET, self._recv_exact(client, 4))
            elif atyp == 3:
                dlen = self._recv_exact(client, 1)[0]
                addr = self._recv_exact(client, dlen).decode("utf-8")
            elif atyp == 4:
                addr = socket.inet_ntop(socket.AF_INET6, self._recv_exact(client, 16))
            else:
                return
            dport = struct.unpack("!H", self._recv_exact(client, 2))[0]
            with self.lock:
                self.connections.append((addr, dport))
            upstream = socket.create_connection(("127.0.0.1", self.target_port), timeout=5)
            client.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", self.target_port))
            while True:
                r, _, _ = select.select([client, upstream], [], [], 5)
                if not r:
                    break
                if client in r:
                    d = client.recv(4096)
                    if not d:
                        break
                    upstream.sendall(d)
                if upstream in r:
                    d = upstream.recv(4096)
                    if not d:
                        break
                    client.sendall(d)
        except OSError:
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass
            if upstream is not None:
                try:
                    upstream.close()
                except OSError:
                    pass

    def shutdown(self):
        self.stop_ev.set()
        try:
            self.sock.close()
        except OSError:
            pass


def test_json_config_gzip_headers_and_peer_file(binary, fixture_port):
    socks_a = MiniSocks5Server("alice", "s3cr3t", fixture_port)
    socks_b = MiniSocks5Server("bob", "p4ss", fixture_port)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "wormhole.sqlite")
            peer_file = os.path.join(tmp, "peers.txt")
            with open(peer_file, "w", encoding="utf-8") as fh:
                fh.write("# initial clean peer\n")
                fh.write("socks5h://alice:s3cr3t@127.0.0.1:%d\n" % socks_a.port)

            cfg_path = os.path.join(tmp, "wormhole.json")
            cfg = {
                "listen": "127.0.0.1:0",
                "publicOrigin": "http://127.0.0.1:0",
                "db": db_path,
                "web": str(WEB),
                "allow": ["http://fixture.test"],
                "fixtureUpstream": "http://127.0.0.1:%d" % fixture_port,
                "sessions": [
                    {"token": "cfg-tok", "user": "cfg-user", "embedder": "cfg-emb", "bytes": 5000000}
                ],
                "egress": {
                    "peerFile": peer_file,
                    "policy": "per-host",
                    "cooldownSeconds": 30,
                    "maxFailures": 1,
                },
                "tls": {"profile": "browser", "http2": True},
            }
            with open(cfg_path, "w", encoding="utf-8") as fh:
                json.dump(cfg, fh, indent=2)

            proc, host, port = start_server(binary, ["--config", cfg_path])
            try:
                # 1. Verify gzip response is decompressed, rewritten, and routed via socks_a.
                st_gz, body_gz = fetch("http://%s:%d/p/cfg-tok/http://fixture.test/gzip-page" % (host, port))
                expect(st_gz == 200 and b"/p/cfg-tok/http://fixture.test/next" in body_gz, "gzip rewrite failed: %s %r" % (st_gz, body_gz))
                with socks_a.lock:
                    expect(len(socks_a.connections) >= 1, "socks_a did not receive traffic")

                # 2. Verify modern browser headers forwarded & Authorization stripped & proxy Referer unwrapped.
                req = urllib.request.Request(
                    "http://%s:%d/p/cfg-tok/http://fixture.test/echo-headers" % (host, port),
                    headers={
                        "Sec-Fetch-Mode": "navigate",
                        "Sec-CH-UA": '"Chromium";v="131"',
                        "Authorization": "Bearer secret-embedder-token",
                        "Referer": "http://%s:%d/p/cfg-tok/http://fixture.test/gzip-page#frag" % (host, port),
                    },
                )
                with OPENER.open(req, timeout=8) as resp:
                    echoed = json.loads(resp.read().decode("utf-8"))
                expect("gzip" in echoed["accept_encoding"], "missing gzip Accept-Encoding: %r" % echoed)
                expect(echoed["sec_fetch_mode"] == "navigate", "Sec-Fetch-Mode dropped: %r" % echoed)
                expect('"Chromium"' in echoed["sec_ch_ua"], "Sec-CH-UA dropped: %r" % echoed)
                expect(echoed["authorization"] == "", "Authorization leaked upstream: %r" % echoed)
                expect(echoed["referer"] == "http://fixture.test/gzip-page", "Referer not unwrapped cleanly: %r" % echoed)

                # 3. Hot-reload peerFile -> socks_b with zero server restart.
                with open(peer_file, "w", encoding="utf-8") as fh:
                    fh.write("socks5h://bob:p4ss@127.0.0.1:%d\n" % socks_b.port)
                # Touch mtime +2s to guarantee filesystem timestamp change across coarse mtime granularities.
                st_info = os.stat(peer_file)
                os.utime(peer_file, (st_info.st_atime + 2, st_info.st_mtime + 2))
                st2, _ = fetch("http://%s:%d/p/cfg-tok/http://fixture.test/after-reload" % (host, port))
                expect(st2 == 200, "post-reload fetch got %s" % st2)
                with socks_b.lock:
                    expect(len(socks_b.connections) >= 1, "hot-reloaded peerFile did not switch to socks_b")
            finally:
                stop_process(proc)
    finally:
        socks_a.shutdown()
        socks_b.shutdown()


def test_cpp_peer_feed_sync_and_probe(binary, fixture_port):
    socks_live = MiniSocks5Server("feed", "ok", fixture_port)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as dead_sock:
        dead_sock.bind(("127.0.0.1", 0))
        dead_port = dead_sock.getsockname()[1]

    feed_payload = ("# live peer feed\nsocks5h://feed:ok@127.0.0.1:%d\nsocks5h://feed:ok@127.0.0.1:%d\n" % (
        dead_port,
        socks_live.port,
    )).encode("utf-8")

    class FeedHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(feed_payload)))
            self.end_headers()
            self.wfile.write(feed_payload)

        def log_message(self, fmt, *args):
            return

    feed_srv = ThreadingHTTPServer(("127.0.0.1", 0), FeedHandler)
    threading.Thread(target=feed_srv.serve_forever, daemon=True).start()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "wormhole.sqlite")
            cfg_path = os.path.join(tmp, "wormhole.json")
            cfg = {
                "listen": "127.0.0.1:0",
                "publicOrigin": "http://127.0.0.1:0",
                "db": db_path,
                "web": str(WEB),
                "allow": ["http://fixture.test"],
                "fixtureUpstream": "http://127.0.0.1:%d" % fixture_port,
                "sessions": [
                    {"token": "feed-tok", "user": "feed-user", "embedder": "feed-emb", "bytes": 5000000}
                ],
                "egress": {
                    "policy": "sticky",
                    "peerFeed": {
                        "url": "http://127.0.0.1:%d/peers.txt" % feed_srv.server_address[1],
                        "intervalSeconds": 30,
                        "probe": True,
                    },
                },
            }
            with open(cfg_path, "w", encoding="utf-8") as fh:
                json.dump(cfg, fh)
            proc, host, port = start_server(binary, ["--config", cfg_path])
            try:
                st, _ = fetch("http://%s:%d/p/feed-tok/http://fixture.test/via-feed" % (host, port))
                expect(st == 200, "peerFeed fetch got %s" % st)
                with socks_live.lock:
                    expect(len(socks_live.connections) >= 1, "C++ peerFeed did not route through probed live peer")
            finally:
                stop_process(proc)
    finally:
        feed_srv.shutdown()
        socks_live.shutdown()


def main():
    if len(sys.argv) != 2:
        print("usage: egress_test.py WORMHOLE", file=sys.stderr)
        return 2
    binary = str(Path(sys.argv[1]).resolve())
    if not Path(binary).is_file():
        print("missing binary %s" % binary, file=sys.stderr)
        return 1

    test_invalid_cli_rejected(binary)
    print("egress_cli_validation ok")

    fixture, fixture_port = start_fixture()
    try:
        if can_bind_loopback_aliases():
            test_per_request_rotation(binary, fixture_port)
            print("egress_per_request_rotation ok")
            test_sticky_session_and_rate_limit_failover(binary, fixture_port)
            print("egress_sticky_and_429_failover ok")
            test_bind_error_failover(binary, fixture_port)
            print("egress_bind_failover ok")
        else:
            print("egress_loopback_aliases skipped (OS does not permit binding 127.0.0.2/127.0.0.3)")
        test_egress_peers_and_dead_peer_failover(binary, fixture_port)
        print("egress_peers_and_failover ok")
        test_json_config_gzip_headers_and_peer_file(binary, fixture_port)
        print("egress_json_config_gzip_socks5_reload ok")
        test_cpp_peer_feed_sync_and_probe(binary, fixture_port)
        print("egress_cpp_peer_feed ok")
    finally:
        fixture.shutdown()

    print("egress_test.py: PASS")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print("FAIL %s" % exc, file=sys.stderr)
        sys.exit(1)
