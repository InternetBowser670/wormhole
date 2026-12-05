"""Boots two shipped wormhole binaries behind a local LB harness to test:
1. Shared cookie jar state across instances (Domain, Path, Secure, Max-Age deletion, expiry pruning, no .jar files)
2. SQLite WAL concurrency across two running server processes
3. --trust-proxy acceptance of trusted forwarded headers and rejection/stripping of spoofed headers
"""

import http.client
import itertools
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
WEB = ROOT / "web"


def expect(condition, message):
    if not condition:
        raise AssertionError(message)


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
    expect(len(parts) == 3, "bad listen line: %r" % line)
    return proc, parts[1], int(parts[2])


class UpstreamFixture(BaseHTTPRequestHandler):
    lock = threading.Lock()
    records = []

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        cookie = self.headers.get("Cookie", "")
        fwd_seen = {
            k.lower(): v
            for k, v in self.headers.items()
            if k.lower() in ("x-forwarded-for", "x-forwarded-proto", "x-forwarded-host", "forwarded")
        }
        with self.lock:
            UpstreamFixture.records.append((self.headers.get("Host", ""), path, cookie, fwd_seen))

        if path == "/set-cookies":
            body = b"cookies-set"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Set-Cookie", "hostonly=h1; Path=/")
            self.send_header("Set-Cookie", "wide=w1; Domain=fixture.test; Path=/")
            self.send_header("Set-Cookie", "scoped=p1; Domain=fixture.test; Path=/app")
            self.send_header("Set-Cookie", "onlytls=s1; Path=/; Secure")
            self.send_header("Set-Cookie", "ephemeral=e1; Path=/; Max-Age=1")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/delete-wide":
            body = b"deleted"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Set-Cookie", "wide=; Domain=fixture.test; Path=/; Max-Age=0")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/page":
            body = b'<!DOCTYPE html><html><body><a href="/next">fixture-ok</a></body></html>'
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/redirect":
            body = b"moved"
            self.send_response(302)
            self.send_header("Location", "http://93.184.216.34/landed")
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if path.startswith("/burst/"):
            idx = path.split("/", 2)[2]
            body = b"0123456789"  # exactly 10 bytes
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Set-Cookie", f"burst={idx}; Path=/")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        body = f"cookie={cookie}".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        return


def start_fixture():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), UpstreamFixture)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def start_round_robin_lb(backends, inject_forwarded=None):
    """Local HTTP round-robin load balancer forwarding requests across `backends`."""
    rr_lock = threading.Lock()
    rr_cycle = itertools.cycle(backends)
    hits = {b: 0 for b in backends}

    class LBHandler(BaseHTTPRequestHandler):
        def _proxy(self):
            with rr_lock:
                host, port = next(rr_cycle)
                hits[(host, port)] += 1
            length = int(self.headers.get("Content-Length", "0"))
            req_body = self.rfile.read(length) if length > 0 else b""
            out_headers = {}
            for k, v in self.headers.items():
                if k.lower() in ("host", "connection", "content-length"):
                    continue
                out_headers[k] = v
            if inject_forwarded:
                out_headers.update(inject_forwarded)
            conn = http.client.HTTPConnection(host, port, timeout=8)
            try:
                conn.request(self.command, self.path, body=req_body, headers=out_headers)
                resp = conn.getresponse()
                resp_body = resp.read()
                self.send_response(resp.status)
                for hk, hv in resp.getheaders():
                    if hk.lower() in ("transfer-encoding", "connection", "content-length"):
                        continue
                    self.send_header(hk, hv)
                self.send_header("Content-Length", str(len(resp_body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(resp_body)
            finally:
                conn.close()

        do_GET = _proxy
        do_POST = _proxy
        do_HEAD = _proxy
        do_OPTIONS = _proxy

        def log_message(self, fmt, *args):
            return

    srv = ThreadingHTTPServer(("127.0.0.1", 0), LBHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1], hits


def raw_request(host, port, method, path, headers=None, body=b""):
    conn = http.client.HTTPConnection(host, port, timeout=8)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, resp.getheaders(), data
    finally:
        conn.close()


def header_values(headers, name):
    target = name.lower()
    return [v for k, v in headers if k.lower() == target]


def test_shared_cookies_and_wal_concurrency(binary):
    with UpstreamFixture.lock:
        UpstreamFixture.records.clear()
    fixture, fixture_port = start_fixture()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "shared.sqlite")
            legacy_jar = os.path.join(tmp, "deprecated.jar")

            common_args = [
                "--listen", "127.0.0.1:0",
                "--public-origin", "http://127.0.0.1:0",
                "--db", db_path,
                "--jar", legacy_jar,  # deprecated no-op must be accepted without writing a file
                "--web", str(WEB),
                "--allow", "http://fixture.test",
                "--allow", "http://sub.fixture.test",
                "--fixture-upstream", f"http://127.0.0.1:{fixture_port}",
                "--inflight", "32",
                "--session", "tok,user-shared,emb-shared,1000000",
            ]

            # Start two separate wormhole processes concurrently against the same SQLite file.
            with ThreadPoolExecutor(max_workers=2) as pool:
                f1 = pool.submit(start_server, binary, common_args)
                f2 = pool.submit(start_server, binary, common_args)
                proc1, host1, port1 = f1.result()
                proc2, host2, port2 = f2.result()

            try:
                # Confirm SQLite WAL mode is enabled.
                con = sqlite3.connect(db_path)
                try:
                    mode = con.execute("PRAGMA journal_mode").fetchone()[0]
                    expect(mode.lower() == "wal", f"expected WAL mode, got {mode!r}")
                finally:
                    con.close()

                lb, lb_port, hits = start_round_robin_lb([(host1, port1), (host2, port2)])
                try:
                    # Request 1 -> Instance 1: set multiple cookies.
                    st, hdrs, body = raw_request("127.0.0.1", lb_port, "GET", "/p/tok/http://fixture.test/set-cookies")
                    expect(st == 200 and body == b"cookies-set", f"set-cookies failed: {st} {body!r}")
                    expect(header_values(hdrs, "Set-Cookie") == [], "Set-Cookie leaked to visitor")
                    expect(not os.path.exists(legacy_jar), "deprecated --jar file must not be created")
                    expect(not os.path.exists(db_path + ".jar"), "sidecar .jar file must not be created")

                    # Request 2 -> Instance 2: /app/check should get hostonly, wide, scoped, ephemeral (NOT onlytls on http).
                    st, _, body = raw_request("127.0.0.1", lb_port, "GET", "/p/tok/http://fixture.test/app/check")
                    expect(st == 200, f"instance 2 app check status {st}")
                    text = body.decode("utf-8")
                    expect("scoped=p1" in text, f"missing Path=/app cookie on instance 2: {text!r}")
                    expect("hostonly=h1" in text, f"missing host-only cookie on instance 2: {text!r}")
                    expect("wide=w1" in text, f"missing Domain cookie on instance 2: {text!r}")
                    expect("ephemeral=e1" in text, f"missing Max-Age cookie on instance 2: {text!r}")
                    expect("onlytls=s1" not in text, f"Secure cookie leaked over http: {text!r}")

                    # Request 3 -> Instance 1: subdomain sees ONLY wide=w1 (not hostonly, not /app).
                    st, _, body = raw_request("127.0.0.1", lb_port, "GET", "/p/tok/http://sub.fixture.test/check")
                    expect(st == 200, f"subdomain check status {st}")
                    expect(body == b"cookie=wide=w1", f"subdomain got wrong cookies: {body!r}")

                    # Request 4 -> Instance 2: delete `wide` via Max-Age=0.
                    st, _, _ = raw_request("127.0.0.1", lb_port, "GET", "/p/tok/http://fixture.test/delete-wide")
                    expect(st == 200, f"delete-wide status {st}")

                    # Request 5 -> Instance 1: confirm `wide` is gone immediately on the other instance.
                    st, _, body = raw_request("127.0.0.1", lb_port, "GET", "/p/tok/http://sub.fixture.test/check")
                    expect(st == 200 and body == b"cookie=", f"deleted cookie still present on instance 1: {body!r}")

                    # Wait for Max-Age=1 `ephemeral` cookie to expire, then read on Instance 2.
                    time.sleep(1.25)
                    st, _, body = raw_request("127.0.0.1", lb_port, "GET", "/p/tok/http://fixture.test/check")
                    expect(st == 200, f"post-expiry check status {st}")
                    expect(b"ephemeral=" not in body and b"hostonly=h1" in body, f"expired cookie not dropped: {body!r}")
                    con = sqlite3.connect(db_path)
                    try:
                        rem = con.execute("SELECT name FROM cookies WHERE user_id = ? AND name = ?", ("user-shared", "ephemeral")).fetchall()
                        expect(rem == [], f"expired cookie not pruned from SQLite on read: {rem!r}")
                    finally:
                        con.close()

                    # SQLite WAL concurrency burst across BOTH running wormhole processes!
                    con = sqlite3.connect(db_path)
                    try:
                        before_consumed = con.execute("SELECT consumed FROM users WHERE id = ?", ("user-shared",)).fetchone()[0]
                    finally:
                        con.close()

                    burst_count = 40
                    def do_burst(i):
                        return raw_request("127.0.0.1", lb_port, "GET", f"/p/tok/http://fixture.test/burst/{i}")

                    with ThreadPoolExecutor(max_workers=8) as pool:
                        results = list(pool.map(do_burst, range(burst_count)))
                    for i, (rst, _, rbody) in enumerate(results):
                        expect(rst == 200 and rbody == b"0123456789", f"burst {i} failed: {rst} {rbody!r}")

                    expect(hits[(host1, port1)] >= 20 and hits[(host2, port2)] >= 20, f"LB did not balance: {hits}")
                    con = sqlite3.connect(db_path)
                    try:
                        after_consumed = con.execute("SELECT consumed FROM users WHERE id = ?", ("user-shared",)).fetchone()[0]
                    finally:
                        con.close()
                    expect(
                        after_consumed - before_consumed == burst_count * 10,
                        f"WAL byte sum mismatch: delta={after_consumed - before_consumed}, expected={burst_count * 10}",
                    )
                finally:
                    lb.shutdown()
            finally:
                stop_process(proc1)
                stop_process(proc2)
    finally:
        fixture.shutdown()
    print("shared_cookies_and_wal_concurrency ok")


def test_trust_proxy_headers(binary):
    # Invalid --trust-proxy must fail startup.
    with tempfile.TemporaryDirectory() as tmp:
        bad = subprocess.run(
            [binary, "--demo", "--listen", "127.0.0.1:0", "--public-origin", "http://127.0.0.1:0",
             "--db", os.path.join(tmp, "bad.sqlite"), "--web", str(WEB), "--trust-proxy", "not-a-cidr"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=5,
        )
        expect(bad.returncode != 0, "invalid --trust-proxy unexpectedly succeeded")

    with UpstreamFixture.lock:
        UpstreamFixture.records.clear()
    fixture, fixture_port = start_fixture()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Untrusted server (CIDR 10.0.0.0/8 does NOT match direct peer 127.0.0.1).
            untrusted_args = [
                "--demo",
                "--listen", "127.0.0.1:0",
                "--public-origin", "http://127.0.0.1:0",
                "--db", os.path.join(tmp, "untrusted.sqlite"),
                "--web", str(WEB),
                "--allow", "http://fixture.test",
                "--fixture-upstream", f"http://127.0.0.1:{fixture_port}",
                "--session", "tok,u1,e1,100000",
                "--trust-proxy", "10.0.0.0/8",
                "--google-client-id", "cid",
                "--google-client-secret", "csec",
            ]
            u_proc, u_host, u_port = start_server(binary, untrusted_args)
            try:
                spoof = {
                    "X-Forwarded-For": "198.51.100.99",
                    "X-Forwarded-Proto": "https",
                    "X-Forwarded-Host": "wormhole-api.evil.test",
                    "Forwarded": "for=198.51.100.99;proto=https;host=wormhole-api.evil.test",
                }
                expected_origin = f"http://{u_host}:{u_port}"

                st, _, body = raw_request(u_host, u_port, "GET", "/backend.js", headers=spoof)
                expect(st == 200 and expected_origin.encode() in body and b"evil.test" not in body,
                       f"untrusted /backend.js honored spoofed headers: {st} {body!r}")

                st, _, body = raw_request(u_host, u_port, "GET", "/p/demo/https://fixture.local/page", headers=spoof)
                expect(
                    st == 200
                    and (expected_origin + "/p/demo/https://fixture.local/next").encode() in body
                    and b"evil.test" not in body,
                    f"untrusted rewrite honored spoofed headers: {st} {body!r}",
                )

                # Spoofed Origin matching spoofed X-Forwarded-Host must be rejected (403).
                cors_spoof = dict(spoof, Origin="https://wormhole.evil.test")
                st, _, _ = raw_request(u_host, u_port, "OPTIONS", "/dashboard/session", headers=cors_spoof)
                expect(st == 403, f"untrusted OPTIONS CORS should be 403, got {st}")

                # OAuth start must NOT adopt spoofed https/host.
                st, hdrs, _ = raw_request(u_host, u_port, "GET", "/auth/google", headers=spoof)
                expect(st == 302, f"untrusted /auth/google status {st}")
                loc = header_values(hdrs, "Location")[0]
                qs = urllib.parse.parse_qs(urllib.parse.urlsplit(loc).query)
                expect(qs.get("redirect_uri") == [expected_origin + "/auth/google/callback"],
                       f"untrusted redirect_uri poisoned: {qs.get('redirect_uri')}")
                cookies = "\n".join(header_values(hdrs, "Set-Cookie"))
                expect("; Secure" not in cookies, f"untrusted spoofed proto added Secure: {cookies!r}")

                # Upstream fixture must never see spoofed forwarded headers.
                st, _, _ = raw_request(u_host, u_port, "GET", "/p/tok/http://fixture.test/check", headers=spoof)
                expect(st == 200, f"untrusted proxy fetch status {st}")
                with UpstreamFixture.lock:
                    expect(UpstreamFixture.records[-1][3] == {}, f"forwarded headers leaked upstream: {UpstreamFixture.records[-1][3]}")
            finally:
                stop_process(u_proc)

            # 2. Trusted server (--trust-proxy 127.0.0.0/8 matches local LB harness peer 127.0.0.1).
            trusted_args = [
                "--demo",
                "--listen", "127.0.0.1:0",
                "--public-origin", "http://127.0.0.1:0",
                "--db", os.path.join(tmp, "trusted.sqlite"),
                "--web", str(WEB),
                "--allow", "http://fixture.test",
                "--fixture-upstream", f"http://127.0.0.1:{fixture_port}",
                "--session", "tok,u1,e1,100000",
                "--trust-proxy", "127.0.0.0/8",
                "--google-client-id", "cid",
                "--google-client-secret", "csec",
            ]
            t_proc, t_host, t_port = start_server(binary, trusted_args)
            try:
                lb, lb_port, _ = start_round_robin_lb(
                    [(t_host, t_port)],
                    inject_forwarded={
                        "X-Forwarded-For": "1.2.3.4, 203.0.113.42",
                        "X-Forwarded-Proto": "https",
                        "X-Forwarded-Host": "wormhole-api.example.test:443",
                    },
                )
                try:
                    # /backend.js derives https://wormhole-api.example.test (default :443 stripped).
                    st, _, body = raw_request("127.0.0.1", lb_port, "GET", "/backend.js")
                    expect(st == 200 and b'"https://wormhole-api.example.test"' in body,
                           f"trusted /backend.js wrong origin: {st} {body!r}")

                    # HTML rewrite uses trusted effective origin.
                    st, _, body = raw_request("127.0.0.1", lb_port, "GET", "/p/demo/https://fixture.local/page")
                    expect(st == 200 and b"https://wormhole-api.example.test/p/demo/https://fixture.local/next" in body,
                           f"trusted rewrite missing derived origin: {st}")

                    # Redirect Location rewrite uses trusted effective origin.
                    st, hdrs, _ = raw_request("127.0.0.1", lb_port, "GET", "/p/tok/http://fixture.test/redirect")
                    expect(st == 302, f"trusted redirect status {st}")
                    expect(
                        header_values(hdrs, "Location") == ["https://wormhole-api.example.test/p/tok/http://93.184.216.34/landed"],
                        f"trusted redirect Location mismatch: {header_values(hdrs, 'Location')}",
                    )

                    # OAuth start adopts trusted proto (Secure cookie) and host (redirect_uri).
                    st, hdrs, _ = raw_request("127.0.0.1", lb_port, "GET", "/auth/google")
                    expect(st == 302, f"trusted /auth/google status {st}")
                    loc = header_values(hdrs, "Location")[0]
                    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(loc).query)
                    expect(
                        qs.get("redirect_uri") == ["https://wormhole-api.example.test/auth/google/callback"],
                        f"trusted redirect_uri wrong: {qs.get('redirect_uri')}",
                    )
                    cookies = "\n".join(header_values(hdrs, "Set-Cookie"))
                    expect("; Secure" in cookies, f"trusted https cookie missing Secure: {cookies!r}")

                    # CORS validation allows auto-derived sibling dashboard origin (https://wormhole.example.test)
                    # and rejects unrelated origins.
                    st, hdrs, _ = raw_request(
                        "127.0.0.1", lb_port, "OPTIONS", "/dashboard/session",
                        headers={"Origin": "https://wormhole.example.test"},
                    )
                    expect(st == 204 and header_values(hdrs, "Access-Control-Allow-Origin") == ["https://wormhole.example.test"],
                           f"trusted CORS failed: {st} {hdrs}")

                    st, _, _ = raw_request(
                        "127.0.0.1", lb_port, "OPTIONS", "/dashboard/session",
                        headers={"Origin": "https://attacker.example"},
                    )
                    expect(st == 403, f"trusted CORS should reject attacker origin, got {st}")
                finally:
                    lb.shutdown()

                # Malformed X-Forwarded-Host / X-Forwarded-Proto from trusted peer -> 400.
                st, _, _ = raw_request(t_host, t_port, "GET", "/backend.js",
                                       headers={"X-Forwarded-Host": "evil.test/bad"})
                expect(st == 400, f"malformed X-Forwarded-Host expected 400, got {st}")

                st, _, _ = raw_request(t_host, t_port, "GET", "/backend.js",
                                       headers={"X-Forwarded-Proto": "javascript"})
                expect(st == 400, f"malformed X-Forwarded-Proto expected 400, got {st}")

                # Malformed Host header -> 400.
                st, _, _ = raw_request(t_host, t_port, "GET", "/backend.js",
                                       headers={"Host": "bad host"})
                expect(st == 400, f"malformed Host expected 400, got {st}")
            finally:
                stop_process(t_proc)
    finally:
        fixture.shutdown()
    print("trust_proxy_headers ok")


def main():
    if len(sys.argv) != 2:
        print("usage: lb_shared_state_test.py WORMHOLE", file=sys.stderr)
        return 2
    binary = str(Path(sys.argv[1]).resolve())
    test_shared_cookies_and_wal_concurrency(binary)
    test_trust_proxy_headers(binary)
    print("lb_shared_state_test: PASS")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"FAIL {exc}", file=sys.stderr)
        sys.exit(1)
