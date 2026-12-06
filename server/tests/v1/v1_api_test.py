"""Integration tests for Core v1 API (/v1/users, /v1/sessions), dashboard balance/secret controls, and per-session inflight isolation."""

import http.client
import json
import re
import sqlite3
import subprocess
import sys
import tempfile
import threading
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
WEB = ROOT / "web"
AUTH_FIXTURES = ROOT / "server" / "tests" / "auth" / "fixtures"


class TokenHandler(BaseHTTPRequestHandler):
    tokens = {}

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8")
        params = urllib.parse.parse_qs(raw)
        code = (params.get("code") or [""])[0]
        token = TokenHandler.tokens.get(code)
        if token is None:
            body = b'{"error":"unknown_code"}'
            status = 400
        else:
            body = json.dumps({"id_token": token}).encode("utf-8")
            status = 200
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        return


class FixtureHandler(BaseHTTPRequestHandler):
    paths = []
    lock = threading.Lock()
    slow_entered = threading.Event()
    slow_release = threading.Event()

    def send_fixed(self, status, content_type, body):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        with self.lock:
            FixtureHandler.paths.append(path)
        if path == "/slow":
            FixtureHandler.slow_entered.set()
            FixtureHandler.slow_release.wait(timeout=5)
            self.send_fixed(200, "text/plain; charset=utf-8", b"slow-done")
            return
        if path == "/page":
            self.send_fixed(200, "text/html; charset=utf-8", b'<html><body><a href="/next">hello-v1</a></body></html>')
            return
        if path == "/ten":
            self.send_fixed(200, "text/plain; charset=utf-8", b"0123456789")
            return
        if path == "/large":
            self.send_fixed(200, "text/plain; charset=utf-8", b"L" * (300 * 1024))
            return
        self.send_fixed(200, "text/plain; charset=utf-8", ("ok:" + path).encode("utf-8"))

    def log_message(self, fmt, *args):
        return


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


def http_exchange(host, port, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection(host, port, timeout=10)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        response = conn.getresponse()
        payload = response.read()
        return response.status, response.getheaders(), payload
    finally:
        conn.close()


def header_values(headers, name):
    return [value for key, value in headers if key.lower() == name.lower()]


def set_cookie(headers, name):
    for value in header_values(headers, "Set-Cookie"):
        pair = value.split(";", 1)[0]
        if "=" not in pair:
            continue
        key, cookie = pair.split("=", 1)
        if key.strip() == name:
            return cookie
    return ""


def remember_admin(db_path, entry):
    conn = sqlite3.connect(db_path, timeout=5)
    try:
        conn.execute("INSERT OR IGNORE INTO admins (entry) VALUES (?)", (entry.lower() if "@" in entry else entry,))
        conn.commit()
    finally:
        conn.close()


def sign_in(host, port, code):
    status, headers, _ = http_exchange(host, port, "GET", "/auth/google")
    expect(status == 302, "oauth start failed: %s" % status)
    state = set_cookie(headers, "wh_oauth_state")
    expect(state != "", "missing wh_oauth_state")
    cb_path = "/auth/google/callback?" + urllib.parse.urlencode({"code": code, "state": state})
    cb_status, cb_headers, _ = http_exchange(
        host, port, "GET", cb_path, headers={"Cookie": "wh_oauth_state=" + state}
    )
    expect(cb_status == 302, "oauth callback failed: %s" % cb_status)
    dash_cookie = set_cookie(cb_headers, "wh_dashboard")
    expect(dash_cookie != "", "missing wh_dashboard cookie")
    return dash_cookie


def get_session_json(host, port, cookie, origin=None):
    headers = {"Cookie": "wh_dashboard=" + cookie, "Accept": "application/json"}
    if origin:
        headers["Origin"] = origin
    status, resp_headers, body = http_exchange(host, port, "GET", "/dashboard/session", headers=headers)
    expect(status == 200, "GET /dashboard/session got %s %r" % (status, body))
    return resp_headers, json.loads(body.decode("utf-8"))


def base_args(db_path, token_port, extra):
    return [
        "--listen",
        "127.0.0.1:0",
        "--public-origin",
        "http://127.0.0.1:0",
        "--db",
        db_path,
        "--web",
        str(WEB),
        "--google-client-id",
        "test-client",
        "--google-client-secret",
        "test-secret",
        "--oauth-token-url",
        "http://127.0.0.1:%d/token" % token_port,
        "--oauth-jwks-file",
        str(AUTH_FIXTURES / "jwks.json"),
        *extra,
    ]


def test_v1_end_to_end(binary, token_port, fixture_port):
    dashboard_origin = "https://wormhole.internetbowser.com"
    with tempfile.TemporaryDirectory() as tmp:
        db_path = str(Path(tmp) / "wormhole.sqlite")
        args = base_args(
            db_path,
            token_port,
            [
                "--allow",
                "http://fixture.test",
                "--fixture-upstream",
                "http://127.0.0.1:%d" % fixture_port,
                "--session",
                "seed-tok,seed-usr,seed-emb,1000",
                "--dashboard-origin",
                dashboard_origin,
                "--inflight",
                "1",
            ],
        )
        proc, host, port = start_server(binary, args)
        try:
            remember_admin(db_path, "ada@embedder.test")
            admin_cookie = sign_in(host, port, "admin")
            member_cookie = sign_in(host, port, "member")

            # CORS preflight on new dashboard endpoints
            for path in ("/dashboard/secret", "/dashboard/balance"):
                opt_st, opt_hdr, _ = http_exchange(host, port, "OPTIONS", path, headers={"Origin": dashboard_origin})
                expect(
                    opt_st == 204 and header_values(opt_hdr, "Access-Control-Allow-Origin") == [dashboard_origin],
                    "OPTIONS %s got %s %r" % (path, opt_st, opt_hdr),
                )

            # Initial session state: no secret yet
            _, member_sess = get_session_json(host, port, member_cookie, origin=dashboard_origin)
            expect(member_sess["embedder"]["hasSecret"] is False, "expected hasSecret=False initially")
            expect(member_sess["embedder"]["secretPrefix"] == "", "expected empty secretPrefix initially")
            expect(member_sess.get("ownUsers") == [], "expected empty ownUsers initially: %r" % member_sess)
            expect("admins" not in member_sess and "embedders" not in member_sess and "users" not in member_sess,
                   "member leaked admin fields")
            member_csrf = member_sess["csrf"]
            member_sub = member_sess["embedder"]["subject"]

            _, admin_sess = get_session_json(host, port, admin_cookie, origin=dashboard_origin)
            admin_csrf = admin_sess["csrf"]

            # 1. Secret generation & rotation via /dashboard/secret
            st, hdr, body = http_exchange(
                host,
                port,
                "POST",
                "/dashboard/secret",
                body=urllib.parse.urlencode({"csrf": member_csrf}).encode("utf-8"),
                headers={
                    "Origin": dashboard_origin,
                    "Cookie": "wh_dashboard=" + member_cookie,
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                },
            )
            expect(st == 200, "POST /dashboard/secret got %s %r" % (st, body))
            expect(header_values(hdr, "Cache-Control") == ["no-store"], "missing no-store on secret")
            expect(header_values(hdr, "Access-Control-Allow-Origin") == [dashboard_origin], "missing CORS on secret")
            sec_json = json.loads(body.decode("utf-8"))
            old_secret = sec_json["secret"]
            expect(old_secret.startswith("whk_") and len(old_secret) == 52, "unexpected secret format %r" % old_secret)
            expect(sec_json["secretPrefix"] == old_secret[:12], "unexpected prefix %r" % sec_json)
            expect(sec_json["session"]["embedder"]["hasSecret"] is True, "session embedder.hasSecret not True")
            expect(sec_json["session"]["embedder"]["secretPrefix"] == old_secret[:12], "session prefix mismatch")

            # Verify raw secret is never returned by GET /dashboard/session and never stored plaintext in SQLite
            _, member_after = get_session_json(host, port, member_cookie, origin=dashboard_origin)
            expect(old_secret not in json.dumps(member_after), "raw secret leaked in /dashboard/session")
            expect("secret_hash" not in json.dumps(member_after) and "secretHash" not in json.dumps(member_after),
                   "secret hash leaked in /dashboard/session")
            db_bytes = Path(db_path).read_bytes()
            expect(old_secret.encode("utf-8") not in db_bytes, "raw secret found plaintext in sqlite file")

            # Rotate secret for member and also generate one for admin
            st, _, body = http_exchange(
                host,
                port,
                "POST",
                "/dashboard/secret",
                body=urllib.parse.urlencode({"csrf": member_csrf}).encode("utf-8"),
                headers={
                    "Origin": dashboard_origin,
                    "Cookie": "wh_dashboard=" + member_cookie,
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                },
            )
            expect(st == 200, "rotate secret failed: %s" % st)
            member_secret = json.loads(body.decode("utf-8"))["secret"]
            expect(member_secret != old_secret, "rotated secret matched old secret")

            st, _, body = http_exchange(
                host,
                port,
                "POST",
                "/dashboard/secret",
                body=urllib.parse.urlencode({"csrf": admin_csrf}).encode("utf-8"),
                headers={
                    "Origin": dashboard_origin,
                    "Cookie": "wh_dashboard=" + admin_cookie,
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                },
            )
            expect(st == 200, "admin secret failed: %s" % st)
            admin_secret = json.loads(body.decode("utf-8"))["secret"]

            # 2. 401 on missing / old / bad secret for /v1/users and /v1/sessions (structured JSON errors)
            for path, payload in (("/v1/users", "{}"), ("/v1/sessions", '{"userId":"usr_fake"}')):
                s1, _, b1 = http_exchange(host, port, "POST", path, body=payload.encode("utf-8"))
                err1 = json.loads(b1)
                expect(
                    s1 == 401
                    and err1["error"] == "unauthorized"
                    and err1["code"] == "UNAUTHORIZED"
                    and err1["status"] == 401
                    and isinstance(err1.get("message"), str) and len(err1["message"]) >= 10
                    and isinstance(err1.get("hint"), str) and len(err1["hint"]) >= 10
                    and isinstance(err1.get("docs"), str) and err1["docs"].startswith("https://"),
                    "missing auth %s -> %s %r" % (path, s1, b1),
                )
                s2, _, b2 = http_exchange(
                    host, port, "POST", path, body=payload.encode("utf-8"),
                    headers={"Authorization": "Bearer " + old_secret},
                )
                expect(s2 == 401, "old rotated secret accepted on %s: %s" % (path, s2))
                s3, _, b3 = http_exchange(
                    host, port, "POST", path, body=payload.encode("utf-8"),
                    headers={"Authorization": "Bearer whk_not_valid"},
                )
                expect(s3 == 401, "bad secret accepted on %s: %s" % (path, s3))
                s4, _, b4 = http_exchange(
                    host, port, "GET", path, headers={"Authorization": "Bearer " + member_secret}
                )
                err4 = json.loads(b4)
                expect(
                    s4 == 405 and err4["code"] == "METHOD_NOT_ALLOWED" and err4["status"] == 405,
                    "GET %s should be 405 structured JSON, got %s %r" % (path, s4, b4),
                )

            # Verify POST /status returns 405 structured JSON error
            st_405, st_405_hdr, st_405_body = http_exchange(host, port, "POST", "/status")
            st_405_json = json.loads(st_405_body)
            expect(
                st_405 == 405
                and st_405_json["code"] == "METHOD_NOT_ALLOWED"
                and st_405_json["status"] == 405
                and header_values(st_405_hdr, "Allow") == ["GET, HEAD"],
                "POST /status expected 405 structured JSON, got %s %r" % (st_405, st_405_body),
            )

            # Verify POST /v1/topup is mounted (401 unauthenticated, 402 unpaid with PAYMENT-REQUIRED header)
            t1, _, t1_body = http_exchange(host, port, "POST", "/v1/topup")
            t2, t2_hdr, t2_body = http_exchange(
                host, port, "POST", "/v1/topup",
                headers={"Authorization": "Bearer " + member_secret},
            )
            t1_json = json.loads(t1_body)
            t2_json = json.loads(t2_body)
            expect(
                t1 == 401 and t1_json["code"] == "UNAUTHORIZED" and t1_json["status"] == 401,
                "unauthenticated POST /v1/topup expected 401, got %s %r" % (t1, t1_body),
            )
            expect(
                t2 == 402 and t2_json["code"] == "PAYMENT_REQUIRED" and t2_json["status"] == 402
                and len(header_values(t2_hdr, "PAYMENT-REQUIRED")) == 1,
                "unpaid POST /v1/topup expected 402 + PAYMENT-REQUIRED, got %s %r %r" % (t2, t2_hdr, t2_body),
            )

            # 3. POST /v1/users validation and happy paths (Bearer + X-Wormhole-Secret)
            bad_users = [b"{bad json", b"[]", b'{"remainingBytes":-1}', b'{"remainingBytes":"100"}', b'{"remainingBytes":1.5}']
            for bad in bad_users:
                bs, _, _ = http_exchange(
                    host, port, "POST", "/v1/users", body=bad,
                    headers={"Authorization": "Bearer " + member_secret, "Content-Type": "application/json"},
                )
                expect(bs == 400, "expected 400 for %r, got %s" % (bad, bs))

            # Empty body defaults to 1048576
            u1_st, u1_hdr, u1_body = http_exchange(
                host, port, "POST", "/v1/users", body=b"",
                headers={"Authorization": "Bearer " + member_secret},
            )
            expect(u1_st == 201, "POST /v1/users empty body got %s %r" % (u1_st, u1_body))
            expect(header_values(u1_hdr, "Cache-Control") == ["no-store"], "missing no-store on /v1/users")
            u1 = json.loads(u1_body.decode("utf-8"))
            expect(u1["id"].startswith("usr_") and len(u1["id"]) == 36, "bad user id %r" % u1)
            expect(u1["embedderId"] == member_sub and u1["remainingBytes"] == 1048576 and u1["consumedBytes"] == 0,
                   "unexpected user json %r" % u1)

            # Custom remainingBytes via X-Wormhole-Secret fallback header
            u2_st, _, u2_body = http_exchange(
                host, port, "POST", "/v1/users", body=b'{"remainingBytes":15}',
                headers={"X-Wormhole-Secret": member_secret, "Content-Type": "application/json"},
            )
            expect(u2_st == 201, "POST /v1/users custom got %s %r" % (u2_st, u2_body))
            u2 = json.loads(u2_body.decode("utf-8"))
            expect(u2["remainingBytes"] == 15, "expected remainingBytes=15 got %r" % u2)

            # Member's ownUsers appears in /dashboard/session while global admin lists remain hidden
            _, member_sess2 = get_session_json(host, port, member_cookie, origin=dashboard_origin)
            own_ids = [row["id"] for row in member_sess2.get("ownUsers", [])]
            expect(u1["id"] in own_ids and u2["id"] in own_ids, "ownUsers missing created users: %r" % member_sess2)
            expect("users" not in member_sess2 and "embedders" not in member_sess2, "member saw global directory")

            # 4. POST /v1/sessions validation, cross-embedder isolation, and happy path
            for bad in (b"", b"{", b"{}", b'{"userId":""}', b'{"userId":"x","ttlSeconds":59}', b'{"userId":"x","ttlSeconds":86401}'):
                bs, _, _ = http_exchange(
                    host, port, "POST", "/v1/sessions", body=bad,
                    headers={"Authorization": "Bearer " + member_secret, "Content-Type": "application/json"},
                )
                expect(bs == 400, "expected 400 on /v1/sessions for %r, got %s" % (bad, bs))

            # Cross-embedder isolation: admin cannot mint a session for member's user!
            iso_st, _, iso_body = http_exchange(
                host, port, "POST", "/v1/sessions",
                body=json.dumps({"userId": u1["id"]}).encode("utf-8"),
                headers={"Authorization": "Bearer " + admin_secret, "Content-Type": "application/json"},
            )
            expect(iso_st == 404, "cross-embedder session mint should be 404, got %s %r" % (iso_st, iso_body))

            miss_st, _, _ = http_exchange(
                host, port, "POST", "/v1/sessions",
                body=b'{"userId":"usr_does_not_exist"}',
                headers={"Authorization": "Bearer " + member_secret, "Content-Type": "application/json"},
            )
            expect(miss_st == 404, "missing user should be 404, got %s" % miss_st)

            # Mint sessions for u1 and u2
            s1_st, s1_hdr, s1_body = http_exchange(
                host, port, "POST", "/v1/sessions",
                body=json.dumps({"userId": u1["id"], "ttlSeconds": 1800}).encode("utf-8"),
                headers={"Authorization": "Bearer " + member_secret, "Content-Type": "application/json"},
            )
            expect(s1_st == 201, "POST /v1/sessions got %s %r" % (s1_st, s1_body))
            expect(header_values(s1_hdr, "Cache-Control") == ["no-store"], "missing no-store on /v1/sessions")
            sess1 = json.loads(s1_body.decode("utf-8"))
            tok1 = sess1["token"]
            expect(len(tok1) == 64 and re.fullmatch(r"[0-9a-f]{64}", tok1) is not None, "bad token %r" % tok1)
            expect(sess1["userId"] == u1["id"] and sess1["expiresIn"] == 1800, "bad session meta %r" % sess1)
            expect(re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", sess1["expiresAt"]) is not None,
                   "bad expiresAt %r" % sess1["expiresAt"])
            expected_iframe = "http://%s:%d/frame/?token=%s" % (host, port, tok1)
            expect(sess1["iframeUrl"] == expected_iframe, "iframeUrl %r != %r" % (sess1["iframeUrl"], expected_iframe))

            s2_st, _, s2_body = http_exchange(
                host, port, "POST", "/v1/sessions",
                body=json.dumps({"userId": u2["id"]}).encode("utf-8"),
                headers={"Authorization": "Bearer " + member_secret, "Content-Type": "application/json"},
            )
            expect(s2_st == 201, "POST /v1/sessions u2 got %s" % s2_st)
            tok2 = json.loads(s2_body.decode("utf-8"))["token"]

            # 5. Member starts with embedder balance 0 -> proxy refuses with 403 byte limit!
            p0_st, _, p0_body = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/ten" % tok2)
            expect(p0_st == 403 and b"byte limit" in p0_body, "zero embedder balance got %s %r" % (p0_st, p0_body))

            # 6. Admin balance editing via /dashboard/balance
            # Non-admin -> 403
            na_st, _, _ = http_exchange(
                host, port, "POST", "/dashboard/balance",
                body=urllib.parse.urlencode({"csrf": member_csrf, "subject": member_sub, "balance": "500"}).encode(),
                headers={
                    "Origin": dashboard_origin,
                    "Cookie": "wh_dashboard=" + member_cookie,
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                },
            )
            expect(na_st == 403, "non-admin balance edit should be 403, got %s" % na_st)

            # Missing embedder -> 404
            me_st, _, _ = http_exchange(
                host, port, "POST", "/dashboard/balance",
                body=urllib.parse.urlencode({"csrf": admin_csrf, "subject": "sub-missing", "balance": "500"}).encode(),
                headers={
                    "Origin": dashboard_origin,
                    "Cookie": "wh_dashboard=" + admin_cookie,
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                },
            )
            expect(me_st == 404, "missing embedder balance edit should be 404, got %s" % me_st)

            # Negative balance -> 400
            nb_st, _, _ = http_exchange(
                host, port, "POST", "/dashboard/balance",
                body=urllib.parse.urlencode({"csrf": admin_csrf, "subject": member_sub, "balance": "-5"}).encode(),
                headers={
                    "Origin": dashboard_origin,
                    "Cookie": "wh_dashboard=" + admin_cookie,
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                },
            )
            expect(nb_st == 400, "negative balance edit should be 400, got %s" % nb_st)

            # Admin grants member embedder balance = 5000 (JSON mode)
            bal_st, _, bal_body = http_exchange(
                host, port, "POST", "/dashboard/balance",
                body=urllib.parse.urlencode({"csrf": admin_csrf, "subject": member_sub, "balance": "5000"}).encode(),
                headers={
                    "Origin": dashboard_origin,
                    "Cookie": "wh_dashboard=" + admin_cookie,
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                },
            )
            expect(bal_st == 200, "admin balance edit got %s %r" % (bal_st, bal_body))
            bal_json = json.loads(bal_body.decode("utf-8"))
            expect(
                bal_json.get("ok") is True
                and any(r["subject"] == member_sub and r["balance"] == 5000 for r in bal_json["embedders"]),
                "updated balance missing in %r" % bal_json,
            )

            # 7. Proxying through minted token + metering decrements + 403 at zero user balance
            p1_st, _, p1_body = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/ten" % tok2)
            expect(p1_st == 200 and p1_body == b"0123456789", "first proxy fetch got %s %r" % (p1_st, p1_body))
            # u2 had 15 bytes, consumed 10 -> 5 remaining; second fetch consumes 10 -> floors at 0
            p2_st, _, p2_body = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/ten" % tok2)
            expect(p2_st == 200 and p2_body == b"0123456789", "second proxy fetch got %s %r" % (p2_st, p2_body))
            # Third fetch hits 0 user remaining -> HTTP 403 byte limit!
            p3_st, _, p3_body = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/ten" % tok2)
            expect(p3_st == 403 and b"byte limit" in p3_body, "third proxy fetch should be 403, got %s %r" % (p3_st, p3_body))

            # Verify exact SQLite balances after metering (20 bytes consumed total)
            conn = sqlite3.connect(db_path, timeout=5)
            try:
                u2_row = conn.execute("SELECT remaining, consumed FROM users WHERE id = ?", (u2["id"],)).fetchone()
                emb_row = conn.execute("SELECT balance FROM embedders WHERE id = ?", (member_sub,)).fetchone()
                expect(u2_row == (0, 20), "unexpected u2 ledger %r" % (u2_row,))
                expect(emb_row == (4980,), "unexpected embedder balance %r" % (emb_row,))
            finally:
                conn.close()

            # 8. SSRF refusal on loopback & private addresses even for unrestricted minted session
            with FixtureHandler.lock:
                FixtureHandler.paths.clear()
            for ssrf_target in (
                "http://127.0.0.1:%d/secret" % fixture_port,
                "http://10.0.0.1/internal",
                "http://169.254.169.254/latest/meta-data/",
            ):
                ss_st, _, ss_body = http_exchange(host, port, "GET", "/p/%s/%s" % (tok1, ssrf_target))
                expect(ss_st == 403 and b"address refused" in ss_body, "SSRF target %s got %s %r" % (ssrf_target, ss_st, ss_body))
            with FixtureHandler.lock:
                expect(FixtureHandler.paths == [], "SSRF target reached fixture: %r" % FixtureHandler.paths)

            # 9. Per-session inflight isolation (--inflight 1):
            # Mint a second session (tok1b) for u1 so we have two distinct browse sessions under --inflight 1.
            s1b_st, _, s1b_body = http_exchange(
                host, port, "POST", "/v1/sessions",
                body=json.dumps({"userId": u1["id"]}).encode("utf-8"),
                headers={"Authorization": "Bearer " + member_secret, "Content-Type": "application/json"},
            )
            expect(s1b_st == 201, "POST /v1/sessions tok1b got %s" % s1b_st)
            tok1b = json.loads(s1b_body.decode("utf-8"))["token"]

            FixtureHandler.slow_entered.clear()
            FixtureHandler.slow_release.clear()

            def call_proxy(tok, path):
                return http_exchange(host, port, "GET", "/p/%s/http://fixture.test%s" % (tok, path))

            with ThreadPoolExecutor(max_workers=3) as pool:
                slow_fut = pool.submit(call_proxy, tok1, "/slow")
                expect(FixtureHandler.slow_entered.wait(timeout=5), "slow request never reached fixture")
                try:
                    # Second concurrent request on session A (tok1) must hit 503 busy!
                    busy_st, _, busy_body = call_proxy(tok1, "/fast-a")
                    expect(busy_st == 503 and b"busy" in busy_body, "same-session 2nd request got %s %r" % (busy_st, busy_body))

                    # Concurrent request on session B (tok1b) must succeed with 200!
                    other_st, _, other_body = call_proxy(tok1b, "/fast-b")
                    expect(other_st == 200 and other_body == b"ok:/fast-b",
                           "other-session concurrent request got %s %r" % (other_st, other_body))
                finally:
                    FixtureHandler.slow_release.set()

                slow_st, _, slow_body = slow_fut.result(timeout=8)
                expect(slow_st == 200 and slow_body == b"slow-done", "slow request got %s %r" % (slow_st, slow_body))

            # After slow request finishes and releases slot, session A succeeds again.
            after_st, _, after_body = call_proxy(tok1, "/after")
            expect(after_st == 200 and after_body == b"ok:/after", "post-release session A got %s %r" % (after_st, after_body))
        finally:
            stop_process(proc)


def test_self_hosted_dashboard_forms(binary, token_port):
    with tempfile.TemporaryDirectory() as tmp:
        db_path = str(Path(tmp) / "selfhosted.sqlite")
        args = base_args(db_path, token_port, ["--demo"])
        proc, host, port = start_server(binary, args)
        try:
            remember_admin(db_path, "ada@embedder.test")
            admin_cookie = sign_in(host, port, "admin")
            member_cookie = sign_in(host, port, "member")

            # Static HTML /dashboard/ includes API secret card & admin balance form
            st, _, admin_html_bytes = http_exchange(
                host, port, "GET", "/dashboard/", headers={"Cookie": "wh_dashboard=" + admin_cookie}
            )
            admin_html = admin_html_bytes.decode("utf-8")
            expect(st == 200, "GET /dashboard/ admin got %s" % st)
            expect('id="api-secret"' in admin_html and 'action="/dashboard/secret"' in admin_html,
                   "admin dashboard missing API secret card")
            expect('action="/dashboard/balance"' in admin_html, "admin dashboard missing balance edit form")

            csrf_match = re.search(r'<meta name="csrf" content="([^"]*)"', admin_html)
            expect(csrf_match is not None, "missing csrf meta")
            admin_csrf = csrf_match.group(1)

            # Form mode POST /dashboard/secret returns one-time HTML page with secret and back link
            sec_st, sec_hdr, sec_html_bytes = http_exchange(
                host, port, "POST", "/dashboard/secret",
                body=urllib.parse.urlencode({"csrf": admin_csrf}).encode("utf-8"),
                headers={
                    "Cookie": "wh_dashboard=" + admin_cookie,
                    "Content-Type": "application/x-www-form-urlencoded",
                },
            )
            sec_html = sec_html_bytes.decode("utf-8")
            expect(sec_st == 200, "form POST /dashboard/secret got %s" % sec_st)
            expect(header_values(sec_hdr, "Cache-Control") == ["no-store"], "missing no-store on form secret")
            expect('href="/dashboard/"' in sec_html and "whk_" in sec_html, "form secret page missing secret/link")

            # Form mode POST /dashboard/balance redirects 302 to /dashboard/
            _, member_sess = get_session_json(host, port, member_cookie)
            member_sub = member_sess["embedder"]["subject"]
            bal_st, bal_hdr, _ = http_exchange(
                host, port, "POST", "/dashboard/balance",
                body=urllib.parse.urlencode({"csrf": admin_csrf, "subject": member_sub, "balance": "777"}).encode("utf-8"),
                headers={
                    "Cookie": "wh_dashboard=" + admin_cookie,
                    "Content-Type": "application/x-www-form-urlencoded",
                },
            )
            expect(bal_st == 302 and header_values(bal_hdr, "Location") == ["/dashboard/"],
                   "form POST /dashboard/balance got %s %r" % (bal_st, header_values(bal_hdr, "Location")))
            _, member_sess_after = get_session_json(host, port, member_cookie)
            expect(member_sess_after["embedder"]["balance"] == 777,
                   "form balance edit did not persist: %r" % member_sess_after)
        finally:
            stop_process(proc)


def test_demo_mode_does_not_throttle_v1_sessions(binary, token_port, fixture_port):
    """When --demo is passed alongside /v1/sessions (as in production), minted v1 sessions keep normal inflight (16) and max_body (2 MiB)."""
    with tempfile.TemporaryDirectory() as tmp:
        db_path = str(Path(tmp) / "demo_and_v1.sqlite")
        args = base_args(
            db_path,
            token_port,
            [
                "--demo",
                "--allow",
                "http://fixture.test",
                "--allow",
                "https://fixture.local/slow",
                "--fixture-upstream",
                "http://127.0.0.1:%d" % fixture_port,
            ],
        )
        proc, host, port = start_server(binary, args)
        try:
            remember_admin(db_path, "ada@embedder.test")
            admin_cookie = sign_in(host, port, "admin")
            _, admin_sess = get_session_json(host, port, admin_cookie)
            admin_csrf = admin_sess["csrf"]

            # Generate API secret for admin (admins bypass budgets) and also test non-admin embedder with balance.
            member_cookie = sign_in(host, port, "member")
            _, member_sess = get_session_json(host, port, member_cookie)
            member_csrf = member_sess["csrf"]
            member_sub = member_sess["embedder"]["subject"]

            bal_st, _, _ = http_exchange(
                host, port, "POST", "/dashboard/balance",
                body=urllib.parse.urlencode({"csrf": admin_csrf, "subject": member_sub, "balance": "5000000"}).encode(),
                headers={
                    "Cookie": "wh_dashboard=" + admin_cookie,
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                },
            )
            expect(bal_st == 200, "balance grant failed: %s" % bal_st)

            sec_st, _, sec_body = http_exchange(
                host, port, "POST", "/dashboard/secret",
                body=urllib.parse.urlencode({"csrf": member_csrf}).encode(),
                headers={
                    "Cookie": "wh_dashboard=" + member_cookie,
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                },
            )
            expect(sec_st == 200, "secret gen failed: %s" % sec_st)
            secret = json.loads(sec_body.decode("utf-8"))["secret"]

            u_st, _, u_body = http_exchange(
                host, port, "POST", "/v1/users",
                body=b'{"remainingBytes": 5000000}',
                headers={"Authorization": "Bearer " + secret, "Content-Type": "application/json"},
            )
            expect(u_st == 201, "create user failed: %s" % u_st)
            user_id = json.loads(u_body.decode("utf-8"))["id"]

            s_st, _, s_body = http_exchange(
                host, port, "POST", "/v1/sessions",
                body=json.dumps({"userId": user_id}).encode("utf-8"),
                headers={"Authorization": "Bearer " + secret, "Content-Type": "application/json"},
            )
            expect(s_st == 201, "create session failed: %s" % s_st)
            v1_tok = json.loads(s_body.decode("utf-8"))["token"]

            # 1. Minted v1 session can fetch > 256 KiB (300 KiB).
            lg_st, _, lg_body = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/large" % v1_tok)
            expect(lg_st == 200 and len(lg_body) == 300 * 1024, "v1 large fetch failed under --demo: %s len=%d" % (lg_st, len(lg_body)))

            # 2. Minted v1 session allows concurrent fetches (> 1 inflight) on the SAME token!
            FixtureHandler.slow_entered.clear()
            FixtureHandler.slow_release.clear()
            with ThreadPoolExecutor(max_workers=2) as pool:
                slow_fut = pool.submit(http_exchange, host, port, "GET", "/p/%s/http://fixture.test/slow" % v1_tok)
                expect(FixtureHandler.slow_entered.wait(timeout=5), "slow request never entered")
                try:
                    c2_st, _, c2_body = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/ten" % v1_tok)
                    expect(c2_st == 200 and c2_body == b"0123456789", "v1 same-session 2nd concurrent fetch blocked under --demo: %s %r" % (c2_st, c2_body))
                finally:
                    FixtureHandler.slow_release.set()
                slow_st, _, slow_body = slow_fut.result(timeout=8)
                expect(slow_st == 200 and slow_body == b"slow-done", "slow failed: %s" % slow_st)

            # 3. Built-in demo token remains capped at 1 in-flight even though v1_tok allows concurrency!
            FixtureHandler.slow_entered.clear()
            FixtureHandler.slow_release.clear()
            with ThreadPoolExecutor(max_workers=2) as pool:
                demo_slow = pool.submit(http_exchange, host, port, "GET", "/p/demo/https://fixture.local/slow")
                expect(FixtureHandler.slow_entered.wait(timeout=5), "demo slow request never entered")
                try:
                    demo_busy_st, _, demo_busy_body = http_exchange(
                        host, port, "GET", "/p/demo/https://fixture.local/page"
                    )
                    expect(
                        demo_busy_st == 503 and b"busy" in demo_busy_body,
                        "demo 2nd concurrent request should be 503 busy, got %s %r" % (demo_busy_st, demo_busy_body),
                    )
                finally:
                    FixtureHandler.slow_release.set()
                ds_st, _, ds_body = demo_slow.result(timeout=8)
                expect(ds_st == 200 and ds_body == b"slow-done", "demo slow failed: %s" % ds_st)

            # 4. Demo token refuses non-allowlisted targets.
            d_ext_st, _, _ = http_exchange(host, port, "GET", "/p/demo/https://example.com/")
            expect(d_ext_st == 403, "demo token was allowed non-allowlisted target: %s" % d_ext_st)
        finally:
            stop_process(proc)


def main():
    if len(sys.argv) != 2:
        print("usage: v1_api_test.py WORMHOLE", file=sys.stderr)
        return 2
    binary = str(Path(sys.argv[1]).resolve())
    if not Path(binary).is_file():
        print("missing binary %s" % binary, file=sys.stderr)
        return 1

    TokenHandler.tokens = {
        "admin": (AUTH_FIXTURES / "admin.jwt").read_text(encoding="utf-8").strip(),
        "member": (AUTH_FIXTURES / "member.jwt").read_text(encoding="utf-8").strip(),
    }
    token_server = ThreadingHTTPServer(("127.0.0.1", 0), TokenHandler)
    token_thread = threading.Thread(target=token_server.serve_forever, daemon=True)
    token_thread.start()

    fixture_server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
    fixture_thread = threading.Thread(target=fixture_server.serve_forever, daemon=True)
    fixture_thread.start()

    try:
        test_v1_end_to_end(binary, token_server.server_address[1], fixture_server.server_address[1])
        print("v1_end_to_end ok")
        test_self_hosted_dashboard_forms(binary, token_server.server_address[1])
        print("self_hosted_dashboard_forms ok")
        test_demo_mode_does_not_throttle_v1_sessions(binary, token_server.server_address[1], fixture_server.server_address[1])
        print("demo_mode_v1_isolation ok")
        print("v1_api_test: PASS")
        return 0
    finally:
        token_server.shutdown()
        token_server.server_close()
        fixture_server.shutdown()
        fixture_server.server_close()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)
