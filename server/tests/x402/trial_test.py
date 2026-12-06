"""HTTP integration tests for Operator Trial enforcement:
once-per-account activation via POST /dashboard/trial, /dashboard/session & /dashboard/ UI state,
byte cutoff (trialBytes), time expiry (trialDurationSeconds), v1 audio/video media blocking
(trialMediaBlocked), v2 tunnel expiry/byte cutoff, admin exemption, and paid x402 top-ups.
"""

import base64
import hashlib
import http.client
import json
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
WEB = ROOT / "web"
AUTH_FIXTURES = ROOT / "server" / "tests" / "auth" / "fixtures"
TOPUP_HELPER = WEB / "dashboard" / "topup.mjs"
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


def http_exchange(host, port, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection(host, port, timeout=10)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        res = conn.getresponse()
        data = res.read()
        return res.status, res.getheaders(), data
    finally:
        conn.close()


def header_values(headers, name):
    return [v for k, v in headers if k.lower() == name.lower()]


def set_cookie(headers, name):
    for val in header_values(headers, "Set-Cookie"):
        pair = val.split(";", 1)[0]
        if "=" not in pair:
            continue
        k, v = pair.split("=", 1)
        if k.strip() == name:
            return v
    return ""


class TokenHandler(BaseHTTPRequestHandler):
    tokens = {}

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8")
        params = urllib.parse.parse_qs(raw)
        code = (params.get("code") or [""])[0]
        token = TokenHandler.tokens.get(code)
        body = json.dumps({"id_token": token}).encode("utf-8") if token else b'{"error":"unknown_code"}'
        self.send_response(200 if token else 400)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        return


class FixtureHandler(BaseHTTPRequestHandler):
    paths = []
    lock = threading.Lock()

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
        if path == "/ten":
            self.send_fixed(200, "text/plain; charset=utf-8", b"0123456789")
            return
        if path == "/page":
            self.send_fixed(200, "text/html; charset=utf-8", b"<p>ok</p>")
            return
        if path == "/video.mp4":
            self.send_fixed(200, "video/mp4", b"0123456789abcdef")
            return
        if path == "/audio.mp3":
            self.send_fixed(200, "audio/mpeg", b"0123456789")
            return
        self.send_fixed(200, "text/plain; charset=utf-8", b"ok")

    def log_message(self, fmt, *args):
        return


def remember_admin(db_path, entry):
    conn = sqlite3.connect(db_path, timeout=5)
    try:
        conn.execute("INSERT OR IGNORE INTO admins (entry) VALUES (?)", (entry.lower() if "@" in entry else entry,))
        conn.commit()
    finally:
        conn.close()


def sign_in_and_mint_session(host, port, code="member", origin=None, user_bytes=1000000):
    st, hdr, _ = http_exchange(host, port, "GET", "/auth/google")
    expect(st == 302, "oauth start failed: %s" % st)
    state = set_cookie(hdr, "wh_oauth_state")
    cb_st, cb_hdr, _ = http_exchange(
        host,
        port,
        "GET",
        "/auth/google/callback?" + urllib.parse.urlencode({"code": code, "state": state}),
        headers={"Cookie": "wh_oauth_state=" + state},
    )
    expect(cb_st == 302, "oauth callback failed: %s" % cb_st)
    cookie = set_cookie(cb_hdr, "wh_dashboard")
    expect(cookie != "", "missing wh_dashboard cookie")

    sess_headers = {"Cookie": "wh_dashboard=" + cookie, "Accept": "application/json"}
    if origin:
        sess_headers["Origin"] = origin
    s_st, _, s_body = http_exchange(host, port, "GET", "/dashboard/session", headers=sess_headers)
    expect(s_st == 200, "GET /dashboard/session got %s" % s_st)
    sess = json.loads(s_body.decode("utf-8"))
    csrf = sess["csrf"]

    post_headers = {
        "Cookie": "wh_dashboard=" + cookie,
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json",
    }
    if origin:
        post_headers["Origin"] = origin
    sec_st, _, sec_body = http_exchange(
        host,
        port,
        "POST",
        "/dashboard/secret",
        body=urllib.parse.urlencode({"csrf": csrf}).encode("utf-8"),
        headers=post_headers,
    )
    expect(sec_st == 200, "POST /dashboard/secret got %s" % sec_st)
    secret = json.loads(sec_body.decode("utf-8"))["secret"]

    u_st, _, u_body = http_exchange(
        host,
        port,
        "POST",
        "/v1/users",
        body=json.dumps({"remainingBytes": user_bytes}).encode("utf-8"),
        headers={"Authorization": "Bearer " + secret, "Content-Type": "application/json"},
    )
    expect(u_st == 201, "POST /v1/users got %s %r" % (u_st, u_body))
    user_id = json.loads(u_body.decode("utf-8"))["id"]

    tok_st, _, tok_body = http_exchange(
        host,
        port,
        "POST",
        "/v1/sessions",
        body=json.dumps({"userId": user_id}).encode("utf-8"),
        headers={"Authorization": "Bearer " + secret, "Content-Type": "application/json"},
    )
    expect(tok_st == 201, "POST /v1/sessions got %s %r" % (tok_st, tok_body))
    browse_token = json.loads(tok_body.decode("utf-8"))["token"]
    return cookie, csrf, secret, sess, browse_token


def run_node_helper(script):
    node = shutil.which("node")
    expect(node is not None, "node is required to run top-up helper tests")
    completed = subprocess.run(
        [node, "--input-type=module", "-e", script],
        capture_output=True,
        text=True,
        timeout=20,
    )
    if completed.returncode != 0:
        raise AssertionError("node helper failed: stdout=%r stderr=%r" % (completed.stdout, completed.stderr))
    return json.loads(completed.stdout.strip())


def raw_ws_upgrade_status(host, port, path):
    key = base64.b64encode(b"0123456789abcdef").decode("ascii")
    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "Sec-WebSocket-Protocol: wormhole-tunnel-v2\r\n\r\n"
    ).encode("ascii")
    with socket.create_connection((host, port), timeout=5) as sock:
        sock.sendall(req)
        raw = sock.recv(4096).decode("utf-8", "replace")
    status_line = raw.split("\r\n", 1)[0]
    code = int(status_line.split()[1])
    return code, raw


def base_args(db_path, token_port, fixture_port, extra):
    return [
        "--listen",
        "127.0.0.1:0",
        "--public-origin",
        "http://127.0.0.1:0",
        "--db",
        db_path,
        "--web",
        str(WEB),
        "--allow",
        "http://fixture.test",
        "--fixture-upstream",
        "http://127.0.0.1:%d" % fixture_port,
        "--session",
        "seed-tok,seed-usr,seed-emb,1000",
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


def test_trial_activation_bytes_media_and_topup(binary, token_port, fixture_port):
    with tempfile.TemporaryDirectory() as tmp:
        db_path = str(Path(tmp) / "trial_bytes.sqlite")
        extra = [
            "--trial-duration-seconds",
            "60",
            "--trial-bytes",
            "35",
            "--x402-amount",
            "1000",
            "--x402-bytes-per-unit",
            "1000",
        ]
        proc, host, port = start_server(binary, base_args(db_path, token_port, fixture_port, extra))
        try:
            remember_admin(db_path, "ada@embedder.test")
            admin_cookie, _, _, _, admin_tok = sign_in_and_mint_session(host, port, code="admin")
            member_cookie, member_csrf, member_secret, member_sess, member_tok = sign_in_and_mint_session(
                host, port, code="member"
            )

            # 1. Eligible state in /dashboard/session and self-hosted /dashboard/ HTML
            trial_meta = member_sess["embedder"].get("trial") or {}
            expect(
                trial_meta.get("status") == "eligible"
                and trial_meta.get("eligible") is True
                and trial_meta.get("active") is False
                and trial_meta.get("ended") is False
                and trial_meta.get("totalBytes") == 35
                and trial_meta.get("durationSeconds") == 60
                and trial_meta.get("mediaBlocked") is True,
                "unexpected initial trial meta: %r" % trial_meta,
            )

            dash_st, _, dash_html = http_exchange(
                host, port, "GET", "/dashboard/", headers={"Cookie": "wh_dashboard=" + member_cookie}
            )
            expect(dash_st == 200 and b'action="/dashboard/trial"' in dash_html and b"Start free trial" in dash_html,
                   "self-hosted dashboard missing trial start form")

            # Before trial activation, member (balance=0) gets 403 byte limit
            pre_st, _, pre_body = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/ten" % member_tok)
            expect(pre_st == 403 and b"byte limit" in pre_body, "pre-trial fetch expected 403, got %s %r" % (pre_st, pre_body))

            # Admin with balance=0 sees not_applicable and bypasses both balance and media blocking
            ad_st, _, ad_sess_body = http_exchange(
                host, port, "GET", "/dashboard/session",
                headers={"Cookie": "wh_dashboard=" + admin_cookie, "Accept": "application/json"},
            )
            ad_sess = json.loads(ad_sess_body.decode("utf-8"))
            expect(ad_st == 200 and ad_sess["embedder"]["trial"]["status"] == "not_applicable",
                   "admin trial status mismatch: %r" % ad_sess["embedder"]["trial"])
            av_st, _, av_body = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/video.mp4" % admin_tok)
            expect(av_st == 200 and av_body == b"0123456789abcdef", "admin video blocked: %s" % av_st)

            # 2. Activate trial via POST /dashboard/trial (wrong CSRF -> 403, valid -> 200)
            bad_csrf_st, _, _ = http_exchange(
                host,
                port,
                "POST",
                "/dashboard/trial",
                body=b"csrf=wrong",
                headers={
                    "Cookie": "wh_dashboard=" + member_cookie,
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                },
            )
            expect(bad_csrf_st == 403, "bad CSRF on /dashboard/trial got %s" % bad_csrf_st)

            act_st, _, act_body = http_exchange(
                host,
                port,
                "POST",
                "/dashboard/trial",
                body=urllib.parse.urlencode({"csrf": member_csrf}).encode("utf-8"),
                headers={
                    "Cookie": "wh_dashboard=" + member_cookie,
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                },
            )
            expect(act_st == 200, "POST /dashboard/trial failed: %s %r" % (act_st, act_body))
            act_json = json.loads(act_body.decode("utf-8"))
            t_active = act_json["embedder"]["trial"]
            expect(
                t_active["status"] == "active"
                and t_active["eligible"] is False
                and t_active["active"] is True
                and t_active["remainingBytes"] == 35
                and t_active["remainingSeconds"] > 0,
                "active trial mismatch: %r" % t_active,
            )

            # Second activation attempt -> 409 Conflict (once per account)
            dup_st, _, _ = http_exchange(
                host,
                port,
                "POST",
                "/dashboard/trial",
                body=urllib.parse.urlencode({"csrf": member_csrf}).encode("utf-8"),
                headers={
                    "Cookie": "wh_dashboard=" + member_cookie,
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                },
            )
            expect(dup_st == 409, "duplicate /dashboard/trial expected 409, got %s" % dup_st)

            # 3. Media blocking on v1 (audio/mpeg and video/mp4 blocked with 403; text/html + text/plain allowed)
            # audio/mpeg is 10 bytes -> blocked with 403, debits 10 bytes (35 -> 25 remaining)
            au_st, _, au_body = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/audio.mp3" % member_tok)
            expect(au_st == 403 and b"Audio and video" in au_body, "audio not blocked: %s %r" % (au_st, au_body))

            # video/mp4 is 16 bytes -> blocked with 403, debits 16 bytes (25 -> 9 remaining)
            vid_st, _, vid_body = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/video.mp4" % member_tok)
            expect(vid_st == 403 and b"Audio and video" in vid_body, "video not blocked: %s %r" % (vid_st, vid_body))

            # text/plain /ten (10 bytes) succeeds (200) and exhausts remaining 9 -> 0 bytes!
            p1_st, _, p1_body = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/ten" % member_tok)
            expect(p1_st == 200 and p1_body == b"0123456789", "trial text fetch failed: %s %r" % (p1_st, p1_body))

            # 4. Byte cutoff: next request refuses with 403 without dialing upstream
            with FixtureHandler.lock:
                FixtureHandler.paths.clear()
            cut_st, _, cut_body = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/page" % member_tok)
            expect(cut_st == 403 and b"byte limit" in cut_body, "post-exhaustion expected 403, got %s %r" % (cut_st, cut_body))
            with FixtureHandler.lock:
                expect(FixtureHandler.paths == [], "exhausted trial dialed upstream: %r" % FixtureHandler.paths)

            ex_st, _, ex_body = http_exchange(
                host, port, "GET", "/dashboard/session",
                headers={"Cookie": "wh_dashboard=" + member_cookie, "Accept": "application/json"},
            )
            ex_sess = json.loads(ex_body.decode("utf-8"))
            expect(
                ex_st == 200
                and ex_sess["embedder"]["trial"]["status"] == "exhausted"
                and ex_sess["embedder"]["trial"]["ended"] is True
                and ex_sess["embedder"]["trial"]["remainingBytes"] == 0,
                "expected exhausted trial status: %r" % ex_sess["embedder"]["trial"],
            )

            # Cannot restart after exhaustion
            re_st, _, _ = http_exchange(
                host,
                port,
                "POST",
                "/dashboard/trial",
                body=urllib.parse.urlencode({"csrf": member_csrf}).encode("utf-8"),
                headers={
                    "Cookie": "wh_dashboard=" + member_cookie,
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                },
            )
            expect(re_st == 409, "re-starting exhausted trial expected 409, got %s" % re_st)

            # 5. Paid x402 top-up restores access and allows audio/video streams!
            origin = "http://%s:%d" % (host, port)
            topup = run_node_helper(
                f"""
                import {{ performTopup, createDevSigner }} from {json.dumps(TOPUP_HELPER.as_uri())};
                const res = await performTopup({{
                  origin: {json.dumps(origin)},
                  secret: {json.dumps(member_secret)},
                  plan: "operator",
                  signer: createDevSigner(),
                }});
                console.log(JSON.stringify(res));
                """
            )
            expect(topup["ok"] is True and topup["status"] == 200, "x402 topup failed: %r" % topup)

            paid_st, _, paid_body = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/video.mp4" % member_tok)
            expect(paid_st == 200 and paid_body == b"0123456789abcdef",
                   "paid account video failed: %s %r" % (paid_st, paid_body))

            after_topup_st, _, after_topup_body = http_exchange(
                host, port, "GET", "/dashboard/session",
                headers={"Cookie": "wh_dashboard=" + member_cookie, "Accept": "application/json"},
            )
            after_topup = json.loads(after_topup_body.decode("utf-8"))
            expect(
                after_topup_st == 200
                and after_topup["embedder"]["balance"] > 0
                and after_topup["embedder"]["trial"]["status"] == "not_applicable",
                "post-topup trial status mismatch: %r" % after_topup["embedder"],
            )
        finally:
            stop_process(proc)


def test_trial_time_expiry_and_no_media_block(binary, token_port, fixture_port):
    with tempfile.TemporaryDirectory() as tmp:
        db_path = str(Path(tmp) / "trial_time.sqlite")
        extra = [
            "--trial-duration-seconds",
            "1",
            "--trial-bytes",
            "40000000",
            "--no-trial-media-blocked",
        ]
        proc, host, port = start_server(binary, base_args(db_path, token_port, fixture_port, extra))
        try:
            member_cookie, member_csrf, _, _, member_tok = sign_in_and_mint_session(host, port, code="member")

            act_st, _, act_body = http_exchange(
                host,
                port,
                "POST",
                "/dashboard/trial",
                body=urllib.parse.urlencode({"csrf": member_csrf}).encode("utf-8"),
                headers={
                    "Cookie": "wh_dashboard=" + member_cookie,
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                },
            )
            expect(act_st == 200, "trial start failed: %s %r" % (act_st, act_body))
            act_json = json.loads(act_body.decode("utf-8"))
            expect(act_json["embedder"]["trial"]["mediaBlocked"] is False, "expected mediaBlocked=False")

            # With --no-trial-media-blocked, video/mp4 is allowed during active trial
            vid_st, _, vid_body = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/video.mp4" % member_tok)
            expect(vid_st == 200 and vid_body == b"0123456789abcdef", "video failed with --no-trial-media-blocked: %s" % vid_st)

            # Wait past the 1-second trial duration
            time.sleep(1.15)

            with FixtureHandler.lock:
                FixtureHandler.paths.clear()
            exp_st, _, exp_body = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/ten" % member_tok)
            expect(exp_st == 403 and b"Trial time limit expired" in exp_body,
                   "expired trial expected 403 time limit, got %s %r" % (exp_st, exp_body))
            with FixtureHandler.lock:
                expect(FixtureHandler.paths == [], "expired trial dialed upstream: %r" % FixtureHandler.paths)

            # Tunnel /t/ also rejects expired trial with 403
            tun_code, tun_raw = raw_ws_upgrade_status(host, port, "/t/%s/fixture.test:%d" % (member_tok, fixture_port))
            expect(tun_code == 403 and "TRIAL_EXPIRED" in tun_raw,
                   "expired trial tunnel expected 403 TRIAL_EXPIRED, got %s %r" % (tun_code, tun_raw))

            # /dashboard/session shows expired and trial cannot be restarted
            ds_st, _, ds_body = http_exchange(
                host, port, "GET", "/dashboard/session",
                headers={"Cookie": "wh_dashboard=" + member_cookie, "Accept": "application/json"},
            )
            ds = json.loads(ds_body.decode("utf-8"))
            expect(
                ds_st == 200
                and ds["embedder"]["trial"]["status"] == "expired"
                and ds["embedder"]["trial"]["ended"] is True
                and ds["embedder"]["trial"]["active"] is False,
                "expected expired trial status: %r" % ds["embedder"]["trial"],
            )

            dup_st, _, _ = http_exchange(
                host,
                port,
                "POST",
                "/dashboard/trial",
                body=urllib.parse.urlencode({"csrf": member_csrf}).encode("utf-8"),
                headers={
                    "Cookie": "wh_dashboard=" + member_cookie,
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                },
            )
            expect(dup_st == 409, "restart after expiry expected 409, got %s" % dup_st)
        finally:
            stop_process(proc)


def main():
    if len(sys.argv) != 2:
        print("usage: trial_test.py WORMHOLE", file=sys.stderr)
        return 2
    binary = str(Path(sys.argv[1]).resolve())
    TokenHandler.tokens = {
        "admin": (AUTH_FIXTURES / "admin.jwt").read_text(encoding="utf-8").strip(),
        "member": (AUTH_FIXTURES / "member.jwt").read_text(encoding="utf-8").strip(),
    }
    token_server = ThreadingHTTPServer(("127.0.0.1", 0), TokenHandler)
    threading.Thread(target=token_server.serve_forever, daemon=True).start()
    fixture_server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
    threading.Thread(target=fixture_server.serve_forever, daemon=True).start()
    try:
        test_trial_activation_bytes_media_and_topup(
            binary, token_server.server_address[1], fixture_server.server_address[1]
        )
        print("trial_activation_bytes_media_topup ok")
        test_trial_time_expiry_and_no_media_block(
            binary, token_server.server_address[1], fixture_server.server_address[1]
        )
        print("trial_time_expiry ok")
        print("trial_test.py: PASS")
        return 0
    finally:
        token_server.shutdown()
        token_server.server_close()
        fixture_server.shutdown()
        fixture_server.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
