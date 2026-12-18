"""Integration tests for Milestone 2: custom-domain serving (path-rewrite + dedicated subdomain,
DNS TXT & HTTP challenge verification, encoded target segments, strict host enforcement,
blocked /dashboard /admin /auth /v1 on custom domains, Cookie/Authorization stripping, and
internal Caddy on-demand TLS check)."""

import base64
import hashlib
import http.client
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


ROOT = Path(__file__).resolve().parents[3]
WEB = ROOT / "web"
AUTH_FIXTURES = ROOT / "server" / "tests" / "auth" / "fixtures"


def expect(condition, message):
    if not condition:
        raise AssertionError(message)


def b64url_encode(text):
    return base64.urlsafe_b64encode(text.encode("utf-8")).decode("ascii").rstrip("=")


def b64url_decode(text):
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad).decode("utf-8")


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
    expect(len(parts) == 3, f"bad listen line: {line!r}")
    return proc, parts[1], int(parts[2])


def http_exchange(host, port, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection(host, port, timeout=10)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, resp.getheaders(), data
    finally:
        conn.close()


def header_values(headers, name):
    low = name.lower()
    return [v for k, v in headers if k.lower() == low]


def set_cookie_val(headers, name):
    for value in header_values(headers, "Set-Cookie"):
        pair = value.split(";", 1)[0]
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
        tok = TokenHandler.tokens.get(code)
        if tok is None:
            status = 400
            body = b'{"error":"unknown_code"}'
        else:
            status = 200
            body = json.dumps({"id_token": tok}).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        return


class UpstreamFixture(BaseHTTPRequestHandler):
    lock = threading.Lock()
    records = []

    def do_GET(self):
        with self.lock:
            UpstreamFixture.records.append(
                {
                    "host": self.headers.get("Host", ""),
                    "path": self.path,
                    "cookie": self.headers.get("Cookie", ""),
                    "authorization": self.headers.get("Authorization", ""),
                }
            )
        path_only = self.path.split("?", 1)[0]
        if path_only == "/page":
            body = (
                b'<!DOCTYPE html><html><head><link rel="stylesheet" href="/style.css"></head>'
                b'<body><a href="/next?x=1#frag">fixture-custom-ok</a></body></html>'
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if path_only == "/style.css":
            body = b"body{background:url('/bg.png')}"
            self.send_response(200)
            self.send_header("Content-Type", "text/css; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if path_only == "/redirect":
            body = b"redirecting"
            self.send_response(302)
            self.send_header("Location", "http://93.184.216.34/landed?ok=1#top")
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if path_only == "/search":
            body = ("query=" + self.path).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = b"ok-plain"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        return


class ChallengeHandler(BaseHTTPRequestHandler):
    responses = {}

    def do_GET(self):
        host = (self.headers.get("Host") or "").lower()
        key = (host, self.path)
        if key in ChallengeHandler.responses:
            body = ChallengeHandler.responses[key].encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = b"not found"
        self.send_response(404)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        return


def remember_admin(db_path, entry):
    conn = sqlite3.connect(db_path, timeout=5)
    try:
        conn.execute("INSERT OR IGNORE INTO admins (entry) VALUES (?)", (entry.lower() if "@" in entry else entry,))
        conn.commit()
    finally:
        conn.close()


def sign_in(host, port, code):
    st, hdrs, _ = http_exchange(host, port, "GET", "/auth/google")
    expect(st == 302, f"oauth start failed: {st}")
    state = set_cookie_val(hdrs, "wh_oauth_state")
    expect(state != "", "missing wh_oauth_state")
    cb = "/auth/google/callback?" + urllib.parse.urlencode({"code": code, "state": state})
    cb_st, cb_hdrs, _ = http_exchange(host, port, "GET", cb, headers={"Cookie": "wh_oauth_state=" + state})
    expect(cb_st == 302, f"oauth callback failed: {cb_st}")
    cookie = set_cookie_val(cb_hdrs, "wh_dashboard")
    expect(cookie != "", "missing wh_dashboard")
    return cookie


def dash_get(host, port, cookie, origin):
    st, _, body = http_exchange(
        host, port, "GET", "/dashboard/session",
        headers={"Cookie": "wh_dashboard=" + cookie, "Origin": origin, "Accept": "application/json"},
    )
    expect(st == 200, f"GET /dashboard/session got {st} {body!r}")
    return json.loads(body.decode("utf-8"))


def dash_post(host, port, path, cookie, origin, fields):
    return http_exchange(
        host, port, "POST", path,
        body=urllib.parse.urlencode(fields).encode("utf-8"),
        headers={
            "Cookie": "wh_dashboard=" + cookie,
            "Origin": origin,
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        },
    )


def ws_upgrade_probe(host, port, path, extra_headers=None, subprotocol="wormhole-tunnel-mux-v1"):
    sock = socket.create_connection((host, port), timeout=5)
    sock.settimeout(5)
    try:
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected_accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode("ascii")).digest()).decode("ascii")
        host_hdr = (extra_headers or {}).get("Host") or (extra_headers or {}).get("host") or f"{host}:{port}"
        lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {host_hdr}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {key}",
            "Sec-WebSocket-Version: 13",
        ]
        if subprotocol:
            lines.append(f"Sec-WebSocket-Protocol: {subprotocol}")
        for k, v in (extra_headers or {}).items():
            if k.lower() == "host":
                continue
            lines.append(f"{k}: {v}")
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
        head = buf.split(b"\r\n\r\n", 1)[0].decode("ascii", errors="replace").split("\r\n")
        status = int(head[0].split(" ", 2)[1])
        hdrs = {}
        for line in head[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                hdrs[k.strip().lower()] = v.strip()
        if status == 101:
            expect(hdrs.get("sec-websocket-accept") == expected_accept, f"bad ws accept: {hdrs}")
        return status, hdrs
    finally:
        try:
            sock.close()
        except OSError:
            pass


def mint_session_raw(host, port, secret, user_id, req_host=None):
    payload = {"userId": user_id}
    if req_host is not None:
        payload["host"] = req_host
    return http_exchange(
        host, port, "POST", "/v1/sessions",
        body=json.dumps(payload).encode("utf-8"),
        headers={"Authorization": "Bearer " + secret, "Content-Type": "application/json"},
    )


def mint_user_and_session(host, port, secret, req_host=None):
    u_st, _, u_body = http_exchange(
        host, port, "POST", "/v1/users",
        body=b'{"remainingBytes": 1048576}',
        headers={"Authorization": "Bearer " + secret, "Content-Type": "application/json"},
    )
    expect(u_st == 201, f"POST /v1/users got {u_st} {u_body!r}")
    user_id = json.loads(u_body)["id"]
    s_st, _, s_body = mint_session_raw(host, port, secret, user_id, req_host=req_host)
    expect(s_st == 201, f"POST /v1/sessions got {s_st} {s_body!r}")
    return json.loads(s_body)


def run_tests(binary, token_port, upstream_port, challenge_port):
    dashboard_origin = "https://wormhole.internetbowser.com"
    tls_token = "tls_secret_check_123"
    with tempfile.TemporaryDirectory() as tmp:
        db_path = os.path.join(tmp, "custom.sqlite")
        dns_file = os.path.join(tmp, "dns_txt.txt")
        Path(dns_file).write_text("# empty initially\n", encoding="utf-8")

        args = [
            "--demo",
            "--listen", "127.0.0.1:0",
            "--public-origin", "http://127.0.0.1:0",
            "--dashboard-origin", dashboard_origin,
            "--db", db_path,
            "--web", str(WEB),
            "--allow", "http://fixture.test",
            "--fixture-upstream", f"http://127.0.0.1:{upstream_port}",
            "--trust-proxy", "127.0.0.0/8",
            "--google-client-id", "test-client",
            "--google-client-secret", "test-secret",
            "--oauth-token-url", f"http://127.0.0.1:{token_port}/token",
            "--oauth-jwks-file", str(AUTH_FIXTURES / "jwks.json"),
            "--verify-dns-file", dns_file,
            "--verify-http-origin", f"http://127.0.0.1:{challenge_port}",
            "--tls-check-token", tls_token,
        ]
        proc, host, port = start_server(binary, args)
        try:
            remember_admin(db_path, "ada@embedder.test")
            admin_cookie = sign_in(host, port, "admin")
            member_cookie = sign_in(host, port, "member")

            admin_sess = dash_get(host, port, admin_cookie, dashboard_origin)
            member_sess = dash_get(host, port, member_cookie, dashboard_origin)
            admin_csrf = admin_sess["csrf"]
            member_csrf = member_sess["csrf"]
            member_sub = member_sess["embedder"]["subject"]

            # Fund member embedder so its proxy sessions can fetch
            st, _, _ = dash_post(host, port, "/dashboard/balance", admin_cookie, dashboard_origin,
                                 {"csrf": admin_csrf, "subject": member_sub, "balance": "5000000"})
            expect(st == 200, f"grant balance got {st}")

            # Generate API secrets for both embedders
            st, _, body = dash_post(host, port, "/dashboard/secret", admin_cookie, dashboard_origin, {"csrf": admin_csrf})
            expect(st == 200, f"admin secret got {st}")
            admin_secret = json.loads(body)["secret"]

            st, _, body = dash_post(host, port, "/dashboard/secret", member_cookie, dashboard_origin, {"csrf": member_csrf})
            expect(st == 200, f"member secret got {st}")
            member_secret = json.loads(body)["secret"]

            # CORS preflight works on /dashboard/domain and /dashboard/domain/verify
            for path in ("/dashboard/domain", "/dashboard/domain/verify"):
                opt_st, opt_hdrs, _ = http_exchange(host, port, "OPTIONS", path, headers={"Origin": dashboard_origin})
                expect(opt_st == 204 and header_values(opt_hdrs, "Access-Control-Allow-Origin") == [dashboard_origin],
                       f"OPTIONS {path} failed: {opt_st} {opt_hdrs}")

            # 1. Validation rejections on /dashboard/domain
            for bad_fields in (
                {"csrf": member_csrf, "mode": "path_rewrite", "host": "embedder-a.test", "prefix": ""},
                {"csrf": member_csrf, "mode": "path_rewrite", "host": "embedder-a.test", "prefix": "/dashboard"},
                {"csrf": member_csrf, "mode": "path_rewrite", "host": "embedder-a.test", "prefix": "/p"},
                {"csrf": member_csrf, "mode": "subdomain", "host": "127.0.0.1"},
                {"csrf": member_csrf, "mode": "subdomain", "host": "localhost"},
                {"csrf": member_csrf, "mode": "subdomain", "host": "wormhole.internetbowser.com"},
            ):
                bst, _, bbody = dash_post(host, port, "/dashboard/domain", member_cookie, dashboard_origin, bad_fields)
                expect(bst == 400, f"expected 400 for {bad_fields}, got {bst} {bbody!r}")

            # 2. Member configures path-rewrite base https://embedder-a.test/portal (encoded targets ON)
            st, _, body = dash_post(
                host, port, "/dashboard/domain", member_cookie, dashboard_origin,
                {
                    "csrf": member_csrf,
                    "action": "save",
                    "mode": "path_rewrite",
                    "host": "embedder-a.test",
                    "prefix": "/portal",
                    "encodeTargets": "1",
                },
            )
            expect(st == 200, f"save path_rewrite got {st} {body!r}")
            cd_a = json.loads(body)["embedder"]["customDomain"]
            expect(cd_a["mode"] == "path_rewrite" and cd_a["host"] == "embedder-a.test"
                   and cd_a["prefix"] == "/portal" and cd_a["verified"] is False
                   and cd_a["encodeTargets"] is True and cd_a["verifyToken"].startswith("whv_"),
                   f"unexpected pending path_rewrite state: {cd_a!r}")

            # Unverified custom domain must be blocked on proxy/frame AND dashboard, and NOT used for iframeUrl yet.
            st, _, _ = http_exchange(host, port, "GET", "/portal/frame/",
                                     headers={"X-Forwarded-Host": "embedder-a.test", "X-Forwarded-Proto": "https"})
            expect(st == 403, f"unverified custom domain should be 403, got {st}")

            pre_sess = mint_user_and_session(host, port, member_secret)
            expect(pre_sess["iframeUrl"].startswith(f"http://{host}:{port}/frame/?token="),
                   f"unverified domain leaked into iframeUrl: {pre_sess['iframeUrl']!r}")

            # Verify fails before HTTP challenge is served
            vst, _, _ = dash_post(host, port, "/dashboard/domain/verify", member_cookie, dashboard_origin,
                                  {"csrf": member_csrf, "method": "http"})
            expect(vst == 422, f"expected 422 before HTTP challenge published, got {vst}")

            # Publish HTTP challenge and verify!
            ChallengeHandler.responses[("embedder-a.test", "/.well-known/wormhole-verify.txt")] = cd_a["txtRecordValue"]
            vst, _, vbody = dash_post(host, port, "/dashboard/domain/verify", member_cookie, dashboard_origin,
                                      {"csrf": member_csrf, "method": "http"})
            expect(vst == 200, f"HTTP challenge verify failed: {vst} {vbody!r}")
            expect(json.loads(vbody)["embedder"]["customDomain"]["verified"] is True, "path_rewrite not verified")

            # Conflict: admin cannot claim embedder-a.test now that member verified it
            cst, _, _ = dash_post(
                host, port, "/dashboard/domain", admin_cookie, dashboard_origin,
                {"csrf": admin_csrf, "mode": "subdomain", "host": "embedder-a.test"},
            )
            expect(cst == 409, f"expected 409 on verified host conflict, got {cst}")

            # 3. Admin configures dedicated subdomain browse.embedder-b.test and verifies via DNS TXT
            st, _, body = dash_post(
                host, port, "/dashboard/domain", admin_cookie, dashboard_origin,
                {
                    "csrf": admin_csrf,
                    "action": "save",
                    "mode": "subdomain",
                    "host": "browse.embedder-b.test",
                    "encodeTargets": "0",
                },
            )
            expect(st == 200, f"save subdomain got {st} {body!r}")
            cd_b = json.loads(body)["embedder"]["customDomain"]
            expect(cd_b["mode"] == "subdomain" and cd_b["host"] == "browse.embedder-b.test"
                   and cd_b["prefix"] == "" and cd_b["verified"] is False
                   and cd_b["txtRecordName"] == "_wormhole-verify.browse.embedder-b.test",
                   f"unexpected pending subdomain state: {cd_b!r}")

            # DNS verify fails before TXT record exists
            vst, _, _ = dash_post(host, port, "/dashboard/domain/verify", admin_cookie, dashboard_origin,
                                  {"csrf": admin_csrf, "method": "dns"})
            expect(vst == 422, f"expected 422 before DNS TXT published, got {vst}")

            # Write DNS TXT fixture and verify!
            Path(dns_file).write_text(f"{cd_b['txtRecordName']} {cd_b['txtRecordValue']}\n", encoding="utf-8")
            vst, _, vbody = dash_post(host, port, "/dashboard/domain/verify", admin_cookie, dashboard_origin,
                                      {"csrf": admin_csrf, "method": "dns"})
            expect(vst == 200, f"DNS TXT verify failed: {vst} {vbody!r}")
            expect(json.loads(vbody)["embedder"]["customDomain"]["verified"] is True, "subdomain not verified")

            # 4. POST /v1/sessions emits iframeUrl under each embedder's verified base
            sess_a = mint_user_and_session(host, port, member_secret)
            tok_a = sess_a["token"]
            expect(sess_a["iframeUrl"] == f"https://embedder-a.test/portal/frame/?token={tok_a}&enc=1",
                   f"wrong path_rewrite iframeUrl: {sess_a['iframeUrl']!r}")

            sess_b = mint_user_and_session(host, port, admin_secret)
            tok_b = sess_b["token"]
            expect(sess_b["iframeUrl"] == f"https://browse.embedder-b.test/frame/?token={tok_b}",
                   f"wrong subdomain iframeUrl: {sess_b['iframeUrl']!r}")

            # 5. Path-rewrite serving: BOTH prefix-preserved AND prefix-stripped edge rewrites
            pr_headers = {"X-Forwarded-Host": "embedder-a.test", "X-Forwarded-Proto": "https"}
            for frame_path in (f"/portal/frame/?token={tok_a}&enc=1", f"/frame/?token={tok_a}&enc=1"):
                fst, _, fbody = http_exchange(host, port, "GET", frame_path, headers=pr_headers)
                expect(fst == 200 and b'id="browse-form"' in fbody, f"path-rewrite frame {frame_path} got {fst}")

            # Redirect /portal/frame -> /portal/frame/ preserves prefix!
            rst, rhdrs, _ = http_exchange(host, port, "GET", f"/portal/frame?token={tok_a}&enc=1", headers=pr_headers)
            expect(rst == 302 and header_values(rhdrs, "Location") == [f"/portal/frame/?token={tok_a}&enc=1"],
                   f"/portal/frame redirect got {rst} {header_values(rhdrs, 'Location')}")

            # /portal/backend.js publishes https://embedder-a.test/portal
            bst, _, bbody = http_exchange(host, port, "GET", "/portal/backend.js", headers=pr_headers)
            expect(bst == 200 and b'"https://embedder-a.test/portal"' in bbody,
                   f"/portal/backend.js got {bst} {bbody!r}")

            # /portal/frame/frame.js and /portal/url.js served cleanly
            for asset in ("/portal/frame/frame.js", "/portal/frame/clients.js", "/portal/frame/v2-runtime.js",
                          "/portal/url.js", "/frame/frame.css"):
                ast, _, _ = http_exchange(host, port, "GET", asset, headers=pr_headers)
                expect(ast == 200, f"asset {asset} got {ast}")

            # Encoded target proxy fetch under path-rewrite + Cookie & Authorization stripping!
            with UpstreamFixture.lock:
                UpstreamFixture.records.clear()
            enc_page = b64url_encode("http://fixture.test/page")
            pr_auth_headers = dict(
                pr_headers,
                Cookie="embedder_site_cookie=topsecret; other=1",
                Authorization="Bearer embedder_private_jwt",
            )
            pst, _, pbody = http_exchange(host, port, "GET", f"/portal/p/{tok_a}/e/{enc_page}", headers=pr_auth_headers)
            expect(pst == 200 and b"fixture-custom-ok" in pbody, f"encoded path-rewrite fetch got {pst} {pbody!r}")
            # Rewritten HTML links must use https://embedder-a.test/portal/p/<tok_a>/e/<b64> with NO cleartext fixture.test!
            expect(b"fixture.test" not in pbody, f"cleartext target host leaked in encoded rewrite: {pbody!r}")
            want_next = f"https://embedder-a.test/portal/p/{tok_a}/e/{b64url_encode('http://fixture.test/next?x=1')}#frag"
            want_css = f"https://embedder-a.test/portal/p/{tok_a}/e/{b64url_encode('http://fixture.test/style.css')}"
            expect(want_next.encode() in pbody and want_css.encode() in pbody,
                   f"encoded rewrite links missing: want {want_next!r} in {pbody!r}")

            # Confirm incoming Cookie & Authorization were stripped before upstream fetch!
            with UpstreamFixture.lock:
                expect(len(UpstreamFixture.records) == 1, f"expected 1 upstream hit, got {len(UpstreamFixture.records)}")
                rec = UpstreamFixture.records[0]
                expect(rec["cookie"] == "" and rec["authorization"] == "",
                       f"embedder credentials leaked upstream: {rec!r}")

            # Prefix-stripped encoded redirect Location rewrite
            enc_redir = b64url_encode("http://fixture.test/redirect")
            rd_st, rd_hdrs, _ = http_exchange(host, port, "GET", f"/p/{tok_a}/e/{enc_redir}", headers=pr_headers)
            want_loc = f"https://embedder-a.test/portal/p/{tok_a}/e/{b64url_encode('http://93.184.216.34/landed?ok=1')}#top"
            expect(rd_st == 302 and header_values(rd_hdrs, "Location") == [want_loc],
                   f"encoded redirect Location mismatch: {rd_st} {header_values(rd_hdrs, 'Location')}")

            # Encoded target + extra GET form query string merges cleanly
            enc_search = b64url_encode("http://fixture.test/search")
            q_st, _, q_body = http_exchange(host, port, "GET", f"/portal/p/{tok_a}/e/{enc_search}?q=wormhole",
                                            headers=pr_headers)
            expect(q_st == 200 and q_body == b"query=/search?q=wormhole",
                   f"encoded form query failed: {q_st} {q_body!r}")

            # Malformed encoded target returns 400
            bad_st, _, _ = http_exchange(host, port, "GET", f"/portal/p/{tok_a}/e/!!!bad!!!", headers=pr_headers)
            expect(bad_st == 400, f"malformed encoded target expected 400, got {bad_st}")

            # 6. Dedicated subdomain serving (via Host header directly!)
            sub_headers = {"Host": "browse.embedder-b.test"}
            sf_st, _, sf_body = http_exchange(host, port, "GET", f"/frame/?token={tok_b}", headers=sub_headers)
            expect(sf_st == 200 and b'id="browse-form"' in sf_body, f"subdomain frame got {sf_st}")

            sb_st, _, sb_body = http_exchange(host, port, "GET", "/backend.js", headers=sub_headers)
            expect(sb_st == 200 and b'"https://browse.embedder-b.test"' in sb_body,
                   f"subdomain backend.js got {sb_st} {sb_body!r}")

            sp_st, _, sp_body = http_exchange(host, port, "GET", f"/p/{tok_b}/http://fixture.test/page",
                                              headers=sub_headers)
            expect(sp_st == 200 and f"https://browse.embedder-b.test/p/{tok_b}/http://fixture.test/next?x=1#frag".encode() in sp_body,
                   f"subdomain HTML rewrite failed: {sp_st} {sp_body!r}")

            sr_st, sr_hdrs, _ = http_exchange(host, port, "GET", f"/p/{tok_b}/http://fixture.test/redirect",
                                              headers=sub_headers)
            expect(sr_st == 302 and header_values(sr_hdrs, "Location") == [
                f"https://browse.embedder-b.test/p/{tok_b}/http://93.184.216.34/landed?ok=1#top"
            ], f"subdomain redirect Location mismatch: {sr_st} {header_values(sr_hdrs, 'Location')}")

            # 7. Strict session-to-host enforcement (reject cross-embedder and primary-host spoofing!)
            mismatch_cases = [
                # Embedder A token on Embedder B subdomain
                (f"/p/{tok_a}/e/{enc_page}", sub_headers),
                (f"/frame/?token={tok_a}", sub_headers),
                # Embedder A token on Wormhole primary origin
                (f"/p/{tok_a}/e/{enc_page}", {}),
                (f"/frame/?token={tok_a}", {}),
                # Embedder B token on Embedder A path-rewrite domain
                (f"/portal/p/{tok_b}/http://fixture.test/page", pr_headers),
                (f"/portal/frame/?token={tok_b}", pr_headers),
                # Embedder B token on Wormhole primary origin
                (f"/p/{tok_b}/http://fixture.test/page", {}),
                (f"/frame/?token={tok_b}", {}),
                # Anonymous demo token on custom subdomain or path-rewrite domain
                ("/p/demo/https://fixture.local/page", sub_headers),
                ("/frame/?token=demo", sub_headers),
                ("/portal/p/demo/https://fixture.local/page", pr_headers),
                # Demo token with spoofed Host header
                ("/p/demo/https://fixture.local/page", {"Host": "evil.spoof.test"}),
            ]
            for mpath, mhdrs in mismatch_cases:
                mst, _, _ = http_exchange(host, port, "GET", mpath, headers=mhdrs)
                expect(mst == 403, f"mismatched host {mpath} headers={mhdrs} expected 403, got {mst}")

            # 8. Blocked /dashboard, /admin, /auth, /v1, /internal on custom domains
            blocked_routes = [
                ("GET", "/dashboard/"),
                ("GET", "/dashboard/session"),
                ("GET", "/admin"),
                ("GET", "/auth/google"),
                ("GET", "/auth/google/callback?code=x&state=y"),
                ("POST", "/v1/users"),
                ("POST", "/v1/sessions"),
                ("GET", "/status"),
                ("GET", "/"),
            ]
            for method, rpath in blocked_routes:
                st_sub, _, _ = http_exchange(host, port, method, rpath, headers=sub_headers)
                expect(st_sub == 403, f"subdomain {method} {rpath} expected 403, got {st_sub}")
                st_pr, _, _ = http_exchange(host, port, method, "/portal" + rpath, headers=pr_headers)
                expect(st_pr == 403, f"path_rewrite {method} /portal{rpath} expected 403, got {st_pr}")
                st_pr2, _, _ = http_exchange(host, port, method, rpath, headers=pr_headers)
                expect(st_pr2 == 403, f"path_rewrite stripped {method} {rpath} expected 403, got {st_pr2}")

            # Unregistered non-primary host cannot access /dashboard or /auth/google directly either
            st_unk, _, _ = http_exchange(host, port, "GET", "/dashboard/", headers={"Host": "attacker.example"})
            expect(st_unk == 403, f"unknown Host /dashboard/ expected 403, got {st_unk}")

            # 9. Internal Caddy on-demand TLS check (/internal/tls-check)
            # Primary host -> 200
            t1, _, tb1 = http_exchange(host, port, "GET", f"/internal/tls-check?domain={host}")
            expect(t1 == 200 and json.loads(tb1)["allowed"] is True, f"tls-check primary got {t1} {tb1!r}")

            # Verified subdomain -> 200
            t2, _, tb2 = http_exchange(host, port, "GET", "/internal/tls-check?domain=browse.embedder-b.test")
            expect(t2 == 200 and json.loads(tb2)["allowed"] is True, f"tls-check verified subdomain got {t2} {tb2!r}")

            # Verified path_rewrite host -> 403 (TLS is terminated by embedder's own host, not Wormhole!)
            t3, _, tb3 = http_exchange(host, port, "GET", "/internal/tls-check?domain=embedder-a.test")
            expect(t3 == 403 and json.loads(tb3)["allowed"] is False, f"tls-check path_rewrite got {t3} {tb3!r}")

            # Unknown domain -> 403
            t4, _, tb4 = http_exchange(host, port, "GET", "/internal/tls-check?domain=random-attacker.test")
            expect(t4 == 403 and json.loads(tb4)["allowed"] is False, f"tls-check unknown got {t4} {tb4!r}")

            # External proxied caller (X-Forwarded-For present) without token -> 403!
            t5, _, _ = http_exchange(
                host, port, "GET", "/internal/tls-check?domain=browse.embedder-b.test",
                headers={"X-Forwarded-For": "203.0.113.99"},
            )
            expect(t5 == 403, f"tls-check with external XFF expected 403, got {t5}")

            # Proxied caller WITH valid --tls-check-token -> 200!
            t6, _, tb6 = http_exchange(
                host, port, "GET", "/internal/tls-check?domain=browse.embedder-b.test",
                headers={"X-Forwarded-For": "203.0.113.99", "Authorization": "Bearer " + tls_token},
            )
            expect(t6 == 200 and json.loads(tb6)["allowed"] is True, f"tls-check with bearer token got {t6} {tb6!r}")

            # 10. Clearing custom domain reverts embedder back to default Wormhole origin
            cl_st, _, cl_body = dash_post(
                host, port, "/dashboard/domain", admin_cookie, dashboard_origin,
                {"csrf": admin_csrf, "action": "clear"},
            )
            expect(cl_st == 200 and json.loads(cl_body)["embedder"]["customDomain"]["host"] == ""
                   and json.loads(cl_body)["embedder"]["customDomains"] == [],
                   f"clear domain failed: {cl_st} {cl_body!r}")
            t7, _, _ = http_exchange(host, port, "GET", "/internal/tls-check?domain=browse.embedder-b.test")
            expect(t7 == 403, f"cleared subdomain should no longer pass tls-check: {t7}")

            # 11. Multi-domain Mode 2 (multiple CNAME subdomains under one embedder & API secret)
            for path in ("/dashboard/domains", "/dashboard/domain/default"):
                opt_st, opt_hdrs, _ = http_exchange(host, port, "OPTIONS", path, headers={"Origin": dashboard_origin})
                expect(opt_st == 204 and header_values(opt_hdrs, "Access-Control-Allow-Origin") == [dashboard_origin],
                       f"OPTIONS {path} failed: {opt_st} {opt_hdrs}")

            # Admin adds browse.a.test, browse.b.test, and an unverified browse.pending.test
            for sub_host in ("browse.a.test", "browse.b.test", "browse.pending.test"):
                st, _, body = dash_post(
                    host, port, "/dashboard/domains", admin_cookie, dashboard_origin,
                    {"csrf": admin_csrf, "action": "save", "mode": "subdomain", "host": sub_host, "encodeTargets": "0"},
                )
                expect(st == 200, f"add {sub_host} got {st} {body!r}")

            admin_state = dash_get(host, port, admin_cookie, dashboard_origin)
            dom_map = {d["host"]: d for d in admin_state["embedder"]["customDomains"]}
            expect(set(dom_map.keys()) == {"browse.a.test", "browse.b.test", "browse.pending.test"},
                   f"unexpected customDomains: {dom_map!r}")
            expect(dom_map["browse.a.test"]["isDefault"] is True, f"first domain should be default: {dom_map!r}")
            expect(admin_state["embedder"]["customDomain"]["host"] == "browse.a.test",
                   f"customDomain should mirror default: {admin_state['embedder']['customDomain']!r}")

            # Publish DNS TXT records for browse.a.test and browse.b.test (leave browse.pending.test unverified)
            Path(dns_file).write_text(
                f"{dom_map['browse.a.test']['txtRecordName']} {dom_map['browse.a.test']['txtRecordValue']}\n"
                f"{dom_map['browse.b.test']['txtRecordName']} {dom_map['browse.b.test']['txtRecordValue']}\n",
                encoding="utf-8",
            )
            for sub_host in ("browse.a.test", "browse.b.test"):
                vst, _, vbody = dash_post(
                    host, port, "/dashboard/domain/verify", admin_cookie, dashboard_origin,
                    {"csrf": admin_csrf, "host": sub_host, "method": "dns"},
                )
                expect(vst == 200, f"verify {sub_host} failed: {vst} {vbody!r}")

            # Unverified domain cannot be set as default
            def_bad_st, _, _ = dash_post(
                host, port, "/dashboard/domain/default", admin_cookie, dashboard_origin,
                {"csrf": admin_csrf, "host": "browse.pending.test"},
            )
            expect(def_bad_st == 400, f"expected 400 setting unverified domain as default, got {def_bad_st}")

            # Minting sessions: default fallback -> browse.a.test; explicit host -> browse.b.test
            multi_user_st, _, multi_user_body = http_exchange(
                host, port, "POST", "/v1/users",
                body=b'{"remainingBytes": 2097152}',
                headers={"Authorization": "Bearer " + admin_secret, "Content-Type": "application/json"},
            )
            expect(multi_user_st == 201, f"create multi user got {multi_user_st}")
            multi_uid = json.loads(multi_user_body)["id"]

            st_def, _, body_def = mint_session_raw(host, port, admin_secret, multi_uid)
            expect(st_def == 201, f"default session mint got {st_def} {body_def!r}")
            sess_ma = json.loads(body_def)
            tok_ma = sess_ma["token"]
            expect(sess_ma["iframeUrl"] == f"https://browse.a.test/frame/?token={tok_ma}",
                   f"default session iframeUrl mismatch: {sess_ma!r}")
            expect(sess_ma["tunnelUrl"] == f"wss://browse.a.test/t/{tok_ma}",
                   f"default session tunnelUrl mismatch: {sess_ma!r}")

            st_exp, _, body_exp = mint_session_raw(host, port, admin_secret, multi_uid, req_host="BROWSE.B.TEST:443")
            expect(st_exp == 201, f"explicit host session mint got {st_exp} {body_exp!r}")
            sess_mb = json.loads(body_exp)
            tok_mb = sess_mb["token"]
            expect(sess_mb["iframeUrl"] == f"https://browse.b.test/frame/?token={tok_mb}",
                   f"explicit host iframeUrl mismatch: {sess_mb!r}")
            expect(sess_mb["tunnelUrl"] == f"wss://browse.b.test/t/{tok_mb}",
                   f"explicit host tunnelUrl mismatch: {sess_mb!r}")

            # Reject unverified host (400 CUSTOM_DOMAIN_UNVERIFIED) and unowned/other embedder's host (404 CUSTOM_DOMAIN_NOT_FOUND)
            st_unv, _, body_unv = mint_session_raw(host, port, admin_secret, multi_uid, req_host="browse.pending.test")
            expect(st_unv == 400 and json.loads(body_unv)["code"] == "CUSTOM_DOMAIN_UNVERIFIED",
                   f"expected 400 CUSTOM_DOMAIN_UNVERIFIED, got {st_unv} {body_unv!r}")

            st_other, _, body_other = mint_session_raw(host, port, admin_secret, multi_uid, req_host="embedder-a.test")
            expect(st_other == 404 and json.loads(body_other)["code"] == "CUSTOM_DOMAIN_NOT_FOUND",
                   f"expected 404 CUSTOM_DOMAIN_NOT_FOUND for other embedder's host, got {st_other} {body_other!r}")

            st_miss, _, body_miss = mint_session_raw(host, port, admin_secret, multi_uid, req_host="nope.mirror.test")
            expect(st_miss == 404 and json.loads(body_miss)["code"] == "CUSTOM_DOMAIN_NOT_FOUND",
                   f"expected 404 CUSTOM_DOMAIN_NOT_FOUND for unknown host, got {st_miss} {body_miss!r}")

            # Cross-domain session isolation: tok_ma works on browse.a.test, rejected 403 on browse.b.test and primary!
            hdr_a = {"Host": "browse.a.test"}
            hdr_b = {"Host": "browse.b.test"}
            hdr_b_fwd = {"X-Forwarded-Host": "browse.b.test", "X-Forwarded-Proto": "https"}

            expect(http_exchange(host, port, "GET", f"/frame/?token={tok_ma}", headers=hdr_a)[0] == 200,
                   "tok_ma should succeed on browse.a.test /frame/")
            expect(http_exchange(host, port, "GET", f"/p/{tok_ma}/http://fixture.test/page", headers=hdr_a)[0] == 200,
                   "tok_ma should succeed on browse.a.test /p/")
            expect(ws_upgrade_probe(host, port, f"/t/{tok_ma}/mux", extra_headers=hdr_a)[0] == 101,
                   "tok_ma should succeed on browse.a.test /t/<tok>/mux")

            for bad_hdrs in (hdr_b, hdr_b_fwd, {}):
                expect(http_exchange(host, port, "GET", f"/frame/?token={tok_ma}", headers=bad_hdrs)[0] == 403,
                       f"tok_ma /frame/ should be 403 on {bad_hdrs}")
                expect(http_exchange(host, port, "GET", f"/p/{tok_ma}/http://fixture.test/page", headers=bad_hdrs)[0] == 403,
                       f"tok_ma /p/ should be 403 on {bad_hdrs}")
                expect(ws_upgrade_probe(host, port, f"/t/{tok_ma}/mux", extra_headers=bad_hdrs)[0] == 403,
                       f"tok_ma /t/<tok>/mux should be 403 on {bad_hdrs}")

            # Non-default subdomain tok_mb works on browse.b.test (/frame/, /p/, /t/<tok>/mux, v2 static assets), rejected 403 on browse.a.test!
            expect(http_exchange(host, port, "GET", f"/frame/?token={tok_mb}", headers=hdr_b)[0] == 200,
                   "tok_mb should succeed on browse.b.test /frame/")
            expect(http_exchange(host, port, "GET", f"/frame/?token={tok_mb}", headers=hdr_b_fwd)[0] == 200,
                   "tok_mb should succeed on X-Forwarded-Host browse.b.test /frame/")
            for v2_asset in ("/frame/sw.js", "/mux.js", "/remote-client.js", "/backend.js"):
                ast, _, abody = http_exchange(host, port, "GET", v2_asset, headers=hdr_b)
                expect(ast == 200, f"v2 asset {v2_asset} on non-default subdomain got {ast}")
                if v2_asset == "/backend.js":
                    expect(b'"https://browse.b.test"' in abody, f"unexpected backend.js on browse.b.test: {abody!r}")
            expect(http_exchange(host, port, "GET", f"/p/{tok_mb}/http://fixture.test/page", headers=hdr_b)[0] == 200,
                   "tok_mb should succeed on browse.b.test /p/")
            expect(ws_upgrade_probe(host, port, f"/t/{tok_mb}/mux", extra_headers=hdr_b)[0] == 101,
                   "tok_mb should succeed on browse.b.test /t/<tok>/mux")
            expect(ws_upgrade_probe(host, port, f"/t/{tok_mb}/mux", extra_headers=hdr_b_fwd)[0] == 101,
                   "tok_mb should succeed on X-Forwarded-Host browse.b.test /t/<tok>/mux")
            for bad_hdrs in (hdr_a, {}):
                expect(http_exchange(host, port, "GET", f"/frame/?token={tok_mb}", headers=bad_hdrs)[0] == 403,
                       f"tok_mb /frame/ should be 403 on {bad_hdrs}")
                expect(ws_upgrade_probe(host, port, f"/t/{tok_mb}/mux", extra_headers=bad_hdrs)[0] == 403,
                       f"tok_mb /t/<tok>/mux should be 403 on {bad_hdrs}")

            # Unbound primary-origin session pre_sess must be rejected with 403 on custom subdomains (including X-Forwarded-Host)
            tok_prim = pre_sess["token"]
            expect(ws_upgrade_probe(host, port, f"/t/{tok_prim}/mux", extra_headers=hdr_b_fwd)[0] == 403,
                   "unbound primary session /t/<tok>/mux should be 403 on X-Forwarded-Host custom subdomain")

            # Switch default to browse.b.test via POST /dashboard/domain/default
            def_st, _, def_body = dash_post(
                host, port, "/dashboard/domain/default", admin_cookie, dashboard_origin,
                {"csrf": admin_csrf, "host": "browse.b.test"},
            )
            expect(def_st == 200 and json.loads(def_body)["embedder"]["customDomain"]["host"] == "browse.b.test",
                   f"set default to browse.b.test failed: {def_st} {def_body!r}")
            st_def2, _, body_def2 = mint_session_raw(host, port, admin_secret, multi_uid)
            expect(st_def2 == 201 and json.loads(body_def2)["iframeUrl"].startswith("https://browse.b.test/frame/"),
                   f"new default session should use browse.b.test: {body_def2!r}")

            # /internal/tls-check allows BOTH verified subdomains and rejects pending/removed ones
            expect(http_exchange(host, port, "GET", "/internal/tls-check?domain=browse.a.test")[0] == 200,
                   "tls-check should allow browse.a.test")
            expect(http_exchange(host, port, "GET", "/internal/tls-check?domain=browse.b.test")[0] == 200,
                   "tls-check should allow browse.b.test")
            expect(http_exchange(host, port, "GET", "/internal/tls-check?domain=browse.pending.test")[0] == 403,
                   "tls-check should reject unverified browse.pending.test")

            # Remove browse.b.test via DELETE /dashboard/domain -> tls-check rejects it, browse.a.test remains allowed & promoted to default
            del_st, _, del_body = http_exchange(
                host, port, "DELETE", "/dashboard/domain",
                body=urllib.parse.urlencode({"csrf": admin_csrf, "host": "browse.b.test"}).encode("utf-8"),
                headers={
                    "Cookie": "wh_dashboard=" + admin_cookie,
                    "Origin": dashboard_origin,
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                },
            )
            expect(del_st == 200, f"DELETE /dashboard/domain got {del_st} {del_body!r}")
            del_emb = json.loads(del_body)["embedder"]
            expect(del_emb["customDomain"]["host"] == "browse.a.test" and del_emb["customDomain"]["isDefault"] is True,
                   f"browse.a.test should be promoted back to default: {del_emb!r}")
            expect(http_exchange(host, port, "GET", "/internal/tls-check?domain=browse.b.test")[0] == 403,
                   "removed browse.b.test should fail tls-check")
            expect(http_exchange(host, port, "GET", "/internal/tls-check?domain=browse.a.test")[0] == 200,
                   "remaining browse.a.test should still pass tls-check")

            # Non-admin per-embedder cap (25 domains; member already has embedder-a.test -> 24 more succeed, 26th returns 400)
            for idx in range(24):
                cap_st, _, cap_body = dash_post(
                    host, port, "/dashboard/domains", member_cookie, dashboard_origin,
                    {"csrf": member_csrf, "mode": "subdomain", "host": f"m{idx}.cap.test"},
                )
                expect(cap_st == 200, f"member domain #{idx + 2} failed: {cap_st} {cap_body!r}")
            over_st, _, over_body = dash_post(
                host, port, "/dashboard/domains", member_cookie, dashboard_origin,
                {"csrf": member_csrf, "mode": "subdomain", "host": "overflow.cap.test"},
            )
            expect(over_st == 400, f"expected 400 on 26th non-admin domain, got {over_st} {over_body!r}")
        finally:
            stop_process(proc)


def main():
    if len(sys.argv) != 2:
        print("usage: custom_domain_test.py WORMHOLE", file=sys.stderr)
        return 2
    binary = str(Path(sys.argv[1]).resolve())
    TokenHandler.tokens = {
        "admin": (AUTH_FIXTURES / "admin.jwt").read_text(encoding="utf-8").strip(),
        "member": (AUTH_FIXTURES / "member.jwt").read_text(encoding="utf-8").strip(),
    }
    token_srv = ThreadingHTTPServer(("127.0.0.1", 0), TokenHandler)
    upstream_srv = ThreadingHTTPServer(("127.0.0.1", 0), UpstreamFixture)
    challenge_srv = ThreadingHTTPServer(("127.0.0.1", 0), ChallengeHandler)
    for srv in (token_srv, upstream_srv, challenge_srv):
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        run_tests(binary, token_srv.server_address[1], upstream_srv.server_address[1], challenge_srv.server_address[1])
        print("custom_domain_test: PASS")
        return 0
    finally:
        for srv in (token_srv, upstream_srv, challenge_srv):
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"FAIL {exc}", file=sys.stderr)
        sys.exit(1)
