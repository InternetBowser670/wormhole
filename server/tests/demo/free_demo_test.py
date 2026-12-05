"""Integration tests for the C++ free-tier demo proxy policy and dashboard demo endpoints."""

import argparse
import http.client
import json
import shutil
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
    port = 0

    def send_chunked(self, status, content_type, chunks):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        for chunk in chunks:
            self.wfile.write(("%x\r\n" % len(chunk)).encode("ascii") + chunk + b"\r\n")
            self.wfile.flush()
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()

    def send_fixed(self, status, content_type, body, extra_headers=None, send_body=True):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra_headers or []):
            self.send_header(k, v)
        self.end_headers()
        if send_body:
            self.wfile.write(body)

    def do_HEAD(self):
        path = self.path.split("?", 1)[0]
        with self.lock:
            FixtureHandler.paths.append("HEAD " + path)
        self.send_fixed(200, "text/html; charset=utf-8", b"<html><body>head-ok</body></html>", send_body=False)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        with self.lock:
            FixtureHandler.paths.append(path)
        if path == "/wiki/Web_proxy":
            wiki_html = (
                b'<!DOCTYPE html><html><head><title>Proxy server - Wikipedia</title></head>'
                b'<body><a href="/wiki/Reverse_proxy">Reverse proxy</a>'
                b'<form action="/search"><input type="text"></form></body></html>'
            )
            self.send_fixed(200, "text/html; charset=utf-8", wiki_html)
            return
        if path == "/chunked":
            html_part1 = b'<!DOCTYPE html><html><body><a href="/next">Next</a>'
            html_part2 = b'<form action="/submit"><input type="text"></form>'
            html_part3 = b'<script>const keep="/unchanged";</script></body></html>'
            self.send_chunked(200, "text/html; charset=utf-8", [html_part1, html_part2, html_part3])
            return
        if path == "/style.css":
            css = b'body { background: url("/bg.png"); }\n'
            self.send_fixed(200, "text/css; charset=utf-8", css)
            return
        if path == "/video.mp4":
            self.send_fixed(200, "video/mp4", b"fake-video-bytes")
            return
        if path == "/archive.bin":
            self.send_fixed(200, "application/octet-stream", b"fake-binary-bytes")
            return
        if path == "/oversized":
            self.send_fixed(200, "text/plain; charset=utf-8", b"x" * 400)
            return
        if path == "/small":
            self.send_fixed(200, "text/plain; charset=utf-8", b"ok-small")
            return
        if path == "/small60":
            self.send_fixed(200, "text/plain; charset=utf-8", b"y" * 60)
            return
        if path == "/redir-proto":
            self.send_response(302)
            self.send_header("Location", "//93.184.216.34/after")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path == "/redir-private":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:%d/secret" % FixtureHandler.port)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path == "/slow":
            time.sleep(0.35)
            self.send_fixed(200, "text/plain; charset=utf-8", b"slow-ok")
            return
        self.send_fixed(200, "text/plain; charset=utf-8", b"default-ok")

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length > 0 else b""
        with self.lock:
            FixtureHandler.paths.append("POST " + path)
        self.send_fixed(200, "text/plain; charset=utf-8", b"post-ok:" + body)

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
    conn = http.client.HTTPConnection(host, port, timeout=8)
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


def sign_in_via_oauth(host, port, code="member", next_path="/demo", dashboard_origin=None):
    start_path = "/auth/google" + (("?next=" + urllib.parse.quote(next_path, safe="")) if next_path else "")
    status, headers, _ = http_exchange(host, port, "GET", start_path)
    expect(status == 302, "oauth start failed: %s" % status)
    state = set_cookie(headers, "wh_oauth_state")
    expect(state != "", "missing wh_oauth_state")
    cookie_parts = ["wh_oauth_state=" + state]
    if dashboard_origin:
        next_cookie = set_cookie(headers, "wh_oauth_next")
        expect(next_cookie == next_path, "expected wh_oauth_next=%r got %r" % (next_path, next_cookie))
        cookie_parts.append("wh_oauth_next=" + next_cookie)

    cb_path = "/auth/google/callback?" + urllib.parse.urlencode({"code": code, "state": state})
    cb_status, cb_headers, _ = http_exchange(
        host, port, "GET", cb_path, headers={"Cookie": "; ".join(cookie_parts)}
    )
    expect(cb_status == 302, "oauth callback failed: %s" % cb_status)
    if dashboard_origin:
        locs = header_values(cb_headers, "Location")
        expect(locs == [dashboard_origin + next_path], "oauth callback redirect %r" % locs)
    dash_cookie = set_cookie(cb_headers, "wh_dashboard")
    expect(dash_cookie != "", "missing wh_dashboard cookie")
    return dash_cookie


def mint_free_demo_session(host, port, dash_cookie, origin):
    st_status, _, st_body = http_exchange(
        host,
        port,
        "GET",
        "/dashboard/demo/status",
        headers={"Origin": origin, "Cookie": "wh_dashboard=" + dash_cookie, "Accept": "application/json"},
    )
    expect(st_status == 200, "demo status failed: %s" % st_status)
    st_json = json.loads(st_body.decode("utf-8"))
    expect(st_json.get("signedIn") is True and "csrf" in st_json, "unexpected status json: %r" % st_json)
    csrf = st_json["csrf"]

    post_status, post_headers, post_body = http_exchange(
        host,
        port,
        "POST",
        "/dashboard/demo/session",
        body=urllib.parse.urlencode({"csrf": csrf}).encode("utf-8"),
        headers={
            "Origin": origin,
            "Cookie": "wh_dashboard=" + dash_cookie,
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        },
    )
    expect(post_status == 200, "mint session status %s %r" % (post_status, post_body))
    expect(header_values(post_headers, "Access-Control-Allow-Origin") == [origin], "missing CORS on mint")
    minted = json.loads(post_body.decode("utf-8"))
    expect("session" in minted and minted["session"].get("token"), "missing session in %r" % minted)
    return csrf, minted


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


def test_oauth_builtin_and_logout(binary, token_port, lines):
    dashboard_origin = "https://wormhole.internetbowser.com"
    with tempfile.TemporaryDirectory() as tmp:
        db_path = str(Path(tmp) / "wormhole.sqlite")
        args = base_args(
            db_path,
            token_port,
            ["--demo", "--dashboard-origin", dashboard_origin],
        )
        proc, host, port = start_server(binary, args)
        try:
            # 1. Signed-out status and signed-out POST refusal
            lo_status, lo_headers, lo_body = http_exchange(
                host, port, "GET", "/dashboard/demo/status", headers={"Origin": dashboard_origin}
            )
            lo_json = json.loads(lo_body.decode("utf-8"))
            expect(lo_status == 200 and lo_json.get("ok") is True and lo_json.get("signedIn") is False, "signed out status %r" % lo_json)
            expect(header_values(lo_headers, "Access-Control-Allow-Origin") == [dashboard_origin], "CORS missing on demo status")
            limits = lo_json.get("limits", {})
            expect(
                limits.get("dailyBytes") == 5242880
                and limits.get("dailyRequests") == 60
                and limits.get("requestsPerMinute") == 15
                and limits.get("maxBodyBytes") == 524288
                and limits.get("inflightCap") == 2
                and limits.get("sessionTtlSeconds") == 600
                and limits.get("maxTabs") == 3
                and limits.get("methods") == ["GET", "HEAD"]
                and limits.get("mediaBlocked") is True,
                "unexpected default limits %r" % limits,
            )

            no_auth_post, _, _ = http_exchange(
                host,
                port,
                "POST",
                "/dashboard/demo/session",
                body=b"csrf=abc",
                headers={
                    "Origin": dashboard_origin,
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                },
            )
            expect(no_auth_post == 403, "signed-out session mint status %s" % no_auth_post)

            # CORS preflight
            opt_ok, opt_headers, _ = http_exchange(
                host, port, "OPTIONS", "/dashboard/demo/session", headers={"Origin": dashboard_origin}
            )
            expect(opt_ok == 204 and header_values(opt_headers, "Access-Control-Allow-Origin") == [dashboard_origin], "preflight failed")
            opt_bad, _, _ = http_exchange(
                host, port, "OPTIONS", "/dashboard/demo/session", headers={"Origin": "https://evil.example"}
            )
            expect(opt_bad == 403, "evil preflight %s" % opt_bad)

            # 13. OAuth next=/demo error redirect & success redirect
            s_err, h_err, _ = http_exchange(host, port, "GET", "/auth/google?next=%2Fdemo")
            expect(s_err == 302, "oauth start next=/demo %s" % s_err)
            st_err = set_cookie(h_err, "wh_oauth_state")
            nx_err = set_cookie(h_err, "wh_oauth_next")
            expect(nx_err == "/demo", "oauth next cookie %r" % nx_err)
            cb_err_status, cb_err_headers, _ = http_exchange(
                host,
                port,
                "GET",
                "/auth/google/callback?" + urllib.parse.urlencode({"code": "member", "state": st_err + "bad"}),
                headers={"Cookie": "wh_oauth_state=%s; wh_oauth_next=%s" % (st_err, nx_err)},
            )
            expect(
                cb_err_status == 302
                and header_values(cb_err_headers, "Location") == [dashboard_origin + "/demo?auth_error=state_mismatch"],
                "oauth error next=/demo redirect %r" % header_values(cb_err_headers, "Location"),
            )

            dash_cookie = sign_in_via_oauth(host, port, code="member", next_path="/demo", dashboard_origin=dashboard_origin)

            # Wrong CSRF and bad Origin refused
            bad_origin, _, _ = http_exchange(
                host,
                port,
                "POST",
                "/dashboard/demo/session",
                body=b"csrf=anything",
                headers={
                    "Origin": "https://evil.example",
                    "Cookie": "wh_dashboard=" + dash_cookie,
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                },
            )
            expect(bad_origin == 403, "evil origin mint status %s" % bad_origin)

            csrf, minted = mint_free_demo_session(host, port, dash_cookie, dashboard_origin)
            free_token = minted["session"]["token"]
            expect(minted["session"]["ttlSeconds"] == 600, "unexpected ttl %r" % minted["session"])
            expect(
                minted["session"]["proxyBase"].endswith("/p/" + free_token + "/"),
                "unexpected proxyBase %r" % minted["session"]["proxyBase"],
            )

            # 4. Built-in fixture works via free-demo token and includes the demo navigation bridge
            f_status, _, f_body = http_exchange(host, port, "GET", "/p/%s/https://fixture.local/page" % free_token)
            expect(f_status == 200 and b"fixture-ok" in f_body, "free-demo builtin failed %s" % f_status)
            expect(("/p/%s/https://fixture.local/next" % free_token).encode("utf-8") in f_body, "builtin link not rewritten")
            expect(b'data-wormhole-bridge="1"' in f_body, "free-demo HTML missing navigation bridge")
            expect(b"wormhole:open-tab" in f_body and b"auxclick" in f_body, "bridge missing middle-click/new-tab handler")
            expect(dashboard_origin.encode("utf-8") in f_body, "bridge missing dashboard targetOrigin")

            # Anonymous --demo builtin fixture does NOT inject the free-demo bridge
            anon_fix_status, _, anon_fix_body = http_exchange(host, port, "GET", "/p/demo/https://fixture.local/page")
            expect(anon_fix_status == 200 and b"fixture-ok" in anon_fix_body, "anon builtin failed %s" % anon_fix_status)
            expect(b'data-wormhole-bridge="1"' not in anon_fix_body, "anon --demo should not inject free-demo bridge")

            # Google /url click redirects are unwrapped into proxied 302 redirects (with SSRF guard enforced)
            g_ok_path = "/p/%s/https://www.google.com/url?q=http%%3A%%2F%%2F93.184.216.34%%2Fwiki%%2FC++&sa=U&ved=1" % free_token
            g_status, g_headers, _ = http_exchange(host, port, "GET", g_ok_path)
            expect(
                g_status == 302
                and header_values(g_headers, "Location")
                == ["http://%s:%d/p/%s/http://93.184.216.34/wiki/C++" % (host, port, free_token)],
                "google /url q unwrap failed: %s %r" % (g_status, header_values(g_headers, "Location")),
            )

            g_url_path = "/p/%s/https://www.google.co.uk/url?q=&rct=j&url=https%%3A%%2F%%2F93.184.216.34%%2Fpage%%3Fa%%3D1" % free_token
            g2_status, g2_headers, _ = http_exchange(host, port, "GET", g_url_path)
            expect(
                g2_status == 302
                and header_values(g2_headers, "Location")
                == ["http://%s:%d/p/%s/https://93.184.216.34/page?a=1" % (host, port, free_token)],
                "google /url url= unwrap failed: %s %r" % (g2_status, header_values(g2_headers, "Location")),
            )

            g_ssrf_path = "/p/%s/https://www.google.com/url?q=http%%3A%%2F%%2F127.0.0.1%%2Fsecret&sa=U" % free_token
            g_ssrf_status, _, g_ssrf_body = http_exchange(host, port, "GET", g_ssrf_path)
            expect(
                g_ssrf_status == 403 and b"address refused" in g_ssrf_body,
                "google /url SSRF bypass not blocked: %s %r" % (g_ssrf_status, g_ssrf_body),
            )

            # DuckDuckGo /l/?uddg=... click redirects are also unwrapped (with SSRF guard enforced)
            ddg_ok_path = "/p/%s/https://duckduckgo.com/l/?uddg=https%%3A%%2F%%2F93.184.216.34%%2Fdoc&rut=abc" % free_token
            ddg_status, ddg_headers, _ = http_exchange(host, port, "GET", ddg_ok_path)
            expect(
                ddg_status == 302
                and header_values(ddg_headers, "Location")
                == ["http://%s:%d/p/%s/https://93.184.216.34/doc" % (host, port, free_token)],
                "ddg /l/ uddg unwrap failed: %s %r" % (ddg_status, header_values(ddg_headers, "Location")),
            )

            ddg_ssrf_path = "/p/%s/https://duckduckgo.com/l/?uddg=http%%3A%%2F%%2F127.0.0.1%%2Fsecret" % free_token
            ddg_ssrf_status, _, ddg_ssrf_body = http_exchange(host, port, "GET", ddg_ssrf_path)
            expect(
                ddg_ssrf_status == 403 and b"address refused" in ddg_ssrf_body,
                "ddg /l/ SSRF bypass not blocked: %s %r" % (ddg_ssrf_status, ddg_ssrf_body),
            )

            st2_status, _, st2_body = http_exchange(
                host, port, "GET", "/dashboard/demo/status", headers={"Cookie": "wh_dashboard=" + dash_cookie}
            )
            st2_json = json.loads(st2_body.decode("utf-8"))
            expect(
                st2_status == 200
                and st2_json["usage"]["requestsUsed"] == 1
                and st2_json["usage"]["bytesUsed"] > 0
                and st2_json["usage"]["requestsLastMinute"] >= 1,
                "usage not updated after builtin %r" % st2_json,
            )

            # 12. Anonymous --demo token still refuses non-fixture URLs (403)
            anon_status, _, anon_body = http_exchange(host, port, "GET", "/p/demo/https://example.com/")
            expect(anon_status == 403 and b"not allowed" in anon_body, "anonymous demo allowed external URL: %s" % anon_status)

            # 11. Logout revokes free-demo token immediately (401)
            out_status, _, _ = http_exchange(
                host,
                port,
                "POST",
                "/dashboard/logout",
                body=urllib.parse.urlencode({"csrf": csrf}).encode("utf-8"),
                headers={
                    "Origin": dashboard_origin,
                    "Cookie": "wh_dashboard=" + dash_cookie,
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                },
            )
            expect(out_status == 200, "logout failed %s" % out_status)

            revoked_status, _, _ = http_exchange(host, port, "GET", "/p/%s/https://fixture.local/page" % free_token)
            expect(revoked_status == 401, "revoked token still accepted: %s" % revoked_status)
            lines.append("oauth_builtin_logout=ok")
        finally:
            stop_process(proc)


def test_proxy_policies_and_rewriting(binary, token_port, fixture_port, lines):
    with FixtureHandler.lock:
        FixtureHandler.paths.clear()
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
                "unused,u1,e1,1000",
                "--free-demo-rpm",
                "30",
            ],
        )
        proc, host, port = start_server(binary, args)
        try:
            origin = "http://%s:%d" % (host, port)
            dash_cookie = sign_in_via_oauth(host, port, code="member", next_path="/dashboard")
            _csrf, minted = mint_free_demo_session(host, port, dash_cookie, origin)
            token = minted["session"]["token"]

            # 3. Chunked HTML and CSS rewriting + HEAD support
            ch_status, _, ch_body = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/chunked?x=</script>" % token)
            expect(ch_status == 200, "chunked html status %s %r" % (ch_status, ch_body))
            expect(("/p/%s/http://fixture.test/next" % token).encode("utf-8") in ch_body, "href not rewritten in chunked html")
            expect(("/p/%s/http://fixture.test/submit" % token).encode("utf-8") in ch_body, "form action not rewritten in chunked html")
            expect(b'const keep="/unchanged"' in ch_body, "script text was modified")
            expect(b'data-wormhole-bridge="1"' in ch_body, "chunked HTML missing navigation bridge")
            expect(b"\\u003c/script\\u003e" in ch_body, "bridge did not escape </script> in document_url")

            # Live bridge script history & replaceState/pushState/loading E2E verification
            wiki_status, _, wiki_body = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/wiki/Web_proxy" % token)
            expect(wiki_status == 200, "wiki fixture status %s" % wiki_status)
            expect(
                b"replaceState" in wiki_body
                and b"pushState" in wiki_body
                and b"popstate" in wiki_body
                and b"docId" in wiki_body,
                "bridge missing history/docId trace handling",
            )
            node_bin = shutil.which("node")
            if node_bin:
                bridge_check = ROOT / "server" / "tests" / "demo" / "bridge_e2e_check.mjs"
                res = subprocess.run(
                    [node_bin, str(bridge_check), origin, token, "http://fixture.test/wiki/Web_proxy"],
                    input=wiki_body,
                    capture_output=True,
                )
                expect(
                    res.returncode == 0,
                    "bridge_e2e_check.mjs failed (%s): %s %s"
                    % (res.returncode, res.stdout.decode("utf-8", "replace"), res.stderr.decode("utf-8", "replace")),
                )

            css_status, _, css_body = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/style.css" % token)
            expect(css_status == 200, "css status %s" % css_status)
            expect(("/p/%s/http://fixture.test/bg.png" % token).encode("utf-8") in css_body, "css url() not rewritten")
            expect(b"data-wormhole-bridge" not in css_body, "bridge injected into CSS")

            head_status, _, head_body = http_exchange(host, port, "HEAD", "/p/%s/http://fixture.test/chunked" % token)
            expect(head_status == 200 and head_body == b"", "HEAD status %s" % head_status)

            # 5. POST method blocked (405)
            post_status, _, post_body = http_exchange(host, port, "POST", "/p/%s/http://fixture.test/small" % token, body=b"a=1")
            expect(post_status == 405 and b"GET and HEAD" in post_body, "POST not blocked: %s %r" % (post_status, post_body))

            # 6. Video and binary blocked (403)
            vid_status, _, vid_body = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/video.mp4" % token)
            expect(vid_status == 403 and b"blocks audio, video, and binary" in vid_body, "video not blocked: %s" % vid_status)
            bin_status, _, bin_body = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/archive.bin" % token)
            expect(bin_status == 403 and b"blocks audio, video, and binary" in bin_body, "binary not blocked: %s" % bin_status)

            # 7. SSRF private IP blocked without dialing upstream, plus private redirect blocked, protocol-relative redirect resolved
            ssrf_status, _, ssrf_body = http_exchange(
                host, port, "GET", "/p/%s/http://127.0.0.1:%d/secret" % (token, fixture_port)
            )
            expect(ssrf_status == 403 and b"address refused" in ssrf_body, "SSRF not blocked: %s" % ssrf_status)

            rpriv_status, _, rpriv_body = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/redir-private" % token)
            expect(rpriv_status == 403 and b"address refused" in rpriv_body, "private redirect not blocked: %s" % rpriv_status)

            rproto_status, rproto_headers, _ = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/redir-proto" % token)
            expect(
                rproto_status == 302
                and header_values(rproto_headers, "Location") == ["%s/p/%s/http://93.184.216.34/after" % (origin, token)],
                "protocol-relative redirect %s %r" % (rproto_status, header_values(rproto_headers, "Location")),
            )

            with FixtureHandler.lock:
                expect("/secret" not in FixtureHandler.paths, "SSRF dialed private upstream! %r" % FixtureHandler.paths)

            st_status, _, st_body = http_exchange(
                host, port, "GET", "/dashboard/demo/status", headers={"Cookie": "wh_dashboard=" + dash_cookie}
            )
            st_json = json.loads(st_body.decode("utf-8"))
            expect(
                st_status == 200 and st_json["usage"]["requestsUsed"] >= 5 and st_json["usage"]["bytesUsed"] > 100,
                "status usage mismatch %r" % st_json,
            )
            lines.append("proxy_policies_and_rewriting=ok")
        finally:
            stop_process(proc)


def test_rate_size_and_quota_caps(binary, token_port, fixture_port, lines):
    # 8 & 9: max-body (413 + counts bytes) and RPM (429 + Retry-After)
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
                "unused,u1,e1,1000",
                "--free-demo-max-body",
                "128",
                "--free-demo-rpm",
                "3",
                "--free-demo-requests",
                "20",
                "--free-demo-bytes",
                "10000",
            ],
        )
        proc, host, port = start_server(binary, args)
        try:
            origin = "http://%s:%d" % (host, port)
            dash_cookie = sign_in_via_oauth(host, port, code="member")
            _csrf, minted = mint_free_demo_session(host, port, dash_cookie, origin)
            token = minted["session"]["token"]

            big_status, _, big_body = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/oversized" % token)
            expect(big_status == 413 and b"size limit" in big_body, "oversized status %s" % big_status)

            _, _, st_body = http_exchange(
                host, port, "GET", "/dashboard/demo/status", headers={"Cookie": "wh_dashboard=" + dash_cookie}
            )
            st_json = json.loads(st_body.decode("utf-8"))
            expect(st_json["usage"]["bytesUsed"] > 128 and st_json["usage"]["requestsUsed"] == 1, "413 did not record bytes: %r" % st_json)

            s2, _, _ = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/small" % token)
            s3, _, _ = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/small" % token)
            expect(s2 == 200 and s3 == 200, "expected 200 before rpm cap: %s %s" % (s2, s3))

            rpm_status, rpm_headers, rpm_body = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/small" % token)
            expect(
                rpm_status == 429 and header_values(rpm_headers, "Retry-After") == ["60"] and b"rate limit" in rpm_body,
                "expected 429 with Retry-After, got %s %r" % (rpm_status, rpm_headers),
            )
            lines.append("max_body_and_rpm=ok")
        finally:
            stop_process(proc)

    # 10a: daily request cap exhaustion (403)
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
                "unused,u1,e1,1000",
                "--free-demo-requests",
                "2",
                "--free-demo-rpm",
                "20",
            ],
        )
        proc, host, port = start_server(binary, args)
        try:
            origin = "http://%s:%d" % (host, port)
            dash_cookie = sign_in_via_oauth(host, port, code="member")
            _csrf, minted = mint_free_demo_session(host, port, dash_cookie, origin)
            token = minted["session"]["token"]

            expect(http_exchange(host, port, "GET", "/p/%s/http://fixture.test/small" % token)[0] == 200, "req 1 failed")
            expect(http_exchange(host, port, "GET", "/p/%s/http://fixture.test/small" % token)[0] == 200, "req 2 failed")
            cap_status, _, cap_body = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/small" % token)
            expect(cap_status == 403 and b"daily request limit" in cap_body, "daily req cap %s %r" % (cap_status, cap_body))
            lines.append("daily_requests_cap=ok")
        finally:
            stop_process(proc)

    # 10b: daily byte cap exhaustion (403)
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
                "unused,u1,e1,1000",
                "--free-demo-bytes",
                "50",
                "--free-demo-requests",
                "20",
                "--free-demo-rpm",
                "20",
            ],
        )
        proc, host, port = start_server(binary, args)
        try:
            origin = "http://%s:%d" % (host, port)
            dash_cookie = sign_in_via_oauth(host, port, code="member")
            _csrf, minted = mint_free_demo_session(host, port, dash_cookie, origin)
            token = minted["session"]["token"]

            expect(http_exchange(host, port, "GET", "/p/%s/http://fixture.test/small60" % token)[0] == 200, "byte req 1 failed")
            bcap_status, _, bcap_body = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/small" % token)
            expect(bcap_status == 403 and b"daily byte limit" in bcap_body, "daily byte cap %s %r" % (bcap_status, bcap_body))
            _, _, st_body = http_exchange(
                host, port, "GET", "/dashboard/demo/status", headers={"Cookie": "wh_dashboard=" + dash_cookie}
            )
            st_json = json.loads(st_body.decode("utf-8"))
            expect(st_json["usage"]["bytesRemaining"] == 0, "bytesRemaining should be 0: %r" % st_json)
            lines.append("daily_bytes_cap=ok")
        finally:
            stop_process(proc)


def test_admin_no_limits(binary, token_port, fixture_port, lines):
    with tempfile.TemporaryDirectory() as tmp:
        db_path = str(Path(tmp) / "wormhole.sqlite")
        # Pre-seed ada@embedder.test as a saved admin in the SQLite admins table
        # AND configure ultra-tiny free-demo caps + a 0-balance normal session for sub-admin.
        args = base_args(
            db_path,
            token_port,
            [
                "--allow",
                "http://fixture.test",
                "--fixture-upstream",
                "http://127.0.0.1:%d" % fixture_port,
                "--session",
                "admintok,admin-user,sub-admin,0,0",
                "--free-demo-bytes",
                "50",
                "--free-demo-requests",
                "1",
                "--free-demo-rpm",
                "1",
                "--free-demo-max-body",
                "64",
                "--free-demo-inflight",
                "1",
                "--free-demo-ttl",
                "120",
            ],
        )
        proc, host, port = start_server(binary, args)
        try:
            # Mark sub-admin / ada@embedder.test in the SQLite admins table before OAuth sign-in.
            conn = sqlite3.connect(db_path)
            try:
                conn.execute("INSERT OR IGNORE INTO admins (entry) VALUES (?)", ("ada@embedder.test",))
                conn.commit()
            finally:
                conn.close()

            origin = "http://%s:%d" % (host, port)
            dash_cookie = sign_in_via_oauth(host, port, code="admin")

            st_status, _, st_body = http_exchange(
                host, port, "GET", "/dashboard/demo/status", headers={"Cookie": "wh_dashboard=" + dash_cookie}
            )
            st_json = json.loads(st_body.decode("utf-8"))
            expect(st_status == 200 and st_json.get("unlimited") is True and st_json["embedder"]["admin"] is True,
                   "admin status should advertise unlimited=True: %r" % st_json)

            _csrf, minted = mint_free_demo_session(host, port, dash_cookie, origin)
            expect(minted.get("unlimited") is True, "admin minted response missing unlimited=True: %r" % minted)
            expect(minted["session"]["ttlSeconds"] >= 43200, "admin session TTL should be extended: %r" % minted["session"])
            token = minted["session"]["token"]

            # Admin exceeds max-body (400 > 64), daily-bytes (400 > 50), daily-requests (> 1), and RPM (> 1).
            big1, _, big1_body = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/oversized" % token)
            expect(big1 == 200 and len(big1_body) == 400, "admin oversized 1 failed: %s len=%d" % (big1, len(big1_body)))
            big2, _, big2_body = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/oversized" % token)
            expect(big2 == 200 and len(big2_body) == 400, "admin oversized 2 failed: %s len=%d" % (big2, len(big2_body)))
            big3, _, _ = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/small" % token)
            expect(big3 == 200, "admin 3rd request blocked: %s" % big3)

            # Admin is NOT restricted to GET/HEAD or non-media types.
            post_st, _, post_body = http_exchange(host, port, "POST", "/p/%s/http://fixture.test/small" % token, body=b"hello")
            expect(post_st == 200 and post_body == b"post-ok:hello", "admin POST blocked: %s %r" % (post_st, post_body))
            vid_st, _, vid_body = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/video.mp4" % token)
            expect(vid_st == 200 and vid_body == b"fake-video-bytes", "admin video blocked: %s" % vid_st)
            bin_st, _, bin_body = http_exchange(host, port, "GET", "/p/%s/http://fixture.test/archive.bin" % token)
            expect(bin_st == 200 and bin_body == b"fake-binary-bytes", "admin binary blocked: %s" % bin_st)

            # SSRF guard still blocks private addresses even for admins.
            ssrf_st, _, ssrf_body = http_exchange(
                host, port, "GET", "/p/%s/http://127.0.0.1:%d/secret" % (token, fixture_port)
            )
            expect(ssrf_st == 403 and b"address refused" in ssrf_body, "admin SSRF should still be refused: %s" % ssrf_st)

            # Usage counters still record for visibility without blocking.
            _, _, st2_body = http_exchange(
                host, port, "GET", "/dashboard/demo/status", headers={"Cookie": "wh_dashboard=" + dash_cookie}
            )
            st2_json = json.loads(st2_body.decode("utf-8"))
            expect(st2_json["usage"]["requestsUsed"] >= 6 and st2_json["usage"]["bytesUsed"] >= 800,
                   "admin usage counters should still record: %r" % st2_json)

            # Normal proxy session owned by a saved admin with 0 balance / 0 user remaining is also never blocked.
            norm_st, _, norm_body = http_exchange(host, port, "GET", "/p/admintok/http://fixture.test/small")
            expect(norm_st == 200 and norm_body == b"ok-small", "admin normal 0-balance session blocked: %s %r" % (norm_st, norm_body))
            lines.append("admin_no_limits=ok")
        finally:
            stop_process(proc)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("wormhole")
    parser.add_argument("auth_test", nargs="?", default="")
    args = parser.parse_args()

    binary = str(Path(args.wormhole).resolve())
    if not Path(binary).is_file():
        raise SystemExit("missing binary %s" % binary)
    if args.auth_test:
        auth_bin = str(Path(args.auth_test).resolve())
        if not Path(auth_bin).is_file():
            raise SystemExit("missing binary %s" % auth_bin)

    TokenHandler.tokens = {
        "admin": (AUTH_FIXTURES / "admin.jwt").read_text(encoding="utf-8").strip(),
        "member": (AUTH_FIXTURES / "member.jwt").read_text(encoding="utf-8").strip(),
    }
    token_server = ThreadingHTTPServer(("127.0.0.1", 0), TokenHandler)
    threading.Thread(target=token_server.serve_forever, daemon=True).start()
    token_port = token_server.server_address[1]

    fixture_server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
    FixtureHandler.port = fixture_server.server_address[1]
    threading.Thread(target=fixture_server.serve_forever, daemon=True).start()

    lines = []
    try:
        test_oauth_builtin_and_logout(binary, token_port, lines)
        test_proxy_policies_and_rewriting(binary, token_port, FixtureHandler.port, lines)
        test_rate_size_and_quota_caps(binary, token_port, FixtureHandler.port, lines)
        test_admin_no_limits(binary, token_port, FixtureHandler.port, lines)
    finally:
        fixture_server.shutdown()
        fixture_server.server_close()
        token_server.shutdown()
        token_server.server_close()

    sys.stdout.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)
