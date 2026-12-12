"""Boot the shipped wormhole binary and the shipped auth test. This file does not reimplement them."""

import argparse
import contextlib
import hashlib
import http.client
import json
import re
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
FIXTURES = Path(__file__).resolve().parent / "fixtures"
STORED_EMAIL = "stored@embedder.test"


class TokenHandler(BaseHTTPRequestHandler):
    tokens = {}
    jwks = b""
    chunked_split = False

    def send_chunked_split(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        size_line = ("%x\r\n" % len(body)).encode("ascii")
        split = min(16, len(body))
        self.wfile.write(size_line + body[:split])
        self.wfile.flush()
        time.sleep(0.02)
        self.wfile.write(body[split:] + b"\r\n0\r\n\r\n")
        self.wfile.flush()

    def do_GET(self):
        if self.path == "/jwks" and TokenHandler.jwks:
            if TokenHandler.chunked_split:
                self.send_chunked_split(200, TokenHandler.jwks)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(TokenHandler.jwks)))
            self.end_headers()
            self.wfile.write(TokenHandler.jwks)
            return
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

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
        if TokenHandler.chunked_split:
            self.send_chunked_split(status, body)
            return
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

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


def query_map(url):
    parsed = urllib.parse.urlparse(url)
    return parsed, urllib.parse.parse_qs(parsed.query)


def flip_signature(jwt):
    dot = jwt.rfind(".")
    chars = list(jwt)
    chars[dot + 1] = "B" if chars[dot + 1] == "A" else "A"
    return "".join(chars)


def plant_email(db_path):
    connection = sqlite3.connect(db_path, timeout=5)
    try:
        connection.execute("UPDATE embedders SET email = ? WHERE id = ?", (STORED_EMAIL, "demo-embedder"))
        connection.commit()
    finally:
        connection.close()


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


def begin(host, port):
    status, headers, body = http_exchange(host, port, "GET", "/auth/google")
    locations = header_values(headers, "Location")
    expect(status == 302 and len(locations) == 1, "sign-in start status %s" % status)
    parsed, query = query_map(locations[0])
    expect(parsed.scheme == "https" and parsed.netloc == "accounts.google.com", "sign-in location %s" % locations[0])
    for key in ("client_id", "redirect_uri", "response_type", "scope", "prompt", "state"):
        expect(key in query and query[key][0] != "", "missing %s" % key)
    expect("openid" in query["scope"][0], "scope missing openid")
    expect(query["prompt"] == ["select_account"], "unexpected prompt %r" % (query.get("prompt"),))
    cookie = set_cookie(headers, "wh_oauth_state")
    expect(cookie != "" and cookie == query["state"][0], "state cookie did not match the redirect")
    return locations[0], cookie, body


def callback(host, port, cookie, state, code):
    path = "/auth/google/callback?" + urllib.parse.urlencode({"code": code, "state": state})
    return http_exchange(host, port, "GET", path, headers={"Cookie": "wh_oauth_state=" + cookie})


def reject_case(host, port, code, expected):
    _location, cookie, _body = begin(host, port)
    status, headers, body = callback(host, port, cookie, cookie, code)
    text = body.decode("utf-8", "replace")
    expect(status == 400 and ("auth_result=" + expected) in text, "%s body %s %r" % (code, status, text))
    expect(set_cookie(headers, "wh_dashboard") == "", "%s created a session" % code)
    return "http_%s=rejected" % expected if expected != "state_mismatch" else "http_state_mismatch=yes"


def sign_in(host, port, code):
    _location, cookie, _body = begin(host, port)
    status, headers, body = callback(host, port, cookie, cookie, code)
    dashboard = set_cookie(headers, "wh_dashboard")
    expect(status == 302 and dashboard != "", "sign-in %s status %s" % (code, status))
    locations = header_values(headers, "Location")
    expect(locations == ["/dashboard/"], "sign-in location %r" % locations)
    return dashboard, body


def dashboard_get(host, port, cookie=""):
    headers = {"Cookie": "wh_dashboard=" + cookie} if cookie else {}
    return http_exchange(host, port, "GET", "/dashboard/", headers=headers)


def csrf_from(html):
    match = re.search(r'<meta name="csrf" content="([^"]*)"', html)
    expect(match is not None, "signed-in page has no csrf")
    return match.group(1)


def grant(host, port, cookie, csrf, subject, unlimited):
    body = urllib.parse.urlencode({"subject": subject, "unlimited": unlimited, "csrf": csrf}).encode("utf-8")
    return http_exchange(
        host,
        port,
        "POST",
        "/dashboard/grant",
        body=body,
        headers={
            "Cookie": "wh_dashboard=" + cookie,
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )


def set_admin_flag(host, port, cookie, csrf, subject, admin):
    body = urllib.parse.urlencode({"subject": subject, "admin": admin, "csrf": csrf}).encode("utf-8")
    return http_exchange(
        host,
        port,
        "POST",
        "/dashboard/admin",
        body=body,
        headers={
            "Cookie": "wh_dashboard=" + cookie,
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )


def remember_admin(db_path, entry):
    conn = sqlite3.connect(db_path, timeout=5)
    try:
        conn.execute("INSERT OR IGNORE INTO admins (entry) VALUES (?)", (entry.lower() if "@" in entry else entry,))
        conn.commit()
    finally:
        conn.close()


def admin_entries(db_path):
    conn = sqlite3.connect(db_path, timeout=5)
    try:
        return [row[0] for row in conn.execute("SELECT entry FROM admins ORDER BY entry")]
    finally:
        conn.close()


def saved_admin(db_path, subject):
    conn = sqlite3.connect(db_path, timeout=5)
    try:
        row = conn.execute(
            "SELECT EXISTS(SELECT 1 FROM admins WHERE entry = embedders.id "
            "OR (embedders.email <> '' AND entry = lower(embedders.email))) "
            "FROM embedders WHERE id = ?",
            (subject,),
        ).fetchone()
        return None if row is None else int(row[0])
    finally:
        conn.close()


def set_remaining(host, port, cookie, csrf, user, remaining):
    body = urllib.parse.urlencode({"user": user, "remaining": remaining, "csrf": csrf}).encode("utf-8")
    return http_exchange(
        host,
        port,
        "POST",
        "/dashboard/users",
        body=body,
        headers={
            "Cookie": "wh_dashboard=" + cookie,
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )


def proxy_fetch(host, port, token):
    return http_exchange(host, port, "GET", "/p/%s/https://fixture.local/page" % token)


def proxy_obs(name, status, body):
    present = b"fixture-ok" in body
    return "%s status=%s fixture_body=%s" % (name, status, "present" if present else "absent")


def launch_once(binary, number, scratch):
    with tempfile.TemporaryDirectory() as tmp:
        db_path = str(Path(tmp) / "wormhole.sqlite")
        proc, host, port = start_server(
            binary,
            base_args(
                db_path,
                ["--demo", "--google-client-id", "test-client", "--google-client-secret", "test-secret"],
            ),
        )
        try:
            plant_email(db_path)
            status, _headers, body = http_exchange(host, port, "GET", "/dashboard/")
            text = body.decode("utf-8", "replace")
            expect(status == 200, "dashboard status %s" % status)
            expect("Sign in with Google" in text, "dashboard has no sign-in affordance")
            expect(STORED_EMAIL not in text, "logged-out dashboard showed a stored email")
            expect("@" not in text, "logged-out dashboard included an email")
            location, _cookie, start_body = begin(host, port)
            record = "\n".join(
                [
                    "GET /dashboard/",
                    "status %s" % status,
                    text,
                    "GET /auth/google",
                    "status 302",
                    "location %s" % location,
                    start_body.decode("utf-8", "replace"),
                    "stored_email_absent=yes",
                    "",
                ]
            )
            if scratch is not None:
                (scratch / ("dashboard-launch-%s.txt" % number)).write_text(record, encoding="utf-8")
        finally:
            stop_process(proc)


def script_load(scratch, lines):
    node = shutil.which("node")
    expect(node is not None, "node is not available")
    scripts = sorted((WEB / "dashboard").glob("*.js"))
    expect(scripts, "no dashboard script")
    for script in scripts:
        source = script.read_text(encoding="utf-8")
        expect('type="module"' not in (WEB / "dashboard" / "index.html").read_text(encoding="utf-8"), "module script")
        completed = subprocess.run(
            [
                node,
                "-e",
                "const fs=require('fs'); const vm=require('vm');"
                "const source=fs.readFileSync(process.argv[1],'utf8');"
                "vm.runInNewContext(source,{window:{}},{filename:process.argv[1]});",
                str(script),
            ],
            capture_output=True,
            text=True,
        )
        expect(completed.returncode == 0, "script load %s %s" % (script.name, completed.stderr))
        expect("require" not in source and "module" not in source, "script names a node global")
    lines.append("script_load=ok")
    if scratch is not None:
        (scratch / "dashboard-script-load.log").write_text("script_load=ok\n", encoding="utf-8")


def run_cpp(auth_exe, lines):
    completed = subprocess.run([auth_exe, str(FIXTURES)], capture_output=True, text=True)
    if completed.stdout:
        lines.extend(line for line in completed.stdout.splitlines() if line.strip())
    expect(completed.returncode == 0, "auth test exit %s %s" % (completed.returncode, completed.stderr))


def run_http(binary, lines, scratch):
    admin_jwt = (FIXTURES / "admin.jwt").read_text(encoding="utf-8").strip()
    member_jwt = (FIXTURES / "member.jwt").read_text(encoding="utf-8").strip()
    evil_jwt = (FIXTURES / "evil.jwt").read_text(encoding="utf-8").strip()
    expired_jwt = (FIXTURES / "expired.jwt").read_text(encoding="utf-8").strip()
    badaud_jwt = (FIXTURES / "badaud.jwt").read_text(encoding="utf-8").strip()
    TokenHandler.tokens = {
        "admin": admin_jwt,
        "member": member_jwt,
        "badsig": flip_signature(admin_jwt),
        "evil": evil_jwt,
        "expired": expired_jwt,
        "badaud": badaud_jwt,
    }
    token_server = ThreadingHTTPServer(("127.0.0.1", 0), TokenHandler)
    thread = threading.Thread(target=token_server.serve_forever, daemon=True)
    thread.start()
    token_port = token_server.server_address[1]
    try:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "wormhole.sqlite")
            args = base_args(
                db_path,
                [
                    "--allow",
                    "https://fixture.local/page",
                    "--session",
                    "tok,visitor,sub-trusted,500,0",
                    "--session",
                    "tok0,visitor0,sub-trusted,0,0",
                    "--google-client-id",
                    "test-client",
                    "--google-client-secret",
                    "test-secret",
                    "--oauth-token-url",
                    "http://127.0.0.1:%d/token" % token_port,
                    "--oauth-jwks-file",
                    str(FIXTURES / "jwks.json"),
                ],
            )
            proc, host, port = start_server(binary, args)
            try:
                location, cookie, _body = begin(host, port)
                status, headers, body = callback(host, port, cookie, cookie + "x", "admin")
                text = body.decode("utf-8", "replace")
                expect(status == 400 and "auth_result=state_mismatch" in text, "state mismatch %s %r" % (status, text))
                expect(set_cookie(headers, "wh_dashboard") == "", "mismatch created a session")
                status, headers, body = callback(host, port, cookie, cookie, "admin")
                expect(status == 302 and set_cookie(headers, "wh_dashboard") != "", "issued state was not reusable")
                expect(saved_admin(db_path, "sub-admin") == 0, "sign-in stored an admin")
                expect("ada@embedder.test" not in admin_entries(db_path), "sign-in wrote the admin list")
                remember_admin(db_path, "ada@embedder.test")
                # Drop this session. The cases below each issue a fresh state.
                lines.append("http_state_mismatch=yes")
                lines.append(reject_case(host, port, "badsig", "bad_signature"))
                lines.append(reject_case(host, port, "evil", "bad_issuer"))
                lines.append(reject_case(host, port, "expired", "expired"))
                lines.append(reject_case(host, port, "badaud", "bad_audience"))

                admin_cookie, _body = sign_in(host, port, "admin")
                status, _headers, body = dashboard_get(host, port, admin_cookie)
                admin_html = body.decode("utf-8", "replace")
                expect(status == 200 and "ada@embedder.test" in admin_html, "admin page missing the stored email")
                expect('id="unlimited-grant"' in admin_html, "admin page missing the grant control")
                expect("Grant unlimited access" in admin_html and "Revoke unlimited access" in admin_html, "grant buttons")
                expect('id="admin-list"' in admin_html and "ada@embedder.test" in admin_html, "admin page missing the admin list")
                expect("Grant admin" in admin_html and "Revoke admin" in admin_html, "admin buttons")
                expect("sub-admin" in admin_entries(db_path), "sign-in did not save the admin subject")
                expect('id="account-directory"' in admin_html, "admin page missing embedder accounts")
                expect('id="user-directory"' in admin_html, "admin page missing end users")
                expect('name="user" value="visitor"' in admin_html, "admin page missing the seeded user")
                if scratch is not None:
                    (scratch / "dashboard-admin.txt").write_text(admin_html, encoding="utf-8")

                member_cookie, _body = sign_in(host, port, "member")
                status, _headers, body = dashboard_get(host, port, member_cookie)
                member_html = body.decode("utf-8", "replace")
                expect(status == 200 and "moe@embedder.test" in member_html, "member page missing the stored email")
                expect("unlimited-grant" not in member_html, "member page has the grant control")
                expect("Grant unlimited" not in member_html and "Revoke unlimited" not in member_html, "member grant text")
                expect("admin-list" not in member_html and "Grant admin" not in member_html, "member page lists admins")
                expect(saved_admin(db_path, "sub-member") == 0, "member sign-in stored an admin")
                expect("account-directory" not in member_html and "user-directory" not in member_html, "member page lists accounts")
                expect("ada@embedder.test" not in member_html, "member page shows another embedder")
                admin_directory = dashboard_get(host, port, admin_cookie)[2].decode("utf-8", "replace")
                expect("moe@embedder.test" in admin_directory, "admin directory missing the member email")
                if scratch is not None:
                    (scratch / "dashboard-member.txt").write_text(member_html, encoding="utf-8")

                status, _headers, body = dashboard_get(host, port)
                logged_out = body.decode("utf-8", "replace")
                expect(status == 200 and "Sign in with Google" in logged_out, "logged-out page lost sign-in")
                expect("ada@embedder.test" not in logged_out and "moe@embedder.test" not in logged_out, "logged-out identity")
                lines.append("logged_out_hides_email=yes")

                status, _headers, body = proxy_fetch(host, port, "tok")
                lines.append(proxy_obs("balance0_ungranted", status, body))
                expect(status == 403 and b"fixture-ok" not in body and b"byte limit" in body, "ungranted proxy")

                member_page = dashboard_get(host, port, member_cookie)[2].decode("utf-8", "replace")
                member_status, _headers, member_body = grant(
                    host, port, member_cookie, csrf_from(member_page), "sub-trusted", "1"
                )
                expect(member_status == 403, "member grant status %s" % member_status)
                expect(b"grant_bit=1" not in member_body, "member grant changed the flag")

                admin_page = dashboard_get(host, port, admin_cookie)[2].decode("utf-8", "replace")
                grant_status, _headers, grant_body = grant(
                    host, port, admin_cookie, csrf_from(admin_page), "sub-trusted", "1"
                )
                grant_text = grant_body.decode("utf-8", "replace")
                expect(grant_status == 200 and 'id="grant-result">grant_bit=1' in grant_text, "admin grant %s" % grant_status)
                status, _headers, body = proxy_fetch(host, port, "tok")
                lines.append(proxy_obs("balance0_granted", status, body))
                expect(status == 200 and b"fixture-ok" in body, "granted proxy")
                zero_status, _headers, zero_body = proxy_fetch(host, port, "tok0")
                zero_line = proxy_obs("user_remaining_0", zero_status, zero_body)
                expect(zero_status == 403 and b"fixture-ok" not in zero_body, "user cap")
            finally:
                stop_process(proc)

            proc, host, port = start_server(binary, args)
            try:
                status, _headers, body = proxy_fetch(host, port, "tok")
                lines.append(proxy_obs("reopen_proxy", status, body))
                expect(status == 200 and b"fixture-ok" in body, "reopen proxy")
                page = dashboard_get(host, port, admin_cookie)[2].decode("utf-8", "replace")
                revoke_status, _headers, revoke_body = grant(
                    host, port, admin_cookie, csrf_from(page), "sub-trusted", "0"
                )
                revoke_text = revoke_body.decode("utf-8", "replace")
                expect(revoke_status == 200 and 'id="grant-result">grant_bit=0' in revoke_text, "revoke")
                status, _headers, body = proxy_fetch(host, port, "tok")
                lines.append(proxy_obs("balance0_revoked", status, body))
                expect(status == 403 and b"fixture-ok" not in body, "revoked proxy")
                lines.append(zero_line)

                user_status, _headers, user_body = set_remaining(
                    host, port, admin_cookie, csrf_from(page), "visitor", "321"
                )
                user_text = user_body.decode("utf-8", "replace")
                expect(
                    user_status == 200 and 'id="user-result">user=visitor remaining=321' in user_text,
                    "admin remaining %s" % user_status,
                )
                expect('value="321"' in user_text, "admin page did not show the new remaining")
                member_now = dashboard_get(host, port, member_cookie)[2].decode("utf-8", "replace")
                member_status, _headers, member_body = set_remaining(
                    host, port, member_cookie, csrf_from(member_now), "visitor", "1"
                )
                expect(member_status == 403, "member remaining status %s" % member_status)
                expect(b"user-result" not in member_body, "member remaining wrote a result")
                still = dashboard_get(host, port, admin_cookie)[2].decode("utf-8", "replace")
                expect('value="321"' in still, "member post changed remaining")
                missing_status, _headers, missing_body = set_remaining(
                    host, port, admin_cookie, csrf_from(still), "missing-user", "4"
                )
                expect(
                    missing_status == 404 and b"That user is not on file." in missing_body,
                    "missing user status %s" % missing_status,
                )
                after_missing = dashboard_get(host, port, admin_cookie)[2].decode("utf-8", "replace")
                expect("missing-user" not in after_missing, "missing user was inserted")
                bad_status, _headers, _bad_body = set_remaining(
                    host, port, admin_cookie, csrf_from(after_missing), "visitor", "-5"
                )
                expect(bad_status == 400, "negative remaining status %s" % bad_status)
                after_bad = dashboard_get(host, port, admin_cookie)[2].decode("utf-8", "replace")
                expect('value="321"' in after_bad, "negative remaining changed the stored user")
                expect(saved_admin(db_path, "sub-trusted") == 0, "seeded embedder was admin")
                member_now = dashboard_get(host, port, member_cookie)[2].decode("utf-8", "replace")
                member_admin_status, _headers, member_admin_body = set_admin_flag(
                    host, port, member_cookie, csrf_from(member_now), "sub-trusted", "1"
                )
                expect(member_admin_status == 403, "member admin status %s" % member_admin_status)
                expect(b"admin-result" not in member_admin_body, "member admin wrote a result")
                expect(saved_admin(db_path, "sub-trusted") == 0, "member admin changed the list")
                admin_now = dashboard_get(host, port, admin_cookie)[2].decode("utf-8", "replace")
                admin_status, _headers, admin_body = set_admin_flag(
                    host, port, admin_cookie, csrf_from(admin_now), "sub-trusted", "1"
                )
                admin_text = admin_body.decode("utf-8", "replace")
                expect(
                    admin_status == 200 and 'id="admin-result">admin_bit=1' in admin_text,
                    "admin grant %s" % admin_status,
                )
                expect(saved_admin(db_path, "sub-trusted") == 1, "admin grant did not save the row")
                cleared_status, _headers, cleared_body = set_admin_flag(
                    host, port, admin_cookie, csrf_from(admin_text), "sub-trusted", "0"
                )
                cleared_text = cleared_body.decode("utf-8", "replace")
                expect(
                    cleared_status == 200 and 'id="admin-result">admin_bit=0' in cleared_text,
                    "admin revoke %s" % cleared_status,
                )
                expect(saved_admin(db_path, "sub-trusted") == 0, "admin revoke left the row listed")
                missing_admin_status, _headers, missing_admin_body = set_admin_flag(
                    host, port, admin_cookie, csrf_from(cleared_text), "missing-embedder", "1"
                )
                expect(
                    missing_admin_status == 404 and b"That embedder is not on file." in missing_admin_body,
                    "missing admin status %s" % missing_admin_status,
                )
                expect(saved_admin(db_path, "missing-embedder") is None, "missing admin was inserted")
            finally:
                stop_process(proc)
    finally:
        token_server.shutdown()
        token_server.server_close()


def run_dashboard_origin(binary, lines):
    admin_jwt = (FIXTURES / "admin.jwt").read_text(encoding="utf-8").strip()
    member_jwt = (FIXTURES / "member.jwt").read_text(encoding="utf-8").strip()
    TokenHandler.tokens = {"admin": admin_jwt, "member": member_jwt}
    TokenHandler.jwks = (FIXTURES / "jwks.json").read_bytes()
    TokenHandler.chunked_split = True
    token_server = ThreadingHTTPServer(("127.0.0.1", 0), TokenHandler)
    thread = threading.Thread(target=token_server.serve_forever, daemon=True)
    thread.start()
    token_port = token_server.server_address[1]
    main_origin = "https://wormhole.internetbowser.com"
    api_origin = "https://wormhole-api.internetbowser.com"
    try:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "wormhole.sqlite")
            args = [
                "--listen",
                "127.0.0.1:0",
                "--public-origin",
                api_origin,
                "--db",
                db_path,
                "--web",
                str(WEB),
                "--allow",
                "https://fixture.local/page",
                "--session",
                "tok,visitor,sub-trusted,500,0",
                "--google-client-id",
                "test-client",
                "--google-client-secret",
                "test-secret",
                "--oauth-token-url",
                "http://127.0.0.1:%d/token" % token_port,
                "--oauth-jwks-url",
                "http://127.0.0.1:%d/jwks" % token_port,
            ]
            proc, host, port = start_server(binary, args)
            try:
                for path in ("/dashboard", "/dashboard/"):
                    status, headers, _body = http_exchange(host, port, "GET", path)
                    expect(
                        status == 302 and header_values(headers, "Location") == [main_origin + "/dashboard"],
                        "api %s redirect %s %r" % (path, status, header_values(headers, "Location")),
                    )

                status, headers, _body = http_exchange(host, port, "GET", "/auth/google")
                expect(status == 302, "api auth start %s" % status)
                locations = header_values(headers, "Location")
                parsed, query = query_map(locations[0])
                expect(
                    query.get("redirect_uri") == [api_origin + "/auth/google/callback"],
                    "redirect_uri %r" % (query.get("redirect_uri"),),
                )
                state = set_cookie(headers, "wh_oauth_state")
                expect(state != "", "missing state cookie")
                raw_cookies = "\n".join(header_values(headers, "Set-Cookie"))
                expect("; Secure" in raw_cookies, "https cookie missing Secure")

                bad_status, bad_headers, _bad_body = callback(host, port, state, state + "x", "member")
                expect(
                    bad_status == 302
                    and header_values(bad_headers, "Location") == [main_origin + "/dashboard?auth_error=state_mismatch"],
                    "error redirect %s %r" % (bad_status, header_values(bad_headers, "Location")),
                )

                cb_status, cb_headers, _cb_body = callback(host, port, state, state, "member")
                member_cookie = set_cookie(cb_headers, "wh_dashboard")
                expect(
                    cb_status == 302
                    and member_cookie != ""
                    and header_values(cb_headers, "Location") == [main_origin + "/dashboard"],
                    "chunked member sign-in %s %r" % (cb_status, header_values(cb_headers, "Location")),
                )
                expect("; Secure" in "\n".join(header_values(cb_headers, "Set-Cookie")), "session cookie missing Secure")

                opt_ok, opt_headers, _ = http_exchange(
                    host, port, "OPTIONS", "/dashboard/session", headers={"Origin": main_origin}
                )
                expect(
                    opt_ok == 204
                    and header_values(opt_headers, "Access-Control-Allow-Origin") == [main_origin]
                    and header_values(opt_headers, "Access-Control-Allow-Credentials") == ["true"],
                    "preflight ok %s %r" % (opt_ok, opt_headers),
                )
                opt_bad, _, _ = http_exchange(
                    host, port, "OPTIONS", "/dashboard/session", headers={"Origin": "https://evil.example"}
                )
                expect(opt_bad == 403, "preflight evil %s" % opt_bad)

                lo_status, lo_headers, lo_body = http_exchange(
                    host, port, "GET", "/dashboard/session", headers={"Origin": main_origin}
                )
                lo_json = json.loads(lo_body.decode("utf-8"))
                expect(
                    lo_status == 200
                    and lo_json.get("signedIn") is False
                    and lo_json.get("googleConfigured") is True
                    and header_values(lo_headers, "Access-Control-Allow-Origin") == [main_origin],
                    "logged-out session %s %r" % (lo_status, lo_json),
                )

                m_status, _, m_body = http_exchange(
                    host,
                    port,
                    "GET",
                    "/dashboard/session",
                    headers={"Origin": main_origin, "Cookie": "wh_dashboard=" + member_cookie},
                )
                m_json = json.loads(m_body.decode("utf-8"))
                expect(
                    m_status == 200
                    and m_json.get("signedIn") is True
                    and m_json["embedder"]["email"] == "moe@embedder.test"
                    and m_json["embedder"]["admin"] is False
                    and "admins" not in m_json
                    and "embedders" not in m_json
                    and "users" not in m_json,
                    "member session json %r" % (m_json,),
                )

                remember_admin(db_path, "ada@embedder.test")
                s2, h2, _ = http_exchange(host, port, "GET", "/auth/google?next=/admin")
                expect(s2 == 302, "admin auth start %s" % s2)
                state2 = set_cookie(h2, "wh_oauth_state")
                next2 = set_cookie(h2, "wh_oauth_next")
                expect(next2 == "/admin", "next cookie %r" % (next2,))
                cb2_path = "/auth/google/callback?" + urllib.parse.urlencode({"code": "admin", "state": state2})
                cb2_status, cb2_headers, _ = http_exchange(
                    host,
                    port,
                    "GET",
                    cb2_path,
                    headers={"Cookie": "wh_oauth_state=%s; wh_oauth_next=%s" % (state2, next2)},
                )
                admin_cookie = set_cookie(cb2_headers, "wh_dashboard")
                expect(
                    cb2_status == 302
                    and admin_cookie != ""
                    and header_values(cb2_headers, "Location") == [main_origin + "/admin"],
                    "admin next=/admin redirect %s %r" % (cb2_status, header_values(cb2_headers, "Location")),
                )

                a_status, _, a_body = http_exchange(
                    host,
                    port,
                    "GET",
                    "/dashboard/session",
                    headers={"Origin": main_origin, "Cookie": "wh_dashboard=" + admin_cookie},
                )
                a_json = json.loads(a_body.decode("utf-8"))
                expect(
                    a_status == 200
                    and a_json.get("signedIn") is True
                    and a_json["embedder"]["admin"] is True
                    and "ada@embedder.test" in a_json.get("admins", [])
                    and any(row["subject"] == "sub-trusted" for row in a_json.get("embedders", []))
                    and any(row["id"] == "visitor" for row in a_json.get("users", [])),
                    "admin session json %r" % (a_json,),
                )
                admin_csrf = a_json["csrf"]

                evil_post, _, _ = http_exchange(
                    host,
                    port,
                    "POST",
                    "/dashboard/grant",
                    body=urllib.parse.urlencode({"subject": "sub-trusted", "unlimited": "1", "csrf": admin_csrf}).encode(),
                    headers={
                        "Origin": "https://evil.example",
                        "Accept": "application/json",
                        "Cookie": "wh_dashboard=" + admin_cookie,
                        "Content-Type": "application/x-www-form-urlencoded",
                    },
                )
                expect(evil_post == 403, "evil origin post %s" % evil_post)

                g_status, g_headers, g_body = http_exchange(
                    host,
                    port,
                    "POST",
                    "/dashboard/grant",
                    body=urllib.parse.urlencode({"subject": "sub-trusted", "unlimited": "1", "csrf": admin_csrf}).encode(),
                    headers={
                        "Origin": main_origin,
                        "Accept": "application/json",
                        "Cookie": "wh_dashboard=" + admin_cookie,
                        "Content-Type": "application/x-www-form-urlencoded",
                    },
                )
                g_json = json.loads(g_body.decode("utf-8"))
                expect(
                    g_status == 200
                    and g_json.get("ok") is True
                    and header_values(g_headers, "Access-Control-Allow-Origin") == [main_origin]
                    and any(row["subject"] == "sub-trusted" and row["unlimited"] is True for row in g_json["embedders"]),
                    "json grant %s %r" % (g_status, g_json),
                )

                ad_status, _, ad_body = http_exchange(
                    host,
                    port,
                    "POST",
                    "/dashboard/admin",
                    body=urllib.parse.urlencode({"subject": "sub-trusted", "admin": "1", "csrf": admin_csrf}).encode(),
                    headers={
                        "Origin": main_origin,
                        "Accept": "application/json",
                        "Cookie": "wh_dashboard=" + admin_cookie,
                        "Content-Type": "application/x-www-form-urlencoded",
                    },
                )
                ad_json = json.loads(ad_body.decode("utf-8"))
                expect(
                    ad_status == 200
                    and ad_json.get("ok") is True
                    and any(row["subject"] == "sub-trusted" and row["admin"] is True for row in ad_json["embedders"]),
                    "json admin %s %r" % (ad_status, ad_json),
                )

                u_status, _, u_body = http_exchange(
                    host,
                    port,
                    "POST",
                    "/dashboard/users",
                    body=urllib.parse.urlencode({"user": "visitor", "remaining": "222", "csrf": admin_csrf}).encode(),
                    headers={
                        "Origin": main_origin,
                        "Accept": "application/json",
                        "Cookie": "wh_dashboard=" + admin_cookie,
                        "Content-Type": "application/x-www-form-urlencoded",
                    },
                )
                u_json = json.loads(u_body.decode("utf-8"))
                expect(
                    u_status == 200
                    and u_json.get("ok") is True
                    and any(row["id"] == "visitor" and row["remaining"] == 222 for row in u_json["users"]),
                    "json users %s %r" % (u_status, u_json),
                )

                out_status, _, out_body = http_exchange(
                    host,
                    port,
                    "POST",
                    "/dashboard/logout",
                    body=urllib.parse.urlencode({"csrf": admin_csrf}).encode(),
                    headers={
                        "Origin": main_origin,
                        "Accept": "application/json",
                        "Cookie": "wh_dashboard=" + admin_cookie,
                        "Content-Type": "application/x-www-form-urlencoded",
                    },
                )
                out_json = json.loads(out_body.decode("utf-8"))
                expect(out_status == 200 and out_json.get("signedIn") is False, "logout %s %r" % (out_status, out_json))

                after_status, _, after_body = http_exchange(
                    host,
                    port,
                    "GET",
                    "/dashboard/session",
                    headers={"Origin": main_origin, "Cookie": "wh_dashboard=" + admin_cookie},
                )
                expect(
                    after_status == 200 and json.loads(after_body.decode("utf-8")).get("signedIn") is False,
                    "session still alive after logout",
                )
                lines.append("chunked_oauth_and_dashboard_origin=ok")
            finally:
                stop_process(proc)
    finally:
        TokenHandler.chunked_split = False
        TokenHandler.jwks = b""
        token_server.shutdown()
        token_server.server_close()


def try_playwright(binary, scratch):
    if scratch is None:
        return
    try:
        version = subprocess.run(
            ["npx.cmd", "--yes", "playwright", "--version"],
            capture_output=True,
            text=True,
            timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        (scratch / "playwright-unavailable.txt").write_text(str(exc), encoding="utf-8")
        return
    if version.returncode != 0:
        (scratch / "playwright-unavailable.txt").write_text(version.stderr or version.stdout or "playwright unavailable", encoding="utf-8")
        return
    shot = scratch / "dashboard.png"
    script = scratch / "dashboard-shot.mjs"
    script.write_text(
        "\n".join(
            [
                "import { chromium } from 'playwright';",
                "const browser = await chromium.launch();",
                "const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });",
                "const errors = [];",
                "page.on('pageerror', (error) => errors.push(String(error)));",
                "await page.goto(process.argv[2], { waitUntil: 'networkidle' });",
                "const link = page.locator('a[href=\"/auth/google\"]');",
                "await link.waitFor({ state: 'visible' });",
                "const box = await link.boundingBox();",
                "if (!box || box.width < 40 || box.height < 20) throw new Error('sign-in box');",
                "await page.screenshot({ path: process.argv[3], fullPage: true });",
                "if (errors.length) throw new Error(errors.join('\\n'));",
                "await browser.close();",
            ]
        ),
        encoding="utf-8",
    )
    with tempfile.TemporaryDirectory() as tmp:
        db_path = str(Path(tmp) / "wormhole.sqlite")
        proc, host, port = start_server(
            binary,
            base_args(db_path, ["--demo", "--google-client-id", "test-client", "--google-client-secret", "test-secret"]),
        )
        try:
            completed = subprocess.run(
                ["npx.cmd", "--yes", "playwright", "test", "--version"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            del completed
            shot_run = subprocess.run(
                ["node", str(script), "http://%s:%d/dashboard/" % (host, port), str(shot)],
                capture_output=True,
                text=True,
                timeout=90,
                cwd=str(scratch),
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            (scratch / "playwright-unavailable.txt").write_text(str(exc), encoding="utf-8")
            return
        finally:
            stop_process(proc)
    if shot_run.returncode != 0 or not shot.is_file():
        (scratch / "playwright-unavailable.txt").write_text(
            (shot_run.stderr or shot_run.stdout or "screenshot was not produced"),
            encoding="utf-8",
        )
        return
    expect(shot.stat().st_size >= 2000, "dashboard screenshot is blank")


def run_feedback(binary, lines):
    with tempfile.TemporaryDirectory() as tmp:
        db_path = str(Path(tmp) / "feedback.sqlite")
        origin = "http://127.0.0.1:3000"
        args = base_args(db_path, ["--demo", "--dashboard-origin", origin, "--trust-proxy", "127.0.0.1"])
        proc, host, port = start_server(binary, args)
        try:
            def request(method, path, body=None, headers=None):
                return http_exchange(host, port, method, path, body, headers)

            submit_path = "/v1/feedback"
            mcp_path = submit_path + "/mcp"
            triage_path = "/dashboard/feedback"
            report = {"category": "bug", "title": "Example 🐛", "message": "<b>Example</b>\nSecond line"}
            raw = json.dumps(report)
            json_headers = {"Content-Type": "application/json", "Origin": origin}
            status, headers, _ = request("OPTIONS", submit_path, headers={"Origin": origin})
            expect(status == 204 and header_values(headers, "Access-Control-Allow-Origin") == [origin],
                   "feedback form CORS preflight")
            expect(request("POST", submit_path, raw, {"Content-Type": "application/json",
                                                      "Origin": "https://other.test"})[0] == 403,
                   "unexpected browser origin refused")
            expect(request("POST", submit_path, "{}", json_headers)[0] == 400, "empty feedback refused")
            expect(request("POST", submit_path, raw)[0] == 415, "JSON content type required")
            expect(request("POST", submit_path, b"\xff", json_headers)[0] == 400, "invalid UTF-8 refused")
            status, headers, payload = request("POST", submit_path, raw, json_headers)
            report_id = json.loads(payload)["id"]
            expect(status == 201 and re.fullmatch(r"fb_[a-f0-9]{32}", report_id), "HTTP feedback receipt")
            expect(header_values(headers, "Access-Control-Allow-Origin") == [origin], "feedback form CORS")

            mcp_headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}

            def rpc(method, params=None, ident="request-1"):
                body = {"jsonrpc": "2.0", "method": method}
                if params is not None:
                    body["params"] = params
                if ident is not None:
                    body["id"] = ident
                status, _, payload = request("POST", mcp_path, json.dumps(body), mcp_headers)
                return status, json.loads(payload) if payload else None

            status, initialized = rpc("initialize", {"protocolVersion": "2025-11-25",
                                                     "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}})
            expect(status == 200 and initialized["id"] == "request-1" and
                   initialized["result"]["protocolVersion"] == "2025-11-25", "MCP initialize")
            mcp_headers["MCP-Protocol-Version"] = "2025-11-25"
            expect(rpc("notifications/initialized", ident=None) == (202, None), "MCP notification")
            expect(rpc("tools/list")[1]["result"]["tools"][0]["name"] == "submit_feedback", "MCP tool discovery")
            expect(request("GET", mcp_path)[0] == 405, "MCP standalone stream is optional")
            tool = {"name": "submit_feedback", "arguments": {**report, "email": "reply@example.com"}}
            result = rpc("tools/call", tool)[1]["result"]
            expect(not result["isError"] and "fb_" in result["content"][0]["text"], "MCP feedback receipt")

            for _ in range(3):
                expect(request("POST", submit_path, raw, json_headers)[0] == 201, "submissions within limit")
            expect(request("POST", submit_path, raw, json_headers)[0] == 429, "shared HTTP/MCP feedback limit")
            expect(rpc("tools/call", tool)[1]["result"]["isError"], "MCP tool reports rate limit")
            for i in range(1, 23):
                headers = {**json_headers, "X-Forwarded-For": f"192.0.2.{i}"}
                expect(request("POST", submit_path, raw, headers)[0] == 201, "other clients can submit")

            def dashboard_headers(token):
                return {"Cookie": "wh_dashboard=" + token, "Accept": "application/json", "Origin": origin,
                        "Content-Type": "application/x-www-form-urlencoded"}

            with contextlib.closing(sqlite3.connect(db_path, timeout=5)) as db, db:
                db.execute("INSERT INTO embedders (id, balance) VALUES ('feedback-admin', 0)")
                db.execute("INSERT INTO admins (entry) VALUES ('feedback-admin')")
                db.executemany("INSERT INTO dashboard_sessions VALUES (?, ?, ?, ?)", [
                    (hashlib.sha256(token.encode()).hexdigest(), subject, "feedback-csrf", time.time_ns() + 60_000_000_000)
                    for token, subject in [("admin-token", "feedback-admin"), ("viewer-token", "demo-embedder")]
                ])
            expect(request("GET", triage_path, headers={"Accept": "application/json"})[0] == 403,
                   "anonymous feedback queue access refused")
            expect(request("GET", triage_path, headers=dashboard_headers("viewer-token"))[0] == 403,
                   "non-admin feedback queue access refused")
            admin = dashboard_headers("admin-token")
            status, headers, payload = request("GET", triage_path + "?status=new", headers=admin)
            page = json.loads(payload)
            expect(status == 200 and len(page["reports"]) == 25 and page["nextCursor"], "admin queue first page")
            expect(header_values(headers, "Cache-Control") == ["no-store"], "admin feedback is not cached")
            cursor_query = urllib.parse.urlencode({"status": "new", "cursor": page["nextCursor"]})
            page_two = json.loads(request("GET", triage_path + "?" + cursor_query, headers=admin)[2])
            expect(len(page_two["reports"]) == 2 and page_two["nextCursor"] is None, "admin queue second page")
            rows = {row["id"]: row for row in page["reports"] + page_two["reports"]}
            expect(len(rows) == 27 and rows[report_id]["message"] == report["message"], "reports and content preserved")
            expect(any(row["source"] == "mcp" and row["email"] == "reply@example.com" for row in rows.values()),
                   "MCP report enters the same triage queue")
            update = urllib.parse.urlencode({"id": report_id, "status": "resolved", "priority": "high"})
            expect(request("POST", triage_path, update, admin)[0] == 403, "triage CSRF required")
            update += "&csrf=feedback-csrf"
            expect(request("POST", triage_path, update, dashboard_headers("viewer-token"))[0] == 403,
                   "non-admin cannot triage")
            expect(request("POST", triage_path, update, admin)[0] == 200, "admin triage update")
        finally:
            stop_process(proc)
        proc, host, port = start_server(binary, args)
        try:
            status, _, payload = http_exchange(host, port, "GET", triage_path + "?status=resolved", headers=admin)
            rows = json.loads(payload)["reports"]
            expect(status == 200 and len(rows) == 1 and rows[0]["id"] == report_id and
                   rows[0]["priority"] == "high", "filtered triage update survives restart")
        finally:
            stop_process(proc)
    lines.append("feedback HTTP, MCP, admin permissions, paging, rate limits, and persistence passed")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("wormhole")
    parser.add_argument("auth_test")
    parser.add_argument("--scratch", default="")
    args = parser.parse_args()
    # A bare name is a PATH lookup. Linux does not search the working directory.
    binary = str(Path(args.wormhole).resolve())
    auth_bin = str(Path(args.auth_test).resolve())
    if not Path(binary).is_file():
        raise SystemExit("missing binary %s" % binary)
    if not Path(auth_bin).is_file():
        raise SystemExit("missing binary %s" % auth_bin)
    scratch = Path(args.scratch) if args.scratch else None
    if scratch is not None:
        scratch.mkdir(parents=True, exist_ok=True)
    lines = []
    run_cpp(auth_bin, lines)
    script_load(scratch, lines)
    launch_once(binary, 1, scratch)
    launch_once(binary, 2, scratch)
    run_http(binary, lines, scratch)
    run_dashboard_origin(binary, lines)
    run_feedback(binary, lines)
    text = "\n".join(lines) + "\n"
    if scratch is not None:
        (scratch / "auth-tests.log").write_text(text, encoding="utf-8")
    sys.stdout.write(text)
    try_playwright(binary, scratch)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)
