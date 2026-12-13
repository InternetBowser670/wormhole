"""Boot the wormhole binary. This file does not reimplement the server."""

import base64
import http.client
import json
import os
import re
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
WEB = ROOT / "web"


class FixtureHandler(BaseHTTPRequestHandler):
    paths = []
    seen_cookies = []
    seen_user_agents = []
    seen_sec_fetch = []
    lock = threading.Lock()

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        with self.lock:
            FixtureHandler.paths.append(path)
            FixtureHandler.seen_cookies.append(self.headers.get("Cookie", ""))
            FixtureHandler.seen_user_agents.append(self.headers.get("User-Agent", ""))
            FixtureHandler.seen_sec_fetch.append((
                self.headers.get("Sec-Fetch-Mode", ""),
                self.headers.get("Sec-Fetch-Dest", ""),
                self.headers.get("Sec-Fetch-User", ""),
            ))
        body = ("fixture-path:" + path).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        if path == "/set-cookie":
            self.send_header("Set-Cookie", "sid=jar_persist_ok; Path=/; Max-Age=3600")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        return


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def fetch(url):
    try:
        with OPENER.open(url, timeout=8) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def fetch_detailed(url, method="GET"):
    request = urllib.request.Request(url, method=method)
    try:
        with OPENER.open(request, timeout=8) as response:
            return response.status, response.headers, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers, exc.read()


def release_version():
    release_ts = (ROOT / "site" / "lib" / "release.ts").read_text(encoding="utf-8")
    match = re.search(r'^\s*version:\s*"([^"]+)"', release_ts, re.MULTILINE)
    expect(match is not None, "could not read top release version from site/lib/release.ts")
    return match.group(1)


def start_fixture():
    server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1]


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


def expect(condition, message):
    if not condition:
        raise AssertionError(message)


def test_builtin(binary):
    with tempfile.TemporaryDirectory() as tmp:
        db_path = os.path.join(tmp, "wormhole.sqlite")
        proc, host, port = start_server(binary, base_args(db_path, ["--demo"]))
        try:
            status, body = fetch("http://%s:%d/p/demo/https://fixture.local/page" % (host, port))
            expect(status == 200, "builtin status %s" % status)
            expect(b"fixture-ok" in body, "builtin body missing fixture-ok")
            expect(b"/p/demo/https://fixture.local/next" in body, "builtin link was not rewritten")
            expect(b"/p/demo/https://fixture.local/style.css" in body, "builtin stylesheet was not rewritten")
            next_status, next_body = fetch("http://%s:%d/p/demo/https://fixture.local/next" % (host, port))
            expect(next_status == 200, "builtin next status %s" % next_status)
            expect(b"fixture-next" in next_body, "builtin next body missing fixture-next")
            expect(b"/p/demo/https://fixture.local/page" in next_body, "builtin back link was not rewritten")
            css_status, css_headers, css_body = fetch_detailed("http://%s:%d/p/demo/https://fixture.local/style.css" % (host, port))
            expect(css_status == 200 and "text/css" in css_headers.get("Content-Type", "") and b"--accent" in css_body, "builtin style status %s" % css_status)
            slash_status, slash_body = fetch("http://%s:%d/p/demo/https:/fixture.local/page" % (host, port))
            expect(slash_status == 200 and b"fixture-ok" in slash_body, "collapsed slash status %s" % slash_status)
            other_status, other_body = fetch("http://%s:%d/p/demo/https://fixture.local/other" % (host, port))
            expect(other_status == 403 and b"fixture-ok" not in other_body, "other fixture path status %s" % other_status)
            js_status, js_body = fetch("http://%s:%d/backend.js" % (host, port))
            expect(js_status == 200, "backend.js status %s" % js_status)
            origin = ("http://%s:%d" % (host, port)).encode("utf-8")
            expect(origin in js_body, "backend.js did not publish the bound origin")
            expect(b":0" not in js_body, "backend.js kept port 0")
            st_status, st_headers, st_body = fetch_detailed("http://%s:%d/status" % (host, port))
            expect(st_status == 200, "status endpoint returned %s" % st_status)
            expect("application/json" in st_headers.get("Content-Type", ""), "status content-type %r" % st_headers.get("Content-Type"))
            expect(st_headers.get("Cache-Control") == "no-store", "status cache-control %r" % st_headers.get("Cache-Control"))
            expect(st_headers.get("Access-Control-Allow-Origin") == "*", "status cors %r" % st_headers.get("Access-Control-Allow-Origin"))
            payload = json.loads(st_body.decode("utf-8"))
            expected_version = release_version()
            expect(payload.get("ok") is True, "status ok was %r" % payload)
            expect(payload.get("version") == expected_version, "status version %r != %r" % (payload.get("version"), expected_version))
            head_status, _, head_body = fetch_detailed("http://%s:%d/status" % (host, port), method="HEAD")
            expect(head_status == 200 and head_body == b"", "HEAD /status got %s %r" % (head_status, head_body))
            post_status, _, _ = fetch_detailed("http://%s:%d/status" % (host, port), method="POST")
            expect(post_status == 405, "POST /status got %s" % post_status)
        finally:
            stop_process(proc)
        proc, host, port = start_server(binary, base_args(db_path, ["--demo"]))
        try:
            status, body = fetch("http://%s:%d/p/demo/https://fixture.local/page" % (host, port))
            expect(status == 200 and b"fixture-ok" in body, "restart did not keep the demo session")
        finally:
            stop_process(proc)


def test_budget(binary):
    with tempfile.TemporaryDirectory() as tmp:
        db_path = os.path.join(tmp, "wormhole.sqlite")
        proc, host, port = start_server(
            binary,
            base_args(
                db_path,
                ["--allow", "https://fixture.local/page", "--session", "broke,broke-user,demo-embedder,0"],
            ),
        )
        try:
            status, body = fetch("http://%s:%d/p/broke/https://fixture.local/page" % (host, port))
            expect(status == 403, "budget status %s" % status)
            expect(b"byte limit" in body, "budget page missing byte limit")
            expect(b"fixture-ok" not in body, "budget refusal returned the fixture")
        finally:
            stop_process(proc)


def test_refused(binary):
    with FixtureHandler.lock:
        FixtureHandler.paths.clear()
    fixture, fixture_port = start_fixture()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "wormhole.sqlite")
            proc, host, port = start_server(
                binary,
                base_args(
                    db_path,
                    [
                        "--allow",
                        "https://fixture.local/page",
                        "--session",
                        "ok,ok-user,emb,1000000",
                        "--fixture-upstream",
                        "http://127.0.0.1:%d" % fixture_port,
                    ],
                ),
            )
            try:
                target = "http://127.0.0.1:%d/secret" % fixture_port
                status, body = fetch("http://%s:%d/p/ok/%s" % (host, port, target))
                expect(status == 403, "refused status %s body %r" % (status, body))
                expect(b"address refused" in body, "refused page missing address refused")
                expect(b"fixture-path:" not in body, "refused page returned the fixture")
                with FixtureHandler.lock:
                    expect(FixtureHandler.paths == [], "refused address opened the fixture: %r" % FixtureHandler.paths)
            finally:
                stop_process(proc)
    finally:
        fixture.shutdown()


def test_sessions(binary):
    with FixtureHandler.lock:
        FixtureHandler.paths.clear()
    fixture, fixture_port = start_fixture()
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
                        "--inflight",
                        "4",
                        "--session",
                        "aaa,user-a,emb,5000000",
                        "--session",
                        "bbb,user-b,emb,5000000",
                    ],
                ),
            )
            try:
                url_a = "http://%s:%d/p/aaa/http://fixture.test/a" % (host, port)
                url_b = "http://%s:%d/p/bbb/http://fixture.test/b" % (host, port)
                with ThreadPoolExecutor(max_workers=2) as pool:
                    future_a = pool.submit(fetch, url_a)
                    future_b = pool.submit(fetch, url_b)
                    status_a, body_a = future_a.result()
                    status_b, body_b = future_b.result()
                expect(status_a == 200 and b"fixture-path:/a" in body_a, "session a got %s %r" % (status_a, body_a))
                expect(b"fixture-path:/b" not in body_a, "session a saw session b")
                expect(status_b == 200 and b"fixture-path:/b" in body_b, "session b got %s %r" % (status_b, body_b))
                expect(b"fixture-path:/a" not in body_b, "session b saw session a")
            finally:
                stop_process(proc)
    finally:
        fixture.shutdown()


def test_cookie_jar_atomic_persist_and_user_agent(binary):
    with FixtureHandler.lock:
        FixtureHandler.paths.clear()
        FixtureHandler.seen_cookies.clear()
        FixtureHandler.seen_user_agents.clear()
    fixture, fixture_port = start_fixture()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "wormhole.sqlite")
            jar_path = db_path + ".jar"
            args = base_args(
                db_path,
                [
                    "--allow",
                    "http://fixture.test",
                    "--fixture-upstream",
                    "http://127.0.0.1:%d" % fixture_port,
                    "--session",
                    "jar-tok,jar-user,emb,5000000",
                ],
            )
            proc, host, port = start_server(binary, args)
            try:
                conn = http.client.HTTPConnection(host, port, timeout=8)
                try:
                    conn.request("GET", "/p/jar-tok/http://fixture.test/set-cookie")
                    resp = conn.getresponse()
                    st = resp.status
                    hdr = resp.headers
                    resp.read()
                finally:
                    conn.close()
                expect(st == 200, "set-cookie fetch got %s" % st)
                expect(hdr.get("Set-Cookie") is None, "Set-Cookie leaked to client")
                expect(not os.path.exists(jar_path), "legacy .jar sidecar file should not be created")
                expect(not os.path.exists(jar_path + ".tmp"), "leftover .tmp jar file")
                con = sqlite3.connect(db_path)
                try:
                    rows = con.execute("SELECT name, value FROM cookies WHERE user_id = ?", ("jar-user",)).fetchall()
                finally:
                    con.close()
                expect(rows == [("sid", "jar_persist_ok")], "cookie missing from shared sqlite store: %r" % rows)
                with FixtureHandler.lock:
                    expected_ua = "Wormhole/" + release_version()
                    expect(
                        any(expected_ua in ua for ua in FixtureHandler.seen_user_agents),
                        "expected User-Agent containing %r, got %r" % (expected_ua, FixtureHandler.seen_user_agents),
                    )
            finally:
                stop_process(proc)

            # Restart server against the same db + jar and confirm cookie persisted atomically.
            with FixtureHandler.lock:
                FixtureHandler.seen_cookies.clear()
            proc, host, port = start_server(binary, args)
            try:
                st2, _, _ = fetch_detailed("http://%s:%d/p/jar-tok/http://fixture.test/check" % (host, port))
                expect(st2 == 200, "post-restart check got %s" % st2)
                with FixtureHandler.lock:
                    expect("sid=jar_persist_ok" in FixtureHandler.seen_cookies, "persisted cookie missing after restart: %r" % FixtureHandler.seen_cookies)
            finally:
                stop_process(proc)
    finally:
        fixture.shutdown()


def test_embedded_navigate_sec_fetch_dest(binary):
    with FixtureHandler.lock:
        FixtureHandler.paths.clear()
        FixtureHandler.seen_sec_fetch.clear()
    fixture, fixture_port = start_fixture()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            args = base_args(os.path.join(tmp, "wormhole.sqlite"), [
                "--allow", "https://accounts.google.com",
                "--allow", "https://fixture.test",
                "--fixture-upstream", "http://127.0.0.1:%d" % fixture_port,
                "--session", "browse,user,emb,5000000",
            ])
            proc, host, port = start_server(binary, args)
            try:
                conn = http.client.HTTPConnection(host, port, timeout=8)
                try:
                    conn.request(
                        "GET",
                        "/p/browse/https://accounts.google.com/ServiceLogin",
                        headers={"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "iframe"},
                    )
                    resp = conn.getresponse()
                    resp.read()
                    expect(resp.status == 303, "v1 Google handoff failed: %s" % resp.status)
                    location = resp.getheader("Location")
                    expected = base64.urlsafe_b64encode(b"https://accounts.google.com/ServiceLogin").decode().rstrip("=")
                    expect(location.endswith("/frame/?token=browse#google=" + expected), location)
                    expect(resp.getheader("Referrer-Policy") == "no-referrer", "handoff must suppress referrer")
                    conn.request("GET", "/p/browse/https://fixture.test/page",
                                 headers={"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "iframe"})
                    doc = conn.getresponse()
                    doc.read()
                    expect(doc.status == 200, "ordinary document failed: %s" % doc.status)
                    conn.request(
                        "GET",
                        "/p/browse/https://accounts.google.com/gsi/client",
                        headers={"Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "script"},
                    )
                    resp2 = conn.getresponse()
                    expect(resp2.status == 200 and resp2.read() == b"fixture-path:/gsi/client",
                           "v1 script fetch failed: %s" % resp2.status)
                finally:
                    conn.close()
                with FixtureHandler.lock:
                    expect(
                        FixtureHandler.seen_sec_fetch == [
                            ("navigate", "document", "?1"),
                            ("no-cors", "script", ""),
                        ],
                        "unexpected upstream Sec-Fetch headers: %r" % FixtureHandler.seen_sec_fetch,
                    )
            finally:
                stop_process(proc)
    finally:
        fixture.shutdown()


def main():
    if len(sys.argv) != 2:
        print("usage: proxy_test.py WORMHOLE", file=sys.stderr)
        return 2
    if not WEB.is_dir():
        print("missing web directory", file=sys.stderr)
        return 1
    binary = str(Path(sys.argv[1]).resolve())
    if not Path(binary).is_file():
        print("missing binary %s" % binary, file=sys.stderr)
        return 1
    socket.setdefaulttimeout(8)
    test_builtin(binary)
    print("builtin ok")
    test_budget(binary)
    print("budget ok")
    test_refused(binary)
    print("refused ok")
    test_sessions(binary)
    print("sessions ok")
    test_cookie_jar_atomic_persist_and_user_agent(binary)
    print("cookie_jar_persist ok")
    test_embedded_navigate_sec_fetch_dest(binary)
    print("embedded_sec_fetch ok")
    print("ok")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except OSError as exc:
        print("could not start wormhole: %s" % exc, file=sys.stderr)
        sys.exit(1)
    except Exception as exc:
        print("FAIL %s" % exc, file=sys.stderr)
        sys.exit(1)
