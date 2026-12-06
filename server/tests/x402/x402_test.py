"""End-to-end tests for Milestone 4: C++ x402 top-up (POST /v1/topup), remote facilitator, and JS top-up helper."""

import base64
import http.client
import json
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
WEB = ROOT / "web"
AUTH_FIXTURES = ROOT / "server" / "tests" / "auth" / "fixtures"
TOPUP_HELPER = WEB / "dashboard" / "topup.mjs"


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


def sign_in_and_mint_secret(host, port, code="member", origin="https://wormhole.internetbowser.com"):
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
    expect(cookie != "", "missing dashboard cookie")

    sess_st, _, sess_body = http_exchange(
        host,
        port,
        "GET",
        "/dashboard/session",
        headers={"Cookie": "wh_dashboard=" + cookie, "Accept": "application/json", "Origin": origin},
    )
    expect(sess_st == 200, "GET /dashboard/session got %s" % sess_st)
    sess = json.loads(sess_body.decode("utf-8"))
    csrf = sess["csrf"]
    subject = sess["embedder"]["subject"]

    sec_st, _, sec_body = http_exchange(
        host,
        port,
        "POST",
        "/dashboard/secret",
        body=urllib.parse.urlencode({"csrf": csrf}).encode("utf-8"),
        headers={
            "Origin": origin,
            "Cookie": "wh_dashboard=" + cookie,
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        },
    )
    expect(sec_st == 200, "POST /dashboard/secret got %s" % sec_st)
    secret = json.loads(sec_body.decode("utf-8"))["secret"]
    return cookie, csrf, subject, secret, sess


def read_balance(db_path, subject):
    conn = sqlite3.connect(db_path, timeout=5)
    try:
        row = conn.execute("SELECT balance FROM embedders WHERE id = ?", (subject,)).fetchone()
        expect(row is not None, "missing embedder row %s" % subject)
        return int(row[0])
    finally:
        conn.close()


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
        "--demo",
        "--google-client-id",
        "test-client",
        "--google-client-secret",
        "test-secret",
        "--oauth-token-url",
        "http://127.0.0.1:%d/token" % token_port,
        "--oauth-jwks-file",
        str(AUTH_FIXTURES / "jwks.json"),
        "--dashboard-origin",
        "https://wormhole.internetbowser.com",
        *extra,
    ]


def test_in_process_topup_and_helper(binary, token_port):
    dashboard_origin = "https://wormhole.internetbowser.com"
    with tempfile.TemporaryDirectory() as tmp:
        db_path = str(Path(tmp) / "topup.sqlite")
        extra = [
            "--x402-amount",
            "1200",
            "--x402-bytes-per-unit",
            "1000",
            "--x402-overage-amount",
            "30",
            "--x402-overage-bytes-per-unit",
            "500",
        ]
        proc, host, port = start_server(binary, base_args(db_path, token_port, extra))
        saved_sig_header = ""
        try:
            cookie, csrf, subject, secret, sess = sign_in_and_mint_secret(host, port)
            billing = sess.get("billing") or {}
            expect(billing.get("enabled") is True, "billing not enabled in session: %r" % billing)
            expect(billing.get("network") == "eip155:84532", "default network mismatch: %r" % billing)
            expect(billing.get("trialDurationSeconds") == 600 and billing.get("trialBytes") == 40000000,
                   "trial config mismatch: %r" % billing)
            expect(billing.get("devSignerEnabled") is True and billing.get("facilitatorMode") == "in-process",
                   "facilitator metadata mismatch: %r" % billing)

            # CORS preflight exposes PAYMENT-REQUIRED and PAYMENT-RESPONSE
            opt_st, opt_hdr, _ = http_exchange(host, port, "OPTIONS", "/v1/topup", headers={"Origin": dashboard_origin})
            expect(opt_st == 204, "OPTIONS /v1/topup got %s" % opt_st)
            exposed = ",".join(header_values(opt_hdr, "Access-Control-Expose-Headers"))
            expect("PAYMENT-REQUIRED" in exposed and "PAYMENT-RESPONSE" in exposed, "missing exposed headers: %r" % opt_hdr)

            # Unauthenticated -> 401
            u_st, _, _ = http_exchange(host, port, "POST", "/v1/topup")
            expect(u_st == 401, "unauthenticated /v1/topup expected 401, got %s" % u_st)

            # Unpaid -> 402 + base64 PAYMENT-REQUIRED
            q_st, q_hdr, q_body = http_exchange(
                host,
                port,
                "POST",
                "/v1/topup",
                headers={"Authorization": "Bearer " + secret, "Origin": dashboard_origin},
            )
            expect(q_st == 402, "unpaid /v1/topup expected 402, got %s %r" % (q_st, q_body))
            req_vals = header_values(q_hdr, "PAYMENT-REQUIRED")
            expect(len(req_vals) == 1, "missing PAYMENT-REQUIRED header: %r" % q_hdr)
            quote = json.loads(base64.b64decode(req_vals[0]).decode("utf-8"))
            expect(quote["x402Version"] == 2 and len(quote["accepts"]) == 1, "bad quote: %r" % quote)
            accept = quote["accepts"][0]
            expect(accept["scheme"] == "exact" and accept["network"] == "eip155:84532" and accept["amount"] == "1200",
                   "bad accept: %r" % accept)

            # Malformed payloads -> 400, credit nothing
            for bad in ("!!!not-base64!!!", base64.b64encode(b"{bad").decode(), base64.b64encode(b'{"x402Version":2,"accepted":{},"payload":{}}').decode()):
                m_st, _, _ = http_exchange(
                    host,
                    port,
                    "POST",
                    "/v1/topup",
                    headers={"Authorization": "Bearer " + secret, "PAYMENT-SIGNATURE": bad},
                )
                expect(m_st == 400, "malformed payload expected 400, got %s" % m_st)
            expect(read_balance(db_path, subject) == 0, "malformed payloads altered balance")

            # Drive the ACTUAL shipped web/dashboard/topup.mjs helper with a fresh test-generated dev signer!
            origin = "http://%s:%d" % (host, port)
            helper_res = run_node_helper(
                f"""
                import {{ performTopup, createDevSigner, encodeBase64Json }} from {json.dumps(TOPUP_HELPER.as_uri())};
                const origin = {json.dumps(origin)};
                const secret = {json.dumps(secret)};
                const signer = createDevSigner();
                const other = createDevSigner();

                // 1. Valid operator top-up via Bearer secret
                const ok1 = await performTopup({{ origin, plan: "operator", secret, signer }});

                // 2. Bad signature (flipped byte) -> 402
                const badSigRes = await performTopup({{
                  origin,
                  plan: "operator",
                  secret,
                  signer: {{
                    async signPayment(req) {{
                      const p = await signer.signPayment(req);
                      p.payload.signature = p.payload.signature.slice(0, 10) + (p.payload.signature[10] === "a" ? "b" : "a") + p.payload.signature.slice(11);
                      return p;
                    }},
                  }},
                }});

                // 3. Wrong amount -> 402
                const wrongAmtRes = await performTopup({{
                  origin,
                  plan: "operator",
                  secret,
                  signer: {{
                    async signPayment(req) {{
                      const mod = {{ ...req, amount: "1" }};
                      return signer.signPayment(mod);
                    }},
                  }},
                }});

                // 4. Wrong payee -> 402
                const wrongPayeeRes = await performTopup({{
                  origin,
                  plan: "operator",
                  secret,
                  signer: {{
                    async signPayment(req) {{
                      const mod = {{ ...req, payTo: "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC" }};
                      return signer.signPayment(mod);
                    }},
                  }},
                }});

                // 5. Wrong network -> 402
                const wrongNetRes = await performTopup({{
                  origin,
                  plan: "operator",
                  secret,
                  signer: {{
                    async signPayment(req) {{
                      const mod = {{ ...req, network: "eip155:1" }};
                      return signer.signPayment(mod);
                    }},
                  }},
                }});

                // 6. Wrong asset -> 402
                const wrongAssetRes = await performTopup({{
                  origin,
                  plan: "operator",
                  secret,
                  signer: {{
                    async signPayment(req) {{
                      const mod = {{ ...req, asset: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48" }};
                      return signer.signPayment(mod);
                    }},
                  }},
                }});

                // 7. Replayed nonce (reusing ok1.paymentPayload) -> 402
                const replayRes = await performTopup({{
                  origin,
                  plan: "operator",
                  secret,
                  signer: {{
                    async signPayment() {{
                      return ok1.paymentPayload;
                    }},
                  }},
                }});

                // 8. Overage plan (3 GB) via dashboard cookie + X-CSRF-Token!
                const cookieFetch = (url, init) => fetch(url, {{
                  ...init,
                  headers: {{ ...(init.headers || {{}}), Cookie: "wh_dashboard=" + {json.dumps(cookie)}, Origin: {json.dumps(dashboard_origin)} }},
                }});
                const okOverage = await performTopup({{
                  origin,
                  plan: "overage",
                  gigabytes: 3,
                  csrf: {json.dumps(csrf)},
                  signer: other,
                  fetchImpl: cookieFetch,
                }});

                console.log(JSON.stringify({{
                  ok1,
                  savedHeader: encodeBase64Json(ok1.paymentPayload),
                  badSigRes,
                  wrongAmtRes,
                  wrongPayeeRes,
                  wrongNetRes,
                  wrongAssetRes,
                  replayRes,
                  okOverage,
                }}));
                """
            )

            expect(helper_res["ok1"]["ok"] is True and helper_res["ok1"]["status"] == 200, "ok1 failed: %r" % helper_res["ok1"])
            expect(helper_res["ok1"]["paymentResponse"]["success"] is True, "PAYMENT-RESPONSE not success")
            expect(helper_res["ok1"]["body"]["creditedBytes"] == 1200 * 1000, "operator credit mismatch")

            expect(helper_res["badSigRes"]["ok"] is False and helper_res["badSigRes"]["status"] == 402, "badSig not 402")
            expect(helper_res["wrongAmtRes"]["ok"] is False and helper_res["wrongAmtRes"]["status"] == 402, "wrongAmt not 402")
            expect(helper_res["wrongPayeeRes"]["ok"] is False and helper_res["wrongPayeeRes"]["status"] == 402, "wrongPayee not 402")
            expect(helper_res["wrongNetRes"]["ok"] is False and helper_res["wrongNetRes"]["status"] == 402, "wrongNet not 402")
            expect(helper_res["wrongAssetRes"]["ok"] is False and helper_res["wrongAssetRes"]["status"] == 402, "wrongAsset not 402")
            expect(helper_res["replayRes"]["ok"] is False and helper_res["replayRes"]["status"] == 402 and helper_res["replayRes"]["code"] == "REPLAYED_PAYMENT_NONCE",
                   "replay not rejected: %r" % helper_res["replayRes"])

            expect(helper_res["okOverage"]["ok"] is True and helper_res["okOverage"]["body"]["creditedBytes"] == 30 * 3 * 500,
                   "overage cookie topup failed: %r" % helper_res["okOverage"])

            expected_balance = (1200 * 1000) + (30 * 3 * 500)
            expect(read_balance(db_path, subject) == expected_balance,
                   "unexpected balance %d != %d" % (read_balance(db_path, subject), expected_balance))
            saved_sig_header = helper_res["savedHeader"]
        finally:
            stop_process(proc)

        # Restart server against same DB and confirm nonce replay protection persists across restarts!
        proc2, host2, port2 = start_server(binary, base_args(db_path, token_port, extra))
        try:
            r_st, _, r_body = http_exchange(
                host2,
                port2,
                "POST",
                "/v1/topup",
                headers={"Authorization": "Bearer " + secret, "PAYMENT-SIGNATURE": saved_sig_header},
            )
            r_json = json.loads(r_body.decode("utf-8"))
            expect(r_st == 402 and r_json["code"] == "REPLAYED_PAYMENT_NONCE",
                   "post-restart replay expected 402 REPLAYED_PAYMENT_NONCE, got %s %r" % (r_st, r_json))
            expect(read_balance(db_path, subject) == expected_balance, "post-restart replay altered balance")
        finally:
            stop_process(proc2)


def test_in_process_settle_failure_rollback(binary, token_port):
    with tempfile.TemporaryDirectory() as tmp:
        db_path = str(Path(tmp) / "settle_fail.sqlite")
        proc, host, port = start_server(
            binary,
            base_args(
                db_path,
                token_port,
                ["--x402-amount", "500", "--x402-bytes-per-unit", "100", "--x402-dev-force-settle-fail"],
            ),
        )
        try:
            _, _, subject, secret, _ = sign_in_and_mint_secret(host, port)
            origin = "http://%s:%d" % (host, port)
            res = run_node_helper(
                f"""
                import {{ performTopup, createDevSigner }} from {json.dumps(TOPUP_HELPER.as_uri())};
                const r = await performTopup({{ origin: {json.dumps(origin)}, secret: {json.dumps(secret)}, signer: createDevSigner() }});
                console.log(JSON.stringify(r));
                """
            )
            expect(res["ok"] is False and res["status"] == 402 and res["code"] == "PAYMENT_SETTLEMENT_FAILED",
                   "expected 402 PAYMENT_SETTLEMENT_FAILED, got %r" % res)
            expect(read_balance(db_path, subject) == 0, "settle failure left credited bytes behind")
        finally:
            stop_process(proc)


def test_remote_facilitator_verify_credit_settle_order(binary, token_port):
    with tempfile.TemporaryDirectory() as tmp:
        db_path = str(Path(tmp) / "remote_fac.sqlite")
        state = {
            "mode": "fail_settle",
            "auth_seen": [],
            "verify_calls": 0,
            "settle_calls": 0,
            "balance_during_settle": None,
            "subject": "",
        }

        class MockFacilitator(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                state["auth_seen"].append(self.headers.get("Authorization", ""))
                payer = body["paymentPayload"]["payload"]["authorization"]["from"]
                network = body["paymentRequirements"]["network"]
                if self.path == "/verify":
                    state["verify_calls"] += 1
                    if state["mode"] == "reject_verify":
                        resp = {"isValid": False, "invalidReason": "mock_rejected"}
                    else:
                        resp = {"isValid": True, "payer": payer}
                elif self.path == "/settle":
                    state["settle_calls"] += 1
                    # Assert strict verify -> credit -> settle ordering directly in SQLite!
                    state["balance_during_settle"] = read_balance(db_path, state["subject"])
                    if state["mode"] == "fail_settle":
                        resp = {"success": False, "errorReason": "mock_settle_failed"}
                    else:
                        resp = {
                            "success": True,
                            "transaction": "0x" + ("12" * 32),
                            "network": network,
                            "payer": payer,
                        }
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                raw = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, fmt, *args):
                return

        fac_server = ThreadingHTTPServer(("127.0.0.1", 0), MockFacilitator)
        fac_port = fac_server.server_address[1]
        threading.Thread(target=fac_server.serve_forever, daemon=True).start()

        proc, host, port = start_server(
            binary,
            base_args(
                db_path,
                token_port,
                [
                    "--x402-amount",
                    "250",
                    "--x402-bytes-per-unit",
                    "400",
                    "--x402-facilitator-url",
                    "http://127.0.0.1:%d" % fac_port,
                    "--x402-facilitator-auth",
                    "Bearer fac-secret-token",
                ],
            ),
        )
        try:
            _, _, subject, secret, sess = sign_in_and_mint_secret(host, port)
            state["subject"] = subject
            expect(sess["billing"]["facilitatorMode"] == "remote", "expected remote facilitatorMode")
            expect(sess["billing"]["devSignerEnabled"] is False, "devSignerEnabled should default false with remote facilitator")

            origin = "http://%s:%d" % (host, port)

            # 1. Remote settle fails -> credit landed BEFORE settle, then rolled back atomically!
            state["mode"] = "fail_settle"
            r1 = run_node_helper(
                f"""
                import {{ performTopup, createDevSigner }} from {json.dumps(TOPUP_HELPER.as_uri())};
                console.log(JSON.stringify(await performTopup({{ origin: {json.dumps(origin)}, secret: {json.dumps(secret)}, signer: createDevSigner() }})));
                """
            )
            expect(r1["ok"] is False and r1["status"] == 402 and r1["code"] == "PAYMENT_SETTLEMENT_FAILED",
                   "remote settle fail got %r" % r1)
            expect(state["balance_during_settle"] == 250 * 400,
                   "credit did not land before remote /settle: saw %r" % state["balance_during_settle"])
            expect(read_balance(db_path, subject) == 0, "remote settle failure did not roll back credit")

            # 2. Remote verify rejects -> settle not called, balance stays 0
            state["mode"] = "reject_verify"
            prev_settle = state["settle_calls"]
            r2 = run_node_helper(
                f"""
                import {{ performTopup, createDevSigner }} from {json.dumps(TOPUP_HELPER.as_uri())};
                console.log(JSON.stringify(await performTopup({{ origin: {json.dumps(origin)}, secret: {json.dumps(secret)}, signer: createDevSigner() }})));
                """
            )
            expect(r2["ok"] is False and r2["status"] == 402, "remote verify reject got %r" % r2)
            expect(state["settle_calls"] == prev_settle, "settle was called after verify rejection")
            expect(read_balance(db_path, subject) == 0, "verify reject altered balance")

            # 3. Remote verify + settle succeed -> 200, PAYMENT-RESPONSE tx matches, balance credited
            state["mode"] = "ok"
            r3 = run_node_helper(
                f"""
                import {{ performTopup, createDevSigner }} from {json.dumps(TOPUP_HELPER.as_uri())};
                console.log(JSON.stringify(await performTopup({{ origin: {json.dumps(origin)}, secret: {json.dumps(secret)}, signer: createDevSigner() }})));
                """
            )
            expect(r3["ok"] is True and r3["status"] == 200, "remote ok got %r" % r3)
            expect(r3["paymentResponse"]["success"] is True and r3["paymentResponse"]["transaction"] == "0x" + ("12" * 32),
                   "remote PAYMENT-RESPONSE mismatch: %r" % r3["paymentResponse"])
            expect(read_balance(db_path, subject) == 250 * 400, "remote ok balance mismatch")
            expect(all(h == "Bearer fac-secret-token" for h in state["auth_seen"]) and len(state["auth_seen"]) >= 5,
                   "remote facilitator auth header missing: %r" % state["auth_seen"])
        finally:
            stop_process(proc)
            fac_server.shutdown()
            fac_server.server_close()


def test_embed_isolation_and_cli_validation(binary, token_port):
    # Embed package must NEVER import topup helper or dev signer
    for rel in ("embed/WormholeFrame.tsx", "embed/wormhole-frame.js", "react/WormholeFrame.js", "react/WormholeFrame.d.ts"):
        text = (WEB / rel).read_text(encoding="utf-8").lower()
        for forbidden in ("topup", "x402", "signer", "payment-signature"):
            expect(forbidden not in text, "forbidden %r found in web/%s" % (forbidden, rel))

    # Invalid billing CLI flags fail startup cleanly
    with tempfile.TemporaryDirectory() as tmp:
        db_path = str(Path(tmp) / "bad.sqlite")
        for bad_flag in (["--x402-network", "solana:mainnet"], ["--x402-pay-to", "not-an-address"]):
            res = subprocess.run(
                [binary, *base_args(db_path, token_port, bad_flag)],
                capture_output=True,
                text=True,
                timeout=10,
            )
            expect(res.returncode != 0, "expected startup failure for %r" % bad_flag)

        # --no-topup returns 404 TOPUP_UNMOUNTED even on loopback
        proc, host, port = start_server(binary, base_args(db_path, token_port, ["--no-topup"]))
        try:
            st, _, body = http_exchange(host, port, "POST", "/v1/topup")
            expect(st == 404 and json.loads(body.decode("utf-8"))["code"] == "TOPUP_UNMOUNTED",
                   "--no-topup expected 404 TOPUP_UNMOUNTED, got %s %r" % (st, body))
        finally:
            stop_process(proc)

        # Production safety guard: non-loopback public origin with NO remote facilitator disables /v1/topup by default!
        prod_args = [
            "--listen",
            "127.0.0.1:0",
            "--public-origin",
            "https://wormhole-api.example.com",
            "--db",
            db_path,
            "--web",
            str(WEB),
            "--demo",
            "--google-client-id",
            "test-client",
            "--google-client-secret",
            "test-secret",
            "--oauth-token-url",
            "http://127.0.0.1:%d/token" % token_port,
            "--oauth-jwks-file",
            str(AUTH_FIXTURES / "jwks.json"),
        ]
        proc_prod, host_p, port_p = start_server(binary, prod_args)
        try:
            st, _, body = http_exchange(host_p, port_p, "POST", "/v1/topup", headers={"Host": "wormhole-api.example.com"})
            expect(st == 404 and json.loads(body.decode("utf-8"))["code"] == "TOPUP_UNMOUNTED",
                   "non-loopback without facilitator expected 404 TOPUP_UNMOUNTED, got %s %r" % (st, body))
            ds_st, _, ds_body = http_exchange(host_p, port_p, "GET", "/dashboard/session",
                                              headers={"Host": "wormhole-api.example.com"})
            expect(ds_st == 200, "dashboard session got %s" % ds_st)
            ds = json.loads(ds_body.decode("utf-8"))
            expect(ds["billing"]["enabled"] is False and ds["billing"]["devSignerEnabled"] is False,
                   "expected billing disabled on non-loopback without facilitator: %r" % ds["billing"])
        finally:
            stop_process(proc_prod)

        # Non-loopback WITH remote facilitator enables /v1/topup (and keeps devSignerEnabled=False)
        proc_fac, host_f, port_f = start_server(
            binary,
            [*prod_args, "--x402-facilitator-url", "https://facilitator.example.com"],
        )
        try:
            st, _, body = http_exchange(host_f, port_f, "POST", "/v1/topup", headers={"Host": "wormhole-api.example.com"})
            expect(st == 401, "non-loopback with facilitator expected 401 on unauth /v1/topup, got %s %r" % (st, body))
            ds_st, _, ds_body = http_exchange(host_f, port_f, "GET", "/dashboard/session",
                                              headers={"Host": "wormhole-api.example.com"})
            ds = json.loads(ds_body.decode("utf-8"))
            expect(ds["billing"]["enabled"] is True and ds["billing"]["devSignerEnabled"] is False,
                   "expected billing enabled & devSignerEnabled=False with remote facilitator: %r" % ds["billing"])
        finally:
            stop_process(proc_fac)


def main():
    if len(sys.argv) != 2:
        print("usage: x402_test.py WORMHOLE", file=sys.stderr)
        return 2
    binary = str(Path(sys.argv[1]).resolve())
    TokenHandler.tokens = {
        "admin": (AUTH_FIXTURES / "admin.jwt").read_text(encoding="utf-8").strip(),
        "member": (AUTH_FIXTURES / "member.jwt").read_text(encoding="utf-8").strip(),
    }
    token_server = ThreadingHTTPServer(("127.0.0.1", 0), TokenHandler)
    threading.Thread(target=token_server.serve_forever, daemon=True).start()
    try:
        test_in_process_topup_and_helper(binary, token_server.server_address[1])
        print("x402_in_process_and_helper ok")
        test_in_process_settle_failure_rollback(binary, token_server.server_address[1])
        print("x402_settle_rollback ok")
        test_remote_facilitator_verify_credit_settle_order(binary, token_server.server_address[1])
        print("x402_remote_facilitator ok")
        test_embed_isolation_and_cli_validation(binary, token_server.server_address[1])
        print("x402_embed_isolation_and_cli ok")
        print("x402_test.py: PASS")
        return 0
    finally:
        token_server.shutdown()
        token_server.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
