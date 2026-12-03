"""Boots the shipped wormhole binary, checks /status readiness, then SIGTERM drain + graceful exit."""
import http.client, os, signal, socket, subprocess, sys, tempfile, time

binary = os.path.abspath(sys.argv[1])
web = os.path.abspath(os.path.join(os.path.dirname(binary), "..", "..", "..", "web"))
tmp = tempfile.mkdtemp()
proc = subprocess.Popen([binary, "--demo", "--listen", "127.0.0.1:0", "--public-origin", "http://127.0.0.1:0",
                         "--db", os.path.join(tmp, "w.sqlite"), "--web", web, "--drain-seconds", "5"],
                        stdout=subprocess.PIPE, text=True)
try:
    line = proc.stdout.readline().split()
    assert line[0] == "listening", line
    port = int(line[2])

    def status():
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        c.request("GET", "/status")
        r = c.getresponse()
        return r.status, r.read().decode()

    code, body = status()
    assert code == 200 and '"ok":true' in body, (code, body)

    # A half-sent request keeps the process busy, so it must stay up while draining.
    busy = socket.create_connection(("127.0.0.1", port))
    busy.sendall(b"GET /status HTTP/1.1\r\nHost: x\r\n")
    time.sleep(0.3)
    proc.send_signal(signal.SIGTERM)
    time.sleep(0.5)
    assert proc.poll() is None, "exited before in-flight request finished"
    code, body = status()
    assert code == 503 and "draining" in body, (code, body)
    busy.sendall(b"\r\n")
    busy.settimeout(3)
    assert b"503" in busy.recv(4096).split(b"\r\n")[0]
    busy.close()
    assert proc.wait(timeout=8) == 0
    print("drain ok")
finally:
    if proc.poll() is None:
        proc.kill()
