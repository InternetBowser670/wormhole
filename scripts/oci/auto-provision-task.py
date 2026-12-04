#!/usr/bin/env python3
"""Windowless Windows Task Scheduler runner for Always Free OCI provisioning + notifications."""

import ctypes
import json
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from notify import send_notifications


OCI_DIR = Path(__file__).resolve().parent
ROOT = OCI_DIR.parents[1]
LOG_FILE = OCI_DIR / "provision-task.log"
DONE_FILE = OCI_DIR / "provision.done"
CLUSTER_FILE = OCI_DIR / "cluster.local.json"
TASK_NAME = "Wormhole-OCI-AutoProvision"


def log(msg):
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    line = f"{ts} {msg}\n"
    with LOG_FILE.open("a", encoding="utf-8") as fh:
        fh.write(line)


def disable_task():
    subprocess.run(
        ["schtasks", "/Change", "/TN", TASK_NAME, "/DISABLE"],
        capture_output=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
    )


def verify_cluster(lb_ip):
    with urllib.request.urlopen(f"http://{lb_ip}/status", timeout=10) as r1:
        if r1.status != 200:
            return False, f"/status={r1.status}"
    with urllib.request.urlopen(f"http://{lb_ip}/p/demo/https://fixture.local/page", timeout=10) as r2:
        body = r2.read()
        if r2.status != 200 or b"fixture-ok" not in body:
            return False, f"proxy={r2.status}"
    return True, "ok"


def main():
    if DONE_FILE.exists():
        log(f"Already provisioned ({DONE_FILE}); disabling {TASK_NAME}.")
        disable_task()
        return 0

    kernel32 = ctypes.windll.kernel32
    mutex = kernel32.CreateMutexW(None, False, "Global\\WormholeOciAutoProvision")
    last_err = kernel32.GetLastError()
    ERROR_ALREADY_EXISTS = 183
    if last_err == ERROR_ALREADY_EXISTS:
        log("Previous run still active; skipping overlapping trigger.")
        if mutex:
            kernel32.CloseHandle(mutex)
        return 0

    try:
        os.chdir(ROOT)
        env = dict(os.environ)
        env["SUPPRESS_LABEL_WARNING"] = "True"
        env["PATH"] = (
            r"C:\Users\joshu\AppData\Local\Python\bin;"
            r"C:\Program Files (x86)\Oracle\oci_cli;"
            r"C:\Windows\System32\OpenSSH;"
            + env.get("PATH", "")
        )

        py = sys.executable
        if py.lower().endswith("pythonw.exe"):
            candidate = Path(py).with_name("python.exe")
            if candidate.is_file():
                py = str(candidate)

        log("Starting Always Free A1.Flex check across AD-1/2/3...")
        cmd = [
            py, "-u", str(OCI_DIR / "provision.py"),
            "--prefix", "wormhole-staging",
            "--mode", "free-a1",
            "--nodes", "2",
            "--ocpus", "1",
            "--memory-gb", "6",
            "--wait-capacity-minutes", "0",
            "--bootstrap",
        ]
        with LOG_FILE.open("a", encoding="utf-8") as log_fh:
            proc = subprocess.run(
                cmd,
                stdout=log_fh,
                stderr=subprocess.STDOUT,
                env=env,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
            )

        if proc.returncode != 0:
            log(f"Attempt exited with code {proc.returncode}; next 5m trigger will retry.")
            return proc.returncode

        if CLUSTER_FILE.is_file():
            cluster = json.loads(CLUSTER_FILE.read_text(encoding="utf-8"))
            lb_ip = cluster.get("lb", {}).get("public_ip", "")
            nodes = [n.get("public_ip", "") for n in cluster.get("nodes", [])]
            if lb_ip:
                ok, detail = verify_cluster(lb_ip)
                if ok:
                    summary = f"LB: http://{lb_ip} | Nodes: {', '.join(nodes)}"
                    DONE_FILE.write_text(f"ready_at={time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {summary}\n", encoding="utf-8")
                    notify_res = send_notifications("Wormhole OCI Cluster Ready", summary)
                    log(f"CLUSTER READY ({summary}) notify=({', '.join(notify_res)}). Disabling {TASK_NAME}.")
                    disable_task()
                    return 0
                log(f"Cluster verification pending ({detail}); will retry on next run.")
                return 1

        log("Provision exited 0 without cluster.local.json LB IP; will retry on next run.")
        return 1
    except Exception as exc:
        log(f"ERROR: {exc!r}")
        return 1
    finally:
        if mutex:
            kernel32.CloseHandle(mutex)


if __name__ == "__main__":
    sys.exit(main())
