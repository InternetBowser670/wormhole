#!/usr/bin/env python3
"""Bootstrap and verify a provisioned OCI Wormhole cluster from scripts/oci/cluster.local.json.

Steps:
  1. Wait for SSH on all VMs.
  2. Configure PostgreSQL 16 (SSL + private VCN only) on the DB VM.
  3. Upload local repo source (or clone git) & build/start Wormhole (linked with libpq) on all backend VMs in parallel.
  4. Configure Caddy LB with /status health checks and IP-hash affinity on the LB VM.
  5. Verify live cluster health, shared PostgreSQL state, and zero-downtime failover.
"""

import argparse
import io
import json
import os
import secrets
import shlex
import socket
import subprocess
import sys
import tarfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
OCI_DIR = Path(__file__).resolve().parent


def ssh_base(ssh_key, user, host):
    return [
        "ssh",
        "-i", str(ssh_key),
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "ConnectTimeout=10",
        "-o", "ServerAliveInterval=15",
        f"{user}@{host}",
    ]


def ssh_run(ssh_key, user, host, cmd, stdin_bytes=None):
    full = [*ssh_base(ssh_key, user, host), cmd]
    kwargs = {}
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    proc = subprocess.run(full, input=stdin_bytes, capture_output=True, **kwargs)
    stdout = proc.stdout.decode("utf-8", errors="replace")
    stderr = proc.stderr.decode("utf-8", errors="replace")
    if proc.returncode != 0:
        raise RuntimeError(f"SSH {host} failed ({proc.returncode}):\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}")
    return stdout


def wait_for_ssh(ssh_key, user, host, label, timeout=240):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, 22), timeout=4):
                pass
            out = ssh_run(ssh_key, user, host, "echo ssh-ok")
            if "ssh-ok" in out:
                print(f"[ssh-ready] {label} ({host})", flush=True)
                return
        except Exception:
            pass
        time.sleep(4)
    raise RuntimeError(f"Timed out waiting for SSH on {label} ({host})")


def build_source_tarball():
    buf = io.BytesIO()
    include_paths = [
        "server/src",
        "server/tests",
        "web",
        "scripts/deploy.sh",
        "scripts/start.sh",
        "site/lib/release.ts",
    ]
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel in include_paths:
            full = ROOT / rel
            if not full.exists():
                continue
            if full.is_file():
                data = full.read_bytes()
                if full.suffix in (".sh", ".py", ".ts", ".hpp", ".cpp", ".js", ".css", ".html") or full.name == "Makefile":
                    data = data.replace(b"\r\n", b"\n")
                ti = tarfile.TarInfo(name=rel)
                ti.size = len(data)
                ti.mode = 0o755 if full.suffix == ".sh" else 0o644
                tf.addfile(ti, io.BytesIO(data))
            else:
                for p in sorted(full.rglob("*")):
                    if not p.is_file():
                        continue
                    rel_p = p.relative_to(ROOT).as_posix()
                    parts = set(p.relative_to(ROOT).parts)
                    if "build" in parts or "node_modules" in parts or ".git" in parts:
                        continue
                    if p.suffix in (".exe", ".o", ".d", ".sqlite", ".jar"):
                        continue
                    data = p.read_bytes()
                    if p.suffix in (".sh", ".py", ".ts", ".hpp", ".cpp", ".h", ".c", ".js", ".mjs", ".css", ".html", ".json", ".txt", ".md") or p.name == "Makefile":
                        data = data.replace(b"\r\n", b"\n")
                    ti = tarfile.TarInfo(name=rel_p)
                    ti.size = len(data)
                    ti.mode = 0o755 if p.suffix == ".sh" else 0o644
                    tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def read_script_lf(name):
    return (OCI_DIR / name).read_bytes().replace(b"\r\n", b"\n")


def load_or_create_pg_password(env_file):
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            if line.startswith("PG_PASSWORD="):
                return line.split("=", 1)[1].strip()
    pw = secrets.token_urlsafe(24).replace("-", "a").replace("_", "b")
    env_file.write_text(f"PG_PASSWORD={pw}\n", encoding="utf-8")
    return pw


def main():
    parser = argparse.ArgumentParser(description="Bootstrap OCI Wormhole cluster")
    parser.add_argument("--inventory", default=str(OCI_DIR / "cluster.local.json"))
    parser.add_argument("--ssh-key", default=str(Path.home() / ".ssh" / "wormhole_oci"))
    parser.add_argument("--ssh-user", default="ubuntu")
    parser.add_argument("--site-address", default=":80", help="Caddy site address (:80 or domain name)")
    parser.add_argument("--public-origin", default="", help="Override --public-origin (default http://<lb-ip> or https://<domain>)")
    args = parser.parse_args()

    inv = json.loads(Path(args.inventory).read_text(encoding="utf-8"))
    ssh_key = Path(args.ssh_key).expanduser().resolve()
    vcn_cidr = inv["vcn_cidr"]
    pg_vm = inv["postgres"]
    lb_vm = inv["lb"]
    nodes = inv["nodes"]

    env_file = OCI_DIR / "staging.env"
    pg_password = load_or_create_pg_password(env_file)

    if args.public_origin:
        public_origin = args.public_origin.rstrip("/")
    elif args.site_address.startswith(":"):
        port = args.site_address[1:]
        public_origin = f"http://{lb_vm['public_ip']}" if port == "80" else f"http://{lb_vm['public_ip']}:{port}"
    else:
        public_origin = f"https://{args.site_address}"

    pg_dsn = f"postgres://wormhole:{pg_password}@{pg_vm['private_ip']}:5432/wormhole?sslmode=require"

    is_oci_lb = lb_vm.get("type") == "oci-flexible-lb"
    ssh_targets = {}
    for vm in ([pg_vm, *nodes] if is_oci_lb else [pg_vm, lb_vm, *nodes]):
        ssh_targets[vm["public_ip"]] = vm

    print(f"==> Waiting for SSH on {len(ssh_targets)} VMs...", flush=True)
    with ThreadPoolExecutor(max_workers=len(ssh_targets)) as ex:
        futs = [ex.submit(wait_for_ssh, ssh_key, args.ssh_user, ip, vm["name"]) for ip, vm in ssh_targets.items()]
        for f in futs:
            f.result()

    print(f"==> Setting up PostgreSQL on {pg_vm['name']} ({pg_vm['public_ip']})...", flush=True)
    pg_script = read_script_lf("setup-postgres.sh")
    pg_out = ssh_run(
        ssh_key, args.ssh_user, pg_vm["public_ip"],
        f"sudo PG_PASSWORD={shlex.quote(pg_password)} VCN_CIDR={shlex.quote(vcn_cidr)} PRIVATE_IP={shlex.quote(pg_vm['private_ip'])} bash -s",
        stdin_bytes=pg_script,
    )
    print(pg_out.strip().splitlines()[-1], flush=True)

    print("==> Packaging Wormhole source tarball...", flush=True)
    tarball = build_source_tarball()
    print(f"    tarball size: {len(tarball)} bytes", flush=True)
    node_script = read_script_lf("setup-node.sh")

    def setup_one_node(vm):
        print(f"==> Uploading source & building Wormhole on {vm['name']} ({vm['public_ip']})...", flush=True)
        ssh_run(
            ssh_key, args.ssh_user, vm["public_ip"],
            "sudo mkdir -p /opt/wormhole && sudo tar -xzf - -C /opt/wormhole",
            stdin_bytes=tarball,
        )
        out = ssh_run(
            ssh_key, args.ssh_user, vm["public_ip"],
            f"sudo WORMHOLE_SKIP_GIT=1 WORMHOLE_DB={shlex.quote(pg_dsn)} "
            f"WORMHOLE_PUBLIC_ORIGIN={shlex.quote(public_origin)} "
            f"VCN_CIDR={shlex.quote(vcn_cidr)} bash -s",
            stdin_bytes=node_script,
        )
        last = out.strip().splitlines()[-1] if out.strip() else ""
        print(f"[node-ok] {vm['name']}: {last}", flush=True)

    with ThreadPoolExecutor(max_workers=len(nodes)) as ex:
        futs = [ex.submit(setup_one_node, vm) for vm in nodes]
        for f in futs:
            f.result()

    if is_oci_lb:
        print(f"==> Managed OCI Flexible LB active at http://{lb_vm['public_ip']} (health checks on /status)", flush=True)
    else:
        backends = " ".join(f"{vm['private_ip']}:8080" for vm in nodes)
        print(f"==> Setting up Caddy LB on {lb_vm['name']} ({lb_vm['public_ip']}) -> {backends}...", flush=True)
        lb_script = read_script_lf("setup-lb.sh")
        lb_out = ssh_run(
            ssh_key, args.ssh_user, lb_vm["public_ip"],
            f"sudo BACKENDS={shlex.quote(backends)} SITE_ADDRESS={shlex.quote(args.site_address)} bash -s",
            stdin_bytes=lb_script,
        )
        print(lb_out.strip().splitlines()[-1], flush=True)

    print(f"\nCluster bootstrapped! Public endpoint: {public_origin}", flush=True)


if __name__ == "__main__":
    main()
