#!/usr/bin/env python3
"""Idempotently attach secondary private IPs + ephemeral public IPs (or IPv6 addresses)
to OCI backend VNICs from scripts/oci/cluster.local.json, configure secondary IP routing
over SSH, and update WORMHOLE_EGRESS_IP (--egress-ip) in /etc/wormhole/wormhole.env.
"""

import argparse
import json
import os
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_INVENTORY = ROOT / "scripts" / "oci" / "cluster.local.json"

_OCI_BIN = None


def find_oci_bin():
    global _OCI_BIN
    if _OCI_BIN:
        return _OCI_BIN
    for candidate in (
        shutil.which("oci"),
        r"C:\Program Files (x86)\Oracle\oci_cli\oci.exe",
        r"C:\Program Files\Oracle\oci_cli\oci.exe",
    ):
        if candidate and os.path.isfile(candidate):
            _OCI_BIN = candidate
            return _OCI_BIN
    raise SystemExit("oci CLI not found on PATH or standard install locations")


def oci_json(*args, profile="DEFAULT", allow_fail=False):
    cmd = [find_oci_bin(), "--profile", profile, *args, "--output", "json"]
    env = dict(os.environ)
    env["SUPPRESS_LABEL_WARNING"] = "True"
    kwargs = {}
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    for attempt in range(5):
        proc = subprocess.run(cmd, capture_output=True, text=True, env=env, **kwargs)
        if proc.returncode == 0:
            out = proc.stdout.strip()
            return (json.loads(out) if out else {}), ""
        err = proc.stderr.strip()
        if "NotAuthenticated" in err and attempt < 4:
            print(f"[retry-auth] transient 401 on {' '.join(args[:3])}, retrying in 3s...", flush=True)
            time.sleep(3)
            continue
        if allow_fail:
            return None, err
        raise RuntimeError(f"oci command failed ({proc.returncode}): {' '.join(args)}\n{err}")
    raise RuntimeError(f"oci command failed after retries: {' '.join(args)}")


def ssh_run(ssh_key, user, host, cmd, stdin_bytes=None):
    full = [
        "ssh",
        "-i", str(ssh_key),
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "ConnectTimeout=10",
        "-o", "ServerAliveInterval=15",
        f"{user}@{host}",
        cmd,
    ]
    kwargs = {}
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    proc = subprocess.run(full, input=stdin_bytes, capture_output=True, **kwargs)
    stdout = proc.stdout.decode("utf-8", errors="replace")
    stderr = proc.stderr.decode("utf-8", errors="replace")
    if proc.returncode != 0:
        raise RuntimeError(f"SSH {host} failed ({proc.returncode}):\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}")
    return stdout


def get_primary_vnic(instance_id, profile):
    data, _ = oci_json("compute", "instance", "list-vnics", "--instance-id", instance_id, profile=profile)
    vnics = data.get("data", [])
    for vnic in vnics:
        if vnic.get("is-primary"):
            return vnic
    if vnics:
        return vnics[0]
    raise RuntimeError(f"No VNIC found for instance {instance_id}")


def ensure_secondary_ipv4s(compartment_id, vnic_id, node_name, target_secondary_count, attach_public, profile, dry_run):
    priv_data, _ = oci_json("network", "private-ip", "list", "--vnic-id", vnic_id, profile=profile)
    entries = priv_data.get("data", [])
    primary = [e for e in entries if e.get("is-primary")]
    secondaries = [e for e in entries if not e.get("is-primary")]

    attached = []
    for entry in entries:
        attached.append({
            "id": entry["id"],
            "ip": entry["ip-address"],
            "is_primary": bool(entry.get("is-primary")),
            "public_ip": "",
        })

    needed = max(0, target_secondary_count - len(secondaries))
    for i in range(needed):
        idx = len(secondaries) + i + 1
        disp = f"{node_name}-egress-{idx}"
        if dry_run:
            print(f"[dry-run] oci network vnic assign-private-ip --vnic-id {vnic_id} --display-name {disp}")
            attached.append({
                "id": f"<dry-run-private-ip-{idx}>",
                "ip": f"<new-secondary-ip-{idx}>",
                "is_primary": False,
                "public_ip": "<new-ephemeral-public-ip>" if attach_public else "",
            })
            continue
        res, _ = oci_json(
            "network", "vnic", "assign-private-ip",
            "--vnic-id", vnic_id,
            "--display-name", disp,
            profile=profile,
        )
        item = res["data"]
        print(f"[create] Private IP {item['ip-address']} on {node_name} ({vnic_id})", flush=True)
        attached.append({
            "id": item["id"],
            "ip": item["ip-address"],
            "is_primary": False,
            "public_ip": "",
        })

    for item in attached:
        if item["id"].startswith("<dry-run"):
            continue
        pub_res, _ = oci_json(
            "network", "public-ip", "get",
            "--private-ip-id", item["id"],
            profile=profile,
            allow_fail=True,
        )
        if pub_res and pub_res.get("data"):
            item["public_ip"] = pub_res["data"].get("ip-address", "")
            continue
        if attach_public and not item["is_primary"]:
            if dry_run:
                print(f"[dry-run] oci network public-ip create --compartment-id {compartment_id} --lifetime EPHEMERAL --private-ip-id {item['id']}")
                item["public_ip"] = "<new-ephemeral-public-ip>"
                continue
            created, _ = oci_json(
                "network", "public-ip", "create",
                "--compartment-id", compartment_id,
                "--lifetime", "EPHEMERAL",
                "--private-ip-id", item["id"],
                "--display-name", f"{node_name}-pub-{item['ip']}",
                profile=profile,
            )
            pub_ip = created["data"].get("ip-address", "")
            item["public_ip"] = pub_ip
            print(f"[create] Ephemeral public IP {pub_ip} -> {item['ip']} ({node_name})", flush=True)

    return primary, attached


def ensure_ipv6_addresses(vnic_id, node_name, target_ipv6_count, profile, dry_run):
    if target_ipv6_count <= 0:
        return []
    v6_data, _ = oci_json("network", "ipv6", "list", "--vnic-id", vnic_id, profile=profile)
    existing = [item["ip-address"] for item in v6_data.get("data", []) if item.get("ip-address")]
    needed = max(0, target_ipv6_count - len(existing))
    for i in range(needed):
        if dry_run:
            print(f"[dry-run] oci network vnic assign-ipv6 --vnic-id {vnic_id}")
            existing.append(f"<new-ipv6-{i + 1}>")
            continue
        res, _ = oci_json("network", "vnic", "assign-ipv6", "--vnic-id", vnic_id, profile=profile)
        ip6 = res["data"]["ip-address"]
        print(f"[create] IPv6 {ip6} on {node_name} ({vnic_id})", flush=True)
        existing.append(ip6)
    return existing


def build_remote_configure_script(secondary_v4s, ipv6_addrs, egress_csv, env_file, restart):
    v4_lines = "\n".join(f'  "{ip}"' for ip in secondary_v4s)
    v6_lines = "\n".join(f'  "{ip}"' for ip in ipv6_addrs)
    restart_cmd = "systemctl restart wormhole" if restart else "true"
    return f"""#!/usr/bin/env bash
set -euo pipefail

IFACE="$(ip -4 route show default | awk '/^default/ {{for (i = 1; i <= NF; ++i) if ($i == "dev") {{print $(i + 1); exit}}}}')"
if [ -z "$IFACE" ]; then
  echo "ERROR: could not determine default network interface" >&2
  exit 1
fi
PREFIX4="$(ip -4 -o addr show dev "$IFACE" scope global | awk 'NR == 1 {{split($4, a, "/"); print a[2]}}')"
PREFIX4="${{PREFIX4:-24}}"

SECONDARY_V4=(
{v4_lines}
)
IPV6_ADDRS=(
{v6_lines}
)

cat >/usr/local/sbin/wormhole-apply-egress-ips.sh <<EOS
#!/usr/bin/env bash
set -euo pipefail
IFACE="${{IFACE}}"
PREFIX4="${{PREFIX4}}"
EOS
for ip in "${{SECONDARY_V4[@]}}"; do
  [ -z "$ip" ] && continue
  ip addr replace "${{ip}}/${{PREFIX4}}" dev "$IFACE"
  printf 'ip addr replace %q dev %q\\n' "${{ip}}/${{PREFIX4}}" "$IFACE" >>/usr/local/sbin/wormhole-apply-egress-ips.sh
done
for ip6 in "${{IPV6_ADDRS[@]}}"; do
  [ -z "$ip6" ] && continue
  ip -6 addr replace "${{ip6}}/64" dev "$IFACE"
  printf 'ip -6 addr replace %q dev %q\\n' "${{ip6}}/64" "$IFACE" >>/usr/local/sbin/wormhole-apply-egress-ips.sh
done
chmod 0755 /usr/local/sbin/wormhole-apply-egress-ips.sh

cat >/etc/systemd/system/wormhole-egress-ips.service <<'EOS'
[Unit]
Description=Configure Wormhole Secondary Egress IPs
After=network-online.target
Wants=network-online.target
Before=wormhole.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/wormhole-apply-egress-ips.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOS
systemctl daemon-reload
systemctl enable wormhole-egress-ips.service >/dev/null 2>&1 || true

ENV_FILE={shlex.quote(env_file)}
install -d -m 750 -o root -g wormhole "$(dirname "$ENV_FILE")"
touch "$ENV_FILE"
TMP_ENV="$(mktemp)"
grep -v '^WORMHOLE_EGRESS_IP=' "$ENV_FILE" >"$TMP_ENV" || true
printf 'WORMHOLE_EGRESS_IP=%q\\n' {shlex.quote(egress_csv)} >>"$TMP_ENV"
mv "$TMP_ENV" "$ENV_FILE"
chown root:wormhole "$ENV_FILE" || true
chmod 0640 "$ENV_FILE"

if [ -f /usr/local/bin/wormhole-start ] && ! grep -q 'WORMHOLE_EGRESS_IP' /usr/local/bin/wormhole-start; then
  python3 - <<'PY'
from pathlib import Path
p = Path("/usr/local/bin/wormhole-start")
txt = p.read_text(encoding="utf-8")
snippet = (
    'if [ -n "${{WORMHOLE_EGRESS_IP:-}}" ]; then\\n'
    '  args+=(--egress-ip "${{WORMHOLE_EGRESS_IP}}")\\n'
    'fi\\n'
)
marker = "exec /opt/wormhole/server/src/http/wormhole"
if marker in txt and "WORMHOLE_EGRESS_IP" not in txt:
    txt = txt.replace(marker, snippet + marker, 1)
    p.write_text(txt, encoding="utf-8")
PY
fi

{restart_cmd}
echo "configured iface=$IFACE egress="{shlex.quote(egress_csv)}
"""


def main():
    parser = argparse.ArgumentParser(description="Attach OCI secondary/IPv6 egress IPs and sync /etc/wormhole/wormhole.env")
    parser.add_argument("--inventory", default=str(DEFAULT_INVENTORY), help="Path to cluster.local.json")
    parser.add_argument("--profile", default="DEFAULT", help="OCI CLI profile")
    parser.add_argument("--secondary-count", type=int, default=1, help="Number of secondary IPv4s per backend VNIC (default: 1)")
    parser.add_argument("--ipv6-count", type=int, default=0, help="Number of IPv6 addresses to ensure per backend VNIC (default: 0)")
    parser.add_argument("--no-public-ip", action="store_true", help="Do not attach ephemeral public IPs to secondary private IPs")
    parser.add_argument("--exclude-primary", action="store_true", help="Exclude primary private IP from WORMHOLE_EGRESS_IP")
    parser.add_argument("--ssh-key", default=str(Path.home() / ".ssh" / "wormhole_oci"))
    parser.add_argument("--ssh-user", default="ubuntu")
    parser.add_argument("--env-file", default="/etc/wormhole/wormhole.env")
    parser.add_argument("--restart", action="store_true", help="Restart wormhole systemd service after updating env")
    parser.add_argument("--skip-ssh", action="store_true", help="Attach OCI IPs only; skip SSH host configuration")
    parser.add_argument("--dry-run", action="store_true", help="Print planned OCI/SSH actions without mutating")
    args = parser.parse_args()

    inv_path = Path(args.inventory).expanduser().resolve()
    if not inv_path.is_file():
        raise SystemExit(f"Inventory file not found: {inv_path}")

    inv = json.loads(inv_path.read_text(encoding="utf-8"))
    compartment_id = inv["compartment_id"]
    nodes = inv.get("nodes", [])
    if not nodes:
        raise SystemExit(f"No backend nodes found in {inv_path}")

    ssh_key = Path(args.ssh_key).expanduser().resolve()
    if not args.skip_ssh and not args.dry_run and not ssh_key.is_file():
        raise SystemExit(f"SSH key not found: {ssh_key}")

    summary = []
    for node in nodes:
        name = node["name"]
        instance_id = node["id"]
        vnic = get_primary_vnic(instance_id, args.profile)
        vnic_id = vnic["id"]
        print(f"==> {name} ({instance_id}) VNIC {vnic_id}", flush=True)

        _, attached_v4 = ensure_secondary_ipv4s(
            compartment_id=compartment_id,
            vnic_id=vnic_id,
            node_name=name,
            target_secondary_count=args.secondary_count,
            attach_public=not args.no_public_ip,
            profile=args.profile,
            dry_run=args.dry_run,
        )
        ipv6_addrs = ensure_ipv6_addresses(
            vnic_id=vnic_id,
            node_name=name,
            target_ipv6_count=args.ipv6_count,
            profile=args.profile,
            dry_run=args.dry_run,
        )

        egress_ips = []
        for entry in attached_v4:
            if args.exclude_primary and entry["is_primary"]:
                continue
            egress_ips.append(entry["ip"])
        egress_ips.extend(ipv6_addrs)
        egress_csv = ",".join(egress_ips)

        secondary_v4s = [e["ip"] for e in attached_v4 if not e["is_primary"]]
        if not args.skip_ssh:
            remote_script = build_remote_configure_script(
                secondary_v4s=secondary_v4s,
                ipv6_addrs=ipv6_addrs,
                egress_csv=egress_csv,
                env_file=args.env_file,
                restart=args.restart,
            )
            if args.dry_run:
                print(f"[dry-run] SSH {args.ssh_user}@{node['public_ip']}: configure secondary_v4={secondary_v4s} ipv6={ipv6_addrs} WORMHOLE_EGRESS_IP={egress_csv}")
            else:
                out = ssh_run(ssh_key, args.ssh_user, node["public_ip"], "sudo bash -s", stdin_bytes=remote_script.encode("utf-8"))
                print(f"[ssh-ok] {name}: {out.strip().splitlines()[-1] if out.strip() else 'ok'}", flush=True)

        summary.append({
            "node": name,
            "vnic_id": vnic_id,
            "ipv4": attached_v4,
            "ipv6": ipv6_addrs,
            "wormhole_egress_ip": egress_csv,
        })

    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
