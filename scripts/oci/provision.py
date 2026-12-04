#!/usr/bin/env python3
"""Idempotently provision a multi-VM Wormhole load-balanced cluster on Oracle Cloud Infrastructure (OCI).

Creates (or reuses by display name):
  - VCN (10.42.0.0/16), Internet Gateway, Public Route Table
  - Locked-down Security Lists (LB: 80/443/22, App nodes: 8080 from VCN + 22, Postgres: 5432 from VCN + 22)
  - Subnets for LB, App nodes, and Postgres
  - Compute VMs: <prefix>-pg, <prefix>-node-1..N, <prefix>-lb
  - Writes scripts/oci/cluster.local.json with OCIDs, public IPs, and private IPs.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path


def find_oci_bin():
    for candidate in (
        shutil.which("oci"),
        r"C:\Program Files (x86)\Oracle\oci_cli\oci.exe",
        r"C:\Program Files\Oracle\oci_cli\oci.exe",
    ):
        if candidate and os.path.isfile(candidate):
            return candidate
    raise SystemExit("oci CLI not found on PATH or standard install locations")


OCI_BIN = find_oci_bin()


def oci_json(*args, profile="DEFAULT", allow_fail=False):
    cmd = [OCI_BIN, "--profile", profile, *args, "--output", "json"]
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


def get_tenancy_id(profile):
    cfg_path = Path.home() / ".oci" / "config"
    if not cfg_path.exists():
        raise SystemExit(f"OCI config file not found at {cfg_path}")
    in_section = False
    for raw in cfg_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            in_section = line[1:-1].strip() == profile
            continue
        if in_section and "=" in line:
            k, v = line.split("=", 1)
            if k.strip() == "tenancy":
                return v.strip()
    raise SystemExit(f"Could not find tenancy OCID under [{profile}] in {cfg_path}")


def ensure_vcn(compartment_id, name, cidr, profile):
    data, _ = oci_json("network", "vcn", "list", "--compartment-id", compartment_id, "--display-name", name, profile=profile)
    for item in data.get("data", []):
        if item.get("lifecycle-state") == "AVAILABLE":
            print(f"[reuse] VCN {name}: {item['id']}")
            return item
    res, _ = oci_json(
        "network", "vcn", "create",
        "--compartment-id", compartment_id,
        "--cidr-block", cidr,
        "--display-name", name,
        "--dns-label", "wormholevcn",
        "--wait-for-state", "AVAILABLE",
        profile=profile,
    )
    vcn = res["data"]
    print(f"[create] VCN {name}: {vcn['id']}")
    return vcn


def ensure_igw(compartment_id, vcn_id, name, profile):
    data, _ = oci_json(
        "network", "internet-gateway", "list",
        "--compartment-id", compartment_id,
        "--vcn-id", vcn_id,
        "--display-name", name,
        profile=profile,
    )
    for item in data.get("data", []):
        if item.get("lifecycle-state") == "AVAILABLE":
            print(f"[reuse] IGW {name}: {item['id']}")
            return item
    res, _ = oci_json(
        "network", "internet-gateway", "create",
        "--compartment-id", compartment_id,
        "--vcn-id", vcn_id,
        "--is-enabled", "true",
        "--display-name", name,
        "--wait-for-state", "AVAILABLE",
        profile=profile,
    )
    igw = res["data"]
    print(f"[create] IGW {name}: {igw['id']}")
    return igw


def ensure_route_table(compartment_id, vcn_id, igw_id, name, profile):
    data, _ = oci_json(
        "network", "route-table", "list",
        "--compartment-id", compartment_id,
        "--vcn-id", vcn_id,
        "--display-name", name,
        profile=profile,
    )
    rules = json.dumps([{"destination": "0.0.0.0/0", "destinationType": "CIDR_BLOCK", "networkEntityId": igw_id}])
    for item in data.get("data", []):
        if item.get("lifecycle-state") == "AVAILABLE":
            print(f"[reuse] RouteTable {name}: {item['id']}")
            return item
    res, _ = oci_json(
        "network", "route-table", "create",
        "--compartment-id", compartment_id,
        "--vcn-id", vcn_id,
        "--display-name", name,
        "--route-rules", rules,
        "--wait-for-state", "AVAILABLE",
        profile=profile,
    )
    rt = res["data"]
    print(f"[create] RouteTable {name}: {rt['id']}")
    return rt


def tcp_ingress(source, port, desc):
    return {
        "protocol": "6",
        "source": source,
        "sourceType": "CIDR_BLOCK",
        "isStateless": False,
        "description": desc,
        "tcpOptions": {"destinationPortRange": {"min": port, "max": port}},
    }


def ensure_security_list(compartment_id, vcn_id, name, ingress_rules, profile):
    egress_rules = [{"protocol": "all", "destination": "0.0.0.0/0", "destinationType": "CIDR_BLOCK", "isStateless": False}]
    data, _ = oci_json(
        "network", "security-list", "list",
        "--compartment-id", compartment_id,
        "--vcn-id", vcn_id,
        "--display-name", name,
        profile=profile,
    )
    for item in data.get("data", []):
        if item.get("lifecycle-state") == "AVAILABLE":
            oci_json(
                "network", "security-list", "update",
                "--security-list-id", item["id"],
                "--ingress-security-rules", json.dumps(ingress_rules),
                "--egress-security-rules", json.dumps(egress_rules),
                "--force",
                profile=profile,
            )
            print(f"[reuse+sync] SecurityList {name}: {item['id']}")
            return item
    res, _ = oci_json(
        "network", "security-list", "create",
        "--compartment-id", compartment_id,
        "--vcn-id", vcn_id,
        "--display-name", name,
        "--ingress-security-rules", json.dumps(ingress_rules),
        "--egress-security-rules", json.dumps(egress_rules),
        "--wait-for-state", "AVAILABLE",
        profile=profile,
    )
    sl = res["data"]
    print(f"[create] SecurityList {name}: {sl['id']}")
    return sl


def ensure_subnet(compartment_id, vcn_id, rt_id, sl_id, name, cidr, dns_label, profile):
    data, _ = oci_json(
        "network", "subnet", "list",
        "--compartment-id", compartment_id,
        "--vcn-id", vcn_id,
        "--display-name", name,
        profile=profile,
    )
    for item in data.get("data", []):
        if item.get("lifecycle-state") == "AVAILABLE":
            print(f"[reuse] Subnet {name}: {item['id']}")
            return item
    res, _ = oci_json(
        "network", "subnet", "create",
        "--compartment-id", compartment_id,
        "--vcn-id", vcn_id,
        "--cidr-block", cidr,
        "--display-name", name,
        "--dns-label", dns_label,
        "--route-table-id", rt_id,
        "--security-list-ids", json.dumps([sl_id]),
        "--wait-for-state", "AVAILABLE",
        profile=profile,
    )
    sub = res["data"]
    print(f"[create] Subnet {name}: {sub['id']}")
    return sub


def pick_ubuntu_image(compartment_id, shape, profile):
    data, _ = oci_json(
        "compute", "image", "list",
        "--compartment-id", compartment_id,
        "--operating-system", "Canonical Ubuntu",
        "--operating-system-version", "24.04",
        "--shape", shape,
        "--sort-by", "TIMECREATED",
        "--sort-order", "DESC",
        profile=profile,
    )
    images = [img for img in data.get("data", []) if "Minimal" not in img.get("display-name", "")]
    if not images:
        images = data.get("data", [])
    if not images:
        raise RuntimeError(f"No Ubuntu 24.04 image found for shape {shape}")
    print(f"[image] {images[0]['display-name']} ({images[0]['id']})")
    return images[0]["id"]


def get_ads(compartment_id, profile):
    data, _ = oci_json("iam", "availability-domain", "list", "--compartment-id", compartment_id, profile=profile)
    return [ad["name"] for ad in data.get("data", [])]


def instance_ips(instance_id, profile):
    data, _ = oci_json("compute", "instance", "list-vnics", "--instance-id", instance_id, profile=profile)
    for vnic in data.get("data", []):
        if vnic.get("is-primary"):
            return vnic.get("public-ip", ""), vnic.get("private-ip", "")
    vnics = data.get("data", [])
    if vnics:
        return vnics[0].get("public-ip", ""), vnics[0].get("private-ip", "")
    return "", ""


class CapacityUnavailableError(RuntimeError):
    pass


def ensure_instance(compartment_id, ads, subnet_id, image_id, shape, ocpus, memory_gb, name, ssh_pub_file, profile,
                    ad_offset=0, wait_capacity_seconds=0, retry_interval=20):
    data, _ = oci_json(
        "compute", "instance", "list",
        "--compartment-id", compartment_id,
        "--display-name", name,
        profile=profile,
    )
    for item in data.get("data", []):
        state = item.get("lifecycle-state", "")
        if state in ("RUNNING", "PROVISIONING", "STARTING"):
            print(f"[reuse] Instance {name} ({state}): {item['id']}", flush=True)
            if state != "RUNNING":
                oci_json("compute", "instance", "get", "--instance-id", item["id"], "--wait-for-state", "RUNNING", profile=profile)
            pub, priv = instance_ips(item["id"], profile)
            return {"name": name, "id": item["id"], "shape": item.get("shape", shape), "ad": item.get("availability-domain", ""), "public_ip": pub, "private_ip": priv}

    ordered_ads = ads[ad_offset % len(ads):] + ads[:ad_offset % len(ads)]
    deadline = time.time() + max(0, wait_capacity_seconds)
    attempt = 0
    last_err = ""
    while True:
        attempt += 1
        saw_rate_limit = False
        for ad in ordered_ads:
            args = [
                "compute", "instance", "launch",
                "--compartment-id", compartment_id,
                "--availability-domain", ad,
                "--subnet-id", subnet_id,
                "--shape", shape,
                "--image-id", image_id,
                "--display-name", name,
                "--assign-public-ip", "true",
                "--ssh-authorized-keys-file", str(ssh_pub_file),
                "--wait-for-state", "RUNNING",
            ]
            if shape.endswith(".Flex"):
                args += ["--shape-config", json.dumps({"ocpus": ocpus, "memoryInGBs": memory_gb})]
            print(f"[launch] {name} ({shape} {ocpus} OCPU / {memory_gb} GB) in {ad} (round {attempt})...", flush=True)
            res, err = oci_json(*args, profile=profile, allow_fail=True)
            if res is not None:
                inst = res["data"]
                pub, priv = instance_ips(inst["id"], profile)
                print(f"[ready]  {name}: public={pub} private={priv} ad={ad}", flush=True)
                return {"name": name, "id": inst["id"], "shape": shape, "ad": ad, "public_ip": pub, "private_ip": priv}
            last_err = err
            if "TooManyRequests" in err or '"status": 429' in err:
                saw_rate_limit = True
                print(f"[rate-limit] {ad} returned 429 TooManyRequests for {shape}.", flush=True)
                break
            if "Out of host capacity" in err or "Out of capacity" in err or "LimitExceeded" in err:
                print(f"[retry-ad] {ad} out of capacity for {shape}, trying next AD...", flush=True)
                time.sleep(10)
                continue
            raise RuntimeError(f"Failed launching {name} in {ad}: {err}")
        if time.time() >= deadline:
            break
        remaining = int(deadline - time.time())
        base_sleep = max(retry_interval, 90) if saw_rate_limit else retry_interval
        sleep_s = min(base_sleep, max(1, remaining))
        print(f"[wait-capacity] Waiting {sleep_s}s before next attempt for {name} ({remaining}s remaining)...", flush=True)
        time.sleep(sleep_s)
    raise CapacityUnavailableError(f"No capacity yet for {shape} ({name}): {last_err.splitlines()[0] if last_err else 'capacity unavailable'}")


def ensure_oci_lb(compartment_id, subnet_id, name, nodes, profile):
    data, _ = oci_json("lb", "load-balancer", "list", "--compartment-id", compartment_id, "--display-name", name, profile=profile)
    lb = None
    for item in data.get("data", []):
        if item.get("lifecycle-state") in ("ACTIVE", "CREATING"):
            lb = item
            print(f"[reuse] OCI Flexible LB {name}: {lb['id']}", flush=True)
            break
    if lb is None:
        backend_sets = {
            "wormhole-backends": {
                "policy": "IP_HASH",
                "healthChecker": {
                    "protocol": "HTTP",
                    "port": 8080,
                    "urlPath": "/status",
                    "returnCode": 200,
                    "intervalInMillis": 5000,
                    "timeoutInMillis": 2000,
                    "retries": 2,
                },
                "backends": [
                    {"ipAddress": n["private_ip"], "port": 8080, "weight": 1}
                    for n in nodes
                ],
            }
        }
        listeners = {
            "http-80": {
                "defaultBackendSetName": "wormhole-backends",
                "port": 80,
                "protocol": "HTTP",
            }
        }
        print(f"[create] OCI Flexible LB {name} (10 Mbps Always Free) ...", flush=True)
        res, _ = oci_json(
            "lb", "load-balancer", "create",
            "--compartment-id", compartment_id,
            "--display-name", name,
            "--shape-name", "flexible",
            "--shape-details", json.dumps({"minimumBandwidthInMbps": 10, "maximumBandwidthInMbps": 10}),
            "--subnet-ids", json.dumps([subnet_id]),
            "--is-private", "false",
            "--backend-sets", json.dumps(backend_sets),
            "--listeners", json.dumps(listeners),
            "--wait-for-state", "SUCCEEDED",
            profile=profile,
        )
        # Re-fetch the created LB to read its assigned public IP.
        data2, _ = oci_json("lb", "load-balancer", "list", "--compartment-id", compartment_id, "--display-name", name, profile=profile)
        for item in data2.get("data", []):
            if item.get("lifecycle-state") == "ACTIVE":
                lb = item
                break
        if lb is None:
            raise RuntimeError(f"OCI LB {name} created but not found ACTIVE: {res}")

    public_ip = ""
    for ip_entry in lb.get("ip-addresses", []):
        if ip_entry.get("is-public"):
            public_ip = ip_entry.get("ip-address", "")
            break
    print(f"[ready]  OCI Flexible LB {name}: public={public_ip}", flush=True)
    return {"name": name, "id": lb["id"], "type": "oci-flexible-lb", "public_ip": public_ip, "private_ip": ""}


def main():
    parser = argparse.ArgumentParser(description="Provision Wormhole multi-VM cluster on OCI")
    parser.add_argument("--profile", default="DEFAULT")
    parser.add_argument("--compartment-id", default="")
    parser.add_argument("--prefix", default="wormhole-staging")
    parser.add_argument("--mode", choices=("free-a1", "free-micro", "flex"), default="free-a1",
                        help="free-a1: 2x Always Free A1.Flex + Always Free OCI Flexible LB; free-micro: E2.1.Micro + OCI LB; flex: dedicated A1/A2 VMs + Caddy VM")
    parser.add_argument("--nodes", type=int, default=2, help="Number of Wormhole C++ backend VMs (default 2)")
    parser.add_argument("--shape", default="")
    parser.add_argument("--ocpus", type=float, default=1.0)
    parser.add_argument("--memory-gb", type=float, default=6.0)
    parser.add_argument("--wait-capacity-minutes", type=float, default=0.0,
                        help="If >0, retry launching VMs across ADs when OCI returns Out of host capacity")
    parser.add_argument("--retry-interval", type=int, default=20, help="Seconds between capacity retry rounds")
    parser.add_argument("--bootstrap", action="store_true", help="Run bootstrap-cluster.py immediately after provisioning")
    parser.add_argument("--ssh-pub", default=str(Path.home() / ".ssh" / "wormhole_oci.pub"))
    parser.add_argument("--out", default=str(Path(__file__).resolve().parent / "cluster.local.json"))
    args = parser.parse_args()

    compartment_id = args.compartment_id or get_tenancy_id(args.profile)
    ssh_pub = Path(args.ssh_pub).expanduser().resolve()
    if not ssh_pub.is_file():
        raise SystemExit(f"SSH public key not found: {ssh_pub}")

    if args.shape:
        shape = args.shape
    elif args.mode == "free-micro":
        shape = "VM.Standard.E2.1.Micro"
    else:
        shape = "VM.Standard.A1.Flex"
    wait_seconds = int(args.wait_capacity_minutes * 60)

    vcn_cidr = "10.42.0.0/16"
    vcn = ensure_vcn(compartment_id, f"{args.prefix}-vcn", vcn_cidr, args.profile)
    igw = ensure_igw(compartment_id, vcn["id"], f"{args.prefix}-igw", args.profile)
    rt = ensure_route_table(compartment_id, vcn["id"], igw["id"], f"{args.prefix}-public-rt", args.profile)

    lb_sl = ensure_security_list(
        compartment_id, vcn["id"], f"{args.prefix}-lb-sl",
        [
            tcp_ingress("0.0.0.0/0", 22, "SSH admin"),
            tcp_ingress("0.0.0.0/0", 80, "HTTP edge"),
            tcp_ingress("0.0.0.0/0", 443, "HTTPS edge"),
        ],
        args.profile,
    )
    app_sl = ensure_security_list(
        compartment_id, vcn["id"], f"{args.prefix}-app-sl",
        [
            tcp_ingress("0.0.0.0/0", 22, "SSH admin"),
            tcp_ingress(vcn_cidr, 8080, "Wormhole HTTP from LB only"),
            tcp_ingress(vcn_cidr, 5432, "PostgreSQL from VCN only"),
        ],
        args.profile,
    )
    pg_sl = ensure_security_list(
        compartment_id, vcn["id"], f"{args.prefix}-pg-sl",
        [
            tcp_ingress("0.0.0.0/0", 22, "SSH admin"),
            tcp_ingress(vcn_cidr, 5432, "PostgreSQL from VCN only"),
        ],
        args.profile,
    )

    lb_sub = ensure_subnet(compartment_id, vcn["id"], rt["id"], lb_sl["id"], f"{args.prefix}-lb-sub", "10.42.1.0/24", "lbsub", args.profile)
    app_sub = ensure_subnet(compartment_id, vcn["id"], rt["id"], app_sl["id"], f"{args.prefix}-app-sub", "10.42.2.0/24", "appsub", args.profile)
    pg_sub = ensure_subnet(compartment_id, vcn["id"], rt["id"], pg_sl["id"], f"{args.prefix}-pg-sub", "10.42.3.0/24", "pgsub", args.profile)

    ads = get_ads(compartment_id, args.profile)
    image_id = pick_ubuntu_image(compartment_id, shape, args.profile)

    if args.mode in ("free-a1", "free-micro"):
        # Spread nodes across ADs (for E2.1.Micro prefer AD-2 first; for A1/A2 spread AD-1, AD-2, ...).
        node_ads = sorted(ads, key=lambda a: (0 if a.endswith("AD-2") else 1, a)) if "Micro" in shape else ads
        app_vms = []
        rot = int(time.time() // 240)
        for idx in range(1, args.nodes + 1):
            vm = ensure_instance(
                compartment_id, node_ads, app_sub["id"], image_id, shape, args.ocpus, args.memory_gb,
                f"{args.prefix}-node-{idx}", ssh_pub, args.profile,
                ad_offset=(0 if "Micro" in shape else (rot + idx - 1)),
                wait_capacity_seconds=wait_seconds,
                retry_interval=args.retry_interval,
            )
            app_vms.append(vm)
        pg_vm = dict(app_vms[0])
        pg_vm["colocated"] = True
        lb_info = ensure_oci_lb(compartment_id, lb_sub["id"], f"{args.prefix}-lb", app_vms, args.profile)
    else:
        pg_vm = ensure_instance(compartment_id, ads, pg_sub["id"], image_id, shape, args.ocpus, args.memory_gb, f"{args.prefix}-pg", ssh_pub, args.profile, ad_offset=0, wait_capacity_seconds=wait_seconds, retry_interval=args.retry_interval)
        lb_info = ensure_instance(compartment_id, ads, lb_sub["id"], image_id, shape, args.ocpus, args.memory_gb, f"{args.prefix}-lb", ssh_pub, args.profile, ad_offset=1, wait_capacity_seconds=wait_seconds, retry_interval=args.retry_interval)
        lb_info["type"] = "caddy-vm"
        app_vms = []
        for idx in range(1, args.nodes + 1):
            vm = ensure_instance(compartment_id, ads, app_sub["id"], image_id, shape, args.ocpus, args.memory_gb, f"{args.prefix}-node-{idx}", ssh_pub, args.profile, ad_offset=idx + 1, wait_capacity_seconds=wait_seconds, retry_interval=args.retry_interval)
            app_vms.append(vm)

    inventory = {
        "prefix": args.prefix,
        "mode": args.mode,
        "compartment_id": compartment_id,
        "vcn_id": vcn["id"],
        "vcn_cidr": vcn_cidr,
        "postgres": pg_vm,
        "lb": lb_info,
        "nodes": app_vms,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    out_path = Path(args.out)
    out_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    print(f"\nCluster inventory saved to {out_path}")
    print(json.dumps(inventory, indent=2))

    if args.bootstrap:
        bootstrap_script = Path(__file__).resolve().parent / "bootstrap-cluster.py"
        subprocess.run([sys.executable, str(bootstrap_script), "--inventory", str(out_path)], check=True)


if __name__ == "__main__":
    try:
        main()
    except CapacityUnavailableError as exc:
        print(f"[capacity-pending] {exc}", file=sys.stderr, flush=True)
        sys.exit(2)
