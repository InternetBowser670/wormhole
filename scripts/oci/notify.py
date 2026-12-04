#!/usr/bin/env python3
"""Send completion notifications via Windows Toast and optional webhooks in scripts/oci/notify.env."""

import argparse
import html
import json
import os
import subprocess
import urllib.request
from pathlib import Path


OCI_DIR = Path(__file__).resolve().parent
NOTIFY_ENV = OCI_DIR / "notify.env"


def load_env(path):
    cfg = {}
    if not path.is_file():
        return cfg
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        cfg[k.strip()] = v.strip().strip('"').strip("'")
    return cfg


def send_windows_toast(title, message):
    if os.name != "nt":
        return False, "not windows"
    ps_script = f"""
$tTitle = {json.dumps(html.escape(title))}
$tBody = {json.dumps(html.escape(message))}
$xmlStr = @"
<toast duration="long">
  <visual>
    <binding template="ToastGeneric">
      <text>$tTitle</text>
      <text>$tBody</text>
    </binding>
  </visual>
  <audio src="ms-winsoundevent:Notification.Looping.Alarm" loop="false"/>
</toast>
"@
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml($xmlStr)
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
$notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier("{{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}}\\WindowsPowerShell\\v1.0\\powershell.exe")
$notifier.Show($toast)
"""
    proc = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps_script],
        capture_output=True,
        text=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
    )
    if proc.returncode != 0:
        return False, proc.stderr.strip() or proc.stdout.strip()
    return True, "toast shown"


def post_json(url, payload):
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "Wormhole-OCI-Notifier/1.0"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return resp.status


def send_notifications(title, message):
    results = []
    ok_toast, msg_toast = send_windows_toast(title, message)
    results.append(f"toast={'ok' if ok_toast else msg_toast}")

    cfg = load_env(NOTIFY_ENV)
    ntfy_url = cfg.get("NTFY_URL", "").strip()
    if ntfy_url:
        try:
            req = urllib.request.Request(
                ntfy_url,
                data=message.encode("utf-8"),
                headers={"Title": title, "Priority": "high", "Tags": "rocket,white_check_mark"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                results.append(f"ntfy={resp.status}")
        except Exception as exc:
            results.append(f"ntfy_err={exc}")

    discord_url = cfg.get("DISCORD_WEBHOOK_URL", "").strip()
    if discord_url:
        try:
            st = post_json(discord_url, {"content": f"**{title}**\n{message}"})
            results.append(f"discord={st}")
        except Exception as exc:
            results.append(f"discord_err={exc}")

    webhook_url = cfg.get("WEBHOOK_URL", "").strip()
    if webhook_url:
        try:
            st = post_json(webhook_url, {"title": title, "text": message, "content": f"{title}: {message}"})
            results.append(f"webhook={st}")
        except Exception as exc:
            results.append(f"webhook_err={exc}")

    return results


def main():
    parser = argparse.ArgumentParser(description="Send Wormhole OCI cluster notification")
    parser.add_argument("--title", default="Wormhole OCI Cluster Ready")
    parser.add_argument("--message", default="Your Oracle Cloud load-balanced Wormhole cluster is online.")
    args = parser.parse_args()
    res = send_notifications(args.title, args.message)
    print("notify:", ", ".join(res))


if __name__ == "__main__":
    main()
