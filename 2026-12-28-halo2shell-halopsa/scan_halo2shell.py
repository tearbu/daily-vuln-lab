#!/usr/bin/env python3
"""Scan exported HaloPSA evidence for Halo2Shell indicators.

I wrote this from the indicators Huntress published on 2026-12-28.
It reads one JSON export with three lists: iis_requests,
api_applications and processes. It never connects to a server.

A single odd request is a lead, not proof. The verdict only goes
to CHAIN SEEN when the entry request and the template preview
come from the same address inside the window, or when the process
tree shows wkhtmltoimage launching a command interpreter.
"""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ENTRY_PATHS = {"/api/tickets", "/api/kbarticle/vote"}
PREVIEW_PATH = "/api/emailtemplate/preview"
WINDOW_SECONDS = 3600


def parse_time(value):
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None


def norm_path(uri):
    return (uri or "").split("?")[0].rstrip("/").lower()


def scan(data):
    findings = []
    requests = data.get("iis_requests", [])
    entries = []
    previews = []

    for req in requests:
        path = norm_path(req.get("uri"))
        method = (req.get("method") or "").upper()
        ip = req.get("client_ip", "?")
        when = req.get("time", "?")
        ua = req.get("user_agent") or ""
        if ua == "Halo2Shell/1.0":
            findings.append(("REVIEW", f"{when} {ip} used the default exploit user agent Halo2Shell/1.0"))
        if method == "POST" and path in ENTRY_PATHS and not req.get("authenticated"):
            findings.append(("REVIEW", f"{when} {ip} anonymous POST {req.get('uri')}"))
            entries.append(req)
        if method == "POST" and path == PREVIEW_PATH:
            previews.append(req)

    for entry in entries:
        t0 = parse_time(entry.get("time", ""))
        for preview in previews:
            t1 = parse_time(preview.get("time", ""))
            if entry.get("client_ip") != preview.get("client_ip"):
                continue
            if t0 and t1 and 0 <= (t1 - t0).total_seconds() <= WINDOW_SECONDS:
                findings.append((
                    "CHAIN SEEN",
                    f"{entry.get('client_ip')} hit an entry endpoint at {entry.get('time')} "
                    f"and POST /api/EmailTemplate/preview at {preview.get('time')}",
                ))

    for app in data.get("api_applications", []):
        name = app.get("name") or ""
        if name.upper().startswith("HALOPSA-OP-"):
            findings.append(("REVIEW", f"API application {name} matches the name the public exploit creates"))

    for proc in data.get("processes", []):
        image = (proc.get("image") or "").lower()
        parent = (proc.get("parent_image") or "").lower()
        if parent.endswith("wkhtmltoimage.exe") and (
            image.endswith("cmd.exe") or image.endswith("powershell.exe")
        ):
            findings.append((
                "CHAIN SEEN",
                f"{proc.get('time', '?')} wkhtmltoimage.exe launched {proc.get('image')} "
                f"as {proc.get('user', 'unknown user')}",
            ))

    return findings


def main(argv):
    here = Path(__file__).resolve().parent
    path = Path(argv[1]) if len(argv) > 1 else here / "fixtures" / "sample_events.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    findings = scan(data)

    print("Halo2Shell indicator scan (Huntress, 2026-12-28)")
    print(f"Export: {data.get('host', 'unknown host')} (fictional sample data)")
    print()
    if not findings:
        print("  OK: no published indicator found in this export.")
        print("  That is not proof of safety. The early stages leave")
        print("  little trace, and every name in the exploit can change.")
        return 0
    for level, text in findings:
        print(f"  {level}: {text}")
    print()
    if any(level == "CHAIN SEEN" for level, _ in findings):
        print("Verdict: treat this server as compromised until incident")
        print("response says otherwise. Isolate it, preserve the logs,")
        print("and rotate every secret HaloPSA stores.")
    else:
        print("Verdict: leads only. Check who created the API")
        print("applications, look for admin password resets, and keep")
        print("the server offline until the fixed version is installed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
