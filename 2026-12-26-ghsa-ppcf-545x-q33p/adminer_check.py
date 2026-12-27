#!/usr/bin/env python3
"""Check a fictional Adminer fleet and access log for GHSA-ppcf-545x-q33p.

The flaw is a pre-authentication remote code execution in Adminer 6.3.3
and earlier, through the PDO PostgreSQL driver. It is fixed in 6.3.4.
As of 2026-12-26 the official Docker Hub tags latest, 6, standalone and
fastcgi still pointed at Adminer 6.3.2, last pushed 2026-12-21.

This script reads an inventory you supply. It does not connect to any
host, and it never sends a request to Adminer. The log scan looks for
the pattern the advisory names: a db parameter carrying %00 together
with sslkey in the username.
"""

import json
import re
import sys
from pathlib import Path

FIXED = (6, 3, 4)
# Docker tags that still shipped 6.3.2 when checked on 2026-12-26.
STALE_DOCKER_TAGS = {"latest", "6", "standalone", "fastcgi",
                     "6-standalone", "6-fastcgi", "6.3.2",
                     "6.3.2-standalone", "6.3.2-fastcgi",
                     "5", "5-standalone", "5-fastcgi", "5.5.1"}


def parse_version(text):
    match = re.match(r"^(\d+)\.(\d+)\.(\d+)$", str(text).strip())
    if not match:
        return None
    return tuple(int(part) for part in match.groups())


def verdict(host):
    version = parse_version(host.get("adminer_version", ""))
    tag = str(host.get("docker_tag", "")).strip()
    pdo = host.get("pdo_pgsql")

    if version is None and tag in STALE_DOCKER_TAGS:
        version = (6, 3, 2)
        note = "docker tag %s still shipped 6.3.2 on 2026-12-26" % tag
    elif version is None:
        return "CHECK", "version not recorded, confirm the deployed file"
    else:
        note = ""

    if version >= FIXED:
        return "PATCHED", "6.3.4 or later, NUL byte refused in shared PDO code"
    if pdo is False:
        return "CHECK", ("version is in range but pdo_pgsql is recorded as "
                         "absent, confirm with php -m before trusting that")
    if pdo is None:
        return "CHECK", ("version is in range and pdo_pgsql presence is "
                         "unknown, check php -m, the Docker image installs it")
    detail = "6.3.3 or earlier with pdo_pgsql, replace with 6.3.4"
    if note:
        detail = note + ", " + detail
    return "EXPOSED", detail


def scan_log(text):
    hits = []
    for number, line in enumerate(text.splitlines(), 1):
        low = line.lower()
        has_nul_db = bool(re.search(r"db=[^&\s\"']*%00", low))
        has_sslkey = "sslkey" in low
        if has_nul_db and has_sslkey:
            hits.append((number, "ATTACK PATTERN", line.strip()))
        elif has_nul_db:
            hits.append((number, "SUSPICIOUS", line.strip()))
    return hits


def main():
    here = Path(__file__).resolve().parent
    fleet_path = Path(sys.argv[1]) if len(sys.argv) > 1 else here / "fixtures" / "sample_fleet.json"
    log_path = Path(sys.argv[2]) if len(sys.argv) > 2 else here / "fixtures" / "sample_access.log"

    fleet = json.loads(fleet_path.read_text(encoding="utf-8"))
    print("GHSA-ppcf-545x-q33p Adminer pre-auth RCE check")
    print()
    print("Fleet:")
    exposed = 0
    for host in fleet:
        state, detail = verdict(host)
        if state == "EXPOSED":
            exposed += 1
        print("  %-24s %-18s %-10s %-12s %s" % (
            host.get("host", "?"),
            host.get("deploy", "?"),
            host.get("adminer_version") or host.get("docker_tag", "?"),
            state,
            detail,
        ))

    print()
    print("Access log scan (db parameter with %00, sslkey in username):")
    hits = scan_log(log_path.read_text(encoding="utf-8"))
    if not hits:
        print("  no matching lines")
    for number, kind, line in hits:
        print("  line %-3d %-14s %s" % (number, kind, line))

    print()
    print("%d exposed host(s), %d log hit(s)." % (exposed, len(hits)))
    print("Replace every Adminer copy with 6.3.4. Do not wait for a rebuilt")
    print("Docker tag. Until then put HTTP authentication or a VPN in front")
    print("of the login page. The login-ip plugin does not stop this attack.")


if __name__ == "__main__":
    main()
