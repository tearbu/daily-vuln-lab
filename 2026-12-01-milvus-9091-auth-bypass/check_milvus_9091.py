#!/usr/bin/env python3
"""Exposure checker for the Milvus management-port authentication bypass.

What it checks, against one Milvus host:

1. Whether the management port (9091 by default) answers at all.
2. Whether /management/config/get answers without credentials for a
   harmless key. On an affected cluster it does, which already shows
   the management API is open.
3. Whether the key-spelling trick from the Remedio disclosure works:
   asking for a sensitive key with an underscore slipped inside the
   forbidden word (defaultRootPass_word). On an affected cluster the
   deny list misses the altered spelling and the value comes back.
   The value is never printed here, only whether one was returned.
4. Whether the /management/config/alter and /management/stop routes
   answer without credentials. A response other than 401 or 403 means
   the route is reachable. This checker only sends GET requests, so
   it never changes configuration or stops anything.
5. Optionally, whether a supplied Milvus version falls in the
   affected ranges for the two new advisories.

Everything here is read-only against the target. The only requests
sent are GETs. Run it against the mock server in this folder
(mock_milvus.py) to see both outcomes with fictional data.

Usage:
    python3 check_milvus_9091.py --host 127.0.0.1 --port 19091
    python3 check_milvus_9091.py --host milvus.internal --version 2.6.20

Exit codes: 0 means no exposure found, 2 means exposure found,
1 means the check could not run (host unreachable, bad input).
"""

import argparse
import json
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request

# Affected ranges for GHSA-v48h-wg8v-4qxq (CVSS 9.8) and
# GHSA-wmff-wfqp-j3gr (CVSS 7.5), per the Remedio disclosure.
AFFECTED = [((2, 6, 16), (2, 6, 25)), ((3, 0, 0), (3, 0, 3))]
FIXED = ["2.6.25", "3.0.3"]


def parse_version(text):
    parts = text.strip().lstrip("v").split(".")
    if len(parts) != 3:
        return None
    try:
        return tuple(int(p) for p in parts)
    except ValueError:
        return None


def version_in_affected(version):
    for low, high in AFFECTED:
        if low <= version < high:
            return True
    return False


def get(host, port, path, timeout):
    url = "http://{}:{}{}".format(host, port, path)
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try:
            body = e.read().decode("utf-8", "replace")
        except Exception:
            body = ""
        return e.code, body
    except Exception as e:
        return None, str(e)


def main():
    parser = argparse.ArgumentParser(
        description="Check a Milvus host for the unauthenticated "
                    "management-port exposure (GHSA-v48h-wg8v-4qxq)."
    )
    parser.add_argument("--host", default="127.0.0.1",
                        help="Milvus host to check (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=9091,
                        help="Milvus management port (default 9091)")
    parser.add_argument("--version", default=None,
                        help="Milvus version to check, e.g. 2.6.20")
    parser.add_argument("--timeout", type=float, default=5.0,
                        help="Request timeout in seconds (default 5)")
    args = parser.parse_args()

    findings = []
    notes = []
    print("Milvus management-port exposure check: {}:{}".format(
        args.host, args.port))
    print("=" * 60)

    # 1. TCP reachability.
    try:
        sock = socket.create_connection((args.host, args.port),
                                        timeout=args.timeout)
        sock.close()
        print("\n[1] TCP connect to port {}: OK, something is listening."
              .format(args.port))
    except Exception as e:
        print("\n[1] TCP connect to port {}: FAILED ({})".format(
            args.port, e))
        print("\nVerdict: INCONCLUSIVE. The management port is not "
              "reachable from here, so nothing else could be tested. "
              "That does not prove the cluster is safe; it may only "
              "mean the port is firewalled from this machine.")
        return 1

    # 2. Anonymous config read with a harmless key.
    path = ("/management/config/get?keys="
            + urllib.parse.quote("common.milvus.log.level"))
    status, body = get(args.host, args.port, path, args.timeout)
    print("\n[2] GET /management/config/get (harmless key), no credentials:")
    print("    HTTP {}".format(status))
    value_returned = False
    if status == 200:
        try:
            data = json.loads(body)
            value_returned = bool(data.get("data"))
        except ValueError:
            value_returned = "value" in body.lower()
    if status == 200 and value_returned:
        print("    The management API answered anonymously and returned "
              "a configuration value.")
        findings.append(
            "config/get answers without authentication (management API open)")
    elif status in (401, 403):
        print("    The endpoint demanded authentication. Good.")
    else:
        print("    Unexpected response. Treating this as inconclusive "
              "for this check.")
        notes.append("config/get returned HTTP {} (unexpected)".format(status))

    # 3. Key-spelling normalization probe.
    trick_key = "common.security.defaultRootPass_word"
    path = "/management/config/get?keys=" + urllib.parse.quote(trick_key)
    status, body = get(args.host, args.port, path, args.timeout)
    print("\n[3] GET /management/config/get with altered key spelling "
          "({}), no credentials:".format(trick_key))
    print("    HTTP {}".format(status))
    if status == 200:
        try:
            data = json.loads(body)
            leaked = bool(data.get("data"))
        except ValueError:
            leaked = "value" in body.lower()
        if leaked:
            print("    A value came back for the altered spelling. The "
                  "deny list was bypassed. The value itself is not "
                  "shown here.")
            findings.append(
                "key-spelling bypass returns a value for a sensitive "
                "key (GHSA-wmff-wfqp-j3gr pattern)")
        else:
            print("    No value came back for the altered spelling.")
    elif status in (401, 403):
        print("    The endpoint demanded authentication. Good.")
    else:
        print("    Unexpected response.")
        notes.append("spelling probe returned HTTP {}".format(status))

    # 4. config/alter route reachability (GET only, never a write).
    path = "/management/config/alter"
    status, body = get(args.host, args.port, path, args.timeout)
    print("\n[4] GET /management/config/alter, no credentials:")
    print("    HTTP {}".format(status))
    if status in (401, 403):
        print("    The endpoint demanded authentication. Good.")
    elif status is not None:
        print("    The route answered without authentication. On an "
              "affected cluster a POST here rewrites runtime config, "
              "including the switch that turns authentication off "
              "(GHSA-v48h-wg8v-4qxq). This check only sent a GET, so "
              "nothing was changed.")
        findings.append(
            "config/alter route reachable without authentication")
    else:
        print("    Request failed: {}".format(body))
        notes.append("config/alter probe failed: {}".format(body))

    # 5. /management/stop route reachability (GET only).
    path = "/management/stop?role=proxy"
    status, body = get(args.host, args.port, path, args.timeout)
    print("\n[5] GET /management/stop, no credentials:")
    print("    HTTP {}".format(status))
    if status in (401, 403):
        print("    The endpoint demanded authentication. Good.")
    elif status is not None:
        print("    The route answered without authentication. On an "
              "affected cluster this endpoint shuts components down "
              "(CVE-2026-69111). This check only sent a GET, so "
              "nothing was stopped.")
        findings.append("stop route reachable without authentication")
    else:
        print("    Request failed: {}".format(body))
        notes.append("stop probe failed: {}".format(body))

    # 6. Version range check.
    if args.version:
        version = parse_version(args.version)
        print("\n[6] Version check for {}:".format(args.version))
        if version is None:
            print("    Could not parse the version. Expected x.y.z.")
            notes.append("unparsable version: {}".format(args.version))
        elif version_in_affected(version):
            print("    Version {} is in an affected range (2.6.16 to "
                  "2.6.25, or 3.0.0 to 3.0.3). Fixed in {}."
                  .format(args.version, " and ".join(FIXED)))
            findings.append(
                "version {} is affected by GHSA-v48h-wg8v-4qxq and "
                "GHSA-wmff-wfqp-j3gr".format(args.version))
        else:
            print("    Version {} is outside the affected ranges for "
                  "the two new advisories. Check the older advisories "
                  "too: CVE-2026-26190 affected releases before "
                  "2.5.27 and 2.6.10.".format(args.version))

    print("\nFindings:")
    if findings:
        for f in findings:
            print("  - {}".format(f))
    else:
        print("  none")
    if notes:
        print("\nNotes:")
        for n in notes:
            print("  - {}".format(n))

    if findings:
        print("\nVerdict: EXPOSED. The management port answers "
              "unauthenticated requests. Upgrade to Milvus 2.6.25 or "
              "3.0.3, and until then restrict port 9091 to trusted "
              "hosts only. Do not rely on milvus.yaml to tell you the "
              "truth: runtime overrides live in etcd and override "
              "the file.")
        return 2
    print("\nVerdict: NOT EXPOSED by these checks. The management "
          "endpoints demanded authentication or were unreachable. "
          "This does not prove the cluster is fully patched; confirm "
          "the version against the fixed releases too.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
