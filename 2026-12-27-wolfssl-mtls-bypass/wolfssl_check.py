#!/usr/bin/env python3
"""Check a wolfSSL fleet against the December 2026 mTLS bypass disclosure.

The disclosure (oss-security, 2026-12-25) describes three client
certificate authentication bypasses that were fixed without CVE IDs,
plus two certificate verification issues in the OpenSSL compatibility
layer that had no released fix when the post went out.

  A  A CA certificate sent by a client stays trusted.
     Affected 4.2.0 to 5.9.4, fixed in 5.9.6. CVSS 3.1 9.1 proposed
     by the researcher.
  B  The server's own chain certificates become trusted CAs.
     Affected 3.11.0 to 5.9.2, fixed in 5.9.4. CVSS 3.1 9.1 proposed.
  C  A resumed TLS 1.3 handshake accepts a client certificate with
     no CertificateVerify, so no proof of the private key.
     Affected 5.2.0 to 5.9.2, fixed in 5.9.4. CVSS 3.1 9.1 proposed.
  D  Two certificate verification issues in the OpenSSL
     compatibility layer, details withheld. Affected 5.9.2, 5.9.4,
     5.9.6 and master as of 2026-12-24. CVSS 3.1 7.5 and 7.4
     proposed. No released fix at disclosure time.

A and B were reproduced with nginx built against wolfSSL
(--enable-nginx) and ssl_verify_client on. Other applications that
verify client certificates through wolfSSL may behave differently,
so a version in range with mTLS on is EXPOSED here, and a version in
range with mTLS recorded off is CHECK, not a pass. Confirm the build
flags and the verify callback behavior before trusting either.

Input is a JSON fleet file. Each host needs a name and a wolfssl
version string. Optional fields: mtls (true, false or "unknown"),
openssl_compat (true, false or "unknown"), and note.

Standard library only. No network calls.
"""

import json
import sys
from pathlib import Path


def parse_version(text):
    """Return a tuple of ints, or None if the string is not a version."""
    if not isinstance(text, str):
        return None
    parts = text.strip().lstrip("v").split(".")
    if not parts or len(parts) > 4:
        return None
    numbers = []
    for part in parts:
        if not part.isdigit():
            return None
        numbers.append(int(part))
    while len(numbers) < 3:
        numbers.append(0)
    return tuple(numbers)


def in_range(version, low, high):
    return low <= version <= high


# (label, low, high, fixed_in, needs_mtls)
BYPASSES = [
    ("A client CA stays trusted", (4, 2, 0), (5, 9, 4), "5.9.6"),
    ("B server chain becomes trusted CA", (3, 11, 0), (5, 9, 2), "5.9.4"),
    ("C resumed TLS 1.3 skips CertificateVerify", (5, 2, 0), (5, 9, 2), "5.9.4"),
]

# Versions named for the two unreleased OpenSSL compatibility issues.
UNRELEASED_VERSIONS = {(5, 9, 2), (5, 9, 4), (5, 9, 6)}


def check_host(host):
    """Return (verdict, reasons) for one host record."""
    version = parse_version(host.get("wolfssl"))
    if version is None:
        return "CHECK", ["wolfSSL version not recorded, confirm the deployed library"]
    mtls = host.get("mtls", "unknown")
    compat = host.get("openssl_compat", "unknown")

    hits = [
        f"{label}: {'.'.join(map(str, low))} to {'.'.join(map(str, high))}, fixed in {fixed}"
        for label, low, high, fixed in BYPASSES
        if in_range(version, low, high)
    ]

    reasons = []
    if hits and mtls is True:
        verdict = "EXPOSED"
        reasons.extend(hits)
        reasons.append("mTLS client verification is on, upgrade to 5.9.6 or later")
    elif hits and mtls is False:
        verdict = "CHECK"
        reasons.extend(hits)
        reasons.append(
            "version is in range but mTLS is recorded off, confirm no "
            "listener or API path verifies client certificates"
        )
    elif hits:
        verdict = "CHECK"
        reasons.extend(hits)
        reasons.append("version is in range and mTLS use is unknown, check the config")
    else:
        verdict = "PATCHED"
        reasons.append("outside the three bypass ranges (5.9.6 or later, or older than 3.11.0)")

    if version in UNRELEASED_VERSIONS and compat is True:
        if verdict == "PATCHED":
            verdict = "CHECK"
        reasons.append(
            "OpenSSL compatibility layer is in use and this version is named "
            "for two certificate verification issues with no released fix "
            "at disclosure time (proposed CVSS 7.5 and 7.4), watch for the fix"
        )
    elif version in UNRELEASED_VERSIONS and compat == "unknown":
        if verdict == "PATCHED":
            verdict = "CHECK"
        reasons.append(
            "this version is named for two unreleased OpenSSL compatibility "
            "certificate issues, confirm whether the build enables that layer"
        )
    return verdict, reasons


def main(argv):
    here = Path(__file__).resolve().parent
    fleet_path = Path(argv[1]) if len(argv) > 1 else here / "fixtures" / "sample_fleet.json"
    fleet = json.loads(fleet_path.read_text(encoding="utf-8"))

    print("wolfSSL client certificate bypass check (oss-security, 2026-12-25)")
    print()
    exposed = 0
    for host in fleet:
        verdict, reasons = check_host(host)
        if verdict == "EXPOSED":
            exposed += 1
        print(f"  {host.get('name', '?'):<24} wolfSSL {str(host.get('wolfssl', '?')):<8} {verdict}")
        for reason in reasons:
            print(f"      {reason}")
    print()
    print(f"{exposed} exposed host(s) out of {len(fleet)}.")
    print("Upgrade mTLS servers to wolfSSL 5.9.6 or later. There is no 5.9.5.")
    print("5.9.4 closes B and C but not A. A scanner keyed on CVE IDs will")
    print("not flag any of these three, because none was assigned.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
