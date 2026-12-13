#!/usr/bin/env python3
"""Flag signs of the MediaTek mt_wifi authentication bypass in AP event logs.

I wrote this after reading the December 12, 2026 full disclosure. It does
not test a router and it sends no frames. It reads a JSON Lines log of
access point events and looks for the patterns the disclosure describes:

1. An association accepted with a WPS element while WPS is disabled, or
   accepted with no RSN element at all.
2. A completed 4-way handshake with no SAE exchange before it on a WPA3
   network, or a handshake recorded against an all zero address.
3. Plaintext data frames accepted before the handshake finished.
4. A burst of EAPOL message 2 or message 4 attempts from one station,
   which fits nonce guessing against a predictable nonce.
5. An association listing the OWE AKM with no Diffie Hellman element,
   which the disclosure ties to a router reboot.

Input format, one JSON object per line. Fields I use: ts, station, event,
and where relevant wps_element, wps_enabled, rsn_present, akm, sae_exchange,
handshake_address, plaintext_before_handshake, owe_dh_present, accepted.
Unknown fields are ignored, so a real log export only needs a small mapping
step to this shape.

Usage: python3 detect_mt_wifi_bypass.py samples/ap_events.jsonl
Exit code is 1 when any finding fires, 0 when the log looks clean.
"""

import json
import sys
from collections import defaultdict

BURST_THRESHOLD = 10
ZERO_MAC = "00:00:00:00:00:00"


def load_events(path):
    events = []
    with open(path, encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as error:
                print(f"warning: line {line_number} is not valid JSON ({error})")
                continue
            event["_line"] = line_number
            events.append(event)
    return events


def check(events):
    findings = []
    eapol_attempts = defaultdict(list)

    for event in events:
        station = event.get("station", "unknown")
        kind = event.get("event", "")
        where = f"line {event['_line']}, station {station}"

        if kind == "association" and event.get("accepted"):
            if event.get("wps_element") and not event.get("wps_enabled"):
                findings.append(
                    (where, "association accepted with a WPS element while "
                            "WPS is disabled, so the RSN check may have been skipped")
                )
            if event.get("rsn_present") is False:
                findings.append(
                    (where, "association accepted with no RSN element on a "
                            "secured network")
                )
            if event.get("akm") == "OWE" and event.get("owe_dh_present") is False:
                findings.append(
                    (where, "association lists the OWE AKM with no Diffie "
                            "Hellman element, the reboot trigger in the disclosure")
                )

        if kind == "handshake_complete":
            if event.get("akm") == "SAE" and event.get("sae_exchange") is False:
                findings.append(
                    (where, "WPA3 handshake completed with no SAE exchange "
                            "before it, so no password was ever checked")
                )
            if event.get("handshake_address") == ZERO_MAC:
                findings.append(
                    (where, "handshake recorded against the all zero address, "
                            "which matches the zero key handshake in the disclosure")
                )

        if kind == "data_frame" and event.get("plaintext_before_handshake"):
            findings.append(
                (where, "plaintext data frame accepted before the handshake "
                        "finished")
            )

        if kind in ("eapol_m2", "eapol_m4"):
            eapol_attempts[station].append(event)

    for station, attempts in sorted(eapol_attempts.items()):
        if len(attempts) >= BURST_THRESHOLD:
            first = attempts[0]["_line"]
            findings.append(
                (f"line {first}, station {station}",
                 f"{len(attempts)} EAPOL message 2 or 4 attempts from one "
                 "station, which fits guessing a predictable nonce")
            )

    return findings


def main(argv):
    if len(argv) != 2:
        print(__doc__)
        return 2
    events = load_events(argv[1])
    findings = check(events)
    print(f"Read {len(events)} events from {argv[1]}")
    if not findings:
        print("No bypass patterns found. The log looks clean.")
        return 0
    print(f"{len(findings)} finding(s):")
    for where, message in findings:
        print(f"  [{where}] {message}")
    print("Treat any station above as untrusted until you have checked how "
          "it joined. If the access point runs mt_wifi, plan to move it to "
          "OpenWrt with the mt76 driver or replace it.")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
