# MediaTek mt_wifi authentication bypass, December 13, 2026

I picked this one because it is the rare disclosure where the password
simply does not matter. On December 12, 2026, Mohammed al-Ramadany
published flaws in MediaTek's proprietary `mt_wifi` access point driver
that let anyone in radio range join a WPA2 or WPA3 network without the
password. WPS was off in his test. Protected management frames were
required. He still got a DHCP lease from his own GL.iNet Flint 2 on the
latest stable firmware. There is no CVE and no patch for the main
bypass, and the proof of concept code is public.

My full write-up is in [analysis.md](analysis.md).

## The artifact

`detect_mt_wifi_bypass.py` reads a JSON Lines access point event log and
flags the traces this bypass leaves behind: an association accepted with
a WPS element while WPS is disabled, an association accepted with no RSN
element, plaintext frames before the handshake finishes, a WPA3
handshake that completes with no SAE exchange before it, a handshake
logged against the all zero address, a burst of EAPOL attempts from one
station, and the OWE association shape tied to the router reboot. It
sends no frames and tests no router. It only reads a log.

The sample in `samples/ap_events.jsonl` is fictional. Two stations join
normally. One walks through the bypass pattern. One sends the reboot
trigger shape.

## Run it

```bash
python3 detect_mt_wifi_bypass.py samples/ap_events.jsonl
```

Real output from my run on December 13, 2026:

```text
Read 21 events from samples/ap_events.jsonl
7 finding(s):
  [line 4, station aa:bb:cc:00:00:02] association accepted with a WPS element while WPS is disabled, so the RSN check may have been skipped
  [line 4, station aa:bb:cc:00:00:02] association accepted with no RSN element on a secured network
  [line 5, station aa:bb:cc:00:00:02] plaintext data frame accepted before the handshake finished
  [line 18, station aa:bb:cc:00:00:02] WPA3 handshake completed with no SAE exchange before it, so no password was ever checked
  [line 18, station aa:bb:cc:00:00:02] handshake recorded against the all zero address, which matches the zero key handshake in the disclosure
  [line 19, station aa:bb:cc:00:00:03] association lists the OWE AKM with no Diffie Hellman element, the reboot trigger in the disclosure
  [line 6, station aa:bb:cc:00:00:02] 12 EAPOL message 2 or 4 attempts from one station, which fits guessing a predictable nonce
Treat any station above as untrusted until you have checked how it joined. If the access point runs mt_wifi, plan to move it to OpenWrt with the mt76 driver or replace it.
```

The script exits with code 1 when a finding fires and 0 on a clean log. I
checked both paths locally.

## Limits

Consumer routers often log too little to catch any of this, and the ones
that do log will need a small mapping step to the JSON shape the script
expects. A clean result means the log shows none of these patterns. It
does not prove a router is safe. The only fix the disclosure supports is
moving off mt_wifi, to OpenWrt with the mt76 driver or to different
hardware.
