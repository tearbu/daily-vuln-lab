# MediaTek mt_wifi: joining a WPA3 network without the password

On December 12, 2026, Mohammed al-Ramadany published a full disclosure of
flaws in `mt_wifi`, MediaTek's proprietary Wi-Fi access point driver. He
posted it to the oss-security list the same day and it reached Hacker News
that afternoon. There was no prior coordination with the vendor, and he
says so plainly in both posts.

The headline result is hard to soften. Anyone in radio range can join a
WPA2 or WPA3 network served by this driver without knowing the password.
He ran the attacks over the air against his own GL.iNet Flint 2
(GL-MT6000) on firmware 4.11.4, which he describes as the latest stable
release at publication. That firmware ships mt_wifi 7.6.7.1. WPS was off.
Protected management frames were required. He still got a DHCP lease.

## Why this driver is different

On most Linux routers, the driver moves frames and a userspace program
called hostapd handles logins. hostapd is open source and has had about
twenty years of review. mt_wifi does all of it inside the kernel instead.
It parses management frames, runs the WPA2 and WPA3 handshakes, implements
WPS, and generates keys with its own random number generator. The code is
closed. Copies of the source have leaked into third party forks, which is
what the write-up links to.

That design is the root of the trouble. Every bug below sits in code that
runs before anyone has proven they know the password, inside the kernel,
on routers from GL.iNet, ASUS, Xiaomi, TP-Link, Cudy and others. The
disclosure names those brands as shipping the driver in some of their
routers. It does not give a model list, and I could not verify one, so
treat brand names as a prompt to check your own hardware, not a verdict.

## How the bypass works, at a high level

Three separate mistakes chain together.

First, an association request that carries a WPS element is accepted
without the driver checking the RSN element, which is the part that says
which security the client wants to use. That check is skipped on any
network with a visible name that is not limited to WEP or TKIP. WPS does
not have to be enabled. A request that should be refused gets accepted,
and the station can then inject plaintext frames that the router forwards
to the wired LAN.

Second, the driver keeps stale state. A refused association request
leaves its security settings on the station record. A follow-up request
through the WPS path inherits those settings, so the record looks like a
password based client even though no password check ever happened. The
same path also skips copying the real MAC addresses and the master key
into the handshake state. The router then runs the 4-way handshake with
a master key of 32 zero bytes and all zero addresses.

Third, the router nonce is predictable. It comes from a generator keyed
with 32 zero bytes over a MAC address and the router tick counter, with
no secret input. An attacker who recovers the tick from one ordinary
handshake message can compute the likely nonce values and try them. In
the published run the handshake completed after a few dozen guesses, in
under a second, and the router handed out a DHCP lease. On WPA2 no
legitimate client is needed at all. On WPA3-only, the attack needs one
handshake message sent to a real client shortly before, and a client can
be forced to rejoin to produce one.

There is also a second, simpler bypass. Reusing the MAC address of a
WPA3 client that logged in earlier and has left gets accepted with no
SAE exchange at all, and the handshake then runs with a zero master key
and the real addresses, so nothing needs guessing.

## The rest of the list

The bypass is the worst of it, not the whole of it. The disclosure also
covers, all tested over the air on the same router:

- Plaintext data frames accepted before the handshake finishes. The WPA2
  case is CVE-2025-20674, and the fix in MediaTek's 7.6.7.3 source was in
  none of the 7.6.x firmware images the author examined.
- Passive recovery of WPA3 session keys. The SAE random values come from
  a 32-bit generator seeded from the tick counter. Searching its whole
  state space takes about 10 seconds and yields the master key from a
  captured login, without the password.
- A predictable group key, because the group master key and group nonce
  come out equal.
- Client disconnection that bypasses protected management frames, in two
  ways. One is related to CVE-2024-20137.
- A pre-authentication denial of service that reboots the router, with
  two triggers needing two or three frames. OWE does not have to be
  enabled for one of them.
- A protected management frame bypass for action frames, through a
  category byte the check and the dispatcher read differently.

On top of the tested bugs, the write-up lists 47 further issues found by
fuzzing the driver in emulation and reading the binary. Seventeen are
memory safety bugs. Some match CVEs MediaTek has published. The author
says the fixes are mostly absent from shipped firmware, and that in the
firmware images he examined, none fixes the bypass, the stale SAE reuse,
the key recovery, the reboot, or the action frame bypass.

The Wi-Fi 7 routers he checked use hostapd for login management, so they
should not be open to the highest severity bugs. He notes a trick to
expose the memory corruption surface on those, without claiming the same
result.

## Severity and exploitation status

There is no CVE for the main bypass in the sources I checked, and no CVSS
score. The related older issues carry CVE-2025-20674, CVE-2024-20137 and
CVE-2023-32831. I am not going to invent a score. By impact alone this
is as bad as home and small office networking flaws get: unauthenticated,
in range only, no password, full network join, working proof of concept
code published with the disclosure, and no patch.

Exploitation in the wild is unknown. The author published without
coordination partly on the reasoning that the bugs are not subtle and
that others may already have found them. That is his judgement, not
evidence of attacks. What is certain is that the barrier dropped on
December 12, because the write-up and code are public.

## What to do about it

The author's advice is blunt, and I think it is right. Install updates if
your vendor ships them, but do not wait for one. Some of these bugs were
fixed in MediaTek's own source and the fixes never reached vendor
firmware. Move to the open source mt76 driver, for example by installing
OpenWrt, or replace the router with one that runs hostapd based firmware.

Things that do not fix this, based on the disclosure: turning WPS off
(it was off in the test), choosing WPA3-only, requiring protected
management frames, and a stronger password, since the password is never
checked. Changing the
password still matters for the key recovery issue if a login was
captured, but it does nothing against the join itself.

Until a router is replaced or reflashed, treat its Wi-Fi as an untrusted
segment. Keep it off the same network as anything sensitive, and watch
the client and DHCP tables for stations you do not recognise. The author
notes the lease table showed his test hostname plainly, which is a
reminder that these joins are visible if anyone looks.

## Detection ideas

That last point is what I built the lab artifact around. A join through
this bypass leaves odd traces: an association accepted with a WPS element
while WPS is off, an association accepted with no RSN element, plaintext
frames before the handshake ends, a WPA3 handshake that completes with no
SAE exchange before it, a handshake logged against the all zero address,
and a burst of EAPOL attempts from one station while it guesses the
nonce. `detect_mt_wifi_bypass.py` in this folder checks a JSON Lines
access point log for those patterns. Real router logs will need a small
mapping step to that shape first, and many consumer routers log too
little to catch this at all. That gap is worth knowing about before you
need it.

## Sources

- Mohammed al-Ramadany, "MediaTek mt_wifi AP driver: WPA2/WPA3
  authentication bypass, SAE key recovery, pre-auth DoS, and more",
  oss-security, December 12, 2026.
  https://www.openwall.com/lists/oss-security/2026/12/12/5
- Mohammed al-Ramadany, "SAEnguine: Wifi Auth Bypass (and more) on
  Mediatek Routers", December 2026.
  https://subjective.work/blog/saenguine/en.html
- Hacker News discussion, December 12, 2026.
  https://news.ycombinator.com/item?id=50867581

What I could not verify: a full list of affected models, whether any
vendor has shipped a fix since December 12, and whether the bypass is
being used in the wild. No CVE or CVSS score exists for the main bypass
in the sources above.
