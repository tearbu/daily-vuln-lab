# 2026-12-28: Halo2Shell, a public no-login exploit chain for HaloPSA

Halo2Shell is a working exploit chain for HaloPSA, the ticketing platform managed service providers run their service desks on. Researcher Sean Bales published it with proof of concept code on December 27, 2026. It starts with an anonymous request to the ticket creation endpoint, runs attacker SQL, mints an administrator API key, and ends with code execution as SYSTEM through the bundled HTML to image renderer. Halo took every hosted instance offline that night. No CVE had been assigned when Huntress published its analysis, and no exploitation had been confirmed in the places anyone had checked.

The full write up is in [analysis.md](analysis.md).

## The lab

`scan_halo2shell.py` checks an exported set of IIS requests, API applications and process events against the indicators Huntress published. It works on fictional sample data and never connects to a server.

One odd request is only a lead. The scanner says CHAIN SEEN when an anonymous entry request and a template preview POST come from the same address within an hour, or when wkhtmltoimage.exe launches a command interpreter. An admin previewing a template after creating a ticket while logged in does not trip it, which the sample data covers.

Run it with:

```
python3 scan_halo2shell.py
```

It reads `fixtures/sample_events.json` by default and takes another export file as an argument. Python standard library only, no network calls.

## Real output from my run

```
Halo2Shell indicator scan (Huntress, 2026-12-28)
Export: halo-psa-01.example (fictional sample data)

  REVIEW: 2026-12-27T20:41:03Z 203.0.113.44 used the default exploit user agent Halo2Shell/1.0
  REVIEW: 2026-12-27T20:41:03Z 203.0.113.44 anonymous POST /api/Tickets
  REVIEW: 2026-12-27T20:41:19Z 203.0.113.44 used the default exploit user agent Halo2Shell/1.0
  CHAIN SEEN: 203.0.113.44 hit an entry endpoint at 2026-12-27T20:41:03Z and POST /api/EmailTemplate/preview at 2026-12-27T20:41:19Z
  REVIEW: API application HALOPSA-OP-7f3a matches the name the public exploit creates
  CHAIN SEEN: 2026-12-27T20:41:21Z wkhtmltoimage.exe launched cmd.exe as IIS APPPOOL\HaloPSA

Verdict: treat this server as compromised until incident
response says otherwise. Isolate it, preserve the logs,
and rotate every secret HaloPSA stores.
```

I also ran it against an empty export. It reported no indicator found, with the warning that a clean result is not proof of safety.

## Limits

The scanner only sees what you export into its JSON shape. It does not parse raw IIS log files, read request bodies, or check the database, so the sqllookup stage is invisible to it unless your export carries it some other way. The indicators come from static analysis of the published code, and every name in that code can change. A renamed user agent and a renamed API application leave the correlation and the process tree as the signals that still hold. If Halo assigns a CVE or names the affected and fixed versions, this snapshot needs updating.
