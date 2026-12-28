# Halo2Shell: a public no-login exploit chain for HaloPSA

On December 27, 2026, researcher Sean Bales published Halo2Shell, a working exploit chain for HaloPSA, with proof of concept code on GitHub at about 20:35 UTC. HaloPSA is the ticketing and professional services automation platform that managed service providers and internal IT teams use for service desks, billing and client work. Huntress reviewed the published code and wrote it up the same night. The Hacker News covered the vendor response on December 28.

Halo, the vendor, called it a zero day in its incident notice at 21:39 UTC on December 27. It put web application firewall rules on its hosted platform, then took every hosted instance offline at 22:37 UTC as a precaution. By 00:03 UTC on December 28 it said it had patched the original flaw with a validated fix, and it kept hosted clients offline while it worked through additional findings from the same researcher. Some of those extra findings were confirmed valid at 00:43 UTC. The last update The Hacker News had before publishing, at 02:32 UTC, kept a beta with the fixes on track for 04:00 UTC, with a stable release to follow and no restoration time given.

## Severity, and what is not known

No CVE identifier had been assigned when Huntress published. I could not verify one since, so there is no NVD record to enrich from and no official CVSS score. Secondary reporting puts the researcher's own rating at 9.8, critical. That number is his, not the vendor's and not NVD's, and I am treating it that way.

The vendor had not published a list of affected versions either. Bales reported reaching SYSTEM in testing against HaloPSA 2.250.112. Field Effect, quoted by The Hacker News, said to treat all self-hosted deployments as potentially vulnerable until the affected versions are confirmed. Internet-facing servers are exposed directly. Internal or VPN-restricted ones need network access first, which lowers the risk but does not remove it.

## How the chain works

This is the shape Huntress describes from static analysis of the published code. They had not run the proof of concept in a lab when they published, and neither have I. I did not download or run the exploit.

1. An unauthenticated POST to /api/Tickets with HaloPSA's Slack import flags gets past the check that normally limits anonymous callers. Halo's firewall rules also cover /api/kbarticle/vote, which points to a second entry point.
2. A caller-supplied sqllookup runs attacker-controlled SQL as the IIS app pool's database login. That gives read and write access to the HaloPSA database.
3. With that access the exploit mints an administrator API key, registered as an API application named HALOPSA-OP- followed by a suffix. It can also reset an administrator password, but it does not have to.
4. With the admin key it stages files through HaloPSA's email storage, then injects a payload into an email template preview. HaloPSA renders that preview with its bundled wkhtmltoimage.exe, and the payload gets the renderer to launch cmd.exe and a staged PowerShell script.
5. It abuses the app pool's SeImpersonatePrivilege to reach SYSTEM, opens a reverse shell, and deletes its staged files.

The last step is not automatic on every server. The Hacker News notes it depends on database permissions, writable attachment storage, and specific Windows privileges and service behavior. That caveat matters less than it sounds. Even if the chain stops at step 3, the attacker holds the database and an admin API key. HaloPSA stores passwords, API keys and secrets for integrations such as Microsoft 365, remote monitoring tools and documentation systems. For a managed service provider, that is a path into every client it serves, plus a trusted ticketing address to phish from.

One more practical warning from the coverage: the public exploit is not a safe way to test your own exposure. Its default mode resets an administrator password and leaves a privileged API application in place.

## Exploitation status

No attacks had been confirmed when these reports went out. Huntress had not observed exploitation in its partners' environments, and Halo said its firewall logs showed no evidence of breach. Both checks have limits. They cover the vendor's hosted platform and one security firm's customers, not self-hosted servers at large. The early stages of the chain start no processes, so endpoint telemetry cannot rule them out. Only IIS logs and the HaloPSA API application list can speak to those stages, and every name in the exploit is easy to change.

That is the honest position: public working code, a vendor that shut its own platform down, and no confirmed exploitation yet in the places anyone has looked.

## Detection ideas

Huntress published indicators from static analysis of the code. None had been observed in the wild. The ones I built the lab around:

- User agent Halo2Shell/1.0 in IIS logs. That is the exploit's default, so a careful attacker changes it first.
- Anonymous POST requests to /api/Tickets, and POST to /api/kbarticle/vote carrying extra_actions or sqllookup in the body.
- POST to /api/EmailTemplate/preview shortly after an entry request from the same address. That request is what triggers code execution through the HTML to image converter.
- An API application named HALOPSA-OP- with the description "HALOPSA operator temporary API key", or any admin API application nobody on the team created.
- The process tree w3wp.exe to wkhtmltoimage.exe to cmd.exe to powershell.exe. A template renderer has no business launching a command interpreter.
- Staged PowerShell under Attachments\SentItems, a reverse shell helper, and outbound TCP to port 4444, the exploit's default.

A clean check is not proof. The password reset is optional, the names are changeable, and an attacker can stop after taking the database or the API key without starting a single process.

## Mitigation

If you self-host HaloPSA, the guidance from both Halo and Huntress is blunt: take it offline. Stop the site and its services, block it from the internet and the internal network, and include test and UAT servers. Keep it down until a fixed version is installed. No fixed build for self-hosted servers had been named in the vendor's public updates when The Hacker News published.

If you cannot take it offline yet, Halo's firewall rules are a stopgap. They block POST requests to /api/tickets and /api/kbarticle/vote that carry an _importtype of slack, extra_actions or sqllookup, plus bodies too large to inspect. Huntress is clear that pattern rules like these get tweaked around, so treat them as buying hours, not safety.

Before changing anything, snapshot the server and copy the IIS logs. The exploit deletes its own files. If you find signs of compromise, isolate the server, bring in incident response, and from a clean machine rotate every password, API key and secret stored in HaloPSA, including Microsoft 365 and remote monitoring integrations. Warn clients to treat unexpected email from the ticketing system with caution. An upgrade alone does not remove access gained before it: unauthorized API applications, compromised credentials and persistence can all survive one.

Hosted customers mostly wait. Watch the vendor status page for restoration and for confirmation that the fix reached your instance. Halo also planned to disable anonymous access and unauthenticated functions when instances came back, which could affect features some customers use.

If your IT provider runs HaloPSA, you cannot patch their server, but you can ask whether they use it, whether it is self-hosted, and what they did about this. Verify unusual password resets or payment changes that arrive through their ticketing email by phone, using a number you already have.

## Sources

- Huntress, "Public Halo2Shell Exploit Gives Unauthenticated Attackers SYSTEM Access on HaloPSA Servers", published 2026-12-28. https://www.huntress.com/blog/halo2shell-halopsa
- The Hacker News, "Halo Takes Its Entire Hosted PSA Platform Offline After a No-Login Exploit for HaloPSA Goes Public", December 2026. http://thehackernews.com/2026/12/halo-takes-its-entire-hosted-psa.html
- Hacker News discussion, item 51080385, posted 2026-12-28. https://news.ycombinator.com/item?id=51080385

What I could not verify: a CVE identifier, an official CVSS score, the full list of affected versions, and whether the beta or stable fix shipped after the 02:32 UTC update. The chain description rests on Huntress's static analysis, not on a lab run by them or by me.
