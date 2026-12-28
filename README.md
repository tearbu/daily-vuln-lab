# Daily Vuln Lab

A daily, hands-on study project. Each morning I look through the newly disclosed vulnerabilities that have surfaced on Hacker News, pick the most significant one, and build a small, focused lab on it. That might be a detection rule, a checker script, or a configuration analysis. I publish it here with a written analysis.

Everything is built from public sources and uses fictional sample data only. I run each artifact locally before publishing it. No exploit code is included.

## How an edition is built

Each edition follows the same routine. I scan the vulnerabilities disclosed on Hacker News over the previous day or so and pick the most significant one: a named CVE where there is one, a serious severity rating, wide product reach, signs of exploitation or a credible technical write-up, and a defensive angle that can be turned into a small lab. The pick is then checked against the NVD record and the vendor advisory, so the analysis rests on primary sources rather than the Hacker News thread alone. The folder for the edition gets an `analysis.md` covering what the vulnerability is, who is affected, how it works at the level public sources support, detection ideas, and patch guidance, plus one working artifact, usually a checker script.

### Decisions

- **One vulnerability a day, in depth, instead of a list.** A single edition can be read, built, and verified in one sitting. Ten summaries would be headlines with no working artifact behind any of them.
- **Defensive artifacts only.** The labs are exposure checkers, version and configuration checks, and detection material. No exploit code is written or included, and nothing in an edition helps run an attack.
- **Fictional sample data only.** Every checker runs against an invented fleet, device, or log file, so any reader can reproduce the result and nothing real is exposed. The trade-off is that a verdict describes the sample data, not a production estate.
- **Python standard library for the checkers.** The scripts run anywhere Python 3 does, with nothing to install. Each one is run locally before the edition is published, and its real output is captured in the edition folder.

## Worth and limits

The worth is the habit made visible: a dated public record of working through current vulnerabilities as they surface, with a running artifact for each one instead of notes that stay private. Building the checker is the part that teaches. Summarising a CVE is easy. Deciding how an organisation would know whether it is exposed, and writing the check that answers that, forces the practical questions about versions, configurations, and logs.

The limits are plain. These are one-sitting studies built from public sources, not assessments of any real environment, and the fictional data means an EXPOSED or PATCHED result is a demonstration. The 2026-11-21 edition carries its own example: its local reachability probe was inconclusive on the machine where the lab was built, because that machine's DNS resolver answers for any hostname, so the probe appeared to resolve a service that was not there. The edition README flags it rather than reporting a clean result. Where a source could not be verified, the analysis says that too.

## Editions

- 2026-11-13 | CVE-2026-119618, critical RCE in Apache HTTP Server mod_http2 | [2026-11-13-cve-2026-119618](2026-11-13-cve-2026-119618/)
- 2026-11-14 | Android clipboard read toast bypass, Moderate severity, Won't Fix | [2026-11-14-android-clipboard-toast-bypass](2026-11-14-android-clipboard-toast-bypass/)
- 2026-11-15 | Coruna iOS exploit kit delivered through hacked ads on Dutch news sites | [2026-11-15-coruna-ios-malvertising](2026-11-15-coruna-ios-malvertising/)
- 2026-11-16 | NoisyTCP, Linux kernel TCP pre-auth remote corruption, CVE-2026-99288 | [2026-11-16-cve-2026-99288](2026-11-16-cve-2026-99288/)
- 2026-11-17 | CVE-2026-90436, critical unauthenticated RCE in Apache Axis 1.x, exploited against Confluence Data Center and N-able N-central | [2026-11-17-cve-2026-90436](2026-11-17-cve-2026-90436/)
- 2026-11-18 | Java4Shell, pre-auth RCE in the OpenJDK Base64 decoder, CVE-2026-114938 | [2026-11-18-cve-2026-114938](2026-11-18-cve-2026-114938/)
- 2026-11-19 | NGINX2Root, unauthenticated RCE in NGINX, CVE-2026-123633 and CVE-2026-123007 | [2026-11-19-nginx2root](2026-11-19-nginx2root/)
- 2026-11-20 | CVE-2026-123890, unauthenticated authentication bypass in VMware vCenter, exploited as a zero-day by ARMORY CASTLE | [2026-11-20-cve-2026-123890](2026-11-20-cve-2026-123890/)
- 2026-11-21 | CVE-2026-28400, Docker Model Runner argument injection leading to container escape and host code execution | [2026-11-21-cve-2026-28400](2026-11-21-cve-2026-28400/)
- 2026-11-22 | CVE-2026-125396, Upload2Shell, Ghostscript use-after-free and -dSAFER bypass leading to RCE through file uploads | [2026-11-22-cve-2026-125396](2026-11-22-cve-2026-125396/)
- 2026-11-23 | ruby2shell, heap buffer overflow in Ruby string case conversion leading to pre-auth RCE in default Rails and Sinatra apps, CVE-2026-132825 | [2026-11-23-cve-2026-132825](2026-11-23-cve-2026-132825/)
- 2026-11-24 | CVE-2026-124851, Zstandard information disclosure, crafted compressed data leaks a 64 KiB buffer through decompressed output, fixed in 1.6.0 | [2026-11-24-cve-2026-124851](2026-11-24-cve-2026-124851/)
- 2026-11-25 | CVE-2026-76466, unauthenticated root RCE in Cisco Expressway clusters, actively exploited and on the CISA KEV list | [2026-11-25-cve-2026-76466](2026-11-25-cve-2026-76466/)
- 2026-11-26 | CVE-2026-134401, critical sandbox escape in Google Chrome via improper input validation in Variations, fixed in 158.0.8127.88 | [2026-11-26-cve-2026-134401](2026-11-26-cve-2026-134401/)
- 2026-11-27 | CVE-2026-136706, critical SQL injection in DIGIT Core v2.9, unauthenticated, fixed in v2.9.3 | [2026-11-27-cve-2026-136706](2026-11-27-cve-2026-136706/)
- 2026-11-28 | Malicious GGUF models on Hugging Face, chat template poisoning and hidden executables, 2,428 downloads | [2026-11-28-gguf-malware-hugging-face](2026-11-28-gguf-malware-hugging-face/)
- 2026-11-29 | CVE-2026-99362, NFS2ROOT, pre-auth heap overflow in the Linux NFS server giving unauthenticated root, CVSS 9.8, fixed in 6.12.117, 6.18.61, 7.3.2 and 7.4-rc1 | [2026-11-29-cve-2026-99362](2026-11-29-cve-2026-99362/)
- 2026-11-30 | TrojanMaxxing, backdooring vision-language models by editing their weights directly, no CVE, attack success 93% to 100% on content moderation models | [2026-11-30-trojanmaxxing-vlm-backdoor](2026-11-30-trojanmaxxing-vlm-backdoor/)
- 2026-12-01 | Milvus management port unauthenticated takeover, GHSA-v48h-wg8v-4qxq, CVSS 9.8, fixed in 2.6.25 and 3.0.3 | [2026-12-01-milvus-9091-auth-bypass](2026-12-01-milvus-9091-auth-bypass/)
- 2026-12-02 | Chrome 158 patches 229 flaws, 21 critical, led by CVE-2026-141751, CVSS 9.8, fixed in 158.0.8127.107, with 10 of the critical bugs found by Anthropic with help from Claude | [2026-12-02-cve-2026-141751](2026-12-02-cve-2026-141751/)
- 2026-12-03 | Django security release 6.1.4, 6.0.11 and 5.2.20, seven fixes led by CVE-2026-132092, CVSS 9.3 SQL injection in range and in lookups, plus CVE-2026-124827, CVSS 8.7 RasterField file write | [2026-12-03-cve-2026-132092](2026-12-03-cve-2026-132092/)
- 2026-12-04 | PLC2Shell, pre-auth RCE in the CODESYS Control Runtime, CVE-2026-127148, CVSS 9.8, 11 CVEs across the runtime and Visualization, 10M plus controllers affected | [2026-12-04-plc2shell-cve-2026-127148](2026-12-04-plc2shell-cve-2026-127148/)
- 2026-12-05 | OpenEMR under active exploitation, eight CVEs led by CVE-2026-124469, CVSS 9.9 SQL injection in the Fee Sheet, 1,053 attacks on VulnCheck canaries, fixed in 8.3.0 and 8.5.0 | [2026-12-05-openemr-cve-2026-124469](2026-12-05-openemr-cve-2026-124469/)
- 2026-12-06 | WP Rocket CVE-2026-125812, path traversal to RCE exploited in the wild, CVSS 9.8, fixed in 3.24.2 | [2026-12-06-cve-2026-125812](2026-12-06-cve-2026-125812/)
- 2026-12-07 | CVE-2026-125690, critical RCE chain in TeamViewer clients, CVSS 10.0, no exploitation seen yet, fixed in 15.84.7 | [2026-12-07-cve-2026-125690](2026-12-07-cve-2026-125690/)
- 2026-12-08 | CVE-2026-145693, cross-site scripting in Exchange Server Outlook on the web, CVSS 9.3, actively exploited and on the CISA KEV list, mitigation only, no patch yet | [2026-12-08-cve-2026-145693](2026-12-08-cve-2026-145693/)
- 2026-12-09 | CVE-2026-142748, NemesIIS, pre-auth RCE in ASP.NET on IIS, CVSS 9.8, actively exploited | [2026-12-09-cve-2026-142748](2026-12-09-cve-2026-142748/)
- 2026-12-10 | CVE-2026-131530, Cisco Secure Email Gateway code injection through a crafted email, root command execution, Cisco rates it Critical despite a CVSS 6.5 base score, actively exploited, fixed in Anti-Spam engine 3.13.3-118 | [2026-12-10-cve-2026-131530](2026-12-10-cve-2026-131530/)
- 2026-12-11 | Unpatched critical flaws in orjson, no fixed upstream release, key cache poisoning can rewrite an admin field, CVE-2026-111182 and three more | [2026-12-11-orjson-unpatched](2026-12-11-orjson-unpatched/)
- 2026-12-12 | CVE-2026-105519, second exploited IIS flaw this week, path equivalence bypass to RCE, CVSS 8.1, CISA KEV due December 13, the NemesIIS patch does not fix it, out-of-band Windows updates do | [2026-12-12-cve-2026-105519](2026-12-12-cve-2026-105519/)
- 2026-12-13 | MediaTek mt_wifi authentication bypass, anyone in range joins a WPA2 or WPA3 network without the password, full disclosure with public proof of concept, no CVE and no patch | [2026-12-13-mediatek-mt-wifi-auth-bypass](2026-12-13-mediatek-mt-wifi-auth-bypass/)
- 2026-12-14 | CVE-2026-146431, Dropbear SSH timing leak lets a network attacker extract ECDSA private keys, about 1,300 to 2,000 signatures on 32 bit P-256, CVSS 8.7, fixed in 2026.95 but system libtomcrypt builds need that library patched too | [2026-12-14-cve-2026-146431](2026-12-14-cve-2026-146431/)
- 2026-12-15 | CVE-2026-140097, exposed Vite dev servers taken over, second implant family steals Claude Code, Codex and Antigravity logins, CVSS 9.8, CISA KEV due December 14, fixed in 6.4.6, 7.3.8, 8.1.7, 8.2.5 and 8.3.7 | [2026-12-15-cve-2026-140097](2026-12-15-cve-2026-140097/)
- 2026-12-16 | CVE-2026-123903, VMware vCenter vmdir authentication bypass, CVSS 9.8, actively exploited, CISA KEV due December 18, attacker stole the STS SAML signing key, fixed in 8.0 U3m, 9.0.2.0300 and 9.1.2 | [2026-12-16-cve-2026-123903](2026-12-16-cve-2026-123903/)
- 2026-12-17 | CVE-2026-131524, Cisco ASA and FTD VPN web server RCE, CVSS 10.0, exploited since November 2026, CISA KEV due December 19, fix shipped quietly in September hardening releases and August hot fix builds stay vulnerable | [2026-12-17-cve-2026-131524](2026-12-17-cve-2026-131524/)
- 2026-12-18 | CVE-2026-127227, Keycloak brokered login account takeover, any valid account at a linked provider can log in as any local user including realm admins, no password or MFA, CVSS 9.6, fixed in 26.8.3, no workaround | [2026-12-18-cve-2026-127227](2026-12-18-cve-2026-127227/)
- 2026-12-19 | LXD restricted project escape, nine critical flaws at CVSS 9.9 led by CVE-2026-153054, restricted users could read and write host files and take host root, fixed in 6.10.4 on the 6/candidate channel with LTS backports still to come | [2026-12-19-lxd-cve-2026-153054](2026-12-19-lxd-cve-2026-153054/)
- 2026-12-20 | Lavazza country websites served an iPhone exploit kit, 30 domains counted carrying the loader on December 19, iPhones and iPads below iOS 26 targeted in Safari, line removed overnight but five other sites still carried it on December 20, no CVE named | [2026-12-20-lavazza-iphone-exploit-kit](2026-12-20-lavazza-iphone-exploit-kit/)
- 2026-12-21 | CVE-2026-155970, MitraStar GPT-2741GNAC diagnostics command injection, Movistar and O2 HGU router, CVSS 3.1 9.9 by VulDB but researcher says local network and logged in session required, public proof of concept, no patch and vendor did not respond | [2026-12-21-cve-2026-155970](2026-12-21-cve-2026-155970/)
- 2026-12-22 | CVE-2026-145459, Apple MobileBackup crafted SQLite database code execution, possibly exploited in a sophisticated attack on targeted individuals before iOS 27.3, CVSS 3.1 7.0 secondary, fixed in iOS 27.3.1 and iPadOS 27.3.1 | [2026-12-22-cve-2026-145459](2026-12-22-cve-2026-145459/)
- 2026-12-23 | CVE-2026-138442, ServiceNow AI Platform sandbox escape, unauthenticated code execution, CVSS 4.0 9.3 and CVSS 3.1 10.0, limited exploitation before remediation, CISA KEV due December 25, hosted instances updated and self hosted customers told to patch | [2026-12-23-cve-2026-138442](2026-12-23-cve-2026-138442/)
- 2026-12-24 | CVE-2026-159194, Forgejo Actions flaw let any logged in user run a workflow with the target repository secrets, CVSS 9.9, exploited against Forgejo's own Codeberg organization on December 22, fixed in 15.0.15 and 17.0.5 | [2026-12-24-cve-2026-159194](2026-12-24-cve-2026-159194/)
- 2026-12-25 | CVE-2026-159651, deliberate backdoor in anacron sat in Debian packaging for a year, versions 2.3-46 to 2.3-53 including Ubuntu 26.10, one hash gated 4 KB payload runs as root, CVSS 7.0, fixed in 2.3-53.1, stable and LTS not affected | [2026-12-25-cve-2026-159651](2026-12-25-cve-2026-159651/)
- 2026-12-26 | GHSA-ppcf-545x-q33p, Adminer pre-auth RCE through a NUL byte in the database name, CVSS 9.8, anyone who can open the login page runs code, fixed in 6.3.4 but the official Docker image still shipped 6.3.2 on December 26, no CVE assigned yet | [2026-12-26-ghsa-ppcf-545x-q33p](2026-12-26-ghsa-ppcf-545x-q33p/)
- 2026-12-27 | wolfSSL client certificate authentication bypasses fixed without CVEs, three mTLS bypasses at proposed CVSS 9.1, worst one poisons the trust store, fixed in 5.9.6 and 5.9.4, two compatibility layer issues still unreleased | [2026-12-27-wolfssl-mtls-bypass](2026-12-27-wolfssl-mtls-bypass/)
- 2026-12-28 | Halo2Shell, public no-login exploit chain for HaloPSA reaching SYSTEM, vendor took all hosted instances offline, no CVE assigned yet, no exploitation confirmed | [2026-12-28-halo2shell-halopsa](2026-12-28-halo2shell-halopsa/)
