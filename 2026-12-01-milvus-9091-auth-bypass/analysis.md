# Milvus management port: one unauthenticated request takes over the cluster

## What happened

On 29 November 2026, Remedio published a disclosure by Omri Dar showing that an unauthenticated attacker can take full control of a Milvus cluster through its management port, 9091. The Hacker News post ("AI infrastructure security: Taking over a vector database without credentials") appeared on 1 December 2026. Milvus split the chain into two advisories, both published on 24 November 2026 and both fixed in Milvus 2.6.25 and 3.0.3.

Milvus is a widely used open source vector database, a Linux Foundation project, and it sits behind the search in retrieval-augmented generation features. That means it stores embeddings and source text: internal documents, contracts, and customer records. The management port is the one a load balancer pings for health checks, so operators expose it routinely.

## The two advisories

**GHSA-v48h-wg8v-4qxq, Critical, CVSS 9.8.** Unauthenticated config write disables cluster authentication (CWE-306). Affected: Milvus 2.6.16 to 2.6.25, and 3.0.0 to 3.0.3. Fixed in 2.6.25 and 3.0.3.

**GHSA-wmff-wfqp-j3gr, High, CVSS 7.5.** Unauthenticated disclosure of redacted secrets through key spelling (CWE-200 and CWE-306). Same affected and fixed versions.

No CVE ID was listed for either advisory in the sources I checked. The Remedio write-up and the advisories use the GHSA IDs, and a lookup of the GitHub advisory page did not return a CVE. If a CVE is assigned later, it will appear on the advisory pages.

## How it works

Milvus listens on two ports that matter here. Port 19530 is the data plane, where clients create collections and run searches. Port 9091 began as the metrics and health port and grew a management REST API over time. Milvus keeps runtime configuration in etcd, a distributed key value store, so a value written there overrides the file on disk and survives restarts.

The root cause is a single authentication gate attached to one route group. After an earlier flaw (CVE-2026-26190, CVSS 9.8, fixed in 2.5.27 and 2.6.10) exposed the full REST API on 9091 without authentication, Milvus added a gate in exactly one place: the `/api/v1` route group. About thirty sibling routes registered by `management.Register()` never pass through that group. They include config get and alter, node stop, garbage collection control, and backup. No setting makes any of them ask for a password. The project even wrote the enforcement, a complete auth helper called `CheckPrivilege()`, and never wired it up. It has zero non-test callers.

The chain runs in three steps.

First, read the secrets. `config/get` checks a requested key against a deny list of words like password and secret, but before the lookup Milvus strips separators (dots, underscores, slashes) out of the key. The deny list sees the raw key and the lookup sees the stripped one, so an underscore placed inside a forbidden word defeats the filter while the value still resolves. Asking for `common.security.defaultRootPass_word` returns the root password. The same trick hands over the MinIO object store keys and the etcd credentials, so the attacker owns the stored data directly, with or without going through Milvus.

Second, turn authentication off. One of the unguarded routes is `/management/config/alter`, and it writes runtime configuration. The only thing it refuses to change is an immutable list, and that list has exactly two entries. The master switch, `common.security.authorizationEnabled`, is not one of them. Flipping it to false opens the data plane on the very next request, and an anonymous client with no credentials can list collections and read back the admin user list.

Third, make it stick. The change is written to etcd, so it persists. The attacker triggers a restart with another unauthenticated route, `/management/stop` (CVE-2026-69111, CVSS 3.1 7.5 High, CVSS 4.0 8.7 High), after which the component reads false from etcd and the change holds for good.

The same write primitive does more than toggle a switch. Pointed at the access log path it creates files as the service user. Pointed at the trace exporter it opens a persistent outbound channel to any host, leaking internal topology off the cluster.

On a default install authentication is off to begin with, so there is nothing to bypass. On a hardened install the management tree answers regardless. Either way, the only precondition is a single open port. This is not only an external attacker problem: a neighboring workload or any employee on a flat internal network has the same access.

## Severity and exploitation status

The headline advisory is CVSS 9.8 Critical. The secret disclosure is CVSS 7.5 High. There is no report of active exploitation in the sources I checked. The disclosure is a research write-up with a full public chain, reported to Milvus and Zilliz on 27 August 2026 and published with fixes on 24 November 2026, so the window between disclosure and patching is closed. The risk now is unpatched clusters, and the attack needs only network reachability to port 9091, no credentials and no user interaction.

Related: CVE-2026-26190 (the earlier 9091 exposure, CVSS 9.8, fixed in 2.5.27 and 2.6.10) and CVE-2026-69111 (unauthenticated denial of service through `/management/stop`, Milvus through 2.6.22 and 3.0.0). Both were confirmed in the NVD records I read on 1 December 2026. NVD lists CVE-2026-69111 as awaiting analysis.

## Detection ideas

The dangerous part of this flaw is that it hides from configuration review. An operator who audits by reading `milvus.yaml` sees a hardened cluster, because the file still says authentication is on. The running cluster reads false from etcd. The file is no longer the truth, so the check has to query the live cluster, not the file.

What to look for:

- Any request to `/management/*` on port 9091 from a source that is not a known operator or load balancer. The management tree should never answer an anonymous request, so an HTTP 200 on `config/get`, `config/alter`, or `stop` from an untrusted source is the finding itself.
- A `config/alter` call that touches `common.security.authorizationEnabled`, or any config write from an unusual source. Alert on the endpoint, not only on the value.
- A `config/get` call whose key contains an underscore inside a sensitive word, or any key that does not match the canonical spelling in `milvus.yaml`. That is the fingerprint of the normalization trick.
- A `stop` call with a role parameter, or a component restart that no change ticket explains.
- A mismatch between the `milvus.yaml` on disk and the live runtime config. Query the running config through an authenticated channel and compare it with the file. A difference in `authorizationEnabled` is the smoking gun.
- Outbound connections from Milvus components to unfamiliar hosts, or new files written by the service user in odd locations, which the trace exporter and access log writes can produce.

The checker in this folder, `check_milvus_9091.py`, runs these probes read only. It sends GET requests only, so it never changes config or stops anything, and it never prints a returned secret value, only whether one came back.

## Mitigation and patch guidance

- Upgrade to Milvus 2.6.25 or 3.0.3. That is the fix for both advisories. Versions 2.6.16 to 2.6.25 and 3.0.0 to 3.0.3 are affected. Older branches should check CVE-2026-26190 as well, fixed in 2.5.27 and 2.6.10.
- Until the upgrade lands, restrict port 9091 to trusted hosts only, at the firewall or security group level. The management port should never be reachable from the open internet or from a flat internal network.
- After upgrading, verify the live runtime config, not the file. Confirm through an authenticated channel that `common.security.authorizationEnabled` is true in etcd, and rotate the root password, the MinIO keys, and the etcd credentials. If the cluster was ever reachable on 9091, assume the secrets could have been read.
- Longer term, the structural lesson in the write-up is worth keeping: authentication belongs on the listener or the router, not bolted onto one route group, so that a route added tomorrow is closed by default rather than open by default. The same applies to the redaction check, which has to run on the same normalized key the lookup uses.

## Sources

- Remedio disclosure, Omri Dar, 29 Nov 2026: https://remedio.io/research/vulnerability-disclosures/remote-code-execution-in-milvus/
- Hacker News post, 1 Dec 2026: https://news.ycombinator.com/item?id=50712181
- NVD, CVE-2026-69111 (CVSS 3.1 7.5 High, awaiting analysis): https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-69111
- NVD, CVE-2026-26190 (CVSS 3.1 9.8 Critical): https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-26190
- GitHub advisories GHSA-v48h-wg8v-4qxq and GHSA-wmff-wfqp-j3gr (linked from the Remedio write-up)

## What I could not verify

- No CVE ID for GHSA-v48h-wg8v-4qxq or GHSA-wmff-wfqp-j3gr appeared in the sources I checked. The GitHub advisory page did not load in my check, so I am not claiming no CVE exists, only that none was listed where I looked.
- No report of active exploitation was found in the sources I checked. The write-up is a research disclosure, not an incident report.
- I did not test against a real Milvus cluster. The lab runs against a local mock that imitates the disclosed behavior with fictional data, so the checker output shows the detection logic working, not a real cluster being probed.
