# 2026-12-01: Milvus management port, one unauthenticated request takes over the cluster

A disclosure from Remedio (29 Nov 2026) shows that Milvus, the vector database behind a lot of retrieval-augmented generation features, lets an unauthenticated caller take over a whole cluster through its management port, 9091. One request to an unguarded config route flips authentication off for the entire cluster, and a spelling trick in the config reader hands over the root password and the object store keys. The headline advisory is GHSA-v48h-wg8v-4qxq, CVSS 9.8 Critical. The fix is Milvus 2.6.25 or 3.0.3. The full write-up is in `analysis.md`.

## What I built

`check_milvus_9091.py` is a read-only exposure checker for a Milvus host, using only the Python standard library. It sends GET requests only, so it never changes config or stops anything, and it never prints a returned secret value, only whether one came back. It checks five things: whether port 9091 is reachable, whether `config/get` answers without credentials, whether the key-spelling trick (`defaultRootPass_word`) returns a value, whether the `config/alter` and `stop` routes answer without credentials, and whether a supplied version falls in the affected ranges (2.6.16 to 2.6.25, or 3.0.0 to 3.0.3). It exits 2 when exposure is found, 0 when the endpoints demand authentication, and 1 when the port cannot be reached.

`mock_milvus.py` is a small mock of the Milvus management port so the checker can be run against both outcomes on this machine. In vulnerable mode it imitates the disclosed behavior with fictional data. In patched mode every management request returns 401. It holds no real data and changes no state.

## How to run it

```bash
python3 mock_milvus.py --mode vulnerable --port 19091 &
python3 check_milvus_9091.py --host 127.0.0.1 --port 19091 --version 2.6.20
kill %1
python3 mock_milvus.py --mode patched --port 19091 &
python3 check_milvus_9091.py --host 127.0.0.1 --port 19091 --version 2.6.25
kill %1
```

## Real output from running it here

Against the vulnerable mock, the checker finds all five findings and exits 2:

```
$ python3 check_milvus_9091.py --host 127.0.0.1 --port 19091 --version 2.6.20
Milvus management-port exposure check: 127.0.0.1:19091
============================================================

[1] TCP connect to port 19091: OK, something is listening.

[2] GET /management/config/get (harmless key), no credentials:
    HTTP 200
    The management API answered anonymously and returned a configuration value.

[3] GET /management/config/get with altered key spelling (common.security.defaultRootPass_word), no credentials:
    HTTP 200
    A value came back for the altered spelling. The deny list was bypassed. The value itself is not shown here.

[4] GET /management/config/alter, no credentials:
    HTTP 405
    The route answered without authentication. On an affected cluster a POST here rewrites runtime config, including the switch that turns authentication off (GHSA-v48h-wg8v-4qxq). This check only sent a GET, so nothing was changed.

[5] GET /management/stop, no credentials:
    HTTP 405
    The route answered without authentication. On an affected cluster this endpoint shuts components down (CVE-2026-69111). This check only sent a GET, so nothing was stopped.

[6] Version check for 2.6.20:
    Version 2.6.20 is in an affected range (2.6.16 to 2.6.25, or 3.0.0 to 3.0.3). Fixed in 2.6.25 and 3.0.3.

Findings:
  - config/get answers without authentication (management API open)
  - key-spelling bypass returns a value for a sensitive key (GHSA-wmff-wfqp-j3gr pattern)
  - config/alter route reachable without authentication
  - stop route reachable without authentication
  - version 2.6.20 is affected by GHSA-v48h-wg8v-4qxq and GHSA-wmff-wfqp-j3gr

Verdict: EXPOSED. The management port answers unauthenticated requests. Upgrade to Milvus 2.6.25 or 3.0.3, and until then restrict port 9091 to trusted hosts only. Do not rely on milvus.yaml to tell you the truth: runtime overrides live in etcd and override the file.
exit=2
```

Against the patched mock, every endpoint demands authentication and the checker exits 0:

```
$ python3 check_milvus_9091.py --host 127.0.0.1 --port 19091 --version 2.6.25
Milvus management-port exposure check: 127.0.0.1:19091
============================================================

[1] TCP connect to port 19091: OK, something is listening.

[2] GET /management/config/get (harmless key), no credentials:
    HTTP 401
    The endpoint demanded authentication. Good.

[3] GET /management/config/get with altered key spelling (common.security.defaultRootPass_word), no credentials:
    HTTP 401
    The endpoint demanded authentication. Good.

[4] GET /management/config/alter, no credentials:
    HTTP 401
    The endpoint demanded authentication. Good.

[5] GET /management/stop, no credentials:
    HTTP 401
    The endpoint demanded authentication. Good.

[6] Version check for 2.6.25:
    Version 2.6.25 is outside the affected ranges for the two new advisories. Check the older advisories too: CVE-2026-26190 affected releases before 2.5.27 and 2.6.10.

Findings:
  none

Verdict: NOT EXPOSED by these checks. The management endpoints demanded authentication or were unreachable. This does not prove the cluster is fully patched; confirm the version against the fixed releases too.
exit=0
```

The full captured output is in `sample-output-vulnerable.txt` and `sample-output-patched.txt`. A run against an unreachable port exits 1 with an INCONCLUSIVE verdict, since a firewalled port is not proof of safety.

The check I would run first on a real estate is the version check. The detection that matters most is the live one: query the running cluster through an authenticated channel and compare `authorizationEnabled` in etcd with what `milvus.yaml` says. If they disagree, the cluster was already flipped.
