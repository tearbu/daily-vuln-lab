# 2026-12-27: wolfSSL mTLS bypasses, fixed without CVEs

Three flaws in wolfSSL let a client with no valid certificate pass client certificate authentication. One poisons the trust store so an attacker supplied CA stays trusted for later connections (4.2.0 to 5.9.4, fixed in 5.9.6). One makes the server's own chain certificates into trusted client CAs (3.11.0 to 5.9.2, fixed in 5.9.4). One lets a resumed TLS 1.3 handshake present another user's public certificate with no proof of the private key (5.2.0 to 5.9.2, fixed in 5.9.4). The researcher proposed CVSS 3.1 9.1 for each. None got a CVE, because wolfSSL does not issue CVEs for issues already fixed when reported. Two more certificate verification issues in the OpenSSL compatibility layer had no released fix when the disclosure went out on 2026-12-25, and 5.9.6 is named for both.

The full write up is in [analysis.md](analysis.md).

## The lab

`wolfssl_check.py` checks a fleet inventory against the three bypass ranges and the unreleased pair, on fictional sample data. A host in range with mTLS on is EXPOSED. A host in range with mTLS recorded off is CHECK, not a pass, because an inventory field is easy to get wrong and the reproduction only covers nginx. A 5.9.6 host with the OpenSSL compatibility layer enabled is CHECK too, since that version is still named for the two unreleased issues.

Run it with:

```
python3 wolfssl_check.py
```

It reads `fixtures/sample_fleet.json` by default and takes another fleet file as an argument. Python standard library only, no network calls.

## Real output from my run

```
wolfSSL client certificate bypass check (oss-security, 2026-12-25)

  mtls-gateway.example     wolfSSL 5.9.4    EXPOSED
      A client CA stays trusted: 4.2.0 to 5.9.4, fixed in 5.9.6
      mTLS client verification is on, upgrade to 5.9.6 or later
  partner-api.example      wolfSSL 5.9.2    EXPOSED
      A client CA stays trusted: 4.2.0 to 5.9.4, fixed in 5.9.6
      B server chain becomes trusted CA: 3.11.0 to 5.9.2, fixed in 5.9.4
      C resumed TLS 1.3 skips CertificateVerify: 5.2.0 to 5.9.2, fixed in 5.9.4
      mTLS client verification is on, upgrade to 5.9.6 or later
      OpenSSL compatibility layer is in use and this version is named for two certificate verification issues with no released fix at disclosure time (proposed CVSS 7.5 and 7.4), watch for the fix
  device-cloud.example     wolfSSL 5.7.2    EXPOSED
      A client CA stays trusted: 4.2.0 to 5.9.4, fixed in 5.9.6
      B server chain becomes trusted CA: 3.11.0 to 5.9.2, fixed in 5.9.4
      C resumed TLS 1.3 skips CertificateVerify: 5.2.0 to 5.9.2, fixed in 5.9.4
      mTLS client verification is on, upgrade to 5.9.6 or later
  upgraded.example         wolfSSL 5.9.6    PATCHED
      outside the three bypass ranges (5.9.6 or later, or older than 3.11.0)
  compat-app.example       wolfSSL 5.9.6    CHECK
      outside the three bypass ranges (5.9.6 or later, or older than 3.11.0)
      OpenSSL compatibility layer is in use and this version is named for two certificate verification issues with no released fix at disclosure time (proposed CVSS 7.5 and 7.4), watch for the fix
  plain-tls.example        wolfSSL 5.9.4    CHECK
      A client CA stays trusted: 4.2.0 to 5.9.4, fixed in 5.9.6
      version is in range but mTLS is recorded off, confirm no listener or API path verifies client certificates
  unknown.example          wolfSSL ?        CHECK
      wolfSSL version not recorded, confirm the deployed library

3 exposed host(s) out of 7.
Upgrade mTLS servers to wolfSSL 5.9.6 or later. There is no 5.9.5.
5.9.4 closes B and C but not A. A scanner keyed on CVE IDs will
not flag any of these three, because none was assigned.
```

The sample fleet covers the cases that matter: a 5.9.4 gateway that looks current and is not, a 5.9.2 partner API open to all three bypasses, an older 5.7.2 device listener, a clean 5.9.6 upgrade, a 5.9.6 host that still needs watching for the compatibility layer fix, and two hosts where the honest answer is check rather than guess.

## Limits

The checker trusts the inventory you feed it. It does not read a binary, inspect build flags, or connect to a host, so a stale version or a wrong mTLS field gives a stale verdict. It also cannot tell you whether your application hits the same code paths as nginx. The ranges and fixed versions come from one disclosure post, and the CVSS scores are the researcher's proposal. If wolfSSL assigns CVE IDs or ships the compatibility layer fix, this snapshot needs updating.
