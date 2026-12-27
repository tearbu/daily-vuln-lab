# wolfSSL client certificate bypasses fixed without CVEs

Date of this edition: 2026-12-27. The Hacker News story is item 51056615, posted 2026-12-26, pointing at an oss-security post by Abhinav Agarwal dated 2026-12-24 and published 2026-12-25. I found no CVE ID for any of the three bypasses, so there is no NVD record to enrich. That absence is the point of the story.

## What happened

wolfSSL is a TLS and cryptography library that vendors build into firmware, appliances and servers. Agarwal reported a set of issues to wolfSSL. Some already had public fixes by the time he reported them. wolfSSL told him it does not issue CVEs for issues that are already fixed on master, and it asked him to hold the details until the fixes reached a release. He published once they had.

Three of the issues break client certificate authentication, the mTLS setup where a server only accepts connections from clients holding a certificate from a named CA. He reproduced them with nginx 1.28.1 built against wolfSSL (--enable-nginx) with ssl_verify_client on. Each carries a CVSS 3.1 score of 9.1 (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N). Those scores are the ones he proposed to wolfSSL, not scores assigned by a CNA or by NVD, so I treat them as his assessment.

## The three bypasses

A. A CA certificate sent by a client stays trusted. Affected: 4.2.0 to 5.9.4. Fixed in 5.9.6 (PR 11110). nginx's verify callback always returns 1 and nginx checks the result after the handshake. When that callback returns 1 for a chain CA that failed verification, wolfSSL clears the error and adds that CA to the trust store, where it stays until the worker process is replaced. An attacker makes a CA certificate naming the real trusted CA as its issuer, connects once with that CA in the chain, then connects again with only a leaf certificate under it. No certificate or key from the real CA is needed. On 5.9.4 the first request got a 400 and the second got a 200 with $ssl_client_verify set to SUCCESS. On 5.9.6 both got a 400.

B. The server's own chain certificates become trusted CAs. Affected: 3.11.0 to 5.9.2. Fixed in 5.9.4 (PR 11305). nginx loads the intermediates in its ssl_certificate file through SSL_CTX_set0_chain(), and wolfSSL also adds them to the trust store. The server then accepts client certificates from the CA that issued the server's own certificate, even when ssl_client_certificate names a different CA. A certificate with only the serverAuth purpose is enough. On 5.9.2 that returned 200 with SUCCESS. On 5.9.4 it returned 400.

C. A resumed TLS 1.3 handshake accepts a client certificate with no CertificateVerify. Affected: 5.2.0 to 5.9.2. Fixed in 5.9.4 (PR 11458, where CVE-2026-93304 covers a different fix in the same pull request). The client connects without a certificate to get a session ticket, then resumes and sends another user's public certificate without proving it holds the private key. The server accepts the unsolicited Certificate message, and the check for the missing CertificateVerify is skipped in a PSK handshake. On 5.9.2 the resumed connection came back as the other user. On 5.9.4 the handshake failed.

## Two more issues with no released fix

The same post lists two certificate verification issues in the OpenSSL compatibility layer, details withheld at wolfSSL's request. Proposed CVSS 3.1 scores are 7.5 and 7.4. Both affect 5.9.2, 5.9.4, 5.9.6 and master. For one, an open pull request (12041) appears to fix it. For the other, wolfSSL said it was already fixed on master and Agarwal said he found no fix there as of 2026-12-24. Both tickets are closed. So upgrading to 5.9.6 closes A, B and C, and it does not close everything in the post. If your build enables the OpenSSL compatibility layer, you still have something to watch.

## The rest of the post

Two out-of-bounds writes in wolfCrypt were also fixed without CVEs. wc_RsaPrivateDecrypt() could write one byte past the output buffer when the decrypted message was longer than the buffer (affected 3.15.7 to 5.8.4, and to 5.9.4 for the outLen equals 0 case, fixed in 5.9.0 and 5.9.6, proposed CVSS 4.8). He found no affected path in wolfSSL's TLS or PKCS#7 code. wc_Tls13_HKDF_Expand_Label() copied a label into a fixed stack buffer with no length check (affected 5.0.0 to 5.5.1, fixed in 5.5.2). The application chooses that label, and he found no way for a TLS peer to control it.

The second half of the post is about FIPS 140-3 conformance in validated wolfCrypt modules, certificates 4718, 5041 and 5548. Two claims stand out. If an application calls wc_AesGcmSetIV() before wc_AesGcmSetKey(), the module generated IV is overwritten with zeros and encryption runs under the all zero IV, twice in his test with the same key. Reusing an IV under one key exposes the XOR of the plaintexts and allows tag forgery. wolfSSL's own TLS code sets the key first and is not affected. Fixed in 5.9.6. And in certificate 5041, wc_HmacFree() and wc_AesFree() returned without clearing the key, despite the security policy saying they zeroize. Fixed in 5.6.4 and 5.7.4. He does not have access to the validated packages, wolfSSL closed both tickets without answering the FIPS question, and he says he is not reporting to the CMVP. I am recording this as his claim with his test method, not as a confirmed finding about the validated modules. His advice to anyone running one is to test it and raise it as appropriate.

## Exploitation status

Nothing in the sources I read reports exploitation in the wild. There is also no KEV entry to check, because there is no CVE. The reproduction details in the post are specific enough to rebuild the test against your own nginx and wolfSSL build, which is what I would do before and after upgrading.

## Why this one matters

mTLS is usually the control people trust most. It gates partner APIs, device fleets and internal services, and it tends to sit in front of things with no second factor behind it. All three bypasses need no credentials and no valid certificate. B is the quietest: a public CA that issued your server certificate becomes a client CA, and public CAs issue server certificates to anyone who can prove domain control. A is the nastiest operationally, because one bad connection poisons the trust store for every later connection on that worker.

The missing CVEs matter as much as the bugs. A scanner keyed on CVE IDs flags none of this. An inventory that records "wolfSSL, no open CVEs" reads clean while running 5.9.4 with ssl_verify_client on. Version tracking is the only signal here, and 5.9.4 looks current until you read the post. There is no 5.9.5. The tags go from 5.9.4 to 5.9.6, which wolfSSL announced on 2026-12-23 with 19 CVE fixes of its own, none of them these three.

## What to do

1. Find every wolfSSL copy you run, including vendored ones in firmware and appliances. Record the version and whether the build enables the OpenSSL compatibility layer.
2. Upgrade mTLS servers to 5.9.6 or later. 5.9.4 closes B and C and leaves A open, so it is not a stopping point.
3. If you cannot upgrade yet, put another control in front of the mTLS listener, such as a VPN or an IP allowlist, and treat client certificate identity as unproven. Restarting workers clears the poisoned trust store from A, but the next attacker connection poisons it again, so a restart is not a fix.
4. After upgrading, test the negative case. Present a certificate from the wrong CA and confirm you get a rejection, then resume a session with someone else's public certificate and confirm the handshake fails. A green health check does not test either path.
5. Hunt in your logs for the shape of A and B: a failed client verification followed by a success from the same source, and successful verifications where the issuer is the CA that issued your server certificate rather than your client CA. Log $ssl_client_verify, $ssl_client_i_dn and $ssl_client_s_dn if you do not already.
6. If you run a FIPS validated wolfCrypt module, run the two tests he describes (IV comparison across two objects, key search after Free) and raise the result with your vendor.

## Sources

- oss-security post, Abhinav Agarwal, 2026-12-25: https://www.openwall.com/lists/oss-security/2026/12/25/3
- Hacker News item 51056615, 2026-12-26: https://news.ycombinator.com/item?id=51056615
- wolfSSL 5.9.6 announcement, 2026-12-23: https://www.wolfssl.com/wolfssl-5-9-6-now-available/
- Fix pull requests named in the post: https://github.com/wolfSSL/wolfssl/pull/11110, https://github.com/wolfSSL/wolfssl/pull/11305, https://github.com/wolfSSL/wolfssl/pull/11458, https://github.com/wolfSSL/wolfssl/pull/12041

What I could not verify: whether applications other than nginx hit the same paths (the post only claims the nginx reproduction), whether wolfSSL has since assigned CVE IDs or shipped a fix for the two compatibility layer issues, and the FIPS claims against the actual validated packages, which are not public.
