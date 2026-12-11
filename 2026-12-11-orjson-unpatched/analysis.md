# Unpatched critical flaws in orjson

Date: 2026-12-11. Hacker News story 50837317, posted 2026-12-10.

## What happened

I picked this one because of the reach. orjson is a fast JSON library for Python. Trail of Bits says about 3,000 packages depend on it directly, about 17,000 depend on it indirectly, and it gets downloaded around eight million times a day. On December 10, Trail of Bits and OpenAI published flaws they found independently. Both teams say they demonstrated code execution in their tests.

There is no patched upstream release. That is the part that makes this different from a normal patch Tuesday item. The timeline in the Trail of Bits post starts with a disclosure email on August 6, 2026. Two new orjson releases shipped after that, 3.12.0 and 3.13.0, and neither fixed the reported issues. Downgrading is not a workaround either, because older releases are affected too.

## The flaws I could verify

I checked NVD on the morning of December 11. Four records were there. None of them carried a CVSS score yet, so I am not putting a number on this. Trail of Bits calls the set critical and a severe risk.

1. CVE-2026-111182, orjson 2.0.10 through 3.13.0. The decoder caches object keys by a 64 bit hash and reuses a cached key on a hash match without comparing the strings. An attacker who can supply a colliding key can poison the cache, so a value lands on the wrong field in the same document or in a later request in the same process. The NVD record gives the sharp example: a field used for authorization can be overwritten or hidden, even when the app verified a signature over the raw bytes first, as with a JWT. Trail of Bits shows a payload where `admin` is false in the signed token and true after orjson parses it.
2. CVE-2026-111186, orjson 3.12.0 and 3.13.0. The compact serializer reserves space for a list, encoded strings eat into the space reserved for later numbers, and the numbers get written without a fresh capacity check in release builds. That is a heap buffer overflow through `orjson.dumps()`. NVD says it can crash the process, leak data from an earlier request into the returned JSON, or with a suitable heap layout lead to code execution.
3. CVE-2026-111189, orjson 3.5.0 through 3.13.0. `orjson.loads()` reads the address and length from a memoryview without checking whether the view was released. This one needs an app bug first, passing a released view. Then it reads through a dangling pointer and can crash or disclose another request's data.
4. CVE-2026-120506, orjson 3.10.6 through 3.13.0 on all platforms, plus certain 3.8.x wheels. Serializing deeply nested arrays can write closing brackets past the allocated buffer. The capacity checks in those versions are debug assertions, which release builds compile out.

A fifth ID, CVE-2026-120505, is named in the Trail of Bits timeline as a CERT assignment. NVD had no record for it when I checked, so I have not scored any version against it and I am not describing its mechanics here.

## Exploitation status

No evidence of exploitation in the wild in the sources I read. The NVD records for CVE-2026-111186 and CVE-2026-111189 say so in plain words. What exists is researcher proof: both teams demonstrated code execution in tests, and the key cache flaw has a worked JWT example in the post. I did not download or run any of that. My lab only reads files.

## What I would do in a real codebase

First, find it, including transitive copies. A direct pin is easy to grep. The quiet case is a dependency that pulls orjson in, which is why Trail of Bits suggests checking the reverse dependency tree with uv or pip.

Then move off it. The options they name are the standard library `json` module, `pydantic_core`, or their temporary fork `meteorjson`, which keeps the orjson 3.13 API and which they say they will maintain through May 31, 2027. If a dependency still imports orjson, they describe a compatibility shim in `meteorjson[orjson]` that redirects those imports, with the caveat that it can fail depending on import order.

The risk call depends on what your app feeds it. Parsing untrusted JSON, especially anything carrying authorization fields, is the exposed case for the key cache flaw. Serializing attacker influenced structures is the exposed case for the overflows. A batch job parsing its own trusted files is a different conversation, but it still should not stay on an unpatched library with no fix coming.

## My lab

I wrote `check_orjson.py`. It walks a project tree, finds orjson pins and imports in requirements, TOML, lock and Python files, and maps a pinned version to the four CVE ranges above. It never imports orjson. The sample projects under `samples/` are fictional: an API service on 3.13.0, a legacy worker on 3.9.15, and a clean service that already moved.

Real output from my run on 2026-12-11, exit code 2 because affected pins were found:

```text
samples/api-service/app.py: import orjson
  version not pinned here. Check the lockfile or the installed environment.
samples/api-service/app.py: return orjson.loads(raw)
  version not pinned here. Check the lockfile or the installed environment.
samples/api-service/requirements.txt: orjson==3.13.0
  CVE-2026-111182: key cache poisoning in loads(), can rewrite fields such as an admin flag
  CVE-2026-111189: released memoryview read in loads(), crash or cross request data leak
  CVE-2026-120506: nested array serializer heap overflow in dumps()
  CVE-2026-111186: mixed string and number list serializer heap overflow in dumps()
  action: no patched upstream release as of 2026-12-11. Move to stdlib json, pydantic_core, or meteorjson.
samples/legacy-worker/requirements.txt: orjson==3.9.15
  CVE-2026-111182: key cache poisoning in loads(), can rewrite fields such as an admin flag
  CVE-2026-111189: released memoryview read in loads(), crash or cross request data leak
  action: no patched upstream release as of 2026-12-11. Move to stdlib json, pydantic_core, or meteorjson.
```

Two honest limits. The checker reads text, so a version that only exists in a resolved environment will show as unpinned and needs a lockfile check. And a version outside the ranges I verified is not proof of safety, since the disclosure says older releases may be affected.

## Sources

- Trail of Bits, "Unpatched critical vulnerabilities in orjson", 2026-12-10: https://blog.trailofbits.com/2026/12/10/unpatched-critical-vulnerabilities-in-orjson/
- Hacker News discussion, story 50837317, 2026-12-10: https://news.ycombinator.com/item?id=50837317
- NVD, CVE-2026-111182: https://nvd.nist.gov/vuln/detail/CVE-2026-111182
- NVD, CVE-2026-111186: https://nvd.nist.gov/vuln/detail/CVE-2026-111186
- NVD, CVE-2026-111189: https://nvd.nist.gov/vuln/detail/CVE-2026-111189
- NVD, CVE-2026-120506: https://nvd.nist.gov/vuln/detail/CVE-2026-120506
