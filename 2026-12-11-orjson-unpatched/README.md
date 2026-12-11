# orjson unpatched flaws, 2026-12-11

I built a small checker for the orjson disclosure that Trail of Bits and OpenAI published on December 10, 2026. orjson parses and writes JSON for a lot of Python services, around eight million downloads a day by their count, and there is no patched upstream release. The flaws cover a key cache poisoning bug in `loads()` that can rewrite an authorization field, plus heap overflows in `dumps()`.

`check_orjson.py` scans a project tree for orjson pins and imports and maps pinned versions to CVE-2026-111182, CVE-2026-111186, CVE-2026-111189 and CVE-2026-120506. It only reads files. The samples are fictional.

Run it:

```bash
python3 check_orjson.py samples
```

Output from my run:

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

Exit code 2 means an affected pin was found. Full notes, sources and the migration options are in [analysis.md](analysis.md).
