#!/usr/bin/env python3
"""I wrote this checker to find orjson in a project tree and map the pinned
version to the December 2026 disclosures. It only reads files. It never
imports orjson and it never runs payloads against it.
"""
import argparse, re, sys
from pathlib import Path

# Ranges come from the NVD records I read on 2026-12-11. CVE-2026-120505
# had no NVD record yet that morning, so I do not score versions against it.
RULES = [
    ("CVE-2026-111182", (2,0,10), (3,13,0), "key cache poisoning in loads(), can rewrite fields such as an admin flag"),
    ("CVE-2026-111189", (3,5,0), (3,13,0), "released memoryview read in loads(), crash or cross request data leak"),
    ("CVE-2026-120506", (3,10,6), (3,13,0), "nested array serializer heap overflow in dumps()"),
    ("CVE-2026-111186", (3,12,0), (3,13,0), "mixed string and number list serializer heap overflow in dumps()"),
]

def parse(v):
    parts = re.findall(r"\d+", v)
    return tuple(int(x) for x in (parts + ["0","0","0"])[:3])

def findings(version):
    v = parse(version)
    return [(c, why) for c, lo, hi, why in RULES if lo <= v <= hi]

def scan(base):
    hits = []
    for path in sorted(Path(base).rglob("*")):
        if not path.is_file() or path.suffix not in {".txt", ".toml", ".py", ".lock", ".cfg"}:
            continue
        text = path.read_text(errors="ignore")
        for line in text.splitlines():
            m = re.search(r"(?<![\w-])orjson\s*(?:==|~=|>=|<=|>|<)?\s*([0-9]+\.[0-9]+\.[0-9]+)?", line)
            if m and ("orjson" in line) and "meteorjson" not in line:
                hits.append((path, line.strip(), m.group(1)))
    return hits

def main():
    ap = argparse.ArgumentParser(description="Find orjson pins and imports, then map versions to the Dec 2026 CVEs.")
    ap.add_argument("path", nargs="?", default="samples")
    args = ap.parse_args()
    hits = scan(args.path)
    if not hits:
        print("No orjson found. Nothing to migrate on this evidence.")
        return 0
    worst = 0
    for path, line, version in hits:
        print(f"{path}: {line}")
        if not version:
            print("  version not pinned here. Check the lockfile or the installed environment.")
            worst = max(worst, 1)
            continue
        found = findings(version)
        if not found:
            print(f"  orjson {version}: outside the ranges I could verify. That is not a clean bill of health, older releases may still be affected.")
            continue
        worst = 2
        for cve, why in found:
            print(f"  {cve}: {why}")
        print("  action: no patched upstream release as of 2026-12-11. Move to stdlib json, pydantic_core, or meteorjson.")
    return worst

if __name__ == "__main__":
    sys.exit(main())
