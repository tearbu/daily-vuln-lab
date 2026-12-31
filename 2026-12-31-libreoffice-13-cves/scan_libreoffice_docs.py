#!/usr/bin/env python3
"""Scan documents and a host inventory for the December 2026 LibreOffice set.

Defensive only. This reads document XML as text and looks for the feature
markers Codean Labs described on December 29, 2026. It never opens a document
with LibreOffice, never follows a link in a document, and never runs code
from one. Sample data in fixtures/ is fictional.

Usage:
    python3 scan_libreoffice_docs.py [inventory.json] [document ...]

With no arguments it uses the fictional fixtures next to this script.
Documents may be ODF or DOCX files (zip archives) or plain XML or text
files, for example content.xml extracted from a document.
"""

import json
import re
import sys
import zipfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent

# Marker, label, related CVE ids. A marker means "look closer", not proof
# of an attack. Some of these features have honest uses.
RULES = [
    (r"<calcext:data-mapping\b", "Calc external data mapping",
     "CVE-2026-63267, CVE-2026-63268, CVE-2026-63277, CVE-2026-63266"),
    (r"org\.libreoffice\.calc\.sql", "hidden SQL data provider",
     "CVE-2026-63268, CVE-2026-63277, CVE-2026-63266"),
    (r"<table:database-source-(sql|query)\b", "pivot table fed by a named database",
     "CVE-2026-104815, CVE-2026-104007, CVE-2026-104692"),
    (r"java-classpath|java-driver-class|jdbc:", "JDBC driver named by the document",
     "CVE-2026-63277, CVE-2026-104007, CVE-2026-104692"),
    (r"sdbc:(flat|embedded:firebird|embedded:hsqldb)", "embedded or flat file database engine",
     "CVE-2026-63268, CVE-2026-63266, CVE-2026-101353"),
    (r"vnd\.sun\.star\.expand:", "environment or ini expansion in a URL",
     "CVE-2026-63270"),
    (r"<xforms:instance\b", "XForms instance loaded from a URL",
     "CVE-2026-63270"),
    (r"draw:plugin[^>]*vnd\.sun\.star\.media|application/vnd\.sun\.star\.media",
     "embedded media handed to GStreamer on Linux",
     "CVE-2026-63269, CVE-2026-104933"),
    (r"event-listener[^>]*macro:", "macro bound to a document event",
     "CVE-2026-84443"),
    (r"w:dataBinding|w:sdt\b", "DOCX content control bound to custom XML",
     "CVE-2026-87932"),
    (r"/proc/self/fd/", "document referring to itself through a file descriptor",
     "polyglot trick used across the Codean chains"),
    (r"textdb\.allow_full_path|hsqldb\.lock_file", "HSQLDB properties set by the document",
     "CVE-2026-101353"),
]

EXTERNAL_LINK = re.compile(r"""(?:xlink:href|href|src)\s*=\s*["']((?:file|https?|ftp|sftp)://[^"']*)["']""", re.I)


def parse_version(text):
    if not text:
        return None
    parts = re.findall(r"\d+", str(text))
    if len(parts) < 2:
        return None
    return tuple(int(p) for p in parts[:3]) + (0,) * max(0, 3 - len(parts))


def version_verdict(host):
    """Return (verdict, reason) for one inventory entry."""
    if host.get("libreoffice") in (None, "", "none"):
        return "NOT INSTALLED", "no LibreOffice in the inventory for this host"
    version = parse_version(host.get("libreoffice"))
    if version is None:
        return "CHECK", "version string could not be read, so nothing can be cleared"
    role = host.get("role", "desktop")
    extra = ""
    if role == "headless-converter":
        extra = (" This host converts other people's documents, which is the "
                 "setup several of these chains were built for.")
    # The full set of 13 is fixed only from 26.8.2. The 26.2 branch got
    # most fixes in 26.2.7, but CVE-2026-104815 lists 26.8.2 only.
    if version >= (26, 8, 2):
        note = "26.8.2 or later carries fixes for all 13 CVEs in this set."
        if version < (26, 8, 3):
            note += " A 26.8.3 release also exists with later fixes outside this set."
        return "PATCHED", note
    if version >= (26, 8, 1):
        return "PARTIAL", ("26.8.1 fixes the DOCX export write, but the November 16 "
                            "batch and CVE-2026-104815 still need 26.8.2." + extra)
    if version >= (26, 8, 0):
        return "PARTIAL", ("26.8.0 fixes the October 5 batch only. The November "
                            "batches still apply." + extra)
    if version >= (26, 2, 7):
        return "PARTIAL", ("26.2.7 fixes most of the set, but CVE-2026-104815 lists "
                            "26.8.2 as its only fixed release, so this branch is not "
                            "fully covered on the advisory as written." + extra)
    if version >= (26, 2, 5):
        return "PARTIAL", ("26.2.5 fixes the October 5 batch only. The November "
                            "batches still apply." + extra)
    return "EXPOSED", ("before the first fixed releases in this set. A crafted "
                        "document can read local files, call out to a server, write "
                        "files, or run code, depending on the chain." + extra)


def document_text(path):
    """Return (text, member_count). Zip based formats are read as text only."""
    if zipfile.is_zipfile(path):
        chunks = []
        with zipfile.ZipFile(path) as archive:
            names = archive.namelist()
            for name in names:
                if name.lower().endswith((".xml", ".rels", ".properties", ".txt")):
                    try:
                        chunks.append(archive.read(name).decode("utf-8", "replace"))
                    except Exception:
                        pass
            return "\n".join(chunks), len(names)
    return Path(path).read_text(encoding="utf-8", errors="replace"), 1


def scan_document(path):
    text, members = document_text(path)
    findings = []
    for pattern, label, cves in RULES:
        hits = len(re.findall(pattern, text, re.I))
        if hits:
            findings.append((label, hits, cves))
    links = sorted(set(EXTERNAL_LINK.findall(text)))
    embedded = len(re.findall(r"draw:object\b", text, re.I))
    return findings, links, embedded, members


def main(argv):
    inventory_path = Path(argv[1]) if len(argv) > 1 else HERE / "fixtures" / "sample_fleet.json"
    docs = [Path(p) for p in argv[2:]]
    if not docs:
        docs = sorted((HERE / "fixtures").glob("sample_*.xml"))

    print("LibreOffice December 2026 set: 13 CVEs from the Codean Labs write up")
    print(f"Inventory: {inventory_path.name} (fictional sample data)")
    print()
    hosts = json.loads(inventory_path.read_text(encoding="utf-8"))
    counts = Counter()
    for host in hosts:
        verdict, reason = version_verdict(host)
        counts[verdict] += 1
        shown = host.get("libreoffice") or "unknown"
        print(f"  {verdict}: {host.get('host', 'unnamed')} "
              f"({host.get('role', 'desktop')}, LibreOffice {shown})")
        print(f"      {reason}")
    print()
    print("Summary: " + ", ".join(f"{k} {counts[k]}" for k in sorted(counts)))
    print()
    print("Document scan (markers only, nothing was opened or followed):")
    for doc in docs:
        findings, links, embedded, members = scan_document(doc)
        print(f"  {doc.name}: {len(findings)} marker type(s), "
              f"{embedded} embedded object(s), {members} part(s) read")
        for label, hits, cves in findings:
            print(f"      {label} x{hits}  [{cves}]")
        for link in links:
            print(f"      external link named in the document: {link}")
        if not findings and not links:
            print("      no markers from this set")
    print()
    print("Action: get every host that opens or converts documents to")
    print("LibreOffice 26.8.2 or later, and prefer the newest release your")
    print("distribution carries. Until then, do not convert untrusted")
    print("documents on a host that can reach secrets or internal services,")
    print("and keep macro security at its strict setting. A marker in a")
    print("document is a reason to inspect it, not proof it is hostile.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
