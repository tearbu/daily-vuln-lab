# 2026-12-31: LibreOffice, 13 logic bugs and the converters that trust documents

Codean Labs published its 2026 LibreOffice research on December 29, and it reached Hacker News on December 30. Thirteen CVEs, all logic bugs. A crafted document could read local files into a spreadsheet, call internal services, leak environment variables, write files, or run code, mostly while the document loaded and with no prompt to accept. The fixes shipped in October and November. What is new is the full write up, so the exposure now sits with hosts that never updated. Headless converters that turn uploads into PDF are the setup several chains were built for.

The full write up is in [analysis.md](analysis.md).

## The lab

`scan_libreoffice_docs.py` does two checks. It reads an inventory of hosts and says which LibreOffice versions carry the full fix set, which are partial, and which are exposed. It also scans documents for the feature markers behind these chains, reading the XML inside ODF and DOCX archives as text. It never opens a document with LibreOffice and never follows a link in one.

The verdict I cared about most is PARTIAL. Version 26.2.7 fixes most of the set, but CVE-2026-104815 lists 26.8.2 as its only fixed release. A checker that called 26.2.7 done would be wrong on the advisory as written, so this one says partial and names the gap.

Run it with:

```
python3 scan_libreoffice_docs.py
```

It reads `fixtures/sample_fleet.json` and the sample XML files by default, and takes an inventory path plus document paths as arguments. Python standard library only, no network calls. The sample data is fictional, and the flagged sample holds marker strings with links to example.invalid, not a working payload.

## Real output from my run

```
LibreOffice December 2026 set: 13 CVEs from the Codean Labs write up
Inventory: sample_fleet.json (fictional sample data)

  EXPOSED: convert-01.example (headless-converter, LibreOffice 26.2.4)
      before the first fixed releases in this set. A crafted document can read local files, call out to a server, write files, or run code, depending on the chain. This host converts other people's documents, which is the setup several of these chains were built for.
  PATCHED: convert-02.example (headless-converter, LibreOffice 26.8.2)
      26.8.2 or later carries fixes for all 13 CVEs in this set. A 26.8.3 release also exists with later fixes outside this set.
  PARTIAL: laptop-01.example (desktop, LibreOffice 26.2.7)
      26.2.7 fixes most of the set, but CVE-2026-104815 lists 26.8.2 as its only fixed release, so this branch is not fully covered on the advisory as written.
  PARTIAL: laptop-02.example (desktop, LibreOffice 26.8.0)
      26.8.0 fixes the October 5 batch only. The November batches still apply.
  PATCHED: laptop-03.example (desktop, LibreOffice 26.8.3)
      26.8.2 or later carries fixes for all 13 CVEs in this set.
  CHECK: server-01.example (desktop, LibreOffice unknown)
      version string could not be read, so nothing can be cleared
  NOT INSTALLED: office-pc-01.example (desktop, LibreOffice none)
      no LibreOffice in the inventory for this host

Summary: CHECK 1, EXPOSED 1, NOT INSTALLED 1, PARTIAL 2, PATCHED 2

Document scan (markers only, nothing was opened or followed):
  sample_clean_invoice.xml: 0 marker type(s), 0 embedded object(s), 1 part(s) read
      no markers from this set
  sample_flagged_report.xml: 3 marker type(s), 1 embedded object(s), 1 part(s) read
      Calc external data mapping x2  [CVE-2026-63267, CVE-2026-63268, CVE-2026-63277, CVE-2026-63266]
      hidden SQL data provider x1  [CVE-2026-63268, CVE-2026-63277, CVE-2026-63266]
      pivot table fed by a named database x1  [CVE-2026-104815, CVE-2026-104007, CVE-2026-104692]
      external link named in the document: https://example.invalid/data.csv

Action: get every host that opens or converts documents to
LibreOffice 26.8.2 or later, and prefer the newest release your
distribution carries. Until then, do not convert untrusted
documents on a host that can reach secrets or internal services,
and keep macro security at its strict setting. A marker in a
document is a reason to inspect it, not proof it is hostile.
```

## Limits

The version check trusts the inventory. It does not ask a real host what it runs, and a container image can lag behind the package on the host, so someone still has to collect the version that actually converts documents. The document scan matches markers, and several markers have honest uses in real spreadsheets. It also only reads XML parts inside an archive, so a document built to hide its markers from a text scan could pass. Exploitation in the wild is unreported in the sources I read. The analysis says that plainly instead of dressing it up.
