# LibreOffice, 13 logic bugs with several routes to code execution

## What it is

On December 29, 2026, Codean Labs published a long write up of its 2026 LibreOffice research. The post landed on Hacker News on December 30. It covers 13 CVEs. None of them is a memory bug. They are logic bugs, places where a document can ask LibreOffice to do something the user never agreed to, and LibreOffice goes along with it while the document loads.

The pattern repeats. A spreadsheet links a cell range to an outside data source, and the link is fetched on load instead of waiting for the link update prompt. A pivot table names a database, and that database definition names a Java driver, an embedded database engine, or a folder of local text files. A presentation embeds media, and on Linux the media is handed to GStreamer to make a thumbnail. A Base document binds a macro to an event, and the macro security setting is never checked.

Put together, a crafted document could read local text files into the sheet, make requests to internal services, leak environment variables to a remote server, write files where the user can write, or run code. Codean built several of these into full chains. One makes a single self contained document that is at once a text document, a spreadsheet, a database document, and a Java archive. I am not reproducing those chains here. The point for a defender is simpler. Opening or converting an untrusted document on an old build was enough. No macro prompt had to be accepted, because most of these paths never asked.

## Who is affected

Anyone running a LibreOffice build before the fixed releases below, and most of all anyone converting other people's documents on a server. Codean keeps coming back to the headless case, a service that turns uploaded documents into PDF. In that setup the file read lands in the exported PDF, the request to an internal service comes from the converter, and code execution happens with whatever the converter process can reach. Desktop users opening attachments are in scope too. A few chains need extras on the machine, such as GStreamer plugin packs on Linux, and the write up says so where that applies.

The fixes shipped in three batches:

- Announced October 5, 2026, fixed in 26.2.5 and 26.8.0: CVE-2026-63266, CVE-2026-63267, CVE-2026-63268, CVE-2026-63269, CVE-2026-63270, CVE-2026-63277.
- Announced November 16, 2026, fixed in 26.2.7 and 26.8.2: CVE-2026-84443, CVE-2026-101353, CVE-2026-104007, CVE-2026-104692, CVE-2026-104933. CVE-2026-87932 was announced the same day and fixed in 26.2.7 and 26.8.1.
- Announced November 30, 2026, fixed in 26.8.2: CVE-2026-104815.

That last line matters. On the advisory page as written, the 26.2 branch has no fixed release listed for CVE-2026-104815. So 26.2.7 is close but not the whole set. The clean target is 26.8.2 or later. The advisory page also lists a 26.8.3 release with later fixes outside this set, so taking the newest release your distribution offers is the better move.

## Severity

The NVD records carry CVSS 4.0 scores as secondary assessments, with no NVD primary score yet, and the records were still marked Deferred when I checked on December 31. Four of the code execution flaws score 8.5 High: CVE-2026-63277, CVE-2026-104007, CVE-2026-104692, and CVE-2026-84443. The file write flaws score 6.8 Medium. The file read, request forgery, and leak flaws score 6.7 Medium.

Read those numbers with care. Each score rates one bug on its own. The write up is about chains, and a chain that ends in code execution does not care that its first step scored 6.7.

## Exploitation status

I found no report of exploitation in the wild in the sources I read. What changed this week is that the full technical write up is public, with proof of concept material linked from it. The fixes have been available since October and November. So the risk now sits with hosts that never updated, and with converters that were set up once and forgotten. That is a patching problem, not a zero day problem.

## How it works, at the level the sources support

Three doors do most of the work.

The first door is Calc data mappings. A cell range can be bound to an external CSV, HTML, XML, or SQL source. The CSV provider was fetched while the document loaded, so a document could pull a local file into the sheet or call a host of its choosing. The SQL provider, which the interface does not even show, could name a database document. That database document could then point at a folder of text files treated as a database, an embedded Firebird or HSQLDB database, or a JDBC driver loaded from a place the document chose. Each of those engines brought its own way to read files, write files, or run code.

The second door is pivot tables. A pivot table can take its data from a database the document names by address, and forcing the pivot to refresh during load or export runs the query. Codean found this route after the data mapping route was reported, which is why some flaws have two CVE ids, one per door.

The third door is everything else a document can name. URLs that expand environment variables or ini file values slipped past an earlier check in a few places, including XForms. Embedded media went to GStreamer, and playlist formats let a media file name further local files and remote URLs. Base document events ran macros without the macro check that other document types apply. Saving a DOCX with data bound content controls built a stylesheet out of unescaped document values, and a stylesheet extension could write a file during export.

Two tricks tie the chains together. An embedded object inside a text document loads without the link update prompt, so a spreadsheet attack can ride inside a text document or a presentation. And because OpenDocument files are zip archives, one file can be several document types at once. A scanner that only checks the file extension will miss that. The mimetype inside the archive is not proof either.

## Detection ideas

Start with versions. List every host that opens or converts documents, including containers and build workers, and record the LibreOffice version. Anything below 26.8.2 needs a decision, and a headless converter below that line needs it first.

For documents, look at the XML inside the archive rather than trusting the name. Markers worth a closer look include Calc data mappings, the hidden SQL provider, pivot tables fed by a named database, JDBC driver or classpath entries, embedded Firebird or HSQLDB connection strings, expansion URLs, XForms instances, embedded media, macros bound to document events, and DOCX content controls bound to custom XML. Some of these have honest uses. A marker is a reason to inspect, not a verdict. A document that refers to itself through a file descriptor path, or one carrying dozens of embedded objects, is much harder to explain away.

For converter hosts, check what the process can reach. Outbound requests from a converter to internal addresses, and local files showing up in exported PDFs, are the shapes these chains leave behind.

## Patch and mitigation

Update to LibreOffice 26.8.2 or later, and prefer the newest release available. Check the version that actually runs after the update, especially in containers, where an old image can keep serving long after the host package moves.

Until a host is updated, do not convert untrusted documents on it if it can reach secrets or internal services. Keep macro security at its strict setting, and remember that one flaw in this set ignored that setting for Base documents, so the setting alone is not cover. If you run a conversion service, treat the converter as a place where hostile input lands: no cloud credentials in reach, no route to internal services, and a filesystem it cannot write outside its scratch space.

## What I could not verify

I did not test any of these chains, and I did not download the proof of concept material. Exploitation in the wild is unreported in the sources I read, which is not the same as proof it never happened. The CVSS scores are secondary assessments from the NVD records. Whether the 26.2 branch later received a fix for CVE-2026-104815 is not something the advisory page I read shows, so the lab treats 26.2.7 as partial and says why.

## Sources

- Hacker News, December 30, 2026: https://news.ycombinator.com/item?id=51124639
- Codean Labs write up, published December 29, 2026: https://codean.io/2026/12/libreoffice-attack-paths/
- LibreOffice security advisories, checked December 31, 2026: https://www.libreoffice.org/about-us/security/advisories/
- NVD record for CVE-2026-63277, published October 5, 2026: https://nvd.nist.gov/vuln/detail/CVE-2026-63277
- NVD record for CVE-2026-84443, published November 16, 2026: https://nvd.nist.gov/vuln/detail/CVE-2026-84443
- NVD record for CVE-2026-104815, published November 30, 2026: https://nvd.nist.gov/vuln/detail/CVE-2026-104815
