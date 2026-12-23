# Scan reports

A scan report is a PDF for **one environment** that you can hand to a customer or an auditor: who scanned what, with
which tool and version, when, and what was found. It works for every scanner the dashboard imports; the scan details are recorded for Fortify, Trivy, Semgrep, ZAP,
Dependency-Check, CycloneDX, Snyk and SARIF imports. A Fortify environment additionally gets the
Fortify folder (Critical / High / Medium / Low) and the categories the scan policy excludes.

## Who can generate and download

| Role | Form, request, history, page, download |
|---|---|
| `admin`, `sec_admin` | every project |
| Owner of the project (an `owner` grant on the project or on its portfolio) | that project's reports only |
| Maintainer, developer, viewer, anyone else | nothing: every endpoint answers with the usual redirect |

A **product report** (`kind='portfolio'` in the code, RPT-08; the pages, the e-mail and the PDF all say "product", since 2026-10-09) has its own rule,
below. The history (`Reports › Scan reports`) shows an owner only the reports of the projects they own. Someone who owns no
project sees an empty list, never everything.

## Requesting a report

1. Open the project page. In the **Environments** card choose **Generate report** (or **Report** on an import row,
   which preselects that run).
2. Choose the scanner, the scan run (latest run of each scanner, the environment's current state, or one single
   run), the states to include (open, fixed, risk accepted, false positive, out of scope), the minimum severity, whether
   to add the finding-details section, the command-line appendix and the compliance mapping appendix (see below), the language (English or Turkish, default
   yours), a classification label (default "Confidential" / "Gizli"), who it is prepared for, and an optional title.
3. Submit. The request only **queues** the report and answers at once; the PDF is made in the background, normally within
   a few minutes. The report's page shows *Queued*, *Being generated*, *Ready* or *Failed* and refreshes itself.

When it is ready or has failed, you get one e-mail (in your language) with a **link to the report's page**. The e-mail
never carries the PDF and says nothing about the findings; you sign in, and open or download the file from the page.
A report is stored as generated and can be downloaded again until its file reaches the retention period, if an
administrator set one (see "Retention"; 90 days by default, the latest 3 files of each report always kept). Deleting the environment or the project deletes its reports.

## Scheduled reports (RPT-04)

A schedule asks for one environment's report (all scanners, or one scanner stream) **every week** on a weekday or
**every month** on a day from 1 to 28 (29 to 31 are refused, so every month has the day). The report options are the
request form's, except that a schedule reports the **latest run of each scanner** or the **current state** of the
environment, never one chosen run: a run is a point in time, a schedule is not. An environment has at most one weekly
and one monthly schedule per scanner stream; a second one is refused on the form.

**Who sets one up.** The same people who may generate the report (K1): `admin`, `sec_admin` and the project's owners.
They open **Schedule** next to **Generate report** in the project page's Environments card, or `Reports › Report
schedules`, which lists the schedules of the projects they own (admin and sec_admin: all; anyone else: none) and turns
one off, back on, or deletes it. Deleting a schedule keeps its reports; they still say they were scheduled. Every
change is in the audit log (`scan_report_schedule_created`, `_updated`, `_enabled`, `_disabled`, `_deleted`), with
the person as actor.

**When.** The time of day is not the schedule's. The daily job `scan_report_schedule_job` runs at the time
`services/schedule.py` gives it (Turkey time, read with `clock()`; the schedule pages print it from there, so they
cannot drift from the scheduler) and queues every schedule whose day has come. The report is then made by the same
queue as a requested one.

**Run now.** Each row of `Reports › Report schedules` has **Run now**: it queues a report of that schedule at once,
built exactly as the daily job builds it. The person who pressed it is the report's requester, the report is still the
schedule's (its e-mail goes to the schedule's recipients), and the schedule's next run does not move. The request
form's limits apply to it too (3 waiting reports per person, 3 requests per minute, counted together with the form). A
schedule the daily job would skip (its environment deleted, moved to another project or not active, or its scanner
deleted) is refused with the same reason.

**Recipients (K1).** The e-mail carries a link to the report's page, so it goes only to the people who may open the
report: the project's **owners** (a project or portfolio grant, directly or through a team) and the **person who set
the schedule up**. Developers, maintainers and viewers do not get it, and neither does an administrator without an
owner grant who did not set it up. Someone whose notification preference for the project (or, without one, their
global preference) is *disabled*, or *custom* with reports unticked, is left out. The list is read again for every
report; the schedule form shows who is on it now and who is left out, and why.

**Turning the e-mails off (RPT-04-F1).** Each person decides for themselves, on `Profile › Report e-mails`: the
switch *E-mail me scheduled scan reports* is their global preference. Off writes their global row as *custom* with
reports unticked, keeping their scan and stale-digest choices as they were; on only ticks reports again. Someone who
turned **all** notifications off (level *disabled*) sees the switch off and locked, with a sentence saying so: it never
turns the other e-mails back on. Projects where the person has a preference of their own, and that they have a grant on now (an administrator: all), are listed under the switch
(that row wins for the project; this page does not change it). Nobody can change another
person's preference. Every change is in the audit log as `notification_pref_changed`, with the person as actor.

**Language.** The PDF's language is the schedule's choice (default: the language of the person who set it up); one
PDF per run. Each recipient's e-mail is in their own language.

**No change.** When the data of a scheduled report is exactly the data of the schedule's last ready report (the same
data snapshot hash), no new PDF is made: the report row is marked *Unchanged* and the recipients get a short note that
the last report still holds, with its link. A changed finding, a new scan run or a changed KEV/EPSS value makes a new
PDF. While a signing key is installed, a last ready report that is not sealed (made before the key was installed) does
not count: the run makes and seals a new PDF, so recipients are not sent to an unsealed file. A sealed one stays the
report that holds, even after its key has expired. The page of an *Unchanged* report says so and links the report that
still holds; it has no download of its own. A scheduled report's page lists the addresses its e-mail went to. A report that fails is reported only to the
person who set the schedule up (K4).

## Project and product reports (RPT-08)

One PDF for **every environment of a project** (*Project report*, next to *Generate report* in the project's
Environments card) or **every environment of every project of a product** (*Product report*, on the product's page).
It is a summary for a manager or a customer, not a finding list: the riskiest environments first (the ranking rule is
printed in it), a row for every environment, including the ones with **no scan run**, the OWASP Top 10 2025 over all
of them, and at most 50 highlighted findings (KEV first, at most 10 per environment). The full list of an
environment's findings is its own report.

The form asks for the environment type (all, CI/CD or pentest), the latest run of each scanner or the current state,
the finding states, the minimum severity (default Medium), whether to add the details of the highlighted findings
(default off), the language, a classification label, who it is prepared for and a title. The environments the report
covers are **frozen when it is requested**; one added later is in the next revision (*Generate again* on the report's
page). The report's page lists the covered projects and environments as requested.

| Who | Project report | Product report |
|---|---|---|
| `admin`, `sec_admin` | yes | yes |
| `owner` grant on the product (direct or through a team) | yes (it reaches every project) | yes |
| `owner` of every project of the product, without a product grant | yes | yes |
| `owner` of only some projects of the product | only for those projects | **no**: the report names every project |
| maintainer, developer, viewer, anyone else | no | no |

The rule lives in one place, `services/scan_report_access.py`: the form, the request, the report's page, status,
download and preview, the history and the verify page ask it. For a stored product report, "every project" means the
projects its request froze. A role (`po` included) gives nothing by itself; the grants decide.

The request queues a report like any other (same pending limit and rate limit, audited as the person), and the
ready/failed e-mail says which kind it is and how many projects and environments it covers, never what was found.
Limits: at most 40 environments and 20,000 findings read in all; a larger scope is refused at once ("narrow the
environment type or ask for a project report", "raise the minimum severity").

## Formats (RPT-02)

The request form's **Format** picks the file a report is made as. The format is a property of the report row
(`n_scan_report.format`: `pdf`, `docx`, `csv`), not of the data: the same queue, the same report number series, the same
access rules and the same e-mail (a link, never the file) apply to every format.

| Format | What it holds | Opens in the browser |
|---|---|---|
| PDF | The document: cover, document control, summary, scope and method, OWASP section, tables, details, appendices | yes |
| Word (DOCX) | The same document as the PDF, editable: the same sections in the same order, with the same texts and tables | no: it is downloaded |
| CSV (finding list) | The findings only, as a table | no: it is downloaded |

**Word (DOCX).** Every kind of report (environment, comparison, project or product) can be requested as a Word file. It is
drawn from the same data and the same view as the PDF, in the report's language, so the sections, labels, dates and numbers
are the PDF's; the layout is Word's, not a copy of the PDF's pages (pagination, fonts and the shading of the severity bars
differ). Titles are `Heading 1` and `Heading 2`, so the navigation pane works and a table of contents with page numbers is
one click away (**References › Table of Contents**); the contents page of the file is a plain list without page numbers,
because Word fills a table-of-contents field only after the reader updates it. Page numbers are fields in the footer.
The fonts are Calibri and Consolas; a computer without them uses Word's substitutes. The file names the instance as its
author and nobody as the last editor. It lists up to 2,500 findings and prints details for the 300 most severe, like the
PDF; a larger scope is refused with the CSV file as the way to the whole list. **Integrity:** the SHA-256 stored is the
Word file's. A Word file is an *editable copy*: opening it in Word and saving it changes the file, and the verification
page then no longer recognises it (the document says so in its document control). Scheduled reports stay PDF.

The CSV file, by kind of report:

- **Environment report:** one line per finding: the report number, product, project, environment, scanner, the
  finding's id and the scanner's own id, severity, Fortify priority, title, category, CWE, CVE, known exploited (KEV),
  EPSS, state, location, line, component and version, OWASP Top 10 2025 and OWASP API Top 10 2023 categories, first seen,
  closed on, the end date and approver of a risk acceptance, a false positive's justification, priority and risk level.
  With the compliance appendix on, the PCI DSS and ISO 27001 columns; with the finding details section on, the
  description, recommendation and references of **every** row (the PDF prints them for the first 300 only).
- **Comparison:** the same columns plus the group (new, fixed, changed, ongoing, not seen and still open, or removed
  from the records since the baseline) and the state at the baseline.
- **Project or product report:** one line per environment: scanners, last scan, open and total findings per severity,
  risk level and the categories with most open findings. The ranked "riskiest findings" tables of the PDF are not in it.

The dialect is fixed: comma separated, UTF-8 **with a byte-order mark**, CRLF line ends, RFC 4180 quoting (a cell with a
comma, a quote or a line break is in double quotes), dates as `2026-10-09`, numbers with a decimal point, an empty cell
for an empty value. Headers and the words for severity, state and group are in the report's language; the stored values
are not translated. The first line is the header: there is no title block, because one would break the table in a
spreadsheet. The report number is in every line instead.

A cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage return would be read by a spreadsheet as a formula.
Text from a scanner or a person gets a single quote in front of it (`utils/csv_safe.py`, the same defence as the audit
log export), so a finding titled `=HYPERLINK(...)` is shown as text.

**Turkish Excel:** a double click may put every line in one column, because Turkish Windows settings expect a semicolon.
Use **Data › From Text/CSV**, choose UTF-8 and the comma delimiter. LibreOffice asks for the delimiter when the file is opened.

**Integrity:** the SHA-256 stored for a CSV is the hash of the file's bytes (the byte-order mark included), shown on the
report's page, and the verification page accepts the CSV file exactly as it accepts the PDF. Saving the CSV from a
spreadsheet changes the file, so it no longer matches (a PDF edited by hand does not match either). The data snapshot hash is
the hash of what the file was made from; a CSV with the finding details section on carries more text than the PDF of
the same scope, so the two snapshot hashes differ.

Scheduled reports are always PDF.

## Limits

These are code constants, not settings.

| Limit | Value |
|---|---|
| Finding rows in the table | 20,000 in an environment PDF or CSV file; 2,500 in Word and comparison PDFs. Environment PDFs above 2,500 rows put the list in Appendix D at the end, with repeated headings and its own page numbers. Larger scopes are refused when requested |
| Findings in the details section | the 300 most severe in a PDF or a Word file; the section says "N of M". A CSV file carries the text of every row |
| File size | 25 MB, whatever the format |
| Waiting reports per person | 3 (queued or being generated) |
| Requests per person | 3 per minute (the request form and a schedule's Run now share it) |
| Verify checks per person | 10 per minute |
| Attempts per report | 3; a report whose worker died three times is marked failed, with the reason on its page |

Render times and memory were measured for RPT-01.

## Verifying a file

Every report prints its **report number** (`SR-2026-000123`) and the **SHA-256 of the data it was drawn from**. The
SHA-256 of the report file itself (the PDF, the Word file or the CSV) is stored when the report is generated (a file cannot contain its own checksum).

`Reports › Scan reports › Verify a report` (sign-in required) takes a report number and either the file or its
SHA-256 (`shasum -a 256 file.pdf`) and answers whether the file is exactly the one issued under that number. A changed
or different file does not match. The project and environment names are shown only to someone who may open the report.

Someone who may open the report is also told when the number has no PDF yet (queued or being generated), when the
report failed, and when it is an *Unchanged* scheduled report with no PDF of its own; admin and sec_admin are told when
no report has the number. Anyone else gets the "not the report issued as" answer in all of these cases, so the page
says only whether the file is the report, never how many reports exist or which are finished.

A sealed PDF (next section) is checked the same way: the stored SHA-256 is the hash of the sealed file, so the copy
the customer holds matches. For someone who may open the report, a match also says who sealed it, when, and the PAdES
level. The page compares the hash only; it does not validate the signature (Acrobat and pyHanko do).

## Electronic seal (RPT-03)

When an admin installs the organisation's certificate, every **PDF** scan report is sealed with it: environment,
comparison, project and product reports alike. Word and CSV files are never sealed. Reports made before the key was
installed are never sealed afterwards (their bytes, and so their hash, would change); **Generate again** makes a
sealed revision.

**What it proves.** *This report is electronically sealed on behalf of <organisation>. The seal proves that the
document was issued by <organisation> and has not changed since. It is not a qualified electronic seal.* A qualified
seal (5070 sayılı Kanun / 7263, eIDAS QSeal) needs a certificate from a qualified provider and a key in a secure
device (smart card, HSM) that cannot be exported as a PKCS#12 file; that is not what this does.

**How it looks.** The cover page carries a box, bottom right, in the report's language: *Electronic seal*, the
organisation, the signer (the certificate's common name), the date (UTC), the time stamp server when one was used, the
report number and the verification address. Document control lists the certificate (serial number, the first 16 hex
digits of its SHA-256 fingerprint) and the PAdES level. The signature is a certification signature that allows no
change: anything added to the file afterwards shows as a modification in Acrobat.

**Acrobat.** The signature panel shows the signer and that the document has not changed. A green tick appears only
when the certificate chains to a root Acrobat trusts (AATL or the EU trusted lists) or when the reader trusts the
certificate. With a self-signed or internal-CA certificate the panel says the signature's validity is unknown; the
reader trusts it once (Signature panel › Certificate details › Trust › Add to trusted certificates) and every later
report shows green.

**Which certificate.** Start with a certificate of the organisation from your internal CA, or a self-signed one: it
gives integrity and origin. A document signing certificate from an AATL member shows green in Acrobat directly, if
the vendor issues it as a software PKCS#12 (most require a hardware token). A qualified seal is a separate project.

**Installing the key.** *Integrations › Mail › Electronic seal* (admin only; sec_admin sees it read-only): choose the
`.p12`/`.pfx` file and type its password, **Save**. Saving checks the file and refuses, writing nothing, a wrong
password, a file without a key or certificate, a certificate of another key, a key other than RSA of at least 2048
bits or EC on P-256/P-384, a certificate that has expired or is not valid yet, one whose key usage forbids
signatures, one whose extended key usage names no purpose that signs documents (a TLS server certificate exported as
`.pfx` is the usual case; accepted are any purpose, e-mail protection, Microsoft Document Signing and Adobe Authentic
Documents, or no extension at all), or a file that asks for more than 1,000,000 key derivation rounds. A file over 64 KB
is answered with the settings page and status 413. With the password field empty the password from the environment (`SCAN_REPORT_SIGNING_PASSWORD`) is tried,
then none. The key and the password are write-only: the card shows only the certificate. Instead of the card, the key
may come from the environment (`SCAN_REPORT_SIGNING_PKCS12`, the file in base64, and `SCAN_REPORT_SIGNING_PASSWORD`,
from a Kubernetes Secret); a key saved on the card overrides it. **Test** seals a one-page PDF in memory, validates
it (with the same purpose rule) and stores nothing. **Remove** removes the key saved on the card (reports already made
keep their seal); when a key from the environment exists it takes over and reports are still sealed. The card opens the
key every time it is shown and says where the password comes from (saved with the key, the environment variable, or
none): a key that no longer opens (for example because the environment's password was changed) shows *Not usable*
instead of *On*, as every PDF report would fail. Every change is in the audit
log (`scan_report_signing_key_installed`, `_replaced`, `_removed`, `_tested`; the key and password as `***`).

**Expiry.** The card warns 30 days before the certificate expires, and every run of the report queue that has work
logs a warning. An expired certificate fails every PDF report ("The report could not be sealed: the signing
certificate has expired"), never issues it unsealed: install the successor in time. A report that cannot be sealed
for another reason is retried and then fails with a reference in the log.

**Time stamp (optional).** *Integrations › Mail › Scan reports › Time stamp server (TSA)*: an RFC 3161 address. Each
sealed report then carries a time stamp from that server (PAdES B-T), the third-party proof of when it was sealed;
without one the seal is PAdES B-B and its time is our server's clock. http is accepted (a time stamp carries the
server's own signature, and many servers offer http only); with a user name or password (Turkish ESHS services ask
for them) the address must be https. One request per report, no redirect followed. A request is given up
after **30 seconds** in all, whatever the server does in between (a server that sends one byte at a time included);
a seal asks the server once, and at most three times in the rare case that the room kept for the time stamp was too
small, so it waits for a time stamp 90 seconds at the most. The address is checked before every request, not only when
it is saved (a name that now points to this machine or to a cloud metadata address is refused), and an address with a
user name in it, or a `.netrc` entry, is never used for credentials. When the server does not answer, the report is
sealed without a time stamp and the report page says why. The time stamp
server's certificate is not checked by the application (Acrobat checks it). Long-term validation (B-LT/B-LTA) is not
done.

## Retention (RPT-02)

`Integrations › Mail › Scan reports › Keep report files for (days)` (admin only). **90** days is the
default; **0** keeps every file; otherwise a number of days from **30 to 3650**: every night at 04:20 (Turkey time)
`scan_report_maintenance_job` removes the file of every *Ready* report generated longer ago than that, except the
latest ones of its report (next paragraph). Saving a new value asks for a confirmation that says how many report files
the next run removes.

`Integrations › Mail › Scan reports › Always keep the latest report files (per report)` (`SCAN_REPORT_KEEP_LATEST`,
admin only, **3** by default, 0 to 50, 0 holds none back): the latest N files of each report are never removed for their
age, however old. A report is one environment and scanner stream, the comparison reports of one environment, one
project, one portfolio, one report schedule (a scheduled report counts under its schedule) or one evidence pack scope
(the same project and environment set), counted per file format and newest by the time the file was generated. Only
reports that still hold a file count.

- **Only the file goes.** The report's bytes and its stored data snapshot are removed; the row stays for good: the
  report number, revision, requester, times, counts, options, format, the file's SHA-256 and the data snapshot's
  SHA-256, and every audit row. "Was SR-2026-000123 issued, who asked for it, what was its hash" is always answered.
- **Age and the floor are the only rules.** A report that was downloaded or verified is not kept longer: the copy that was handed out is
  the customer's, and the verification page checks it by the hash.
- *Queued*, *Being generated*, *Failed* and *Unchanged* reports are never touched (the last two have no file).
- **After the removal** the report's page says when the file was removed and still shows the number, hashes and
  counts; **Download** and **Open in browser** answer `410 Gone` with the same sentence; the list shows "file removed"
  under the size. The verification page still answers match or mismatch, and tells someone who may open the report
  that the file is no longer stored. **Generate again** works (a new revision, from today's data).
- **Scheduled reports.** A schedule is compared with its last *Ready* report that still has its file, so a schedule
  whose data never changes makes a new PDF on its first run after the removal instead of pointing at a file that is
  gone. The page of an older *Unchanged* report whose current report has lost its file says so.
- **Comparisons.** A report whose file was removed has no data snapshot either; the comparison form marks it, and a
  comparison against it rebuilds the states from dated records, as for a report made before snapshots were stored.
- **How it runs.** One run a day across all pods and workers (a daily claim), in batches of 100 reports, each removed
  in one transaction together with its audit row (`scan_report_files_pruned`, actor `scan_report_retention`, with the
  count, the cut-off and the report numbers). A run stops after five minutes and leaves the rest for the next night.
  Job Health lists `scan_report_retention` only while retention is not 0. The database gets the space back through
  autovacuum; nothing runs `VACUUM FULL`.

## What "Not recorded" means

Scan details such as the scanner version, rule packs, files and lines scanned, the scan time and the scan host come from
what the scanner's report says and what the parser kept (`n_test_import.scan_metadata`). Imports made **before this
feature** have none, so the report prints *Not recorded* for them and the report's page says so.

**Read afterwards (RPT-02 part 4).** A manual scan keeps the scanner's report it received for
`MANUAL_SCAN_REPORT_RETENTION_DAYS` (30 days) after its job ends. For a manual scan imported before this feature whose
report is still kept, a nightly job (04:30 Turkey time, `scan_metadata_backfill`) reads the scan details from that
file with the same parser, the way the import would have, and stores them. The report then prints them, with the row
*Source of the scan details: Read afterwards from the scanned file on <date>* (the comparison report says it under
the table of scan runs). Nothing else changes: the findings, their states, their identity and the counts are not read
or written, and a report that was generated before stays as it was (a report generated again includes the details,
so its data hash differs). CI uploads keep no file and are never read afterwards; a manual scan whose file the parser
reads nothing from, does not recognise or fails on is marked and still prints *Not recorded*. The job stops finding
work once the last such file is gone (about 2026-11-07), and from then on it records nothing. The same words appear when a tool simply does not state a value (for instance, most scanners do not name the
machine they ran on). *Not recorded* means "the dashboard does not know", never "none" or "not applicable". The
findings, their states and the counts are complete either way. A Fortify scan that ran and reported no warnings
says *None reported* in Appendix B (RPT-05); one imported before that change still says *Not recorded*.

## What is not printed

The name of the user who ran the scan is never stored or printed. The scan host (name and platform) is printed in the scan
details. The command line and the scanner's warnings are printed only in Appendix B, which is off by default;
credential-looking command-line values are masked.

## Compliance mapping appendix (RPT-07)

Off by default; the form's **Appendix: compliance mapping** box adds it, and **Generate again** carries the choice. It
relates the report's findings to the requirements of **PCI DSS v4.0.1** and the controls of **ISO/IEC 27001:2022 Annex A**.
It is **informative, not a statement of compliance**: the report says that on the page, and whether a requirement is met
is for an assessor (a QSA or a certification body). No finding is mapped to any other framework (OWASP ASVS, PCI SSF,
GDPR, DISA STIG are separate work); SOC 2, NIST SP 800-53 and KVKK appear only as evidence rows (below).

How a finding reaches a requirement or control (`services/compliance_mapping.py`, version `MAPPING_VERSION`, printed in the report):

1. **The scanner's own tag.** Fortify names the PCI DSS v4.0.1 requirements of each rule; the parser keeps one
   `PCI-4.0.1:<requirement>` tag per requirement (the plain `PCI-4.0.1` tag stays). Findings imported before the change
   have no such tag until they are imported again; they are mapped through the next two rules.
2. **The finding's OWASP Top 10 2025 category** (the first one, as everywhere in the report), through the table in
   `compliance_mapping.py`: for PCI DSS mostly 6.2.4 with its attack class (a) to (f), with related requirements
   such as 3.5.1, 4.2.1, 7.2 and 8.3; for ISO/IEC 27001 controls such as A.8.28 (secure coding), A.8.24, A.5.15.
3. **The CVE rule.** A finding with a CVE is counted under PCI DSS 6.3.1 (risk ranking), and 6.3.3 (patches) while it is
   open, and under ISO/IEC 27001 A.8.8; a finding without a CVE under A.8.28.

A requirement reached by several rules is counted once, under the strongest (tag, category, CVE rule). A finding is
counted under **every** requirement and control it relates to, so the totals can exceed the number of findings; the
report says so. Findings no PCI DSS requirement reaches are counted in the *Not mapped* row. The report is itself
listed as evidence for PCI DSS 11.3.1 and 6.3.1, ISO/IEC 27001 A.8.29 and A.8.8, SOC 2 CC7.1, NIST SP 800-53 RA-5 and
SI-2, and KVKK (Law No. 6698) Article 12 (AUD-01, mapping version 2026-11); that is not a count of findings, and no
finding is counted under the SOC 2, NIST or KVKK rows. The names of those rows are ours, not the standards' text. The KVKK row
cites the Law's article only: the Personal Data Security Guide's sentence on vulnerability scanning and penetration tests was
not verified, so no Guide section is named.

The table is **editorial**: neither OWASP, PCI SSC nor ISO publishes a mapping between these taxonomies. It was drawn from
the sources below (read 2026-10-08) and only the requirement numbers, the public control titles and our own short names
are printed; no text of PCI DSS or ISO/IEC 27001/27002 is copied. Changing a row is a code change that raises `MAPPING_VERSION`.

- PCI DSS v4.0.1 6.2.4, 6.3.1, 6.3.2, 11.3.1: https://ce.prod.cloudaware.com/frameworks/pci-dss-v4.0.1/06/02/04/ (and `/06/03/01/`, `/06/03/02/`, `/11/03/01/`)
- OWASP Top 10:2025: https://top10.owasp.org/2025 and MITRE CWE-1450: https://cwe.mitre.org/data/definitions/1450.html
- SOC 2 CC7.1 (read 2026-10-23, the AICPA download needs an account, so the points of focus were not read): https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022 and https://linfordco.com/?p=3919 ; NIST SP 800-53 Rev. 5 RA-5 and SI-2: https://csrc.nist.gov/Pubs/sp/800/53/r5/upd1/Final ; KVKK Personal Data Security Guide (January 2018), a copy: https://www.turmob.org.tr/arsiv/mbs/resmigazete/-veri_guvenligi_rehberi.pdf
- ISO/IEC 27002:2022 control list: https://www.opensecurityarchitecture.org/frameworks/iso-27002-2022 ; 8.28: https://www.upguard.com/compliance/iso-27001/8-28.md ; 8.29: https://isms.online/iso-27002/control-8-29-security-testing-in-development-and-acceptance

**Regulatory context for Türkiye** is a second box, available only with the appendix. It prints the provisions that ask for
scanning, code review and keeping the evidence (BDDK Regulation on Information Systems of Banks and Electronic Banking
Services articles 16, 18(7), 22(4) and 24(3)(b); SPK Communiqué VII-128.9 articles 8(4), 8(5) and 25(1)(a); the Digital
Transformation Office Information and Communication Security Guide 3.2.6.7 and 3.2.6.8) and says the report can serve as
a record of that activity. It relates **no finding** to a provision: none of these texts names a weakness class, so there
is no defensible per-finding mapping.

## Scope, methodology and audit use: sections 1.2 and 1.3 (AUD-01)

Every report (environment, comparison, project and product; PDF and Word) carries two sections under **1. Document
control**, after the approval block, with no option to turn them off (snapshot schema 6, `data['scope_statement']`;
`services/scan_report_audit.py`; the Approval block is now 1.1; no other number changes).

- **1.2 Scope and methodology.** What was scanned: each environment with its scanners, their versions and last scan
  dates, and the scan dates covered. What was not scanned: the environments and expected categories that have no
  current scan under the coverage policy, with the reasons the Scan coverage page's "Why?" gives (stale, failed, only
  legacy imports, no scan), read once per report from `coverage_service.get_scan_coverage_matrix`; a coverage check that
  cannot be read is said so, never printed as "nothing missing". The methodology and limitations are fixed text: findings
  are scanner results and the report does not say a person verified them; AI review writes an assessment and can reopen a
  finding whose decision it finds unsupported but never closes one; a finding leaves the open state only by a person's
  decision, an automatic rule an administrator turned on, or a later scan; the report is not a penetration test, an ASV
  external scan or a manual code review.
- **1.3 How this report supports an audit.** What it can show: origin and integrity (the electronic seal when the PDF is
  sealed, and that it is **not a qualified electronic seal**; otherwise that the PDF is not sealed and its SHA-256 shows
  the file is as issued, not who issued it; a Word file says it is an editable copy and not sealed), the scope, the
  one-point-in-time continuity, the managed exceptions and the control mapping appendix when it was requested. What it does
  not show: a certification or an audit opinion, an ASV external scan (PCI DSS 11.3.2), a penetration test (PCI DSS 11.4) or
  a regulator's independent test, a qualified electronic seal. No sentence says a report passes an audit.

Because the coverage verdict is in the snapshot, a report's data snapshot moves when a scan becomes stale; a scheduled
report then makes a new revision where it would have said "unchanged".

## Comparison reports (RPT-06)

A comparison report sets **two points of one environment** side by side and lists what changed between them. It is a
scan report like the others: the same `SR-` number series, the same queue, the same e-mail with a link (its subject
and text say *Comparison report*), the same page, download and verify page, and the same people (K1: `admin`,
`sec_admin` and the project's owners).

**Starting one.** On the project page: **Compare** in the Environments card, or **Compare** on an import row (that run
is the baseline). On a ready environment report's page: **Compare with a later run** (that report is the baseline).

**The two points.**

| Point | Choices |
|---|---|
| Baseline (the earlier point) | a **ready environment report** of this environment (the newest 20 are listed) or one of its **scan runs** (the newest 50) |
| Target (the later point) | **Now** (today's data), a later ready report, or a later scan run |

The form checks that they belong together and refuses otherwise, with the form kept: the target must be **later** than
the baseline; a run baseline fixes its scanner stream, so the target is a later run of that stream or now; two reports
must cover the same scanner; a report on the environment's *current state* is compared only with another such report
or with now; a report that is not ready, or is itself a comparison, cannot be a point. A report or run of **another
environment or project** is answered as not found (404), whether or not it exists.

**Options.** Minimum severity (default: the baseline report's, or Low for a run), the finding-details section (new
findings and findings whose status changed only, at most 300), the command-line appendix, language, classification
label, prepared for, title. There is no state choice: the five groups are the states.

**The five groups** (`services/scan_report_delta.py`): **New** (held by the target, not by the baseline; *reopened*
when it had been fixed), **Fixed**, **Changed status** (for example open at the baseline, risk accepted or a false
positive at the target), **Ongoing**, and **Not seen, not closed**: a finding the target's scan did not report but did
not close either. It is never counted as fixed: a scoped, failed or late run (a manual scan included) does not close
what it did not look at.

**The baseline's states.** A report generated since RPT-06 part 1 stores the data it was drawn from; the comparison
uses those states, after checking them against the report's data snapshot SHA-256 (a stored snapshot that does not
match refuses the comparison). An older report, or a scan run, has its states rebuilt from the dates of decisions and
scan runs; the PDF says so.

**Generate again** on a comparison's page queues the same two points and choices as a new revision (comparisons count
their own revisions per environment and scanner). It is not offered when a point no longer exists. A queued comparison
whose baseline or target was deleted before it was drawn ends *Failed* with the reason; it is not retried. Comparisons
cannot be scheduled.
