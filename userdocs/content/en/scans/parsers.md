---
title: Universal parsers
type: how-to
audience: [sec_admin, admin]
verified: 0.9.13
updated: 2026-12-22
endpoints: [config.list_parsers, config.parser_builder]
settings: [AI_REVIEW_ENABLED]
enabled_by:
---

# Universal parsers

Choose which scanners the dashboard accepts reports from, check how well their parsers read, and add a parser for a report format the dashboard does not know.

## Before you start

- You need the `sec_admin` or `admin` role to open the page, change the scanner catalog and use the parser builder.
- Asking AI for a draft definition needs the `admin` role, **AI review** switched on (`AI_REVIEW_ENABLED`) and a usable AI provider.

## The Parsers page {#builtin-parsers}

Open **Settings › Parsers**. The page has four parts.

- **Scanner catalog**: the `scan_type` values the import API accepts. An upload never creates a scanner; you add it here. Each row shows the **Parser** it uses, its **Category**, **Also accepted** names, **Closing** and whether **Imports** are enabled. **Closing** says whether an import through that scanner can close findings the report no longer contains: **Closes findings**, **Closes unless report is empty** or **Never closes findings**. Use **Add scanner** to add one, the edit button on a row to change it, and **Disable** or **Enable** to stop or resume accepting its imports. The scanner name cannot be changed later.
- **Parser health**: a daily check of what each parser leaves in the findings, for example one severity for everything, an expected field missing, or severity words no mapping knows. Each scanner is **Healthy**, **Check** or **Not enough data**. It changes nothing.
- **Predefined Built-In Parsers**: the parsers that ship with the dashboard, for example Trivy, Snyk, SARIF, ZAP, Fortify, Dependency Check, Gitleaks, Trufflehog, Semgrep and Grype. Select a name to see the path it reads findings from and how it maps fields.
- **Unified Custom Parsers**: the parsers you built. Each row has **Test** and **Delete**. A parser made in the builder also has **Edit in the builder** and **Revisions**; an older one has **Edit** instead.

A custom parser never closes findings on its own. Default scanners keep their parser, because changing it would change how existing findings are matched.

## Build a custom parser {#builder}

Use this for a JSON, XML or CSV report of up to 8 MB from a scanner the dashboard does not know. An archive or a binary report cannot be read by a definition; see the coded parser request below.

![The parser builder at step 1, Upload](../img/scans/parser-builder.png#only-light)
![The parser builder at step 1, Upload](../img/scans/parser-builder-dark.png#only-dark)

1. On the **Parsers** page, select **Create Custom Parser**.
2. **1 · Upload**: enter the **Parser name**, which is also the `scan_type` your pipeline sends, choose a **Category**, optionally add the scanner version, and choose a **Sample report**. A **Second run** of the same scanner is optional but recommended, because the dry run uses it to check that finding identities repeat. The sample stays in your browser and is sent again with each step; the server does not store it. Select **Continue to inspect**.
3. **2 · Inspect**: the page shows the structure of the report (keys, types and counts, never a value). Select **Map by hand**, or ask AI (next section).
4. **3 · Definition**: edit the first guess made from the key names. You set the **Findings path**, map each **Output field** to a source, add transforms from a fixed list, fill the **Severity table**, and choose the **Identity (dedup fields)**, the fields that recognise a finding on re-import. Volatile fields such as severity or description cannot be chosen. Select **Run dry run**.
5. **4 · Dry run**: the definition is run over the sample in memory. Nothing is imported. Check the counts, the extracted fields and the severities, then select **Continue to activate**.
6. **5 · Activate**: review the summary, optionally add a **Note for this revision** and aliases, and choose whether the scanner is enabled for uploads right away. Select **Activate** (**Save revision** when you edit an existing parser). This writes the definition as revision 1, adds the scanner to the catalog and writes an audit row.

Severity words the table does not know are counted and appear per import in **Parser health**. Once active findings exist, the identity of a definition can no longer be changed.

## Ask AI for a draft {#ai-proposal}

On the **2 · Inspect** step an `admin` can select **Ask AI for a proposal** when AI review is on and a provider is usable. If it is not, the card says why, for example that AI review is off.

- The provider receives only the structure shown under **Data to be sent**: no file, and none of the values the redaction rules redact.
- Its answer is checked against the fixed vocabulary of definitions and dry-run before you see it, and nothing it writes is executed.
- The draft fills the editor. You still test it with a dry run before you activate.

## Revisions and coded parser requests {#revisions}

- Every saved version of a custom parser is a revision. Open **Revisions** on a row to see them. **Roll back to this** activates an earlier version as a new revision. A rollback is refused while active findings were imported with a different identity; create a new definition under another name instead.
- If a format cannot be written as a definition, for example an archive with several documents, a severity computed from several fields or a separate lookup table, select **Create a coded parser request** in the builder. **Download request (.md)** or **Download as JSON** gives a structured request for the developers. It holds the structure of the report, never the sample file or any value from it.

## See also

- [Getting scans in](getting-scans-in.md)
- [Scan streams](scan-streams.md)
- [Findings workbench](../findings/workbench.md)
