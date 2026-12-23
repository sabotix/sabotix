# Custom parsers

A scanner the dashboard does not know can be added from one of its reports, without a release: the **parser builder**
(PARSE-14) turns a sample report into a *definition*, a JSON document in a closed vocabulary that the dashboard's
interpreter reads. A definition is never code, and nothing in it is executed. A format the vocabulary cannot express
becomes a **coded parser request** for the developers instead.

- Where: **Settings › Parsers › Create Custom Parser** (`/config/parsers/builder`).
- Who: admins and the security team (sec_admin) map fields, run the dry run and activate. The **AI proposal** is for
  admins only.
- Code: `services/parser_definition_schema.py` (the vocabulary and its validation), `services/parsers/universal_v2.py`
  (the interpreter), `services/parser_builder_service.py` (dry run, skeleton, proposal, activation, revisions, the
  coded request), `services/parser_builder_prompt.py` (what the AI provider is told).

## The wizard

1. **Upload** one run of the scanner as it writes it (JSON, XML or CSV, at most 8 MB), and optionally a second run of
   the same scanner on the same project. The sample stays in the browser and is sent again with every step; the
   server never stores it.
2. **Inspect** the report's structure: keys, types and counts, never a value. An admin also sees the AI card (below).
3. **Definition**: a form (sections, fields, transforms, the severity table, the identity fields, tags) and a Raw JSON
   view of the same document. Without AI the form starts from a first guess made from the key names.
4. **Dry run**: the definition is run over the sample in memory. It shows the number of findings per section, field
   coverage, the severity mix, the severity words no table recognised, identity collisions ("N rows collapse into M
   findings"), the overlap with the second run, and a preview of the first 25 rows. Nothing is imported or written.
5. **Activate**: the definition, its revision 1, the scanner catalogue entry and one audit row are written in one
   commit. From then on `scan_type=<parser name>` imports through it in v2 and v3 (see `docs/import-api-v3.md`,
   "Custom scanners").

A custom parser **never closes findings**: it cannot prove that a run finished, so `close_old_findings` has no effect
for it. Findings a later run no longer reports stay open until a person closes them.

## The definition (schema v2)

```json
{
  "schema_version": 2,
  "file_format": "json",
  "sections": [
    {
      "name": "vulnerabilities",
      "findings_path": "$.Results[*].Vulnerabilities[*]",
      "scan_class": "vulnerability",
      "fields": {
        "title":             {"path": "Title", "transforms": [{"op": "default", "value": "{VulnerabilityID}"}]},
        "severity":          "Severity",
        "cve":               {"path": "VulnerabilityID", "transforms": [{"op": "cve_id"}]},
        "cwe":               {"path": "CweIDs", "transforms": [{"op": "first"}, {"op": "cwe_number"}]},
        "component_name":    "PkgName",
        "component_version": "InstalledVersion",
        "file_path":         {"scope": "ancestor", "depth": 1, "path": "Target"},
        "unique_id":         {"concat": ["{ancestor:1:Target}", "|", "{VulnerabilityID}", "|", "{PkgName}"]}
      },
      "severity": {"mapping": {"MODERATE": "Medium", "UNKNOWN": "Info"}, "unknown": "Info"}
    }
  ],
  "dedup_fields": ["unique_id_from_tool"],
  "tags": ["acmescan"]
}
```

- **Sections** (1 to 8): each has its own `findings_path`, `scan_class` (`vulnerability`, `misconfiguration`,
  `secret`, `license`), fields and severity table. One section per kind of finding the report holds.
- **`findings_path`**: JSON: a JSONPath without filter expressions (`$.issues[*]`, `$.Results[*].Vulnerabilities[*]`).
  XML: an ElementTree path (`.//issue`). CSV: none; every row is a finding.
- **A field's source** is exactly one of:
  - a path on the finding (`"Severity"`, `"CVSS.nvd.V3Score"`; XML `"name"`, `"@risk"`, `"location/@url"`; CSV the
    column header), written as a string or as `{"path": …, "transforms": […]}`;
  - `{"scope": "ancestor", "depth": n, "path": …}`: a key of an enclosing object, `n` levels up (1 to 6);
  - `{"const": "…"}`;
  - `{"concat": [ … ]}`: at most 8 parts, each literal text or a `{path}` / `{ancestor:n:path}` placeholder.
- **Output fields**: `title`, `severity` (both required), `description`, `mitigation`, `refs`, `component_name`,
  `component_version`, `file_path`, `line`, `cve`, `cwe`, `unique_id`, `advisory_id`, `cvssv3_score`, `ecosystem`,
  `purl_namespace`, `endpoint_method`, `endpoint_param`, `steps_to_reproduce`. Evidence and state (verified,
  suppression, scanner evidence) cannot be written by a definition.
- **Transforms** (at most 5 per field, applied in order; no regular expressions):

  | Transform | Parameters | What it does |
  |---|---|---|
  | `first` | | the first item of a list |
  | `join` | `sep` | a list joined with `sep` |
  | `split` | `sep`, `index` | one part of the text split on `sep` (a negative index counts from the end) |
  | `strip_prefix`, `strip_suffix` | `value` | removes the text when it is there |
  | `prefix`, `suffix` | `value` | adds the text to a non-empty value |
  | `lower`, `upper`, `trim` | | case and white space |
  | `number`, `int` | | a number, or empty |
  | `default` | `value` (may hold placeholders) | used when the value is empty |
  | `cve_id`, `cwe_number`, `ghsa_id` | | the identifier in its canonical form, or empty (`CWE-079` → `79`) |
  | `file_line` | `part`: `file` or `line` | one half of `src/a.py:12` |
  | `severity_from_cvss` | | a CVSS score as a severity |
  | `truncate` | `length` (at most 4000) | cuts the text |
  | `url_host` | | the host of a URL or `host:port` |
  | `map` | `table` (at most 64 rows), `default` | looks the value up, ignoring case |

- **Severity**: per section, `mapping` (the scanner's word → `Critical`, `High`, `Medium`, `Low`, `Info`) and `unknown`
  (default `Info`). A word that already is a severity, in any case, needs no row. A word no row knows becomes
  `unknown` and is counted: the dry run lists it, and after activation Parser health shows it per import.
- **Identity**: `dedup_fields` decides the stored hash that recognises a finding on re-import. Only mapped fields, and
  never a volatile one (`severity`, `description`, `mitigation`, `refs`, `cvssv3_score`, `steps_to_reproduce`).
  Prefer `["unique_id_from_tool"]` with a `unique_id` built from stable keys (rule or vulnerability id, package or file,
  target), never from a run id, a timestamp or a counter: the editor warns about such keys, and with two samples the
  dry run shows whether identities repeat between runs.
- **Limits** (code constants): the document at most 64 KB, paths at most 500 characters, at most 64 severity rows, at
  most 6 dedup fields, at most 10 tags (lower-case letters, digits, `:`, `_`, `-`).

## Revisions

Every save is a revision (Universal Parsers → Revisions); a rollback activates an earlier revision as a new one. A
revision that would change how findings are identified (the format, a findings path, the dedup fields or their
sources) is **refused while active findings were imported with the current identity**: a custom parser never closes,
so every open finding would come back a second time and the old ones would stay open. Create a definition under a new
name instead. The refusal is audited.

A v1 definition (made with the old single-path form) keeps working as it is; opening it in the builder converts it to
a v2 draft with the same fields.

## The AI proposal

Offered to admins when AI review is on and at least one AI review provider is usable (there is no separate switch).
Otherwise the card says why: AI review off, the licence, no provider configured (a custom OpenAI-compatible endpoint
can be configured under Settings › AI review, also for an installation without internet access), or every provider
in a quota cooldown. The manual path, the dry run and activation always work without AI.

**What is sent** is a *skeleton* of the sample, and the page shows it, byte for byte, before anything is sent: keys,
types, counts and at most three example values per key, after these rules, in order:

1. A key that names a secret (`password`, `secret`, `token`, `api_key`, `private_key`, `auth`, `cookie`, `session`,
   `credential`) shows `[REDACTED]` and no example.
2. A key that holds code or free text (`snippet`, `code`, `source`, `evidence`, `request`, `response`, `body`,
   `payload`, `stack`, `trace`) shows `[TEXT len=N]`.
3. Token and key shapes in any value are redacted (the same patterns as AI review).
4. A URL becomes `scheme://[HOST-n]/<first path segment>/…` (one host, one number); IP addresses become `[IP]`, e-mail
   addresses `[EMAIL]`; host names ending in `.internal`, `.local`, `.corp` or `.lan`, those under the dashboard's own
   domain, and a host name under a host-like key (`host`, `domain`, `fqdn`, `server`, `site`) become `[HOST-n]`.
5. A file path keeps its last two parts and its line (`…/src/App.java:42`).
6. Every value is cut at 48 characters; numbers and short words (severities) stay as they are.
7. The skeleton is at most 24 KB: over it, one example per key, then depth 4; still over, the AI step is off for that
   sample.

The provider is asked for one JSON object (the definition and a short note). An answer that is not JSON, or that
holds program code or template syntax, is refused. A definition is validated and dry-run in memory; what is wrong
(validation messages and dry-run counts, never report values) goes back with the same skeleton, at most three calls in
all. The result opens in the editor with the model's note (plain text, never stored); you check it and run the dry run
yourself. Each run writes a `parser_ai_proposal` audit row: the sample's SHA-256 and size, the skeleton's size, the
redaction counts, provider, model, attempts and outcome. Never the sample, the skeleton's values or the prompt. The
calls count against AI review's daily token budget.

## Coded parser requests

Some formats need a parser written in code: an archive with several documents (Fortify's FPR), a binary report,
findings that reference a separate table, a severity computed from several fields. **This format cannot be expressed
→ coded parser request** (reachable from every step) downloads a request as Markdown or JSON. It holds:

- the scanner's name, version and category, why a definition is not enough, and the sample's extension and size;
- your notes on what should be imported and what identifies a finding, with addresses and token shapes hidden;
- the report's structure (keys, types and counts, never a value) when the file can be read;
- the definition you tried and its dry-run **numbers** (no preview row, no identity value, only short words from the
  severity column);
- a draft row for the parser coverage board.

It never holds the sample, its name or any value from it. It is at most 128 KB.

### Request template

A request written by hand follows the same outline:

```markdown
# Coded parser request: <scanner>

- Requested by: <e-mail>
- Requested at: <ISO time>
- Scanner version: <version>
- Category: <sca|sast|dast|secret|license|iac>
- Sample: .<extension>, <bytes> bytes (not included in this request)
- Why a definition is not enough: <archive | computed severity | lookup table | other>

## What should be imported, and what identifies a finding

<which documents and elements hold findings; what a finding's stable identity is; how severity is decided>

## Report structure (<format>; keys, types and counts only, no values)

## Definition tried

## Dry run of the definition tried (numbers only)

## Board row (draft for the maintainers' parser coverage board)
```

### PARSE row template

The request becomes a row on the maintainers' parser coverage board and a plan (internal documents, not part of this repository):

```markdown
| PARSE-NN | <scanner> (coded parser request <date>) | `<scan_type>` | <category> | planned |
```

The plan follows the board's parser contract: registration in `_predefined_parsers()` and a catalogue entry
(`DEFAULT_SCANNERS`, aliases), a stable `unique_id_from_tool`, `SeverityWords`, `describe_report` (whether a run may
close findings), **synthetic fixtures** under `tests/fixtures/parsers/` (never the customer's sample), and the parser
identity lock (`tests/parser_identity_lock.py`).
