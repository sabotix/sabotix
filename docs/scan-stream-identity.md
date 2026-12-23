# Scan stream identity — what it is, and what changing it costs

## The contract

A **scan stream** is the unit a reimport's lifecycle is scoped to. It is identified by exactly
four fields, taken from the `n_test` row an upload creates:

| Field | Source on upload |
|---|---|
| `environment_id` | v2: the Project named by `product_name` + the Environment named by `project_name` / `engagement_name` (the v2 `environment` field is ignored). v3: `project_name` + `environment` |
| `scan_tool_id` | `scan_type` (v3: resolved through the scanner catalog, spelling-insensitive; never creates a scanner) |
| `test_title` | `test_title` form field |
| `service` | `service` form field |

The predicate lives in **one** place — `DedupService.scan_stream_filters` — and everything that
reasons about streams imports it from there: reimport matching (`build_dedup_cache`), close-old
(`ImportService`), late-arrival ordering (`_is_authoritative_run`), and orphan detection
(`services/scan_stream_service.py`). Do not re-derive it anywhere else. If two of those disagreed
about what a stream is, the disagreement would show up as findings that close when they should not,
or never close at all — and neither is visible from inside a single import.

Branch, build id and commit hash are deliberately **excluded**. CI chooses the environment;
any branch may supply its next scan. Branch/commit remain provenance, and build id is used
for ordering runs. A newer authoritative scan can update, reopen or close findings across
branches in the same stream; a late or unplaceable scan cannot overwrite current evidence.
Reimport matching always uses this boundary, even when optional project dedup is disabled.

## Why the isolation exists

Close-old mitigates every active finding in the stream that the incoming report did not mention.
Without isolation, a Trivy **Code** report would close a Trivy **Container** report's findings
merely because both were produced by the same parser and landed in the same environment. Streams
keep separate scans separate.

## What changing an identity field costs

**Changing any of the four fields creates a new stream.** The old one does not migrate, merge, or
warn — it is simply no longer the stream being imported. Every active finding left in it becomes
unreachable:

- close-old only ever evaluates findings inside the stream being imported, so no future scan of any
  version, on any day, will close them;
- reimport matching will not find them either, so the same vulnerability is recorded again as a new
  finding in the new stream;
- the result is a pair of rows for one vulnerability, one of which is frozen in whatever state it
  had on the day the identity changed.

From inside a single import this is invisible: an abandoned predecessor stream and a predecessor
that never existed look identical. Only a comparison **between** sibling streams can tell them apart.

### This has already happened once

Commit `a4c29e0` (2026-08-11) fixed a bug where CI-sent fields — `test_title` among them — were
being silently dropped. Tests created before it carry `title = NULL`; tests created after it carry
`title = 'OWASP Dependency Check'`. Commit `a8ba12f` (2026-09-04) then made `title` part of the
stream identity, which was correct in itself, but nothing migrated the pre-existing rows into the
stream that had superseded them.

The measurable result, on 2026-09-10: six active findings for `CVE-2026-66299` /
`tomcat-embed-core` 11.0.24 across three `contoso-platform-*` products, still open although the
dependency had been upgraded to 11.0.25 — while the *same CVE*, same component, same product and
same environment, recorded in the live stream, had closed itself normally on 2026-09-07. Same
vulnerability, two rows, two fates, and the only difference was which stream the row's test
belonged to.

## Rules for changing stream metadata

1. **Prefer not to.** A rename buys cosmetics and costs the lifecycle of everything already imported.
2. If a field must change, treat it as a **migration**, not an edit: adopt the old stream into the
   new one (Config → Scan streams) so its findings become reachable again.
3. Adding a genuinely new scan is different and fine — `Trivy Container Scan (arm64)` alongside
   `Trivy Container Scan` is two real scans, and they *should* be two streams.
4. On the CI side, the fields to treat as identity are `test_title` and `service` in
   the upload call. Changing them in a shared CI template changes them for every project that
   includes it, all at once.
   Changing only `branch_tag` does not create a new lifecycle and needs no adoption.

## Detection and adoption

Repair compatibility: `StreamKey` tokens, manifests and inventory retain exact historical
branch slices, and `StreamKey.filters()` is branch-sensitive by default. Existing approved
manifests must not silently select additional rows after this change. Live import filters,
ordering and lock names are branch-independent. Orphan detection/detail warnings measure
freshness across the whole logical stream, so a retired branch alone is not an orphan.

`services/scan_stream_service.py` reports a stream as **orphaned** when all three hold:

1. its liveliest sibling (same environment and scan tool) was imported within the staleness window —
   the family is still being scanned;
2. it is more than one window behind that sibling — it stopped;
3. it still holds at least one active finding — it matters.

Staleness is measured against the **sibling**, not against now. If every stream in an environment
went quiet together, nothing forked; the pipeline stopped, and closing findings there would be
inventing an observation nobody made.

**Adoption moves; it never closes.** Adopting rewrites the source stream's `n_test` rows to carry
the target's identity, and touches no finding state at all. The findings become reachable, still
active, and the *next real scan* of the target stream decides their fate on the same evidence as
every other finding in it. An adoption that closed findings itself would be asserting an observation
no scanner made — which is the same class of error, pointed the other way, as the defect it repairs.

Adoption is automatic only when the evidence is unambiguous — see `auto_adopt_orphan_streams()`
(`services/scan_stream_service.py`), added 2026-09-24 after northwind-frontend/Tag Release sat with 12
unreachable findings for 45 days because nobody opened `/config/scan-streams`. It moves an orphan only
when: exactly one sibling was still importing after it stopped, that sibling started only *after* it
stopped (not a parallel scan), and at least half the orphan's components appear in the sibling's
history. Anything less certain — two plausible siblings, low component overlap, a sibling that ran
alongside the orphan rather than after it — is left on the page for an operator. Two streams under one
scan tool are usually two different scans, and only a person can tell which when the evidence does not.

## Cutover streams close after one sibling run (STREAM-11)

The streams imported at the 2026-08-09 cutover have an empty service and findings without a `unique_id_from_tool`, so
adoption fits them badly (the next close-old would count their findings as fixes). `cutover_streams()` recognises them
from the data (empty service, no unique id on any finding, legacy imports only) and the daily close retires such a
stream after ONE valid run of a sibling that has a service (`CUTOVER_CLOSE_ROUNDS`), with the usual `Scan stream
retired` reason. They are skipped by automatic adoption. Every other stream keeps the three-run rule.

Review 087c (S1 to S6) narrows what that one run is and how the close runs:

- The run counts only if its newest import could close findings: not the `manual_scan_callback` channel, no
  `close_skip_reason`, status `ok`, `findings_parsed >= 1` (`_retiring_runs`). Otherwise the stream waits for three runs.
- Adoption is skipped only for streams `successor_rounds(...).cutover` covers (`retiring_cutover_streams`).
- A finding with exactly one active twin in the successor (same effective CVE and component name) is retired without
  the `issue` delivery and its open issue link moves to the twin (`issue_link_moved` audit row); several twins or a
  twin with its own link (while the finding has an open link of its own) leave it to the three-run rule (`held_back`).
  A finding with no open issue link has nothing to move and retires normally.
- One transaction per stream: the stream's import lock, a re-read of the orphan and its active findings under it, the
  closes and the `close_scan_stream` row commit together. A finding urgent by the live threat intel is never closed.

## Duplicates: the fork's second cost

Unreachability is the first cost. The second is duplication: while the old stream sat frozen, the
live stream kept importing and re-recorded the same vulnerabilities as **new** findings. One
vulnerability, two rows, in two streams — which is why `CVE-2026-66299` could be simultaneously
closed (live stream, 2026-09-07) and open (old stream) for the same component in the same
environment.

Adoption does not create those duplicates and cannot resolve them by itself. What it does is make
them *reconcilable*, which they were not before, and **count them**: `AdoptionResult
.colliding_identities`, shown on the page before you adopt and in the flash and audit entry after.

What happens next: when both rows land in one stream, the next reimport matches one of them and
close-old closes the other, leaving one active row per identity. Two things are worth being precise
about:

- **Which row survives is not defined.** Both are active and carry the same `hash_code`; the dedup
  cache matches whichever it loaded first. Do not write code — or tests — that depend on a
  particular row winning.
- **The closed copy is a reconciliation, not a fix.** It gets a `mitigated` timestamp like any
  closed finding, but nothing was remediated; a duplicate was collapsed. Read those timestamps in
  the same period as an adoption with that in mind.

## Retrying a CI upload job does not re-close anything

`ImportService` treats an identical report (same commit + build + stream identity + artifact
SHA-256 + import options) as a replay, not a new import: it returns the original `test_import`
without touching finding state. Retrying only the upload/report job after fixing a stream — as was
done for northwind-frontend on 2026-09-24 — reproduces the exact same report and closes nothing. To
actually re-evaluate a stream after an adoption, retry (or rerun) the **scan** job itself so the
uploaded artifact hashes differently, then let the upload job run against that new report.

## DAST routing: one upload, several streams (DAST-01)

When a Product has DAST routing rules (host + path prefix → Project), one DAST upload writes to
several streams: the uploaded Project's stream, plus one stream per target Project that has
findings in this report. Every one of them carries the upload's identity (scanner, title, service,
branch) in the target Project's environment of the same name, so the next scan lands in the same
streams. Two consequences worth knowing:

- **A clean prefix closes nothing.** A target stream is imported only when the report has findings
  under its prefix. A scan that found nothing there has not shown it visited the prefix, so that
  stream's open findings stay open until a later scan has findings there. (Visit evidence is
  DAST-03.)
- **A rule added later does not move history.** Findings an earlier scan left in the uploaded
  Project are, from the next scan on, written to the target. The uploaded Project's stream no
  longer lists them, so the next import that closes old findings closes them there, and the target
  opens them as new, without their notes, triage or dates. Moving them with their history (an
  adoption, as above) is DAST-02's "create rule and move".

When a rule is deleted or disabled, its target stream receives no more imports and shows up in the
orphaned-stream report like any other stream that stopped; resolve it with the tools above.
