# Licence file format, version 1

This is the contract between the licence issuer (INT-05: the CRM, its signing key and its key ceremony) and the
application (`services/licence_service.py`, INT-03). A licence says which customer an installation belongs to, until
when, and what it may use; the application checks it offline, with public keys it ships with. Plan and decisions:
the INT-03 plan, sections 2 and 3 (K1–K6). The intel feed's own format, whose signature
rules this one shares, is [`docs/intel-feed-format.md`](intel-feed-format.md).

**Not live yet.** The application trusts no licence key (`LICENCE_KEYS` is empty), so every licence is refused as signed
by an unknown key, and nothing in the application asks the licence anything yet. INT-03's later parts add the upload
form (part 2), the renewal from the feed service (part 4) and the effects on the feed and AI review (part 6).

## 1. The licence file

A customer receives one file, `<customer>.secops-licence`: a UTF-8 JSON object of at most 64 KiB (a byte order mark
before it is ignored). A key appears once; `NaN` and `Infinity` are not JSON.

```json
{"format": "secops-licence-file", "format_version": 1,
 "licence": "<base64 of the bytes of licence.json>",
 "signature": "untrusted comment: signature from minisign secret key\n<base64>\ntrusted comment: licence=LIC-2026-0007 customer=acme not_after=2027-10-01T00:00:00Z\n<base64>\n"}
```

| Field | Rule |
|---|---|
| `format` | `secops-licence-file`; anything else is not a licence file (`not_a_licence`). |
| `format_version` | the integer `1`. Another integer refuses the file (`format_version`); a non-integer is `not_a_licence`. |
| `licence` | the bytes of `licence.json`, standard base64 with padding and nothing else (no line breaks), at most 16 KiB decoded (`too_large`). They are what the signature covers, so they reach the application byte for byte, whatever an editor does to the envelope's layout. |
| `signature` | the text of minisign's signature file for those bytes (section 3). |

The envelope is only a container: it is not signed, and any other field in it is ignored. Anything else wrong with it is
`not_a_licence`; a file over 64 KiB is `too_large`.

## 2. `licence.json`

The signed document, UTF-8 JSON (a key once, no `NaN`), read only after its signature has verified:

```json
{"format": "secops-licence", "format_version": 1, "licence_id": "LIC-2026-0007", "customer_id": "acme",
 "customer_name": "ACME A.Ş.", "issued_at": "2026-10-01T09:00:00Z", "not_before": "2026-10-01T00:00:00Z",
 "not_after": "2027-10-01T00:00:00Z", "rights": ["intel_feed", "ai_review"]}
```

| Field | Type | Rule |
|---|---|---|
| `format` | string | `secops-licence`. A feed manifest has none, so a manifest is never read as a licence (`bad_licence`, field `format`). |
| `format_version` | integer | `1`; another integer is `format_version`. Additive changes (a new field, a new right) keep the version: an unknown field is ignored. |
| `licence_id` | string | 1–64 characters: letters, digits, `.`, `_`, `-`, starting with a letter or digit. |
| `customer_id` | string | The same rule. The application sends it to the feed service as `X-Customer-Id` (docs/intel-feed-format.md, section 13). |
| `customer_name` | string | 1–200 characters, no control characters. Shown on the card. |
| `issued_at` | RFC 3339 UTC | When the issuer signed it: `YYYY-MM-DDTHH:MM:SS[.ffffff]` then `Z` or `+00:00`. It orders licences (section 6) and decides which key may have signed it (section 4). At most 24 hours ahead of the verifying server's clock (`from_future`). |
| `not_before` | RFC 3339 UTC | The licence counts from here, less a day of clock tolerance. |
| `not_after` | RFC 3339 UTC | Later than `not_before`. From this moment the licence is expired: the application adds no grace. |
| `rights` | array | At most 32 strings of 1–64 characters: what the licence grants (section 7). A right this release does not know is ignored. |
| `kind` | string | Optional (PROD-05). `trial` or `subscription`; absent is `subscription`. Any other value is `bad_licence` (field `kind`). A trial cannot delete Projects (section 10). |
| `limits` | object | Optional (PROD-05). Absent: no limit at all. Unknown keys are ignored (a later counter needs no new format). A known key with a wrong value is `bad_licence`. |
| `limits.projects` | integer | 0 to 1,000,000: the most Projects the installation may ever create (a deleted Project does not give its place back, section 10). Absent: no limit. |
| `limits.ai_reviews` | object | `{"count": n, "period": "month" \| "licence"}`, `count` 0 to 1,000,000,000: the most AI reviews per period. `month` is a UTC calendar month (it starts again on the 1st); `licence` is the licence's whole life. Absent: no limit. A limit sits inside the `ai_review` right: without the right it is 0. |

Example of a trial: `"kind": "trial", "limits": {"projects": 3, "ai_reviews": {"count": 50, "period": "licence"}}`. Both
fields are **additive**: `format_version` stays 1, a reader that does not know them ignores them, and a licence without them
reads as a subscription without limits, as every licence did before.

Any other problem with a field is `bad_licence`, naming the field; `licence.json` that is not JSON is `bad_licence`
too.

## 3. Signature and trusted comment

- The signature is minisign's, as the feed's (docs/intel-feed-format.md, section 5): four lines, `ED` (Ed25519 over the
  BLAKE2b-512 of `licence.json`'s bytes), then the global signature over the signature and the trusted comment. The
  legacy `Ed` is refused (`legacy_signature`), an unknown algorithm too (`unsupported_algorithm`), anything else that
  is not the four-line format is `malformed_signature`. At most 16 KiB.
- **Trusted comment:** `licence=<licence_id> customer=<customer_id> not_after=<not_after>`, space-separated
  `name=value`, `not_after` exactly as `licence.json` writes it; more tokens may follow and are ignored. It must
  **start** with `licence=`: a feed manifest's comment starts with `feed=`, so a feed signature is never a licence
  signature even if one key were, by mistake, in both key lists. The three fields must match `licence.json`
  (`comment_mismatch`). It is what `minisign -V` prints.
- Signing with the reference tool:
  `minisign -S -H -s licence.key -m licence.json -t "licence=LIC-2026-0007 customer=acme not_after=2027-10-01T00:00:00Z"`,
  then `python -m scripts.intel_feed.licence wrap licence.json licence.json.minisig > acme.secops-licence` (section 8).

## 4. Keys (K4, K6 = A)

- The application trusts the public keys in `services/licence_keys.py` (`LICENCE_KEYS`): the same records as the feed's
  (`FeedKey`: minisign key id, Ed25519 public key, `valid_from`, `valid_to` or none, note), in a **separate list**. A
  leak of the feed key leaves the licence key standing, and the other way round. A `.pub` file becomes an entry with
  `intel_feed_keys.key_from_minisign_public_key()`.
- `LICENCE_KEYS` is **empty until the licence key exists** (INT-05's ceremony, `minisign -G`). With no key, every
  licence is `unknown_key` ("update the application"): no licence can be installed.
- **A key's dates are held against the day the licence was issued** (`issued_at`, UTC), not against today
  (`key_not_valid_at_issue`). A licence lives a year or more; a rotation must not switch installations off.
- **Rotation:** a release adds the new key (`valid_from` = the day the issuer starts signing with it) and gives the old
  key a `valid_to` (the last day it signs). Licences the old key signed before then stay valid until their own
  `not_after`. A later release may drop the old key once no licence it signed is still running.
- **Revocation:** an emergency release adds the key id to `REVOKED_LICENCE_KEY_IDS` (`revoked_key`). Every licence the
  key signed stops verifying at once, whatever its dates: the installed one becomes `invalid` (section 7) until a
  licence signed with another key is installed. The issuer re-issues it (section 9).
- An id not in the list is `unknown_key`, and so is a listed key that is not an Ed25519 key. Entries with one id are one
  key.

## 5. Verification order and refusals

`verify_licence(data, *, keys=LICENCE_KEYS, revoked_key_ids=REVOKED_LICENCE_KEY_IDS, now=None)`:

1. The envelope (section 1): at most 64 KiB, strict JSON, `format`, `format_version`, `licence` strict base64 of at
   most 16 KiB, `signature` a string.
2. The signature file: minisign's four lines; only `ED`.
3. The key: in the list and not revoked.
4. `Ed25519.verify(signature, BLAKE2b-512(licence.json))`, then `Ed25519.verify(global_signature, signature ||
   trusted comment)` (`bad_signature` for either). This check is the one the feed's manifest goes through
   (`services/minisign_core.py`); the words are each document's own.
5. Only now `licence.json`: strict JSON and its fields (section 2).
6. The key's dates cover the day of `issued_at`.
7. `issued_at` at most 24 hours ahead of the server's clock.
8. The trusted comment starts with `licence=` and names the same licence, customer and `not_after`.

An expired licence verifies: expiry is a state (section 7). Installing refuses it (section 6).

Reasons a licence file is refused (`LicenceRejected.reason`):

| Reason | When |
|---|---|
| `not_a_licence` | not a licence file: not JSON, not the envelope's format, its `licence` not strict base64, or a field missing |
| `too_large` | the file over 64 KiB, or `licence.json` over 16 KiB |
| `format_version` | the envelope's or `licence.json`'s version is not 1 |
| `malformed_signature` | the signature is not minisign's four-line format |
| `unsupported_algorithm` | the signature's algorithm is neither `ED` nor `Ed` |
| `legacy_signature` | the signature is minisign's legacy `Ed` |
| `unknown_key` | the key id is not in `LICENCE_KEYS` (or the listed key is not a key) |
| `revoked_key` | the key id is in `REVOKED_LICENCE_KEY_IDS` |
| `bad_signature` | the signature, or the global signature over the trusted comment, does not verify |
| `bad_licence` | `licence.json` is not JSON, or a field is missing or invalid (the field is named) |
| `key_not_valid_at_issue` | the key's dates do not cover the day the licence was issued |
| `from_future` | `issued_at` more than 24 hours ahead of the server's clock |
| `comment_mismatch` | the trusted comment does not start with `licence=`, or names another licence, customer or `not_after` |
| `expired` | installing: `not_after` has passed |
| `older_licence` | installing: the licence was not issued after the installed one |

## 6. Installing

`install_licence(data, *, source, actor)`: `source` is `upload` (the Vuln Intelligence card's form, INT-03 part 2, and
the licence page's file upload) or `feed_service` (the daily renewal, part 4; K5 = 1, and the licence page's "Get the
licence with your key", PROD-05-F: see "Fetching with the key" below).

- The file must verify (section 5) and not have expired (`expired`).
- **`issued_at` orders licences.** A licence replaces the installed one only when it was issued strictly later. The same
  licence again (the same `licence_id` and `issued_at`) changes nothing and writes no audit entry: the renewal may
  bring it every day, **but only while the installed file still verifies**. The same licence signed again under a key
  this release trusts (the issuer's answer to a revoked or dropped key) replaces the installed one that no longer
  verifies and is audited like any install. Anything else is `older_licence`: an old licence never wins back what a newer one took away, even
  when the installed one has expired or no longer verifies.
  To make that comparison the application reads the installed file's `licence_id` and `issued_at` without verifying it
  again (`_unverified`). That is not a break of "nothing is read before the signature verifies" (section 5): the stored
  file verified when it was installed, the new file has just verified, and the unverified read decides only "same" or
  "older"; it grants no right and opens nothing (PROD-05 review I1).
- **Stored** in `system_setting` `INTEL_LICENCE` as JSON: `{"file": <the licence file's text>, "installed_at": <ISO
  time>, "source": "upload" | "feed_service", "installed_by": <who>, "feed_runs_seen": <id, when there is one>}`. Not a
  secret. `feed_runs_seen` is the newest closed download run (`n_intel_feed_fetch`) when the licence was installed: a 402
  from a run up to it no longer holds the installation closed (section 7). Every pod reads it from the
  database; nothing is written to a pod's disk.
- **Audit**, in the same transaction as the row: `intel_licence_installed` (upload) or `intel_licence_renewed` (feed
  service), target `intel_licence` / the licence id, naming the licence, customer, dates, rights, key, the licence it
  replaces and, when it changes, the customer.
- One install at a time across every pod (a transaction lock). There is no removal from the pages: a licence is only
  replaced by a newer one; support deletes the row if it must.

**Fetching with the key (PROD-05-F).** On the licence page an administrator or security administrator types the licence
key and the feed service's https address (what is left empty is the saved `INTEL_FEED_URL` / `INTEL_FEED_LICENCE_KEY`,
which the Vuln Intelligence card writes too). `services/licence_fetch_service.py` makes one request, `GET licence`, through
the download's `FeedHttpClient` (one session, no redirect followed, the key sent as a bearer token and in no log line,
https; one attempt), and hands the bytes to `install_licence`, so the signature verifies before any field is read and
only a licence issued after the installed one replaces it. Outcomes: installed, already installed, not newer (the
service holds an older licence; nothing changes), refused (the file did not verify; the reason's fixed sentence), no key
or address, key not accepted (401), not active (402, the known reason code), no licence for this key (404), refused
(403, a redirect, another answer) and not reachable. A typed address and key are saved only after a verified licence has
come back (the key as the write-only secret it is; an administrator may save them, a security administrator may fetch
but not save). A typed address passes `netcheck.check_admin_address` (https; loopback, link-local and metadata
addresses refused after resolution); the saved one is the administrator's earlier choice. A 402 answered to this
request is shown and recorded nowhere: the installation's `inactive` state still comes from the download runs.

**Installing from the command line (PROD-05-F2).** `flask licence install <file>` (`-` reads standard input) installs
through the same `install_licence` call as the page's upload: the same verification, "newer wins" rule, row and audit
entry (`intel_licence_installed`, source `upload`); the actor is `system_actor('flask licence install')`, because nobody
is signed in. It works with `SECOPS_LICENCE_REQUIRED` unset (installing a licence is harmless) and on a locked
installation. It prints `installed` or `unchanged`, then the state lines of `flask licence status` (`state`, `kind`,
`not_after`, `limits`, the reason when the state has one, `enforced`); nothing of the licence file beyond those.
Exit codes: 0 done, 1 refused (`refused: <reason>: <fixed sentence>`, the table in section 5; never the exception's text),
2 the file could not be opened, 3 an unexpected failure (a correlation ID; the traceback is in the log). Run it where
the application's environment is, with the scheduler off (`DISABLE_SCHEDULER=1 flask --app app licence install FILE`),
since the CLI builds the whole application.

## 7. State and rights (K1 = 2, K3 = 1, K6)

`licence_status()` works the state out from the installed licence and the time; the installed licence is checked again
with the release's keys whenever it is read from the database:

| State | When | Since |
|---|---|---|
| `not_installed` | no licence is installed | — |
| `invalid` | the installed licence no longer verifies (a release revoked or dropped its key; `reason` says why), or, with the flag set, the server clock is behind the highest trusted time (`reason` `clock_rollback`; below) | — |
| `not_yet_valid` | `now < not_before − 24 h` | `not_before` |
| `expired` | `now ≥ not_after` | `not_after` |
| `inactive` | the feed service's newest answer about the licence is a 402 (docs/intel-feed-format.md, section 13; `reason` its code) | the day the 402 gives |
| `active` | otherwise: it verifies, `not_before − 24 h ≤ now < not_after`, and the feed service has not said otherwise; `expiring` (with `days_left`) within 14 days of `not_after` | — |

The first row that applies wins. The feed service's verdict comes from the download runs (`n_intel_feed_fetch`,
INT-03 part 4): the newest run the service answered 402 with a JSON body sets it, a newer run it answered with 2xx or
404 clears it, and answers that say nothing about the licence (401, 403, 5xx, a 402 without JSON) leave it standing.
`licence_status` reads it by default through the runs' shared cache; the run itself passes what it has just seen.
**A licence installed after a 402 supersedes it.** The verdict is the answer of one run. A licence installed later
(its row records `feed_runs_seen`, the newest closed run at that moment) opens an `inactive` installation at once: the
payment has been made and the issuer has sent a renewed licence, and no page of a locked installation can start a run.
The next run asks the service again; a 402 that is still its answer is a new run, after the install, and closes the
installation again. A 402 from a run before the install never does.
The application does not stop asking: every run requests `licence` first, whatever the installed licence's state, so
a renewal the service holds arrives the next morning and reopens the feed and AI review by itself.

**Rights** (K3 = 1): `intel_feed` (the download of the intel feed) and `ai_review` (AI review of findings). A licence
grants the rights it lists; a right this release does not know is ignored, so a later release can add one (INT-06,
INT-08) without a new format. The `intel_feed` right is held in two places: the download (an active licence without it
stops every run before `latest/` is asked: reason `no_right`) and the upload on the Vuln Intelligence card (K8: a
package applied by hand is refused, a rollback too, while the licence is not active or leaves the right out).

**Whether a licence decides at all** (K1 = 2): the deployment flag `SECOPS_LICENCE_REQUIRED` (environment only; `1`,
`true`, `yes` or `on`). `allows(right)`:

- a licence is installed: yes only while it is `active` and grants the right, whatever the flag says;
- no licence, the flag on: no;
- no licence, the flag off: yes, as before there were licences (our own installation, development, tests).

The flag is not DRM: removing it removes the control. The real control is the feed service's 402.

**A clock moved backwards (PROD-05-F), only with the flag set.** An expired licence must not read as running because the
server's clock was set back. The application keeps the **highest trusted time**: the highest time that SIGNED data has
named, one `system_setting` row (`LICENCE_TRUSTED_TIME`, UTC `YYYY-MM-DDTHH:MM:SSZ`), moved up and never down by one
conditional upsert (`licence_service.note_trusted_time`). It is fed from what has verified: a licence's `issued_at` (in the
install's own transaction, and again when the same licence arrives), and a feed package's `created_at` (every download run
that verifies `latest/`, even when there is nothing to apply, and every `apply_feed`, so an uploaded package counts in an
air-gapped installation). It is never the server's own clock: a clock that once ran ahead must not lock an installation when
it is right again. The floor the state uses is the larger of that row and the installed licence's own `issued_at`.
While `now < floor − CLOCK_ROLLBACK_TOLERANCE` (24 hours, the same day as the 24-hour skew `verify_licence` allows for
`issued_at`, so a licence that installs never trips it in the same minute, and a clock a few hours off locks nothing) the
state is `invalid` with `reason` `clock_rollback` and `trusted_time`, before the date rows are tried. That locks the
installation like any other `invalid` (section 7, last paragraph); the licence page names the date and asks for the
server clock to be corrected, and the state is worked out on every read, so it opens by itself when the clock is right.
It is a speed bump, as the flag is: the floor lags real time by up to a day (the newest feed package or licence).

**The clock's own last seen time (PROD-05 review M2, user decision 2026-10-14 (b)).** Signed times alone do not protect an
installation that never sees a signed time newer than its licence (a trial installed by file, with no feed): its clock
could be set back to the licence's second day for good. So the floor also takes the server clock's own **last seen time
for the installed licence**: one `system_setting` row (`INTEL_LICENCE_LAST_SEEN`, `YYYY-MM-DDTHH:MM:SSZ <licence_id>
<issued_at>`), ratcheted by `licence_status` from the real clock (never from a `now` a caller passes), at most once an
hour, on its own short transaction, upwards only for one licence, and **capped at that licence's `not_after`**. A clock
set back more than the same 24 hours below it reads `clock_rollback`. A clock that once ran ahead remembers no more than
the licence's end: the licence reads `expired` while the clock is ahead, and once it is right again the installation is
locked until the clock passes that point less a day, or a newer licence is installed (a newly issued licence, with its
own `licence_id` and `issued_at`, starts a ratchet of its own; the same licence re-signed under another key keeps it).
Only an installed licence that verifies has a ratchet; with the flag unset the row is neither read nor written.

**With the flag set, a licence that is not `active` closes the installation (PROD-05, K18 b).** The three conditions
together: `SECOPS_LICENCE_REQUIRED` is on, the application trusts at least one licence key (otherwise no licence can ever be
installed and the gate stays open, with an ERROR in the log), and the state is not `active` (`not_installed`, `expired`,
`not_yet_valid`, `invalid`, `inactive`; an expired trial is `expired`). Then only the licence page opens
(`routes/licence.py`; the sign-in and the probes too): a signed-in person is sent there, an administrator or security
administrator can install a licence, everyone else reads who to ask; `/api/*` and the manual scan callback answer
`403` with `{"error": "licence_not_valid", "reason": <state>, "message": ...}` (the callback after its own credential
check: a runner with a valid credential ends its scan as `dead_letter` and the report is not kept, one without gets the
callback's `401`); the webhook intake answers the same `404`
as every closed hook (`{"status": "not_found"}`), so an outsider cannot read the licence state from it; the
scheduler skips every job before it takes its claim except the exempt ones (`licence_gate.LICENCE_EXEMPT_JOBS`: the
intel chain's first step, which asks the feed service for a renewed licence, the manual scan cleanup, probes and
retention). A licence that cannot be read is a `503`, never "no licence". Nothing is deleted: a valid licence installed
later brings everything back. This supersedes, for installations that set the flag, the earlier rule that only the feed
and AI review stop (INT-00 point 3); with the flag unset nothing changes.

The installed licence is kept in the shared cache (`intel_licence:state`, 300 s) as raw values, never as text; installing
drops it (`invalidate_cache()`), so every pod sees a new licence at once. The entry names the key lists it was checked
with, so a release that revokes or drops a key checks the licence again at once. The time is applied on every read,
so an expiry is seen when it happens.

## 8. The tool (the licence step of the feed producer, not part of this repository)

It imports nothing from the application and holds no private key.

- `wrap licence.json licence.json.minisig [-o FILE]`: the licence file (to standard output by default). It checks what
  needs no key: `licence.json`'s fields, that the signature is `ED`, and that the trusted comment matches.
- `unwrap FILE [-d DIR]`: `DIR/licence.json` and `DIR/licence.json.minisig`, byte for byte as they were wrapped, so
  support can run `minisign -V -p licence.pub -m licence.json`. It does not replace an existing file.
- `verify --pub licence.pub FILE [--now TIME]`: the application's rules with the key in the `.pub` file (sections 3
  and 5), then what the licence grants and whether it is active, not yet valid or expired at `--now`. The application
  checks two things more: that it trusts the key, and that the key's dates cover `issued_at`.

## 9. For the issuer (INT-05)

- Write `not_after` as the paid-until date plus any grace: the application adds none.
- Let a renewal start no later than it is issued (`not_before ≤ issued_at`): it replaces the installed licence as soon
  as it arrives, and one that starts later would leave the installation `not_yet_valid` until then.
- **Re-signing is re-issuing:** a licence signed again (a new key after a rotation or a revocation) gets a new
  `issued_at`, inside the new key's dates. The same `licence_id` and `issued_at` is the same licence to the application,
  and installing it again changes nothing.
- A renewal may keep its `licence_id` or take a new one; `issued_at` orders them. `customer_id` stays the customer's.
- Serve the customer's newest licence file at `licence` (docs/intel-feed-format.md, section 13): the application asks
  for it at the start of every daily run, before anything else, and installs it when it is newer than the installed
  one. A 404 means there is none to give. A licence the application refuses (a key it does not know, a bad signature)
  is logged on the installation and passed over; the run goes on with the licence it has.
- Keep the licence key apart from the feed key (section 4), and never let a manifest and a licence share a key.

## 10. Limits at work (PROD-05)

Only while `SECOPS_LICENCE_REQUIRED` is set; `services/licence_usage_service.py`.

- **Projects (`limits.projects`).** Every Project created while a licence is in force writes one row to
  `n_licence_project_slot` (customer id, licence id, the Project's id and name) in the transaction that creates it. The
  number used is the customer's rows, whichever licence (trial, then subscription) was in force when each was written.
  **Projects that exist before the licence count too** (the decision of 2026-10-11, see the plan): every Project holds a
  slot, so the Projects with none yet are counted as used (the licence page shows them) and take their slots when the
  next Project is claimed. An installation that has more Projects than the licence allows is never closed or cut down:
  it keeps all of them, imports into them go on, and it may not create another until a licence allows more.
  **No code deletes a row and the table has no foreign key**, so deleting a Project and adding another does not give a
  place back. The four places that create a Project (the Products form, the two import paths, repository discovery) go
  through one gate (`claim_project_slot`); at the limit the form flashes a sentence, an import answers `403` with
  `reason: "licence_project_limit"` and writes nothing, and a discovery import writes nothing. An import into an
  **existing** Project is never refused. While the licence is a `trial`, deleting a Project is refused (the button is
  hidden and the POST is a 403 with an audit row).
- **AI reviews (`limits.ai_reviews`).** Only the reviews the included AI gateway serves are counted (INT-06 K3 a): a
  review made with the customer's own provider key (OpenRouter, Google AI Studio, a custom endpoint) is neither counted
  nor limited, though the `ai_review` right governs it too. The gateway keeps the count that decides
  (docs/ai-gateway-protocol.md section 6: a `review` or `triage` completion that came back with content); the
  application's counter is its mirror with a second line in front. Right before the gateway is asked one review is
  reserved, by one UPDATE whose WHERE holds the capacity test, so any number of workers, pods and restarts share one
  answer; after the answer the gateway's usage header `X-Secops-AI-Used` sets the count (never above the licence's
  limit), a served answer without the headers keeps the reservation, and any other refusal or failure gives it back.
  Cache hits, refusals by the token budget and parser builder requests are not counted. The period's counter is
  `month:YYYY-MM` (UTC) or `licence:<licence_id>`; a re-signed licence that keeps its `licence_id` keeps its count. The
  limit is read from the signed licence on every call, so a larger limit works as soon as the new licence is installed.
  When it is used up the gateway is not asked (the customer's own providers still are); with the gateway as the only
  provider the review function returns a result that says so (no verdict; the call site resolves the row as
  `licence_limit`, with its own text, and neither marks it failed nor counts a provider failure), the catch-up sweep takes
  it again once the period or the limit changes (within its three-day window: it treats `licence_limit` like `failed`), and the first time a period reaches its limit one audit row
  `licence_limit_reached` is written. This count is separate from the daily token budget; both apply.
