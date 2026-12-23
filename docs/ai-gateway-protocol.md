# AI gateway protocol, version 1

The AI gateway is the part of the subscription that answers AI review requests with our model access. An installation sends
one prompt, the gateway checks the licence key, counts the review against the licence, forwards the prompt to a model
provider with our credentials, and returns the answer. This document is the contract between the two sides (INT-06 plan,
sections 4 to 8).

It is kept word for word in two places, `docs/ai-gateway-protocol.md` of the application and
`secops-feed/docs/ai-gateway-protocol.md` of the feed repository. A test on each side pins the document's SHA-256 (the
same digest on both sides, so a change updates both pins), which holds the two equal, and a test holds the tables below to
the code: the application's error codes (`services/ai_gateway_protocol.py`), the Worker's
(`secops-feed/gateway/src/errors.ts`), the prompt inventory (`services/ai_prompt_inventory.py`).

## 1. Address and version

The gateway answers on the feed's host, so a customer's firewall allows one name:

    https://<feed host>/ai/v1/

The version is the path prefix. A change that only adds (a response field, an error field, a header) stays `v1`; a change that
removes or reinterprets anything is `v2`, served beside `v1` until the last client has moved. A client ignores fields it does
not know.

| Endpoint | What | Counts as a review |
|---|---|---|
| `POST /ai/v1/chat/completions` | one prompt in, one answer out; OpenAI chat completions shape, no streaming | yes, for the flows that count (section 6) |
| `GET /ai/v1/usage` | the customer's count and limit | no (its own rate limit) |

Any other path is 404, any other method on these paths is 405 (`Allow: GET, POST`). The gateway never answers 3xx, and the
client never follows one. Every response, of every status, carries `Strict-Transport-Security`, `X-Content-Type-Options:
nosniff`, `Cache-Control: no-store` and `X-Request-Id`.

## 2. Who may ask, and in which order

A request is checked in this order, and the first failing step answers:

1. **Scheme.** Plain http is refused (403 `https_required`) before anything is read. The one exception is a loopback host
   (`localhost`, `127.0.0.1`, `[::1]`), which `wrangler dev` and the contract tests use; a request for such a host cannot
   arrive through the zone route.
2. **Path and method** (404, 405).
3. **The key.** `Authorization: Bearer sfk_...` is the customer's licence key, the same key the feed uses. A key that is not
   in the `sfk_` form is refused without a database read. Then the per-address limit, then the key lookup. An unknown or
   revoked key is 401 `key_rejected`; a client that keeps presenting refused keys is limited by its address (429).
4. **The contract.** The same calculation as the feed's: served while `paid_until` plus the grace days has not passed, and
   not served when the CRM says `expired`, `suspended` or `revoked`. Not served is 402 `licence_inactive` with `reason` and
   `since`, as the feed's 402 carries them. A trial that has run out is `expired`.
5. **The right.** The customer's `rights` must include `ai_review` (403 `right_missing`). The feed does not check rights; the
   gateway does, because every request here costs money.
6. **The kill switches.** While the gateway is closed (`GATEWAY_ENABLED` is not `1`), or the customer is switched off
   (`customer.ai_disabled`), every authenticated request, `GET /ai/v1/usage` included, is 503 `unavailable`.
7. For a chat completion: the headers, the per-customer short period limit, the body, the cost ceilings and the route (a
   model with no price is refused), the day's guards (section 13), and then the counter (section 3). `GET /ai/v1/usage`
   goes to the counter's read.

## 3. `POST /ai/v1/chat/completions`

**Request headers.**

| Header | Rule |
|---|---|
| `Authorization` | `Bearer sfk_...`, required |
| `Content-Type` | `application/json`, required |
| `Idempotency-Key` | required; 16 to 128 characters of `A-Z a-z 0-9 . _ : ~ -`. The application's rule is section 7 |
| `X-Secops-Flow` | required; one of `review`, `triage`, `parser_builder`. Anything else is 422 `bad_request` with `field` `X-Secops-Flow` |
| `X-Customer-Id` | optional, informational; the gateway ignores it |
| `User-Agent` | `secops-center/<version> ai-gateway/1`; logged, never trusted |

**Body.** A JSON object, at most 524288 bytes (512 KiB). A declared `Content-Length` over the limit is refused before the first
byte is read; a body streamed without one is counted and cut off. The client keeps its prompt under the limit, and fails a
review that does not fit; it never cuts a prompt silently.

| Field | Rule |
|---|---|
| `messages` | required; exactly one message, `{"role": "user", "content": "<text>"}`, content a string with at least one character that is not white space. Anything else (an empty or white space only prompt included) is 422 with `field` `messages`, and nothing is reserved or counted |
| `max_tokens` | optional whole number of 1 or more. A value above the route's ceiling is **cut to the ceiling**, never refused. Absent: the ceiling |
| `stream` | absent or `false`. Anything else is 422 with `field` `stream` |
| `model` | **ignored.** The model and where it runs come from the gateway's route table for the flow; a client cannot choose a dearer one |
| everything else | ignored, and never forwarded (`temperature`, `tools`, `provider`, ...) |

A body that is not UTF-8 JSON, or not an object, is 422 with `field` `body`; a wrong `Content-Type` is 422 with `field`
`Content-Type`; a missing or malformed `Idempotency-Key` is 422 with `field` `Idempotency-Key`. A refusal names the field and
never repeats a value.

**What the gateway does.** It takes the capacity from the counter first (a reservation), and only then calls the provider. If
the counter cannot be reached, nothing is forwarded (503): money is never spent without a count. After a good answer it
commits the reservation (the review is counted); after a failure it gives the reservation back. The provider's answer is read
with a size cap (2 MiB) while it arrives (it is cancelled at the cap, so a provider that never stops costs the cap and not its length);
an answer over the cap is a failed answer (502 `upstream_failed`, not counted). A commit that fails is tried once more before the
answer is served uncounted.

A gateway that has lost one of its rate limiter bindings (a deployment fault) answers 503 `unavailable` on the paths that depend on it
and logs the fault; it never serves "with no limit".

**Response.** 200, `Content-Type: application/json`:

```json
{
  "id": "gw_0123456789ab",
  "object": "chat.completion",
  "created": 1790000000,
  "model": "<the model the provider served>",
  "choices": [{"index": 0, "message": {"role": "assistant", "content": "<text>"}, "finish_reason": "stop"}],
  "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120}
}
```

`id` is the request id (the same as `X-Request-Id`); `model` is the model that served the answer (after a fallback, the fallback
model), which the application records as `ai-gateway:<model>`. Token counts are the provider's; a provider that does not report them gives 0.

| Response header | Meaning |
|---|---|
| `X-Request-Id` | `gw_` and 12 hex digits; quote it to support |
| `X-Secops-AI-Used` | reviews counted in the current period, after this one |
| `X-Secops-AI-Limit` | the limit of the period; absent when the licence has no limit on the number of reviews |
| `X-Secops-AI-Period` | `month` (the UTC calendar month) or `licence` (the life of the licence) |
| `X-Secops-AI-Resets-At` | when the count starts again, RFC 3339 UTC; absent when it does not |

The usage headers are also on a 429 `limit_reached`. If the answer was served but its count could not be written, the usage
headers are absent (the gateway logs it as `commit_failed`). That review is not counted by the first request: the unit stays
reserved, and the counter's sweep counts it as used after five minutes (section 6). A served answer is never left uncounted.

## 4. `GET /ai/v1/usage`

Same authentication and checks as section 2, then the counter's read. It changes no count.

```json
{"period": "month", "period_key": "2026-10", "used": 3, "limit": 5, "resets_at": "2026-11-01T00:00:00Z",
 "tokens_month": 4200, "state": "active"}
```

`limit` and `resets_at` are `null` when there is none; `period` and `period_key` are `null` for a licence that has no period
(a contract without a review limit: `used` is then the reviews counted in the UTC calendar month, for reports). `resets_at` is
also `null` for the period `licence`, which starts again only with a newly issued licence.
`state` is `active`, or `grace` when the customer is past `paid_until` and inside the grace days. The application uses this
endpoint for "Test the connection" and for the remaining count it shows; it is limited apart from the chat completions.

## 5. Errors

Every error has one body, and the message is a fixed sentence per code. A provider's error text is never part of it (it can
quote the prompt), and no value the client sent is ever repeated.

```json
{"error": {"code": "limit_reached", "message": "The AI review limit of the licence has been reached.",
           "request_id": "gw_0123456789ab", "resets_at": "2026-11-01T00:00:00Z"}}
```

| Code | HTTP | When | Extra fields and headers | The application |
|---|---|---|---|---|
| `key_rejected` | 401 | no key, a malformed, unknown or revoked key | `WWW-Authenticate: Bearer realm="secops-feed-ai"` | the provider is unusable; a configuration fault, the other providers carry on |
| `licence_inactive` | 402 | the contract is not served | `reason` (`unpaid`, `expired`, `suspended`, `revoked`), `since` (a date) | cooldown of one hour; the licence is already inactive for the feed |
| `right_missing` | 403 | the licence has no `ai_review` right | | the provider is unusable; an information line |
| `https_required` | 403 | the request came over plain http | | a configuration fault; not a licence answer |
| `not_found` | 404 | another path | | a configuration fault |
| `method_not_allowed` | 405 | another method | `Allow` | a client fault |
| `too_large` | 413 | the body is over 512 KiB, or the prompt is over the configured input ceiling of its flow (section 13) | | this review fails; nothing is cut |
| `bad_request` | 422 | a header or the body is not valid; also an `Idempotency-Key` that was counted already (section 7) | `field` (`Idempotency-Key` for a used key) | a client fault; for a used key, this review was counted and its answer is not stored: it is not sent again |
| `limit_reached` | 429 | the licence's review limit is used up | `resets_at`; the usage headers | cooldown until `resets_at` (at most 35 days); the gateway never serves this review from another provider. The application pauses the gateway until then, still tries its other configured providers in their order, and keeps a review whose only provider is the gateway waiting (never marked disabled) |
| `rate_limited` | 429 | a short period limit (per customer or per address), or the last units of the review limit are held by requests still in flight | `Retry-After`, 1 to 60 seconds | wait, then retry |
| `fair_use_exceeded` | 429 | the customer's hard daily token hold, the customer's share of the day's money, or the parser helper's daily cap; each tested with what the customer's requests in flight reserved (section 13) | `resets_at` (the next UTC midnight) | cooldown until the end of the UTC day |
| `upstream_failed` | 502 | no provider produced an answer (an error, an empty answer, a timeout) | | this attempt failed; the review unit was given back, nothing was counted as a review (what the provider may have billed is spend, section 13) |
| `unavailable` | 503 | the gateway or the customer is switched off, a flow has no route or its model no price, the cost ceilings are not configured, the day's global cost ceiling is reached, or the counter or the database failed | `Retry-After: 60` | a failure; after three in a row the client pauses ten minutes |

A request the gateway could not serve is never counted. The gateway answers 502 for a provider that timed out as well; a 504
is not used in version 1.

## 6. What counts

One **review** is one chat completion for the flow `review` or `triage` that came back with content. A provider error, an
empty answer or any 4xx or 5xx is not counted. The flow `parser_builder` (the parser builder's proposal loop) is never counted
as a review; it has two ceilings of its own (below): `PARSER_BUILDER_CEILING` (60 requests per licence and period) and the daily cap `customer_day.parser_builder_requests` of the guard settings.

| Flow | Sent by | Counted |
|---|---|---|
| `review` | an analyst's decision review (false positive, risk acceptance, the risk acceptance pre-check) | yes |
| `triage` | the automatic triage after an import, and the catch-up sweep | yes |
| `parser_builder` | the parser builder's proposal loop | no |

The count is the gateway's, taken in the database it keeps, per licence and per period. The application shows the gateway's
number; where its own differs, the gateway's wins. A review made with the customer's own provider key does not pass through
the gateway and is not counted or limited by it.

The limit itself (`limits.ai_reviews` of the contract: a count and a period, `month` or `licence`) is managed in the CRM and
applied by the gateway from the database. A customer whose contract has no `ai_reviews` limit is not limited in number; the
fair use guards of section 13 still apply.

How the gateway keeps the count (INT-06 part C; `secops-feed/worker/migrations/0005_ai_counter.sql`):

- The limit is read from the database on every reservation, so a limit raised in the CRM serves the next request and one
  lowered below the count refuses it. A limit that cannot be read is a failure (503), never "no limit".
- The period `month` is the UTC calendar month (`resets_at` is the first of the next month); `licence` is the newest licence
  issued to the customer, so the count starts again when a new licence is issued.
- The limit is **hard**: the capacity test and the reservation are one database statement, so requests racing for the last
  unit cannot both have it. At the limit a new review is refused with `limit_reached` and nothing already stored changes.
- `limit_reached` means the reviews **counted** have used the limit up. While the last units are only held by requests in
  flight, which may still fail and give them back, the answer is `rate_limited` with a short `Retry-After`, so a client does
  not stop asking for the rest of the period because of a request that then failed.
- The first `limit_reached` of a period is the one event the CRM warning and the application's audit trail follow.
- A request is forwarded only with a reservation of its own. A key that is already counted is refused with 422 `bad_request`
  (`field` `Idempotency-Key`), at the limit and below it; the answer is not stored, so there is nothing to send again. A key
  whose request is still in flight is answered `rate_limited` with a short `Retry-After`. Nothing passes the counter because
  of a key.
- A reservation that nobody settled for five minutes (a Worker that died, a count that could not be written) is **counted**,
  not given back: it may have been paid for, and the failure direction is one review too many on the customer's page, never
  a free review. A retry of that key may take the reservation over without taking another unit (at most three reservations
  per key); a late commit settles it, a late failure of the original request gives the unit back.
- A commit or release acts only on the reservation it belongs to (the ticket carries the reservation's id), so a late
  request of an earlier reservation of the same key changes nothing in a newer one.
- The `parser_builder` flow has its own ceiling in the same period (`PARSER_BUILDER_CEILING`, a constant of the counter: 60
  requests per licence and period). Beyond it the answer is `limit_reached` (or `rate_limited` while the last requests are in
  flight) and the log note is `parser_builder_ceiling`; the review count and the review limit are not touched. The header
  `X-Secops-Flow` never switches the counter off.
- The same flow also has a **daily** cap, `customer_day.parser_builder_requests` of `GATEWAY_GUARDS` (section 13): per
  customer and UTC day, answered `fair_use_exceeded`. It has no default in the code (an empty or invalid guard setting is 503 on
  every chat request), so the number is the operator's. The flow header is the client's and the gateway does not check that a
  `parser_builder` prompt is a skeleton: up to the daily cap and the ceiling above, a customer with the `ai_review` right can
  send a general prompt under that label. That is accepted on purpose (the cap and the token ceilings bound it); it is not a
  second review allowance, because those requests are never counted as reviews.
- The limit the gateway applies is the stricter of the CRM's (`customer.limits_json`) and the signed licence's (the limits the
  licence file carries, recorded with its row by `feed-admin licence issue`): the smaller count, and on a tie the `licence`
  period. A trial that has neither is limited to 50 reviews for the life of the licence (the plan's placeholder); a
  subscription that has neither has no limit on the number of reviews.
- Tokens are counted for every answer that was paid for, per calendar month (`tokens_month`).

## 7. The `Idempotency-Key` rule

A review is sent more than once for ordinary reasons: the client times out and sends it again, the next provider attempt of
the same review, a job queue retry. The gateway counts a review once however many times it arrives, and it tells a retry
from a new review by this key. So the key must be the same for the same review and different for a different one.

    Idempotency-Key = "sgi1_" + hex( SHA-256( <line 1> LF <line 2> LF <line 3> LF <line 4> LF <line 5> ) )

| Line | Value |
|---|---|
| 1 | the constant `sgi1` |
| 2 | the installation id: a random UUID in lower case, made once by the installation and kept |
| 3 | the flow: `review`, `triage` or `parser_builder` |
| 4 | the subject, 1 to 64 characters of `A-Z a-z 0-9 . _ : -`: `finding:<finding id>` for a review or a triage, `parser_builder:<draft id>` (or `parser_builder:adhoc`) for the parser builder |
| 5 | the hex SHA-256 of the prompt text, UTF-8 |

UTF-8 throughout, a line feed between the lines and none after the last. The result is 69 characters. The prompt digest is in the
key on purpose: a prompt that changed (an analyst edited the note, the source moved) is a new review, and counts as one. The key
carries nothing readable: not the finding id, not the prompt.

A key the gateway has already counted is refused (422 `bad_request`, `field` `Idempotency-Key`): the answer is not stored, and a
fresh provider call under a used key would be spend without a count. A key whose request is in flight is answered
`rate_limited`. A key whose request never settled (a lost Worker) may be taken over by a retry once the sweep has counted its
unit, without taking another one. A counted key is remembered for 24 hours, **per customer** (the memory is keyed by the customer and the key: one customer's retry never uses up, or rides on, another customer's counted key); after that it is a new review. The limits that protect
the gateway (the short period limits, the token ceiling) apply to every send, a retry included.

Test vectors (installation id `00000000-0000-4000-8000-000000000001`; the prompt in the first four is `Review this finding.`
and a line feed, except the fourth, which has none):

| Flow | Subject | Key |
|---|---|---|
| `review` | `finding:4242` | `sgi1_7d15fe7b74f7a28db515cebc5412fd5b8c72132413fdf768680c75cda6343981` |
| `triage` | `finding:4242` | `sgi1_c7563f6c8d218cdd061ba08c950537286283a36b68f76dcba2e755fc69aaedba` |
| `review` | `finding:4243` | `sgi1_f342744981eb70fb2bb5aa60d6e66f2b0b756cbf7092c74b48dbc0355bce4662` |
| `review` | `finding:4242`, no final line feed | `sgi1_ca9f707bdf2cb95aa549e5e7b2617d8e54ae5705a3a97bc542abb4c897a38629` |

## 8. What the prompt contains

This is the list of what leaves the installation in a prompt (INT-06 plan, section 8.1), and the data processing agreement
lists the same. It is locked by a test: a prompt builder that reads one more field fails it until the list is changed in the
same commit. "Redacted" means the value passes the application's secret redaction (patterns for provider keys, tokens,
authorization headers and password assignments), which is **not a guarantee** that no secret is left. The shapes it removes
are: provider key shapes; private key blocks (the whole block, or from the header to the end of a snippet cut at its limit);
JSON web tokens (three dot separated parts, the first an encoded JSON object); `Bearer` and `Basic` credentials; `token:` and
`authorization:` headers; the password in the address of a connection (`scheme://user:password@host`); and a value assigned to a
name that ends in `password`, `passwd`, `secret`, `token`, `api key`, `private key`, `access key`, `secret key`, `signing key` or
`encryption key` (so `DB_PASSWORD`, `client_secret` and `X-Api-Key` are covered), quoted or not, with a value of six characters
or more. It errs towards removing: `password: required` loses the word, a leaked credential is lost for good. A comparison
(`a.password == b.password`) is not an assignment and is left alone, and so is an unquoted value that only names where
the secret comes from, which the review needs to tell a hard-coded credential from one read at run time: a whole `$NAME` or
`${NAME}`, a call or a lookup (`getenv(...)`, `os.environ["DB_PASSWORD"]`, `config[KEY]`), or a dotted chain that starts with
`settings`, `config`, `conf`, `os`, `env`, `environ`, `self`, `cls`, `app`, `current_app` or `process`, or ends in an UPPER_CASE
name (`Keys.OPENAI_API_KEY`). Any other unquoted value is a literal and is removed, a `$` inside it (`pa$$word`) or dots
(`my.secret.pw`) included. Credentials in a shape not listed here are not removed. Host names, file paths, repository and branch names leave as they are: in
`file_path`, in `source_ref`, in a connection address once its password is removed, and wherever the code excerpt,
the description or the note holds them. Lengths are in
characters and are settings the administrator can change; the whole prompt is cut to `AI_REVIEW_MAX_PROMPT_CHARS` last.

A project, environment or portfolio with AI review switched off sends nothing: the gateway changes none of those switches. This
holds for the sibling findings too: `same_cve_findings` lists only findings whose own environment, project and portfolio have AI
review on (the same walk as the finding's own gate; a finding whose place cannot be walked is left out), so a place switched off
sends nothing, not even as another finding's sibling. A sibling of another project that has AI review on is listed.

Finding fields (read from the finding by the SAST and the dependency prompts):

| Name | Where from | Redacted | Cap setting |
|---|---|---|---|
| `id` | the dashboard row id (decision prompt only) | no | |
| `title` | the scanner report | no | |
| `severity` | the scanner report | no | |
| `cwe` | the scanner report | no | |
| `file_path` | the scanner report; a path in the scanned repository, or an image or manifest name | no | |
| `line` | the scanner report | no | |
| `description` | the scanner report (or an analyst edit) | yes | `AI_REVIEW_MAX_DESCRIPTION_CHARS` |
| `test.scan_tool.name` | the scanner that produced the import | no | |
| `unique_id_from_tool` | the scanner rule id (triage prompt) | no | |
| `tags` | import tags: scanner, source, ecosystem (triage prompt) | no | |
| `component_name` | the scanner report (dependency prompt) | no | |
| `component_version` | the scanner report (dependency prompt) | no | |
| `cve` | the scanner report (dependency prompt) | no | |
| `advisory_id` | the scanner report; read only when the finding has no CVE | no | |
| `resolved_cve` | our advisory table; read only when the finding has no CVE | no | |

Values that do not come from the finding row:

| Name | Where from | Redacted | Cap setting |
|---|---|---|---|
| `code_snippet` | the repository file at the scanned commit, or the scanner's matched fragment | yes | `AI_REVIEW_MAX_CODE_CHARS` |
| `source_ref` | the scan metadata: the commit hash and the branch name | no | |
| `user_name` | the dashboard user who made the decision under review (decision prompts) | no | |
| `user_note` | the justification the user typed (decision prompts) | yes | `AI_REVIEW_MAX_NOTE_CHARS` |

The dependency prompt also carries the **advisory evidence**, a JSON object. Its keys are `source`, `lookup_status`, `cve`,
`ecosystem`, `finding_package`, `affected_packages`, `advisory_ids`, `advisory_urls`, `package_match`, `umbrella_match`,
`umbrella_details`, `same_group_different_artifact`, `machine_verified_package_mismatch`, `fetched_at`, `note`,
`operating_system`, `vendor_fix_status`, `installed_version`, `same_cve_findings`, `content_check`, `cpe` and `cve_record`. The first group is
public advisory data and the finding's package identity. `same_cve_findings` lists up to ten other findings of this
installation with the same CVE: its items have the keys `finding_id`, `component`, `version`, `scanner`, `false_positive` and
`closed_by`.
`cve_record` (FREV-01) is what this installation holds about the CVE, present only when some source holds a record of it:
the merged CVE record (NVD, advisories, CISA KEV, the scanners' own records) and EPSS/KEV, each value with its `source` and an
`independent` flag (false for a scanner's copy: `trivy`, `dependency_check`, `osv_scanner:*`). Its keys are `sources`,
`description` (at most 600 characters, with `same_as_finding_description` when it is the finding's own text), `cvss` (at most
five entries), `cwe_ids`, `references` (at most ten links), `published_at`, `modified_at`, `epss`, `kev` and `note`. It holds
public CVE data only, built by `advisory_evidence_service.cve_record_evidence` (its inner keys are the table in 8.1); nothing in it is redacted, and none of it
is read by the machine-verification or auto-apply gates.
The keys inside `cve_record`, `content_check` and `cpe`, and the evidence the advisory and CPE modules build, are listed key by key in 8.1.

The flow `parser_builder` is not a finding prompt. It sends the redacted skeleton of an uploaded sample report (the structure
and a few example values per key, after seven redaction rules), never the file. What the skeleton can hold is listed in 8.2.

### 8.1 Evidence built in other modules

The advisory and CPE evidence is built outside `services/ai_review_service.py` and enters the prompt as the advisory evidence
object above. `tests/test_int_06_prompt_fields_a2.py` reads those modules (it does not import or run them) and compares them
with the tables below, both ways, as `tests/test_int_06_prompt_fields.py` does for the tables above. A row of kind `key` is a key path of the dictionary the function
returns: `a.b` is the key `b` of `a`, `a[].b` the key `b` of each item of the list `a`, and a container is a row of its
own. An `attr` row is an attribute read from the finding or from its stored verdict row, a `call` row a call that reads
more of the finding, a `return` row a return of another function's result (a second source of the dictionary), a
`nested` row an assignment into a nested dictionary that only trims an existing key. Renaming a variable, reordering the
keys of a dictionary or reformatting changes nothing; adding or removing a key, or returning a new source, does.

What this lock sees and what it does not. It sees the keys a function itself writes. Where a value is passed on whole from
stored data, the row says what the value is, and the keys inside it are those of the stored evidence: the three such
values that hold other data than numbers and codes (`fix_boundary.control`, the entries of `repo.package`, `history`)
have tables of their own. Not locked key by key: the items of `nvd.ranges` (start, end and kind of a version range,
from NVD's public data), the values under `dc` (the scanner's match), the alignment records inside
`fix_boundary.control.aligned` and `.ambiguous`, and the ecosystem-name keys of `history.cna_ecosystems`. None of this is redacted
(the redaction above does not run on it): it is the application's own data, but package names, versions and repository names come from the customer's own
findings.

#### `advisory_evidence_service.collect_advisory_evidence`

The keys of the dictionary `collect_advisory_evidence` returns for a language-package finding. It also holds the keys of `_evaluate_package_match`'s result, which it merges in (`package_match` to `machine_verified_package_mismatch`).

| Kind | Source | What it carries | Masked | Bound |
|---|---|---|---|---|
| `key` | `advisory_ids` | Advisory ids (GHSA, PYSEC, GO ...) | - | the whole prompt cut only |
| `key` | `advisory_urls` | Advisory links (public advisory pages) | - | the whole prompt cut only |
| `key` | `affected_packages` | The packages the advisory names, one entry for each advisory row in the local table for this CVE | - | the whole prompt cut only |
| `key` | `affected_packages[].ecosystem` | Ecosystem the advisory names | - | - |
| `key` | `affected_packages[].first_patched_version` | First fixed version, as the advisory writes it | no | - |
| `key` | `affected_packages[].name` | Package name the advisory names | no | - |
| `key` | `affected_packages[].vulnerable_version_range` | Affected version range, as the advisory writes it | no | - |
| `key` | `cve` | The finding's CVE id, normalised | - | - |
| `key` | `ecosystem` | The ecosystem the finding's package resolved to (pypi, npm, maven ...) | - | - |
| `key` | `fetched_at` | When the advisory data was last updated (ISO 8601, UTC), or null | - | - |
| `key` | `finding_package` | The finding's package name | no | - |
| `key` | `lookup_status` | `found`, `unavailable` or `insufficient_identity` | - | - |
| `key` | `machine_verified_package_mismatch` | True only when advisory packages exist and none matches the finding's package (a boolean) | - | - |
| `key` | `note` | Only when the lookup is `unavailable`: fixed prompt text (`NO_LOCAL_ADVISORY_NOTE`), the local table has no row, which is not evidence that the CVE does not exist | - | - |
| `key` | `package_match` | Whether the finding's package is one the advisory names: true, false, or null when nothing was compared | - | - |
| `key` | `same_group_different_artifact` | Whether the advisory package shares the finding's Maven group (a boolean) | - | - |
| `key` | `source` | Where the answer came from: `local_advisory_database` when the local table had the advisory, else the fixed label `github_advisory_database` (nothing is fetched from GitHub) | - | - |
| `key` | `umbrella_details` | The umbrella relation found, or null | - | - |
| `key` | `umbrella_details.direction` | `target_is_umbrella` or `advisory_is_umbrella` | - | - |
| `key` | `umbrella_details.matched_advisory_package` | The other package of the relation | no | - |
| `key` | `umbrella_details.umbrella_package` | The umbrella package's name | no | - |
| `key` | `umbrella_match` | Whether the finding's package and an advisory package are a known umbrella and its module | - | - |
| `return` | `no_advisory_source_evidence(...)` | An OS package gets the dictionary of the next table instead of this one | - | - |

#### `advisory_evidence_service.no_advisory_source_evidence`

The dictionary of an operating-system package (ADV-23): the same keys as above, with fixed values, plus `note`, `operating_system` and `vendor_fix_status`.

| Kind | Source | What it carries | Masked | Bound |
|---|---|---|---|---|
| `key` | `advisory_ids` | Fixed: an empty list | - | - |
| `key` | `advisory_urls` | Fixed: an empty list | - | - |
| `key` | `affected_packages` | Fixed: an empty list | - | - |
| `key` | `cve` | The finding's CVE id, normalised | - | - |
| `key` | `ecosystem` | The ecosystem the finding's package resolved to | - | - |
| `key` | `fetched_at` | Fixed: null | - | - |
| `key` | `finding_package` | The finding's package name | no | - |
| `key` | `lookup_status` | Fixed: `no_advisory_source` | - | - |
| `key` | `machine_verified_package_mismatch` | Fixed: false | - | - |
| `key` | `note` | Fixed prompt text (`NO_ADVISORY_SOURCE_NOTE`): no distribution advisories are loaded, so nothing was compared | - | - |
| `key` | `operating_system` | The operating system of the image the finding is in; only when the call passes the finding | - | - |
| `key` | `operating_system.family` | Distribution family (debian, alpine ...) | - | - |
| `key` | `operating_system.release` | Distribution release | - | - |
| `key` | `package_match` | Fixed: null | - | - |
| `key` | `same_group_different_artifact` | Fixed: false | - | - |
| `key` | `source` | Fixed: `none` | - | - |
| `key` | `umbrella_details` | Fixed: null | - | - |
| `key` | `umbrella_match` | Fixed: false | - | - |
| `key` | `vendor_fix_status` | The distribution's own fix status, as the scanner reported it | no | - |
| `attr` | `finding.vendor_fix_status` | The distribution's own fix status, as the scanner reported it | - | - |
| `call` | `finding_os(finding)` | Reads the finding's operating system (family and release) for `operating_system` | - | - |

#### `advisory_evidence_service.content_check_evidence`

The `content_check` block: the stored comparison of the artifact's files with the advisory packages' files. Only the keys below are copied from the stored rows; the stored file-name sample (`shared_sample`) and ranges are not.

| Kind | Source | What it carries | Masked | Bound |
|---|---|---|---|---|
| `key` | `meanings` | Explanations of the outcome, basis and result names that occur | - | - |
| `key` | `meanings.*` | Fixed prompt text (the module's `CONTENT_*_MEANINGS` tables), keyed by the name it explains | - | - |
| `key` | `packages` | One entry for each advisory package compared with the artifact | - | - |
| `key` | `packages[].advisory_entries` | Number of code files of the advisory package (a number) | - | - |
| `key` | `packages[].advisory_holds` | Why the advisory package's files could not be read (a code) | - | - |
| `key` | `packages[].advisory_package` | The advisory package's name | no | - |
| `key` | `packages[].advisory_version` | The version of that package that was compared | no | - |
| `key` | `packages[].advisory_version_basis` | How that version was chosen (a code), only for a pair that was compared | - | - |
| `key` | `packages[].finding_entries` | Number of code files of the artifact (a number) | - | - |
| `key` | `packages[].finding_holds` | Why the artifact's files could not be read (a code) | - | - |
| `key` | `packages[].missing` | Which side's file list was missing (`finding` or `advisory`) | - | - |
| `key` | `packages[].outcome` | Comparison outcome (a code: `disjoint`, `bundled`, `partial` ...) | - | - |
| `key` | `packages[].packaging` | How the artifact is packaged (a code such as `pom`) | - | - |
| `key` | `packages[].shared` | Number of files the two have in common (a number, no file names) | - | - |
| `key` | `packages[].vulnerable_versions_published` | Whether vulnerable versions of that package are published (a code), only for a pair that was compared | - | - |
| `key` | `result` | `carries_code`, `partial`, `absent` or `undecided` | - | - |
| `attr` | `verdict.content_advisory_fingerprint` | Read to check the stored result is current; not sent | - | - |
| `attr` | `verdict.content_evidence` | The stored comparison of the artifact's files with each advisory package's files; only the keys listed below are copied | - | - |
| `attr` | `verdict.content_result` | The stored aggregate result | - | - |
| `attr` | `verdict.verdict` | Read to decide whether the check applies; not sent | - | - |

#### `advisory_evidence_service.cve_record_evidence`

The `cve_record` block (FREV-01): what this installation holds about the CVE, labelled by source. Public CVE data only; the finding's own description is read to detect a copy, never sent. A source is `independent` when it is not a scanner's own copy.

| Kind | Source | What it carries | Masked | Bound |
|---|---|---|---|---|
| `key` | `sources` | The sources that hold a record of the CVE, one entry each | - | - |
| `key` | `sources[].source` | The source name (`nvd`, `kev`, `advisory:<id>`, `trivy`, `dependency_check`, `osv_scanner:<id>`) | - | - |
| `key` | `sources[].independent` | Whether that source is independent of the scanner (false for a scanner copy and for any unknown name) | - | - |
| `key` | `description` | The merged description, with the source it came from; null when no source has one | - | - |
| `key` | `description.text` | The description text, cut to the bound | no | `CVE_RECORD_DESCRIPTION_CHARS` |
| `key` | `description.source` | The source of the text | - | - |
| `key` | `description.provider` | Who wrote it inside that source, or null | - | - |
| `key` | `description.independent` | Whether the source is independent of the scanner | - | - |
| `key` | `description.same_as_finding_description` | `true` only when the text is the finding's own description copied from the scanner | - | - |
| `key` | `cvss` | The merged CVSS entries, primary first, cut to the bound | - | `CVE_RECORD_MAX_CVSS` |
| `key` | `cvss[].version` | CVSS version of the entry (a code) | - | - |
| `key` | `cvss[].score` | The base score (a number) | - | - |
| `key` | `cvss[].severity` | The severity label of the score, or null | - | - |
| `key` | `cvss[].vector` | The CVSS vector string, or null | - | - |
| `key` | `cvss[].provider` | Who published the entry (for example a CNA name), or null | - | - |
| `key` | `cvss[].sources` | The sources that published this entry | - | - |
| `key` | `cvss[].primary` | Whether the entry is the primary score of the record | - | - |
| `key` | `cvss[].independent` | Whether any of its sources is independent of the scanner | - | - |
| `key` | `cvss[].score_computed` | `true` only when the score was computed from the vector, not published | - | - |
| `key` | `cwe_ids` | The weakness ids of the record, one entry each | - | - |
| `key` | `cwe_ids[].id` | The CWE id (a code) | - | - |
| `key` | `cwe_ids[].sources` | The sources that name it | - | - |
| `key` | `cwe_ids[].independent` | Whether any of them is independent of the scanner | - | - |
| `key` | `references` | The reference links of the record, cut to the bound | - | `CVE_RECORD_MAX_REFERENCES` |
| `key` | `references[].url` | The link, cut to its own bound | no | `_CVE_RECORD_URL_CHARS` |
| `key` | `references[].sources` | The sources that list it | - | - |
| `key` | `published_at` | When the CVE was published, with the source of the date; null when unknown | - | - |
| `key` | `published_at.value` | The date, ISO text | - | - |
| `key` | `published_at.source` | The source of the date | - | - |
| `key` | `published_at.independent` | Whether that source is independent of the scanner | - | - |
| `key` | `modified_at` | When the record was last modified, with the source of the date; null when unknown | - | - |
| `key` | `modified_at.value` | The date, ISO text | - | - |
| `key` | `modified_at.source` | The source of the date | - | - |
| `key` | `modified_at.independent` | Whether that source is independent of the scanner | - | - |
| `key` | `epss` | The EPSS probability from the stored threat intel; null when none | - | - |
| `key` | `epss.score` | The EPSS score (a number) | - | - |
| `key` | `epss.as_of` | The date the stored value was last updated | - | - |
| `key` | `epss.source` | Fixed: `epss` | - | - |
| `key` | `epss.independent` | Fixed: `true` | - | - |
| `key` | `kev` | The CISA KEV listing from the stored threat intel; null when there is no intel row | - | - |
| `key` | `kev.listed` | Whether the CVE is listed in KEV | - | - |
| `key` | `kev.date_added` | The date it was added, only when listed | - | - |
| `key` | `kev.source` | Fixed: `kev` | - | - |
| `key` | `kev.independent` | Fixed: `true` | - | - |
| `key` | `note` | Fixed prompt text (`CVE_RECORD_NOTE`): what a scanner-source record is worth | - | - |
| `attr` | `finding.description` | Read only to mark `same_as_finding_description`; not sent | - | - |

#### `advisory_evidence_service.cve_record_bounds`

The keys and size bounds of the `cve_record` block.

| Kind | Source | What it carries | Masked | Bound |
|---|---|---|---|---|
| `const` | `CVE_RECORD_KEYS = ('sources', 'description', 'cvss', 'cwe_ids', 'references', 'published_at', 'modified_at', 'epss', 'kev', 'note')` | The top-level keys of the block, as the prompt inventory reads them | - | - |
| `const` | `CVE_RECORD_DESCRIPTION_CHARS = 600` | The description's size bound, in characters | - | - |
| `const` | `CVE_RECORD_MAX_CVSS = 5` | How many CVSS entries are sent at most | - | - |
| `const` | `CVE_RECORD_MAX_REFERENCES = 10` | How many reference links are sent at most | - | - |
| `const` | `_CVE_RECORD_URL_CHARS = 200` | The size bound of one reference link, in characters | - | - |

#### `cpe_check_service.evidence_for_ai`

The `cpe` block, from the stored verdict row of the finding. Absent for a finding the check has not examined and for a machine-verified package mismatch.

| Kind | Source | What it carries | Masked | Bound |
|---|---|---|---|---|
| `key` | `basis` | Reason codes behind the result (a list of codes) | - | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `checked_at` | When the check ran (ISO 8601) | - | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `conflicts` | Reason codes in conflict with the result (a list of codes) | - | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `dc` | What the scanner (Dependency-Check) matched | - | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `dc.confidence` | The scanner's confidence in the first CPE (a code) | - | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `dc.cpe` | The first CPE the scanner matched (`cpe:2.3:a:vendor:product:version ...`) | no | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `dc.ossindex_claim` | The scanner's OSS Index claim, as stored | - | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `dc.source` | The scanner's vulnerability source (for example `NVD`) | - | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `fix_boundary` | Whether the package's own releases show the fix | - | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `fix_boundary.boundaries` | At most 6 fix boundaries of the package's releases | - | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `fix_boundary.boundaries[].code_identical` | Whether the code of the two releases is identical (a boolean or null) | - | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `fix_boundary.boundaries[].deps_identical` | Whether their dependencies are identical (a boolean or null) | - | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `fix_boundary.boundaries[].from` | The release before the boundary | no | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `fix_boundary.boundaries[].resources_identical` | Whether their resources are identical (a boolean or null) | - | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `fix_boundary.boundaries[].state` | The comparison state (a code) | - | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `fix_boundary.boundaries[].to` | The release at the boundary | no | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `fix_boundary.control` | The control package check, passed on whole: see `cpe_check_service._control_evidence` | - | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `fix_boundary.independent` | Number of boundaries that are independent evidence (a number) | - | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `fix_boundary.observable` | Number of observable fix boundaries (a number) | - | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `history` | The product-history context; absent when the row has none: see `cpe_check_service._history_for_ai` | - | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `nvd` | What NVD says about the CVE | - | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `nvd.basis` | Which NVD data the ranges rest on (a code) | - | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `nvd.last_modified` | When NVD last changed the record | - | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `nvd.products` | At most 5 `vendor:product` names NVD ties to the CVE (public NVD data) | no | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `nvd.ranges` | At most 6 affected version ranges of those products (start, end, kind, exact; public NVD data) | no | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `nvd.status` | NVD's analysis status of the CVE (a code) | - | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `payload_clean` | Whether the check found the registry release's payload clean (a boolean or null) | - | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `repo` | Upstream repository identifiers | - | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `repo.cve` | At most 3 repositories the CVE's references, patches or CNA record name | no | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `repo.cve[].basis` | Where the CVE names it (a code) | - | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `repo.cve[].repo` | A repository the CVE names (`host/org/repo`) | no | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `repo.package` | The package's first repository from its own metadata, passed on whole: `repo` (`host/org/repo`) and `basis` (see `cpe_artifact_service.repo_entries`) | no | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `repo.relation` | `differs`, `shared` or null: whether the package's repository is among the CVE's | - | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `result` | The check's result (a code: `supported`, `refuted`, `conflict` ...) | - | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `rule_version` | Version of the check's rules | - | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `scheme` | How comparable the version schemes are | - | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `scheme.boundary` | Version scheme classes of the boundaries (codes) | - | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `scheme.package` | Version scheme class of the package (a code) | - | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `supporting` | Reason codes that argue for the match (a list of codes) | - | `AI_EVIDENCE_MAX_CHARS` |
| `nested` | `fix_boundary.boundaries` | Trimmed in place to fit the bound; adds no key | - | `AI_EVIDENCE_MAX_CHARS` |
| `nested` | `history.ecosystems` | Trimmed in place to fit the bound; adds no key | - | `AI_EVIDENCE_MAX_CHARS` |
| `nested` | `nvd.ranges` | Trimmed in place to fit the bound; adds no key | - | `AI_EVIDENCE_MAX_CHARS` |
| `attr` | `finding.advisory_verdict` | The finding's stored advisory verdict row | - | - |
| `attr` | `verdict.cpe_basis` | The stored basis: reason codes | - | - |
| `attr` | `verdict.cpe_checked_at` | When the check ran | - | - |
| `attr` | `verdict.cpe_evidence` | The stored evidence the block is copied from | - | - |
| `attr` | `verdict.cpe_result` | The stored result | - | - |

#### `cpe_check_service._history_for_ai`

The `history` part of the `cpe` block: the product-history context (CPE-02-F4).

| Kind | Source | What it carries | Masked | Bound |
|---|---|---|---|---|
| `key` | `as_of` | Date of the NVD data the history rests on | - | `HISTORY_AI_MAX_CHARS` |
| `key` | `cna_ecosystems` | A map of ecosystem name to number of CVEs; its keys are ecosystem names (not locked key by key) | - | `HISTORY_AI_MAX_CHARS` |
| `key` | `ecosystems` | At most 2 ecosystems the other CVEs' advisories name | - | `HISTORY_AI_MAX_CHARS` |
| `key` | `ecosystems[].cves` | Number of the other CVEs in that ecosystem (a number) | - | `HISTORY_AI_MAX_CHARS` |
| `key` | `ecosystems[].ecosystem` | The ecosystem | - | `HISTORY_AI_MAX_CHARS` |
| `key` | `ecosystems[].packages` | At most 2 package names those advisories name (public ecosystem packages) | no | `HISTORY_AI_MAX_CHARS` |
| `key` | `other_cves` | Number of other CVEs NVD ties to the product (a number) | - | `HISTORY_AI_MAX_CHARS` |
| `key` | `own_ecosystem_cves` | Number of the other CVEs in the finding's own ecosystem (a number) | - | `HISTORY_AI_MAX_CHARS` |
| `key` | `own_package_cves` | Number of the other CVEs naming the finding's own package (a number) | - | `HISTORY_AI_MAX_CHARS` |
| `key` | `reading` | The history's reading (a code: `foreign_ecosystem`, `own_ecosystem`, `mixed` ...) | - | `HISTORY_AI_MAX_CHARS` |
| `key` | `with_advisory` | Number of those with a local advisory (a number) | - | `HISTORY_AI_MAX_CHARS` |

#### `cpe_check_service._control_evidence`

`fix_boundary.control`, passed on whole into the `cpe` block.

| Kind | Source | What it carries | Masked | Bound |
|---|---|---|---|---|
| `key` | `aligned` | At most 6 alignment records (the version searched for as `boundary`, `published`, `rule`; release versions and a code; items not locked key by key), only when there were some | no | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `ambiguous` | At most 6 alignment records of ambiguous boundaries (`boundary`, `candidates`, `rule`; items not locked key by key), only when there were some | no | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `package` | The control package: another package of the same project whose releases were compared | no | `AI_EVIDENCE_MAX_CHARS` |
| `key` | `state` | The control comparison's state (a code) | - | `AI_EVIDENCE_MAX_CHARS` |

#### `cpe_artifact_service.repo_entries`

The entries of `repo.package`, passed on whole into the `cpe` block: the keys of every dictionary of this module that holds a `repo`.

| Kind | Source | What it carries | Masked | Bound |
|---|---|---|---|---|
| `key` | `basis` | Where the package names it (`pom_scm`, `pom_url`, `wheel_metadata`, `wheel_home_page`, `npm_repository`) | - | - |
| `key` | `repo` | A source repository named by the package's metadata, `host/org/repo` | no | - |

#### `cpe_check_service.bounds`

The size bounds of the `cpe` block.

| Kind | Source | What it carries | Masked | Bound |
|---|---|---|---|---|
| `const` | `AI_EVIDENCE_MAX_CHARS = 2000` | The `cpe` block's size bound, in characters of JSON; a block still over it is cut further, and left out when even that is not enough | - | - |
| `const` | `HISTORY_AI_MAX_CHARS = 400` | The `history` part's size bound, in characters of JSON | - | - |

### 8.2 The parser helper's prompt (PARSE-14)

The flow `parser_builder` (`raw_completion`) asks the model to write a parser definition for a scanner report the
administrator uploaded. The model receives fixed instructions, the closed vocabulary of the definition, and a skeleton of
the sample report, and nothing else from the report; in a repair round also its own previous definition and the problems
found when it was checked (validation messages and numbers, never report values). The skeleton is made by
`parser_builder_service.skeleton`: the key names, element names, attribute names and column names of the sample with
their types and counts, and example values only under a key that names an enumeration (`EXAMPLE_KEY_SUFFIXES`) and only
in the shape of a short code (`HIGH`, `CWE-79`). Every other value is replaced by a placeholder of its type
(`<string len=N>`, `<int>`, `<float>`, `<text len=N>`, `<url>`, `<path>`, `<path:line>`, `<email>`, `<ip>`,
`<host>`, `<date>`, `<uuid>`, `<redacted>`). The redaction works by construction, not by recognising secret shapes as the redaction above does, so a
secret is not sent wherever it sits. The names are the exception: a key, element, attribute or column name is shown as it
is unless it is address-shaped, longer than `SKELETON_KEY_WIDTH` or holds control characters, so a map keyed by a short
plain name (a package name, a rule id) shows those names.

The lock reads the prompt functions (what they interpolate and join), the call that sends the prompt, the skeleton writer
(every line it appends, every expression it interpolates, every call that turns a report value into text), the redactor
(every return and every condition) and the constants that decide how much is shown. A new kind of output, a new line in the
skeleton, a loosened rule or a changed constant is a new or a missing row and fails until the row is reviewed. Not locked:
the fixed instruction text and the vocabulary text, the wording of the validation messages in a repair round, and
`address_kind` (it only chooses which placeholder a value gets; a value it does not recognise gets `<string len=N>`).
In these tables `Masked` is `yes (Redactor.value)` or `yes (Redactor.key)` only on a return that is a placeholder (a
value replaced by its type or length, a key by its kind or length), and the test checks that rule. A return or a line that
passes the report's own value on (a kept code, a boolean, a name) is `no`.

#### `parser_builder_prompt.build_prompt`

The first prompt.

| Kind | Source | What it carries | Masked | Bound |
|---|---|---|---|---|
| `attr` | `skeleton.format` | The file format: `json`, `xml` or `csv` | - | - |
| `attr` | `skeleton.samples` | How many example values per key the skeleton shows (a number) | - | - |
| `param` | `skeleton` | The skeleton of the sample report (see `parser_builder_service.Skeleton`) | - | - |
| `expr` | `skeleton.format` | The file format | - | - |
| `expr` | `skeleton.samples` | How many example values per key | - | - |
| `part` | `SYSTEM` | Fixed instruction text | - | - |
| `part` | `_skeleton_block(skeleton)` | The skeleton between `<<<DATA` and `>>>` (see `_skeleton_block`) | - | - |
| `part` | `vocabulary()` | The closed vocabulary of the parser definition, built from the schema's own tables (fixed text) | - | - |

#### `parser_builder_prompt.build_repair_prompt`

A repair round.

| Kind | Source | What it carries | Masked | Bound |
|---|---|---|---|---|
| `attr` | `skeleton.format` | The file format | - | - |
| `param` | `previous` | The model's own previous definition (its answer, not report data) | - | - |
| `param` | `problems` | What was wrong with it: validation messages and dry-run numbers, never report values | - | - |
| `param` | `skeleton` | The same skeleton as before | - | - |
| `expr` | `p` | One problem line, cut to 300 characters | - | - |
| `expr` | `skeleton.format` | The file format | - | - |
| `part` | `'\n'.join((f'- {p}' for p in problems)) or '- (none named)'` | The problem lines | - | - |
| `part` | `SYSTEM` | Fixed instruction text | - | - |
| `part` | `_skeleton_block(skeleton)` | The skeleton | - | - |
| `part` | `previous_text` | The previous definition as JSON, or a fixed sentence when there was none | - | - |
| `part` | `vocabulary()` | The closed vocabulary (fixed text) | - | - |

#### `parser_builder_prompt._skeleton_block`

The block that carries the skeleton.

| Kind | Source | What it carries | Masked | Bound |
|---|---|---|---|---|
| `attr` | `skeleton.format` | The file format | - | - |
| `attr` | `skeleton.text` | The skeleton text: the only report data in the parser prompt | - | - |
| `param` | `skeleton` | The skeleton | - | - |
| `expr` | `skeleton.format` | The file format | - | - |
| `expr` | `skeleton.text` | The skeleton text: key, element, attribute and column names as they are (unless address-shaped, long or with control characters), types and counts, placeholders for values, and example values as they are under example keys in the shape of a short code | no | `SKELETON_MAX_BYTES` |

#### `parser_builder_service.propose`

What `propose` sends. `complete` is `ai_review_service.raw_completion`.

| Kind | Source | What it carries | Masked | Bound |
|---|---|---|---|---|
| `call` | `complete(prompt, max_tokens=PROPOSAL_MAX_TOKENS)` | The call that hands the prompt to the model (`raw_completion`); nothing else is passed | - | - |
| `call` | `prompts.build_prompt(sk)` | The first prompt, built from the skeleton alone | - | - |
| `call` | `prompts.build_repair_prompt(sk, previous, problems)` | A repair round: the same skeleton, the previous definition and the problems | - | - |

#### `parser_builder_service.skeleton`

How the skeleton is made.

| Kind | Source | What it carries | Masked | Bound |
|---|---|---|---|---|
| `param` | `content` | The sample report; read, never sent | - | - |
| `param` | `filename` | The sample's file name; read, never sent | - | - |
| `param` | `fmt` | The file format | - | - |
| `param` | `internal_domain` | Accepted for older callers; not used | - | - |
| `call` | `Skeleton(format=fmt, text='', bytes=size, samples=samples, depth=depth, counts=dict(redactor.counts), hosts=redactor.counts['hosts'], steps=steps, too_large=True)` | When it does not fit even with one example and depth 4 the text is empty and the AI step is off | - | - |
| `call` | `Skeleton(format=fmt, text=text, bytes=size, samples=samples, depth=depth, counts=dict(redactor.counts), hosts=redactor.counts['hosts'], steps=steps)` | The skeleton returned when it fits | - | - |

#### `parser_builder_service.Skeleton`

The fields of a skeleton; the prompt reads `format`, `samples` and `text` only.

| Kind | Source | What it carries | Masked | Bound |
|---|---|---|---|---|
| `field` | `bytes` | Size of the text; not in the prompt | - | - |
| `field` | `counts` | How many values each rule replaced; not in the prompt | - | - |
| `field` | `depth` | Depth shown; not in the prompt | - | - |
| `field` | `format` | The file format | - | - |
| `field` | `hosts` | Number of hosts replaced; not in the prompt | - | - |
| `field` | `samples` | Examples per key | - | - |
| `field` | `steps` | The fallbacks tried; not in the prompt | - | - |
| `field` | `text` | The skeleton text (the only field the prompt carries besides `format` and `samples`) | - | - |
| `field` | `too_large` | Whether the AI step is off for this sample; not in the prompt | - | - |

#### `parser_builder_service._render_skeleton`

The writer, CSV part and entry point: every line it appends.

| Kind | Source | What it carries | Masked | Bound |
|---|---|---|---|---|
| `expr` | `', '.join(examples)` | The redacted examples | - | - |
| `expr` | `len(headers) - STRUCTURE_MAX_KEYS` | A count | - | - |
| `expr` | `len(rows)` | A count | - | - |
| `expr` | `shown if replaced else json_scalar(header)` | The column name or its placeholder | - | - |
| `append` | `'{'` | Structure punctuation | - | - |
| `append` | `'}'` | Structure punctuation | - | - |
| `append` | `f'column {(shown if replaced else json_scalar(header))}' + (f" e.g. {', '.join(examples)}" if examples else '')` | A CSV column: its name and up to 3 redacted examples | - | - |
| `append` | `f'rows: {len(rows)}'` | Number of rows of a CSV sample (a number) | - | - |
| `append` | `f'… {len(headers) - STRUCTURE_MAX_KEYS} more columns'` | Number of columns beyond the limit (a number) | - | - |
| `call` | `redactor.key(header)` | A CSV column name is shown as it is, or as a placeholder when it is data (rule 8) | - | - |

#### `parser_builder_service._SkeletonWriter._examples`

The only place example values are collected.

| Kind | Source | What it carries | Masked | Bound |
|---|---|---|---|---|
| `call` | `self.redactor.value(key, value)` | Every example value passes through the redactor; this is the only way a report value reaches the text | - | - |

#### `parser_builder_service._SkeletonWriter.json`

The writer, JSON part.

| Kind | Source | What it carries | Masked | Bound |
|---|---|---|---|---|
| `expr` | `', '.join(examples)` | The redacted examples | - | - |
| `expr` | `'\|'.join(kinds)` | The value types (`string`, `number` ...) | - | - |
| `expr` | `count` | An array length (a number) | - | - |
| `expr` | `indent` | Indentation | - | - |
| `expr` | `json_scalar(key)` | The key, quoted; a key that is data was replaced by a placeholder before (rule 8) | no | - |
| `expr` | `label` | The key part of the line | - | - |
| `expr` | `shown_key` | A placeholder for a key that is data, with its count | - | - |
| `append` | `f"{label}[{'\|'.join(kinds)} ×{count}]" + (f" e.g. {', '.join(examples)}" if examples else '')` | An array of scalars: their types, length and redacted examples | - | - |
| `append` | `f'{label}[object ×{count}] {{'` | An array of objects and its length | - | - |
| `append` | `f'{label}[object ×{count}] {{…}}'` | The same, cut at the depth limit | - | - |
| `append` | `indent + '}'` | Structure punctuation | - | - |
| `append` | `label + '{'` | Structure punctuation after the key | - | - |
| `append` | `label + '{…}'` | A nested object cut at the depth limit | - | - |
| `append` | `label + '\|'.join(kinds) + (f" e.g. {', '.join(examples)}" if examples else '')` | A scalar: its types and redacted examples | - | - |

#### `parser_builder_service._SkeletonWriter._object`

The writer, the keys of an object.

| Kind | Source | What it carries | Masked | Bound |
|---|---|---|---|---|
| `expr` | `indent` | Indentation | - | - |
| `expr` | `len(entries) - index` | A count | - | - |
| `expr` | `len(group)` | How many keys a placeholder stands for (a number) | - | - |
| `expr` | `shown` | A placeholder for keys that are data | - | - |
| `append` | `f'{indent}… {len(entries) - index} more keys'` | Number of keys beyond the limit (a number) | - | - |
| `call` | `self.redactor.key(key)` | Every key passes through the redactor: a key that is data (a path, address, e-mail, host or long name) becomes a placeholder | - | - |

#### `parser_builder_service._SkeletonWriter.xml`

The writer, XML part.

| Kind | Source | What it carries | Masked | Bound |
|---|---|---|---|---|
| `expr` | `', '.join(examples)` | The redacted examples | - | - |
| `expr` | `child_tag` | An element name that passed the redactor unchanged | - | - |
| `expr` | `count` | A count | - | - |
| `expr` | `indent` | Indentation | - | - |
| `expr` | `len(children)` | A count | - | - |
| `expr` | `shown_attr` | An attribute name or its placeholder | - | - |
| `expr` | `shown_child` | An element name or its placeholder | - | - |
| `expr` | `shown_tag` | An element name or its placeholder | - | - |
| `append` | `f'{indent}  @{shown_attr}' + (f" e.g. {', '.join(examples)}" if examples else '')` | An attribute: its name (or a placeholder) and redacted examples | - | - |
| `append` | `f'{indent}  text' + (f" e.g. {', '.join(examples)}" if examples else '')` | An element's text: redacted examples only | - | - |
| `append` | `f'{indent}  {shown_child} ×{len(children)} …' if replaced else f'{indent}  <{child_tag} ×{len(children)}> …'` | A child element cut at the depth limit: its name and count | - | - |
| `append` | `f'{indent}  … more elements'` | Fixed text | - | - |
| `append` | `f'{indent}<{shown_tag} ×{count}>' if shown_tag == tag else f'{indent}{shown_tag} ×{count}'` | An element: its name (or a placeholder) and count | - | - |
| `call` | `self.redactor.key(_local(attr))` | An attribute name passes through the redactor | - | - |
| `call` | `self.redactor.key(child_tag)` | A child element name passes through the redactor | - | - |
| `call` | `self.redactor.key(tag)` | An element name passes through the redactor | - | - |

#### `parser_builder_service.Redactor.value`

Rules 1 to 3: what becomes of a value. Every return is a row: a new kind of output is a new row.

| Kind | Source | What it carries | Masked | Bound |
|---|---|---|---|---|
| `return` | `'<int>' if isinstance(raw, int) else '<float>'` | A number's type | yes (`Redactor.value`) | - |
| `return` | `'<redacted>'` | A secret key's value | yes (`Redactor.value`) | - |
| `return` | `f'<string len={len(text)}>'` | Only the length of any other string | yes (`Redactor.value`) | - |
| `return` | `f'<text len={len(text)}>'` | Only the length of free text | yes (`Redactor.value`) | - |
| `return` | `f'<{kind}>'` | The kind of an address: `<url>`, `<path>`, `<email>`, `<ip>`, `<host>`, `<date>`, `<uuid>` | yes (`Redactor.value`) | - |
| `return` | `json_scalar(raw)` | A boolean, null, or a number under an example key, as it is (the report's value is sent) | no | - |
| `return` | `json_scalar(text)` | An empty string, or a short code under an example key (for example `HIGH`, `CWE-79`), as it is (the report's value is sent; `_keepable` decides) | no | `SKELETON_KEEP_WIDTH` |
| `cond` | `SECRET_KEY_RE.search(key)` | Rule 1: a key that names a secret shows neither value, type nor length | - | - |
| `cond` | `TEXT_KEY_RE.search(key)` | Rule 2: a key that holds free text or code shows only its length | - | - |
| `cond` | `isinstance(raw, (int, float))` | A number is its type, unless the key is an example key | - | - |
| `cond` | `isinstance(raw, bool) or raw is None` | A boolean or null carries no report data and is shown as it is | - | - |
| `cond` | `keep` | The key names an enumeration (`EXAMPLE_KEY_SUFFIXES`) | - | - |
| `cond` | `keep and _keepable(text)` | Rule 3: a value is shown as it is only under an example key and in the shape of a short code | - | - |
| `cond` | `kind is not None` | An address-shaped string is shown as its kind | - | - |
| `cond` | `text == ''` | An empty string is shown as it is | - | - |

#### `parser_builder_service.Redactor.key`

Rule 8: what becomes of a key, attribute name or CSV header.

| Kind | Source | What it carries | Masked | Bound |
|---|---|---|---|---|
| `return` | `(f"<{kind.split(':')[0]}>", True)` | The kind of the key | yes (`Redactor.key`) | - |
| `return` | `(f'<key len={len(text)}>', True)` | Only the length of the key | yes (`Redactor.key`) | - |
| `return` | `(text, False)` | A plain name (a field or column name of the scanner's format) is shown as it is | no | `SKELETON_KEY_WIDTH` |
| `cond` | `kind is not None` | A key that is an address, path, e-mail, host or date | - | - |
| `cond` | `len(text) > SKELETON_KEY_WIDTH or any((ord(ch) < 32 for ch in text))` | A key that is long or holds control characters is data, not a name | - | - |

#### `parser_builder_service._example_key`

Which keys are example keys.

| Kind | Source | What it carries | Masked | Bound |
|---|---|---|---|---|
| `return` | `bool(norm) and norm.endswith(EXAMPLE_KEY_SUFFIXES)` | A key is an example key when its name, lower-cased and without separators, ends with one of `EXAMPLE_KEY_SUFFIXES` | - | - |

#### `parser_builder_service._keepable`

Which values under an example key are kept.

| Kind | Source | What it carries | Masked | Bound |
|---|---|---|---|---|
| `return` | `False` | Not kept | - | - |
| `return` | `True` | Kept | - | - |
| `cond` | `address_kind(text) is not None` | An address-shaped value is never kept | - | - |
| `cond` | `len(token) >= 12 and re.search('[a-z]', token) and re.search('[A-Z]', token) and re.search('\\d', token)` | A mixed-case word with a digit, 12 or more characters, looks like a token and is never kept | - | - |
| `cond` | `len(token) >= 20` | A word of 20 or more characters is never kept | - | - |
| `cond` | `not text or len(text) > SKELETON_KEEP_WIDTH or (not _KEEP_RE.match(text))` | Too long, empty or not made of plain code characters | - | - |

#### `parser_builder_service.policy`

The constants that decide how much of the sample is shown.

| Kind | Source | What it carries | Masked | Bound |
|---|---|---|---|---|
| `const` | `EXAMPLE_KEY_SUFFIXES = ('severity', 'sev', 'level', 'risk', 'riskcode', 'riskdesc', 'priority', 'impact', 'likelihood', 'confidence', 'certainty', 'precision', 'status', 'state', 'type', 'kind', 'class', 'category', 'ruleid', 'checkid', 'testid', 'pluginid', 'issueid', 'cwe', 'cweid', 'cwes', 'cve', 'cveid', 'cves', 'vulnerabilityid', 'cvss', 'cvssscore', 'cvssv2', 'cvssv3', 'cvssv31', 'basescore', 'score', 'rating')` | Rule 3: the only keys whose short-code values are shown as they are | - | - |
| `const` | `SECRET_KEY_RE = '(?i)(password\|passwd\|pass\|pwd\|secret\|token\|api[_-]?key\|private[_-]?key\|auth\|cookie\|session\|credential)'` | Rule 1: keys of this shape show no value at all | - | - |
| `const` | `SKELETON_ARRAY_ITEMS = 3` | Items of one array merged into its shape | - | - |
| `const` | `SKELETON_DEPTH = 6` | Nesting depth shown | - | - |
| `const` | `SKELETON_FALLBACK_DEPTH = 4` | Nesting depth when the skeleton is still too large | - | - |
| `const` | `SKELETON_FALLBACK_SAMPLES = 1` | Example values per key when the skeleton is too large | - | - |
| `const` | `SKELETON_KEEP_WIDTH = 32` | Longest example value kept as it is | - | - |
| `const` | `SKELETON_KEY_WIDTH = 64` | Longest key shown as it is | - | - |
| `const` | `SKELETON_MAX_BYTES = 24 * 1024` | Largest skeleton text, in bytes; over it the examples drop to one per key, then the depth to 4, then the AI step is off | - | - |
| `const` | `SKELETON_SAMPLES = 3` | Example values per key | - | - |
| `const` | `STRUCTURE_MAX_KEYS = 200` | Most keys, elements or columns in a skeleton | - | - |
| `const` | `TEXT_KEY_RE = '(?i)(snippet\|code\|source\|evidence\|request\|response\|body\|payload\|stack\|trace)'` | Rule 2: keys of this shape show only the length of their value | - | - |
| `const` | `_KEEP_RE = '^[A-Za-z0-9][A-Za-z0-9 ._:+()-]*$'` | The characters a kept value may be made of | - | - |

## 9. What the gateway keeps

**No prompt and no answer is kept anywhere**: not in the Worker's memory beyond the request, not in the database, not in a
bucket, not in a log. There is no debug capture and none is added. A provider's error body is dropped unread.

What is logged, one JSON line per request: time, the request id, the customer id, the first 12 characters of the key (only for a key that exists),
path, method, flow, status, error code, model, token counts, the estimated cost (micro-dollars), duration, the provider outcome (`ok`, `status:<n>`, `timeout`, `network`,
`empty`, `malformed`), the limit and used counts, a 12 digit digest of the idempotency key, and a daily-salted digest of the client address. Never the key, the
`Authorization` header, the idempotency key itself, the address, the prompt, the answer or a provider's error text. A test sends
a marker string as the prompt through every path and finds it in no log line and no answer. When the fallback ran, the
line's `note` says `fallback_google:<outcome>` of the first attempt (for example `fallback_google:status:503`), and its token counts
and cost are the total of both attempts. While the circuit breaker skips the primary (section 10) the note is
`fallback_google:breaker_open` and only the fallback's call is counted; `breaker_probe` marks the one half-open request that tried
the primary again. These notes are the Worker's own log; the application writes none of them.

## 10. Where a prompt goes

The gateway chooses the model and the provider; the request cannot. The route for a flow names one model and an explicit list of
provider endpoints, and every request to the provider asks for zero data retention endpoints only, with no fallback to any
endpoint outside the list. The model name carries no variant suffix (such as `:floor`) that would choose the endpoint by price.
A route that is not valid, or a flow with no route, is 503 `unavailable`: a half read route table is never served. The second
route (Google Gemini API) is closed unless a switch and a recorded zero data retention approval are both set and a key exists.
The route table may name it per flow as a fallback, used only after a primary failure that is not the request's doing (a
timeout, a network error or a 5xx), at most once, never after any other status (a 4xx or a 3xx) and never after a 200 that is not
an answer: that answer was billed, and a second call would pay twice for one review. One reservation and one count cover both
attempts. This fallback is the Worker's; the application's own provider chain is a separate thing and sees only the one answer.
The switch is the Worker variable `GATEWAY_GOOGLE_ENABLED`: the route is open only when its value is exactly `1`, and it is
off by default (any other value, or none, leaves Google unreachable, whatever the route table or a key says). It is set only
after zero data retention is confirmed for Google and the data processing agreement names Google, and only together with the
Worker's circuit breaker: after three consecutive primary failures the primary is skipped for ten minutes and the fallback is
asked at once, with one probe request to the primary after that.

## 11. Decisions of parts A and B

Where the plan left a choice, and where its text disagreed with itself:

- A flow the gateway does not know is **422 `bad_request`** (the plan's table), not 400 (the plan's prose).
- `https_required` is its own code with status 403, so a client does not read it as `right_missing`.
- `licence_inactive` carries `reason` and `since` inside the `error` object, beside `code`.
- `fair_use_exceeded` and `limit_reached` give `resets_at` in the body and in `X-Secops-AI-Resets-At`.
- An answer that was paid for is served even when writing its count failed (the reservation stays, and the sweep of the counter
  counts it after five minutes; the plan's "fail closed" is about taking the capacity before the provider is called, which stays).

## 12. Decisions of part C

- `limit_reached` is **429**, as in the table of section 5 (not 402, which is `licence_inactive`), with `resets_at` in the body
  and the usage headers. A `licence` period has no `resets_at`.
- The momentary refusal described in section 6 is `rate_limited`, not `limit_reached`.
- A request whose key is already in flight does not join it (review fix F1): it is answered `rate_limited`, and a counted key is
  refused 422. No provider call is made without a reservation of the request's own.
- A reservation nobody touched for five minutes (a Worker that died between the provider call and the commit) is counted by the
  sweep, which runs every five minutes (review fix F3); counted and lost keys are forgotten after 24 hours.
- A contract with no review limit still has its reviews counted by calendar month, and answers with no period.

## 13. Decisions of part D: the cost guard rails

The numbers below are not in this document or in the code: they are the Worker variables `GATEWAY_GUARDS` and `GATEWAY_PRICES`
(strict JSON, every key required, an unknown key invalid), empty until the first live measurement gives them (plan O-G4). Empty or
invalid is **not** "no ceiling": every chat request is then 503 `unavailable` and nothing is forwarded.

- **Per request.** The output ceiling is the route's `max_tokens` (a larger request value is cut, never refused). The input
  ceiling is `request.input_tokens`, and `request.parser_builder_input_tokens` for the parser helper flow (a small prompt is its
  point); a prompt over its ceiling is 413 `too_large` before anything is reserved or forwarded. The prompt is estimated for a
  cost control, not as the application estimates it for display: ASCII text at 3.5 characters to a token, every other UTF-16
  unit as at least one token, so an astral character (two units) counts two.
- **The worst case is reserved before the provider is called.** A request takes the input estimate plus the route's
  `max_tokens`, priced at the route model, from the day's room in one atomic statement per customer and day and for the global
  total (the capacity test is in the `WHERE`, like the review counter's). The lines below are tested against what is settled
  PLUS what requests in flight hold, so requests in flight together cannot pass them. After the answer the reservation is
  replaced by the real spend. A reservation nobody settled for five minutes (a request cancelled or lost) is **charged** at its
  worst case by the guard sweep, never released. A reservation that does not fit gets the answer of the line it crossed.
- **Per customer and day (UTC).** `customer_day.tokens_soft` only warns (an alert at 80 and at 100 percent; the customer is
  served). `customer_day.tokens_hard` is the very high hold: a request whose worst case does not fit under it is 429
  `fair_use_exceeded` with `resets_at` the next UTC midnight and nothing is reserved. `customer_day.cost_micro_usd` is the
  customer's own share of the day's money, **below** `global_day.cost_micro_usd` (a set where it is not is invalid), tested the
  same way and answered the same way, so one customer cannot spend the day of the others. `customer_day.parser_builder_requests`
  is the parser helper's own daily cap, answered the same way for that flow. `customer_month.tokens_soft` warns only.
- **Global, per day.** `global_day.cost_micro_usd` is the day's ceiling of the estimated cost over all customers. A request whose
  worst case does not fit under it (spent plus reserved plus its own) is 503 `unavailable` until the next UTC midnight, without
  `resets_at`, with alerts at 50, 80 and 100 percent (the 100 percent alert is also raised when a request was refused by the
  ceiling). `GET /ai/v1/usage` is unaffected (it spends nothing). The estimate is the tokens times the price table
  (`GATEWAY_PRICES`, micro-dollars per million tokens, in and out), rounded up per answer, never an invoice. Where the provider
  reports a cost (`usage.cost` as a number) the larger of the two is charged.
- **What an answer is charged.** An answer the provider billed is spend even when it is not served. A 200 whose content is empty
  or not text is charged its reported usage (and is not a review). A timeout or a network failure after the prompt was sent is
  charged the input estimate plus the route's `max_tokens` (the provider may have finished). A 4xx or 5xx status is charged the
  input estimate. A usage figure that is absent or not a whole number is never zero: the input is the input estimate, the output
  is the route's `max_tokens`, and the log line notes `usage_unreadable`. When the fallback ran, both attempts are charged by
  these rules, and while the fallback is open the worst case reserved for a request is the sum of both attempts' worst cases (only the
  fallback's while the circuit breaker skips the primary).
- **A model without a price is refused.** A route whose model is not in the price table answers 503 for its flow, before the
  counter is touched; the other flows are served from the same table. If a provider reports serving another model, the answer is
  priced by that model when the table has it and at the dearest price of the table (each direction) when it has not, and the log
  line notes `unpriced_served_model`.
- **Kill switches.** Global: `GATEWAY_ENABLED`. Per customer: `customer.ai_disabled = 1` (migration `0006_ai_guards.sql`; the CRM
  sync never writes it, so a sync does not undo it; an operator sets it with `feed-admin ai disable|enable`). Per route: `enabled: false`. All three answer 503 `unavailable`. The day's
  global ceiling closes the service by itself in the same way.
- **Anomaly flags, not cuts.** The guard sweep sets `ai_day.flags` (`tokens_soft`, `tokens_hard`, `cost_hold`, `many_ips`,
  `high_tokens`, `many_refusals`) and raises alerts for: distinct address digests in a day, tokens per review, refusals in a day,
  a provider error rate over a percentage with a minimum number of requests, the month's soft token cap, the hard hold, the
  customer's cost share (`cost_hold`), the parser cap, and the first `limit_reached` of a period. The day's refusals are counted
  only up to the `anomaly.refusals` threshold (a refused request is not a database write once the flag is due). Nothing is cut off because of a flag; a person decides, and revoking a key is immediate.
- **Alerts have no e-mail and no webhook call.** Each alert is one row of `ai_alert` (raised once; `notified_at` is for a
  delivery that is not built yet; `feed-admin ai alerts` lists them) and one `ai_alert` log line with a kind, the customer id, the day and a few numbers.
- **What is stored** (`ai_day`, `ai_day_ip`, `ai_global`, `ai_alert`, `ai_reservation`): customer id, day, counts, token sums, the
  cost estimate, what requests in flight hold (a reservation row has a random id, the customer, the day, the flow and three
  numbers), flags, and the salted daily address digests (capped at 256 per customer and day, removed after three days). Totals and alerts
  are kept 400 days. No prompt, answer, key or address.
