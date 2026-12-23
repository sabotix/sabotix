# Reading findings (API v2) {#reading-findings-api-v2}

`GET /api/v2/findings/` (token scope `read`) lists findings one page at a time. It is an
API v2 call and is still served as before, with one change: a response holds at most 1,000 findings. A request that
sends no `limit` used to receive every finding in one answer (tens of megabytes on a large installation); it now
receives the first 1,000 and a `Deprecation: @1792195200` header (RFC 9745: 17 October 2026, 00:00 UTC). Follow the `next` link to read on.

| Query parameter | Meaning |
|---|---|
| `limit` | Findings per page, a whole number from 1 to 1000. Default 1000. Another value is a `400`. |
| `offset` | How many findings to skip, 0 or more. Findings are ordered by `id`, so pages do not overlap. Default 0. |

The filters (`active`, `product_id`, `risk_level`, `min_priority`, `search`) apply before the page is cut. The body keeps
`count` (the findings in this page) and `results`, and adds `total` (all findings the filters match), `limit`, `offset`,
`next` and `previous` (a relative address, or `null`). The same facts are in headers: `X-Total-Count`, and `Link` with
`rel="next"` and `rel="prev"`. A request without `limit` also gets `rel="deprecation"` in `Link` (this page) and a
`warnings` entry when more findings remain.

```sh
# Every active finding, 1000 at a time. The token goes to curl on stdin, not on its command line.
url="${SECOPS_URL%/}/api/v2/findings/?active=true&limit=1000&offset=0"
while [ -n "$url" ]; do
  page=$(printf 'Authorization: Token %s\n' "$SECOPS_API_TOKEN" | curl --fail-with-body -sS -H @- "$url")
  printf '%s\n' "$page" | jq -c '.results[]'
  next=$(printf '%s\n' "$page" | jq -r '.next // empty')
  url=${next:+"${SECOPS_URL%/}$next"}
done
```

## Reading the project findings list (API v1) {#reading-the-project-findings-list-api-v1}

`GET /api/v1/products/<id>/findings` (token scope `read`, or a signed-in session) lists one project's findings, in every
state. It is an API v1 call and is still served as before, with the same change as the findings list above: a response
holds at most 1,000 findings. A request that sends no `limit` used to receive every finding of the project in one answer;
it now receives the first 1,000, a `Deprecation: @1792195200` header and a `rel="deprecation"` link to this section.

| Query parameter | Meaning |
|---|---|
| `limit` | Findings per page, a whole number from 1 to 1000. Default 1000. Another value is a `400`. |
| `offset` | How many findings to skip, 0 or more. Default 0. |
| `start`, `end` | Findings found on or after `start` and on or before `end` (dates, `YYYY-MM-DD`). |

The order is the one the list always had (active first, then priority, then newest), with the finding `id` as the last
key, so two pages never overlap. `start`, `end` and the projects your token may read apply before the page is cut. The
body keeps `count` (the findings in this page) and `findings`, and adds `total`, `limit`, `offset`, `next` and `previous`
(a relative address that keeps `start` and `end`, or `null`). The headers carry the same facts: `X-Total-Count`, and `Link`
with `rel="next"` and `rel="prev"`. A request without `limit` also gets a `warnings` entry when more findings remain.
A bad `limit` or `offset` is a `400` with `{"detail": ..., "field": ...}`.

```sh
# Every finding of project 42, 1000 at a time. The token goes to curl on stdin, not on its command line.
url="${SECOPS_URL%/}/api/v1/products/42/findings?limit=1000"
while [ -n "$url" ]; do
  page=$(printf 'Authorization: Token %s\n' "$SECOPS_API_TOKEN" | curl --fail-with-body -sS -H @- "$url")
  printf '%s\n' "$page" | jq -c '.findings[]'
  next=$(printf '%s\n' "$page" | jq -r '.next // empty')
  url=${next:+"${SECOPS_URL%/}$next"}
done
```

## Reading the scan list (API v2) {#reading-the-scan-list-api-v2}

`GET /api/v2/tests/` (token scope `read`) lists scans (the API calls them tests) one page at a time, with the same
change: a response holds at most 1,000 scans, and a request without `limit` receives the first 1,000 and the
`Deprecation: @1792195200` header. The query parameters `limit` and `offset` and the answer's `total`, `limit`, `offset`,
`next` and `previous`, the `X-Total-Count` and `Link` headers, the `400` for a bad value and the loop above work exactly as for
the findings list; scans are ordered by `id`, and `count` and `results` are unchanged. Only the scans of the projects
your token may read are listed. Loop on `.results[]` and `.next` instead of `.findings[]`.

## The two v1 diagnostic lists {#v1-diagnostic-lists}

`GET /api/v1/findings/orphaned-risk-accepted` and `GET /api/v1/findings/inconsistent-flags` (token scope `read`) report
at most `limit` rows. `limit` is a whole number from 1 to 1000 and defaults to 1000. Another value (0, a negative number,
more than 1000, text) is a `400` with `{"detail": ..., "field": "limit"}`; these two lists used to take `limit=0` to
mean "no limit".
