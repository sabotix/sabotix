"""The paging contract of the token API's list endpoints (owner decisions t63 and Q2/Q3, 2026-10-17).

One place for what `GET /api/v2/findings/`, `GET /api/v2/tests/` and `GET /api/v1/products/<id>/findings` share:
`limit` (1 to 1000, default 1000) and `offset` parsed with `ascii_int`, a 400 with a fixed sentence for a bad value, and
the response facts (`total`, `limit`, `offset`, `next`, `previous` in the body; `X-Total-Count`, `Link` and, without
`limit`, `Deprecation` in the headers). The caller owns the query, its order (by `id`, so pages do not overlap) and the
results key of its body.
"""
from datetime import datetime, timezone
from urllib.parse import urlencode

from flask import jsonify, request

from utils.helpers import ascii_int

PAGE_DEFAULT = 1000
PAGE_MAX = 1000

#: RFC 9745 `Deprecation` value: the structured-field date (`@` and unix seconds) the unlimited listing was deprecated,
#: 2026-10-17 00:00 UTC (0.8.17 for the v2 findings list, 0.8.18 for the v1 list and the scan list). A fixed constant:
#: it names a day in history, not "now".
DEPRECATED_HEADER = f"@{int(datetime(2026, 10, 17, tzinfo=timezone.utc).timestamp())}"


def limit_error():
    """The 400 for a `limit` that is not a whole number from 1 to `PAGE_MAX`."""
    return jsonify({"detail": f"limit must be a whole number from 1 to {PAGE_MAX}.", "field": "limit"}), 400


def page_params():
    """``(limit, offset, limit_given, error response or None)`` from the query string. A value that is not a plain
    number inside its bounds is a 400 with a fixed sentence."""
    limit_given = "limit" in request.args
    limit = PAGE_DEFAULT
    if limit_given:
        limit = ascii_int(request.args.get("limit"), minimum=1, maximum=PAGE_MAX)
        if limit is None:
            return None, None, limit_given, limit_error()
    offset = 0
    if "offset" in request.args:
        offset = ascii_int(request.args.get("offset"), minimum=0)
        if offset is None:
            return None, None, limit_given, (jsonify({
                "detail": "offset must be a whole number of 0 or more.", "field": "offset"}), 400)
    return limit, offset, limit_given, None


def page_url(limit, offset):
    """This request's address with ``limit`` and ``offset`` set and every filter kept (a relative reference)."""
    pairs = [(k, v) for k, v in request.args.items(multi=True) if k not in ("limit", "offset")]
    pairs += [("limit", str(limit)), ("offset", str(offset))]
    return f"{request.path}?{urlencode(pairs)}"


def known_total(row_count, limit, offset):
    """The total, when this page already says it (a short last page, or an empty first page); otherwise None and the
    caller counts."""
    if 0 < row_count < limit or (not row_count and offset == 0):
        return offset + row_count
    return None


def page_response(body, *, count, total, limit, offset, limit_given, noun, deprecation_href):
    """``body`` (the endpoint's own keys) with the paging keys added, as a JSON response with the paging headers.

    ``count`` is the rows in this page, ``noun`` the plural the warning names ("findings"), ``deprecation_href`` the
    address of the document section that describes the endpoint (`rel="deprecation"`, only without `limit`)."""
    has_next = offset + count < total
    next_url = page_url(limit, offset + limit) if has_next else None
    previous_url = page_url(limit, max(offset - limit, 0)) if offset > 0 else None
    body.update({"total": total, "limit": limit, "offset": offset, "next": next_url, "previous": previous_url})
    links = []
    if next_url:
        links.append(f'<{next_url}>; rel="next"')
    if previous_url:
        links.append(f'<{previous_url}>; rel="prev"')
    if not limit_given:
        links.append(f'<{deprecation_href}>; rel="deprecation"')
        if has_next:
            body["warnings"] = [
                f"No limit was sent, so this response holds the first {count} of {total} {noun}. "
                "Follow the next link, or send limit and offset, to read the rest."]
    response = jsonify(body)
    response.headers["X-Total-Count"] = str(total)
    if not limit_given:
        response.headers["Deprecation"] = DEPRECATED_HEADER
    if links:
        response.headers["Link"] = ", ".join(links)
    return response
