"""Which `n_advisory_intel` rows a reader may see (INV-03, organizer decision 2026-10-23).

`n_advisory_intel` holds two kinds of rows. The feed rows (`source` `osv`, `github_advisory`) are written by the advisory
sync. The internal rows (`source='internal'`, `advisory_id` `INT-<id>`) are copied from a published internal advisory by
`internal_advisory_service`, typed by our own staff on a zero-day morning.

An internal row is a person's early warning, not a vendor's record. It must never decide, dismiss, derive or suppress
anything: the advisory verdict (and through it the ADV-13 content dismissal), the AI evidence, the derived findings,
the cross-ecosystem FP check, suppression, the CPE check, "Fixed in", the advisory identity resolver and the feed
status counts read feed rows only. Only Inventory Watch (`inventory_match_service`, `inventory_match_common` through its
callers' filters) and the CVE page (`cve_page_service`) read internal rows.

Every reader outside that allow-list adds `feed_rows()` to its query (or wraps it with `feed_only(query)`).
`tests/test_inv_03_internal_rows_excluded.py` reads every module under `services/`, `routes/` and `utils/` and fails when
a function queries `NativeAdvisoryIntel` without it and is not on its allow-list.
"""

#: The feed sources the advisory sync fills.
FEED_SOURCES = ('osv', 'github_advisory')
#: INV-03: the rows `internal_advisory_service` copies from a published internal advisory (`INT-<id>`).
INTERNAL_SOURCE = 'internal'
INTERNAL_PREFIX = 'INT-'


def feed_rows():
    """The filter clause that keeps an `n_advisory_intel` query to feed rows: everything but `source='internal'`.

    Written as "not internal" rather than "in FEED_SOURCES" so a reader keeps every row it read before INV-03
    (`source` is NOT NULL, so the comparison never meets a NULL)."""
    from models.native import NativeAdvisoryIntel
    return NativeAdvisoryIntel.source != INTERNAL_SOURCE


def feed_only(query):
    """`query` narrowed to feed rows (`feed_rows()`)."""
    return query.filter(feed_rows())
