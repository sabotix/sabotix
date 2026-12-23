"""How long an import's identity and stream fields may be (IMPORT-FIELD-WIDTHS).

Each of these fields is stored in a bounded column (`String(255)`, `String(150)` ...). A value one character over the
width reaches the flush and raises `DataError`, which the API answers as an opaque 500 after the import has started.
The routes ask `first_over_limit()` before anything is resolved or written and answer a 422 that names the field and
the limit, never the value.

The widths are read from the model columns, so a migration that widens a column widens the check with it; nothing is
written down twice. A column that is not a bounded string would fail at import time of this module, not on a request.

Two tables, because the API versions name the levels differently (the same split `upload_rejection_service` documents):

* v3: `product_name` is the Product, `project_name` the Project, `environment` the Environment.
* v2: `product_type_name` is the Product, `product_name` the Project, `project_name` (else `engagement_name`) the
  Environment. v2's `environment` is not stored, so it has no width.

`repository_url` / `source_code_management_uri` is measured on the address that would be stored (`http_repository_url`
drops credentials, query and fragment; an address that is ignored is not stored and has no width to exceed).
"""
from __future__ import annotations

from collections import namedtuple

from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeTest
from utils.errors import N_

#: The sentence for a field over its width. Marked once: the API routes answer it in English (`too_long_sentence`), the
#: UI and manual-scan path raise it as a `LocalizedError` (`import_service.FieldTooLongError`) and show it translated.
TOO_LONG_MSGID = N_('%(field)s is longer than the %(limit)s characters it may have.')

#: `field` is the name the client sent, `column` the model column the value lands in, `strip` whether the import
#: stores the value stripped (so surrounding blanks do not count against the width).
FieldLimit = namedtuple('FieldLimit', 'field column strip')

V3_LIMITS = (
    FieldLimit('product_name', NativeProduct.__table__.c.name, True),
    FieldLimit('project_name', NativeProject.__table__.c.name, True),
    FieldLimit('environment', NativeEnvironment.__table__.c.name, True),
    FieldLimit('test_title', NativeTest.__table__.c.title, True),
    FieldLimit('service', NativeTest.__table__.c.service, True),
    FieldLimit('branch_tag', NativeTest.__table__.c.branch_tag, True),
    FieldLimit('commit_hash', NativeTest.__table__.c.commit_hash, True),
    FieldLimit('build_id', NativeTest.__table__.c.build_id, True),
    FieldLimit('version', NativeTest.__table__.c.version, True),
    FieldLimit('repository_url', NativeEnvironment.__table__.c.source_code_management_uri, False),
)

V2_LIMITS = (
    FieldLimit('product_type_name', NativeProduct.__table__.c.name, False),
    FieldLimit('product_name', NativeProject.__table__.c.name, False),
    FieldLimit('project_name', NativeEnvironment.__table__.c.name, False),
    FieldLimit('engagement_name', NativeEnvironment.__table__.c.name, False),
    FieldLimit('test_title', NativeTest.__table__.c.title, True),
    FieldLimit('service', NativeTest.__table__.c.service, True),
    FieldLimit('branch_tag', NativeTest.__table__.c.branch_tag, True),
    FieldLimit('commit_hash', NativeTest.__table__.c.commit_hash, False),
    FieldLimit('build_id', NativeTest.__table__.c.build_id, False),
    FieldLimit('version', NativeTest.__table__.c.version, False),
    FieldLimit('source_code_management_uri', NativeEnvironment.__table__.c.source_code_management_uri, False),
)


def width(limit: FieldLimit) -> int:
    return limit.column.type.length


for _table in (V2_LIMITS, V3_LIMITS):
    for _limit in _table:
        assert isinstance(width(_limit), int), f'{_limit.field} is not a bounded string column'


def too_long_sentence(field: str, limit: int) -> str:
    """The English sentence an API answers with: the field and the width, never the value."""
    return TOO_LONG_MSGID % {'field': field, 'limit': limit}


def first_over_limit(limits, values) -> tuple[str, int] | None:
    """`(field, width)` of the first field in `limits` whose value in `values` (a mapping of field name to the text
    that would be stored) is longer than its column, or None. Absent, None and non-text values are skipped: a missing
    field is another check's business."""
    for limit in limits:
        value = values.get(limit.field)
        if not isinstance(value, str):
            continue
        length = len(value.strip() if limit.strip else value)
        if length > width(limit):
            return limit.field, width(limit)
    return None
