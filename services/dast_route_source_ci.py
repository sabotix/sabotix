"""DAST-04 part 5 (S3): a routing source sent from CI, `POST /api/v3/dast-route-sources/` (routes/api_v3.py).

The CI form of loading a file on a Product's DAST routing page, Suggestions tab. Nothing here parses or stores on its
own: the file goes through `dast_route_sources.parse_source` and `store_source`, so the limits, the fingerprint
("already loaded"), the supersede rule (the latest file of a (Product, kind, label) is current) and the audit row
(`dast_route_source_load`, with the token as the actor) are the page's. The row's `origin` is `ci`, its label the
uploaded file's name, and it has no `project_id`: a token is not a Project's repository, so the rows vote like a load.

Who may send: a token with the `import` scope (`require_token`, with its brute-force guard) that covers the Product
(TOK-01): all projects (the shared API key is one), a portfolio row for the Product, or at least one of the Product's
Projects (`api_token_service.allowed_project_ids`). A Product outside a narrower token's scope is the same 403 whether
it exists or not (K7); an unknown Product is a 422 with suggestions only for a token that covers everything.

`kind` is optional: the file says what it is. Sent, the file must hold it; `k8s` takes any Kubernetes routing list
and is stored as `k8s`, so a cluster dump whose list gains or loses its HTTPRoutes between two runs keeps superseding
one source (the CI recipe sends it).

The answer is counts only (`RESULT_KEYS`), never a suggestion: suggestions are for the people who may write rules, on
the page. Writes no rule.
"""
from __future__ import annotations

import dataclasses

from services import dast_route_sources as sources

#: The form fields, in the contract's order, and the one upload.
FIELDS = ('product_name', 'kind')
REQUIRED = ('product_name',)
UPLOAD = 'file'
#: The answer's keys, in order (the contract's `RouteSourceResult`).
RESULT_KEYS = ('stored', 'kind', 'entries', 'warnings', 'superseded')
#: A sent `kind` -> the kinds `parse_source` may find in the file.
KIND_ACCEPTS = {'ingress': ('ingress',), 'httproute': ('httproute',), 'k8s': ('ingress', 'httproute', 'k8s'),
                'openapi': ('openapi',)}

NOT_SCOPED = 'Token is not scoped to this product.'


class CiSourceError(Exception):
    """A submission refused before anything is written: the HTTP status and the JSON body."""

    def __init__(self, status, detail, **extra):
        super().__init__(detail)
        self.status = status
        self.body = {'detail': detail, **extra}


def _fields(form, files) -> dict:
    """The sent fields, or CiSourceError 400: an unknown field, a missing one, or the file sent as text."""
    accepted = list(FIELDS) + [UPLOAD]
    unknown = sorted((set(form) | set(files)) - set(accepted))
    if unknown:
        raise CiSourceError(400, f"Unknown field(s): {', '.join(unknown)}. Accepted: {', '.join(accepted)}.",
                            unknown_fields=unknown, accepted=accepted)
    if UPLOAD in form and UPLOAD not in files:
        raise CiSourceError(400, 'Send the file as a file upload (curl: -F file=@k8s-routes.json, with the @), not as '
                                 'text.', field=UPLOAD)
    # The Product's name is looked up exactly as sent, as the import does (TOK-01: `find_named_target`).
    values = {'product_name': form.get('product_name') or '',
              # Left out: the file says what it is. Sent empty is a value, and not one of the kinds (422).
              'kind': form['kind'].strip() if 'kind' in form else None}
    missing = [name for name in REQUIRED if not values[name].strip()]
    if UPLOAD not in files:
        missing.append(UPLOAD)
    if missing:
        raise CiSourceError(400, f"Missing field(s): {', '.join(missing)}.", missing_fields=missing)
    return values


def _kind(sent) -> str | None:
    if sent is None:
        return None
    if sent not in KIND_ACCEPTS:
        raise CiSourceError(422, f"kind must be one of {', '.join(sources.KINDS)}, or left out (the file says what it "
                                 f"is).", field='kind', accepted=list(sources.KINDS))
    return sent


def product_for(session, token, product_name):
    """The Product the token may send sources for, or CiSourceError: 403 for a Product outside a narrower token's
    scope (existing or not), 422 for an unknown one when the token covers everything."""
    from models.native import NativeProject
    from services.api_token_service import allowed_project_ids, token_allows_new_project
    from services.product_service import find_product_by_name       # letter case ignored (PRODUCT-NAME-CI-01)
    product = find_product_by_name(session, product_name)
    allowed = allowed_project_ids(token, 'import')
    if allowed is None:
        if product is None:
            from services.import_v3_service import _suggest, _suggestable_product_names
            hint = _suggest(product_name, _suggestable_product_names(session, None))
            raise CiSourceError(422, f"Product {product_name!r} does not exist; create it in the UI first, under Project management > New Product."
                                     + (f" Did you mean {', '.join(repr(h) for h in hint)}?" if hint else ''),
                                field='product_name', suggestions=hint)
        return product
    if product is not None:
        if token_allows_new_project(token, product.id, 'import'):
            return product                  # a portfolio row for this Product
        if allowed and session.query(NativeProject.id).filter(NativeProject.prod_type_id == product.id,
                                                             NativeProject.id.in_(list(allowed))).first():
            return product
    raise CiSourceError(403, NOT_SCOPED)


def _apply_kind(parsed, kind):
    """The parsed file under the sent `kind`; CiSourceError 422 when the file does not hold it."""
    if kind is None:
        return parsed
    if parsed.kind not in KIND_ACCEPTS[kind]:
        raise CiSourceError(422, f'The file holds {sources.kind_label(parsed.kind)}, not {kind}.', field='kind')
    return dataclasses.replace(parsed, kind=kind) if kind != parsed.kind else parsed


def submit(session, form, files, *, token, actor) -> tuple:
    """Parse and store one CI submission: `(body, status)`, 201 stored or 200 the same content already current.
    CiSourceError for a refused field, scope or kind; DastRouteSourceTooLarge (413) and DastRouteSourceError (400) for
    the file. The route bounds the body (`limit_request`: the declared length, then `max_content_length`) before it
    reads the form.
    Flushes; the caller commits (the audit row is in the same transaction)."""
    values = _fields(form, files)
    kind = _kind(values['kind'])
    product = product_for(session, token, values['product_name'])
    upload = files[UPLOAD]
    data = sources.read_upload(upload)
    parsed = _apply_kind(sources.parse_source(data, upload.filename or ''), kind)
    result = sources.store_source(session, product.id, parsed, label=sources.source_label(upload.filename),
                                  fingerprint=sources.fingerprint(data), actor=actor, origin='ci')
    row = result.row
    body = {'stored': not result.already_loaded, 'kind': row.kind, 'entries': row.entry_count,
            'warnings': len(row.warnings or []), 'superseded': len(result.superseded)}
    return body, (200 if result.already_loaded else 201)
