"""AUD-01 part 6: what the audit evidence pack request form lists and how its answer becomes a `PackScope`.

Reads only; the request itself is `audit_evidence_pack.enqueue_pack` (through `scan_report_service.enqueue`), which asks
the K3 rule again over the projects the scope resolves to, so what the form lists is a convenience, never the check.
What it lists is `scope_options_service.options_for(user, 'report', kind='project', with_environments=True)`
(SELECTOR-STD-01 P7): for admin and sec_admin every product, project and environment; for anyone else the projects they
own, the environments of those, and a product only when they own every one of its projects (a pack of a product covers
all of them). `routes/reports.py` asks the same object `require_offered` for every ticked id.
"""
from datetime import datetime, timedelta, timezone

from sqlalchemy import or_, select

from models import db, NativeEnvironment, NativeProject
from services import audit_evidence_pack as pack
from utils.errors import N_

#: The longest "Prepared for" text, as for every other report.
PREPARED_FOR_MAX = 200

#: The period the form starts with: the last 90 days up to today, UTC, both ends included.
DEFAULT_PERIOD_DAYS = 90


def default_period(today=None):
    """`(from, to)` as ISO dates: `DEFAULT_PERIOD_DAYS` days ending today (UTC)."""
    last = today or datetime.now(timezone.utc).date()
    return (last - timedelta(days=DEFAULT_PERIOD_DAYS - 1)).isoformat(), last.isoformat()


def _ints(form, name):
    """The ids ticked under `name`; a value that is not a number is dropped (only a hand-made request has one)."""
    found = set()
    for raw in form.getlist(name):
        try:
            found.add(int(raw))
        except (TypeError, ValueError):
            continue
    return sorted(found)


def selection(form):
    """`{'product_type_id': [...], 'project_id': [...], 'environment_id': [...]}` as ticked on the form."""
    return {name: _ints(form, name) for name in ('product_type_id', 'project_id', 'environment_id')}


def scope_from_selection(chosen, session=None):
    """The `collect` scope dict for the ticked boxes. Ticking a product means all its projects, a project all its
    environments; the ticks add up. One product alone keeps the portfolio in the pack; projects alone and environments
    alone are asked as such; any mix is resolved to its environments. Nothing ticked is `PackScopeError`."""
    products, projects, environments = (chosen.get('product_type_id') or [], chosen.get('project_id') or [],
                                        chosen.get('environment_id') or [])
    if not (products or projects or environments):
        raise pack.PackScopeError(N_('Choose at least one product, project or environment.'))
    if len(products) == 1 and not projects and not environments:
        return {'product_type_id': products[0]}
    if projects and not products and not environments:
        return {'project_ids': projects}
    if environments and not products and not projects:
        return {'environment_ids': environments}
    s = session if session is not None else db.session
    condition = []
    if products:
        condition.append(NativeProject.prod_type_id.in_(products))
    if projects:
        condition.append(NativeEnvironment.product_id.in_(projects))
    if environments:
        condition.append(NativeEnvironment.id.in_(environments))
    ids = s.execute(select(NativeEnvironment.id).select_from(NativeEnvironment)
                    .join(NativeProject, NativeProject.id == NativeEnvironment.product_id)
                    .where(or_(*condition))).scalars().all()
    if not ids:
        raise pack.PackScopeError(N_('The scope holds no environment.'))
    return {'environment_ids': sorted(set(ids))}


def form_values(form, language):
    """What the posted form says, as the form shows it again after a refusal: the ticked boxes, the two dates as typed,
    the language (an unknown one is the reader's) and "Prepared for"."""
    from services.locale_service import normalize_locale
    return {'chosen': selection(form), 'period_from': (form.get('period_from') or '').strip()[:10],
            'period_to': (form.get('period_to') or '').strip()[:10],
            'language': normalize_locale(form.get('language')) or language,
            'prepared_for': (form.get('prepared_for') or '').strip()[:PREPARED_FOR_MAX]}


def pack_scope(values, session=None):
    """The `PackScope` of `form_values`: the scope (see `scope_from_selection`) and the period (UTC dates, both ends
    included, at most `EVIDENCE_PACK_MAX_DAYS`). Raises `PackScopeError`."""
    scope = scope_from_selection(values['chosen'], session=session)
    period = pack.normalize_period((values['period_from'], values['period_to']))
    return pack.PackScope(scope=scope, period=period, language=values['language'],
                          prepared_for=values['prepared_for'] or None)
