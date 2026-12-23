"""ISSUE-AUTOBIND-01 part B: the rollout preview behind `/config/issue-targets`.

Before an administrator turns `ISSUE_AUTO_TARGET_ENABLED` on, this module answers "where would each Project's new
issues go" for every Project at once: the Project, its Product, its repository addresses, the target the resolution
gives, the layer that gave it and the problem when there is none. It is a read: nothing is written, no setting, no
binding, no audit row (plan §8, Q4 a).

- `build(...)`: the page's data. `issue_target_service.resolve_targets(preview=True)` is called once for every
  Project; the Project list is one more statement and the saved connections one more (so a binding row's connection is
  already in the session). The count does not grow with the number of Projects (`tests/test_issue_autobind_b_preview.py`
  holds the ceiling). The filters (layer, problem, text) are applied in Python to rows already read.
- `run_checks(rows)`: **Check targets**. One `issue_binding_service.validate_target` per distinct
  `(connection, target)` pair of the rows given, live, one after the other, through the connection's own tracker
  client (its timeouts), at most `CHECK_LIMIT` pairs in one request and no longer than `CHECK_BUDGET_SECONDS` in all.
  A pair the limit or the budget left out is `not_checked`, never silently dropped. The answer is a `Check` per pair:
  the fixed sentence of the reason (`REASON_TEXT`), never the tracker's own words (SEC-10); an exception becomes a
  reference (`utils/errors.py`). Nothing is stored, so the answer lives in the response that asked.
"""
import logging
import time
from dataclasses import dataclass, field

from flask_babel import gettext
from utils.errors import N_, log_internal_error

from services import issue_binding_service as bindings
from services import issue_target_approval_service as approvals
from services import issue_target_service as targets

logger = logging.getLogger(__name__)

#: At most this many distinct (connection, target) pairs are read from their trackers in one request (plan §8).
CHECK_LIMIT = 150
#: The request stops asking after this long (gunicorn's worker timeout is 120 s): the rest is `not_checked`.
CHECK_BUDGET_SECONDS = 80

LAYERS = (targets.LAYER_PROJECT, targets.LAYER_PRODUCT, targets.LAYER_INSTALLATION, targets.LAYER_AUTOMATIC,
          targets.LAYER_NONE)

#: The layer chip of a row (English msgids; the page translates) and its dot colour (a design token).
LAYER_CHIPS = {
    targets.LAYER_PROJECT: (N_('Chosen here'), 'var(--accent)'),
    targets.LAYER_PRODUCT: (N_('From Product default'), 'var(--sev-low)'),
    targets.LAYER_INSTALLATION: (N_('From installation default'), 'var(--sev-low)'),
    targets.LAYER_AUTOMATIC: (N_('Automatic'), 'var(--ok)'),
    targets.LAYER_NONE: (N_('No target'), 'var(--ink-3)'),
}

#: ISSUE-AUTOBIND-01 part D (plan 6.4): the chip of a Project row whose target is neither on the approved list nor the
#: Project's own repository. It keeps working; the mark only tells the administrator.
CHOSEN_OFF_LIST_CHIP = (N_('Chosen here (target not approved)'), 'var(--sev-medium)')

#: The counter boxes' and the layer filter's names for a layer.
LAYER_NAMES = {
    targets.LAYER_PROJECT: N_('Chosen on the project'),
    targets.LAYER_PRODUCT: N_('From a Product default'),
    targets.LAYER_INSTALLATION: N_('From the installation default'),
    targets.LAYER_AUTOMATIC: N_('Automatic from the repository'),
    targets.LAYER_NONE: N_('No target'),
}

#: The problems a row can show, in the filter's order. `switched_off` is not one: it is the page's own band, and it
#: would repeat on every automatic row.
PROBLEMS = (targets.PROBLEM_NO_ADDRESS, targets.PROBLEM_NO_CONNECTION, targets.PROBLEM_CONNECTION_DISABLED,
            targets.PROBLEM_ISSUES_OFF, targets.PROBLEM_NOT_AUTOMATIC, targets.PROBLEM_NOT_A_TARGET,
            targets.PROBLEM_AMBIGUOUS, targets.PROBLEM_DISABLED, targets.PROBLEM_DEFAULT_DISABLED)

#: The problem filter's short names (the full sentence is the row's own text).
PROBLEM_SHORT = {
    targets.PROBLEM_NO_ADDRESS: N_('No repository address'),
    targets.PROBLEM_NO_CONNECTION: N_('Host without a connection'),
    targets.PROBLEM_CONNECTION_DISABLED: N_('Connection disabled'),
    targets.PROBLEM_ISSUES_OFF: N_('Issues off for the connection'),
    targets.PROBLEM_NOT_AUTOMATIC: N_('Not derived on this provider yet'),
    targets.PROBLEM_NOT_A_TARGET: N_('Address is not a project path'),
    targets.PROBLEM_AMBIGUOUS: N_('Different repositories'),
    targets.PROBLEM_DISABLED: N_('Target disabled'),
    targets.PROBLEM_DEFAULT_DISABLED: N_('Default target disabled'),
}


def layer_name(layer):
    """The counter box's and the layer filter's name for `layer`, in the reader's language."""
    return gettext(LAYER_NAMES[layer])


def layer_chip(layer, off_list=False):
    """(label, dot colour) of a row's layer chip, translated. `off_list`: a Project row on a target nobody approved."""
    label, dot = CHOSEN_OFF_LIST_CHIP if off_list and layer == targets.LAYER_PROJECT else LAYER_CHIPS[layer]
    return gettext(label), dot


def problem_short(code):
    """The problem filter's short name for `code`, in the reader's language."""
    return gettext(PROBLEM_SHORT[code])


#: The repository visibilities a tracker names; any other word never reaches the page.
VISIBILITIES = ('private', 'internal', 'public')

#: What a pair the check did not read says (the limit's sentence takes `max`).
NOT_CHECKED_LIMIT = N_('Not checked: at most %(max)s targets are read in one request. Filter the list and check again.')
NOT_CHECKED_BUDGET = N_('Not checked: the request ran out of time. Filter the list and check again.')


@dataclass(frozen=True)
class Row:
    """One Project of the preview. `pair` is the key of the (connection, target) the Check reads, None without a
    target. `target_ref`/`connection` are filled whenever the resolution found a target, switched off or not."""
    project_id: int
    name: str
    product: str
    environments: int
    addresses: tuple
    layer: str
    problem: str | None
    target_ref: str | None
    connection_name: str | None
    provider: str | None
    pair: tuple | None
    connection_id: int | None
    #: A Project's own row on a target that is not on the approved list and is not the Project's repository.
    off_list: bool = False

    @property
    def problem_text(self):
        return targets.problem_sentence(self.problem) if self.problem else ''


@dataclass(frozen=True)
class Check:
    """What one tracker said about one pair. `state`: 'ok', 'warning' (reachable, with a caution), 'failed' (the
    tracker's reason, a fixed sentence), 'error' (the check itself failed; `reference` names the log line) or
    'not_checked'. `text` is a fixed sentence (translated when built)."""
    state: str
    text: str = ''
    facts: tuple = ()
    reference: str | None = None


@dataclass
class Preview:
    rows: list = field(default_factory=list)       # every Project, by name
    shown: list = field(default_factory=list)      # the rows the filters keep
    counts: dict = field(default_factory=dict)     # layer -> number of Projects (unfiltered)
    problem_counts: dict = field(default_factory=dict)
    total: int = 0
    switch_on: bool = False


def clean_filters(layer=None, problem=None, q=None):
    """The filters as the page uses them: an unknown layer or problem is no filter (a typed address never errors)."""
    layer = layer if layer in LAYERS else ''
    problem = problem if problem in PROBLEMS else ''
    return layer, problem, (q or '').strip()[:100]


def _row_of(project_id, name, product, environments, addresses, resolved, off_list=False):
    target = resolved.target
    problem = None if resolved.problem == targets.PROBLEM_SWITCHED_OFF else resolved.problem
    ref = target.ref if target is not None else None
    connection = target.connection if target is not None else None
    pair = (connection.id, ref.casefold()) if connection is not None and getattr(connection, 'id', None) else None
    return Row(project_id=project_id, name=name, product=product or '', environments=environments or 0,
               addresses=tuple(addresses or ()), layer=resolved.layer, problem=problem, target_ref=ref,
               connection_name=connection.name if connection is not None else None,
               provider=connection.provider if connection is not None else None, pair=pair,
               connection_id=connection.id if connection is not None else None, off_list=off_list)


def _off_list(resolved, addresses, hosts):
    """{project id} of the Projects whose own row names a target that is on no approved entry and is not the Project's
    own repository (ISSUE-AUTOBIND-01 part D). One more statement (the approved pairs), only when a Project has a row; the
    repository is read from the addresses already in hand."""
    own = {pid: r.row for pid, r in resolved.items() if r.layer == targets.LAYER_PROJECT and r.row is not None}
    if not own:
        return set()
    approved = approvals.approved_pairs()
    found = set()
    for pid, row in own.items():
        key = (int(row.connection_id), bindings._norm(row.target_ref))
        if key in approved:
            continue
        pair = targets.repository_pair(addresses.get(pid), hosts)
        if pair is not None and key == (pair[0].id, bindings._norm(pair[1])):
            continue
        found.add(pid)
    return found


def _matches(row, layer, problem, q):
    if layer and row.layer != layer:
        return False
    if problem and row.problem != problem:
        return False
    if q:
        needle = q.casefold()
        haystack = [row.name, row.product, row.target_ref or '', *row.addresses]
        if not any(needle in text.casefold() for text in haystack):
            return False
    return True


def build(layer=None, problem=None, q=None):
    """The preview: every Project with its resolution, the counts of the whole installation and the rows the filters
    keep. Statements: the Project list (with its Product and environment count), the saved connections, then
    `resolve_targets(preview=True)` once. Nothing is written."""
    from models import db
    from models.native import NativeEnvironment, NativeIntegrationConnection, NativeProduct, NativeProject
    layer, problem, q = clean_filters(layer, problem, q)
    env_count = (db.session.query(db.func.count(NativeEnvironment.id))
                 .filter(NativeEnvironment.product_id == NativeProject.id).correlate(NativeProject).scalar_subquery())
    projects = (db.session.query(NativeProject.id, NativeProject.name, NativeProduct.name, env_count)
                .outerjoin(NativeProduct, NativeProduct.id == NativeProject.prod_type_id)
                .order_by(db.func.lower(NativeProject.name), NativeProject.id).all())
    # One statement for every connection a binding row names: `target_of` reads `row.connection` through the session.
    db.session.query(NativeIntegrationConnection).all()
    ids = [pid for pid, *_rest in projects]
    hosts = {}
    resolved = targets.resolve_targets(ids, preview=True, hosts=hosts)
    addresses = targets.addresses_of(ids)
    off = _off_list(resolved, addresses, hosts)
    rows = [_row_of(pid, name, product, envs, addresses.get(pid), resolved[pid], pid in off)
            for pid, name, product, envs in projects]
    result = Preview(rows=rows, total=len(rows), switch_on=targets.auto_target_enabled())
    result.counts = {key: 0 for key in LAYERS}
    result.problem_counts = {key: 0 for key in PROBLEMS}
    for row in rows:
        result.counts[row.layer] = result.counts.get(row.layer, 0) + 1
        if row.problem in result.problem_counts:
            result.problem_counts[row.problem] += 1
    result.shown = [row for row in rows if _matches(row, layer, problem, q)]
    return result


def distinct_pairs(rows):
    """[(pair, first row)] for the rows that have a target, in row order, one entry per distinct pair."""
    seen = {}
    for row in rows:
        if row.pair is not None:
            seen.setdefault(row.pair, row)
    return list(seen.items())


def _fixed_text(validation):
    """The fixed sentence of a validation's reason, with its log reference when it has one (SEC-10)."""
    text = str(bindings.REASON_TEXT.get(validation.reason, bindings.REASON_TEXT['unknown']))
    if validation.reference:
        text = gettext('%(text)s (reference %(reference)s)', text=text, reference=validation.reference)
    return text


def _check_of(validation):
    if not validation.ok:
        return Check('failed', _fixed_text(validation))
    facts = tuple((label, value) for label, value in validation.facts
                  if label == 'visibility' and value in VISIBILITIES)
    warnings = [str(bindings.WARNING_TEXT[key]) for key in validation.warnings if key in bindings.WARNING_TEXT]
    if warnings:
        return Check('warning', ' '.join(warnings), facts)
    return Check('ok', str(bindings.REASON_TEXT['ok']), facts)


def run_checks(rows, *, limit=CHECK_LIMIT, budget=CHECK_BUDGET_SECONDS, validator=None, clock=None):
    """Check targets: {pair: Check} for the distinct pairs of `rows`, read from their trackers now, one after the
    other. `validator` and `clock` are for tests (`validate_target`'s signature; `time.monotonic`). The connection
    each pair is read through is its own row's (`Row.connection_id`), never a form value. Nothing is written."""
    from models import db
    from models.native import NativeIntegrationConnection
    validator = validator or bindings.validate_target
    clock = clock or time.monotonic
    started = clock()
    found = {}
    for index, (pair, row) in enumerate(distinct_pairs(rows)):
        if index >= limit:
            found[pair] = Check('not_checked', gettext(NOT_CHECKED_LIMIT, max=limit))
            continue
        if clock() - started > budget:
            found[pair] = Check('not_checked', gettext(NOT_CHECKED_BUDGET))
            continue
        connection = db.session.get(NativeIntegrationConnection, row.connection_id)
        if connection is None or not bindings.takes_issues(connection):
            found[pair] = Check('failed', str(bindings.REASON_TEXT['unsupported']))
            continue
        try:
            found[pair] = _check_of(validator(connection, row.target_ref))
        except Exception as exc:
            db.session.rollback()
            reference = log_internal_error('ISSUE_TARGET_PREVIEW', exc)
            found[pair] = Check('error', gettext('The target could not be checked (reference %(reference)s).',
                                                 reference=reference), reference=reference)
    return found


def check_summary(found, seconds):
    """(checked, not ok, not checked) counts of a `run_checks` answer, for the page's footer."""
    checked = [c for c in found.values() if c.state != 'not_checked']
    return {'checked': len(checked), 'bad': sum(1 for c in checked if c.state in ('failed', 'error')),
            'warnings': sum(1 for c in checked if c.state == 'warning'),
            'not_checked': len(found) - len(checked), 'seconds': round(seconds, 1)}
