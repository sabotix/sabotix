"""Parser health: the traces a parser that reads wrongly leaves in production data (PARSE-06, GUARD-04).

517 Semgrep findings read as Medium for months and nobody noticed: the data was there, nobody looked. This
reads it per scanner (`n_scan_tool`) once a day and says which scanners to check, on /config/parsers and next
to the scanner on the Operations page.

Populations (plan "Sinyaller"):
- open: the scanner's findings open today (active, not mitigated, not a duplicate, not a false positive);
- recent: the findings of tests created in the last 30 days, i.e. the new findings of that window (a
  finding stays on the test that first reported it);
- imports: the last 30 days of imports, at least the last 20, never `legacy` ones (those predate the
  status column; production held 1.061 of them, none an error).

Signals, thresholds from production (organizer, 2026-09-29):
- (a) every finding one severity, n >= 30, unless the parser sets one severity by rule
  (`FIXED_SEVERITY_MODULES`). Share >= 98 % with n >= 200 is shown, not alarmed.
- (b) the class's primary field missing on >= 50 % of open findings, or missing more often in the last 7
  days than in the 60 before, by >= 25 points. Only a worsening alarms: Fortify's CWE went from 76 % missing
  to 0 % and that is a fix. Secondary fields (CWE, CVE) are shown, never alarmed: SCA has no CWE.
- (c) any severity word no mapping knew, from the import columns; NULL imports are "not counted".
- (d1) a stored value breaking the parser contract in recent findings: a `cve` that is not a CVE id, a
  non-numeric `cwe`, a severity outside the five, a `line` below 1.
- (d2) findings stored per finding parsed, shown only (BUG-06 was distinct issues collapsing into one).

Nothing here changes a finding.
"""
from __future__ import annotations

import json
import logging
from collections import Counter
from datetime import datetime, timedelta, timezone

from flask_babel import force_locale, gettext, pgettext
from sqlalchemy import and_, case, cast, func, not_, or_
from sqlalchemy.dialects.postgresql import JSONB

from services.locale_service import ENUM_LABELS, upper_locale

logger = logging.getLogger(__name__)

VOLUME = 30
NEAR_SINGLE_SHARE = 98.0
NEAR_SINGLE_MIN = 200
MISSING_SHARE = 50.0
DRIFT_POINTS = 25.0
RECENT_DAYS = 30
DRIFT_RECENT_DAYS = 7
DRIFT_PRIOR_DAYS = 60
IMPORT_DAYS = 30
IMPORT_MIN = 20
IMPORT_LOOKBACK_DAYS = 90

JOB_NAME = 'parser_health'
SNAPSHOT_KEY = 'PARSER_HEALTH_SNAPSHOT'
SNAPSHOT_MAX_AGE = timedelta(hours=26)
CACHE_SECONDS = 600

CHECK, INFO = 'check', 'info'
HEALTHY, NEEDS_CHECK, NOT_ENOUGH_DATA = 'healthy', 'check', 'insufficient'

#: Class -> (primary field, secondary fields). The class is the finding's own tag when it has one, else
#: the scanner's category (Trivy is `sca` and also reports secrets and misconfigurations).
EXPECTED_FIELDS = {
    'sca': ('component_name', ('cve', 'cwe')),
    'license': ('component_name', ()),
    'sast': ('file_path', ('cwe',)),
    'iac': ('file_path', ()),
    'misconfig': ('file_path', ()),
    'secret': ('file_path', ()),
    'dast': ('file_path', ('cwe',)),
}
_FIELDS = ('component_name', 'file_path', 'cwe', 'cve')


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _pct(part, whole):
    return round(100.0 * part / whole, 1) if whole else 0.0


# -- queries ----------------------------------------------------------------------------------------------------------

def _open():
    from services.findings_service import FindingsService
    return FindingsService._robust_active_filter()


# The three row queries a tool can appear in start with `_TOOL`: the tool's id, name, category and parser key, so
# `compute()` needs no separate read of `n_scan_tool` (MCON-07 step 6). Grouping by the tool's primary key lets its
# other columns ride along; the groups are the ones `n_test.scan_tool_id` gave, since the join equates the two.
def _tool_columns():
    from models.native import NativeScanTool as S
    return (S.id, S.name, S.category, S.parser_key)


_TOOL = 4   # how many leading columns `_tool_columns()` adds


def _severity_rows(session, now):
    from models.native import NativeFinding as F, NativeScanTool as S, NativeTest as T
    is_open = _open()
    is_recent = T.created > now - timedelta(days=RECENT_DAYS)
    return (session.query(*_tool_columns(), F.severity, is_open.label('o'), is_recent.label('r'), func.count(F.id))
            .join(F, F.test_id == T.id).join(S, S.id == T.scan_tool_id)
            .filter(T.scan_tool_id.isnot(None), or_(is_open, is_recent))
            .group_by(S.id, F.severity, is_open, is_recent).all())


def _field_rows(session, now):
    from models.native import NativeFinding as F, NativeScanTool as S, NativeTest as T
    tags = cast(F.tags, JSONB)
    cls = case((tags.has_key('license'), 'license'), (tags.has_key('secret'), 'secret'),
               (tags.has_key('misconfig'), 'misconfig'), else_=func.coalesce(S.category, '?'))
    win = case((T.created > now - timedelta(days=DRIFT_RECENT_DAYS), 'last'),
               (T.created > now - timedelta(days=DRIFT_RECENT_DAYS + DRIFT_PRIOR_DAYS), 'prior'), else_='older')
    is_open = _open()
    missing = [func.count(F.id).filter(func.nullif(func.btrim(getattr(F, f)), '').is_(None)) for f in _FIELDS]
    return (session.query(*_tool_columns(), cls, win, is_open, func.count(F.id), *missing)
            .join(F, F.test_id == T.id).join(S, S.id == T.scan_tool_id)
            .filter(or_(is_open, win != 'older'))
            .group_by(S.id, cls, win, is_open).all())


def _invariant_rows(session, now):
    from models.native import NativeFinding as F, NativeTest as T
    cve, cwe = func.nullif(func.btrim(F.cve), ''), func.nullif(func.btrim(F.cwe), '')
    return (session.query(
        T.scan_tool_id,
        func.count(F.id).filter(and_(cve.isnot(None), not_(cve.regexp_match(r'^CVE-[0-9]{4}-[0-9]{4,}$')))),
        func.count(F.id).filter(and_(cwe.isnot(None), not_(cwe.regexp_match(r'^[0-9]+$')))),
        func.count(F.id).filter(F.severity.notin_(('Critical', 'High', 'Medium', 'Low', 'Info'))),
        func.count(F.id).filter(and_(F.line.isnot(None), F.line <= 0)))
        .join(F, F.test_id == T.id)
        .filter(T.created > now - timedelta(days=RECENT_DAYS), T.scan_tool_id.isnot(None))
        .group_by(T.scan_tool_id).all())


def _import_rows(session, now):
    from models.native import NativeScanTool as S, NativeTest as T, NativeTestImport as I
    return (session.query(*_tool_columns(), I.created, I.severity_unrecognised, I.severity_unrecognised_words,
                          I.findings_parsed, I.findings_new, I.findings_reactivated, I.findings_untouched)
            .join(T, T.id == I.test_id).join(S, S.id == T.scan_tool_id)
            .filter(I.created > now - timedelta(days=IMPORT_LOOKBACK_DAYS), I.status != 'legacy',
                    T.scan_tool_id.isnot(None), I.is_scan())   # a DAST-02 move's twin row parsed nothing
            .order_by(I.created.desc()).all())


# -- signals ----------------------------------------------------------------------------------------------------------

def _reason(level, signal, code, **params):
    """A reason as the snapshot stores it: a code and raw values (I18N-06). The snapshot is kept in
    `system_setting` and cached, so the sentence in the viewer's language is made after the read (`reason_text`).
    `text` is the English sentence, whatever the request's language: readable in the stored snapshot, and what a
    page from before the codes shows."""
    reason = {'level': level, 'signal': signal, 'code': code, 'params': params}
    with force_locale('en'):
        reason['text'] = reason_text(reason)
    return reason


def _severity_signals(counts, fixed):
    """(a) for the open and recent populations, each a Counter of severities."""
    reasons = []
    for name, pop in (('open', counts.get('open')), ('recent', counts.get('recent'))):
        if not pop:
            continue
        n = sum(pop.values())
        top, top_n = pop.most_common(1)[0]
        if n < VOLUME:
            continue
        if len(pop) == 1:
            if fixed:
                reasons.append(_reason(INFO, 'a', f'single_fixed_{name}', n=n, severity=top, days=RECENT_DAYS))
            else:
                reasons.append(_reason(CHECK, 'a', f'single_{name}', n=n, severity=top, days=RECENT_DAYS))
        elif n >= NEAR_SINGLE_MIN and _pct(top_n, n) >= NEAR_SINGLE_SHARE:
            reasons.append(_reason(INFO, 'a', f'near_single_{name}', share=_pct(top_n, n), n=n, severity=top,
                                   days=RECENT_DAYS))
    return reasons


def _field_signals(rows):
    """(b) for one scanner's rows of (class, window, open, n, missing per field)."""
    agg = {}
    for cls, win, is_open, n, *missing in rows:
        for key in ([(cls, 'open')] if is_open else []) + ([(cls, win)] if win in ('last', 'prior') else []):
            entry = agg.setdefault(key, [0, Counter()])
            entry[0] += n
            entry[1].update(dict(zip(_FIELDS, missing)))
    reasons = []
    for cls in sorted({c for c, _ in agg}):
        if cls not in EXPECTED_FIELDS:
            continue
        primary, secondary = EXPECTED_FIELDS[cls]
        n_open, miss_open = agg.get((cls, 'open'), [0, Counter()])
        if n_open >= VOLUME:
            share = _pct(miss_open[primary], n_open)
            if share >= MISSING_SHARE:
                reasons.append(_reason(CHECK, 'b', 'missing_primary', share=share, n=n_open, cls=cls, field=primary))
            for field in secondary:
                share = _pct(miss_open[field], n_open)
                if share >= MISSING_SHARE:
                    reasons.append(_reason(INFO, 'b', 'missing_secondary', share=share, cls=cls, field=field))
        n_last, miss_last = agg.get((cls, 'last'), [0, Counter()])
        n_prior, miss_prior = agg.get((cls, 'prior'), [0, Counter()])
        if n_last >= VOLUME and n_prior >= VOLUME:
            before, after = _pct(miss_prior[primary], n_prior), _pct(miss_last[primary], n_last)
            if after - before >= DRIFT_POINTS:      # a worsening only; fewer missing is a fix
                reasons.append(_reason(CHECK, 'b', 'missing_drift', field=primary, after=after, cls=cls,
                                       recent=DRIFT_RECENT_DAYS, before=before, prior=DRIFT_PRIOR_DAYS))
    return reasons


def _import_signals(imports, fixed, now):
    """(c) and (d2) over the import window: the last 30 days, at least the last 20 imports."""
    window = [row for i, row in enumerate(imports)
              if i < IMPORT_MIN or row[0] > now - timedelta(days=IMPORT_DAYS)]
    reasons, counting = [], 'none'
    if not window:
        return reasons, counting
    counted = [row for row in window if row[1] is not None]
    if fixed:
        counting = 'fixed'
    elif not counted:
        counting = 'not_counted'
        reasons.append(_reason(INFO, 'c', 'severity_not_counted'))
    else:
        counting = 'counted'
        words, findings, affected = Counter(), 0, 0
        for _created, n, top, *_rest in counted:
            if n:
                findings += n
                affected += 1
                words.update(top or {})
        if findings:
            reasons.append(_reason(CHECK, 'c', 'severity_unknown_words', findings=findings, affected=affected,
                                   imports=len(window), words=words.most_common(5)))
    parsed = [row for row in window if row[3]]
    if parsed:
        n_parsed = sum(row[3] for row in parsed)
        n_stored = sum((row[4] or 0) + (row[5] or 0) + (row[6] or 0) for row in parsed)
        reasons.append(_reason(INFO, 'd2', 'stored_share', share=_pct(n_stored, n_parsed), parsed=n_parsed,
                               imports=len(parsed)))
    return reasons, counting


def _invariant_signals(row):
    if row is None:
        return []
    codes = ('bad_cve', 'bad_cwe', 'bad_severity', 'bad_line')
    return [_reason(CHECK, 'd1', code, n=n, days=RECENT_DAYS) for n, code in zip(row, codes) if n]


# -- the sentences ----------------------------------------------------------------------------------------------------

#: Reason code -> its sentence. Whole sentences, so a translation can order the words its own way; the class and
#: field words go in through `_class_label`/`_field_label`.
_REASON_TEXTS = {
    'single_fixed_open': lambda **p: gettext(
        'All %(n)s open findings are %(severity)s: this parser sets one severity by rule.', **p),
    'single_fixed_recent': lambda **p: gettext(
        'All %(n)s findings of the last %(days)s days are %(severity)s: this parser sets one severity by rule.', **p),
    'single_open': lambda **p: gettext('All %(n)s open findings are %(severity)s.', **p),
    'single_recent': lambda **p: gettext('All %(n)s findings of the last %(days)s days are %(severity)s.', **p),
    'near_single_open': lambda **p: gettext('%(share)s%% of %(n)s open findings are %(severity)s.', **p),
    'near_single_recent': lambda **p: gettext(
        '%(share)s%% of %(n)s findings of the last %(days)s days are %(severity)s.', **p),
    'missing_primary': lambda **p: gettext('%(share)s%% of %(n)s open %(cls)s findings have no %(field)s.', **p),
    'missing_secondary': lambda **p: gettext('%(share)s%% of open %(cls)s findings have no %(field)s.', **p),
    'missing_drift': lambda **p: gettext(
        '%(field)s missing on %(after)s%% of %(cls)s findings in the last %(recent)s days, %(before)s%% in the '
        '%(prior)s days before.', **dict(p, field=_capitalised(p['field']))),
    'severity_not_counted': lambda **p: gettext('Severity words are not counted for this parser.'),
    'severity_unknown_words': lambda **p: gettext(
        '%(findings)s findings in %(affected)s of the last %(imports)s imports had a severity word no mapping '
        'knows: %(words)s.', **p),
    'stored_share': lambda **p: gettext(
        '%(share)s%% of %(parsed)s parsed findings were stored as distinct findings in the last %(imports)s '
        'imports.', **p),
    'bad_cve': lambda **p: gettext('%(n)s findings of the last %(days)s days have a CVE that is not a CVE id.', **p),
    'bad_cwe': lambda **p: gettext('%(n)s findings of the last %(days)s days have a CWE that is not a number.', **p),
    'bad_severity': lambda **p: gettext(
        '%(n)s findings of the last %(days)s days have a severity outside the five.', **p),
    'bad_line': lambda **p: gettext('%(n)s findings of the last %(days)s days have a line number below 1.', **p),
}


def _class_label(cls):
    return {
        'sca': pgettext('parser health finding class', 'dependency'),
        'license': pgettext('parser health finding class', 'license'),
        'sast': pgettext('parser health finding class', 'code'),
        'iac': pgettext('parser health finding class', 'infrastructure'),
        'misconfig': pgettext('parser health finding class', 'misconfiguration'),
        'secret': pgettext('parser health finding class', 'secret'),
        'dast': pgettext('parser health finding class', 'web'),
    }.get(cls, cls)


def _field_label(field):
    return {
        'component_name': pgettext('parser health finding field', 'component'),
        'file_path': pgettext('parser health finding field', 'file path or URL'),
        'cwe': 'CWE',
        'cve': 'CVE',
    }.get(field, field)


def _capitalised(text):
    return upper_locale(text[:1]) + text[1:]


def reason_text(reason) -> str:
    """A snapshot reason as a sentence in the active language (I18N-06); the `parser_reason` template filter.

    Plain `str`, escaped by Jinja: the severity and the unknown severity words come from scanners. A reason stored
    before the codes has only its English `text`, which is returned as it is."""
    sentence = _REASON_TEXTS.get(reason.get('code'))
    if sentence is None:
        return reason.get('text', '')
    params = dict(reason.get('params') or {})
    if 'cls' in params:
        params['cls'] = _class_label(params['cls'])
    if 'field' in params:
        params['field'] = _field_label(params['field'])
    if 'severity' in params:
        params['severity'] = str(ENUM_LABELS['severity'].get(params['severity'], params['severity']))
    if 'words' in params:
        empty = gettext('(empty)')
        params['words'] = ', '.join(f"'{w}' ×{c}" if w else f'{empty} ×{c}' for w, c in params['words'])
    return sentence(**params)


def compute(session, *, now=None) -> dict:
    """Every scanner with findings or imports, with its status and reasons."""
    from types import SimpleNamespace
    from services.parsers import FIXED_SEVERITY_MODULES, parser_module
    now = now or _now()

    tools_seen = {}     # tool id -> (name, category, parser key), from whichever row query the tool appears in

    def tool_of(row):
        tools_seen.setdefault(row[0], tuple(row[1:_TOOL]))
        return row[0], row[_TOOL:]

    severities = {}
    for row in _severity_rows(session, now):
        tool_id, (severity, is_open, is_recent, n) = tool_of(row)
        pops = severities.setdefault(tool_id, {})
        if is_open:
            pops.setdefault('open', Counter())[severity] += n
        if is_recent:
            pops.setdefault('recent', Counter())[severity] += n
    fields = {}
    for row in _field_rows(session, now):
        tool_id, rest = tool_of(row)
        fields.setdefault(tool_id, []).append(list(rest))
    invariants = {tool_id: tuple(rest) for tool_id, *rest in _invariant_rows(session, now)}
    imports = {}
    for row in _import_rows(session, now):
        tool_id, rest = tool_of(row)
        imports.setdefault(tool_id, []).append(list(rest))

    tools = [SimpleNamespace(id=tool_id, name=name, category=category, parser_key=parser_key)
             for tool_id, (name, category, parser_key) in sorted(tools_seen.items())]
    scanners = []
    for tool in tools:
        fixed = parser_module(tool.parser_key) in FIXED_SEVERITY_MODULES
        pops = severities.get(tool.id, {})
        reasons = _severity_signals(pops, fixed)
        reasons += _field_signals(fields.get(tool.id, []))
        import_reasons, counting = _import_signals(imports.get(tool.id, []), fixed, now)
        reasons += import_reasons + _invariant_signals(invariants.get(tool.id))
        open_n, recent_n = sum(pops.get('open', {}).values()), sum(pops.get('recent', {}).values())
        if any(r['level'] == CHECK for r in reasons):
            status = NEEDS_CHECK
        elif open_n < VOLUME and recent_n < VOLUME and len(imports.get(tool.id, [])) < 5:
            status = NOT_ENOUGH_DATA
        else:
            status = HEALTHY
        scanners.append({'tool_id': tool.id, 'name': tool.name, 'category': tool.category, 'status': status,
                         'reasons': reasons, 'open': open_n, 'recent': recent_n,
                         'imports': len(imports.get(tool.id, [])), 'severity_words': counting})
    order = {NEEDS_CHECK: 0, HEALTHY: 1, NOT_ENOUGH_DATA: 2}
    scanners.sort(key=lambda s: (order[s['status']], -s['open'], s['name'].lower()))
    return {'computed_at': now.isoformat(timespec='seconds'), 'scanners': scanners}


# -- where it is read -------------------------------------------------------------------------------------------------

def _settings():
    from services.settings_service import SettingsService
    return SettingsService()


def health(session, *, now=None, settings=None) -> dict:
    """Today's snapshot from the daily job; computed (and cached for ten minutes) when there is none yet.

    A full computation costs about 300 ms on production (Q5), so a page view never runs it on its own
    unless the snapshot is missing or older than a day. Raises on a failed query.
    """
    settings = settings if settings is not None else _settings()
    now = now or _now()
    try:
        snapshot = json.loads(settings.get(SNAPSHOT_KEY, '') or 'null')
        taken = datetime.fromisoformat(snapshot['computed_at']) if snapshot else None
    except (TypeError, ValueError, KeyError):
        snapshot, taken = None, None
    if snapshot and taken and now - taken <= SNAPSHOT_MAX_AGE:
        return snapshot

    store, key = _cache(session)
    if store is not None:
        try:
            hit = store.get(key)
            if hit is not None:
                return hit
        except Exception:
            store = None
    result = compute(session, now=now)
    if store is not None:
        try:
            store.set(key, result, timeout=CACHE_SECONDS)
        except Exception:
            pass
    return result


def _cache(session):
    try:
        from flask import current_app, has_app_context
        store = current_app.config.get('CACHE') if has_app_context() else None
        if not store:
            return None, None
        from services.cache_scope_service import scoped_cache_key
        return store, scoped_cache_key('parser-health', session)
    except Exception:
        return None, None


def by_scanner_name(snapshot) -> dict:
    """{scanner name: its entry}, for pages that list scanners by name."""
    return {s['name']: s for s in (snapshot or {}).get('scanners', [])}


def run_daily(session, today=None, *, settings=None) -> bool:
    """The daily parser health job (app.py `parser_health_job`). False when another worker has today.

    One `ScheduledJobClaim` per day (the atomic UPDATE/INSERT claim); the whole computation and the stored
    snapshot run inside one `job_run`, so Job Health shows a failure of either.
    """
    from datetime import date
    from services.job_health_service import job_run
    from services.vuln_intel_service import _claim_vuln_intel_daily_slot
    if not _claim_vuln_intel_daily_slot(session, today or date.today(), job_name=JOB_NAME):
        return False
    with job_run(JOB_NAME) as outcome:
        settings = settings if settings is not None else _settings()
        snapshot = compute(session)
        settings.set(SNAPSHOT_KEY, json.dumps(snapshot))
        flagged = sum(1 for s in snapshot['scanners'] if s['status'] == NEEDS_CHECK)
        outcome.report(succeeded=len(snapshot['scanners']))
        logger.info('[PARSER_HEALTH] %d scanner(s), %d to check', len(snapshot['scanners']), flagged)
        store, key = _cache(session)
        if store is not None:
            try:
                store.delete(key)
            except Exception:
                pass
    return True
