"""
FDI-09 — the Threat block as an assessment, not a data dump.

The finding page used to list CVSS, EPSS, KEV, CWE and OWASP one row at a time
and leave the reader to work out what they meant together. This module turns
the same signals into the answer the reader is looking for: how much pressure
is there to exploit this, why does it score what it scores, and what is the
next step.

Two deliberate limits, the same as `signal_conflict_service`:

* **It is display only.** The tier never feeds `priority`, `risk_level`, the
  automatic false-positive gate or any other decision. It is derived from the
  same resolved intel those decisions use, so it cannot disagree with them: a
  KEV listing is `active` here and `urgent` in `compute_risk_level`.
* **It is pure.** Values in, one `ThreatAssessment` out — no session, no query,
  no model import. Everything it reads is already loaded by
  `routes/projects.py::finding_details`, and the board rule is that the
  finding page must not grow a SELECT for this.

Exposure reasons come from the priority breakdown, not from the project's own
columns: a project can inherit its risk context from its product
(`inherit_risk_context`), and the breakdown is what the score was actually
computed from.
"""
import re
from dataclasses import dataclass, field
from datetime import date, datetime

# Text is translated when the assessment is built, which is during the finding
# page's request (its only consumer). Outside a request gettext returns the
# English, so the pure unit tests read the same strings as before.
from flask_babel import gettext, lazy_gettext

TIER_ACTIVE = 'active'
TIER_LIKELY = 'likely'
TIER_LOW = 'low'
TIER_UNKNOWN = 'unknown'
TIER_LOOKUP_FAILED = 'lookup_failed'
TIER_WEAKNESS = 'weakness'      # SAST: first-party code, no exploit feed applies
TIER_OBSERVED = 'observed'      # DAST without a CVE: seen on a running app
TIER_POLICY = 'policy'          # licence: not a vulnerability (FDI-00 Decision 7)
TIER_EXPOSURE = 'exposure'      # committed secret

#: tone -> the colour token the template tints the verdict box with. Kept as a
#: token name, never a hex value, so the template stays on the design system.
TONES = {
    TIER_ACTIVE: 'critical',
    TIER_LIKELY: 'high',
    TIER_LOW: 'neutral',
    TIER_UNKNOWN: 'dashed',
    TIER_LOOKUP_FAILED: 'high',
    TIER_WEAKNESS: 'accent',
    TIER_OBSERVED: 'high',
    TIER_POLICY: 'neutral',
    TIER_EXPOSURE: 'critical',
}

#: Lucide names, all present in static/icons/lucide.svg (checked 2026-09-27).
ICONS = {
    TIER_ACTIVE: 'flame',
    TIER_LIKELY: 'trending-up',
    TIER_LOW: 'minus',
    TIER_UNKNOWN: 'circle-help',
    TIER_LOOKUP_FAILED: 'triangle-alert',
    TIER_WEAKNESS: 'code',
    TIER_OBSERVED: 'eye',
    TIER_POLICY: 'file-text',
    TIER_EXPOSURE: 'key',
}

#: Short labels for the "Why this priority" rows. The breakdown's own labels
#: carry the value ("Severity — High"), which is right for the full modal and
#: too long for a three-row summary.
_FACTOR_LABELS = {
    'severity': lazy_gettext('Severity'),
    'exploitability': lazy_gettext('Exploitability'),
    'criticality': lazy_gettext('Business criticality'),
    'data_classification': lazy_gettext('Data classification'),
    'compliance': lazy_gettext('Compliance scope'),
    'environment': lazy_gettext('Environment tier'),
    'has_auth': lazy_gettext('Handles authentication'),
    'external_audience': lazy_gettext('External audience'),
    'internet_accessible': lazy_gettext('Internet exposure'),
}

#: MITRE CWE Top 25, 2024 edition (https://cwe.mitre.org/top25/archive/2024/2024_cwe_top25.html).
#: Rank only — the list is re-published yearly; update the year with the table.
#: Independent of the bundled catalogue's version (services/data/cwe_catalog.json,
#: CWE 4.20 as of 2026-09-28): the Top 25 is its own yearly publication, and
#: every id in it is in the catalogue (tests/test_cvp_06_cwe_catalogue.py).
CWE_TOP25_YEAR = 2024
CWE_TOP25 = {
    79: 1, 787: 2, 89: 3, 352: 4, 22: 5, 125: 6, 78: 7, 416: 8, 862: 9, 434: 10,
    94: 11, 20: 12, 77: 13, 287: 14, 269: 15, 502: 16, 200: 17, 863: 18, 918: 19,
    119: 20, 476: 21, 798: 22, 190: 23, 400: 24, 306: 25,
}

_LICENSE_CATEGORIES = frozenset({'forbidden', 'restricted', 'reciprocal', 'notice', 'permissive', 'unencumbered'})


def _license_category_label(category):
    """Display name of a licence category, through the shared enum labels."""
    from services.locale_service import enum_label
    return str(enum_label(category, 'license_category', category.capitalize()))


@dataclass
class Reason:
    icon: str
    text: str
    muted: bool = False


@dataclass
class EvidenceRow:
    label: str
    value: str
    note: str = ''
    tooltip: str = ''
    href: str = ''
    emphasis: str = ''      # '' | 'critical' — the only colour a value may carry
    mono: bool = True
    #: The row's untranslated name, for `data-evidence`. The label is what the
    #: reader sees and follows the locale; a data attribute stays the same.
    key: str = ''


@dataclass
class Contribution:
    label: str
    contribution: int
    share_pct: int


@dataclass
class ThreatAssessment:
    title: str
    tier: str
    tone: str
    icon: str
    headline: str
    subline: str = ''
    reasons: list = field(default_factory=list)
    next_step: dict | None = None
    contributions: list = field(default_factory=list)
    other_factors: dict | None = None
    priority: int | None = None
    risk_level: str | None = None
    evidence: list = field(default_factory=list)
    lookup_failed: bool = False


def _get(obj, key, default=None):
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _as_date(value):
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    try:
        return date.fromisoformat(str(value)[:10])
    except ValueError:
        return None


def format_day(value):
    """A day with its month name in the active locale (en 'Dec 10, 2021', tr '10 Ara 2021'),
    the same CLDR style as the page's template dates (`ldate`)."""
    d = _as_date(value)
    if d is None:
        return ''
    from services.locale_service import format_ldate
    return format_ldate(d, 'yMMMd')


def _pct(value):
    return f"{value * 100:.1f}%"


def _cwe_number(finding):
    raw = str(_get(finding, 'cwe') or '').strip().upper().removeprefix('CWE-')
    from utils.helpers import ascii_int       # ISDIGIT-INT: a scanner's CWE text is not trusted to be a number
    return ascii_int(raw)


def cwe_label(number):
    """Short name for CWE `number` from the bundled MITRE catalogue (CVP-06); '' when unknown."""
    from services.cwe_catalog import short_name
    return short_name(number)


def _owasp(finding, resolve_taxonomy):
    """(code, name) of the OWASP category, 2025 edition preferred, or None.

    Same derivation the previous threat block used: an OWASP tag on the finding
    wins; otherwise the CWE is mapped through the taxonomy index.
    """
    if resolve_taxonomy is None:
        return None

    def label(tax, tag):
        # The real index's canonical tag is a tag ("OWASP-A02:2025"); shown as
        # a code it read "OWASP OWASP-A02:2025".
        text = tax.get('canonical_tag') or tag
        return text[len('OWASP-'):] if text.upper().startswith('OWASP-') else text

    tags = [t for t in (_get(finding, 'tags') or []) if isinstance(t, str) and 'OWASP' in t]
    tags.sort(key=lambda t: '2025' not in t)
    for tag in tags:
        tax = resolve_taxonomy(tag)
        if tax:
            return label(tax, tag), (tax.get('name') or '')
    number = _cwe_number(finding)
    if number is not None:
        # Map the CWE to its OWASP tags first: resolve_taxonomy("CWE-79") answers
        # with the CWE's own index entry when there is one (code "79"), which
        # rendered as OWASP "79:2025".
        from services.standards_data import get_owasp_tags_for_cwe
        for tag in sorted(get_owasp_tags_for_cwe(number), key=lambda t: '2025' not in t):
            tax = resolve_taxonomy(tag)
            if tax:
                return label(tax, tag), (tax.get('name') or '')
        tax = resolve_taxonomy(f"CWE-{number}")
        if tax and re.fullmatch(r'A\d{2}', str(tax.get('code') or '')):
            code = f"{tax['code']}:{tax.get('version') or '2025'}"
            full = resolve_taxonomy(f"OWASP-{code}")
            return code, ((full or {}).get('name') or tax.get('name') or '')
    return None


def _breakdown_value(breakdown, key):
    for c in breakdown or []:
        if c.get('key') == key:
            return c
    return None


def _exposure_reasons(breakdown):
    """Exposure facts the score was computed with, in the order that matters."""
    reasons = []
    net = _breakdown_value(breakdown, 'internet_accessible')
    ext = _breakdown_value(breakdown, 'external_audience')
    auth = _breakdown_value(breakdown, 'has_auth')
    env = _breakdown_value(breakdown, 'environment')
    if net is not None:
        if net.get('raw_score'):
            if ext is not None and ext.get('raw_score'):
                text = gettext('Project is internet-facing, with an external audience')
            else:
                text = gettext('Project is internet-facing')
            reasons.append(Reason('globe', text))
        else:
            reasons.append(Reason('users', gettext('Internal project, not internet-facing')))
    if auth is not None and auth.get('raw_score'):
        reasons.append(Reason('lock-open', gettext('The service handles authentication')))
    # The environment factor is the PROJECT's highest-risk environment
    # (priority_service._env_score), not the one this finding was found in:
    # "Found in a production environment" was wrong for a Development finding.
    if env is not None and (env.get('raw_score') or 0) >= 100:
        reasons.append(Reason('activity', gettext('The project has a production environment')))
    return reasons


def _contributions(breakdown, priority):
    rows = [c for c in (breakdown or []) if (c.get('contribution') or 0) > 0]
    rows.sort(key=lambda c: c.get('contribution') or 0, reverse=True)
    total = sum(c.get('contribution') or 0 for c in rows) or 0
    top, rest = rows[:3], rows[3:]

    def share(value):
        return int(round(value * 100 / total)) if total else 0

    out = [Contribution(_FACTOR_LABELS.get(c['key'], c.get('label') or c['key']),
                        int(round(c['contribution'])), share(c['contribution'])) for c in top]
    other = None
    if rest:
        rest_total = sum(c['contribution'] for c in rest)
        other = {'count': len(rest), 'contribution': int(round(rest_total)), 'share_pct': share(rest_total)}
    return out, other


#: Provenance note for a value that came from the finding's own column rather
#: than the live NativeVulnIntel row (FDI-02: never shown unlabelled).
IMPORT_TIME_NOTE = lazy_gettext('reported at import, not refreshed')

_KEV_TOOLTIP = lazy_gettext('CISA Known Exploited Vulnerabilities catalog')
_EPSS_TOOLTIP = lazy_gettext('Exploit Prediction Scoring System: probability of exploitation in the next 30 days')


def _row(key, label, value, **kw):
    """An EvidenceRow whose data-evidence name is `key`, shown as `label`."""
    return EvidenceRow(label, value, key=key, **kw)


def _vuln_evidence(finding, intel, resolve_taxonomy, kev_row_date):
    rows = []
    cve = _get(finding, 'cve')
    if cve:
        # The in-app CVE page (CVP-02): NVD is unreachable from an air-gapped
        # install, and the CVE page links out to it for those who can reach it.
        # Only a valid id gets a link, and the href carries its normalized form:
        # n_finding.cve is free text on a manual finding.
        from services.cve_page_service import normalize_cve_id
        cve_id = normalize_cve_id(cve)
        rows.append(_row('CVE', 'CVE', cve, href=f"/cve/{cve_id}" if cve_id else ''))
    if intel is not None and intel.lookup_failed:
        rows.append(_row('CISA KEV', 'CISA KEV', gettext('Unavailable'), mono=False, tooltip=_KEV_TOOLTIP))
        rows.append(_row('EPSS', 'EPSS', gettext('Unavailable'), mono=False, tooltip=_EPSS_TOOLTIP))
    else:
        has_row = bool(intel and intel.has_intel_row)
        if intel is not None and intel.kev:
            if intel.kev_source == 'finding':
                kev_note = IMPORT_TIME_NOTE
            else:
                kev_note = gettext('added %(date)s', date=format_day(kev_row_date)) if kev_row_date else ''
            rows.append(_row('CISA KEV', 'CISA KEV', gettext('Listed'), emphasis='critical', mono=False,
                             note=kev_note, tooltip=_KEV_TOOLTIP))
        else:
            rows.append(_row('CISA KEV', 'CISA KEV', gettext('Not listed') if has_row else gettext('No record'),
                             mono=False, tooltip=_KEV_TOOLTIP))
        epss_present = intel is not None and intel.epss_source != 'none'
        if not epss_present:
            epss_note = ''
        elif intel.epss_source == 'finding':
            epss_note = IMPORT_TIME_NOTE
        else:
            epss_note = gettext('next 30 days')
        rows.append(_row('EPSS', 'EPSS', _pct(intel.epss) if epss_present else gettext('No record'),
                         note=epss_note, mono=epss_present, tooltip=_EPSS_TOOLTIP))
    rows.append(_cvss_row(finding, tooltip=True))
    rows.extend(_taxonomy_evidence(finding, resolve_taxonomy, with_top25=False))
    return rows


def _cvss_row(finding, tooltip=False):
    cvss = _get(finding, 'cvssv3_score')
    return _row('CVSS v3', 'CVSS v3', f"{cvss:.1f}" if cvss is not None else gettext('Not provided by the scanner'),
                mono=cvss is not None,
                tooltip=gettext('Common Vulnerability Scoring System v3, 0–10') if tooltip else '')


def _taxonomy_evidence(finding, resolve_taxonomy, with_top25=True, owasp_anchor=''):
    rows = []
    number = _cwe_number(finding)
    if number is not None:
        rows.append(_row('CWE', 'CWE', f"CWE-{number}", note=cwe_label(number),
                         href=f"/cwe/{number}"))
        if with_top25 and number in CWE_TOP25:
            rows.append(_row('CWE Top 25', 'CWE Top 25', f"#{CWE_TOP25[number]}",
                             note=gettext('%(year)s list', year=CWE_TOP25_YEAR)))
    owasp = _owasp(finding, resolve_taxonomy)
    if owasp:
        rows.append(_row('OWASP', 'OWASP', owasp[0], note=owasp[1], href=owasp_anchor))
    return rows


def _weakness_subline(finding, resolve_taxonomy):
    parts = []
    number = _cwe_number(finding)
    if number is not None:
        parts.append(f"CWE-{number}")
        if number in CWE_TOP25:
            parts.append(gettext('#%(rank)s in the CWE Top 25 (%(year)s)',
                                 rank=CWE_TOP25[number], year=CWE_TOP25_YEAR))
    owasp = _owasp(finding, resolve_taxonomy)
    if owasp:
        parts.append(f"OWASP {owasp[0]}" + (f" {owasp[1]}" if owasp[1] else ''))
    return ' · '.join(parts)


def _package_next_step(finding, fix_version_inline):
    name = _get(finding, 'component_name')
    installed = _get(finding, 'component_version')
    if fix_version_inline and name:
        return {'kind': 'upgrade', 'package': name, 'installed': installed or '',
                'fixed': fix_version_inline, 'note': gettext('A fixed version is available upstream.')}
    no_fix = _get(finding, 'no_fix_auto_ra')
    if no_fix:
        return {'kind': 'text',
                'text': gettext('No fixed version upstream yet; the finding is tracked by awaiting-fix acceptance.'),
                'note': gettext('It reopens automatically when a fix is released.')}
    return None


def assess_threat(*, classification, finding, resolved_intel=None, priority_breakdown=None,
                  priority=None, risk_level=None, fix_version_inline=None,
                  epss_threshold=0.1, resolve_taxonomy=None, today=None, intel_data_loaded=None):
    """The Threat block's content for one finding. See the module docstring.

    `intel_data_loaded`, a callable, says whether the installation holds any EPSS/KEV data. It is asked only for a
    finding with no live record; without it such a finding reads as one the feed has no record of."""
    today = today or date.today()
    breakdown = priority_breakdown or []
    contributions, other = _contributions(breakdown, priority)

    def base(tier, title, headline, subline=''):
        return ThreatAssessment(title=title, tier=tier, tone=TONES[tier], icon=ICONS[tier],
                                headline=headline, subline=subline, contributions=contributions,
                                other_factors=other, priority=priority, risk_level=risk_level)

    if classification == 'license':
        # Scanner-provided structured category only, same allowlist as the
        # `get_license_category` macro: never guessed from a package name.
        category = (_get(finding, 'license_category') or '').strip().lower()
        if category not in _LICENSE_CATEGORIES:
            category = 'unknown'
        licence = _get(finding, 'title') or gettext('Licence')
        out = base(TIER_POLICY, gettext('Policy'), licence,
                   gettext('A policy finding, not a vulnerability. No SLA, EPSS, KEV or AI review.'))
        out.contributions, out.other_factors, out.priority = [], None, None
        out.evidence = [_row('Category', gettext('Category'), _license_category_label(category), mono=False)]
        out.next_step = {'kind': 'text',
                         'text': gettext('Check against the open-source policy: keep, replace or accept.')}
        return out

    if classification == 'secret':
        where = _get(finding, 'file_path') or ''
        line = _get(finding, 'line')
        if where and line:
            where = f"{where}:{line}"
        if where:
            subline = gettext('Committed at %(where)s. Exposure itself is the risk; exploit feeds do not apply.',
                              where=where)
        else:
            subline = gettext('Exposure itself is the risk; exploit feeds do not apply.')
        out = base(TIER_EXPOSURE, gettext('Exposure'), gettext('Treat the credential as compromised'), subline)
        # The note carries what the old identity card's red banner said, so the
        # rotation advice lives in one place.
        out.next_step = {'kind': 'text',
                         'text': gettext('Rotate the credential first, then remove it from git history.'),
                         'note': gettext('If it is live, revoke it now and review the access logs for its use.')}
        return out

    if classification == 'sast':
        number = _cwe_number(finding)
        name = cwe_label(number) if number is not None else ''
        headline = (gettext('%(weakness)s in first-party code', weakness=name) if name
                    else gettext('Weakness in first-party code'))
        out = base(TIER_WEAKNESS, gettext('Threat Analysis'), headline, _weakness_subline(finding, resolve_taxonomy))
        out.reasons = _exposure_reasons(breakdown) + [
            Reason('info', gettext('EPSS and CISA KEV score published CVEs; they do not apply to your own code.'),
                   muted=True)]
        where = _get(finding, 'file_path') or ''
        line = _get(finding, 'line')
        if where:
            out.next_step = {'kind': 'text',
                             'text': gettext('Fix at %(location)s', location=f"{where}{':' + str(line) if line else ''}"),
                             'note': gettext('See the rule guidance under Mitigation.')}
        # SAST findings carry the OWASP Standards card on the page (#owasp-standards).
        out.evidence = _taxonomy_evidence(finding, resolve_taxonomy, owasp_anchor='#owasp-standards')
        out.evidence.append(_cvss_row(finding))
        return out

    if classification == 'dast' and not _get(finding, 'cve'):
        evidence = _get(finding, 'dast_evidence') or {}
        uri = evidence.get('uri') or _get(finding, 'file_path') or ''
        method = evidence.get('method') or ''
        param = evidence.get('param') or ''
        parts = [p for p in (f"{method} {uri}".strip(),
                             gettext('parameter %(param)s', param=param) if param else '') if p]
        out = base(TIER_OBSERVED, gettext('Threat Analysis'), gettext('Observed on a running application'),
                   ' · '.join(parts))
        reasons = []
        if evidence.get('evidence') or evidence.get('attack'):
            reasons.append(Reason('circle-check', gettext('The scanner recorded the attack and the response evidence')))
        reasons += [r for r in _exposure_reasons(breakdown) if r.icon == 'globe']
        reasons.append(Reason('info', gettext('No CVE assigned, so EPSS and CISA KEV do not apply.'), muted=True))
        out.reasons = reasons
        env_name = _get(finding, 'engagement_name')
        out.next_step = {'kind': 'text',
                         'text': (gettext('Fix the handling of %(param)s', param=param) if param
                                  else gettext('Fix the reported endpoint')),
                         'note': (gettext('Rescan the %(environment)s environment to close the finding.',
                                          environment=env_name) if env_name
                                  else gettext('Rescan the environment to close the finding.'))}
        out.evidence = _taxonomy_evidence(finding, resolve_taxonomy)
        if evidence.get('attack'):
            out.evidence.append(_row('Attack', gettext('Attack'), str(evidence['attack'])[:200]))
        return out

    # SCA, OS packages, and DAST findings that carry a CVE (e.g. Nuclei templates).
    intel = resolved_intel
    kev_date = _get(intel, 'kev_date_added')
    due = _as_date(_get(intel, 'kev_due_date'))
    ransomware = str(_get(intel, 'kev_ransomware_use') or '').strip().lower() == 'known'
    cve = _get(finding, 'cve')

    if intel is not None and intel.lookup_failed:
        out = base(TIER_LOOKUP_FAILED, gettext('Threat Analysis'), gettext('Exploit status unknown'),
                   gettext('The threat intel lookup failed on this page load. Do not read this as low risk; '
                           'automatic actions are blocked until it succeeds.'))
        out.lookup_failed = True
    elif intel is not None and intel.kev:
        sub = (gettext('In CISA KEV since %(date)s', date=format_day(kev_date)) if kev_date
               else gettext('In CISA KEV'))
        if ransomware:
            sub += ' · ' + gettext('known use in ransomware campaigns')
        out = base(TIER_ACTIVE, gettext('Threat Analysis'), gettext('Actively exploited'), sub)
        if due and due < today:
            out.reasons.append(Reason('calendar', gettext('CISA remediation deadline (%(date)s) has passed',
                                                          date=format_day(due))))
        elif due:
            out.reasons.append(Reason('calendar', gettext('CISA remediation deadline: %(date)s',
                                                          date=format_day(due))))
    elif intel is None or not intel.has_intel_row:
        if intel_data_loaded is not None and not intel_data_loaded():
            subline = gettext('Threat intelligence (EPSS and CISA KEV) has not been downloaded or loaded on this '
                              'installation yet.')
        else:
            subline = (gettext('%(cve)s has no EPSS or KEV record in the live feed. It may be too new to be scored.',
                               cve=cve) if cve
                       else gettext('This CVE has no EPSS or KEV record in the live feed. It may be too new to be scored.'))
        out = base(TIER_UNKNOWN, gettext('Threat Analysis'), gettext('No threat intel yet'), subline)
    elif intel.epss >= epss_threshold:
        out = base(TIER_LIKELY, gettext('Threat Analysis'), gettext('Exploitation likely'),
                   gettext('EPSS puts exploitation in the next 30 days at %(epss)s · not in CISA KEV',
                           epss=_pct(intel.epss)))
    else:
        out = base(TIER_LOW, gettext('Threat Analysis'), gettext('Low exploitation pressure'),
                   gettext('EPSS %(epss)s · not in CISA KEV', epss=_pct(intel.epss)))
        exploit = _breakdown_value(breakdown, 'exploitability')
        severity = _breakdown_value(breakdown, 'severity')
        if exploit is not None and severity is not None and \
                (severity.get('contribution') or 0) > (exploit.get('contribution') or 0):
            out.reasons.append(Reason('info', gettext('The score comes from severity, not from exploit activity')))

    if out.tier not in (TIER_LOOKUP_FAILED, TIER_UNKNOWN):
        out.reasons.extend(_exposure_reasons(breakdown))
        # FDI-10 trend: only against a live EPSS. With no current value there is
        # no trend to state, and the first-found figure must never read as today's.
        first = _get(intel, 'epss_first_found')
        if first is not None and intel is not None and intel.epss_source == 'vuln_intel' \
                and abs(first - intel.epss) >= 0.005:
            found_on = format_day(_get(finding, 'date'))
            text = (gettext('EPSS was %(epss)s when this finding was first found (%(date)s)',
                            epss=_pct(first), date=found_on) if found_on
                    else gettext('EPSS was %(epss)s when this finding was first found', epss=_pct(first)))
            out.reasons.append(Reason('trending-up' if intel.epss > first else 'trending-down', text))
    out.reasons = out.reasons[:4]
    out.next_step = _package_next_step(finding, fix_version_inline) if classification in ('package', 'os') else None
    out.evidence = _vuln_evidence(finding, intel, resolve_taxonomy, kev_date)
    return out
