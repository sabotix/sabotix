"""NOFIX-REV-01-F8: what an awaiting-fix acceptance rests on, read from its tracking row for a person.

The tracking row (`NativeNoFixAutoRA`) keeps the provenance of its last decision as JSON (`outcome_evidence`), the
outcome and its reason, and `last_success_at`, the last time a check really established evidence. This module turns
them into one plain dict that the finding page, the risk acceptance list and the monitoring page draw the same way.
It reads the row it is given and issues no statement of its own: the caller loads the row (and, for a list, its
registry profile) in the query that fetches it.

"Without evidence" means one thing, everywhere: `last_success_at` is empty, so no check has ever established
authoritative evidence for the acceptance in force. It is a statement about the record, not a decision: nothing is
revoked and no case is opened because of it.
"""
import json
import re

from flask_babel import gettext

from services import feed_version_source

# Stored reasons are English text written by services/no_fix_outcome.py. The ones that carry no number a person
# has to read are translated here; anything else (a registry error, a count of hours) is shown as stored.
_REASON_PATTERNS = (
    (r'^the advisory names no entry for this package in this ecosystem',
     lambda m: gettext('The advisory names no entry for this package in this ecosystem, so it says nothing about it.')),
    (r'^the advisory names version ranges for this package that could not be read',
     lambda m: gettext('The advisory names version ranges for this package that could not be read or compared, '
                       'so its coverage is unknown.')),
    (r'^no authoritative advisory evidence for this package',
     lambda m: gettext('No authoritative advisory evidence was found for this package.')),
    (r'^no advisory range for this package covers the installed',
     lambda m: gettext('No advisory range for this package covers the installed version.')),
    (r'^package identity is incomplete',
     lambda m: gettext('The package identity is incomplete (ecosystem, name or version missing).')),
    (r'^the intel feed version list has no read time',
     lambda m: gettext('The intel feed version list has no read time, so it is not evidence for an automatic '
                       'decision.')),
    (r'^the intel feed version list is \d+h old',
     lambda m: gettext('The intel feed version list is too old to decide on.')),
    (r'^the advisory evidence is \d+h old|^the advisory says no fix exists, but the evidence has no usable',
     lambda m: gettext('The advisory evidence is too old to decide on.')),
    (r'^a newer release \(.+\) exists but no advisory says it fixes',
     lambda m: gettext('A newer release exists, but no advisory says it fixes this vulnerability.')),
    (r'^the local advisory feed says no fix exists',
     lambda m: gettext('The local advisory feed says no fix exists, but accepting on local feed ranges is off.')),
    (r'^a fresh advisory covering this exact package at this exact version names no patched version',
     lambda m: gettext('A fresh advisory covers this exact package at this exact version and names no patched '
                       'version, and the registry has nothing newer that is claimed to fix it.')),
    (r'^the only patched versions the advisory names are prereleases',
     lambda m: gettext('The only patched versions the advisory names are prereleases.')),
    (r'^the installed version cannot be compared with the patched version',
     lambda m: gettext('The installed version cannot be compared with the patched version.')),
    (r'^unrecognized target branch policy',
     lambda m: gettext('The target branch policy is not recognised; a person has to decide.')),
)

_SOURCE_LABELS = {
    'local_advisory_database': lambda: gettext('Local advisory database'),
    'github_advisory_database': lambda: gettext('GitHub Advisory Database'),
}


def reason_text(reason):
    """The outcome reason in the reader's language when it is one of the known fixed sentences, else as stored."""
    text = (reason or '').strip()
    if not text:
        return ''
    for pattern, render in _REASON_PATTERNS:
        match = re.match(pattern, text)
        if match:
            return render(match)
    return text


def _parsed(raw):
    try:
        data = json.loads(raw) if raw else {}
    except (TypeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _strings(values):
    """The non-empty text items of a stored list, in order, without repeats."""
    seen, out = set(), []
    for value in values if isinstance(values, (list, tuple)) else []:
        text = str(value).strip() if value is not None else ''
        if text and text not in seen:
            seen.add(text)
            out.append(text)
    return out


def has_evidence(row):
    """True when some check has established evidence for this row (`last_success_at` is set)."""
    return row is not None and row.last_success_at is not None


def evidence_view(row):
    """The evidence a person reads for one tracking row, or None when there is no row.

    Reads `row.registry_profile` only when the stored evidence names no registry: load it with the row in a list."""
    if row is None:
        return None
    data = _parsed(row.outcome_evidence)
    registry_name = data.get('registry_name') or None
    if not registry_name and row.registry_profile is not None:
        registry_name = row.registry_profile.name
    via_feed = registry_name == feed_version_source.REGISTRY_NAME
    source = data.get('advisory_source')
    source_label = _SOURCE_LABELS.get(source)
    reason = row.outcome_reason or row.last_check_error or ''
    return {
        'row_id': row.id,
        'has_evidence': has_evidence(row),
        'last_verified_at': row.last_success_at,
        'last_checked_at': row.last_checked_at,
        'next_check_at': row.next_check_at,
        'outcome': row.outcome,
        'outcome_label': outcome_label(row.outcome),
        'outcome_reason': reason_text(reason),
        'advisory_ids': _strings(data.get('advisory_ids')),
        'advisory_source': source_label() if source_label else (source or None),
        'matched_ranges': _strings(data.get('matched_ranges')),
        'registry_name': registry_name,
        'via_feed': via_feed,
        'registry_latest_version': data.get('registry_latest_version') or None,
        'failure_streak': row.failure_streak or 0,
    }


def outcome_label(outcome):
    """The outcome a check reached, in words. NULL is a row decided before outcomes were recorded."""
    labels = {
        'confirmed_no_fix': lambda: gettext('Confirmed: no fix exists'),
        'confirmed_fix_available': lambda: gettext('Confirmed: a fix is published'),
        'newer_release_needs_review': lambda: gettext('A newer release exists, needs review'),
        'unknown': lambda: gettext('Could not decide'),
        'check_failed': lambda: gettext('The registry check failed'),
    }
    render = labels.get(outcome)
    return render() if render else gettext('Not recorded')
