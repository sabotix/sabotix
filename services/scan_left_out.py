"""SCANCFG-01 phase 6: what a scan run from a saved definition left out, as lines a person can read.

One reader for the three places that say it: the manual scan job page, the scan report's method section (PDF and Word)
and the scan coverage matrix's chip. The input is the dictionary the manual scan callback stores in the import's
`scan_metadata` (`services/parsers/scan_meta.RUN_SETTING_KEYS`, built by `scan_definition_service.run_summary`), or
`run_summary`'s own answer for the job page: the same keys, so the three never disagree.

A scan without a definition carries none of the keys and prints nothing (organizer decision, 2026-10-23: the
installation-wide exclusions of a run without a definition are not recorded in this release, so the report speaks only
of per-project choices). The lines are translated when called, in the active locale; call it inside the report's
`force_locale`, never at import time, and never cache its output.
"""
from flask_babel import gettext

#: How many values of one list a line prints before it says how many more there are.
MAX_VALUES_PER_LINE = 8
#: Cut for one value (a glob, a path, a rule id, an argument).
MAX_VALUE_CHARS = 80

#: The keys that narrow what a scan looks at (a coverage chip is about these; extra arguments add, not remove).
NARROWING_KEYS = ('excluded_paths', 'excluded_files', 'excluded_rules', 'severity_filter', 'ignore_unfixed',
                  'repo_config_ignored')


def _values(raw):
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, (list, tuple)):
        return []
    out = []
    for item in raw:
        text = str(item).strip()
        if text:
            out.append(text if len(text) <= MAX_VALUE_CHARS else text[:MAX_VALUE_CHARS - 1].rstrip() + '…')
    return out


def _joined(values):
    shown = ', '.join(values[:MAX_VALUES_PER_LINE])
    extra = len(values) - MAX_VALUES_PER_LINE
    return shown + (f' (+{extra})' if extra > 0 else '')


def is_narrowing(run_settings) -> bool:
    """Whether `run_settings` records anything the scan left out (extra arguments alone do not count)."""
    if not isinstance(run_settings, dict):
        return False
    for key in NARROWING_KEYS:
        value = run_settings.get(key)
        if value is True or (isinstance(value, (list, tuple, str)) and _values(value)):
            return True
    return False


def has_any(run_settings) -> bool:
    """Whether `run_settings` carries a "Left out" line at all: a narrowing key or extra arguments."""
    return is_narrowing(run_settings) or bool(isinstance(run_settings, dict)
                                              and _values(run_settings.get('extra_args')))


def lines(run_settings) -> list:
    """The "Left out" lines of `run_settings`, translated, in a fixed order; [] when it records nothing. Never raises on
    a malformed value: an unreadable key is skipped."""
    if not isinstance(run_settings, dict):
        return []
    out = []
    paths = _values(run_settings.get('excluded_paths'))
    if paths:
        out.append(gettext('Paths: %(values)s', values=_joined(paths)))
    files = _values(run_settings.get('excluded_files'))
    if files:
        out.append(gettext('Files: %(values)s', values=_joined(files)))
    rules = _values(run_settings.get('excluded_rules'))
    if rules:
        out.append(gettext('Rules: %(values)s', values=_joined(rules)))
    severities = _values(run_settings.get('severity_filter'))
    if severities:
        out.append(gettext('Only these severities were reported: %(values)s', values=_joined(severities)))
    if run_settings.get('ignore_unfixed') is True:
        out.append(gettext('Vulnerabilities without a fix were ignored'))
    if run_settings.get('repo_config_ignored') is True:
        out.append(gettext("The repository's own scanner configuration was not used"))
    extra = _values(run_settings.get('extra_args'))
    if extra:
        from services.parsers.scan_meta import redact_arguments
        out.append(gettext('Extra arguments: %(values)s', values=_joined(redact_arguments(extra))))
    return out


def definition_label(run_settings):
    """`name vN` for the definition a run came from (None when it came from none), from the stored keys; `name vN
    (product template)` when it was a Product's template (SCANCFG-02 K5, `definition_source`), translated when called.
    Stored settings without the key (a Project's own definition, every run before templates) read as before."""
    if not isinstance(run_settings, dict) or not run_settings.get('definition_name'):
        return None
    name = str(run_settings['definition_name'])
    version = run_settings.get('definition_version')
    label = f'{name} v{version}' if version not in (None, '') else name
    if run_settings.get('definition_source') == 'product':
        return gettext('%(label)s (product template)', label=label)
    return label


def title(run_settings):
    """The coverage chip's tooltip: the definition and each line it left out, one per line ('' when there is none).
    A template filter (`left_out_title`); it translates when called."""
    items = lines(run_settings)
    if not items:
        return ''
    head = definition_label(run_settings)
    return '\n'.join(([head] if head else []) + items)
