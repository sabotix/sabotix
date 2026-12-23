"""RPT-01 part 1: what a report says about the scan run itself (the scanner, its rules, when it ran, how much it read).

A parser's `describe_report` hands this over in `coverage['scan_meta']`; the import stores it, capped, in
`n_test_import.scan_metadata`. It is evidence for the scan report's "scope and method" section and nothing else: no
hash, dedup field, status or close-old decision reads it, and a field a report does not carry is left out (a reader
prints "not recorded", never a guess). Old imports have none.

Keys, all optional (`build()` drops an empty one):

    tool_version        the scanner's own version (Fortify engine, Semgrep, Trivy-less formats leave it out); for a v3
                        upload whose report has none, the uploader's `scanner_version` field (`declared_tool_version`)
    ruleset_version     one version when every rule pack shares it
    rulepacks           [{name, version, id, sku}]
    scan_started_at     ISO 8601 UTC, when the tool says the run started (SARIF invocation)
    scan_finished_at    ISO 8601 UTC, when the tool says the run ended (SARIF invocation)
    report_generated_at ISO 8601 UTC, when the report file was written (Fortify FVDL, ZAP, Dependency-Check,
                        CycloneDX, Trivy): close to the end of the run, but the tool does not call it that
    scan_duration_s     seconds
    files_scanned, loc, paths_scanned, source_base_path, build_label, scan_policy, filtered_categories
    scan_filter         the filter file named by `-filter` (Fortify), name only
    command_line        [arguments] (secrets in values are replaced by `***`); shown only in an opt-in appendix
    warnings_count, warnings   the tool's own warnings, the first `MAX_WARNINGS`
    report_uuid, format_version
    machine             {hostname, platform}. Never a user name (RPT-01 K7).
    data_sources        [{name, timestamp}] (Dependency-Check: the age of the vulnerability data it used)
    projects            [{name, package_manager, org}] (Snyk)
    targets             [site names] (ZAP)
    project_name        the scanned project's name (Dependency-Check)
    generator           the tool that wrote a BOM (CycloneDX `metadata.tools`)
    artifact_name, artifact_type, os   what Trivy scanned and the OS it found
    inventory_only      true on a BOM with no `vulnerabilities` array (CycloneDX): an inventory, not a scan result
    truncated           true when `cap()` shortened a list to stay under `MAX_BYTES`
    definition_name, definition_version   SCANCFG-01 phase 2: the saved scan definition a manual scan ran from
    excluded_paths, excluded_files, excluded_rules, severity_filter, ignore_unfixed, repo_config_ignored, extra_args
                        what that run left out or added (`scan_definition_service.run_summary`); declared by the
                        manual scan callback from the job's frozen snapshot (`declared_run_settings`), never read
                        from a report

The reading must never fail an import: every parser calls `safe(...)` around its extraction.

RPT-02 part 4 (`services/scan_metadata_backfill.py`) reads old manual scan imports' metadata afterwards from their
stored receipt and adds its own markers, every one starting with `backfill` (`BACKFILL_MARKERS`): where it read the
document from, when, and what came of it. A document that holds only markers says nothing about the run: read it with
`recorded()`, never with a plain truth test.
"""
import contextlib
import contextvars
import json
import logging
import re
from datetime import datetime, timedelta, timezone

logger = logging.getLogger(__name__)

#: The stored document's size limit (serialised JSON, UTF-8). Longer lists are cut first, then the lists go.
MAX_BYTES = 64 * 1024
MAX_WARNINGS = 20
#: List caps applied while building; `cap()` only has to act on a pathological report.
MAX_RULEPACKS = 100
MAX_CATEGORIES = 300
MAX_COMMAND_ARGS = 100
MAX_TEXT = 300

#: Keys whose value is a list `cap()` may shorten, longest-first candidates.
_LIST_KEYS = ('filtered_categories', 'command_line', 'rulepacks', 'warnings', 'data_sources', 'projects', 'targets',
              'excluded_paths', 'excluded_files', 'excluded_rules', 'severity_filter', 'extra_args')
#: SCANCFG-01 phase 2: the keys `declared_run_settings` may add (a report never supplies them).
RUN_SETTING_KEYS = ('definition_name', 'definition_version', 'excluded_paths', 'excluded_files', 'excluded_rules',
                    'severity_filter', 'ignore_unfixed', 'repo_config_ignored', 'extra_args',
                    # SCANCFG-02 K5: 'product' when the definition was a Product's template (absent otherwise).
                    'definition_source')

#: A name that holds a credential: `--password`, `-Dsonar.login`, `SONAR_TOKEN`, `DB_PWD`, `MYSQL_PASS`, `api-key`.
_SECRET_WORD = re.compile(r'(pass|pwd|secret|token|api[-_.]?key|access[-_.]?key|private[-_.]?key|credential|auth'
                          r'|login|cookie|session)', re.IGNORECASE)
#: Short flags whose next argument is a credential (`-p hunter2`, as mysql, docker login and many CLIs read it).
_SECRET_SHORT_FLAGS = frozenset({'-p'})
#: `scheme://user:password@host`: everything between `://` and the authority's last `@`.
_URL_USERINFO = re.compile(r'(?i)\b([a-z][a-z0-9+.-]{1,15}://)([^\s]*)@')
#: `Authorization: <scheme> <value>` and a bare `Bearer <value>` / `Basic <value>` inside one argument.
_AUTH_HEADER = re.compile(r'(?i)\b((?:proxy-)?authorization\s*:\s*)\S.*$')
_AUTH_SCHEME = re.compile(r'(?i)\b(bearer|basic|token)(\s+)\S+')
_AUTH_SCHEME_WORDS = frozenset({'bearer', 'basic'})


def text_of(value, limit=MAX_TEXT):
    """A trimmed string, or None when there is nothing to keep."""
    if value is None:
        return None
    value = str(value).strip()
    return value[:limit] if value else None


def int_of(value):
    """A non-negative int from a number or numeric string, or None."""
    try:
        if isinstance(value, bool):
            return None
        number = int(float(str(value).strip()))
    except (TypeError, ValueError, OverflowError):
        return None
    return number if number >= 0 else None


def iso_utc(value):
    """`2026-08-11T11:48:35Z` from an ISO 8601 timestamp, a `date` + `time` pair or a datetime; None when unreadable.

    A timestamp without an offset is read as UTC (an externally sourced time is UTC).
    """
    if value is None:
        return None
    if isinstance(value, datetime):
        parsed = value
    else:
        raw = str(value).strip()
        if not raw:
            return None
        raw = raw.replace('Z', '+00:00') if raw.endswith('Z') else raw
        raw = raw.replace(' ', 'T', 1) if 'T' not in raw else raw
        try:
            parsed = datetime.fromisoformat(raw)
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    try:
        return parsed.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    except (OverflowError, ValueError):
        # `0001-01-01T00:00:00+05:00` is before year 1 in UTC: this field is unreadable, not the whole report.
        return None


def minus_seconds(iso, seconds):
    """`iso` (as `iso_utc` writes it) minus `seconds`, same shape; None when either is unusable."""
    if not iso or seconds is None:
        return None
    try:
        return (datetime.strptime(iso, '%Y-%m-%dT%H:%M:%SZ') - timedelta(seconds=seconds)).strftime(
            '%Y-%m-%dT%H:%M:%SZ')
    except ValueError:
        return None


def _mask_userinfo(match):
    rest = match.group(2)
    authority_end = min([i for i in (rest.find('/'), rest.find('?'), rest.find('#')) if i >= 0] or [len(rest)])
    if '@' not in rest[:authority_end] and ':' not in rest[:authority_end]:
        # `https://host/path/@user` has no userinfo; only the part before the path can.
        if '/' in rest:
            return match.group(0)
    return f'{match.group(1)}***@'


def redact_text(argument):
    """One argument with credentials inside it masked: URL userinfo (`https://***@host`), an `Authorization:` header's
    value and the value after `Bearer`/`Basic`/`token`."""
    argument = str(argument)
    argument = _URL_USERINFO.sub(_mask_userinfo, argument)
    argument = _AUTH_HEADER.sub(lambda m: f'{m.group(1)}***', argument)
    argument = _AUTH_SCHEME.sub(lambda m: f'{m.group(1)}{m.group(2)}***', argument)
    return argument


def _secret_name(name):
    bare = name.lstrip('-')
    if bare.startswith('D') and name.startswith('-D'):
        bare = bare[1:]
    return bool(_SECRET_WORD.search(bare))


def redact_arguments(arguments):
    """Command-line arguments with every credential replaced by `***` (review 086 O1).

    - `-Dname=value`, `--name=value` and `NAME=value` where the name looks like a credential keep the name;
    - the argument after a credential flag given on its own (`--password x`, `--token x`, `-Dsonar.login x`) and after
      a short credential flag (`-p x`) is hidden;
    - `user:password@` in a URL, an `Authorization:` header value and the value after `Bearer`/`Basic` are masked,
      wherever they sit in an argument, and a bare `Bearer`/`Basic` argument hides the next one.

    Applied when a parser stores the command line and again when a report draws it, so a command line stored before
    this rule is masked on paper too. Nothing else is touched.
    """
    cleaned, hide_next = [], False
    for argument in arguments:
        argument = str(argument)
        if hide_next:
            cleaned.append('***')
            hide_next = False
            continue
        name, equals, _value = argument.partition('=')
        if equals and ' ' not in name and _secret_name(name):
            cleaned.append(f'{name}=***')
            continue
        masked = redact_text(argument)
        if not equals and argument.startswith('-') and (argument in _SECRET_SHORT_FLAGS or _secret_name(argument)):
            hide_next = True
        elif argument.strip().lower() in _AUTH_SCHEME_WORDS or re.fullmatch(r'(?i)(proxy-)?authorization:?',
                                                                              argument.strip()):
            hide_next = True
        cleaned.append(masked[:MAX_TEXT])
    return cleaned


def build(**values):
    """The metadata document: `values` without the empty ones (None, '', [], {}); None when nothing is left."""
    meta = {}
    for key, value in values.items():
        if isinstance(value, dict):
            value = {k: v for k, v in value.items() if v not in (None, '', [], {})}
        if value in (None, '', [], {}):
            continue
        meta[key] = value
    return meta or None


#: CIH-01: set (True) on a BOM that has no `vulnerabilities` array: its import status is `unknown`, and a reader that
#: prints a status says "inventory only" instead (`locale_service.import_status_key`). A display marker; no status
#: rule reads it, and imports from before it was written have none.
INVENTORY_ONLY = 'inventory_only'


def mark_inventory_only(coverage):
    """Add the `inventory_only` marker to a parser's coverage dict (next to the metadata it already holds)."""
    coverage['scan_meta'] = {**(coverage.get('scan_meta') or {}), INVENTORY_ONLY: True}
    return coverage


#: SEMGREP-CLOSE-RULES-01: how many open findings of its stream a Semgrep Run scan left open because it did not have
#: their rules (written by the import, never by a report; absent when none). The scan page shows it.
KEPT_OPEN_RULE_NOT_RUN = 'kept_open_rule_not_run'


def add_to(coverage, meta):
    """Put `meta` into a parser's coverage dict (nothing when it is empty); returns the dict."""
    if meta:
        coverage['scan_meta'] = meta
    return coverage


#: SCAN-VER: a scanner that never writes its own version into its report (Trivy's JSON) is named by the uploader. A
#: version is at most this long and starts with a letter or digit, then letters, digits and `. _ + - ~ :` (`0.74.0`,
#: `v1.52.0`, `1.177.0+build.3`): no blank, no control character, nothing a page or a command line could misread.
MAX_DECLARED_VERSION = 50
DECLARED_VERSION_PATTERN = re.compile(r'[0-9A-Za-z][0-9A-Za-z._+~:\-]*')

_declared_version = contextvars.ContextVar('scan_meta_declared_tool_version', default=None)
_declared_run_settings = contextvars.ContextVar('scan_meta_declared_run_settings', default=None)
_scanner_ran_to_end = contextvars.ContextVar('scan_meta_scanner_ran_to_end', default=False)


def declared_version_problem(value):
    """None when `value` is a usable declared scanner version (or empty), else a short reason for a 422."""
    if value is None or not str(value).strip():
        return None
    text = str(value).strip()
    if len(text) > MAX_DECLARED_VERSION:
        return f'is longer than the {MAX_DECLARED_VERSION} characters it may have.'
    if not DECLARED_VERSION_PATTERN.fullmatch(text):
        return 'may hold only letters, digits and . _ + - ~ : and must start with a letter or digit.'
    return None


@contextlib.contextmanager
def declared_tool_version(value):
    """While active, an import stores `value` as the scan's `tool_version` when its report names none (`with_declared`).

    The v3 upload's `scanner_version` field. The report's own version always wins; this only fills the gap. A bad value
    is ignored here (the route refuses it first, with `declared_version_problem`)."""
    text = str(value).strip() if value is not None else ''
    token = _declared_version.set(text if text and declared_version_problem(text) is None else None)
    try:
        yield
    finally:
        _declared_version.reset(token)


@contextlib.contextmanager
def declared_run_settings(settings):
    """SCANCFG-01 phase 2: while active, an import stores `settings` (`scan_definition_service.run_summary` of the
    manual scan job: the definition's name and version, what it left out, its extra arguments) in the scan's metadata,
    so the report's method section can say "this scan excluded X". Only `RUN_SETTING_KEYS` are kept; they replace a
    report's value of the same name (a report has none). None or empty: nothing is added."""
    kept = {key: value for key, value in (settings or {}).items()
            if key in RUN_SETTING_KEYS and value not in (None, '', [], {})} if isinstance(settings, dict) else {}
    token = _declared_run_settings.set(kept or None)
    try:
        yield
    finally:
        _declared_run_settings.reset(token)


@contextlib.contextmanager
def scanner_ran_to_end(proven):
    """GITLEAKS-CLEAN-01: while active with `proven` true, a parser whose report cannot prove by itself that the scanner
    finished (Gitleaks' bare `[]`) may read it as complete (`run_proven_to_end`).

    Only the manual scan callback opens this, and only for a task whose runner delivered the scanner's own exit code and
    it was 0: the scanner ran to the end and its report is what it wrote. A CI upload never opens it, so a bare `[]`
    from CI stays unknown and closes nothing."""
    token = _scanner_ran_to_end.set(bool(proven))
    try:
        yield
    finally:
        _scanner_ran_to_end.reset(token)


def run_proven_to_end():
    """Whether the import in progress was opened with `scanner_ran_to_end(True)`."""
    return _scanner_ran_to_end.get()


def with_declared(meta):
    """`meta` with the declared scanner version as `tool_version` when the report gave none, and the declared run
    settings (`declared_run_settings`) added (a new dict; `meta` itself is not changed). `meta` unchanged when nothing
    was declared."""
    declared = _declared_version.get()
    run_settings = _declared_run_settings.get()
    if declared and not (isinstance(meta, dict) and meta.get('tool_version')):
        meta = {**(meta if isinstance(meta, dict) else {}), 'tool_version': declared}
    if run_settings:
        meta = {**(meta if isinstance(meta, dict) else {}), **run_settings}
    return meta


def safe(reader, *args, **kwargs):
    """`reader(*args, **kwargs)`, or None when it raises: the metadata is an extra and never fails a report."""
    try:
        return reader(*args, **kwargs)
    except Exception:
        logger.warning('[SCAN-META] metadata of a report could not be read', exc_info=True)
        return None


def _size(meta):
    return len(json.dumps(meta, ensure_ascii=False, default=str).encode('utf-8'))


def cap(meta, max_bytes=MAX_BYTES):
    """`meta` within `max_bytes` serialised; None for a missing or non-dict document.

    Over the limit, the longest list is halved (and `truncated` set) until it fits; if every list is gone and it is
    still too big (a runaway scalar), only the short scalar fields are kept.
    """
    if not isinstance(meta, dict) or not meta:
        return None
    meta = dict(meta)
    if _size(meta) <= max_bytes:
        return meta
    meta['truncated'] = True
    while _size(meta) > max_bytes:
        longest = max((k for k in _LIST_KEYS if isinstance(meta.get(k), list) and meta[k]),
                      key=lambda k: _size(meta[k]), default=None)
        if longest is None:
            break
        shortened = meta[longest][:len(meta[longest]) // 2]
        if shortened:
            meta[longest] = shortened
        else:
            del meta[longest]
    if _size(meta) > max_bytes:
        meta = {k: v for k, v in meta.items() if isinstance(v, (int, float, bool)) or
                (isinstance(v, str) and len(v) <= MAX_TEXT)}
        meta['truncated'] = True
    return meta


# --- RPT-02 part 4: metadata read afterwards ---------------------------------------------------------------------

#: Where the backfill read the document from: the manual scan receipt (`manual_scan_report.artifact_data`).
BACKFILL_SOURCE = 'backfill_source'
#: When it read it, ISO 8601 UTC.
BACKFILLED_AT = 'backfilled_at'
#: What came of it: `read` (the parser's keys are beside it), `empty` (the parser read nothing), `unreadable` (the
#: parser did not recognise the file) or `error` (the reading raised; the reference is in `backfill_error_ref`).
BACKFILL_RESULT = 'backfill_result'
BACKFILL_ERROR_REF = 'backfill_error_ref'
BACKFILL_MARKERS = (BACKFILL_SOURCE, BACKFILLED_AT, BACKFILL_RESULT, BACKFILL_ERROR_REF)
BACKFILL_READ = 'read'


def is_backfill_marker(key):
    """Whether `key` is one of the backfill's markers (they all start with `backfill`; no parser key does)."""
    return isinstance(key, str) and key.startswith('backfill')


def recorded(meta):
    """Whether a stored document says anything about the run: a dict with at least one key that is not a marker."""
    return isinstance(meta, dict) and any(not is_backfill_marker(key) for key in meta)


def read_afterwards(meta):
    """The ISO time the backfill read this document's details from the scanned file, or None (recorded at import,
    or the backfill found nothing to read)."""
    if not recorded(meta) or meta.get(BACKFILL_RESULT) != BACKFILL_READ:
        return None
    return meta.get(BACKFILLED_AT) or None
