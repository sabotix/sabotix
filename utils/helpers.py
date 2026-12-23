import hashlib
import os
import re
from datetime import datetime, date, timedelta, timezone
from markupsafe import Markup, escape

def finite_float(value, *, minimum=None, maximum=None):
    """A form number: None when blank, else a finite float within the bounds.

    `float()` alone accepts 'nan', 'inf' and '-inf'. A NaN then passes every
    range check (all comparisons with NaN are false) and lands in the database
    (SEC-04, Semgrep nan-injection). Raises ValueError for anything that is not
    a finite number in range.
    """
    import math
    if value is None or not str(value).strip():
        return None
    number = float(str(value).strip())
    if not math.isfinite(number):
        raise ValueError('not a finite number')
    if minimum is not None and number < minimum:
        raise ValueError(f'below {minimum}')
    if maximum is not None and number > maximum:
        raise ValueError(f'above {maximum}')
    return number


def get_date_range(request):
    month = request.args.get('month')
    if month:
        try:
            y, m = map(int, month.split('-'))
            start_date = date(y, m, 1).strftime('%Y-%m-%d')
            # Get last day of month
            if m == 12: end_date = date(y+1, 1, 1) - timedelta(days=1)
            else: end_date = date(y, m+1, 1) - timedelta(days=1)
            return start_date, end_date.strftime('%Y-%m-%d'), month
        except ValueError:
            pass
    
    # Fallback to manual start/end if provided, else None
    return request.args.get('start', ''), request.args.get('end', ''), None

def format_dd_text(text):
    if not text: return text
    
    import markdown
    from utils.sanitizer import sanitize_html
    
    # Pre-process text to fix common Fortify formatting issues 
    # (e.g., missing space after headers like '###Category:' -> '### Category:')
    # The regex looks for 1 to 6 hashes at the start of a line, not followed by a space
    text_str = str(text)
    text_str = re.sub(r'^(#{1,6})(?=[^\s#])', r'\1 ', text_str, flags=re.MULTILINE)
    
    # 1. Parse markdown to HTML
    # We use nl2br for newlines, tables, and fenced_code for block formatting
    html = markdown.markdown(text_str, extensions=['nl2br', 'fenced_code', 'tables', 'sane_lists'])
    
    # 2. Key-Value Newlines for better readability (custom **Key:** format)
    keys = r"(Source|Filepath|URL|Name|Vuln ID|Unique ID|Branch|Commit|Build)"
    html = re.sub(fr"(<strong>{keys}:</strong>)", r"<br><br>\1", html, flags=re.IGNORECASE)
    
    # 3. Sanitize with bleach to allow safe HTML while stripping dangerous content
    safe_html = sanitize_html(html)
    
    # 4. Return explicit Markup so templates don't escape it again
    return Markup(safe_html)

def calculate_age(d):
    if not d: return 0
    if hasattr(d, "hour"):
        if getattr(d, "tzinfo", None) is not None:
            d = d.astimezone(timezone.utc).date()
        else:
            d = d.date()
    elif not isinstance(d, date):
        if isinstance(d, str):
            try:
                dt = datetime.fromisoformat(d)
                if dt.tzinfo is not None:
                    d = dt.astimezone(timezone.utc).date()
                else:
                    d = dt.date()
            except (ValueError, TypeError):
                try: d = datetime.strptime(d[:10], '%Y-%m-%d').date()
                except ValueError:
                    return 0
        else:
            try: d = d.date()
            except (ValueError, AttributeError):
                return 0
    today = datetime.now(timezone.utc).date()
    days = (today - d).days
    return max(0, days)

def to_utc_aware(dt):
    """Normalize any date/datetime (naive or aware) to a UTC-aware datetime."""
    if dt is None:
        return None
    if isinstance(dt, date) and not isinstance(dt, datetime):
        dt = datetime.combine(dt, datetime.min.time())
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)

def calculate_sla_status(finding_date, severity, sla_expiration_date=None, *, policy_state=None,
                         product_id=None, policy_cache=None):
    """
    Calculate graduated SLA status.
    Returns: {
        'status': 'success'|'warning'|'danger',
        'label': str,
        'css_class': str,
        'days_remaining': int|None,
        'days_overdue': int|None
    }
    `policy_cache`, a dict the caller keeps across one page's rows, memoises the looked-up policy state by
    (product_id, severity): the lookup is two or three queries, and a page has a handful of distinct pairs.
    """
    today = datetime.now(timezone.utc).date()
    if product_id is not None and policy_state is None:
        from services.sla_service import SLAService
        cache_key = (product_id, severity)
        if policy_cache is not None and cache_key in policy_cache:
            policy_state = policy_cache[cache_key]
        else:
            policy_state = SLAService.get_sla_policy(severity, product_id)['state']
            if policy_cache is not None:
                policy_cache[cache_key] = policy_state
    if policy_state in ('disabled', 'unknown') or not sla_expiration_date:
        state = policy_state if policy_state in ('disabled', 'unknown') else 'missing_deadline'
        label = {'disabled': 'SLA disabled', 'unknown': 'SLA unknown',
                 'missing_deadline': 'No SLA deadline'}.get(state, 'No SLA deadline')
        return {'status': 'success', 'state': state, 'label': label,
                'css_class': 'secondary', 'days_remaining': None, 'days_overdue': None}

    if sla_expiration_date:
        if not isinstance(sla_expiration_date, (date, datetime)):
            try: sla_expiration_date = datetime.strptime(str(sla_expiration_date)[:10], '%Y-%m-%d').date()
            except ValueError: sla_expiration_date = None
        elif isinstance(sla_expiration_date, datetime):
            sla_expiration_date = sla_expiration_date.date()

    # Invalid stored dates are unknown evidence, never a new deadline.
    if not sla_expiration_date:
        return calculate_sla_status(None, severity, policy_state='unknown')
    days_remaining = (sla_expiration_date - today).days
    
    if days_remaining < 0:
        overdue = abs(days_remaining)
        return {
            'status': 'danger', 
            'label': f'{overdue}d overdue', 
            'css_class': 'danger',
            'days_remaining': None, 
            'days_overdue': overdue
        }
    elif days_remaining == 0:
        return {
            'status': 'danger', 
            'label': 'Expiring today', 
            'css_class': 'danger',
            'days_remaining': 0, 
            'days_overdue': None
        }
    elif days_remaining <= 7:
        # Warning if expiring within 7 days
        return {
            'status': 'warning', 
            'label': f'{days_remaining}d left', 
            'css_class': 'warning',
            'days_remaining': days_remaining, 
            'days_overdue': None
        }
    else:
        return {
            'status': 'success', 
            'label': f'{days_remaining}d left', 
            'css_class': 'success',
            'days_remaining': days_remaining, 
            'days_overdue': None
        }


import functools

@functools.lru_cache(maxsize=1)
def get_app_version(changelog_path=None):
    """
    Extract the latest release version from CHANGELOG.md.
    Scans for the first '## [X.Y.Z]' version heading in the changelog file.
    """
    if not changelog_path:
        root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        changelog_path = os.path.join(root_dir, 'CHANGELOG.md')
    
    try:
        if os.path.exists(changelog_path):
            with open(changelog_path, 'r', encoding='utf-8') as f:
                for line in f:
                    match = re.match(r'^##\s*\[(\d+\.\d+\.\d+[^\]]*)\]', line.strip())
                    if match:
                        return match.group(1)
    except Exception:
        pass
    return '0.2.62'


# Cache-busting is deliberately NOT get_app_version().
#
# get_app_version() reads the first '## [X.Y.Z]' heading out of CHANGELOG.md,
# and day-to-day work lands under '## [Unreleased]', which that pattern does
# not match. The version therefore stays pinned to the last released heading
# across every deploy in between -- it sat at 0.6.2 while CSS and JS shipped
# repeatedly -- so returning browsers kept being handed '?v=0.6.2', a URL they
# already had cached, and never fetched the new file. A fix that a user cannot
# see is not a fix, and this one silently affected every stylesheet and script
# on every page.
#
# The asset version is the file's own content hash instead, so it changes when
# (and only when) the file does. Both pods run the same image, so they derive
# the same hash for the same asset and a user moving between them is not sent
# back and forth between two URLs.
_ASSET_VERSION_CACHE = {}


def get_asset_version(static_path, root=None):
    """Short content hash of a static file, for a cache-busting query string.

    Memoised on (mtime, size) rather than forever: in the container the file
    never changes so the hash is computed once, while a local edit during
    development still takes effect without a restart.

    Falls back to the release version if the file cannot be read -- a missing
    asset is a separate bug, and it should not take the page down with it.
    """
    if root is None:
        root = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'static')
    full = os.path.join(root, static_path)
    try:
        stat = os.stat(full)
    except OSError:
        return get_app_version()

    stamp = (stat.st_mtime_ns, stat.st_size)
    cached = _ASSET_VERSION_CACHE.get(full)
    if cached and cached[0] == stamp:
        return cached[1]

    digest = hashlib.sha256()
    try:
        with open(full, 'rb') as handle:
            for chunk in iter(lambda: handle.read(65536), b''):
                digest.update(chunk)
    except OSError:
        return get_app_version()

    version = digest.hexdigest()[:10]
    _ASSET_VERSION_CACHE[full] = (stamp, version)
    return version




_FIX_VERSION_RE = re.compile(
    r'^[vV]?[0-9][A-Za-z0-9._:+~-]*(?: *, *[vV]?[0-9][A-Za-z0-9._:+~-]*)*$'
)


def parse_fix_version(mitigation):
    """Return the fixed version(s) when a mitigation is nothing but versions.

    For SCA/OS findings most parsers put the fixed version and nothing else in
    `mitigation` -- 42,134 of 75,451 findings carrying one (56%) are a bare
    version or comma-separated list like "5.38.2-3.2ubuntu0.4" or
    "2.18.8, 2.21.4". Rendered as its own "Mitigation" card, that number sits
    far from the "Installed" version it is meant to be compared against, and
    the two can differ by a single character.

    When this returns a value the finding page shows it inline beside the
    installed version instead. Anything with prose or markup (2,486 findings
    carry real remediation text, e.g. "Update org.springframework...") returns
    None and keeps its own card.
    """
    if not mitigation:
        return None
    value = mitigation.strip()
    # `mitigation` is rendered with |safe, so it can carry markup; only ever
    # inline a value that is plainly a version.
    if not value or '<' in value or '\n' in value or len(value) > 60:
        return None
    if not _FIX_VERSION_RE.match(value):
        return None
    return value


# Fix statements whose versions can be lifted out for the inline
# "Installed -> Fixed in" comparison. Deliberately a closed set of shapes that
# name patched versions -- never a general "find numbers in prose" sweep.
_FIX_SENTENCE_PATTERNS = [
    # "Versions 4.1.135.Final and 4.2.15.Final patch the issue"
    re.compile(r'\bversions?\s+(?P<v>v?\d[\w.+-]*(?:\s*(?:,\s*and|,|and|&)\s*v?\d[\w.+-]*)*)\s+'
               r'(?:patch|fix|resolve|address|correct)(?:es|ed)?\b', re.IGNORECASE),
    # "Prior to versions 4.1.135.Final and 4.2.15.Final"
    re.compile(r'\bprior to\s+versions?\s+(?P<v>v?\d[\w.+-]*(?:\s*(?:,\s*and|,|and|&)\s*v?\d[\w.+-]*)*)',
               re.IGNORECASE),
    # "Fixed in 4.2.17.Final and 4.1.137.Final", "fixed in v1.83.0"
    re.compile(r'\b(?:fixed|patched|resolved)\s+in\s+(?:the\s+[\w.]+\s+line\s+in\s+)?'
               r'(?:version\s+)?(?P<v>v?\d[\w.+-]*(?:\s*(?:,\s*and|,|and|&)\s*v?\d[\w.+-]*)*)',
               re.IGNORECASE),
    # "DOMPurify before 3.4.0"
    re.compile(r'\bbefore\s+(?:version\s+)?(?P<v>v?\d[\w.-]*)', re.IGNORECASE),
    # "Users are advised to upgrade to 2.0.0"
    re.compile(r'\bupgrad(?:e|ing)\s+to\s+(?:version\s+)?(?P<v>v?\d[\w.+-]*(?:\s*(?:,\s*and|,|and|&)\s*v?\d[\w.+-]*)*)',
               re.IGNORECASE),
]


def extract_fix_versions(mitigation):
    """Pull the patched version(s) out of a fix SENTENCE, for inline display.

    parse_fix_version() only accepts a mitigation that is nothing but versions.
    That left the commonest advisory wording -- "Versions 4.1.135.Final and
    4.2.15.Final patch the issue" -- rendering as a card three sections above
    the installed version it is meant to be compared against, which is the
    whole problem the inline row exists to solve.

    Unlike parse_fix_version, a hit here does NOT suppress the Mitigation card:
    the sentence can carry qualifications the bare versions lose entirely
    ("fixed in 3.2.7; the 2.x branch was never patched"). The versions are a
    shortcut for the eye, not a replacement for the text.

    Returns a display string like "4.1.135.Final, 4.2.15.Final", or None.
    """
    if not mitigation:
        return None
    text = mitigation.strip()
    if not text or '<' in text or len(text) > 400:
        return None
    # Advisory text is markdown: "Fixed in **4.0.6**, **3.0.5**, and **2.5.6**".
    text = text.replace('*', '').replace('`', '')

    for pattern in _FIX_SENTENCE_PATTERNS:
        m = pattern.search(text)
        if not m:
            continue
        versions = [v.strip() for v in re.split(r'\s*(?:,\s*and|,|and|&)\s*', m.group('v')) if v.strip()]
        # Drop duplicates while keeping the advisory's own order.
        seen, ordered = set(), []
        for v in versions:
            if v not in seen:
                seen.add(v)
                ordered.append(v)
        if ordered:
            return ', '.join(ordered)
    return None


#: An unfilled CNA template slot in NVD text ("Users are recommended to upgrade to version [FIXED_VERSION], which fixes
#: the issue."), the upstream record's own gap.
FIXED_VERSION_PLACEHOLDER = '[FIXED_VERSION]'


def fill_fixed_version_placeholder(text, mitigation=None):
    """`text` with the literal `[FIXED_VERSION]` placeholder replaced, for display only (stored data is never changed).

    The placeholder becomes the fixed version this finding's `mitigation` names (`parse_fix_version`, else
    `extract_fix_versions`) when that is exactly one version. With none known, or several (a sentence that names
    "4.1, 4.2" does not read as one version), the sentence holding the placeholder is dropped instead. Text without the
    placeholder comes back unchanged. Used by the finding page and the scan report, so both say the same.
    """
    if not text or FIXED_VERSION_PLACEHOLDER not in text:
        return text
    version = parse_fix_version(mitigation) or extract_fix_versions(mitigation)
    if version and ',' not in version and '[' not in version:
        return text.replace(FIXED_VERSION_PLACEHOLDER, version)
    dropped = _drop_placeholder_sentences(text)
    # Trailing blanks per line: a `[ \t]+\n` regex backtracks quadratically on a long run of blanks.
    dropped = '\n'.join(line.rstrip(' \t') for line in dropped.split('\n'))
    return re.sub(r'\n{3,}', '\n\n', dropped).strip()


def _drop_placeholder_sentences(text):
    """`text` without each sentence that holds the placeholder, in one linear pass.

    A sentence runs from just after the previous `.` or newline to the next `.` or newline; a closing `.` and the blanks
    after it go too (a newline stays). Uses `find`/`rfind`, never a regex that backtracks on text with no `.`.
    """
    out = []
    pos = 0
    n = len(text)
    while True:
        hit = text.find(FIXED_VERSION_PLACEHOLDER, pos)
        if hit < 0:
            break
        start = max(text.rfind('.', pos, hit), text.rfind('\n', pos, hit)) + 1
        start = max(start, pos)
        end = hit + len(FIXED_VERSION_PLACEHOLDER)
        newline = text.find('\n', end)
        limit = n if newline < 0 else newline
        dot = text.find('.', end, limit)
        end = limit if dot < 0 else dot
        if end < n and text[end] == '.':
            end += 1
        while end < n and text[end] in ' \t':
            end += 1
        out.append(text[pos:start])
        pos = end
    out.append(text[pos:])
    return ''.join(out)


class InvalidObjectId(ValueError):
    """A client-supplied object ID did not meet the strict integer contract."""


def parse_object_id(value):
    """One client-supplied object ID, or raise InvalidObjectId.

    Mutation routes take their targets straight from the request body, so the
    conversion is part of the authorization boundary rather than a formatting
    convenience. ``int(value)`` is not that conversion: it *truncates*, so a
    request naming finding ``1.9`` — a value no client legitimately sends —
    silently became a request to mutate finding ``1``, one the caller may well
    have no access to. It also accepts ``True`` as ``1`` and quietly strips
    surrounding whitespace and underscores from numeric strings.

    Accepted, and nothing else:

    * a JSON integer (``int``, but never ``bool`` — ``bool`` is an ``int``
      subclass and ``True`` would otherwise pass every check below);
    * a string of ASCII digits only, optionally wrapped in whitespace, because
      HTML form fields cannot carry a type. ``"1.9"``, ``"1e3"``, ``"+1"``,
      ``"１"`` (full-width) and ``"1_0"`` are all rejected rather than guessed at.

    Floats are rejected even when integral: ``1.0`` reaching a mutation route
    means the caller is not sending what this contract asks for, and accepting
    it is what makes ``1.9`` look like a near-miss instead of a rejection.
    """
    if isinstance(value, bool):
        raise InvalidObjectId("boolean is not an object ID")
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str):
        stripped = value.strip()
        # str.isdigit() accepts superscripts and other numeric-looking
        # codepoints that int() then happily converts; pin it to ASCII.
        if not stripped or not all('0' <= ch <= '9' for ch in stripped):
            raise InvalidObjectId(f"not a plain integer: {value!r}")
        parsed = int(stripped)
    else:
        raise InvalidObjectId(f"unsupported object ID type: {type(value).__name__}")
    if parsed <= 0:
        raise InvalidObjectId("object ID must be positive")
    return parsed


def parse_object_ids(values):
    """Every ID in a client-supplied list, or raise InvalidObjectId.

    All-or-nothing on purpose: a batch containing one unusable target is a
    malformed request, and mutating the rest of it would apply an action to a
    set the caller never actually named. Order is preserved and duplicates are
    collapsed, so callers can use the result directly as the target set.
    """
    if not isinstance(values, (list, tuple)):
        raise InvalidObjectId("expected a list of object IDs")
    return list(dict.fromkeys(parse_object_id(v) for v in values))


_ISO_DATE_RE = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}')


def parse_form_date(raw):
    """A date out of a form field: ``None`` for an empty or missing value, a ``date`` for ``YYYY-MM-DD``.

    Anything else raises ValueError, so a route refuses the request instead of reading an unreadable date as
    "no date". For a Risk Acceptance that reading made the acceptance permanent without anyone asking for it.
    Only the ISO form is accepted: ``strptime`` would also take ``2026-2-3``, and ``date.fromisoformat`` takes
    ``20261231`` and week dates. ``2026-02-30`` matches the shape and is refused by ``date()``.
    """
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    if not _ISO_DATE_RE.fullmatch(text):
        raise ValueError(f"not an ISO date: {text[:32]!r}")
    return date(int(text[0:4]), int(text[5:7]), int(text[8:10]))


def ascii_int(value, *, minimum=None, maximum=None):
    """An int out of request text, or None. Never raises.

    Only a run of ASCII digits of at most nine characters (so it fits an INT4) is a number; ``str.isdigit()`` is
    not that test: it is True for "\u00b2" and other digits ``int()`` refuses (a ValueError, a 500), and
    ``int()`` itself raises on more than 4300 digits (ISDIGIT-INT). A value outside ``minimum``/``maximum`` (both
    inclusive, both optional) is None as well, so a caller treats it like an absent or invalid filter.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        number = value
        if not 0 <= number <= 999999999:
            return None
    elif isinstance(value, str):
        text = value.strip()
        if not text or len(text) > 9 or not text.isascii() or not text.isdigit():
            return None
        number = int(text)
    else:
        return None
    if minimum is not None and number < minimum:
        return None
    if maximum is not None and number > maximum:
        return None
    return number


#: Upper bound on a caller-supplied page size. A list route that hands the
#: client's number straight to LIMIT is not a bounded query — it is an
#: unbounded one with a polite default.
MAX_PAGE_SIZE = 200
DEFAULT_PAGE_SIZE = 25


def resolve_pagination(page_arg, per_page_arg, *, default_per_page=DEFAULT_PAGE_SIZE,
                       max_per_page=MAX_PAGE_SIZE):
    """Turn caller-supplied page/per_page into values a query can be run with.

    Returns (page, per_page), both guaranteed >= 1 and per_page <= max_per_page.

    The routes used `request.args.get(..., type=int)` directly, so:

    * ``per_page=0`` reached ``(total + per_page - 1) // per_page`` and raised
      ZeroDivisionError — a 500 on a list page from a query string;
    * a negative value produced a negative OFFSET/LIMIT;
    * an arbitrarily large value made the "bounded" query unbounded, which is
      the whole thing this task exists to prevent.

    A malformed value (``type=int`` already turns it into None) falls back to
    the default rather than failing: a bad page size is not a reason to refuse
    to show the list, it is a reason to show it at a sane size.
    """
    try:
        page = int(page_arg) if page_arg is not None else 1
    except (TypeError, ValueError):
        page = 1
    try:
        per_page = int(per_page_arg) if per_page_arg is not None else default_per_page
    except (TypeError, ValueError):
        per_page = default_per_page
    page = max(1, page)
    if per_page < 1:
        per_page = default_per_page
    return page, min(per_page, max_per_page)
