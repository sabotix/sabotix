"""Helpers the source-code (SAST) parsers share: paths, code snippets, `sast_identity`, CWE, OWASP, titles.

No severity mapping here (that is `severity_words.py`), no XML reading
(that is `xml_stream.py`), and no choosing of one row per identity (that is
`identity.py`: `one_per_identity`, which this module used to pass on).

Moved out of `sarif.py` (PARSE-01) so the JSON SAST parsers — Semgrep JSON,
Bandit, Gosec, SonarQube — render a finding the same way the SARIF parser does.
`as_list` (a string is one label) and `cwe_number` (drops leading zeros) differ from the other parsers' copies on
purpose: see `fields.py`'s docstring.
"""
import html
import re
from contextlib import contextmanager
from contextvars import ContextVar

from services.standards_data import is_supported_owasp_tag

# Maps a source file extension to the class the <code> block advertises, so a
# highlighter can pick it up. Absence of a language is not an error.
CODE_LANG_BY_EXT = {
    'py': 'python', 'js': 'javascript', 'ts': 'typescript',
    'tsx': 'typescript', 'jsx': 'javascript', 'go': 'go',
    'java': 'java', 'rb': 'ruby', 'php': 'php', 'cs': 'csharp',
    'sh': 'bash', 'bash': 'bash', 'yml': 'yaml', 'yaml': 'yaml',
    'html': 'html', 'sql': 'sql', 'json': 'json', 'c': 'c', 'cpp': 'cpp',
}

#: The manual-scan runner's checkout root (Kubernetes jobs scan /workspace/src).
_RUNNER_CHECKOUT_PREFIXES = ('file:///workspace/src/', '/workspace/src/',
                             'workspace/src/', './workspace/src/')


#: IAV-11: the longest `source_root` an upload may send (a Linux PATH_MAX is 4096; a CI checkout is far shorter).
SOURCE_ROOT_MAX_LENGTH = 1024
_WINDOWS_ABSOLUTE = re.compile(r'^[A-Za-z]:/')
_CONTROL_CHARACTERS = re.compile(r'[\x00-\x1f\x7f]')
#: The `SourceRootStrip` of the parse in progress (`applied_source_root`); None when the upload sent no root.
_SOURCE_ROOT: ContextVar = ContextVar('parser_source_root', default=None)


class SourceRootError(ValueError):
    """A `source_root` value the import cannot use; the message says why."""


def normalize_source_root(value):
    """IAV-11: the upload's `source_root`, checked and in the form the parsers compare paths with.

    An absolute directory (POSIX ``/builds/x`` or Windows ``C:\\builds\\x``), at most `SOURCE_ROOT_MAX_LENGTH`
    characters, no control character, no ``.`` or ``..`` segment and not the filesystem root itself. Backslashes become
    ``/``, repeated separators collapse, trailing separators go: ``/builds/x/`` and ``/builds/x`` are the same root.
    Raises SourceRootError otherwise.
    """
    raw = str(value or '')
    if not raw:
        raise SourceRootError('source_root is empty.')
    if len(raw) > SOURCE_ROOT_MAX_LENGTH:
        raise SourceRootError(f'source_root is {len(raw)} characters long; at most {SOURCE_ROOT_MAX_LENGTH} are '
                              f'accepted.')
    if _CONTROL_CHARACTERS.search(raw):
        raise SourceRootError('source_root contains a control character.')
    path = re.sub(r'/+', '/', raw.replace('\\', '/'))
    if not (path.startswith('/') or _WINDOWS_ABSOLUTE.match(path)):
        raise SourceRootError(f'source_root must be an absolute directory (e.g. $CI_PROJECT_DIR), not {raw!r}.')
    if any(segment in ('.', '..') for segment in path.split('/')):
        raise SourceRootError(f'source_root must not contain a "." or ".." segment: {raw!r}.')
    path = path.rstrip('/')
    if not path or re.fullmatch(r'[A-Za-z]:', path):
        raise SourceRootError('source_root must name a directory, not the filesystem root.')
    return path


class SourceRootStrip:
    """IAV-11: removes one upload's `source_root` from the source paths a parse reads, and counts what it saw.

    A path matches on whole segments: root ``/builds/app`` takes ``/builds/app/x.go`` to ``x.go`` and leaves
    ``/builds/app2/x.go`` alone. A ``file://`` URI (SARIF) is compared by its path, a Windows path with ``/`` for
    ``\\`` and its drive letter in any case. A relative path is already what the root would have made it and is
    kept as it is, so a report a CI script already made relative is read the same with or without the field. An
    absolute path outside the root is kept as reported and counted (`outside`), for the import's diagnostics.
    """

    def __init__(self, root):
        self.root = root
        self.windows = bool(_WINDOWS_ABSOLUTE.match(root + '/'))
        self.stripped = set()
        self.outside = set()

    def _comparable(self, path):
        candidate = path
        if candidate.lower().startswith('file://'):
            candidate = candidate[len('file://'):]
            if re.match(r'^/[A-Za-z]:[/\\]', candidate):     # file:///C:/x
                candidate = candidate[1:]
        return re.sub(r'/+', '/', candidate.replace('\\', '/'))

    def _relative_to_root(self, candidate):
        prefix = self.root + '/'
        if self.windows:
            if candidate[:2].lower() == prefix[:2].lower() and candidate[2:].startswith(prefix[2:]):
                return candidate[len(prefix):]
            return None
        return candidate[len(prefix):] if candidate.startswith(prefix) else None

    def apply(self, path):
        if not path:
            return path
        candidate = self._comparable(path)
        if not (candidate.startswith('/') or _WINDOWS_ABSOLUTE.match(candidate)):
            return path
        relative = self._relative_to_root(candidate)
        if relative:
            self.stripped.add(path)
            return relative
        if candidate.rstrip('/') != self.root:
            self.outside.add(path)
        return path

    def diagnostic(self):
        """The line the import's diagnostics carry when some absolute path was not under the root; else None."""
        if not self.outside:
            return None
        example = sorted(self.outside)[0]
        if len(example) > 120:
            example = example[:117] + '...'
        count = len(self.outside)
        return (f'source_root {self.root!r}: {count} absolute file path{"s" if count != 1 else ""} outside it '
                f'kept as reported (e.g. {example!r})')


@contextmanager
def applied_source_root(root):
    """Within the block, `repository_relative_path` (and so `source_path`) removes `root`. Yields the
    `SourceRootStrip`, or None when `root` is empty (nothing changes)."""
    if not root:
        yield None
        return
    strip = SourceRootStrip(root)
    token = _SOURCE_ROOT.set(strip)
    try:
        yield strip
    finally:
        _SOURCE_ROOT.reset(token)


def _runner_relative(path):
    for prefix in _RUNNER_CHECKOUT_PREFIXES:
        if path.startswith(prefix):
            return path[len(prefix):]
    return None


def repository_relative_path(value):
    """Remove the scan runner's checkout root from a reported file path.

    Kubernetes jobs scan ``/workspace/src``.  Persisting that pod-local prefix
    made every later GitLab Repository Files lookup invalid and deprived AI
    review of the surrounding source.  Other absolute paths are left alone,
    unless the upload named its checkout directory in `source_root` (IAV-11,
    `applied_source_root`): then that prefix goes too.
    """
    path = str(value or '').strip()
    relative = _runner_relative(path)
    if relative is not None:
        return relative
    strip = _SOURCE_ROOT.get()
    return strip.apply(path) if strip is not None else path


def _without_dot_slash(path):
    while path.startswith('./'):
        path = path[2:]
    return path


def source_path(value):
    """A scanner's file path as the finding stores it: runner root (and an upload's `source_root`) removed, and a
    leading ``./`` dropped (`bandit -r .` reports ``./app/x.py``, a later run from
    another directory reports ``app/x.py``; they are the same file)."""
    return _without_dot_slash(repository_relative_path(value))


def normalized_code_line(text):
    """A flagged source line as the SAST identity reads it: leading and trailing whitespace dropped, inner runs of
    whitespace (line breaks of a multi-line region included) collapsed to one space. Re-indenting is not a change."""
    return ' '.join(str(text or '').split())


#: One line of a numbered snippet: Bandit writes ``26     except:`` (number, one space, the line), gosec
#: ``27: \treturn x`` (number, colon, one space, the line).
BANDIT_NUMBERED_LINE = re.compile(r'^(\d+)(?: (.*))?$')
GOSEC_NUMBERED_LINE = re.compile(r'^(\d+):(?: (.*))?$')


def flagged_numbered_text(code, start, end, numbered_line):
    """SAST-05: the text of the flagged lines `start`..`end` out of a numbered multi-line snippet, number prefixes
    removed, or '' when the snippet does not carry the first flagged line in that format.

    Bandit and gosec print the flagged line with its neighbours, each behind its line number. The identity needs
    the flagged line only: the neighbours change without the finding changing, and the numbers change whenever the
    line moves.
    """
    if not isinstance(code, str) or not isinstance(start, int):
        return ''
    end = end if isinstance(end, int) and end >= start else start
    numbered = {}
    for row in code.splitlines():
        match = numbered_line.match(row)
        if match:
            numbered[int(match.group(1))] = match.group(2) or ''
    if start not in numbered:
        return ''
    return '\n'.join(numbered[n] for n in range(start, end + 1) if n in numbered)


def sast_identity(family, rule, path, line_text, context=''):
    """SAST-05: a finding's identity that does not depend on its line number.

    sha256 of the parser family, the rule, the repository-relative path, the flagged line's normalized text and,
    where the scanner names it, the enclosing function (`context`), so the same text in two functions of one file
    stays two identities. Only the hash is kept; the source text itself is never stored (SEC-04).

    Empty when the rule, the path or the line text is missing: no identity is made up, and such a finding keeps
    today's behaviour (a moved line is a new finding).
    """
    import hashlib
    code = normalized_code_line(line_text)
    rule = str(rule or '').strip()
    # Not `source_path`: an upload's `source_root` is removed where a parser reads its file path, and the path a
    # parser hands in here is that one. A parser that does not read `source_root` (Fortify) keeps its identity whole.
    path = str(path or '').strip()
    runner_relative = _runner_relative(path)
    path = _without_dot_slash(path if runner_relative is None else runner_relative)
    if not (rule and path and code):
        return ''
    parts = ('sast1', str(family or '').strip().lower(), rule, path, code, str(context or '').strip())
    return hashlib.sha256('\x1f'.join(parts).encode('utf-8')).hexdigest()


def code_block_description(raw_description: str, snippet_text: str,
                           file_path: str, line, end_line) -> str:
    """Render the finding description as HTML, with the code snippet escaped.

    The snippet is a verbatim slice of the scanned repository, and
    `finding.description` is rendered as HTML on the finding page. A
    snippet out of an HTML template or a JS file therefore arrives as
    markup: `<img src=x onerror=...>` in a scanned file would otherwise
    execute in the browser of every analyst who opens the finding. Every
    span of repository text below goes through html.escape, and the page
    additionally sanitizes what it renders.

    Emitting real `<pre><code>`/`<h4>` rather than markdown fences is also
    what makes the snippet display as a code block: nothing renders
    markdown in the description, so ``` fences reached the page as literal
    backticks.
    """
    body = html.escape(raw_description or '')
    if not (snippet_text and file_path):
        return body

    ext = file_path.rsplit('.', 1)[-1].lower() if '.' in file_path else ''
    code_lang = CODE_LANG_BY_EXT.get(ext, '')
    line_info = f":{line}" if line else ""
    if line and end_line and end_line > line:
        line_info = f":{line}-{end_line}"

    lang_attr = f' class="language-{code_lang}"' if code_lang else ''
    return (
        f"<p>{body}</p>"
        f"<h4>Vulnerable Code "
        f"(<code>{html.escape(file_path)}{html.escape(line_info)}</code>)</h4>"
        f"<pre><code{lang_attr}>{html.escape(snippet_text)}</code></pre>"
    )


def as_list(value) -> list:
    """A report field that should be a list of labels: a string is one label,
    a list is itself, anything else (a number, an object, null) is no labels.
    Report text is data; a wrong type must not become a 500."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return value
    return []


# A CWE id has at most four digits today. The group is bounded (and may not run on) because `int()` raises
# ValueError on more than 4300 digits, and a longer run is not a CWE id (PARSE-DIGITS).
_CWE_RE = re.compile(r'(?:CWE[-_ ]?)?(\d{1,6})(?!\d)', re.IGNORECASE)


def cwe_number(value) -> str:
    """The bare CWE number out of `89`, `"89"`, `"CWE-89"` or `"CWE-89: SQL Injection"`.

    Empty for anything else, and for 0 or negative ids (Gosec and ZAP use them
    for "no CWE").
    """
    if value is None or isinstance(value, bool):
        return ''
    match = _CWE_RE.match(str(value).strip())
    if not match or int(match.group(1)) <= 0:
        return ''
    return str(int(match.group(1)))


_OWASP_RE = re.compile(r'^(?:OWASP-)?(A\d{2}):(\d{4})\b', re.IGNORECASE)


def owasp_tags(values) -> list[str]:
    """`OWASP-A03:2021` tags from a scanner's OWASP labels (`"A03:2021 - Injection"`).

    Only editions we hold a catalog for are kept: category numbers are reused
    with different meanings between editions, so a tag we cannot resolve
    would match the same-numbered category of an edition we do have
    (see the SARIF parser).
    """
    tags = []
    for value in values or []:
        match = _OWASP_RE.match(str(value).strip())
        if not match:
            continue
        tag = f'OWASP-{match.group(1).upper()}:{match.group(2)}'
        if is_supported_owasp_tag(tag) and tag not in tags:
            tags.append(tag)
    return tags


def without_parentheses(text: str) -> str:
    """`re.sub(r"\\(.*?\\)", "", text)` in one pass: each `(` up to the first `)` after it on the same line.

    The regular expression backtracked on a text with many `(` and no `)`: each `(` read to the end of the line
    again, so 100 KB of them took 23 s (PARSE-09 part 1 found it in SARIF's title, part 2 in `rule_title`).
    """
    out, start = [], 0
    while True:
        opening = text.find('(', start)
        if opening < 0:
            break
        line_end = text.find('\n', opening)
        limit = len(text) if line_end < 0 else line_end
        closing = text.find(')', opening + 1, limit)
        if closing < 0:
            if line_end < 0:
                break
            out.append(text[start:line_end + 1])
            start = line_end + 1
            continue
        out.append(text[start:opening])
        start = closing + 1
    out.append(text[start:])
    return ''.join(out)


_CWE_LABEL_RE = re.compile(r"CWE-(\d{1,6}):\s*(.+)", re.IGNORECASE)
_ACRONYMS = ("Xss", "Csrf", "Url", "Sql", "Html", "Ssl", "Tls", "Api", "Jwt", "Xml", "Xxe")


def rule_title(rule_id: str, cwe_labels=(), fallback: str = '') -> str:
    """`CWE-89: SQL Injection` — the SARIF parser's naming, without the location.

    The name comes from the rule's CWE label when it has one
    (`CWE-89: Improper Neutralization ... ('SQL Injection')` gives its quoted
    short name), else from the last dotted segment of the rule id, else from
    `fallback`. The location is left out: it is the finding's `file_path` and
    `line`, and a title that moves with the line would change on every edit.
    """
    cwe_id, cwe_name = '', ''
    for label in cwe_labels or ():
        match = _CWE_LABEL_RE.match(str(label).strip())
        if match:
            cwe_id = str(int(match.group(1)))
            full = match.group(2).strip()
            quoted = re.search(r"\('([^']+)'\)", full)
            cwe_name = quoted.group(1).strip() if quoted else without_parentheses(full).strip()
            break
        if not cwe_id:
            cwe_id = cwe_number(label)

    parts = [p for p in str(rule_id or '').split('.') if p]
    slug = (parts[-1] if parts else '').replace('-', ' ').replace('_', ' ').strip().title()
    for acronym in _ACRONYMS:
        slug = re.sub(rf"\b{acronym}\b", acronym.upper(), slug, flags=re.IGNORECASE)

    if cwe_name:
        name = cwe_name
    elif 3 <= len(slug) <= 50:
        name = slug
    elif fallback:
        name = re.split(r"(?<=[.!?])\s+", str(fallback).strip())[0][:80]
    else:
        name = str(rule_id or 'Security finding')
    return f"CWE-{cwe_id}: {name}" if cwe_id else name

