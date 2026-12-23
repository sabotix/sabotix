"""services/issue_tracker/render.py -- one issue body, three forms (INTG-05 part C, plan §3.7, D14).

`IssueBody` is what an issue says about a finding: its title, severity, source, the scanner's description,
mitigation and references, the finding's page on the dashboard and the finding's marker. Three writers render it:

- `to_markdown()` -- GitLab and GitHub. Since part E `issue_creation_service.default_description` is this writer, and
  its output is byte for byte the body GitLab got before (`tests/test_intg_05_rendering.py` keeps a frozen copy of the
  old writer). The marker is added by the adapter's `embed_marker` (an HTML comment), as before.
- `to_adf()` -- Jira Cloud's Atlassian Document Format (version 1). Scanner text is only ever a `text` node: nothing
  in it is read as markup, so `*`, `_`, `#` and `[x](y)` stay what they are. The one `link` mark is the finding's page
  on the dashboard; a reference URL is plain text. The marker is the last paragraph, as plain text Jira's search
  indexes.
- `to_html()` -- Azure Boards (part D). Scanner text is read by the same Markdown subset as the edited body (never as
  HTML) with no link at all, written to HTML with every character of the text escaped, and the whole is passed
  through `utils/sanitizer.py`. The dashboard link is the only `<a>`. The marker is the last line,
  `<p><code>secops-finding:41</code></p>` (ADO may drop an HTML comment).
- `to_wiki()` -- Jira Data Center's wiki markup (REST v2; INTG-06 part B, K23 a, plan §3.6). Multi-line scanner text
  (description, mitigation, references) goes inside `{noformat}` blocks, where Jira reads no markup; a `{noformat`
  inside the text is broken with an entity so it cannot close the block. Short fields (title, severity, source, the
  extra lines) are escaped by `wiki_escape`: a backslash before every character the notation reads, the backslash
  itself as `&#92;` (it cannot be escaped, JRASERVER-9258), so no link, image, mention (`[~user]`), macro, table or
  emoticon comes from scanner text. The one link is the dashboard page (`[Dashboard|<url>]`); the marker is the last
  line, `{{secops-finding:41}}`.

`markdown_to_adf` reads the Markdown a person edited on the single issue form (and a sync comment) into ADF, the same
subset GitLab's issues use: headings, paragraphs with line breaks, bullet and numbered lists, fenced code, rules,
strong, emphasis, code spans and links -- a link only to the dashboard; any other address stays text.
`markdown_to_html` (INTG-05 part D) does the same for Azure Boards: the text is read by the same subset into ADF
blocks and written to HTML (`adf_to_html`), each text escaped as it is written, so only a link to the dashboard is a
link (any other becomes `text (address)`); the result is sanitized and the marker is the last `<code>`. Since SEC-082b
M5 no issue body goes through the Python-Markdown library: it was super-linear on hostile input (20 s on a backtick
run, `RecursionError` on nested lists); the in-house reader is linear.
`markdown_to_wiki` reads the same subset into wiki markup, through the same ADF (`adf_to_wiki`), so the two trackers
get the same structure and the same link rule.

DAST evidence (DAST-09): a finding with `dast_evidence` gets a "DAST evidence" section after the description, in every
form: one plain-text block of `Label: value` lines (method, URL without query, parameter, attack, evidence, confidence,
and for a site-wide finding the affected URL count with the first `DAST_URLS_SHOWN`), each value one line and bounded
(`DAST_TEXT_MAX`). The block is a fenced code block (Markdown: a fence longer than any backtick run in it), one ADF
`codeBlock` text node, `<pre><code>` with every character escaped (Azure Boards) and a `{noformat}` block (Jira DC), so
scanner text is never read as markup and no URL in it is a link. The evidence goes through the parser's mask
(`mask_value`, DAST-11) once more, so a row stored before DAST-11 shows no secret either; request and response headers
are not rendered. A finding without `dast_evidence` has no section and
its body is byte for byte what it was.

Size limits are code constants (O4): `ADF_LIMIT` (32 KiB of JSON), `HTML_LIMIT` (64 KiB) and `WIKI_BODY_LIMIT`
(30 000 characters). A body over its limit is cut field by field, a "shortened" paragraph is added before the
dashboard line, and the marker stays last. Nothing here reaches another host; nothing here reads a setting.
"""
import html
import json
import re
from dataclasses import dataclass, field, replace
from urllib.parse import urlsplit, urlunsplit

#: Jira's description is one rich-text field; 32 KiB of ADF JSON stays well under every Jira limit (plan §3.4).
ADF_LIMIT = 32 * 1024
#: Azure Boards takes far more; 64 KiB keeps a work item readable (plan §3.7).
HTML_LIMIT = 64 * 1024
#: Jira Data Center's text fields hold `jira.text.field.character.limit` characters, 32 767 by default [J29]; 30 000
#: leaves room for the lines around the scanner text (INTG-06 plan §3.6, D4).
WIKI_BODY_LIMIT = 30000
#: The sentence a shortened body ends with (English: an issue body is written once, for every reader).
SHORTENED = '… (shortened; the full text is on the dashboard)'
#: The heading levels an ADF body uses (plan §3.4: 1-3); a deeper Markdown heading is drawn at 3.
MAX_HEADING = 3
#: The longest stretch of one line the inline parser reads (SEC-082b M4); the rest of a longer line stays plain text.
#: Every rule is linear now, so this only bounds the work per line; no real line comes near it.
INLINE_PARSE_MAX = 4096

#: DAST-09: the longest attack or evidence text an issue body carries (characters), how many of a site-wide finding's
#: affected URLs it lists, and the longest URL line.
DAST_TEXT_MAX = 500
DAST_URLS_SHOWN = 5
DAST_URL_MAX = 300
#: The heading of the DAST section (English, like every label of an issue body).
DAST_HEADING = 'DAST evidence'

_CONTROL = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]')
_CODE_LANGUAGE = re.compile(r'^[A-Za-z0-9_+#.-]{1,30}$')


def _clean(text):
    """Text as an issue may carry it: a str, CRLF folded, control characters other than tab and newline dropped."""
    text = '' if text is None else str(text)
    return _CONTROL.sub('', text.replace('\r\n', '\n').replace('\r', '\n'))


def _absolute_http(url):
    return bool(url) and bool(re.match(r'^https?://[^/\s]+', str(url), re.IGNORECASE))


def fold_mentions(text):
    """Scanner text with every `@` written `(at)` (INTG-12 R12C-10, organizer decision 2026-10-10): GitHub and GitLab
    turn `@name`, `@team` and `@all` into notifications and an e-mail address into a link, in an issue body as in a
    comment. Applied to the scanner's fields of a finding's body (`IssueBody.from_finding`) and to the names in an SCA
    group's (`issue_group_service._plain`); a person's own edited text is theirs and is not changed. None stays
    None."""
    if text is None:
        return None
    return str(text).replace('@', '(at)')


# -- the body ------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class IssueBody:
    """A finding's issue body. `source` is the component line as today's body writes it (`<name> <version>`);
    `finding_url` the finding's page (`<dashboard>/finding/<id>`, relative when no dashboard address is set);
    `marker` the finding's marker (`secops-finding:<id>`); `extra_fields` more (label, value) lines after Source."""

    title: str
    severity: str
    source: str
    description: str | None = None
    mitigation: str | None = None
    references: str | None = None
    finding_url: str = ''
    marker: str | None = None
    extra_fields: tuple = field(default=())
    dast: str = ''

    @classmethod
    def from_finding(cls, finding, finding_id, dashboard_url='', marker=None):
        """The body of `finding` (the findings service's dict), as `default_description` reads it; the scanner's text
        with its mentions folded (`fold_mentions`)."""
        dast = dast_block(finding)
        if not finding.get('component_name') and finding.get('file_path'):
            line = finding.get('line')
            source = f"{finding.get('file_path')}:{line}" if line else f"{finding.get('file_path')}"
            if dast and _absolute_http(finding.get('file_path')):
                # DAST-09: a DAST finding's Source is its address without the query (the evidence block says the rest).
                source = _without_query(finding.get('file_path'))
        else:
            source = f"{finding.get('component_name') or 'Unknown'} {finding.get('component_version') or ''}"
        return cls(
            title=fold_mentions(str(finding.get('title') or '')),
            severity=str(finding.get('severity') or ''),
            source=fold_mentions(source),
            description=fold_mentions(finding.get('description')),
            mitigation=fold_mentions(finding.get('mitigation')),
            references=fold_mentions(finding.get('refs')),
            finding_url=f"{dashboard_url or ''}/finding/{finding_id}",
            marker=marker,
            dast=dast,
        )

    # -- Markdown (GitLab, GitHub) -----------------------------------------------------------------------------

    def to_markdown(self):
        """Today's Markdown body, unchanged (the marker is the adapter's `embed_marker`)."""
        lines = [
            f"# {self.title}",
            "",
            f"**Severity:** {self.severity}",
            f"**Source:** {self.source}",
        ]
        lines += [f"**{label}:** {value}" for label, value in self.extra_fields]
        lines += [
            "",
            "## Description",
            self.description or 'No description provided.',
        ]
        if self.dast:
            fence = _code_fence(self.dast)
            lines += ["", f"## {DAST_HEADING}", fence, self.dast, fence]
        lines += [
            "",
            "## Mitigation",
            self.mitigation or 'No mitigation provided.',
            "",
            "## References",
            self.references or 'None',
            "",
            "---",
            f"**Dashboard:** {self.finding_url}",
        ]
        return "\n".join(lines)

    # -- ADF (Jira Cloud) ---------------------------------------------------------------------------------------

    def to_adf(self, limit=ADF_LIMIT):
        """The body as an ADF document: scanner text in `text` nodes only, the dashboard page the one link, the
        marker the last paragraph. Cut to `limit` bytes of JSON when longer."""
        return _fit(lambda budget: self._adf(budget), [self.description, self.mitigation, self.references], limit,
                    _adf_size)

    def _adf(self, budget):
        content = [_heading(1, [_text(self.title or 'Finding')])]
        content.append(_paragraph([_text('Severity: ', ['strong']), _text(self.severity)]))
        content.append(_paragraph([_text('Source: ', ['strong']), _text(self.source)]))
        for label, value in self.extra_fields:
            content.append(_paragraph([_text(f'{label}: ', ['strong']), _text(value)]))
        shortened = False
        for heading, value, empty in (('Description', self.description, 'No description provided.'),
                                      ('Mitigation', self.mitigation, 'No mitigation provided.'),
                                      ('References', self.references, 'None')):
            content.append(_heading(2, [_text(heading)]))
            text, cut = _cut(value or empty, budget)
            shortened = shortened or cut
            content += _plain_paragraphs(text)
            if heading == 'Description' and self.dast:
                content.append(_heading(2, [_text(DAST_HEADING)]))
                content.append({'type': 'codeBlock', 'content': [_text(self.dast)]})
        if shortened:
            content.append(_paragraph([_text(SHORTENED, ['em'])]))
        content.append({'type': 'rule'})
        content.append(_paragraph([_text('Dashboard: ', ['strong']), _link_or_text(self.finding_url)]))
        if self.marker:
            content.append(_paragraph([_text(self.marker)]))
        return _doc(content)

    # -- HTML (Azure Boards) ------------------------------------------------------------------------------------

    def to_html(self, limit=HTML_LIMIT):
        """The body as sanitized HTML: scanner text read as Markdown and escaped as it is written, no link but the
        dashboard's, the marker in the last `<code>`. Cut to `limit` bytes when longer; a field over `limit`
        characters is cut to that before it is read (SEC-082b M5): it could not fit anyway."""
        from utils.sanitizer import sanitize_html
        fields = [_cut(value or '', limit)[0] for value in (self.description, self.mitigation, self.references)]
        return _fit(lambda budget: self._html(limit if budget is None else budget), fields, limit,
                    lambda text: len(text.encode('utf-8')), finish=sanitize_html)

    def _html(self, budget):
        """The body's HTML before the sanitizer (`to_html` runs it once, on the version that fits)."""
        parts = [f'<h1>{html.escape(_clean(self.title))}</h1>',
                 f'<p><strong>Severity:</strong> {html.escape(_clean(self.severity))}</p>',
                 f'<p><strong>Source:</strong> {html.escape(_clean(self.source))}</p>']
        for label, value in self.extra_fields:
            parts.append(f'<p><strong>{html.escape(_clean(label))}:</strong> {html.escape(_clean(value))}</p>')
        shortened = False
        for heading, value, empty in (('Description', self.description, 'No description provided.'),
                                      ('Mitigation', self.mitigation, 'No mitigation provided.'),
                                      ('References', self.references, 'None')):
            text, cut = _cut(value or empty, budget)
            shortened = shortened or cut
            parts.append(f'<h2>{heading}</h2>')
            parts.append(scanner_text_html(text))
            if heading == 'Description' and self.dast:
                parts.append(f'<h2>{DAST_HEADING}</h2>')
                parts.append(f'<pre><code>{html.escape(_clean(self.dast), quote=False)}\n</code></pre>')
        if shortened:
            parts.append(f'<p><em>{html.escape(SHORTENED)}</em></p>')
        parts.append('<hr>')
        url = _clean(self.finding_url)
        if _absolute_http(url):
            link = f'<a href="{html.escape(url, quote=True)}">{html.escape(url)}</a>'
        else:
            link = html.escape(url)
        parts.append(f'<p><strong>Dashboard:</strong> {link}</p>')
        if self.marker:
            parts.append(f'<p><code>{html.escape(_clean(self.marker))}</code></p>')
        return '\n'.join(parts)

    # -- wiki markup (Jira Data Center) ---------------------------------------------------------------------------

    def to_wiki(self, limit=WIKI_BODY_LIMIT):
        """The body as Jira wiki markup (K23 a): short fields escaped, the description, mitigation and references
        each in a `{noformat}` block, the dashboard page the one link, the marker the last line. Cut to `limit`
        characters when longer."""
        return _fit(lambda budget: self._wiki(budget), [self.description, self.mitigation, self.references], limit,
                    len)

    def _wiki(self, budget):
        lines = [f'h1. {wiki_escape(self.title or "Finding")}', '',
                 f'*Severity:* {wiki_escape(self.severity)}',
                 f'*Source:* {wiki_escape(self.source)}']
        lines += [f'*{wiki_escape(label)}:* {wiki_escape(value)}' for label, value in self.extra_fields]
        shortened = False
        for heading, value, empty in (('Description', self.description, 'No description provided.'),
                                      ('Mitigation', self.mitigation, 'No mitigation provided.'),
                                      ('References', self.references, 'None')):
            text, cut = _cut(value or empty, budget)
            shortened = shortened or cut
            lines += ['', f'h2. {heading}', noformat_block(text)]
            if heading == 'Description' and self.dast:
                lines += ['', f'h2. {DAST_HEADING}', noformat_block(self.dast)]
        if shortened:
            lines += ['', f'_{wiki_escape(SHORTENED)}_']
        lines += ['', '----', wiki_dashboard_line(self.finding_url)]
        if self.marker:
            lines += ['', wiki_marker(self.marker)]
        return '\n'.join(lines)


def _one_line(value, limit):
    """`value` as one line (whitespace folded), cut to `limit` characters with ` …` when longer; mentions folded."""
    text = ' '.join(_clean(value).split())
    if len(text) > limit:
        text = text[:max(limit, 0)].rstrip() + ' …'
    return fold_mentions(text)


def _without_query(url):
    """An address as the issue shows it: no query, fragment or user info (a query often carries a session or token)."""
    url = ' '.join(_clean(url).split())
    try:
        parts = urlsplit(url)
        if parts.scheme and parts.netloc:
            return urlunsplit((parts.scheme, parts.netloc.rsplit('@', 1)[-1], parts.path, '', ''))
    except ValueError:
        pass
    return re.split(r'[?#]', url, maxsplit=1)[0]


def dast_block(finding):
    """The plain-text DAST block of a finding's issue body, or '' for a finding without `dast_evidence` (DAST-09).

    One `Label: value` line per fact stored: Method, URL (the evidence address, else an absolute `file_path`; no
    query), Parameter, Attack and Evidence (each cut to `DAST_TEXT_MAX`), Confidence, and for a site-wide finding
    (`urls`, DAST-19) Affected URLs with the count and the first `DAST_URLS_SHOWN`. A finding with a stored request
    (DAST-10) adds one line, `Request: <METHOD> <path>`, from the request's first line without its query. The request,
    the response, their headers and `otherinfo` are not part of it. The parser masked the values (DAST-11); they are
    masked again here for rows stored before it (masking is idempotent)."""
    from services.parsers.dast_evidence_mask import mask_evidence
    from services.parsers.dast_exchange import request_line
    evidence = finding.get('dast_evidence')
    if not isinstance(evidence, dict) or not evidence:
        return ''
    evidence = mask_evidence(evidence)
    location = evidence.get('uri')
    if not _absolute_http(location):
        location = finding.get('file_path') if _absolute_http(finding.get('file_path')) else None
    # DAST-10: the one thing the stored request adds, its first line without the query. The request and the response
    # themselves are never part of the body.
    verb, path = request_line(evidence.get('request'))
    rows = [('Method', _one_line(evidence.get('method'), 16)),
            ('URL', _one_line(_without_query(location), DAST_URL_MAX) if location else ''),
            ('Request', _one_line(f'{verb} {path}', DAST_URL_MAX) if verb else ''),
            ('Parameter', _one_line(evidence.get('param'), 256)),
            ('Attack', _one_line(evidence.get('attack'), DAST_TEXT_MAX)),
            ('Evidence', _one_line(evidence.get('evidence'), DAST_TEXT_MAX)),
            ('Confidence', _one_line(evidence.get('confidence'), 32))]
    lines = [f'{label}: {value}' for label, value in rows if value]
    urls = [_one_line(_without_query(url), DAST_URL_MAX) for url in evidence.get('urls') or ()
            if isinstance(url, str) and _absolute_http(url)]
    if urls:
        count = evidence.get('url_count')
        count = count if isinstance(count, int) and not isinstance(count, bool) and count >= len(urls) else len(urls)
        lines.append(f'Affected URLs: {count}')
        lines += [f'- {url}' for url in urls[:DAST_URLS_SHOWN]]
        if count > DAST_URLS_SHOWN:
            lines.append(f'and {count - DAST_URLS_SHOWN} more')
    return '\n'.join(lines)


def _code_fence(text):
    """A Markdown fence no line of `text` can close: backticks, one more than the longest run in the text (min 3)."""
    longest = max((len(run) for run in re.findall(r'`+', text)), default=0)
    return '`' * max(3, longest + 1)


def scanner_text_html(text):
    """Scanner text as HTML: read by the Markdown subset (`_blocks`) for its paragraphs, lists and code, with no link
    at all (a Markdown link becomes `text (address)`), and every text escaped as it is written. An HTML comment in
    scanner text stays visible (escaped), as before. Not yet sanitized."""
    return adf_to_html(_blocks(text, None, heading_max=HTML_MAX_HEADING, strip_comments=False), None)


# -- fitting a body into its limit -----------------------------------------------------------------------------------

def _cut(text, budget):
    """(text cut to `budget` characters, whether it was cut). `budget` None leaves it whole."""
    text = _clean(text)
    if budget is None or len(text) <= budget:
        return text, False
    return text[:max(budget, 0)].rstrip() + ' …', True


#: The longest person-written Markdown a tracker that renders it (Jira, Azure Boards) is handed (SEC-082b M4): the
#: largest of the render limits. Each renderer cuts to its own limit again before it parses.
EDITED_SOURCE_MAX = max(ADF_LIMIT, HTML_LIMIT, WIKI_BODY_LIMIT)


def cap_source(text, limit=EDITED_SOURCE_MAX):
    """`text` cleaned and cut to `limit` characters (with ` …` when cut), before anything parses it."""
    return _cut(text, limit)[0]


def _fit(build, fields, limit, size_of, finish=None):
    """`build(None)`, or -- when its size is over `limit` -- `build(budget)` with the longest per-field budget that
    fits (each long field cut to `budget` characters). Never loops for ever: a body that does not fit even with
    every field cut to nothing is returned that way.

    `finish` (the sanitizer) is applied once, to the version chosen, not to every try (SEC-082b M5: on a long body the
    sanitizer was most of the time). Should it make that version longer than `limit`, the search is run again with
    `finish` in every try."""
    if finish is not None:
        result = finish(_fit(build, fields, limit, size_of))
        if size_of(result) <= limit:
            return result
        return _fit(lambda budget: finish(build(budget)), fields, limit, size_of)
    whole = build(None)
    if size_of(whole) <= limit:
        return whole
    longest = max((len(_clean(value or '')) for value in fields), default=0)
    low, high, best = 0, longest, build(0)
    while low <= high:
        middle = (low + high) // 2
        candidate = build(middle)
        if size_of(candidate) <= limit:
            best, low = candidate, middle + 1
        else:
            high = middle - 1
    return best


# -- ADF nodes -----------------------------------------------------------------------------------------------------

def _doc(content):
    return {'type': 'doc', 'version': 1, 'content': content or [_paragraph([])]}


def _adf_size(doc):
    return len(json.dumps(doc, ensure_ascii=False).encode('utf-8'))


def _text(value, marks=None, href=None):
    """A text node; ADF has no empty text node, so '' becomes nothing (callers drop None)."""
    value = _clean(value)
    if not value:
        return None
    node = {'type': 'text', 'text': value}
    applied = [{'type': mark} for mark in (marks or ())]
    if href:
        applied.append({'type': 'link', 'attrs': {'href': href}})
    if applied:
        node['marks'] = applied
    return node


def _paragraph(nodes):
    return {'type': 'paragraph', 'content': [node for node in nodes if node is not None]}


def _heading(level, nodes, top=MAX_HEADING):
    return {'type': 'heading', 'attrs': {'level': max(1, min(int(level), top))},
            'content': [node for node in nodes if node is not None]}


def _with_breaks(text, marks=None):
    """A text with its newlines as `hardBreak` nodes."""
    nodes = []
    for index, line in enumerate(_clean(text).split('\n')):
        if index:
            nodes.append({'type': 'hardBreak'})
        node = _text(line, marks)
        if node is not None:
            nodes.append(node)
    while nodes and nodes[-1]['type'] == 'hardBreak':
        nodes.pop()
    return nodes


def _plain_paragraphs(text):
    """Scanner text as paragraphs of `text` nodes only: a blank line ends a paragraph, a newline is a hard break."""
    paragraphs = [chunk.strip('\n') for chunk in re.split(r'\n\s*\n', _clean(text))]
    return [_paragraph(_with_breaks(chunk)) for chunk in paragraphs if chunk.strip()] or [_paragraph([])]


def _link_or_text(url):
    url = _clean(url)
    return _text(url, href=url if _absolute_http(url) else None)


def adf_text(node):
    """The plain text of an ADF document or node (what a marker search reads): text nodes joined, a block or a hard
    break a newline."""
    if isinstance(node, list):
        return ''.join(adf_text(item) for item in node)
    if not isinstance(node, dict):
        return '' if node is None else str(node)
    if node.get('type') == 'text':
        return str(node.get('text') or '')
    if node.get('type') == 'hardBreak':
        return '\n'
    inner = adf_text(node.get('content') or [])
    return inner + '\n' if node.get('type') not in (None, 'doc') else inner


def adf_links(node):
    """Every `link` mark's `href` in an ADF document (the rendering tests read it)."""
    found = []
    if isinstance(node, list):
        for item in node:
            found += adf_links(item)
    elif isinstance(node, dict):
        for mark in node.get('marks') or ():
            if mark.get('type') == 'link':
                found.append((mark.get('attrs') or {}).get('href'))
        found += adf_links(node.get('content') or [])
    return found


# -- Markdown -> ADF -----------------------------------------------------------------------------------------------

# SEC-082b M4: every pattern here is linear on any line. The fence's quantifiers are possessive (`\s*([^`\s]*)\s*$`
# backtracked quadratically on a long run of blanks), and a heading's closing `#`s and blanks come off in Python
# (`_heading_text`): `(.*?)\s*#*\s*$` was cubic on `# a` and a long run of blanks.
_FENCE = re.compile(r'^\s{0,3}(```|~~~)\s*+([^`\s]*+)\s*+$')
_ATX = re.compile(r'^\s{0,3}(#{1,6})\s+(.*)$')
_RULE = re.compile(r'^\s{0,3}([-*_])(\s*\1){2,}\s*$')
_BULLET = re.compile(r'^\s*[-*+]\s+(.*)$')
_ORDERED = re.compile(r'^\s*(\d{1,9})[.)]\s+(.*)$')
# The inline rules (SEC-082b M4), each linear: a code span starts only at the start of a backtick run and holds no
# backtick (`(`+)(.+?)(?P=code)` backtracked cubically on a long run that never closes); a link's text holds no `[`
# and its address no `(`, so an unclosed `[` or `[a](` scans only to the next one, not to the end of the line.
_INLINE = re.compile(
    r'(?<!`)(?P<code>`+)(?P<code_text>[^`]+)(?P=code)'
    r'|\[(?P<link_text>[^\[\]\n]+)\]\((?P<link_url>[^()\s]+)\)'
    r'|(?P<strong>\*\*|__)(?P<strong_text>.+?)(?P=strong)'
    r'|(?<![\w*])\*(?P<em_text>[^*\s](?:[^*\n]*?[^*\s])?)\*(?![\w*])'
    r'|(?<![\w_])_(?P<em2_text>[^_\s](?:[^_\n]*?[^_\s])?)_(?![\w_])'
    r'|(?P<url>https?://[^\s<>()\[\]"\']+)'
    r'|\\(?P<escaped>[\\`*_{}\[\]()#+\-.!>])'
)


def _without_comments(text):
    """`text` with its `<!-- … -->` comments taken out; an unclosed `<!--` and what follows it stay. A scan, not
    `<!--.*?-->`, whose search was quadratic on many unclosed openings (SEC-082b M4)."""
    parts, position = [], 0
    while True:
        start = text.find('<!--', position)
        end = text.find('-->', start + 4) if start != -1 else -1
        if end == -1:
            parts.append(text[position:])
            return ''.join(parts)
        parts.append(text[position:start])
        position = end + 3


def _heading_text(rest):
    """An ATX heading's text: the closing `#`s and the blanks around them taken off, as `(.*?)\\s*#*\\s*$` did."""
    return rest.rstrip().rstrip('#').rstrip()


def _origin_and_path(url):
    """(scheme, host, port, path) of an absolute http(s) address without userinfo, or None."""
    try:
        parts = urlsplit(str(url))
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in ('http', 'https') or not parts.hostname or '@' in parts.netloc or '\\' in parts.netloc:
        return None
    return scheme, parts.hostname, port or (443 if scheme == 'https' else 80), parts.path


def _allowed_link(url, link_prefix):
    """Whether `url` points at the dashboard (`link_prefix`): the same scheme, host and port, no userinfo, and a path
    equal to the dashboard's or under it plus `/` (SEC-082b L1; a prefix match let `https://dash@evil.net` and
    `https://dash.evil.net` through)."""
    if not url or not link_prefix or not _absolute_http(link_prefix):
        return False
    target, base = _origin_and_path(url), _origin_and_path(link_prefix)
    if target is None or base is None or target[:3] != base[:3]:
        return False
    root, path = base[3].rstrip('/'), target[3]
    return not root or path == root or path.startswith(root + '/')


def _inline(text, marks, link_prefix):
    """ADF inline nodes for one line of Markdown; past `INLINE_PARSE_MAX` characters the line is plain text."""
    if len(text) > INLINE_PARSE_MAX:
        rest = _text(text[INLINE_PARSE_MAX:], marks)
        return _inline(text[:INLINE_PARSE_MAX], marks, link_prefix) + ([rest] if rest is not None else [])
    nodes, position = [], 0
    for match in _INLINE.finditer(text):
        if match.start() > position:
            nodes.append(_text(text[position:match.start()], marks))
        if match.group('code') is not None:
            # ADF's `code` mark combines with `link` only: the surrounding strong/em is dropped for it.
            nodes.append(_text(match.group('code_text'), ['code']))
        elif match.group('link_text') is not None:
            url = match.group('link_url')
            if _allowed_link(url, link_prefix):
                nodes += [_with_href(node, url) for node in _inline(match.group('link_text'), marks, None)]
            else:
                nodes.append(_text(f"{match.group('link_text')} ({url})", marks))
        elif match.group('strong') is not None:
            nodes += _inline(match.group('strong_text'), _add(marks, 'strong'), link_prefix)
        elif match.group('em_text') is not None:
            nodes += _inline(match.group('em_text'), _add(marks, 'em'), link_prefix)
        elif match.group('em2_text') is not None:
            nodes += _inline(match.group('em2_text'), _add(marks, 'em'), link_prefix)
        elif match.group('url') is not None:
            url = match.group('url').rstrip('.,;:')
            tail = match.group('url')[len(url):]
            nodes.append(_text(url, marks, href=url if _allowed_link(url, link_prefix) else None))
            if tail:
                nodes.append(_text(tail, marks))
        else:
            nodes.append(_text(match.group('escaped'), marks))
        position = match.end()
    if position < len(text):
        nodes.append(_text(text[position:], marks))
    return [node for node in nodes if node is not None]


def _add(marks, mark):
    return list(marks or ()) + ([mark] if mark not in (marks or ()) else [])


def _with_href(node, href):
    if node is None or node.get('type') != 'text':
        return node
    node = dict(node)
    node['marks'] = [mark for mark in node.get('marks') or () if mark.get('type') != 'link'] + [
        {'type': 'link', 'attrs': {'href': href}}]
    return node


def _inline_lines(lines, link_prefix):
    nodes = []
    for index, line in enumerate(lines):
        if index:
            nodes.append({'type': 'hardBreak'})
        nodes += _inline(line.strip(), [], link_prefix)
    return nodes


def _blocks(markdown_text, link_prefix, *, heading_max=MAX_HEADING, strip_comments=True):
    """ADF block nodes for a Markdown text (the subset in the module docstring). Headings deeper than `heading_max`
    are drawn at it; `strip_comments` takes `<!-- … -->` out first."""
    text = _clean(markdown_text)
    lines = (_without_comments(text) if strip_comments else text).split('\n')
    blocks, paragraph, items, list_kind = [], [], [], None
    index = 0

    def flush_paragraph():
        if paragraph:
            nodes = _inline_lines(paragraph, link_prefix)
            if nodes:
                blocks.append(_paragraph(nodes))
            paragraph.clear()

    def flush_list():
        nonlocal list_kind
        if items:
            kind = 'orderedList' if list_kind == 'ordered' else 'bulletList'
            blocks.append({'type': kind, 'content': [
                {'type': 'listItem', 'content': [_paragraph(_inline(item, [], link_prefix))]} for item in items]})
            items.clear()
        list_kind = None

    while index < len(lines):
        line = lines[index]
        fence = _FENCE.match(line)
        if fence:
            flush_paragraph()
            flush_list()
            code, index = [], index + 1
            while index < len(lines) and not lines[index].strip().startswith(fence.group(1)):
                code.append(lines[index])
                index += 1
            node = {'type': 'codeBlock', 'content': [node for node in [_text('\n'.join(code))] if node]}
            if fence.group(2) and _CODE_LANGUAGE.match(fence.group(2)):
                node['attrs'] = {'language': fence.group(2)}
            blocks.append(node)
            index += 1
            continue
        if not line.strip():
            flush_paragraph()
            if items:
                # A blank run does not end a list when the next line is an item of the same kind (a "loose" list):
                # skip the whole run once, look at the line after it once, and go on from there, so the reader stays
                # linear. Anything else (a paragraph, the other kind of list, a heading, a rule) ends the list.
                after = index + 1
                while after < len(lines) and not lines[after].strip():
                    after += 1
                if after < len(lines) and not _RULE.match(lines[after]) and (
                        (_ORDERED if list_kind == 'ordered' else _BULLET).match(lines[after])):
                    index = after
                    continue
                flush_list()
                index = after
                continue
            index += 1
            continue
        heading = _ATX.match(line)
        if heading:
            flush_paragraph()
            flush_list()
            nodes = _inline(_heading_text(heading.group(2)), [], link_prefix)
            if nodes:
                blocks.append(_heading(len(heading.group(1)), nodes, heading_max))
            index += 1
            continue
        if _RULE.match(line):
            flush_paragraph()
            flush_list()
            blocks.append({'type': 'rule'})
            index += 1
            continue
        bullet, ordered = _BULLET.match(line), _ORDERED.match(line)
        if bullet or ordered:
            flush_paragraph()
            kind = 'bullet' if bullet else 'ordered'
            if list_kind not in (None, kind):
                flush_list()
            list_kind = kind
            items.append((bullet.group(1) if bullet else ordered.group(2)).strip())
            index += 1
            continue
        if items:
            # A line under a list item continues it.
            items[-1] = f'{items[-1]} {line.strip()}'
            index += 1
            continue
        paragraph.append(line)
        index += 1
    flush_paragraph()
    flush_list()
    return [block for block in blocks if block.get('content') or block['type'] in ('rule', 'codeBlock')]


def markdown_to_adf(markdown_text, *, link_prefix=None, marker=None, limit=ADF_LIMIT):
    """An ADF document from Markdown: the subset in the module docstring; a link only when its address starts with
    `link_prefix` (the dashboard's), every other address plain text. `marker`, when given, is the last paragraph; a
    document over `limit` bytes is cut, ends with the "shortened" paragraph, and keeps the marker last. A text over
    `limit` characters is cut to that before it is parsed (SEC-082b M4): it could not fit anyway."""
    text, precut = _cut(markdown_text, limit)

    def build(budget):
        body, cut = _cut(text, budget)
        content = _blocks(body, link_prefix)
        if cut or precut:
            content.append(_paragraph([_text(SHORTENED, ['em'])]))
        if marker:
            content.append(_paragraph([_text(marker)]))
        return _doc(content)

    return _fit(build, [text], limit, _adf_size)


# -- a person's Markdown as HTML (Azure Boards, INTG-05 part D) --------------------------------------------------------

#: The heading levels the HTML writer keeps (h1-h6, as the Python-Markdown output had); ADF stops at `MAX_HEADING`.
HTML_MAX_HEADING = 6


def _html_inline(nodes, link_prefix):
    """HTML for ADF inline nodes: each text escaped, its marks as `<code>`, `<em>`, `<strong>`, and a `link` mark as
    `<a href>` only when `_allowed_link` takes it (checked again here); a hard break is `<br>`."""
    parts = []
    for node in nodes or ():
        if not isinstance(node, dict):
            continue
        if node.get('type') == 'hardBreak':
            parts.append('<br>\n')
            continue
        if node.get('type') != 'text':
            continue
        body = html.escape(_clean(node.get('text')), quote=False)
        marks = {mark.get('type'): mark for mark in node.get('marks') or () if isinstance(mark, dict)}
        for tag in ('code', 'em', 'strong'):
            if tag in marks:
                body = f'<{tag}>{body}</{tag}>'
        href = ((marks.get('link') or {}).get('attrs') or {}).get('href')
        if href and _allowed_link(href, link_prefix):
            body = f'<a href="{html.escape(str(href), quote=True)}">{body}</a>'
        parts.append(body)
    return ''.join(parts)


def _html_block(node, link_prefix):
    kind = node.get('type')
    content = node.get('content') or []
    if kind == 'heading':
        level = max(1, min(int((node.get('attrs') or {}).get('level') or 1), HTML_MAX_HEADING))
        return f'<h{level}>{_html_inline(content, link_prefix)}</h{level}>'
    if kind in ('bulletList', 'orderedList'):
        tag = 'ol' if kind == 'orderedList' else 'ul'
        items = ''.join('<li>' + ''.join(_html_inline(child.get('content'), link_prefix)
                                         for child in item.get('content') or () if isinstance(child, dict)) + '</li>\n'
                        for item in content if isinstance(item, dict))
        return f'<{tag}>\n{items}</{tag}>'
    if kind == 'codeBlock':
        language = str((node.get('attrs') or {}).get('language') or '')
        attribute = f' class="language-{html.escape(language, quote=True)}"' if _CODE_LANGUAGE.match(language) else ''
        code = ''.join(str(child.get('text') or '') for child in content if isinstance(child, dict))
        return f'<pre><code{attribute}>{html.escape(_clean(code), quote=False)}\n</code></pre>'
    if kind == 'rule':
        return '<hr>'
    return f'<p>{_html_inline(content, link_prefix)}</p>'


def adf_to_html(blocks, link_prefix):
    """HTML for ADF block nodes of the subset `_blocks` writes (SEC-082b M5): every text escaped as it is written, so
    nothing in it is ever a tag; no `<img>`; a link only to the dashboard (`link_prefix`). Linear in its input."""
    return '\n'.join(_html_block(block, link_prefix) for block in blocks or () if isinstance(block, dict))


def _person_html(text, link_prefix):
    """Markdown a person wrote (the edited single form, a sync comment) as HTML: read by `_blocks` (the subset Jira
    gets, linear on any input; SEC-082b M5 replaced the Python-Markdown library here) and written by `adf_to_html`. A
    Markdown link stays a link only when it points at the dashboard (any other becomes `text (address)`), and a bare
    dashboard address becomes a link. Not yet sanitized."""
    return adf_to_html(_blocks(text, link_prefix, heading_max=HTML_MAX_HEADING), link_prefix)


def markdown_to_html(markdown_text, *, link_prefix=None, marker=None, limit=HTML_LIMIT):
    """Sanitized HTML from a person's Markdown (`_person_html`): HTML comments dropped, the dashboard the only link,
    `marker` the last `<code>`; over `limit` bytes it is cut, ends with the "shortened" paragraph and keeps the
    marker last."""
    from utils.sanitizer import sanitize_html
    # Cut to `limit` characters before anything reads it (SEC-082b M4): such a text could not fit anyway.
    text, precut = _cut(markdown_text, limit)
    text = _without_comments(text)

    def build(budget):
        body, cut = _cut(text, budget)
        parts = [_person_html(body, link_prefix)]
        if cut or precut:
            parts.append(f'<p><em>{html.escape(SHORTENED)}</em></p>')
        if marker:
            parts.append(f'<p><code>{html.escape(_clean(marker))}</code></p>')
        return '\n'.join(part for part in parts if part)

    return _fit(build, [text], limit, lambda value: len(value.encode('utf-8')), finish=sanitize_html)


_TRAILING_MARKER = re.compile(r'\n\n(secops-(?:finding|group):\d+)\s*$')


def split_marker(description):
    """(body, marker) of a description whose last line is a finding's marker (Jira's `embed_marker`), or an SCA
    group's (`secops-group:<id>`, INTG-12 part C); (body, None) otherwise."""
    text = _clean(description)
    match = _TRAILING_MARKER.search(text)
    if not match:
        return text, None
    return text[:match.start()], match.group(1)


_MARKER_WRAPPERS = re.compile(r'<!--|-->|\{\{|\}\}')
_ANY_TAG = re.compile(r'<[^>]*>')


def marker_is_last(description, marker):
    """Whether `marker` is the last line of `description` as a tracker gives it back (R12C-09): an HTML comment of
    GitLab or GitHub (`<!-- secops-finding:41 -->`), Jira Cloud's last ADF paragraph (a dict, read with `adf_text`),
    Jira Data Center's `{{secops-finding:41}}`, or Azure Boards' last `<p><code>secops-finding:41</code></p>`. The
    line, without those wrappers, tags and surrounding blanks, must be the marker and nothing else, so a marker that a
    body names elsewhere (a scanner's text, a person's edit) or a longer one (`secops-finding:410`) does not count."""
    if isinstance(description, (dict, list)):
        text = adf_text(description)
    else:
        text = _clean(description)
    text = _ANY_TAG.sub('\n', _MARKER_WRAPPERS.sub('\n', text))
    lines = [line.strip() for line in html.unescape(text).splitlines() if line.strip()]
    return bool(lines) and lines[-1] == str(marker or '').strip()


def with_marker(body, marker):
    """`body` with its marker set (an `IssueBody`)."""
    return replace(body, marker=marker)


# -- wiki markup (Jira Data Center, INTG-06 part B) ------------------------------------------------------------------

#: The characters Jira's wiki notation reads (plan §3.6, [J23]): text effects (`*bold*`, `_em_`, `??cite??`, `-del-`,
#: `+ins+`, `^sup^`, `~sub~`), macros and `{{mono}}` (`{ }`), links, mentions and anchors (`[ ]`, `[~user]`), images
#: (`!url!`), tables (`|`), numbered lists (`#`), and the emoticons (`:)`, `;)`, `(y)`, `(!)`...). Each gets a
#: backslash; the backslash itself cannot be escaped (JRASERVER-9258) and is written as the entity `&#92;`.
WIKI_SPECIAL = frozenset('*_?-+^~{}[]!|#:;(')
_WIKI_LINE_START = re.compile(r'^(\s*)(h[1-6]|bq)\.', re.IGNORECASE)
_WIKI_NOFORMAT = re.compile(r'\{(?=noformat)', re.IGNORECASE)
_WIKI_SAFE_URL = re.compile(r'^https?://[^\s|\[\]{}]+$', re.IGNORECASE)
_MARKER_SHAPE = re.compile(r'^secops-(?:finding|group):\d+$')


def _wiki_chars(text):
    out = []
    for ch in text:
        if ch == '\\':
            out.append('&#92;')
        elif ch in WIKI_SPECIAL:
            out.append('\\' + ch)
        else:
            out.append(ch)
    return ''.join(out)


def wiki_escape(text):
    """Short scanner text as one line of wiki markup that Jira shows as it is: whitespace folded to single spaces,
    every notation character escaped (`WIKI_SPECIAL`), the backslash as `&#92;`."""
    return _wiki_chars(' '.join(_clean(text).split()))


def _guard_line_start(line):
    """A line that would start a heading or a quote (`h1.`-`h6.`, `bq.`) keeps its text: the dot becomes `&#46;`."""
    return _WIKI_LINE_START.sub(lambda match: f'{match.group(1)}{match.group(2)}&#46;', line, count=1)


def noformat_block(text):
    """Scanner text inside `{noformat}`, where Jira reads no notation at all. A `{noformat` in the text would close the
    block; its brace is written as `&#123;` (shown as it is inside the block, plan R-W1)."""
    return '{noformat}\n' + _WIKI_NOFORMAT.sub('&#123;', _clean(text)).strip('\n') + '\n{noformat}'


def wiki_link(url, text='Dashboard'):
    """`[text|url]` for an absolute http(s) address the notation cannot be broken by; otherwise the escaped address,
    as plain text."""
    url = _clean(url).strip()
    if _absolute_http(url) and _WIKI_SAFE_URL.match(url):
        return f'[{_wiki_chars(text)}|{url}]'
    return wiki_escape(url)


def wiki_dashboard_line(url):
    """The body's dashboard line: the finding's page as the one link (`[Dashboard|<url>]`), or its escaped address when
    it is not an absolute one (no dashboard address is set)."""
    url = _clean(url).strip()
    if _absolute_http(url) and _WIKI_SAFE_URL.match(url):
        return wiki_link(url)
    return f'*Dashboard:* {wiki_escape(url)}'


def wiki_marker(marker):
    """The finding's marker as the body's last line, in monospace (`{{secops-finding:41}}`; an SCA group's
    `{{secops-group:5}}`, INTG-12 part C); `text ~` finds it."""
    marker = _clean(marker).strip()
    return '{{' + (marker if _MARKER_SHAPE.match(marker) else wiki_escape(marker)) + '}}'


def _wiki_inline(nodes):
    """Wiki markup for ADF inline nodes: text escaped, its marks as notation (`*strong*`, `_em_`, `{{code}}`,
    `[text|href]` for a link the ADF writer allowed), a hard break a newline."""
    parts = []
    for node in nodes or ():
        if not isinstance(node, dict):
            continue
        if node.get('type') == 'hardBreak':
            parts.append('\n')
            continue
        if node.get('type') != 'text':
            continue
        text = _clean(node.get('text'))
        stripped = text.strip()
        if not stripped:
            parts.append(text)
            continue
        lead, trail = text[:len(text) - len(text.lstrip())], text[len(text.rstrip()):]
        marks = {mark.get('type'): mark for mark in node.get('marks') or () if isinstance(mark, dict)}
        body = _wiki_chars(stripped)
        if 'code' in marks:
            body = '{{' + body + '}}'
        if 'em' in marks:
            body = f'_{body}_'
        if 'strong' in marks:
            body = f'*{body}*'
        href = ((marks.get('link') or {}).get('attrs') or {}).get('href')
        if href and _absolute_http(href) and _WIKI_SAFE_URL.match(str(href)):
            body = f'[{body}|{href}]'
        parts.append(f'{lead}{body}{trail}')
    lines = ''.join(parts).split('\n')
    return '\n'.join(_guard_line_start(line) for line in lines).strip('\n')


def _wiki_block(node):
    kind = node.get('type')
    content = node.get('content') or []
    if kind == 'paragraph':
        return _wiki_inline(content)
    if kind == 'heading':
        level = max(1, min(int((node.get('attrs') or {}).get('level') or 1), 6))
        return f'h{level}. ' + ' '.join(_wiki_inline(content).split('\n'))
    if kind in ('bulletList', 'orderedList'):
        bullet = '#' if kind == 'orderedList' else '*'
        items = []
        for item in content:
            text = ' '.join(' '.join(_wiki_inline(child.get('content')).split('\n'))
                            for child in item.get('content') or () if isinstance(child, dict))
            items.append(f'{bullet} {text}')
        return '\n'.join(items)
    if kind == 'codeBlock':
        return noformat_block(''.join(str(child.get('text') or '') for child in content if isinstance(child, dict)))
    if kind == 'rule':
        return '----'
    return _wiki_inline(content)


def adf_to_wiki(document):
    """Wiki markup for an ADF document of the subset `markdown_to_adf` writes: blocks apart by a blank line."""
    blocks = (document or {}).get('content') or []
    return '\n\n'.join(text for text in (_wiki_block(block) for block in blocks if isinstance(block, dict)) if text)


def markdown_to_wiki(markdown_text, *, link_prefix=None, marker=None, limit=WIKI_BODY_LIMIT):
    """Wiki markup from Markdown (`markdown_to_adf`'s subset and link rule, through its ADF): a link only to the
    dashboard, every other address plain text. `marker`, when given, is the last line; a text over `limit` characters
    is cut, ends with the "shortened" line, and keeps the marker last; it is cut to `limit` before it is parsed
    (SEC-082b M4)."""
    text, precut = _cut(markdown_text, limit)

    def build(budget):
        body, cut = _cut(text, budget)
        parts = [adf_to_wiki(_doc(_blocks(body, link_prefix)))]
        if cut or precut:
            parts.append(f'_{wiki_escape(SHORTENED)}_')
        if marker:
            parts.append(wiki_marker(marker))
        return '\n\n'.join(part for part in parts if part)

    return _fit(build, [text], limit, len)
