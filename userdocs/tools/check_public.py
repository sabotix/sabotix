#!/usr/bin/env python3
"""Checks the built PUBLIC user guide before anything is published (DOCS-INFRA-07).

    python userdocs/tools/check_public.py                         # userdocs/site-public, DOCS_PUBLIC_URL from the environment
    python userdocs/tools/check_public.py userdocs/site-public --url https://docs.example.com

Run by ``tools/build_public.py`` (and so by CI's ``docs-public-build`` on every change, and again on a release tag
right before the upload). Standard library plus ``pyyaml``; it reads files only.

On top of ``check_site.py --profile public`` (nothing loads from another host, search index present) it checks:

- **Nothing internal.** Every pattern of ``forbidden.txt`` (the lint's list) and ``forbidden-public.txt`` (loopback and
  local addresses, the offline zip, an unresolved ``app:`` link, links into the dashboard, deployment words, a leftover
  ``in-app-only`` marker, the organizer's internal host patterns) is searched in **every file** of the public site except
  the known binary types (PNG, JPEG, WebP, ICO, woff2: their signature is checked, their pixels cannot be read): pages,
  search index, sitemaps, ``robots.txt``, header and redirect files, and also an .svg, .js, .css, .csv or .map that a
  page ships; a ``.gz`` is searched as the text it holds. A file that is neither a known binary nor text is a problem, and
  so is a symbolic link. The few third-party files of the theme whose licence headers hold an e-mail address are listed
  with their SHA-256 in ``public-vendor-allow.txt`` (the organizer's list; a changed file is searched again). A string can also
  come from a generated table or a hook, not only from the Markdown.
- **Left-out pages stay out.** A page whose front matter says ``public: false`` has no file in the output, no sitemap
  entry and no search-index entry. A ``public`` that is not the boolean ``true`` or ``false`` is a problem.
- **One version.** The tag (``--tag-version`` / ``DOCS_VERSION``) names the first released heading of CHANGELOG.md
  (``get_app_version()``); every page carries it (``<meta name="docs-version">`` and the header badge); the
  ``verified`` version of every public page is not newer than it, in the front matter and in the ``doc-verified`` line
  (``--verified-line require`` insists that every page prints that line; ``if-present`` only checks the ones that do).
- **Search engines can find it.** ``robots.txt`` and a ``sitemap.xml`` per language exist, every sitemap address starts
  with ``DOCS_PUBLIC_URL`` and names a page that exists, every page is in its sitemap, every content page carries
  ``hreflang`` alternates (English, Turkish, x-default) with absolute addresses to pages that exist, and no page says
  ``noindex``.
- **Only allowed outside links.** An ``<a href>`` to another host must be on ``public-link-allow.txt``; ``mailto:``,
  ``tel:`` and ``javascript:`` links are refused, and so is any link with a backslash (a browser reads ``/\\host`` and
  ``\\\\host`` as ``//host``).
- **The agent file is generic** (CIGEN-04 part 3). Each language has ``agents/secops-agent-generic.md``, the same file in
  both, with no id (``product_id``, ``project_id``, ``environment_id`` are ``null``), no regenerate or project address, no
  token, and no host other than the documentation's example dashboard (``secops.example.com``), the site's own host and
  the allowed outside hosts. The patterns of ``forbidden-public.txt`` are searched in ``.md`` files too.
- **``llms.txt`` is what it should be.** An H1, a blockquote, and the sections ``Agents``, ``Docs`` and ``Optional``;
  every link is an absolute address of this site that exists; the agent file is linked; every English page of the
  sitemap is listed (the agent page under ``Agents``), and every Turkish page under ``Optional``.
- **The root is what it should be.** Only the two language directories, the chooser, ``404.html``, ``robots.txt``,
  ``llms.txt``, ``_headers`` and ``_redirects`` sit at the top (a stray ``site/`` or ``.git`` does not ship); no zip file anywhere.

Output: one line per problem, ``<file>: <what is wrong>``; exit code 1 when there is any, 0 when clean, 2 when the check
cannot run (no site, no address, no CHANGELOG).
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

TOOLS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS_DIR))

import agent_file  # noqa: E402
import check_site  # noqa: E402
import docs_lint  # noqa: E402
import llms_txt  # noqa: E402
import public_common as common  # noqa: E402
import yaml  # noqa: E402

USERDOCS_DIR = common.USERDOCS_DIR
LANGUAGES = common.LANGUAGES
ROOT_ENTRIES = {'en', 'tr', 'index.html', '404.html', 'robots.txt', 'llms.txt', '_headers', '_redirects'}
#: The only file types the public site may hold unread, with the signature each must start with. Anything else is
#: searched as text, or is a problem when it is not text. Pixels cannot be searched: DOCS-INFRA-04's capture is the guard.
BINARY_SIGNATURES = {
    '.png': (b'\x89PNG\r\n\x1a\n',),
    '.jpg': (b'\xff\xd8\xff',),
    '.jpeg': (b'\xff\xd8\xff',),
    '.webp': (b'RIFF',),
    '.ico': (b'\x00\x00\x01\x00',),
    '.woff2': (b'wOF2',),
}
FRONT_MATTER = re.compile(r'\A---\s*\n(.*?\n)---\s*(?:\n|\Z)', re.DOTALL)
VERIFIED_TEXT = re.compile(r'class="[^"]*\bdoc-verified\b[^"]*"[^>]*>(.*?)</', re.DOTALL)
DOCS_VERSION_BADGE = re.compile(r'<span class="docs-version"[^>]*>v([^<]+)</span>')
VERSION_IN_TEXT = re.compile(r'\d+\.\d+\.\d+')
# The generic agent file (CIGEN-04 part 3): the ids and addresses that exist only for one installation.
AGENT_ID_LINE = re.compile(r'^(?:product_id|project_id|environment_id|project_url|regenerate_url)[ \t]*=[ \t]*(?![ \t]|null\b)', re.MULTILINE)
AGENT_HOST = re.compile(r'https?://([A-Za-z0-9.-]+)')
AGENT_DASHBOARD_HOST = 'secops.example.com'
LLMS_LINK = re.compile(r'^- \[(?P<title>[^\]]*)\]\((?P<url>[^)\s]+)\)', re.MULTILINE)


class SetupError(Exception):
    """The check cannot run (a missing input), as opposed to the site failing it."""


class PageFacts(HTMLParser):
    """What the checks need from one page: alternates, outside links, meta tags, whether it is a content page."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.alternates, self.hrefs, self.meta = [], [], {}
        self.has_article = False

    def handle_starttag(self, tag, attrs):
        a = {k: (v or '') for k, v in attrs}
        if tag == 'article':
            self.has_article = True
        elif tag == 'meta' and a.get('name'):
            self.meta[a['name'].lower()] = a.get('content', '')
        elif tag == 'link' and 'alternate' in a.get('rel', '').lower().split() and a.get('hreflang'):
            self.alternates.append((a['hreflang'].lower(), a.get('href', '')))
        elif tag == 'a' and a.get('href'):
            self.hrefs.append(a['href'])


_MEMO_LIMIT = 4096
_FACTS_MEMO: dict[bytes, PageFacts] = {}
_HITS_MEMO: dict[tuple, list[tuple[int, int, str]]] = {}


def _digest(data: bytes) -> bytes:
    return hashlib.blake2b(data, digest_size=16).digest()


def facts_of(html: str) -> PageFacts:
    """The facts of one page. Parsing is by content: a process that checks the same page again (the tests check one
    built site many times, a copy with one page changed each time) parses it once. The result is read, never changed."""
    key = _digest(html.encode('utf-8', 'surrogatepass'))
    parser = _FACTS_MEMO.get(key)
    if parser is None:
        parser = PageFacts()
        parser.feed(html)
        if len(_FACTS_MEMO) >= _MEMO_LIMIT:
            _FACTS_MEMO.clear()
        _FACTS_MEMO[key] = parser
    return parser


def pattern_hits(data: bytes, text: str, patterns) -> list[tuple[int, int, str]]:
    """``(pattern index, line number, matched text)`` for the first line each pattern matches in ``text`` (the decoded
    ``data``). Remembered by the bytes and the patterns: the answer cannot differ, and a changed file has other bytes."""
    key = (_digest(data), tuple((pattern.pattern, pattern.flags) for pattern, _ in patterns))
    hits = _HITS_MEMO.get(key)
    if hits is None:
        hits = []
        lines = text.splitlines()
        for index, (pattern, _reason) in enumerate(patterns):
            for number, line in enumerate(lines, 1):
                match = pattern.search(line)
                if match:
                    hits.append((index, number, match.group(0)[:60]))
                    break
        if len(_HITS_MEMO) >= _MEMO_LIMIT:
            _HITS_MEMO.clear()
        _HITS_MEMO[key] = hits
    return hits


def read_allowed_hosts(path: Path) -> list[str]:
    if not path.is_file():
        raise SetupError(f'{path} is missing')
    return sorted(docs_lint.load_allow_list(path))


def host_allowed(host: str, allowed: list[str], own_host: str) -> bool:
    host = host.lower().rstrip('.')
    if host == own_host:
        return True
    for entry in allowed:
        entry = entry.lower()
        if entry.startswith('.'):
            if host == entry[1:] or host.endswith(entry):
                return True
        elif host == entry:
            return True
    return False


def page_address(base: str, lang: str, site: Path, html: Path) -> str:
    """The public address of a built page: ``<base><lang>/<dir>/`` (directory URLs), ``<base><lang>/`` for the start page."""
    rel = html.relative_to(site).as_posix()
    directory = rel[: -len('index.html')] if rel.endswith('index.html') else rel
    return f'{base}{lang}/{directory}'


def address_to_file(base: str, address: str, root: Path) -> Path | None:
    """The built file an absolute address of this site names, or None when it names none."""
    if not address.startswith(base):
        return None
    path = address[len(base):].split('#', 1)[0].split('?', 1)[0]
    candidates = [root / path / 'index.html'] if (path == '' or path.endswith('/')) else [root / path, root / path / 'index.html']
    return next((c for c in candidates if c.is_file()), None)


def front_matter(path: Path) -> dict:
    match = FRONT_MATTER.match(path.read_text(encoding='utf-8'))
    if not match:
        return {}
    try:
        meta = yaml.safe_load(match.group(1))
    except yaml.YAMLError:
        return {}
    return meta if isinstance(meta, dict) else {}


def source_pages(content: Path, lang: str) -> list[tuple[Path, str, dict]]:
    """``(file, path relative to the language directory, front matter)`` for every page of one language."""
    root = content / lang
    pages = []
    for path in sorted(root.rglob('*.md')):
        rel = path.relative_to(root)
        if rel.parts[0] == '_snippets':
            continue
        pages.append((path, rel.as_posix(), front_matter(path)))
    return pages


def built_html_of(rel_md: str) -> str:
    """Where a Markdown page lands with directory URLs: ``a/b.md`` -> ``a/b/index.html``, ``a/index.md`` -> ``a/index.html``."""
    if rel_md == 'index.md' or rel_md.endswith('/index.md'):
        return rel_md[: -len('.md')] + '.html'
    return rel_md[: -len('.md')] + '/index.html'


MAX_GZIP_BYTES = 64 * 1024 * 1024
HEX64 = re.compile(r'[0-9a-f]{64}')


def read_vendor_allow(path: Path) -> set[tuple[str, str]]:
    """``public-vendor-allow.txt``: ``{(sha256, path below the language directory)}`` of reviewed third-party files."""
    if not path.is_file():
        raise SetupError(f'{path} is missing')
    allowed = set()
    for number, raw in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        entry = line.partition('  #')[0].split()
        if len(entry) != 2 or not HEX64.fullmatch(entry[0]) or entry[1].startswith('/') or '..' in entry[1].split('/'):
            raise SetupError(f'{path.name}:{number}: expected "<sha256>  <path below en/ or tr/>  # reason"')
        allowed.add((entry[0], entry[1]))
    return allowed


def vendor_reviewed(rel: str, data: bytes, vendor: set) -> bool:
    """Whether ``rel`` (``en/assets/...``) is a reviewed third-party file whose bytes are the reviewed ones."""
    language, _, below = rel.partition('/')
    return language in LANGUAGES and (hashlib.sha256(data).hexdigest(), below) in vendor


def operator_search_parts(rel: str, text: str, operator_pages) -> tuple[str, str] | None:
    """The search index of one language split in two: ``(everything else, the entries of the installation pages)``,
    each as JSON text. None when ``rel`` is not a search index or cannot be read as one: it is then searched whole,
    with every pattern."""
    lang, _, rest = rel.partition('/')
    if lang not in LANGUAGES or rest != 'search/search_index.json':
        return None
    try:
        index = json.loads(text)
        docs = index['docs']
        directories = {built_html_of(f'{page}.md')[: -len('index.html')] for page in operator_pages}
        inside = [doc for doc in docs if str(doc['location']).split('#', 1)[0] in directories]
        outside = [doc for doc in docs if str(doc['location']).split('#', 1)[0] not in directories]
    except (ValueError, KeyError, TypeError):
        return None
    return (json.dumps(dict(index, docs=outside), ensure_ascii=False, indent=0),
            json.dumps(inside, ensure_ascii=False, indent=0))


def scan_text_files(root: Path, patterns, problems: list[str], vendor: set | frozenset = frozenset(),
                    operator_pages: set | frozenset = frozenset(),
                    operator_allowed: set | frozenset = frozenset()) -> None:
    """The forbidden patterns, against every file of the built site except the known binary types. A file that is
    not text and not one of those types (it cannot be searched) is a problem, and so is a symbolic link. The built
    installation pages and their search entries (``operator_pages.txt``) are searched without ``operator_allowed``."""
    operator_patterns = [item for item in patterns if item[0].pattern not in operator_allowed]
    operator_html = {f'{lang}/{built_html_of(f"{page}.md")}' for lang in LANGUAGES for page in operator_pages}
    for path in sorted(root.rglob('*')):
        rel = path.relative_to(root).as_posix()
        if path.is_symlink():
            problems.append(f'{rel}: a symbolic link must not be in the public site')
            continue
        if not path.is_file():
            continue
        data = path.read_bytes()
        if vendor and vendor_reviewed(rel, data, vendor):
            continue
        signatures = BINARY_SIGNATURES.get(path.suffix.lower())
        if signatures is not None:
            if not data.startswith(signatures):
                problems.append(f'{rel}: is not a {path.suffix.lower()[1:].upper()} file (its first bytes say otherwise); '
                                f'it cannot be searched')
            continue
        if path.suffix.lower() == '.gz':
            # MkDocs writes sitemap.xml.gz next to sitemap.xml; it is searched as the text it holds.
            try:
                with gzip.GzipFile(fileobj=io.BytesIO(data)) as handle:
                    data = handle.read(MAX_GZIP_BYTES + 1)
            except (OSError, EOFError):
                data = b'\x00'
            if len(data) > MAX_GZIP_BYTES:
                data = b'\x00'
        try:
            text = data.decode('utf-8')
        except UnicodeDecodeError:
            text = None
        if text is None or '\0' in text:
            problems.append(f'{rel}: is a binary file of a type the public site does not allow '
                            f'({", ".join(sorted(BINARY_SIGNATURES))} only); it cannot be searched for internal strings')
            continue
        parts = operator_search_parts(rel, text, operator_pages) if operator_pages else None
        if parts is None:
            searches = [(data, text, operator_patterns if rel in operator_html else patterns)]
        else:
            searches = [(part.encode('utf-8'), part, chosen)
                        for part, chosen in zip(parts, (patterns, operator_patterns))]
        for data, text, chosen in searches:
            for index, number, matched in pattern_hits(data, text, chosen):
                problems.append(f'{rel}:{number}: "{matched}" must not be in the public site: {chosen[index][1]}')


def check_root(root: Path, base: str, problems: list[str]) -> None:
    for entry in sorted(p.name for p in root.iterdir()):
        if entry not in ROOT_ENTRIES:
            problems.append(f'{entry}: is not part of the public site (expected: {", ".join(sorted(ROOT_ENTRIES))})')
    for name in sorted(ROOT_ENTRIES):
        if not (root / name).exists():
            problems.append(f'{name}: is missing from the site root')
    for path in sorted(root.rglob('*.zip')):
        problems.append(f'{path.relative_to(root).as_posix()}: a zip file must not ship (the offline copy is in-app only)')

    for name in ('index.html', '404.html'):
        path = root / name
        if not path.is_file():
            continue
        text = path.read_text(encoding='utf-8')
        parser = check_site.AssetLoads()
        parser.feed(text)
        problems += [f'{name}: {tag} {url} loads from another host' for tag, url in parser.loads
                     if check_site.REMOTE.match(url)]
        problems += [f'{name}: inline style loads from another host' for s in parser.styles if check_site.CSS_REMOTE.search(s)]
        if '<script' in text.lower():
            problems.append(f'{name}: the chooser and the 404 page carry no script')
    chooser = (root / 'index.html')
    if chooser.is_file():
        hrefs = facts_of(chooser.read_text(encoding='utf-8')).hrefs
        for lang in LANGUAGES:
            if f'{lang}/' not in hrefs:
                problems.append(f'index.html: no link to {lang}/ (the language chooser)')

    robots = root / 'robots.txt'
    if robots.is_file():
        lines = [line.strip() for line in robots.read_text(encoding='utf-8').splitlines()]
        if 'User-agent: *' not in lines:
            problems.append('robots.txt: no "User-agent: *" group')
        sitemaps = [line.split(':', 1)[1].strip() for line in lines if line.lower().startswith('sitemap:')]
        for lang in LANGUAGES:
            if f'{base}{lang}/sitemap.xml' not in sitemaps:
                problems.append(f'robots.txt: no "Sitemap: {base}{lang}/sitemap.xml" line')
        for address in sitemaps:
            if not address.startswith(base):
                problems.append(f'robots.txt: Sitemap address {address} does not start with {base}')
    headers = root / '_headers'
    if headers.is_file():
        csp = [line.strip() for line in headers.read_text(encoding='utf-8').splitlines()
               if line.strip().lower().startswith('content-security-policy:')]
        if not csp:
            problems.append("_headers: no Content-Security-Policy")
        for line in csp:
            if "default-src 'self'" not in line or 'unsafe-eval' in line or '*' in line or 'http' in line.lower():
                problems.append(f"_headers: the Content-Security-Policy must start from default-src 'self' and name no other "
                                f"host, wildcard or unsafe-eval: {line[:120]}")


def check_agent_file(root: Path, ctx: dict, problems: list[str]) -> None:
    """The generic instructions file, in each language: present, identical, and with nothing of an installation."""
    texts = {}
    for lang in LANGUAGES:
        path = root / lang / agent_file.ASSET
        if not path.is_file():
            problems.append(f'{lang}/{agent_file.ASSET}: the generic agent instructions file is missing')
            continue
        texts[lang] = path.read_text(encoding='utf-8')
    if len(set(texts.values())) > 1:
        problems.append(f'{agent_file.ASSET}: differs between the languages (the file is the same English text in both)')
    own_host = urlsplit(ctx['base']).hostname
    for lang, text in texts.items():
        where = f'{lang}/{agent_file.ASSET}'
        for match in AGENT_ID_LINE.finditer(text):
            problems.append(f'{where}: "{text[match.start():match.start() + 40].splitlines()[0]}" is installation data; '
                            f'the generic file has null ids and no addresses of a Project')
        for host in sorted(set(AGENT_HOST.findall(text))):
            host = host.lower().rstrip('.')
            if host != AGENT_DASHBOARD_HOST and not host_allowed(host, ctx['allowed_hosts'], own_host):
                problems.append(f'{where}: names the host {host}; the generic file names only {AGENT_DASHBOARD_HOST}')
        if f'dashboard_url: "https://{AGENT_DASHBOARD_HOST}"' not in text:
            problems.append(f'{where}: dashboard_url is not https://{AGENT_DASHBOARD_HOST}')
        if '@APP_VERSION@' in text or '@GENERATED_AT@' in text:
            problems.append(f'{where}: a token of the template is left in the file')
        if f'app_version: "{ctx["version"]}"' not in text:
            problems.append(f'{where}: app_version is not {ctx["version"]}')


def check_llms(root: Path, ctx: dict, problems: list[str]) -> None:
    """``llms.txt``: llmstxt.org's shape, links that exist, and every built page listed."""
    path = root / llms_txt.FILENAME
    if not path.is_file():
        return                                              # check_root already says it is missing
    base = ctx['base']
    text = path.read_text(encoding='utf-8')
    lines = text.splitlines()
    if not lines or not re.match(r'^# \S', lines[0]):
        problems.append('llms.txt: must start with an H1 (the site name)')
    if not any(line.startswith('> ') for line in lines[:6]):
        problems.append('llms.txt: no blockquote summary after the H1')
    sections = {}
    current = None
    for line in lines:
        if line.startswith('## '):
            current = line[3:].strip()
            sections[current] = []
        elif current is not None:
            sections[current].append(line)
    for name in ('Agents', 'Docs', 'Optional'):
        if name not in sections:
            problems.append(f'llms.txt: no "## {name}" section')
    listed = {name: [m.group('url') for m in LLMS_LINK.finditer('\n'.join(body))] for name, body in sections.items()}
    for name, urls in listed.items():
        if not urls:
            problems.append(f'llms.txt: the "{name}" section lists no page')
        for url in urls:
            if not url.startswith(base):
                problems.append(f'llms.txt: {url} is not an absolute address of this site')
            elif address_to_file(base, url, root) is None:
                problems.append(f'llms.txt: {url} names a page or file that is not in the site')
    if f'{base}en/{agent_file.ASSET}' not in listed.get('Agents', []):
        problems.append(f'llms.txt: the "Agents" section does not link {base}en/{agent_file.ASSET}')
    for lang, section in (('en', 'Docs'), ('tr', 'Optional')):
        sitemap_file = root / lang / 'sitemap.xml'
        if not sitemap_file.is_file():
            continue
        try:
            pages = {(el.text or '').strip() for el in ET.parse(sitemap_file).iter() if el.tag.endswith('}loc') or el.tag == 'loc'}
        except ET.ParseError:
            continue                                        # check_language reports the sitemap
        have = set(listed.get(section, [])) | (set(listed.get('Agents', [])) if lang == 'en' else set())
        for address in sorted(pages - have):
            problems.append(f'llms.txt: does not list {address} (section "{section}")')
    for outside in sorted(set(AGENT_HOST.findall(text))):
        if outside.lower() != urlsplit(base).hostname:
            problems.append(f'llms.txt: names the host {outside}; it names only this site')
    if '@DOCS_' in text:
        problems.append('llms.txt: an @DOCS_ token is left')


def check_language(root: Path, lang: str, ctx: dict, problems: list[str]) -> None:
    site = root / lang
    base, version = ctx['base'], ctx['version']
    own_host = urlsplit(base).hostname
    sitemap_file = site / 'sitemap.xml'
    sitemap = set()
    if not sitemap_file.is_file():
        problems.append(f'{lang}/sitemap.xml: is missing (the site needs site_url; DOCS_PUBLIC_URL)')
    else:
        try:
            tree = ET.parse(sitemap_file)
            sitemap = {(el.text or '').strip() for el in tree.iter() if el.tag.endswith('}loc') or el.tag == 'loc'}
        except ET.ParseError as exc:
            problems.append(f'{lang}/sitemap.xml: is not valid XML ({exc})')
        if not sitemap:
            problems.append(f'{lang}/sitemap.xml: lists no page')
        for address in sorted(sitemap):
            if not address.startswith(f'{base}{lang}/'):
                problems.append(f'{lang}/sitemap.xml: {address} does not start with {base}{lang}/')
            elif address_to_file(base, address, root) is None:
                problems.append(f'{lang}/sitemap.xml: {address} names a page that is not in the site')

    expected_sitemap = set()
    for html in sorted(site.rglob('*.html')):
        rel = html.relative_to(root).as_posix()
        text = html.read_text(encoding='utf-8')
        facts = facts_of(text)

        for href in facts.hrefs:
            if '\\' in href:
                # A browser reads "\\" as "/": `/\\host` and `\\\\host` leave the site like `//host`.
                problems.append(f'{rel}: a link with a backslash ({href[:60]}) is not on public-link-allow.txt and is not allowed')
                continue
            parts = urlsplit(href)
            if parts.scheme in ('http', 'https') or (not parts.scheme and href.startswith('//')):
                host = parts.hostname or ''
                if not host_allowed(host, ctx['allowed_hosts'], own_host):
                    problems.append(f'{rel}: links to {host or href}, which is not on public-link-allow.txt')
            elif parts.scheme:
                problems.append(f'{rel}: a {parts.scheme}: link ({href[:60]}) is not allowed on the public site')

        if html.name == '404.html' or not facts.has_article:
            continue
        expected_sitemap.add(page_address(base, lang, site, html))

        if 'noindex' in facts.meta.get('robots', '').lower():
            problems.append(f'{rel}: says noindex; the public guide is open to search engines')
        if facts.meta.get('docs-version') != version:
            problems.append(f'{rel}: docs-version is {facts.meta.get("docs-version")!r}, the release is {version}')
        badge = DOCS_VERSION_BADGE.search(text)
        if not badge or badge.group(1) != version:
            problems.append(f'{rel}: the header shows no version badge v{version}')

        alternates = dict(facts.alternates)
        for code in (*LANGUAGES, 'x-default'):
            address = alternates.get(code)
            if address is None:
                problems.append(f'{rel}: no <link rel="alternate" hreflang="{code}">')
            elif not address.startswith(base):
                problems.append(f'{rel}: hreflang {code} address {address} is not an absolute address of this site')
            elif address_to_file(base, address, root) is None:
                problems.append(f'{rel}: hreflang {code} address {address} names a page that is not in the site')

        verified = VERIFIED_TEXT.search(text)
        if verified is None:
            if ctx['verified_line'] == 'require':
                problems.append(f'{rel}: no "doc-verified" line (--verified-line require)')
        else:
            found = VERSION_IN_TEXT.search(re.sub(r'<[^>]+>', ' ', verified.group(1)))
            if not found:
                problems.append(f'{rel}: the doc-verified line names no version')
            elif common.version_key(found.group(0)) > common.version_key(version):
                problems.append(f'{rel}: verified against {found.group(0)}, newer than the release {version}')

    for address in sorted(expected_sitemap - sitemap):
        problems.append(f'{lang}/sitemap.xml: does not list {address}')

    # Pages that are left out of the public site really are.
    index_file = site / 'search' / 'search_index.json'
    locations = []
    if index_file.is_file():
        try:
            locations = [doc.get('location', '') for doc in json.loads(index_file.read_text(encoding='utf-8')).get('docs', [])]
        except (ValueError, AttributeError):
            problems.append(f'{lang}/search/search_index.json: is not a search index')
    for path, rel_md, meta in source_pages(ctx['content'], lang):
        if 'public' in meta and not isinstance(meta['public'], bool):
            problems.append(f'{path}: front matter public is {meta["public"]!r}; it must be the boolean true or false')
            continue
        if meta.get('public') is not False:
            continue
        built = site / built_html_of(rel_md)
        if built.exists():
            problems.append(f'{lang}/{built_html_of(rel_md)}: the source says public: false, the page must not be built')
        directory = built_html_of(rel_md)[: -len('index.html')]
        if directory and any(loc.split('#', 1)[0] == directory for loc in locations):
            problems.append(f'{lang}/search/search_index.json: has an entry for {rel_md}, which is public: false')
        address = f'{base}{lang}/{directory}'
        if address in sitemap:
            problems.append(f'{lang}/sitemap.xml: lists {address}, which is public: false')

    # The pages that are built were checked against the release by their front matter, too.
    for path, rel_md, meta in source_pages(ctx['content'], lang):
        if meta.get('public') is False:
            continue
        verified = str(meta.get('verified', '')).strip()
        if verified and common.VERSION.match(verified) and common.version_key(verified) > common.version_key(version):
            problems.append(f'{path}: verified is {verified}, newer than the release {version}')


def check(site_root: Path, base: str, *, content: Path, changelog: Path, tag_version: str | None,
          verified_line: str = 'require', forbidden: list[Path] | None = None, allow_list: Path | None = None,
          vendor_allow: Path | None = None) -> list[str]:
    """Every problem of the built public site at ``site_root``, as ``'<file>: <problem>'`` lines."""
    version = common.running_version(changelog)
    problems: list[str] = []
    if tag_version and tag_version != version:
        problems.append(f'release tag: names {tag_version}, but the first released heading of CHANGELOG.md is {version}')

    patterns = []
    for path in forbidden or [TOOLS_DIR / 'forbidden.txt', TOOLS_DIR / 'forbidden-public.txt']:
        try:
            patterns += docs_lint.load_patterns(path)
        except docs_lint.SetupError as exc:
            raise SetupError(str(exc)) from None
    ctx = {'base': base, 'version': version, 'content': content, 'verified_line': verified_line,
           'allowed_hosts': read_allowed_hosts(allow_list or TOOLS_DIR / 'public-link-allow.txt')}

    check_root(site_root, base, problems)
    check_llms(site_root, ctx, problems)
    check_agent_file(site_root, ctx, problems)
    for lang in LANGUAGES:
        if not (site_root / lang / 'index.html').is_file():
            problems.append(f'{lang}/index.html: the {lang} site is not built')
            continue
        check_language(site_root, lang, ctx, problems)
        problems += [f'{lang}: {line}' for line in check_site.check(site_root / lang, 'public')]
    try:
        operator_pages, operator_allowed = docs_lint.load_operator_pages(TOOLS_DIR)
    except docs_lint.SetupError as exc:
        raise SetupError(str(exc)) from None
    scan_text_files(site_root, patterns, problems, read_vendor_allow(vendor_allow or TOOLS_DIR / 'public-vendor-allow.txt'),
                    operator_pages, operator_allowed)
    return problems


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='Check the built public user guide (DOCS-INFRA-07).')
    parser.add_argument('site', nargs='?', type=Path, default=USERDOCS_DIR / 'site-public',
                        help='the public site root (default: userdocs/site-public)')
    parser.add_argument('--url', default=os.environ.get('DOCS_PUBLIC_URL'),
                        help='the public address (default: $DOCS_PUBLIC_URL), https://<host>')
    parser.add_argument('--tag-version', default=os.environ.get('DOCS_VERSION'),
                        help='the version the release tag names (default: $DOCS_VERSION); must equal CHANGELOG.md')
    parser.add_argument('--verified-line', choices=('require', 'if-present'), default='require',
                        help='require the doc-verified line on every page (default), or check only the ones that print it')
    parser.add_argument('--content', type=Path, default=USERDOCS_DIR / 'content', help='the page sources (default: userdocs/content)')
    parser.add_argument('--changelog', type=Path, default=common.REPO_ROOT / 'CHANGELOG.md')
    args = parser.parse_args(argv)
    try:
        base = common.public_base_url(args.url)
        if not args.site.is_dir():
            raise SetupError(f'{args.site} is not a directory; build the public site first (tools/build_public.py)')
        problems = check(args.site, base, content=args.content, changelog=args.changelog,
                         tag_version=args.tag_version or None,
                         verified_line=args.verified_line)
    except (SetupError, common.PublicSetupError) as exc:
        print(f'check_public: {exc}', file=sys.stderr)
        return 2
    for problem in problems:
        print(problem)
    print(f'check_public: {len(problems)} problem(s) in {args.site}', file=sys.stderr)
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
