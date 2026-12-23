"""CPE names and repository URLs, read the way CPE-02 needs them.

Plan: internal plan CPE-02, §1 ("CPE çözücü") and §3 ("Depo normalleştirme").

- `parse_cpe` reads a CPE 2.3 formatted string or a CPE 2.2 URI into its fields. A 2.3 name is split at the colons
  that are not escaped, and `\\:`, `\\<`, `\\|`, `\\\\` (any backslash pair) are then read as the character. A 2.2 URI
  is percent-decoded, and a packed edition (`~edition~sw_edition~target_sw~target_hw~other`) is unpacked. There is
  no `split(':')`: a version such as `1.0\\:beta` would split in two.
- `is_synthetic` marks the names Dependency-Check makes up for its npm and OSS Index matches (vendor `*`, or a
  version range written into the version field). They describe no NVD product and never enter a decision.
- `repo_url` normalises a source repository URL to `host/org/repo`, or None when the URL names no repository.

Nothing here compares a package name with a CPE vendor or product; that comparison is never evidence (plan, "Hiçbir
zaman").
"""
import re
from urllib.parse import unquote, urlsplit

CPE23_FIELDS = ('part', 'vendor', 'product', 'version', 'update', 'edition', 'language', 'sw_edition', 'target_sw',
                'target_hw', 'other')
_CPE22_FIELDS = ('part', 'vendor', 'product', 'version', 'update', 'edition', 'language')
_PACKED_EDITION = ('edition', 'sw_edition', 'target_sw', 'target_hw', 'other')
#: Characters that only appear in a version field when a range was written into it (`<13.1.2|>=14.0.0<15.0.1`).
_RANGE_CHARS = re.compile(r'[<>|=\s]')
#: An upper bound on what is read; a CPE name is short, and anything this long is not one.
MAX_CPE_LENGTH = 1000


def _split_unescaped(text: str) -> list:
    """`text` split at every `:` that is not escaped, each part with its escapes read (`\\x` is `x`)."""
    parts, current, i = [], [], 0
    while i < len(text):
        char = text[i]
        if char == '\\' and i + 1 < len(text):
            current.append(text[i + 1])
            i += 2
            continue
        if char == ':':
            parts.append(''.join(current))
            current = []
        else:
            current.append(char)
        i += 1
    parts.append(''.join(current))
    return parts


def parse_cpe(text):
    """The fields of a CPE name ({'part', 'vendor', 'product', 'version', …, 'format'}), or None when it is not one.

    `format` is `2.3` or `2.2`. Missing trailing fields of a 2.2 URI are `*` (ANY), as in the 2.3 binding. Text that
    is not a string, is empty or too long, or has the wrong number of fields is None: unreadable evidence is skipped,
    never guessed.
    """
    if not isinstance(text, str):
        return None
    text = text.strip()
    if not text or len(text) > MAX_CPE_LENGTH:
        return None
    lowered = text.lower()
    if lowered.startswith('cpe:2.3:'):
        parts = _split_unescaped(text[len('cpe:2.3:'):])
        if len(parts) != len(CPE23_FIELDS):
            return None
        fields = dict(zip(CPE23_FIELDS, parts))
        fields['format'] = '2.3'
    elif lowered.startswith('cpe:/'):
        parts = text[len('cpe:/'):].split(':')
        if not parts or len(parts) > len(_CPE22_FIELDS):
            return None
        decoded = [unquote(p) for p in parts]
        fields = {name: '*' for name in CPE23_FIELDS}
        for name, value in zip(_CPE22_FIELDS, decoded):
            fields[name] = value if value != '' else '*'
        edition = fields['edition']
        if edition.startswith('~'):
            packed = edition[1:].split('~')
            if len(packed) != len(_PACKED_EDITION):
                return None
            for name, value in zip(_PACKED_EDITION, packed):
                fields[name] = value if value != '' else '*'
        fields['format'] = '2.2'
    else:
        return None
    if fields['part'] not in ('a', 'o', 'h') or not fields['vendor'] or not fields['product']:
        return None
    return fields


def is_synthetic(fields) -> bool:
    """Whether a parsed name is one Dependency-Check made up rather than an NVD product (vendor `*`, or a range in the
    version field). Such a name is shown at most and never enters a decision."""
    if not fields:
        return True
    return fields.get('vendor') == '*' or bool(_RANGE_CHARS.search(fields.get('version') or ''))


def vendor_product(fields) -> str:
    """`vendor:product` of a parsed name, the key the CPE check works with."""
    return f"{fields['vendor']}:{fields['product']}".lower()


# -- repository URLs --------------------------------------------------------------------------------------------------

_REPO_HOSTS_TWO_SEGMENTS = ('github.com', 'bitbucket.org')
#: GitHub paths whose first segment is GitHub's own page, not an owner (`github.com/advisories/GHSA-…` is the global
#: advisory database, not a repository named "advisories").
_GITHUB_RESERVED = frozenset({'advisories', 'orgs', 'users', 'sponsors', 'marketplace', 'topics', 'collections',
                              'features', 'about', 'settings', 'notifications', 'login', 'search', 'explore',
                              'enterprise', 'security', 'apps', 'site', 'pricing', 'customer-stories'})
_GITLAB_HOSTS = ('gitlab.com',)
#: Apache's own git hosts; their `repos/asf/<name>.git` and gitweb `?p=<name>.git` are mirrored at github.com/apache.
_ASF_HOSTS = ('git-wip-us.apache.org', 'gitbox.apache.org', 'git.apache.org')
#: Known repository renames, `old -> new`, both in `repo_url` form. Starts empty (plan §3); an entry is added only with
#: the evidence for it in its comment.
KNOWN_RENAMES: dict = {}
MAX_URL_LENGTH = 2000


def _strip_scm_prefix(url: str) -> str:
    url = url.strip()
    for prefix in ('scm:git:', 'scm:svn:', 'scm:hg:', 'scm:'):
        if url.lower().startswith(prefix):
            url = url[len(prefix):]
            break
    if url.lower().startswith('git+'):
        url = url[len('git+'):]
    # git@host:org/repo(.git)
    match = re.match(r'^[\w.-]+@([\w.-]+):(.+)$', url)
    if match and '://' not in url:
        url = f'https://{match.group(1)}/{match.group(2)}'
    if '://' not in url and re.match(r'^[\w.-]+\.[a-z]{2,}/', url, re.IGNORECASE):
        url = 'https://' + url
    return url


def _asf_name(path: str, query: str):
    match = re.search(r'(?:^|/)repos/asf/([\w.-]+?)(?:\.git)?/?$', path)
    if match:
        return match.group(1)
    match = re.search(r'(?:^|[;&])p=([\w.-]+?)(?:\.git)?(?:$|[;&])', query)
    if match:
        return match.group(1)
    match = re.search(r'^/?([\w.-]+?)\.git/?$', path)
    if match:
        return match.group(1)
    return None


def repo_url(url):
    """`host/org/repo` (lower case) for a source repository URL, or None when it names none.

    Reads `scm:git:`, `git+`, `git@host:org/repo` and a trailing `.git`; maps Apache's git hosts to
    github.com/apache/<name>; reduces GitHub commit, pull, advisory, release and tree URLs to the repository; reads a
    GitLab project path up to its `/-/`. Any other host is not read as a repository.
    """
    if not isinstance(url, str) or not url.strip() or len(url) > MAX_URL_LENGTH:
        return None
    try:
        parts = urlsplit(_strip_scm_prefix(url))
    except ValueError:
        return None
    host = (parts.hostname or '').lower()
    if host.startswith('www.'):
        host = host[len('www.'):]
    path = unquote(parts.path or '')
    if host in _ASF_HOSTS:
        name = _asf_name(path, parts.query or '')
        result = f'github.com/apache/{name}' if name else None
    elif host in _REPO_HOSTS_TWO_SEGMENTS:
        segments = [s for s in path.split('/') if s]
        if len(segments) < 2 or (host == 'github.com' and segments[0].lower() in _GITHUB_RESERVED):
            return None
        repo = segments[1]
        if repo.lower().endswith('.git'):
            repo = repo[:-4]
        if not repo:
            return None
        result = f'{host}/{segments[0]}/{repo}'
    elif host in _GITLAB_HOSTS:
        project = path.split('/-/')[0]
        segments = [s for s in project.split('/') if s]
        if len(segments) < 2:
            return None
        if segments[-1].lower().endswith('.git'):
            segments[-1] = segments[-1][:-4]
        result = '/'.join([host] + segments)
    else:
        return None
    if result is None:
        return None
    result = result.lower()
    return KNOWN_RENAMES.get(result, result)
