"""services/integrations/urls.py -- reading a repository address (INTG-03 part A, §3.3).

`repository_ref(uri)` turns an Environment's repository address into what a connection is found by: the scheme, the
host (lower case, no trailing dot), the port and the repository path (outer slashes and one `.git` off, subgroups and
case kept). An address that is not http(s), carries a credential, a query or a fragment, has no path, or whose path
has an empty, `.` or `..` segment or a control character or space is refused with `RepositoryAddressError`, whose
text never repeats the address (it may hold a credential). `try_repository_ref` answers None instead.

Part B's `connections.for_uri` is the first caller. Until part C2, `resolve_gitlab_path`, `resolve_scm_target` and
`bound_targets` keep their own parsing; their differences (`.git` kept by the first, a namespace required by the
second, GitHub's `owner/repo` cut by the third) are pinned by the C1 characterization tests and stay theirs.

`file_url` (INTG-04 part D, plan §3.5; INTG-07 part D, §3.6; INTG-08 part D, §3.6) is the other way round: the web
address of a file at a revision, built from a connection and a repository path by string joining alone, through the
per-provider `FILE_URL_BUILDERS` table. It makes no request, so a page that shows it works offline. `blob_url` is the same for the
two providers whose address is a path under the repository's (GitLab, GitHub), from a repository's web address.
"""
import re
from dataclasses import dataclass
from urllib.parse import quote, urlsplit

_SCHEMES = ('http', 'https')


class RepositoryAddressError(ValueError):
    """The address cannot be read as a repository address; the message says why, never what the address was."""


@dataclass(frozen=True)
class RepositoryRef:
    scheme: str
    host: str
    port: int | None
    path: str


def normalise_host(host):
    """`host` as connections compare it: lower case, without a trailing dot or IPv6 brackets."""
    return str(host or '').strip().strip('[]').rstrip('.').lower()


def repository_ref(uri):
    """The parts of a repository address; `RepositoryAddressError` when it cannot be read as one."""
    if not isinstance(uri, str) or not uri.strip():
        raise RepositoryAddressError('the repository address is empty')
    uri = uri.strip()
    try:
        parts = urlsplit(uri)
        port = parts.port
        hostname = parts.hostname
    except ValueError:
        raise RepositoryAddressError('the repository address could not be read') from None
    if parts.scheme.lower() not in _SCHEMES:
        raise RepositoryAddressError('a repository address is http(s)')
    if parts.username is not None or parts.password is not None or '@' in parts.netloc:
        raise RepositoryAddressError('a repository address may not carry a credential')
    if parts.query or parts.fragment or uri.endswith(('?', '#')):
        raise RepositoryAddressError('a repository address may not carry a query string or a fragment')
    host = normalise_host(hostname)
    if not host:
        raise RepositoryAddressError('the repository address has no host')
    path = parts.path.strip('/')
    if path.endswith('.git'):
        path = path[:-4]
    path = path.strip('/')
    if not path:
        raise RepositoryAddressError('the repository address has no repository path')
    for segment in path.split('/'):
        if segment in ('', '.', '..') or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in segment):
            raise RepositoryAddressError('the repository path is not valid')
    return RepositoryRef(scheme=parts.scheme.lower(), host=host, port=port, path=path)


def try_repository_ref(uri):
    """`repository_ref(uri)`, or None when the address cannot be read as one."""
    try:
        return repository_ref(uri)
    except RepositoryAddressError:
        return None


# -- a file's web address (INTG-04 part D, plan §3.5; INTG-07 part D, plan §3.6) ----------------------------------------

#: What sits between a repository's web address and the revision, for the providers whose file address is a path:
#: github.com, GHE.com and Enterprise Server share GitHub's shape, GitLab.com and self-managed GitLab share GitLab's.
BLOB_PATH_SEGMENT = {'gitlab': '-/blob', 'github': 'blob'}
#: Characters a path segment keeps as they are (RFC 3986 unreserved plus `@` and `+`, which file names use).
_PATH_SAFE = "-._~@+"
_SHA40 = re.compile(r'[0-9a-fA-F]{40}')

#: The ref kinds a link can name (`services/source_provenance`: `commit`, `branch`, `default`; `tag` for a record that
#: says so). `default` is "no revision named": the host opens the default branch.
REF_COMMIT = 'commit'
REF_BRANCH = 'branch'
REF_TAG = 'tag'
REF_DEFAULT = 'default'


def _line_number(line):
    if isinstance(line, bool):
        return None
    try:
        number = int(str(line).strip())
    except (TypeError, ValueError):
        return None
    return number if number > 0 else None


def repository_file_path(path):
    """`path` as a path inside the repository: backslashes as slashes, without a leading `./` or `/`; None when it is
    empty, an address, or has an empty, `.` or `..` segment (it cannot be pointed at then)."""
    text = str(path or '').strip().replace('\\', '/')
    if not text or '://' in text:
        return None
    while text.startswith('./'):
        text = text[2:]
    text = text.lstrip('/')
    if not text:
        return None
    segments = text.split('/')
    if any(segment in ('', '.', '..') or any(ord(ch) < 32 or ord(ch) == 127 for ch in segment)
           for segment in segments):
        return None
    return text


def _dotted(ref):
    return any(part in ('.', '..') for part in ref.split('/'))


def _blob_by_segment(segment, repo, ref, file_path, number):
    """`<repo>/<segment>/<ref>/<path>#L<n>`: the path encoded segment by segment, the ref keeping its slashes (a branch
    called `release/1.2` works on both hosts) and any other character that would end the path encoded."""
    encoded = '/'.join(quote(part, safe=_PATH_SAFE) for part in file_path.split('/'))
    url = f"{repo}/{segment}/{quote(ref, safe='/' + _PATH_SAFE)}/{encoded}"
    return f'{url}#L{number}' if number else url


def blob_url(provider, repo_web_url, ref, path, line=None):
    """The web address of `path` at `ref` in the repository at `repo_web_url`, for a provider whose file address is a
    path under the repository's own: GitLab `<repo>/-/blob/<ref>/<path>#L<n>`, GitHub `<repo>/blob/<ref>/<path>#L<n>`
    (`#L<n>` only for a positive whole number). None for any other provider (Azure DevOps and Bitbucket need the
    connection: use `file_url`), or when the repository, the ref or the path is missing or unusable.

    A ref with a `.` or `..` segment gets no address. No request is made."""
    segment = BLOB_PATH_SEGMENT.get(str(provider or ''))
    repo = str(repo_web_url or '').strip().rstrip('/')
    ref = str(ref or '').strip()
    file_path = repository_file_path(path)
    if segment is None or not repo or not ref or file_path is None:
        return None
    if _dotted(ref):
        return None     # git refuses `..` in a ref name; a browser would resolve it to another page
    return _blob_by_segment(segment, repo, ref, file_path, _line_number(line))


def _path_blob(segment):
    """The builder of a provider whose file address is `<repo>/<segment>/<ref>/<path>#L<n>`."""
    def build(connection, repo_path, ref, kind, file_path, number):
        repo = f"{str(connection.web_url).rstrip('/')}/{repo_path.strip('/')}"
        return _blob_by_segment(segment, repo, ref, file_path, number)
    return build


#: Azure DevOps' version prefix per ref kind: `GC` commit, `GB` branch, `GT` tag.
_ADO_VERSION_PREFIX = {REF_COMMIT: 'GC', REF_BRANCH: 'GB', REF_TAG: 'GT'}


def _azure_devops_file_url(connection, repo_path, ref, kind, file_path, number):
    """`<web address>/<project>/_git/<repository>?path=/<path>&version=GC<sha>&line=<n>&lineEnd=<n>&
    lineStartColumn=1&lineEndColumn=1&lineStyle=plain&_a=contents` (plan §3.6). The address is the connection's own
    plus the percent-encoded names (`azure_devops.repository_of` reads them out of the path as the provider does);
    the path and the version are query values, so every `/` and `+` in them is encoded. `kind` `default` names no
    version (the default branch); a kind that is none of the four is a commit when the ref is a 40-hex SHA and a
    branch otherwise. The line highlight needs `lineEnd`, `lineStartColumn`, `lineEndColumn` and `lineStyle` together,
    so they come with `line` or not at all."""
    from services.integrations.scm.azure_devops import repository_of
    found = repository_of(connection, repo_path)
    if found is None:
        return None
    project, repository = found
    url = (f"{str(connection.web_url).rstrip('/')}/{quote(project, safe='')}/_git/{quote(repository, safe='')}"
           f"?path={quote('/' + file_path, safe='')}")
    if kind != REF_DEFAULT:
        prefix = _ADO_VERSION_PREFIX.get(kind) or ('GC' if _SHA40.fullmatch(ref) else 'GB')
        url += f"&version={prefix}{quote(ref, safe='')}"
    if number:
        url += f'&line={number}&lineEnd={number}&lineStartColumn=1&lineEndColumn=1&lineStyle=plain'
    return url + '&_a=contents'


def _bitbucket_file_url(connection, repo_path, ref, kind, file_path, number):
    """INTG-08 part D (plan §3.6, D21), by the connection's edition, on the repository's web address
    (`bitbucket.repository_web_url`: the connection's own workspace or context path, never another):

    - Cloud `https://bitbucket.org/<ws>/<repo>/src/<ref>/<path>#lines-<n>`. The ref is one encoded segment (a branch
      `release/1.2` is `release%2F1.2`, as part C asks the API); the default branch is `HEAD`.
    - Data Center `<address>/projects/<KEY>/repos/<slug>/browse/<path>?at=<ref>#<n>` (a personal repository under
      `users/<user>`): a commit is `at=<sha>`, a branch `at=refs%2Fheads%2F<name>`, a tag `at=refs%2Ftags%2F<name>`
      (a name already starting with `refs/` is kept), the default branch has no `at`.

    A kind that is none of the four is a commit when the ref is a 40-hex SHA and a branch otherwise; a SHA is written
    in lower case. The path is encoded segment by segment (a space is `%20`). No line, no fragment."""
    from services.integrations.scm.bitbucket import repository_path, repository_web_url
    found = repository_path(connection, repo_path)
    if found is None:
        return None
    if kind not in (REF_COMMIT, REF_BRANCH, REF_TAG, REF_DEFAULT):
        kind = REF_COMMIT if _SHA40.fullmatch(ref) else REF_BRANCH
    if _SHA40.fullmatch(ref):
        ref = ref.lower()
    repo = repository_web_url(connection, found)
    encoded = '/'.join(quote(part, safe=_PATH_SAFE) for part in file_path.split('/'))
    if getattr(connection, 'edition', None) == 'cloud':
        url = f"{repo}/src/{quote('HEAD' if kind == REF_DEFAULT else ref, safe='')}/{encoded}"
        return f'{url}#lines-{number}' if number else url
    url = f'{repo}/browse/{encoded}'
    if kind != REF_DEFAULT:
        at = ref
        if kind != REF_COMMIT and not ref.startswith('refs/'):
            at = f"refs/{'tags' if kind == REF_TAG else 'heads'}/{ref}"
        url += f"?at={quote(at, safe='')}"
    return f'{url}#{number}' if number else url


#: Provider -> `build(connection, repository path, ref, kind, file path, line number)`. The builder takes the
#: connection, not its web address: a provider's file address depends on more than where it lives (Azure DevOps' on
#: the organization or collection and the project, Bitbucket's on its edition). The inputs are already checked by
#: `file_url`. A provider without an entry gets no link.
FILE_URL_BUILDERS = {
    'gitlab': _path_blob('-/blob'),
    'github': _path_blob('blob'),
    'azure_devops': _azure_devops_file_url,
    'bitbucket': _bitbucket_file_url,
}


def has_file_url(provider):
    """Whether links to files can be built for `provider`'s connections."""
    return str(provider or '') in FILE_URL_BUILDERS


def file_url(connection, repo_path, ref, path, line=None, kind=None):
    """The web address of `path` at `ref` in the repository `repo_path` (as `connections.for_uri` reads it) on
    `connection`, at `line` when it is a positive whole number; None for a provider without a builder, or when the
    repository, the ref or the path is missing or unusable. `kind` is the ref's (`commit`, `branch`, `tag` or
    `default`); GitLab and GitHub ignore it. A ref with a `.` or `..` segment gets no address. No request is made."""
    builder = FILE_URL_BUILDERS.get(str(getattr(connection, 'provider', '') or ''))
    repo_path = str(repo_path or '').strip().strip('/')
    ref = str(ref or '').strip()
    file_path = repository_file_path(path)
    if builder is None or not repo_path or not ref or file_path is None or _dotted(ref):
        return None
    return builder(connection, repo_path, ref, str(kind or '').strip().lower() or None, file_path,
                   _line_number(line))
