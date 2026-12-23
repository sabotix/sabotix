"""Is a finding's path a file of the scanned repository? (AI-NONREPO-01, 2026-10-24)

A scanner reports a path as it saw it. Most are the runner's checkout (`/workspace/src/<path>`) or GitLab CI's
(`/builds/<namespace>/<project>/<path>`), but a secret scanner or a filesystem scan also reads a container image layer
or a package cache, and then the path (`/root/.cache/uv/archive-v0/<hash>/litellm/x.py`) names no file of the
repository at any commit. Asking the source host for it only produces a 404, and AI Review used to open a
`missing_source` case a person cannot resolve.

`repository_source_path(path, repo_path=None)` answers with the path inside the repository, or None when the path can
never be one. One function, no I/O, so AI Review decides before any SCM call.

Rules, in order (the first that applies wins):

1. A trailing `:<package>/<version>` (Dependency-Check's `requirements.txt:litellm/1.83.14`) is not part of the file
   name and is cut off. Backslashes read as slashes.
2. A checkout prefix is taken off and the rest is the repository path: `/workspace/src/`, `workspace/src/`,
   `./workspace/src/`, and, when `repo_path` is known, GitLab CI's `/builds/<repo_path>/` (also with the runner's
   `/builds/<runner token>/<n>/<repo_path>/` form, any letter case). Without `repo_path` a `/builds/...` path cannot be
   resolved, so it is NOT called non-repository; it is returned as it is, minus the leading `/`.
   Other CI systems' checkouts come off the same way, and only when `repo_path` is known (CI-CHECKOUT-01):
   GitHub Actions `/home/runner/work/<name>/<name>/` (macOS `/Users/runner/work/...`, Windows `D:/a/<name>/<name>/`,
   a container job's `/__w/<name>/<name>/`, a self-hosted runner's `<dir>/_work/<name>/<name>/`, and the unexpanded
   `$GITHUB_WORKSPACE/`), where `<name>` is the last segment of `repo_path`; Azure Pipelines `/home/vsts/work/<n>/s/`
   (also `/__w/<n>/s/`, `D:/a/<n>/s/`, a self-hosted agent's `<dir>/_work/<n>/s/`, and `$(Build.SourcesDirectory)/`,
   `$(System.DefaultWorkingDirectory)/`, `$(Pipeline.Workspace)/s/`, `$BUILD_SOURCESDIRECTORY/`); Bitbucket Pipelines
   `/opt/atlassian/pipelines/agent/build/` (a self-hosted runner's `/tmp/<uuid>/build/`, `$BITBUCKET_CLONE_DIR/`).
   Without `repo_path` they keep the rule that follows: a `/home...` or `/opt...` path is not repository source, and
   the others (`/__w/...`, `D:/a/...`, `$(...)`) are returned as they are.
3. An absolute path under a system root is not repository source: `/root /home /usr /opt /var /tmp /etc /lib /lib64
   /bin /sbin /srv /run /proc /sys /snap`. (`/app` and `/workspace` are not on the list: an image's working directory
   can hold the repository's own files.)
4. A path with a package-manager marker anywhere in it is not repository source: `site-packages`, `dist-packages`,
   `.cache/uv`, `.cache/pip`, `.m2/repository`, `.gradle/caches`, `go/pkg/mod`. A `node_modules` directory counts only
   under a system root (rule 3), so a relative `node_modules/x/index.js` is still asked for.
5. A path without a leading `/` that starts the way an image layer path does (Trivy prints layers without the slash):
   `usr/<lib|lib64|bin|sbin|share|libexec|include|local>/`, `var/lib/`, `var/cache/`, or `root/.<hidden dir>/`.
   `lib/`, `etc/`, `opt/`, `home/` alone are ordinary repository directories and stay repository paths.
6. Anything else is repository source.

`is_repository_source(path, repo_path=None)` is the same answer as a bool. An empty path or an address (`://`) is not
a repository file either; callers that reach here have a `file_path`, so that is only a guard.
"""
import re

CHECKOUT_PREFIXES = ('/workspace/src/', 'workspace/src/', './workspace/src/')

SYSTEM_ROOTS = ('root', 'home', 'usr', 'opt', 'var', 'tmp', 'etc', 'lib', 'lib64', 'bin', 'sbin', 'srv', 'run',
                'proc', 'sys', 'snap')

#: Directory sequences (joined with `/`) of package managers' caches and installed packages.
PACKAGE_MARKERS = ('site-packages', 'dist-packages', '.cache/uv', '.cache/pip', '.m2/repository', '.gradle/caches',
                   'go/pkg/mod')


def _checkout_patterns(name):
    """The CI checkout prefixes that need no repository name (Azure Pipelines, Bitbucket Pipelines, unexpanded CI
    variables) and, for `name`, GitHub Actions'. Slashes only: the path's backslashes are already slashes."""
    work = r'(?:/__w|(?:[A-Za-z]:)?/(?:[^/]+/)*_?work|[A-Za-z]:/a)'
    patterns = [
        rf'{work}/\d+/s/',                                                    # Azure Pipelines sources directory
        r'(?:\$\((?:Build\.SourcesDirectory|System\.DefaultWorkingDirectory|Build\.Repository\.LocalPath)\)'
        r'|\$\((?:Pipeline\.Workspace|Agent\.BuildDirectory)\)/s'
        r'|\$\{?(?:BUILD_SOURCESDIRECTORY|SYSTEM_DEFAULTWORKINGDIRECTORY|BITBUCKET_CLONE_DIR)\}?)/',
        r'(?:/opt/atlassian/pipelines/agent/build'                             # Bitbucket Pipelines clone directory
        r'|/tmp/[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}/build)/',
    ]
    if name:
        quoted = re.escape(name)
        patterns.append(rf'{work}/{quoted}/{quoted}/')                         # GitHub Actions workspace
        patterns.append(r'(?:\$\{?GITHUB_WORKSPACE\}?|\$\{\{\s*github\.workspace\s*\}\})/')
    return patterns


_CHECKOUT_REGEX = {}


def _ci_checkout_regex(repo):
    """One compiled regex per repository name (the last segment of `repo`, without `.git`); cached."""
    name = repo.rsplit('/', 1)[-1]
    if name.lower().endswith('.git'):
        name = name[:-4]
    if name not in _CHECKOUT_REGEX:
        _CHECKOUT_REGEX[name] = re.compile('^(?:' + '|'.join(_checkout_patterns(name)) + ')', re.IGNORECASE)
    return _CHECKOUT_REGEX[name]


_LAYER_START = re.compile(r'^(?:usr/(?:lib|lib64|bin|sbin|share|libexec|include|local)/|var/(?:lib|cache)/'
                          r'|root/\.[^/]+/)')
# `<file>:<package>/<version>`: the part after the first colon names a package, never a file.
_PACKAGE_SUFFIX = re.compile(r'^(?P<file>(?:[A-Za-z]:/)?[^:]+?):(?P<package>[^:/][^:]*)$')


def _without_package_suffix(text):
    if '://' in text:
        return text
    match = _PACKAGE_SUFFIX.match(text)
    return match.group('file') if match else text


def _without_checkout(text, repo_path):
    """`(path inside the repository, True)` when a checkout prefix was taken off; else `(text, False)`."""
    for prefix in CHECKOUT_PREFIXES:
        if text.startswith(prefix):
            return text[len(prefix):], True
    repo = str(repo_path or '').strip().strip('/')
    if repo:
        match = re.match(r'^/builds/(?:[^/]+/\d+/)?' + re.escape(repo) + r'/', text, re.IGNORECASE)
        if match:
            return text[match.end():], True
        match = _ci_checkout_regex(repo).match(text)
        if match:
            return text[match.end():], True
    return text, False


def _has_package_marker(relative):
    padded = f'/{relative.strip("/")}/'
    return any(f'/{marker}/' in padded for marker in PACKAGE_MARKERS)


def repository_source_path(path, repo_path=None):
    """The path inside the repository, or None when `path` can never be a repository file (see the module rules)."""
    text = str(path or '').strip().replace('\\', '/')
    if not text or '://' in text:
        return None
    text = _without_package_suffix(text)
    text, from_checkout = _without_checkout(text, repo_path)
    if not text.strip('/'):
        return None
    if not from_checkout:
        if text.startswith('/'):
            first = text.lstrip('/').split('/', 1)[0]
            if first in SYSTEM_ROOTS:
                return None
        elif _LAYER_START.match(text):
            return None
    if _has_package_marker(text):
        return None
    while text.startswith('./'):
        text = text[2:]
    return text.lstrip('/')


def is_repository_source(path, repo_path=None):
    return repository_source_path(path, repo_path) is not None


#: The sentence AI Review's prompt and its blocker use for a path that is not in the repository.
NOT_IN_REPOSITORY_DETAIL = ('The path is not a file of the repository (it lies outside the checkout, for example in a '
                            'container image layer or a package cache), so no source was fetched.')
