"""Enqueue-time SCM work for manual scans (Phase 01/03).

Three jobs, all of them *before* anything is dispatched:

1. Validate the Environment's stored SCM connection (`resolve_scm_target` in
   `services.manual_scan_service`).
2. Resolve the requested branch/tag to an immutable commit SHA, and freeze it
   on the job. A branch that moves after this point cannot change what the job
   scans.
3. Detect what is actually in the selected scope **at that SHA** and record the
   result. Manifest detection is not permission to build anything -- a profile
   that would need to execute repository code is recorded as such and is not
   dispatchable.

The lookups go through the injected `GitLabService`-shaped client
(`resolve_ref` / `list_repository_tree`; for GitHub, Azure DevOps and Bitbucket, `ProviderScmClient`
over the connection's provider), so this module is fully unit-testable with a fake and
never opens a socket of its own.
"""

import logging
from datetime import datetime, timezone

from services import manual_scan_service as ms
from utils.errors import N_

logger = logging.getLogger(__name__)

#: path suffix -> (ecosystem, profile)
#: * ``trivy-fs``       -- Trivy reads this artifact directly, no build step.
#: * ``build-required`` -- resolving the dependency graph means using
#:   repository-provided build metadata (Phase 07).
#: * ``image-build``    -- needs a container build (Phase 07B).
#: * ``sbom``           -- a component inventory, not a vulnerability scan
#:   (Phase 06).
MANIFEST_PROFILES = {
    'package-lock.json': ('npm', 'trivy-fs'),
    'npm-shrinkwrap.json': ('npm', 'trivy-fs'),
    'yarn.lock': ('npm', 'trivy-fs'),
    'pnpm-lock.yaml': ('npm', 'trivy-fs'),
    'requirements.txt': ('pypi', 'trivy-fs'),
    'poetry.lock': ('pypi', 'trivy-fs'),
    'Pipfile.lock': ('pypi', 'trivy-fs'),
    'uv.lock': ('pypi', 'trivy-fs'),
    'go.mod': ('go', 'trivy-fs'),
    'go.sum': ('go', 'trivy-fs'),
    'Gemfile.lock': ('rubygems', 'trivy-fs'),
    'composer.lock': ('composer', 'trivy-fs'),
    'Cargo.lock': ('cargo', 'trivy-fs'),
    'packages.lock.json': ('nuget', 'trivy-fs'),
    'packages.config': ('nuget', 'trivy-fs'),
    # MS-07N section 6: a checked-in `.deps.json` (an external library's dependency list) is read by Trivy; central
    # package management names the DIRECT packages only (`DIRECT_ONLY_MANIFESTS`).
    '.deps.json': ('nuget', 'trivy-fs'),
    'Directory.Packages.props': ('nuget', 'trivy-fs'),
    'Packages.props': ('nuget', 'trivy-fs'),
    'gradle.lockfile': ('gradle', 'trivy-fs'),
    'mix.lock': ('hex', 'trivy-fs'),
    'conan.lock': ('conan', 'trivy-fs'),
    'Package.resolved': ('swift', 'trivy-fs'),
    # Build-required: the dependency graph is produced by the build itself.
    'pom.xml': ('maven', 'build-required'),
    'build.gradle': ('gradle', 'build-required'),
    'build.gradle.kts': ('gradle', 'build-required'),
    'settings.gradle': ('gradle', 'build-required'),
    'settings.gradle.kts': ('gradle', 'build-required'),
    '.csproj': ('nuget', 'build-required'),
    '.fsproj': ('nuget', 'build-required'),
    '.vbproj': ('nuget', 'build-required'),
    '.sln': ('nuget', 'build-required'),
    'go.work': ('go', 'build-required'),
    # Container builds.
    'Dockerfile': ('container', 'image-build'),
    'Containerfile': ('container', 'image-build'),
    # Component inventories.
    '.cdx.json': ('sbom', 'sbom'),
    'bom.json': ('sbom', 'sbom'),
}

#: Profiles the end-to-end MVP (Phase 03) can actually run.
DISPATCHABLE_PROFILES = ('trivy-fs',)

#: MS-07N: manifests Trivy reads that name only a project's direct packages (central package management). A scope that
#: has only these is scanned, but its snapshot says a clean result does not cover transitive packages.
DIRECT_ONLY_MANIFESTS = ('Directory.Packages.props', 'Packages.props')

#: Directories never worth walking for a scan scope. MS-07N: `bin/` and `obj/` are .NET build output (`*.deps.json`,
#: `project.assets.json`), at the root and below it (`_DOTNET_OUTPUT_SEGMENTS`).
_IGNORED_DIR_PREFIXES = ('.git/', 'node_modules/', 'vendor/', '.venv/', 'venv/',
                         'target/', 'build/', 'dist/', 'bin/', 'obj/')
_DOTNET_OUTPUT_SEGMENTS = ('/bin/', '/obj/')

MAX_SCOPE_SNAPSHOT_MANIFESTS = 200


class ScmLookupError(ms.ManualScanError):
    """The SCM lookup failed in a way the requester has to know about."""
    http_status = 502


def _manifest_profile(path):
    name = path.rsplit('/', 1)[-1]
    if name in MANIFEST_PROFILES:
        return MANIFEST_PROFILES[name]
    for suffix, profile in MANIFEST_PROFILES.items():
        if suffix.startswith('.') and name.endswith(suffix):
            return profile
    return None


def in_scope(path, scope_paths):
    """True when `path` sits under one of the requested scope directories."""
    if not scope_paths:
        return True
    return any(path == prefix or path.startswith(prefix + '/') for prefix in scope_paths)


def detect_manifests(paths, scope_paths=None, truncated=False):
    """Classify the manifests visible in `scope_paths` at one commit.

    Returns a JSON-serializable snapshot. Its purpose is to make the difference
    between "we scanned this and found nothing" and "we could not have found
    anything here" visible before the scan is queued, rather than in a clean
    result nobody questions.
    """
    scope_paths = list(scope_paths or [])
    manifests = []
    for path in paths or []:
        if path.startswith(_IGNORED_DIR_PREFIXES) or '/.git/' in path:
            continue
        if not in_scope(path, scope_paths):
            continue
        profile = _manifest_profile(path)
        if not profile:
            continue
        ecosystem, kind = profile
        if ecosystem == 'nuget' and any(segment in path for segment in _DOTNET_OUTPUT_SEGMENTS):
            continue    # MS-07N: a project's build output below it (`src/App/bin/Debug/net8.0/App.deps.json`)
        record = {'path': path, 'ecosystem': ecosystem, 'profile': kind}
        if path.rsplit('/', 1)[-1] in DIRECT_ONLY_MANIFESTS:
            record['direct_only'] = True
        manifests.append(record)
        if len(manifests) >= MAX_SCOPE_SNAPSHOT_MANIFESTS:
            truncated = True
            break

    manifests.sort(key=lambda item: item['path'])
    snapshot = {
        'detected_at': datetime.now(timezone.utc).isoformat(),
        'scope_paths': scope_paths,
        'truncated': bool(truncated),
        # MS-SCOPE-01: how many files the listing held, so a cut-off listing can say how far it got.
        'listed_files': len(paths or []),
        'manifests': manifests,
        'supported': [m for m in manifests if m['profile'] in DISPATCHABLE_PROFILES],
        'build_required': [m for m in manifests if m['profile'] == 'build-required'],
        'image_build': [m for m in manifests if m['profile'] == 'image-build'],
        'inventories': [m for m in manifests if m['profile'] == 'sbom'],
        'dispatchable_profiles': list(DISPATCHABLE_PROFILES),
    }
    snapshot['warning'] = scope_warning(snapshot)
    return snapshot


def scope_warning(snapshot):
    """What this scope could NOT produce, in a sentence a person can act on.

    `None` when the scope can produce a real answer. English: it is stored in the
    job's scope snapshot.
    """
    message = _scope_warning_message(snapshot)
    return message[0] % message[1] if message and message[1] else (message[0] if message else None)


def _scope_warning_message(snapshot):
    """`scope_warning` as (msgid, params), so a refusal can carry it untranslated (I18N-09)."""
    supported = snapshot.get('supported') or []
    build_required = snapshot.get('build_required') or []
    image_build = snapshot.get('image_build') or []
    inventories = snapshot.get('inventories') or []

    if supported:
        if all(m.get('direct_only') for m in supported):
            # MS-07N: central package management names direct packages only.
            names = ', '.join(m['path'] for m in supported[:3])
            return (N_('This scope only contains central package lists (%(names)s): they name direct dependencies '
                       'only, so a clean result does not cover transitive packages.'), {'names': names})
        return None
    if snapshot.get('truncated'):
        # MS-SCOPE-01: a listing that stopped early is not a scope without manifests; this comes before every
        # "this scope only contains ..." sentence, which describes only what the cut-off listing happened to show.
        if snapshot.get('listed_files'):
            return (N_('The repository listing stopped after %(count)s files, so the manifest detection did not see '
                       'the whole scope.'), {'count': str(snapshot['listed_files'])})
        return (N_('The repository listing was truncated, so the manifest detection did not see the whole '
                   'scope.'), {})
    if build_required:
        names = ', '.join(m['path'] for m in build_required[:3])
        if all(m.get('ecosystem') == 'nuget' for m in build_required):
            # MS-07N: .NET projects are restored in the build sandbox (Build SCA, with Trivy selected).
            return (N_('This scope only contains .NET project files (%(names)s) and no lock file; a direct file scan '
                       'cannot resolve them, so a clean result would not mean anything. They are restored in the '
                       'build sandbox when Build SCA is on and Trivy is selected.'), {'names': names})
        return (N_('This scope only contains build-required manifests (%(names)s); a direct file scan cannot '
                   'resolve them, so a clean result would not mean anything. Build-based scanning is a separate '
                   'profile.'), {'names': names})
    if image_build:
        names = ', '.join(m['path'] for m in image_build[:3])
        return (N_('This scope only contains container build definitions (%(names)s); image scanning is a '
                   'separate profile.'), {'names': names})
    if inventories:
        names = ', '.join(m['path'] for m in inventories[:3])
        return (N_('This scope only contains SBOM files (%(names)s); an SBOM is a component inventory, not a '
                   'vulnerability scan.'), {'names': names})
    return None


#: Build-required ecosystems the build sandbox resolves: Maven and Gradle (manual scan 07-2), NuGet (MS-07N, `dotnet
#: restore` writes each project's lock file). `go.work` stays build-required and refused.
SANDBOX_ECOSYSTEMS = ('maven', 'gradle', 'nuget')
#: MS-07N section 6: which scanner reads what the sandbox resolved for an ecosystem. Dependency-Check scans the resolved
#: jars; Trivy reads the `packages.lock.json` files `dotnet restore` wrote. A code constant (K5 a: no setting of its own).
SANDBOX_CONSUMERS = {'maven': ('Dependency-Check',), 'gradle': ('Dependency-Check',), 'nuget': ('Trivy',)}


#: MS-SCOPE-01: the manual-scan scanners that read dependency manifests from the repository (lock files, project
#: files, SBOMs), so a scope without a usable one gives them nothing to answer with. Semgrep (SAST) and Gitleaks
#: (secrets) read source files and never a manifest; Trivy Image scans an image. Trivy runs `fs --scanners vuln`,
#: OSV-Scanner and Syft read the lock files of the checkout, Dependency-Check reads the resolved libraries. A code
#: constant, not a setting. MS-GRYPE-01: Grype reads the manifests OSV-Scanner reads (`grype dir:`), so it has the same
#: profile.
MANIFEST_SCANNERS = ('Trivy', 'OSV-Scanner', 'Dependency-Check', 'Syft', 'Grype')


def sandbox_resolvable(snapshot, scanners=None):
    """The build-required manifests of the scope the build sandbox can resolve; with `scanners`, only those a selected
    scanner reads the result of (SANDBOX_CONSUMERS)."""
    found = [m for m in (snapshot.get('build_required') or []) if m.get('ecosystem') in SANDBOX_ECOSYSTEMS]
    if scanners is None:
        return found
    selected = set(scanners or ())
    return [m for m in found if selected & set(SANDBOX_CONSUMERS.get(m.get('ecosystem'), ()))]


def nuget_sandbox_runs(scope_snapshot, scanners, build_sca_enabled):
    """MS-07N: whether the job restores .NET projects in the build sandbox for Trivy: Build SCA is on, Trivy is
    selected and the scope holds a .NET project or solution. Decided once, at enqueue; the job's snapshot then carries
    `build_nuget_registries` and its Trivy task the `build_resolution` report kind."""
    if not build_sca_enabled or 'Trivy' not in list(scanners or ()):
        return False
    return any(isinstance(m, dict) and m.get('ecosystem') == 'nuget'
               for m in ((scope_snapshot or {}).get('build_required') or []))


def _manifest_only_kind(snapshot):
    """What the scope's only manifests are, as (kind, names) for `_mixed_refusal`; None when it has none of them."""
    for key in ('build_required', 'image_build', 'inventories'):
        found = snapshot.get(key) or []
        if not found:
            continue
        names = ', '.join(m['path'] for m in found[:3])
        if key == 'build_required':
            return ('nuget' if all(m.get('ecosystem') == 'nuget' for m in found) else 'build_required'), names
        return ('image_build' if key == 'image_build' else 'sbom'), names
    return None


def _mixed_refusal(kind, names, readers, others):
    """The refusal when a scanner that reads manifests is selected next to ones that do not: it says which scanner
    cannot give a meaningful result and that the others can run without it. (msgid, params), untranslated (I18N-09)."""
    params = {'names': names, 'scanners': ', '.join(readers), 'others': ', '.join(others)}
    if kind == 'image_build':
        return (N_('This scope only contains container build definitions (%(names)s); %(scanners)s has no manifest '
                   'to read here, and image scanning is a separate profile. Deselect %(scanners)s to queue '
                   '%(others)s, which do not read dependency manifests.'), params)
    if kind == 'nuget':
        return (N_('This scope only contains .NET project files (%(names)s) and no lock file; a direct file scan by '
                   '%(scanners)s cannot resolve them, so its result would not mean anything. Deselect %(scanners)s '
                   'to queue %(others)s, which do not read dependency manifests.'), params)
    if kind == 'sbom':
        return (N_('This scope only contains SBOM files (%(names)s); an SBOM is a component inventory, so '
                   '%(scanners)s would not scan it for vulnerabilities. Deselect %(scanners)s to queue %(others)s, '
                   'which do not read dependency manifests.'), params)
    return (N_('This scope only contains build-required manifests (%(names)s); a direct file scan by %(scanners)s '
              'cannot resolve them, so its result would not mean anything. Deselect %(scanners)s to queue '
              '%(others)s, which do not read dependency manifests.'), params)


def assert_dispatchable_scope(snapshot, scanners=None, build_sca_enabled=False):
    """Refuse a scope that could only ever produce a meaningless clean report.

    Board rule: an unsupported or incomplete scope must never be presented as a
    clean scan. A scope with no manifests at all is *not* refused -- a file scan
    of a directory without lockfiles is still a legitimate (if narrow) run --
    but a scope whose only manifests need a build is.

    Manual scan 07-2: with Dependency-Check selected and build-required SCA on,
    a Maven or Gradle manifest makes the scope dispatchable: the build sandbox
    resolves it. MS-07N: likewise a .NET project with Trivy selected
    (SANDBOX_CONSUMERS). A scope whose build-required manifests no selected
    scanner reads from the sandbox (`go.work`, .NET without Trivy, Maven without
    Dependency-Check) is still refused.

    MS-SCOPE-01: the rule is about scanners that read manifests (MANIFEST_SCANNERS). A selection of
    Semgrep and/or Gitleaks only is never refused for manifest content; a mixed selection is refused with a sentence
    that names the manifest scanners and says the others can run without them. A listing that was cut off
    (`truncated`) saw only part of the scope and never refuses: the scope may well hold the manifest.
    `scanners=None` (not said) keeps the old rule for every scanner.
    """
    warning = _scope_warning_message(snapshot)
    supported = snapshot.get('supported') or []
    if build_sca_enabled and sandbox_resolvable(snapshot, list(scanners or ())):
        return True
    if snapshot.get('truncated'):
        return True
    if warning and not supported and (snapshot.get('build_required')
                                      or snapshot.get('image_build')
                                      or snapshot.get('inventories')):
        if scanners is not None:
            selected = list(scanners)
            readers = [name for name in selected if name in MANIFEST_SCANNERS]
            others = [name for name in selected if name not in MANIFEST_SCANNERS]
            if not readers:
                return True
            if others:
                kind, names = _manifest_only_kind(snapshot)
                warning = _mixed_refusal(kind, names, readers, others)
        raise ms.ScopeError(warning[0], **warning[1])
    return True


def nuget_feed_check(client, project_path, sha, paths, settings):
    """MS-07N section 6, the run form's feed check: the hosts the repository's root NuGet.Config (`nuget.config` in any
    case, at the repository root, as the tree at `sha` lists it) restores from, each with the profile that covers it
    (`ms.nuget_feed_preflight`). None when there is no such file, the client cannot read files, the file cannot be read
    or is over NUGET_CONFIG_MAX_BYTES: the form then shows no chip, and the sandbox decides (section 3.3). Reads one file
    through the SCM client; nothing is requested from any feed."""
    name = next((path for path in paths or () if isinstance(path, str) and '/' not in path
                 and path.lower() == 'nuget.config'), None)
    reader = getattr(client, 'get_file_content', None)
    if not name or reader is None:
        return None
    text = reader(project_path, name, sha)
    if text is None:
        return None
    feeds = ms.nuget_feed_snapshot(settings)
    return ms.nuget_feed_preflight(text, feeds['build_nuget_registries'], public=feeds['build_nuget_public'])


#: The providers whose refs and trees a scan reads through `ProviderScmClient` (every SCM provider but GitLab).
PROVIDER_CLIENT_PROVIDERS = ('github', 'azure_devops', 'bitbucket')


class ProviderScmClient:
    """The `GitLabService`-shaped client (`resolve_ref` / `list_repository_tree`) over a connection's `ScmProvider`,
    for a host that is not GitLab (INTG-04 part C: GitHub; INTG-07 part C: Azure DevOps; INTG-08 part C: Bitbucket).
    The provider is made per call, so a connection saved meanwhile is read again; it sends nothing until a method is
    called."""

    def __init__(self, connection, settings_service=None):
        self.connection = connection
        self.provider_name = connection.provider
        self._settings_service = settings_service

    def _provider(self):
        from services.integrations import connections
        return connections.scm_provider(self.connection, settings=self._settings_service, client=False)

    def resolve_ref(self, project_path, ref):
        return self._provider().resolve_ref(project_path, ref)

    def list_repository_tree(self, project_path, ref, recursive=True, max_pages=None, scope_paths=None):
        # GitHub and Azure DevOps list the whole tree in one request or one walk; the scope is filtered by
        # `detect_manifests`. GitLab and Bitbucket Cloud list a scope directory on its own (MS-SCOPE-01); a provider
        # says so with `lists_scope_directories`.
        provider = self._provider()
        if scope_paths and getattr(provider, 'lists_scope_directories', False):
            return provider.list_tree(project_path, ref, scope_paths=scope_paths)
        return provider.list_tree(project_path, ref)

    def get_file_content(self, project_path, file_path, ref='HEAD'):
        """A file's text at `ref`, or None (MS-07N: the run form's NuGet feed check reads the root NuGet.Config)."""
        return self._provider().get_file(project_path, file_path, ref)


#: MS-PUBLIC-01 S5, S6 and the no-answer sentence below: the `raise` sites carry the same text as an `N_` literal (the
#: test_i18n_09 guard wants one at every raise); keep the copies identical to these.
#: MS-PUBLIC-01 S5: the host did not show the repository, the branch or the tag to a reader without a token (404, 401,
#: 403, a redirect, or an answer that names no commit). The host's own answer goes to the log only.
PUBLIC_REPOSITORY_NOT_SHOWN = N_('%(host)s did not show this repository, branch or tag to a reader without a token. '
                                 'Check the address and the branch or tag; if the repository is private, add a '
                                 'connection for %(host)s in Integrations › Connections.')
#: MS-PUBLIC-01 S6: the host's limit on requests without a token was reached (429, or 403 with no requests left).
PUBLIC_RATE_LIMITED = N_('%(host)s is limiting requests without a token right now. Try again later, or add a '
                         'connection for %(host)s.')
#: MS-PUBLIC-01: no answer at all (a timeout, a refused connection, TLS) or an address the checks refused.
PUBLIC_NO_ANSWER = N_('%(host)s did not answer a request without a token. Try again later, or add a connection for '
                      '%(host)s.')


class _RecordingHttp:
    """The anonymous `IntegrationHttp` as the providers use it, noting what each answer was: a rate limit, another
    refusal (any status from 300 up: no redirect is followed), or no answer at all. Every request still goes through
    the guarded client itself; nothing here sends one."""

    def __init__(self, http):
        self._http = http
        self.rate_limited = False
        self.refused = False
        self.no_answer = False

    @property
    def key(self):
        return self._http.key

    @property
    def rate_limit(self):
        return self._http.rate_limit

    def request(self, method, path, **kwargs):
        from services.integrations.http import IntegrationRequestError
        try:
            response = self._http.request(method, path, **kwargs)
        except IntegrationRequestError:
            self.no_answer = True
            raise
        status = getattr(response, 'status_code', 0) or 0
        if status >= 300:
            if _is_rate_limit(response):
                self.rate_limited = True
            elif not _unknown_scope_directory(status, kwargs):
                self.refused = True
        return response

    def get(self, path, **kwargs):
        return self.request('GET', path, **kwargs)

    def close(self):
        self._http.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    @property
    def failed(self):
        return self.rate_limited or self.refused or self.no_answer


def _unknown_scope_directory(status, kwargs):
    """The one answer from 300 up that is no refusal: GitLab's 404 to the first page of a tree listing of one
    directory (`path=<scope directory>`), which `GitLabScmProvider.list_tree` reads as "holds nothing at this
    commit". No other request of the public readers carries a `path` parameter."""
    params = kwargs.get('params') or {}
    return status == 404 and bool(params.get('path')) and params.get('page') == 1


def _is_rate_limit(response):
    """A rate limit answer of github.com or gitlab.com without a token: 429, or 403 with no requests left (GitHub's
    primary limit) or a `Retry-After` (its secondary limit)."""
    from services.integrations.http import header_value
    status = getattr(response, 'status_code', 0)
    if status == 429:
        return True
    if status != 403:
        return False
    headers = getattr(response, 'headers', None)
    remaining = header_value(headers, 'X-RateLimit-Remaining')
    if remaining is None:
        remaining = header_value(headers, 'RateLimit-Remaining')
    return str(remaining).strip() == '0' or header_value(headers, 'Retry-After') is not None


class PublicScmClient:
    """MS-PUBLIC-01: the `GitLabService`-shaped client (`resolve_ref` / `list_repository_tree`) of a public repository on
    a `connections.PUBLIC_SCAN_HOSTS` host, read without any credential.

    The reads are the providers' own (`GitHubScmProvider`, `GitLabScmProvider`) over the anonymous connection's
    `IntegrationHttp` (`connections.public_scan_http`: https, the host's constant API address, no redirect followed,
    bounded answers, no retry, no credential), after `connections.public_scan_address_check` on the API host. Unlike
    the other clients a refusal is never None: it raises `ScmLookupError` with one fixed sentence (`PUBLIC_*`), so
    nothing of the host's answer reaches a person. There is no `get_file_content`: the run form's NuGet hint asks
    nothing of a public repository (a tokenless scan gets no build sandbox)."""

    def __init__(self, host):
        from services.integrations import connections
        self.host = str(host or '')
        self.connection = connections.public_scan_connection(self.host)
        if self.connection is None:
            raise ScmLookupError(
                N_('%(host)s did not show this repository, branch or tag to a reader without a token. '
                   'Check the address and the branch or tag; if the repository is private, add a '
                   'connection for %(host)s in Integrations › Connections.'), host=self.host)
        self.provider_name = self.connection.provider

    def _provider(self, http):
        if self.provider_name == 'github':
            from services.integrations.scm.github import GitHubScmProvider
            return GitHubScmProvider(self.connection, http, secret=None)
        from services.integrations.scm.gitlab import GitLabScmProvider
        return GitLabScmProvider(self.connection, http)

    def _refusal(self, recorder=None):
        if recorder is not None and recorder.rate_limited:
            return ScmLookupError(PUBLIC_RATE_LIMITED, host=self.host)
        if recorder is not None and recorder.no_answer and not recorder.refused:
            return ScmLookupError(PUBLIC_NO_ANSWER, host=self.host)
        return ScmLookupError(PUBLIC_REPOSITORY_NOT_SHOWN, host=self.host)

    def _read(self, call):
        """`call(provider)` over a fresh anonymous client; `(answer, recorder)`. A refused address or a host in its
        rate limit cool-down raises before any request."""
        from services.integrations import connections
        check = connections.public_scan_address_check(self.connection)
        if not check.ok:
            logger.warning('Manual scan: the public scan host %s was not asked: its address check said %s.',
                           self.connection.host, check.reason)
            raise ScmLookupError(
                N_('%(host)s did not answer a request without a token. Try again later, or add a connection for '
                   '%(host)s.'), host=self.host)
        if self.provider_name == 'github':
            from services.integrations.scm.github import Pacer
            if Pacer(self.connection.key).cooldown_left():
                raise ScmLookupError(
                    N_('%(host)s is limiting requests without a token right now. Try again later, or add a '
                       'connection for %(host)s.'), host=self.host)
        try:
            http = connections.public_scan_http(self.connection)
        except ValueError:
            logger.warning('Manual scan: no client could be made for the public scan host %s.', self.connection.host)
            raise ScmLookupError(
                N_('%(host)s did not answer a request without a token. Try again later, or add a connection for '
                   '%(host)s.'), host=self.host) from None
        recorder = _RecordingHttp(http)
        with recorder:
            answer = call(self._provider(recorder))
        return answer, recorder

    def get_repository(self, project_path):
        """ONBOARD-01-F1: the repository as `RepositoryInfo`; `ScmLookupError` (the same fixed sentences) instead of None.
        A private repository and one that does not exist give the same sentence. The address is this connection's
        constant web address plus the path the host answered, never an address from the answer."""
        from dataclasses import replace
        from services.integrations.http import IntegrationRequestError
        from services.integrations.scm.github import GitHubCallError

        def call(provider):
            try:
                return provider.get_repository(project_path)
            except (GitHubCallError, IntegrationRequestError, RuntimeError, ValueError) as exc:
                # The recorder knows what the answer was; the providers word a refusal without the host's text.
                logger.warning('The public repository %s on %s could not be read: %s', project_path, self.host, exc)
                return None
        repo, recorder = self._read(call)
        if repo is None:
            raise self._refusal(recorder)
        return replace(repo, web_url=f'{self.connection.web_url}/{repo.full_path}')

    def resolve_ref(self, project_path, ref):
        """The commit SHA `ref` points at; `ScmLookupError` (S5, S6 or no answer) instead of None."""
        sha, recorder = self._read(lambda provider: provider.resolve_ref(project_path, ref))
        if not sha:
            raise self._refusal(recorder)
        return sha

    def list_repository_tree(self, project_path, ref, recursive=True, max_pages=None, scope_paths=None):
        """`(paths, truncated)`; `ScmLookupError` when a request of the listing was refused or got no answer (a
        listing the host cut for its size is `truncated`, as for every other client). GitLab lists a scope directory on
        its own; a scope directory GitLab does not know is empty, not a refusal."""
        def call(provider):
            if self.provider_name == 'gitlab':
                extra = {} if max_pages is None else {'max_pages': max_pages}
                return provider.list_tree(project_path, ref, recursive=recursive, scope_paths=scope_paths, **extra)
            return provider.list_tree(project_path, ref)
        (paths, truncated), recorder = self._read(call)
        # Review finding 8: a listing a request of which was refused is a refusal on both hosts, whatever was read
        # before it (GitLab's page 2 answering 403, 404 or 500 after a full page 1). A scope directory GitLab does not
        # know is not counted as one (`_unknown_scope_directory`), so the page cap and the time budget stay `truncated`.
        if truncated and recorder.failed:
            raise self._refusal(recorder)
        return paths, truncated


def client_for_target(target, explicit=None):
    """The client a scan of `target` resolves its ref and reads its tree with: `PublicScmClient` for a public
    repository read without a token (MS-PUBLIC-01; a caller's own client is never used for it, so no credential of
    any connection goes along), else `_gitlab_client`, as before."""
    if (target or {}).get(ms.TARGET_ANONYMOUS_KEY):
        return PublicScmClient(target.get('host'))
    return _gitlab_client(explicit, host=(target or {}).get('host'))


def _gitlab_client(explicit=None, host=None):
    """The GitLab client a manual scan resolves its ref and reads its tree with (INTG-03 part C2).

    `explicit` wins (a caller's, a test's). Otherwise the connection of the target's `host`
    (`connections.by_host`): the application's GitLab bridge when it serves that connection (the legacy
    `GITLAB_URL` GitLab, or the saved connection that took its host), else a `GitLabService` of that connection;
    its reads go through `GitLabScmProvider` over the connection's `IntegrationHttp`. A GitHub, Azure DevOps or
    Bitbucket connection's host gets a `ProviderScmClient` over its provider (INTG-04 / INTG-07 / INTG-08 part C). The host check itself
    is `resolve_scm_target`'s (the connections, since part D). A host whose saved connection is disabled or has no
    SCM, a host whose provider has no refs and trees here yet, and a GitLab that is not configured at all, are refused
    here with a sentence that says so (`ScmLookupError`), before anything is sent: a GitHub or Azure DevOps path must
    never go to the GitLab bridge.
    """
    if explicit is not None:
        return explicit
    from flask import current_app, has_app_context
    from services.gitlab_service import GitLabService, service_for
    from services.integrations import connections
    from services.settings_service import SettingsService
    bridge = current_app.config.get('GITLAB_SERVICE') if has_app_context() else None
    settings_service = getattr(bridge, 'settings_service', None) or SettingsService()
    connection = connections.by_host(host) if host else None
    if connection is not None and connection.provider == 'gitlab':
        if not connections.usable(connection, 'scm'):
            raise ScmLookupError(
                N_('The GitLab connection for %(host)s is disabled or does not read repositories (Integrations › '
                   'Connections).'), host=host)
        return service_for(connection, bridge=bridge, settings_service=settings_service)
    if connection is not None:
        from services.integrations import providers
        if connection.provider in PROVIDER_CLIENT_PROVIDERS:
            # INTG-04 / INTG-07 / INTG-08 part C: GitHub's, Azure DevOps' and Bitbucket's refs and trees come from the
            # connection's own provider.
            if not connections.usable(connection, 'scm'):
                raise ScmLookupError(
                    N_('The connection for %(host)s is disabled or does not read repositories (Integrations › '
                       'Connections).'), host=host)
            return ProviderScmClient(connection, settings_service)
        raise ScmLookupError(N_('Scans cannot read refs from %(provider)s repositories yet.'),
                             provider=providers.label_of(connection.provider))
    client = bridge if bridge is not None else GitLabService(settings_service=settings_service)
    if isinstance(client, GitLabService) and not client.is_configured('scm'):
        raise ScmLookupError(N_('GitLab is not configured: set its address in Integrations › Connections.'))
    return client


def build_config_snapshot(settings, scanners, *, environment=None, target=None,
                          semgrep_rulesets=None, scope_snapshot=None):
    """Everything the runner is allowed to be configured by.

    Server-side and frozen at enqueue: the runner never derives its target, its
    stream identity or its import options from anything it can edit. That is
    what makes "the same report cannot be re-imported under different options"
    true rather than aspirational.
    """
    selected_semgrep_rulesets = tuple(
        semgrep_rulesets if semgrep_rulesets is not None else settings.semgrep_rulesets)
    snapshot = {
        'contract_version': ms.RUNNER_CONTRACT_VERSION,
        'service': settings.service_tag,
        'scanners': list(scanners),
        'close_old_findings': False,
        'verified': False,
        'job_timeout_minutes': settings.job_timeout_minutes,
        'max_attempts': settings.max_attempts,
        'namespace': settings.namespace,
        'scm_project_path': (target or {}).get('project_path'),
        'scm_host': (target or {}).get('host'),
        'environment_name': getattr(environment, 'name', None),
        # Keep the singular string for old runners while exposing the list for
        # status/debug consumers. Both values are frozen at enqueue time.
        'semgrep_ruleset': ','.join(selected_semgrep_rulesets),
        'semgrep_rulesets': list(selected_semgrep_rulesets),
        'semgrep_exclude': getattr(settings, 'semgrep_exclude', ''),
        'semgrep_exclude_rules': getattr(settings, 'semgrep_exclude_rules', ''),
        # AIR-04: frozen with the rulesets, so a job keeps the rules source it was queued with.
        'semgrep_rules_volume': str(getattr(settings, 'semgrep_rules_volume', '') or ''),
        # AIR-06: offline Trivy/OSV = this claim, frozen like the rest (the two old switches had no database behind).
        'scanner_db_volume': str(getattr(settings, 'scanner_db_volume', '') or ''),
        'trivy_db_repository': getattr(settings, 'trivy_db_repository', ''),
        # INT-09 part 6: whether the intel feed was on when the scan was queued, and the Secret holding Trivy's login
        # for the feed's front. INT-08 part 4: the Secret is frozen only while the feed is on and Trivy's mirror is the
        # feed's registry front (`trivy_feed_secret`): the login must reach no other registry. Absent keys read as off
        # and empty, so an older job's Job is what it was.
        'feed_mode': bool(getattr(settings, 'feed_mode', False)),
        'feed_credential_secret': str(getattr(settings, 'trivy_feed_secret', '') or ''),
        'images': {
            scanner: {
                'image': settings.image_for(scanner),
                'digest': settings.image_digest_for(scanner),
                'report_kinds': list(settings.report_kinds_for(scanner)),
            }
            for scanner in scanners
        },
    }
    if 'Dependency-Check' in scanners:
        # Manual scan 07-2: the build sandbox's image and registry profile, frozen with the scan (only with
        # Dependency-Check, so every other job's snapshot is what it was). The profile is its address, authentication
        # type and the NAME of the setting holding its credential; the credential itself is read at dispatch and
        # written only into the attempt's Secret. None: no profile of the installation's own (S3 = 1 with the feed off:
        # public Maven Central; with the feed on the scan is refused, K7).
        registry = getattr(settings, 'build_registry', None)
        snapshot['build_image'] = str(getattr(settings, 'build_image', '') or '')
        snapshot['build_registry'] = ({field: registry.get(field) for field in ms.BUILD_REGISTRY_FIELDS}
                                      if registry else None)
    if nuget_sandbox_runs(scope_snapshot, scanners, getattr(settings, 'build_sca_enabled', False)):
        # MS-07N: the job restores its .NET projects in the build sandbox for Trivy. The image and the NuGet feeds
        # (address, authentication type, user name and the NAME of the setting holding the credential; never the
        # credential) are frozen with the scan, and Trivy's report kinds gain the sandbox's account. Only then: every
        # other job's snapshot is what it was, key for key.
        snapshot['build_image'] = str(getattr(settings, 'build_image', '') or '')
        snapshot.update(ms.nuget_feed_snapshot(settings))
        if 'Trivy' in snapshot['images']:
            snapshot['images']['Trivy']['report_kinds'] = list(ms.job_report_kinds('Trivy', snapshot, settings))
    # Review F1/F2: two keys are written only when they hold a value, so a snapshot built with the feed off has exactly
    # the keys it had on the 0.8.7 train. An absent `build_registry_profile` in a snapshot that has `feed_mode` reads as
    # empty (`assert_scanner_data_allowed`), so a job queued with the feed off is still refused if the feed is on by
    # dispatch.
    # K10 a: Trivy's --timeout, frozen with the database source it is for; absent keeps Trivy's default.
    trivy_timeout = str(getattr(settings, 'trivy_timeout', '') or '')
    if trivy_timeout:
        snapshot['trivy_timeout'] = trivy_timeout
    # INT-09 K7: the installation's own Maven registry profile a build resolves through, frozen only while the feed is
    # on and Dependency-Check is queued.
    if getattr(settings, 'feed_mode', False) and 'Dependency-Check' in scanners:
        profile = str(getattr(settings, 'build_registry_profile', '') or '')
        if profile:
            snapshot['build_registry_profile'] = profile
    return snapshot


def prepare_and_enqueue(session, environment, *, ref, scope_paths=None, scanners=None,
                        requested_by=None, gitlab_service=None, settings=None,
                        now=None, require_dispatchable_scope=True, gitlab_host=None,
                        image_ref=None, semgrep_rulesets=None, audit_action=None,
                        audit_actor=None, audit_detail=None, definition=None, image_registry_id=None, dast=None):
    """Validate, resolve and queue one manual scan.

    The order is deliberate: the branch is resolved to a SHA *first*, then the
    manifests are detected at that SHA, and only then is the job row written.
    Everything the job will do is therefore pinned before it exists -- a branch
    that moves a second later cannot change the job's scope, and a settings
    change cannot change its import options.

    SCANCFG-01 phase 2: `definition` (a `ScanDefinition` or its id) runs a saved scan definition. It is the one source
    of the scanner, the scope and the Semgrep rulesets (K7: passing `scanners`, `scope_paths` or `semgrep_rulesets`
    with it is refused); `image_ref` is still the run's own for a Trivy Image definition. The definition's current
    version is frozen into `config_snapshot` (`scan_definition_service.apply_definition`, which checks its extra
    arguments again) and the job records `definition_id` / `definition_version`. Without a definition nothing here
    changes.

    MS-07C-SEL: `image_registry_id` is the run's registry login choice for Trivy Image (a profile id, the string
    `none` for "No login", or None when it was not sent; `ms.parse_image_registry_choice`). A Trivy Image definition
    that keeps a `registry_login` is the source of it: a different choice beside it is refused. The snapshot then
    names the profile (`ms.image_registry_snapshot`), and so does the enqueue audit row (id, name, host).

    DAST-20-B: a ZAP definition goes to `dast_scan_service.prepare_and_enqueue_dast` (no repository, no ref) when the
    caller passes `dast` (`{'override_url', 'update_definition', 'user'}`: Run scan's DAST page, which checked who may
    start it); without `dast` it is refused. The API trigger (DAST-20-C: `dast_scan_service.token_can_start`) and a schedule
    pass it too. A ZAP scanner without a definition is refused.
    """
    settings = settings or ms.get_settings()
    now = now or ms._now()

    if not settings.enabled:
        # The same refusal `enqueue_manual_scan` makes, before the host check and the ref request: with scans off
        # the answer is "off", not a missing connection, and nothing is asked of the SCM (INTG-03 D).
        raise ms.ManualScanDisabled(
            N_('Manual scanning is disabled for this instance (MANUAL_SCAN_ENABLED).'))

    try:
        registry_choice = ms.parse_image_registry_choice(image_registry_id)
    except ValueError:
        raise ms.ManualScanConflict(ms.IMAGE_REGISTRY_CHOICE_INVALID) from None
    definition_login = None

    if definition is not None:
        from services import scan_definition_service as sds
        if scanners or scope_paths or semgrep_rulesets is not None:
            raise ms.ManualScanConflict(
                N_('A scan from a saved definition takes its scanner, scope and rulesets from the definition; do not '
                   'send them as well.'))
        definition = sds.resolve_for_run(session, definition, environment)
        # DAST-20-B: a ZAP definition runs only where the deployment has the ZAP image and ZAP is enabled.
        sds.assert_runs_now(definition, settings)
        if definition.scanner in sds.DEFINITION_ONLY_SCANNERS:
            # A DAST definition is a web address, not a repository: its own path, without SCM. The caller passes `dast`
            # once it decided who may start it: Run scan's DAST page and the API trigger (`dast_scan_service.can_start`,
            # `token_can_start`), a schedule (maintainer or owner saved it; `require_manage`). Nobody else starts one.
            if dast is None:
                raise ms.ManualScanConflict(
                    N_('A DAST scan definition is started from the Run scan page in this release.'))
            from services import dast_scan_service
            return dast_scan_service.prepare_and_enqueue_dast(
                session, environment, definition, override_url=dast.get('override_url'),
                update_definition=bool(dast.get('update_definition')), user=dast.get('user'), settings=settings,
                requested_by=requested_by, audit_action=audit_action, audit_actor=audit_actor, audit_detail=audit_detail,
                now=now)
        scanners = [definition.scanner]
        scope_paths = list(definition.scope_paths or [])
        if definition.scanner == 'Semgrep':
            semgrep_rulesets = (definition.options or {}).get('rulesets') or None
        if definition.scanner == 'Trivy Image' and (definition.options or {}).get('registry_login') is not None:
            # MS-07C-SEL K3: the definition keeps its registry login; a run may repeat it, never swap it.
            try:
                definition_login = ms.parse_image_registry_choice((definition.options or {}).get('registry_login'))
            except ValueError:
                raise ms.ManualScanConflict(ms.IMAGE_REGISTRY_CHOICE_INVALID) from None
            if registry_choice is not None and registry_choice != definition_login:
                raise ms.ManualScanConflict(ms.IMAGE_REGISTRY_DEFINITION_KEEPS_LOGIN, name=definition.name)
            registry_choice = definition_login
        detail = f'definition={definition.name} v{definition.version}'
        if sds.is_template(definition):
            # SCANCFG-02: a Product's template says so; a Project's own row reads as it always did.
            detail = f'{detail} source={sds.SOURCE_PRODUCT}'
        audit_detail = f'{audit_detail}; {detail}' if audit_detail else (
            f'Manual scan queued for environment {environment.id} from {detail}')

    # MS-PUBLIC-01: one of the three callers that let a public repository through without a connection.
    target = ms.resolve_scm_target(environment, settings=settings,
                                   gitlab_host=gitlab_host, allow_public=True)
    anonymous = bool(target.get(ms.TARGET_ANONYMOUS_KEY))
    ref = ms.validate_ref(ref)
    scope = ms.normalize_scope_paths(scope_paths)

    from services.k8s_scan_job_service import DAST_SCANNERS
    # DAST-20-B: an enabled DAST scanner is never part of a repository scan (it runs from a saved definition only).
    scanner_list = list(scanners or [name for name in settings.scanners if name not in DAST_SCANNERS])
    if any(name in DAST_SCANNERS for name in scanner_list):
        raise ms.ManualScanConflict(N_('ZAP scans a web address from a saved DAST scan definition, not a repository.'))
    source_scanners = [name for name in scanner_list if name != 'Trivy Image']
    if anonymous and 'Dependency-Check' in scanner_list:
        # MS-PUBLIC-01 (plan 3.5): no build sandbox for a repository read without a token; refused before the host is
        # asked anything.
        raise ms.ManualScanConflict(
            N_('A scan without a token does not build the repository: choose a scanner that reads files, '
               'or add a connection for %(host)s.'), host=target['host'])

    selected_semgrep_rulesets = None
    if 'Semgrep' in scanner_list:
        selected_semgrep_rulesets = ms.normalize_semgrep_rulesets(
            semgrep_rulesets, settings)
    elif semgrep_rulesets is not None:
        raise ms.ManualScanConflict(
            N_('Semgrep rulesets may only be supplied when the Semgrep scanner is selected.'))

    if 'Syft' in scanner_list and scope and len(scope) > 1:
        raise ms.ManualScanConflict(
            N_('Syft SBOM generator currently supports at most one directory scope per task, received %(scope)r.'), scope=scope
        )

    if 'Gitleaks' in scanner_list and scope and len(scope) > 1:
        raise ms.ManualScanConflict(
            N_('Gitleaks currently supports at most one directory scope per task, received %(scope)r.'), scope=scope
        )

    if 'Grype' in scanner_list and scope and len(scope) > 1:
        raise ms.ManualScanConflict(
            N_('Grype currently supports at most one directory scope per task, received %(scope)r.'), scope=scope
        )

    if 'Trivy Image' in scanner_list:
        image_ref = (image_ref or '').strip()
        if not image_ref:
            raise ms.ManualScanConflict(
                N_('Container image scanning requires an image digest target.')
            )
        if not ms._SHA256_IMAGE_REF_RE.match(image_ref):
            raise ms.ManualScanConflict(
                N_('Container image scanning requires an immutable digest reference (<image>@sha256:...), got %(image_ref)r. Mutable tags are not permitted.'), image_ref=image_ref
            )

    client = client_for_target(target, gitlab_service)
    sha = client.resolve_ref(target['project_path'], ref)
    if not sha:
        if getattr(client, 'provider_name', None) == 'github':
            raise ScmLookupError(
                N_('Could not resolve %(ref)r in %(project_path)s; check that the branch or tag exists and that the '
                   'GitHub connection can read the repository.'), ref=ref, project_path=target["project_path"])
        if getattr(client, 'provider_name', None) == 'azure_devops':
            raise ScmLookupError(
                N_('Could not resolve %(ref)r in %(project_path)s; check that the branch or tag exists and that the '
                   'Azure DevOps connection can read the repository.'), ref=ref, project_path=target["project_path"])
        if getattr(client, 'provider_name', None) == 'bitbucket':
            raise ScmLookupError(
                N_('Could not resolve %(ref)r in %(project_path)s; check that the branch or tag exists and that the '
                   'Bitbucket connection can read the repository.'), ref=ref, project_path=target["project_path"])
        raise ScmLookupError(
            N_('Could not resolve %(ref)r in %(project_path)s; check that the branch or tag exists and that the GitLab token can read the project.'), ref=ref, project_path=target["project_path"])
    sha = ms.validate_commit_sha(sha)

    if source_scanners:
        paths, truncated = client.list_repository_tree(target['project_path'], sha, scope_paths=scope)
        snapshot = detect_manifests(paths, scope, truncated=truncated)
    else:
        snapshot = {
            'manifests': [], 'supported': [], 'build_required': [],
            'image_build': [], 'inventories': [], 'truncated': False,
            'image_target': image_ref,
        }
    snapshot.update({
        'commit_sha': sha,
        'ref': ref,
        'scm_project_path': target['project_path'],
    })
    if require_dispatchable_scope and source_scanners:
        assert_dispatchable_scope(snapshot, scanner_list, build_sca_enabled=settings.build_sca_enabled)
    if anonymous and source_scanners and nuget_sandbox_runs(snapshot, scanner_list, settings.build_sca_enabled):
        # MS-PUBLIC-01: likewise the .NET restore in the build sandbox (MS-07N).
        raise ms.ManualScanConflict(
            N_('A scan without a token does not build the repository: choose a scanner that reads files, '
               'or add a connection for %(host)s.'), host=target['host'])

    config_snapshot = build_config_snapshot(
        settings, scanner_list, environment=environment, target=target,
        semgrep_rulesets=selected_semgrep_rulesets,
        scope_snapshot=snapshot if source_scanners else None)
    if image_ref:
        config_snapshot['image_target'] = image_ref
    if anonymous:
        # MS-PUBLIC-01: frozen with the job; the dispatch gives it no credential of any kind (`prepare_dispatch`).
        config_snapshot[ms.CLONE_ANONYMOUS_KEY] = True
    if definition is not None:
        # The definition's options under the keys the argv builders read, its identity and version, and its extra
        # arguments (validated here and again by the argv builder at dispatch).
        config_snapshot = sds.apply_definition(config_snapshot, definition)
    if image_ref and 'Trivy Image' in scanner_list:
        # MS-07C: the image's registry host decides whether the scan brings a registry login. A matching `oci` profile is
        # frozen by name, id and host only (never the credential, the user name or the setting that holds it); with none,
        # the snapshot has no key and the Job is what it was. A profile the scan may not use refuses it here.
        # MS-07C-SEL: the login is the run's choice among the profiles of the image's host this Project may use.
        config_snapshot.update(ms.image_registry_snapshot(
            image_ref, scanner_list, project_id=ms.environment_project_id(environment), choice=registry_choice,
            definition_name=definition.name if definition_login is not None else None))
        if 'build_nuget_registries' in config_snapshot and config_snapshot.get('image_registry_profile'):
            # MS-07N: restoring .NET projects runs repository code too; the registry's network label is per pod.
            raise ms.ManualScanConflict(ms.IMAGE_REGISTRY_WITH_BUILD_SANDBOX,
                                        host=config_snapshot.get('image_registry_host') or '')
        if config_snapshot.get('image_registry_profile'):
            # The audit row names the profile (id, name, host), never its user name or credential.
            login = (f"image_registry={config_snapshot['image_registry_profile']} "
                     f"id={config_snapshot['image_registry_id']} host={config_snapshot['image_registry_host']}")
            audit_detail = (f'{audit_detail}; {login}' if audit_detail
                            else f'Manual scan queued for environment {environment.id} at {sha[:12]}; {login}')

    if anonymous:
        # MS-PUBLIC-01: the enqueue audit row says the clone is tokenless.
        audit_detail = (f'{audit_detail}; clone=anonymous' if audit_detail
                        else f'Manual scan queued for environment {environment.id} at {sha[:12]}; clone=anonymous')

    job = ms.enqueue_manual_scan(
        session,
        environment=environment,
        scm=target,
        ref=ref,
        commit_sha=sha,
        scope_paths=scope,
        scope_snapshot=snapshot,
        config_snapshot=config_snapshot,
        scanners=scanner_list,
        requested_by=requested_by,
        settings=settings,
        now=now,
        scanner_scope_paths=({'Trivy Image': [image_ref]} if image_ref else None),
        audit_action=audit_action,
        audit_actor=audit_actor,
        audit_detail=audit_detail,
        definition_id=definition.id if definition is not None else None,
        definition_version=definition.version if definition is not None else None,
    )
    logger.info('Manual scan job %s queued for environment %s at %s',
                job.id, environment.id, sha[:12])
    return job
