"""services/integrations/scm/base.py -- the `ScmProvider` interface (INTG-03 part A, §3.1).

What the application asks of a source code host: discovery, ref to SHA, the tree, a file, the dependency update merge
requests, the clone address, user name, credential (INTG-04 part C) and auth scheme (INTG-07 part C), and a
connection test. The return contracts are the ones today's `GitLabService` methods have (`None` for "no",
`(items, truncated)` for a capped walk), so part C2 can move each call site without changing what it does with the
answer; only `test_connection` returns a classified `IntegrationResult`.

`GitLabScmProvider` (part B) implements it by wrapping `GitLabService` (D4). Methods no part uses yet (`blob_url`,
`set_commit_status`, `verify_webhook`) are not declared: the part that needs one adds it (INTG-04, INTG-10, INTG-09),
so this interface carries nothing the characterization would have to pin without a caller.

The issue tracker interface is `services/issue_tracker/base.py` `BaseIssueTrackerService` (D1); it is not repeated
here.
"""
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Optional

#: The runner's checkout directory, which scanners put in front of a path. It is not part of the repository path, so
#: whoever reads a file by a finding's path takes it off first (C1-2; AI review, whatever the provider).
CHECKOUT_PREFIXES = ('/workspace/src/', 'workspace/src/', './workspace/src/')


def without_checkout_prefix(path):
    """`path` without one runner checkout prefix and without leading `/`s: a path inside the repository."""
    file_path = str(path or '').strip()
    for prefix in CHECKOUT_PREFIXES:
        if file_path.startswith(prefix):
            file_path = file_path[len(prefix):]
            break
    return file_path.lstrip('/')

#: `ScmProvider.clone_auth_scheme()` answers (INTG-07 part C): what the runner's `--auth-scheme` names.
CLONE_AUTH_BASIC = 'basic'
CLONE_AUTH_BEARER = 'bearer'
CLONE_AUTH_SCHEMES = (CLONE_AUTH_BASIC, CLONE_AUTH_BEARER)

#: The visibilities a source code host reports; `internal` (GitLab, GitHub Enterprise) is visible inside the
#: organisation only, so it counts as private for the issue side (INTG-04 D10).
VISIBILITY_PRIVATE = 'private'
VISIBILITY_INTERNAL = 'internal'
VISIBILITY_PUBLIC = 'public'
VISIBILITIES = (VISIBILITY_PRIVATE, VISIBILITY_INTERNAL, VISIBILITY_PUBLIC)


def private_of(visibility, private=None):
    """True for a private or internal repository, False for a public one, None when the host said neither. A
    `private` flag the host sent wins over the visibility text (GitHub sends both)."""
    if isinstance(private, bool):
        return private
    visibility = str(visibility or '').strip().lower()
    if visibility in (VISIBILITY_PRIVATE, VISIBILITY_INTERNAL):
        return True
    if visibility == VISIBILITY_PUBLIC:
        return False
    return None


@dataclass(frozen=True)
class RepositoryInfo:
    """One repository as discovery reads it, whatever the host (INTG-04 part B, plan §3.3).

    `id` is the host's own id as text (it survives a rename: `n_environment.scm_repository_id`); `full_path` is
    `group/sub/project` on GitLab and `owner/repo` on GitHub; `namespace` is the part before the name (`group/sub`,
    `owner`). `web_url` is the host's own address of the repository, never rebuilt from a guess. `private` is True
    for a private or internal repository, False for a public one and None when the host did not say.
    """

    id: str
    full_path: str
    namespace: str
    name: str
    web_url: Optional[str] = None
    default_branch: Optional[str] = None
    private: Optional[bool] = None
    visibility: Optional[str] = None
    archived: bool = False
    provider: str = 'gitlab'
    #: Bitbucket (INTG-08 part B): the project's key (`PAY`; a Data Center personal project is `~user`) and whether the
    #: repository is a Data Center user's own. `namespace` is the project's name there, so the key is kept apart.
    project_key: Optional[str] = None
    personal: bool = False
    #: GitLab (INTG-14 part D): the account's role in the project (50 Owner ... 10 Guest, 0 not a member), None when it
    #: was not read: the project list carries no permissions, the single project read does. Other providers: None.
    access_level: Optional[int] = None


class ScmProvider(ABC):
    """One connection's view of its source code host. `connection` is a real connection record or the bridge's
    virtual one built from the legacy settings (O6); `http` is that connection's `IntegrationHttp`."""

    #: The provider's name in `services.integrations.providers.PROVIDERS` ('gitlab').
    provider = None

    def __init__(self, connection, http=None):
        self.connection = connection
        self.http = http
        #: Why the last `clone_credential` gave None, when that is worth telling; see there.
        self.last_clone_failure = None

    @abstractmethod
    def list_repositories(self, max_pages):
        """Every repository the credential can see, as `RepositoryInfo`: `(repositories, truncated)`. A page that
        fails raises: a partial list shown as the whole list would present real repositories as missing (DISC-01)."""

    @abstractmethod
    def get_repository(self, repo_id_or_path):
        """One repository as `RepositoryInfo`, or None when the host answers 404."""

    @abstractmethod
    def resolve_ref(self, repo_ref, ref):
        """The full commit SHA (lower case) `ref` points at, or None. None is a refusal, never "use the ref as is":
        a manual scan pins the SHA it resolved."""

    @abstractmethod
    def list_tree(self, repo_ref, sha):
        """The blob paths at `sha`: `(paths, truncated)`, truncated when the walk stopped before the listing did."""

    @abstractmethod
    def get_file(self, repo_ref, path, ref):
        """A file's text at `ref`, or None when it cannot be read (absent, refused, unanswered)."""

    @abstractmethod
    def list_dependency_updates(self, repo_refs):
        """The open dependency update merge requests (Renovate) of `repo_refs`, as today's `get_renovate_mrs` dicts;
        a repository that refuses or does not answer is skipped."""

    @abstractmethod
    def clone_url(self, repo_ref):
        """The address a runner clones `repo_ref` from."""

    @abstractmethod
    def clone_username(self):
        """The user name a clone sends with the token ('oauth2' for GitLab)."""

    def clone_auth_scheme(self):
        """How the runner sends `clone_credential` (INTG-07 part C, D12): `CLONE_AUTH_BASIC` (a user name and the
        token through git's askpass, what GitLab, GitHub and a PAT do) or `CLONE_AUTH_BEARER` (an
        `Authorization: Bearer` header, a Microsoft Entra access token). Only `bearer` changes the Job: the runner then
        gets `--auth-scheme bearer`, so a basic Job is the one it was and runs on an older runner image."""
        return CLONE_AUTH_BASIC

    @abstractmethod
    def clone_credential(self, repo_ref, *, mint=True):
        """The credential a scan runner clones `repo_ref` with (INTG-04 part C, D14), or None when there is none.

        GitLab and a token connection give the connection's own secret, as dispatch always did. A GitHub App gives an
        installation token narrowed to `repo_ref` alone, Contents read, minted now; the App's private key never leaves
        the application. `mint=False` sends no request (the log viewer masks with it): a credential that would have
        to be minted is the one this process still holds, else None.

        None is never "clone without one": the caller refuses dispatch, or moves on to its next source exactly as it
        does for an empty secret. When a credential could not be had for a reason worth telling (GitHub refused the
        token), `last_clone_failure` holds the classified `IntegrationFailure` (a sentence with a reference) until the
        next call; otherwise it is None."""

    @abstractmethod
    def test_connection(self):
        """Whether the connection works: an `IntegrationResult` (ok, error class, sentence, status, latency)."""
