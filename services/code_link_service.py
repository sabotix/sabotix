"""services/code_link_service.py -- the finding page's link to the code (INTG-04 part D, plan §3.5, D15).

`code_link(finding, classification)` answers where the finding's file is on its source code host: "Open in GitHub",
"Open in GitLab", "Open in Azure DevOps" or "Open in Bitbucket" (INTG-08 part D: Cloud and Data Center, one label),
at the revision the scan saw, on the line the scanner named. It is string
joining over what the database already holds, so **no request is made**, and the finding page keeps working when the
host is down. The address itself is `urls.file_url`'s: a per-provider builder that takes the connection.

Which repository: the finding's own Environment's repository address, then the Project's other Environments' (in id
order), then the admin's explicit mapping (`ProjectMapping`, on the GitLab connection `connections.select` picks).
An address counts only on the host of a known, enabled connection, and the link is built from that connection's web
address, never from a scanner's value. The Project-name guess `resolve_gitlab_path` falls back to is not used: a
guessed repository would give a link to code that may not be this finding's. Nothing found, no link: the page shows
none today either.

Which revision (D15): `resolve_source_ref(finding)`. The commit the scan recorded is preferred and the link says so;
without one, the branch the scan named (marked as one that may have moved since), else the default branch. A commit
only an earlier scan recorded is offered as a second, smaller link.

Which findings: those whose file path is a path in the repository. A web finding's path is a URL and an operating
system package's is a path inside a container image, so those two get no link. The path goes through
`services/source_path_service` (the classifier AI Review uses, CI-CHECKOUT-01): a path that names no file of the
repository (an image layer, a package cache, `/root/.cache/uv/...`) gets no link, and a CI checkout prefix
(`/workspace/src/`, `/builds/<repository>/`, GitHub Actions', Azure Pipelines', Bitbucket Pipelines') is taken off,
which needs the repository, so the repository is looked up first.
"""
import logging

from services.integrations import providers
from services.integrations.urls import file_url, has_file_url, repository_file_path
from services.source_path_service import repository_source_path
from services.source_provenance import KIND_COMMIT

logger = logging.getLogger(__name__)

#: Classifications whose `file_path` is not a path in the source repository.
NO_CODE_LINK_CLASSES = frozenset({'dast', 'os'})
SHORT_SHA_LENGTH = 7


def _path_in_repository(file_path, repo_path=None):
    """The finding's file as a path inside the repository `repo_path`, or None when it names no file of it."""
    text = repository_source_path(file_path, repo_path)
    return repository_file_path(text) if text is not None else None


def _short(ref, kind):
    return ref[:SHORT_SHA_LENGTH] if kind == KIND_COMMIT else ref


def _addresses(finding):
    """The repository addresses to try, best first: the finding's Environment's, then the Project's others."""
    from models import db
    from models.native import NativeEnvironment
    test = getattr(finding, 'test', None)
    environment = getattr(test, 'environment', None)
    found = []
    if environment is not None and environment.source_code_management_uri:
        found.append(environment.source_code_management_uri)
    project_id = getattr(environment, 'product_id', None)
    if project_id is not None:
        rows = (db.session.query(NativeEnvironment.source_code_management_uri)
                .filter(NativeEnvironment.product_id == project_id,
                        NativeEnvironment.id != environment.id,
                        NativeEnvironment.source_code_management_uri.isnot(None))
                .order_by(NativeEnvironment.id).all())
        found += [uri for (uri,) in rows if uri]
    return list(dict.fromkeys(found))


def _repository(finding):
    """(connection, repository path) or None. Only connections that are enabled and whose provider has file
    addresses count (`urls.has_file_url`)."""
    from services.integrations import connections
    for uri in _addresses(finding):
        found = connections.for_uri(uri)
        if found is None:
            continue
        connection, path = found
        if connection.enabled and has_file_url(connection.provider):
            return connection, path
    environment = getattr(getattr(finding, 'test', None), 'environment', None)
    project = getattr(environment, 'product', None)
    if project is None:
        return None
    from models import ProjectMapping, db
    mapping = (db.session.query(ProjectMapping)
               .filter_by(product_name=project.name, tracker_type='gitlab').first())
    path = str(getattr(mapping, 'gitlab_path', '') or '').strip().strip('/')
    if not path:
        return None
    connection, _reason = connections.select('gitlab', 'scm')
    if connection is None:
        return None
    return connection, path


def code_link(finding, classification):
    """The link for the finding page, or None: `{'url', 'provider', 'label', 'kind', 'immutable', 'ref', 'short_ref',
    'historical_url', 'historical_short'}`. Never raises: a page must render without it."""
    try:
        return _code_link(finding, classification)
    except Exception:
        from models import db
        db.session.rollback()
        logger.warning('The code link of finding %s could not be built.', getattr(finding, 'id', None),
                       exc_info=True)
        return None


def _code_link(finding, classification):
    if finding is None or classification in NO_CODE_LINK_CLASSES:
        return None
    repository = _repository(finding)
    if repository is None:
        return None
    connection, repo_path = repository
    path = _path_in_repository(getattr(finding, 'file_path', None), repo_path)
    if path is None:
        return None
    from services.source_provenance import resolve_source_ref
    source = resolve_source_ref(finding)
    line = getattr(finding, 'line', None)
    url = file_url(connection, repo_path, source.ref, path, line, kind=source.kind)
    if url is None:
        return None
    historical_url = None
    if source.historical:
        # An earlier scan's record is always a commit.
        historical_url = file_url(connection, repo_path, source.historical, path, line, kind=KIND_COMMIT)
    return {
        'url': url,
        'provider': connection.provider,
        'label': providers.label_of(connection.provider),
        'kind': source.kind,
        'immutable': bool(source.immutable),
        'ref': source.ref,
        'short_ref': _short(source.ref, source.kind),
        'historical_url': historical_url,
        'historical_short': source.historical[:SHORT_SHA_LENGTH] if historical_url else None,
    }
