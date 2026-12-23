from flask import Blueprint, render_template, session, flash, redirect, url_for, request
from flask_login import login_required, current_user
import logging
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

renovate_bp = Blueprint('renovate', __name__)

# Global cache key for Renovate data
RENOVATE_CACHE_KEY = 'renovate_mrs_global'


# AIR-05: Renovate tracking reaches GitLab at startup and every 10 minutes, so it has its own switch, off by default
# (user decision 2026-09-29, production included). Read on every run: a change takes effect without a restart.
RENOVATE_REFRESH_SETTING = 'RENOVATE_REFRESH_ENABLED'


def renovate_refresh_enabled(app):
    settings = app.config.get('SETTINGS_SERVICE')
    return bool(settings) and settings.get_bool(RENOVATE_REFRESH_SETTING, False)


def get_project_slug(path):
    """Convert project path to CI_PROJECT_PATH_SLUG format (group/project -> group-project)."""
    return path.replace('/', '-').lower()


def _age_label(days):
    """How old an MR is, in the viewer's language: Today, N days/weeks/months/years."""
    from flask_babel import gettext, ngettext
    if days == 0:
        return gettext('Today')
    if days < 7:
        return ngettext('%(num)s day', '%(num)s days', days)
    if days < 30:
        return ngettext('%(num)s week', '%(num)s weeks', days // 7)
    if days < 365:
        return ngettext('%(num)s month', '%(num)s months', days // 30)
    return ngettext('%(num)s year', '%(num)s years', days // 365)


def gitlab_project_paths(products, gitlab_url):
    """The GitLab project paths (`group/project`) of the products whose SCM address is on `gitlab_url`'s host."""
    from urllib.parse import urlparse
    host = urlparse(gitlab_url or '').hostname
    paths = set()
    if not host:
        return paths
    for product in products:
        try:
            scm_url = (product.get('info', {}) or {}).get('scm_url') or ''
            parsed = urlparse(scm_url)
            if parsed.scheme in ('http', 'https') and parsed.hostname == host:
                path = parsed.path.strip('/')
                if path:
                    paths.add(path)
        except Exception:
            pass
    return paths


def repository_paths(products, hosts):
    """INTG-04 part D: the repository paths (`owner/repo`) of the products whose SCM address is on one of `hosts` (a
    GitHub connection's host and its aliases), read as `urls.repository_ref` reads an address (`.git` off)."""
    from services.integrations.urls import try_repository_ref
    hosts = {str(host).lower() for host in hosts or ()}
    paths = set()
    for product in products:
        scm_url = ((product or {}).get('info') or {}).get('scm_url') if isinstance(product, dict) else None
        ref = try_repository_ref(scm_url) if scm_url else None
        if ref is not None and ref.host in hosts:
            paths.add(ref.path)
    return paths


#: INTG-07 part D, INTG-08 part D: the providers whose walk names a repository by the provider's own kept form
#: (`canonical_path`), not by the address' path: the Dependency updates page maps those entries back to Projects by it.
CANONICAL_PATH_PROVIDERS = ('azure_devops', 'bitbucket')


def _canonical_path_of(connection):
    """The provider's `canonical_path(connection, path, host)` for a connection of `CANONICAL_PATH_PROVIDERS`."""
    if connection.provider == 'bitbucket':
        from services.integrations.scm.bitbucket import canonical_path
    else:
        from services.integrations.scm.azure_devops import canonical_path
    return canonical_path


def _canonical_key(connection, scm_url):
    """INTG-07 part D, INTG-08 part D: (host, canonical path) of a Project's SCM address on one Azure DevOps or
    Bitbucket `connection`, or None when it is not one of that connection's repositories. The path is read the way the
    provider reads it (`canonical_path`: Azure DevOps' own organization or collection and `<project>/_git/<repository>`,
    the names percent-encoded one way; Bitbucket Cloud's own workspace and `<ws>/<repo>`, Data Center's own context path
    and `<KEY>/<slug>` from the web, clone or browse form), so every form of one repository finds the same entries; the
    host is the connection's own."""
    from urllib.parse import urlparse
    from services.integrations.urls import normalise_host
    canonical_path = _canonical_path_of(connection)
    try:
        parsed = urlparse(str(scm_url or '').strip())
        host = normalise_host(parsed.hostname)
    except ValueError:
        return None
    hosts = {normalise_host(name) for name in (getattr(connection, 'hosts', None) or (connection.host,))}
    if parsed.scheme not in ('http', 'https') or host not in hosts:
        return None
    path = canonical_path(connection, parsed.path, host)
    return (normalise_host(connection.host), path) if path else None


def connection_repository_paths(products, connection):
    """INTG-07 part D, INTG-08 part D: the repository paths (`canonical_path` form) of the products whose SCM address is
    one of `connection`'s repositories (an Azure DevOps organization or collection, a Bitbucket workspace or
    installation)."""
    paths = set()
    for product in products:
        scm_url = ((product or {}).get('info') or {}).get('scm_url') if isinstance(product, dict) else None
        found = _canonical_key(connection, scm_url) if scm_url else None
        if found is not None:
            paths.add(found[1])
    return paths


#: INTG-07 part D's name for it.
azure_devops_repository_paths = connection_repository_paths


def _repository_paths_of(provider, products, connection):
    if provider in CANONICAL_PATH_PROVIDERS:
        return connection_repository_paths(products, connection)
    return repository_paths(products, getattr(connection, 'hosts', None) or (connection.host,))


#: The providers the token-based walk covers (GitLab has its own reader), in the order their entries are collected.
#: An installation without a connection of one of them makes no request for it: `connections.enabled` reads saved rows.
DEPENDENCY_UPDATE_PROVIDERS = ('github', 'azure_devops', 'bitbucket')


def _connection_dependency_updates(products, provider_filter=DEPENDENCY_UPDATE_PROVIDERS):
    """INTG-04 part D, INTG-07 part D, INTG-08 part D: the dependency update pull requests of every enabled GitHub,
    Azure DevOps or Bitbucket connection with SCM (`provider_filter`), each over its own repositories; (pull requests,
    whether a walk was cut short). A connection without a credential, or whose credential cannot be used, is skipped
    with a log line; its requests and 304s are logged."""
    from services.integrations import connections, providers
    found, cut = [], False
    for provider in provider_filter:
        label = providers.label_of(provider)
        for connection in connections.enabled('scm', provider=provider):
            paths = sorted(_repository_paths_of(provider, products, connection))
            if not paths:
                continue
            if not connections.secret_of(connection):
                logger.warning("Dependency updates: %s connection %r has no credential; its repositories are not "
                               "read.", label, connection.name)
                continue
            try:
                scm = connections.scm_provider(connection)
            except ValueError as exc:
                logger.warning("Dependency updates: %s connection %r cannot be used: %s", label, connection.name, exc)
                continue
            try:
                found += scm.list_dependency_updates(paths)
            finally:
                if scm.http is not None:
                    scm.http.close()
            walk = getattr(scm, 'last_walk', None) or {}
            cut = cut or bool(walk.get('cut'))
            logger.info("Dependency updates: %s connection %r: %s repositories, %s requests, %s not modified%s",
                        label, connection.name, walk.get('repositories'), walk.get('requests'),
                        walk.get('not_modified'), '; cut short, resuming on the next run' if walk.get('cut') else '')
    return found, cut


def _github_dependency_updates(products):
    """INTG-04 part D: `_connection_dependency_updates` over the GitHub connections only."""
    return _connection_dependency_updates(products, ('github',))


def refresh_renovate_cache(app):
    """
    Refresh the Renovate MR cache using app token.
    Called on app startup and can be scheduled periodically.

    Returns True when the cache was refreshed, False when it could not be, and
    None when tracking is off (the scheduled job records the first two).
    """
    with app.app_context():
        if not renovate_refresh_enabled(app):
            # Off: no GitLab call and nothing recorded, not even a log line every 10 minutes.
            return None
        findings_service = app.config.get('FINDINGS_SERVICE') or app.config.get('DOJO_SERVICE')
        gitlab_service = app.config.get('GITLAB_SERVICE')
        cache = app.config.get('CACHE')

        if not findings_service or not gitlab_service:
            logger.error("Services not initialized for Renovate cache refresh")
            return False

        # INTG-03 part C2: every enabled GitLab connection with SCM reads the projects on its own host, with its own
        # credential; the legacy GitLab (`GITLAB_URL`) is the application's bridge, as before. With no connection at
        # all the bridge is asked as before: without an address it sends nothing.
        from services.gitlab_service import service_for
        from services.integrations import connections
        services = []
        for connection in connections.enabled('scm', provider='gitlab'):
            service = service_for(connection, bridge=gitlab_service)
            if all(service is not other for other in services):
                services.append(service)
        # INTG-04 part D, INTG-07 part D, INTG-08 part D: GitHub, Azure DevOps and Bitbucket connections with SCM are
        # read too. An installation with those only has no GitLab to ask: the bridge is asked only when it has an
        # address or there is nothing else.
        github_connections = [connection for provider in DEPENDENCY_UPDATE_PROVIDERS
                              for connection in connections.enabled('scm', provider=provider)]
        if not services and (gitlab_service.gitlab_url or not github_connections):
            services = [gitlab_service]

        # The token of each, before anything is read: none at all is a failed refresh.
        targets = []
        for service in services:
            token = service.get_app_token()
            if token:
                targets.append((service, token))
            else:
                logger.warning("No app token available for Renovate cache refresh%s",
                               f" ({service.gitlab_url})" if service is not gitlab_service and service.gitlab_url
                               else '')
        if not targets and not github_connections:
            return False

        logger.info("Starting Renovate MR cache refresh...")

        # The configured instance (the setting, then the environment default), not `app.config['GITLAB_URL']`
        # alone: that is the environment default only, and a mapping-based address built from it would fail the
        # host check below on an installation whose GitLab is set in the settings. A mapping has no host of its own:
        # it belongs to the legacy GitLab until INTG-05 binds it.
        gitlab_url = gitlab_service.gitlab_url

        # Get all products
        try:
            products = findings_service.get_all_products(gitlab_url=gitlab_url)
        except Exception as e:
            logger.error(f"Failed to fetch products for Renovate: {e}")
            return False

        # The projects on each GitLab host, by their SCM address (INTG-01, H1). The key is `scm_url` (the product
        # dictionary lost `gitlab_url` in the 2026-08-10 rewrite, and this read it until 2026-10-01, so no project
        # was ever scanned); a project on another provider, or on another GitLab instance, is not this instance's to
        # ask. The host is compared, not searched for the word "gitlab": a self-managed instance is on whatever name
        # it was given.
        mrs = []
        for service, token in targets:
            if not service.gitlab_url:
                logger.warning("Renovate cache refresh: GitLab is not configured; no project is read.")
            project_paths = list(gitlab_project_paths(products, service.gitlab_url))
            logger.info(f"Scanning {len(project_paths)} GitLab projects for Renovate MRs")
            mrs += service.get_renovate_mrs(token, project_paths)
        github_prs, partial = _connection_dependency_updates(products) if github_connections else ([], False)
        mrs += github_prs
        if len(targets) > 1 or github_prs:
            mrs.sort(key=lambda mr: mr['age_days'], reverse=True)

        # Build project list using full paths
        project_list = sorted(set(mr['project_path'] for mr in mrs))
        
        # Store in cache (long TTL - 10 minutes)
        if cache:
            entry = {
                'mrs': mrs,
                'projects': project_list,
                'last_update': datetime.now(timezone.utc).isoformat()
            }
            if partial:
                # INTG-04 part D: a GitHub, Azure DevOps or Bitbucket walk stopped under the rate limit (or, on
                # Bitbucket, at its request budget); the page says some lists are older.
                entry['partial'] = True
            cache.set(RENOVATE_CACHE_KEY, entry, timeout=600)
        
        logger.info(f"Renovate cache refreshed: {len(mrs)} MRs from {len(project_list)} projects")
        return True


def _source_counts(mrs):
    """INTG-04 part D: how many of `mrs` come from each provider and each bot, for the chips above the table:
    ([(provider, label, count)], [(bot, count)]), in a fixed order, only the ones present."""
    from services.integrations import providers
    by_provider, by_bot = {}, {}
    for mr in mrs:
        by_provider[mr['provider']] = by_provider.get(mr['provider'], 0) + 1
        by_bot[mr['bot']] = by_bot.get(mr['bot'], 0) + 1
    known = ('gitlab', 'github', 'azure_devops', 'bitbucket')
    provider_order = [name for name in known if name in by_provider] + \
        sorted(name for name in by_provider if name not in known)
    bot_order = [name for name in ('renovate', 'dependabot', 'unknown') if name in by_bot] + \
        sorted(name for name in by_bot if name not in ('renovate', 'dependabot', 'unknown'))
    return ([(name, providers.label_of(name), by_provider[name]) for name in provider_order],
            [(name, by_bot[name]) for name in bot_order])


def repository_keys(product, canonical_connections=()):
    """INTG-13: the (host, path) keys of one product dict's SCM address, read both ways the refresh reads it:
    as `gitlab_project_paths` does (urlparse, the path as written) and as `repository_paths` does
    (`urls.repository_ref`, `.git` off). Hosts are normalised as connections compare them. INTG-07 part D, INTG-08
    part D: an address on one of `canonical_connections` (Azure DevOps and Bitbucket) also gives the key of the entry
    the walk writes for it (the connection's host and the `canonical_path`)."""
    from urllib.parse import urlparse
    from services.integrations.urls import normalise_host, try_repository_ref
    scm_url = ((product or {}).get('info') or {}).get('scm_url') if isinstance(product, dict) else None
    keys = set()
    if not scm_url:
        return keys
    try:
        parsed = urlparse(scm_url)
        if parsed.scheme in ('http', 'https') and parsed.hostname and parsed.path.strip('/'):
            keys.add((normalise_host(parsed.hostname), parsed.path.strip('/')))
    except Exception:
        pass
    ref = try_repository_ref(scm_url)
    if ref is not None:
        keys.add((ref.host, ref.path))
    for connection in canonical_connections or ():
        found = _canonical_key(connection, scm_url)
        if found is not None:
            keys.add(found)
    return keys


def _canonical_hosts():
    """INTG-13: alias host -> the host the refresh writes on an entry. A connection with aliases (the bridge's
    GitHub: `github.com` and `www.github.com`) reads the Projects on every alias but writes `host=connection.host`;
    a Project whose address uses an alias must still find its entries. Saved rows and settings only, no request."""
    from services.integrations import connections
    from services.integrations.urls import normalise_host
    aliases = {}
    for connection in connections.enabled('scm'):
        canonical = normalise_host(getattr(connection, 'host', ''))
        if not canonical:
            continue
        for alias in (getattr(connection, 'hosts', None) or (canonical,)):
            if alias:
                aliases[normalise_host(alias)] = canonical
    return aliases


def project_repository_map(products, canonical_hosts=None, canonical_connections=()):
    """INTG-13: (host, path) -> {Project id} over `products` (the refresh's own product dicts), with `.git` both on
    and off and alias hosts folded onto the connection's host. Two hosts with the same path are two keys. INTG-07
    part D, INTG-08 part D: Azure DevOps and Bitbucket addresses also map by the `canonical_path` the walk writes on
    its entries."""
    canonical_hosts = canonical_hosts or {}
    repository_map = {}
    for product in products:
        # `FindingsService.get_all_products` keeps the Project id under `info` (the top level has none).
        info = (product.get('info') or {}) if isinstance(product, dict) else {}
        pid = info.get('id', product.get('id') if isinstance(product, dict) else None)
        if pid is None:
            continue
        for host, path in repository_keys(product, canonical_connections):
            repository_map.setdefault((canonical_hosts.get(host, host), path), set()).add(pid)
    return repository_map


def entry_key(mr, legacy_host, canonical_hosts=None):
    """INTG-13: the (host, path) key of one cached entry. An entry cached before INTG-04 part D has no `host` (nor
    `provider`): it was read from the legacy GitLab, so it gets that host."""
    from services.integrations.urls import normalise_host
    host = normalise_host(mr.get('host') or legacy_host or '')
    host = (canonical_hosts or {}).get(host, host)
    path = str(mr.get('project_path') or mr.get('project_name') or '').strip('/')
    return (host, path)


def scope_dependency_updates(mrs, scope_ids, repository_map, legacy_host, canonical_hosts=None):
    """INTG-13: the entries of `mrs` the reader may see. `scope_ids` None is no restriction (every entry, mapped to
    a Project or not); any list keeps only the entries whose repository belongs to one of those Projects, so `[]`
    sees nothing and an entry no Project has is never shown to a restricted reader."""
    if scope_ids is None:
        return list(mrs)
    allowed = set(scope_ids)
    if not allowed:
        return []
    return [mr for mr in mrs
            if allowed.intersection(repository_map.get(entry_key(mr, legacy_host, canonical_hosts), ()))]


def _scoped_updates(app, user, gitlab_service, mrs):
    """INTG-13: (the entries `user` may see, whether they have no Project at all). The scope is the workbench's
    (`routes.dashboard.reader_product_scope`); the Projects' addresses come from the database through the same
    product dicts the refresh reads, so rendering makes no GitLab or GitHub request."""
    from urllib.parse import urlparse
    from routes.dashboard import reader_product_scope
    scope_ids = reader_product_scope(user)
    if scope_ids is None:
        return list(mrs), False
    if not scope_ids:
        return [], True
    findings_service = app.config.get('FINDINGS_SERVICE') or app.config.get('DOJO_SERVICE')
    gitlab_url = gitlab_service.gitlab_url if gitlab_service else ''
    products = findings_service.get_all_products(gitlab_url=gitlab_url, product_ids=list(scope_ids))
    canonical_hosts = _canonical_hosts()
    legacy_host = urlparse(gitlab_url or '').hostname
    from services.integrations import connections
    canonical_connections = [connection for connection in connections.enabled('scm')
                             if connection.provider in CANONICAL_PATH_PROVIDERS]
    repository_map = project_repository_map(products, canonical_hosts, canonical_connections)
    return scope_dependency_updates(mrs, scope_ids, repository_map, legacy_host, canonical_hosts), False


@renovate_bp.route('/renovate')
@login_required
def renovate_dashboard():
    """The Dependency updates page (INTG-04 part D, U3 a; the route and endpoint keep the Renovate name, D20)."""
    from flask import current_app
    
    gitlab_service = current_app.config.get('GITLAB_SERVICE')
    cache = current_app.config.get('CACHE')
    
    # Filter parameter from URL: a repository slug, or `all`.
    selected_project = (request.args.get('project') or '').strip() or 'all'

    if not renovate_refresh_enabled(current_app):
        # AIR-05: say that tracking is off rather than show whatever the cache last held.
        empty_stats = gitlab_service.get_renovate_stats([])
        return render_template('renovate.html', mrs=[], stats=empty_stats, all_stats=empty_stats, projects=[],
                               selected_project=selected_project, project_count=0, last_update=None,
                               tracking_off=True, provider_counts=[], bot_counts=[], partial=False,
                               no_projects=False)
    
    # Get from cache (populated by startup job)
    cached_data = cache.get(RENOVATE_CACHE_KEY) if cache else None
    
    partial = False
    if cached_data:
        mrs = cached_data['mrs']
        last_update = cached_data.get('last_update', 'Unknown')
        partial = bool(cached_data.get('partial'))
    else:
        # Cache not populated yet - try to refresh now
        logger.info("Renovate cache empty, triggering refresh...")
        refresh_renovate_cache(current_app._get_current_object())

        # Try again
        cached_data = cache.get(RENOVATE_CACHE_KEY) if cache else None
        if cached_data:
            mrs = cached_data['mrs']
            last_update = cached_data.get('last_update', 'Unknown')
            partial = bool(cached_data.get('partial'))
        else:
            mrs = []
            last_update = None

    # INTG-13: one global cache, filtered for this reader on every request, before anything below is counted.
    # Everything on the page (stats, the stale-projects panel, the picker, the chips, the project count, the empty
    # state) follows this list. The project list is the repositories of these entries, as the refresh derives it.
    mrs, no_projects = _scoped_updates(current_app, current_user, gitlab_service, mrs)
    project_list = sorted({mr.get('project_path', mr['project_name']) for mr in mrs})

    # Keep the full list: the page's script switches the project without a reload. The template hides the rows the
    # chosen project leaves out (`selected_project`, a `hidden` row), so the filter also works without JavaScript
    # (SELECTOR-STD-01 P9). A slug that is not one of this reader's repositories leaves every row out: a foreign or
    # unknown choice lists nothing, never another scope.
    all_mrs = mrs

    # Calculate stats for ALL (visible) projects for the sidebar
    all_stats = gitlab_service.get_renovate_stats(all_mrs)
    
    # Convert project names to slugs in stats
    all_stats['by_project'] = {
        get_project_slug(name): {**stats_dict, 'name': name}
        for name, stats_dict in all_stats['by_project'].items()
    }
    
    # Calculate filtered stats for the summary cards
    stats = gitlab_service.get_renovate_stats(mrs)
    
    # Add formatted age strings to MRs. Built per request after the cache read, so the viewer's language is safe
    # here (docs/i18n.md, "Caches").
    for mr in mrs:
        mr['age_str'] = _age_label(mr['age_days'])
        mr['project_slug'] = get_project_slug(mr['project_path'])
        # INTG-04 part D: an entry cached before the deploy has no provider or bot (it was a GitLab MR).
        mr.setdefault('provider', 'gitlab')
        mr.setdefault('bot', 'unknown')
        mr['created_date'] = str(mr.get('created_at') or '')[:10]
    provider_counts, bot_counts = _source_counts(mrs)
    visible_count = sum(1 for mr in mrs if selected_project == 'all' or mr['project_slug'] == selected_project)

    # "Projects by Stale MRs": every project with open MRs, in get_renovate_stats' order (most critical first),
    # with its count and its oldest MR's age. The panel reads these rows; the route used to pass none of them.
    oldest = {}
    for mr in all_mrs:
        path = mr.get('project_path', mr['project_name'])
        oldest[path] = max(oldest.get(path, 0), mr['age_days'])
    project_stats = [{'slug': slug, 'count': s['total'], 'max_age_days': oldest.get(s['name'], 0),
                      'max_age_str': _age_label(oldest.get(s['name'], 0))}
                     for slug, s in all_stats['by_project'].items()]
    
    # Build project list with slugs for dropdown
    project_slugs = [(get_project_slug(p), p) for p in project_list]
    
    return render_template('renovate.html',
                           mrs=mrs,
                           stats=stats,
                           all_stats=all_stats,
                           project_stats=project_stats,
                           projects=project_slugs,
                           selected_project=selected_project,
                           visible_count=visible_count,
                           project_count=len(project_list),
                           last_update=last_update,
                           provider_counts=provider_counts,
                           bot_counts=bot_counts,
                           partial=partial,
                           no_projects=no_projects)
