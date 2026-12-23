"""PROFILE-01: what the personal Profile page shows about the signed-in person, and where its account-console link goes.

Everything here answers for one `User` the caller passes (the signed-in person); no function takes a user id from a
request. The Account section is read-only: the grants come from `services/access_service.py` (the same resolvers the
rest of the app uses, so a read-only role or a deactivated account holds nothing here either) and the role label is the
one the Users page prints.
"""
from urllib.parse import quote

from flask_babel import gettext

from models import db
from models.native import (
    NativeProduct, NativeProject, NativeProjectMember, NativeProjectTeam, NativeTeam, NativeTeamMember,
)
from services import access_service
from utils.roles import is_read_only

# How many Products, Projects and teams one list shows before "and N more".
LIST_CAP = 8


def role_label(role):
    """The role as the Users page (`templates/users.html`) prints it, in the person's language."""
    labels = {
        'admin': gettext('Admin'),
        'po': gettext('Product Owner'),
        'sec_admin': gettext('Sec Admin'),
        'manager': gettext('Manager'),
        'deactivated': gettext('Deactivated'),
    }
    return labels.get(role) or gettext('User')


def _rank(level):
    levels = access_service.ACCESS_LEVELS
    return levels.index(level) if level in levels else -1


def _project_grants(user):
    """{project_id: level}: the grants on a Project itself, direct or through a team. A grant that reaches a Project
    only through its Product is listed under Products, not repeated here."""
    best = {}

    def _take(rows):
        for project_id, level in rows:
            if _rank(level) > _rank(best.get(project_id)):
                best[project_id] = level

    _take(db.session.query(NativeProjectMember.product_id, NativeProjectMember.access_level)
          .filter(NativeProjectMember.user_id == user.id).all())
    _take(db.session.query(NativeProjectTeam.product_id, NativeProjectTeam.access_level)
          .join(NativeTeamMember, NativeTeamMember.team_id == NativeProjectTeam.team_id)
          .filter(NativeTeamMember.user_id == user.id).all())
    return best


def _capped(rows):
    """Highest level first, then name; at most LIST_CAP rows and how many were left out."""
    rows = sorted(rows, key=lambda r: (-_rank(r['level']), r['name'].lower()))
    return rows[:LIST_CAP], max(0, len(rows) - LIST_CAP)


def account_access(user):
    """The person's own access, for the Profile page: Products and Projects they hold a grant on (with the level) and
    their teams (with their role in each). A read-only role or a deactivated account holds no grant."""
    holds_grants = not is_read_only(user) and user.role != 'deactivated'

    products, projects = [], []
    if holds_grants:
        portfolio = access_service.get_user_portfolio_access_map(user)
        if portfolio:
            names = dict(db.session.query(NativeProduct.id, NativeProduct.name)
                         .filter(NativeProduct.id.in_(list(portfolio))).all())
            products = [{'id': pid, 'name': names[pid], 'level': level}
                        for pid, level in portfolio.items() if pid in names]
        direct = _project_grants(user)
        if direct:
            names = dict(db.session.query(NativeProject.id, NativeProject.name)
                         .filter(NativeProject.id.in_(list(direct))).all())
            projects = [{'id': pid, 'name': names[pid], 'level': level}
                        for pid, level in direct.items() if pid in names]

    teams = [{'id': team_id, 'name': name, 'role': role or 'member'}
             for team_id, name, role in db.session.query(NativeTeam.id, NativeTeam.name, NativeTeamMember.role)
             .join(NativeTeamMember, NativeTeamMember.team_id == NativeTeam.id)
             .filter(NativeTeamMember.user_id == user.id).all()]
    teams.sort(key=lambda t: t['name'].lower())

    shown_products, more_products = _capped(products)
    shown_projects, more_projects = _capped(projects)
    return {
        'products': shown_products, 'more_products': more_products,
        'projects': shown_projects, 'more_projects': more_projects,
        'teams': teams[:LIST_CAP], 'more_teams': max(0, len(teams) - LIST_CAP),
    }


def account_console_url(settings=None):
    """The Keycloak account console of the realm the dashboard signs in with, or None when the Keycloak client is not
    configured (local development signs in without it, and there is then no account console to open).

    Built from the settings `routes/auth.py` (`setup_oauth`) reads, through `login_probe.issuer_of`, so it is the same
    server and realm as the sign-in: `<server>/realms/<realm>/account`."""
    from services import login_probe
    settings = login_probe._settings(settings)
    if not login_probe.keycloak_client_id(settings):
        return None
    server = str(settings.get('KEYCLOAK_URL', 'http://localhost:8080') or 'http://localhost:8080').strip()
    realm = str(settings.get('KEYCLOAK_REALM', 'master') or 'master').strip()
    if not server.lower().startswith(('http://', 'https://')):
        return None
    return login_probe.issuer_of(server, quote(realm, safe='')) + '/account'
