"""services/issue_people.py -- who an issue is for (ISSUE-ASSIGN-01).

A tracker issue opened for a Project is assigned to the Project's Developer and names the Owner and the other
developers by a comment, all read from Access (RBAC), not from the DefectDojo-era columns `product_manager` and
`technical_contact`; those answer only when Access has nobody for the role.

- **The assignee** is the Developer the finding page shows (`access_service.get_primary_contacts_for_project`: the
  first `developer` or `maintainer` grantee, earliest grant first). The legacy `technical_contact` is used only when
  Access has no such grantee. A Developer without an e-mail address leaves the issue unassigned (the page names the
  same person; the next developer is not put in their place) and is logged.
- **The mentions** are the Owner first (the Access `owner`, else the legacy `product_manager`), then every other
  developer or maintainer grantee, in grant order, each e-mail once, the assignee left out. A person without an e-mail
  is skipped.
- **The comment** (GitLab only; production uses GitLab only) is posted once, right after an issue was created in
  this call, and lists the people by their GitLab user names. A lookup or a comment that fails never fails the
  creation; each is logged as a warning that names dashboard user ids and the issue, never an address.
"""
import logging
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)

#: The first line of the mention comment, and the labels of the two lines that follow it.
COMMENT_INTRO = "Opened from the dashboard for this project's people."
OWNER_LABEL = 'Owner'
DEVELOPERS_LABEL = 'Developers'


@dataclass(frozen=True)
class Person:
    """One person an issue is for: `user_id` is the dashboard user's id (`legacy:<id>` for a legacy contact), `role`
    is `owner`, `developer` or `maintainer`."""
    user_id: str
    email: str
    role: str


@dataclass
class IssuePeople:
    project_id: int | None = None
    assignee: Person | None = None
    mentions: list = field(default_factory=list)

    @property
    def assignee_email(self):
        return self.assignee.email if self.assignee is not None else None


def _clean(email):
    value = (email or '').strip()
    return value or None


def resolve_issue_people(project_id):
    """The `IssuePeople` of Project `project_id`: the assignee and the mention list (Owner first, then the other
    developers and maintainers), as the module doc says. Never raises for a missing Project or contact: it answers
    with nobody."""
    people = IssuePeople(project_id=project_id)
    if project_id is None:
        return people
    from models import db
    from models.dashboard import User
    from models.native import NativeProject
    from services.access_service import get_all_grantees_for_project, get_primary_contacts_for_project

    grantees = get_all_grantees_for_project(project_id)
    contacts = get_primary_contacts_for_project(project_id)
    users = {}
    if grantees:
        users = {u.id: u for u in db.session.query(User).filter(User.id.in_([uid for uid, _ in grantees])).all()}
    project = db.session.get(NativeProject, project_id)

    # Page and issue name the same Developer: the one `get_primary_contacts_for_project` returns.
    developer_id = contacts.get('technical_id')
    owner_id = contacts.get('owner_id')
    seen = set()

    def person(user_id, level):
        user = users.get(user_id)
        email = _clean(user.email) if user is not None else None
        return Person(user_id, email, level) if email else None

    if developer_id is not None:
        level = dict(grantees).get(developer_id)
        people.assignee = person(developer_id, level)
        if people.assignee is not None:
            seen.add(people.assignee.email.lower())
    else:
        legacy = getattr(project, 'technical_contact', None) if project is not None else None
        email = _clean(getattr(legacy, 'email', None))
        if email:
            people.assignee = Person(f'legacy:{legacy.id}', email, 'developer')
            seen.add(email.lower())

    def add(candidate):
        if candidate is not None and candidate.email.lower() not in seen:
            seen.add(candidate.email.lower())
            people.mentions.append(candidate)

    if owner_id is not None:
        add(person(owner_id, 'owner'))
    else:
        legacy = getattr(project, 'product_manager', None) if project is not None else None
        email = _clean(getattr(legacy, 'email', None))
        if email:
            add(Person(f'legacy:{legacy.id}', email, 'owner'))
    for user_id, level in grantees:
        if level in ('developer', 'maintainer') and user_id != developer_id:
            add(person(user_id, level))
    return people


def resolve_issue_people_safely(project_id, subject):
    """`resolve_issue_people`, but a failure is logged and answers with nobody: it must not stop an issue's creation."""
    try:
        return resolve_issue_people(project_id)
    except Exception as e:
        logger.warning("Issue for %s: the project's people could not be read (%s).", subject, type(e).__name__)
        return IssuePeople(project_id=project_id)


def comment_text(owner_username, developer_usernames):
    """The mention comment; a line with nobody on it is left out."""
    lines = [COMMENT_INTRO]
    if owner_username:
        lines.append(f"{OWNER_LABEL}: @{owner_username}")
    if developer_usernames:
        lines.append(f"{DEVELOPERS_LABEL}: " + ", ".join(f"@{name}" for name in developer_usernames))
    return "\n".join(lines)


def announce(tracker, tracker_type, project_ref, result, people, subject):
    """After an issue was created in this call: log what is missing, and on GitLab post the mention comment.

    `result` is the tracker's create answer (`number`, `raw`); `subject` names what the issue is for ("finding #7").
    Never raises. Warnings carry dashboard user ids and the issue's reference, no address.
    """
    try:
        _announce(tracker, tracker_type, project_ref, result, people, subject)
    except Exception as e:
        logger.warning("Issue %s#%s for %s: the people notice failed (%s).", project_ref,
                       (result or {}).get('number'), subject, type(e).__name__)


def _announce(tracker, tracker_type, project_ref, result, people, subject):
    number = result.get('number')
    ref = f"{project_ref}#{number}"
    if people.assignee is None:
        logger.warning("Issue %s for %s: no developer with an e-mail address found for project #%s; the issue is "
                       "unassigned.", ref, subject, people.project_id)
    if tracker_type != 'gitlab':
        return
    raw = result.get('raw') if isinstance(result.get('raw'), dict) else {}
    if people.assignee is not None and not raw.get('assignees'):
        logger.warning("Issue %s for %s: the assignee (user %s) was not found in GitLab by e-mail; the issue is "
                       "unassigned.", ref, subject, people.assignee.user_id)

    owner_name, developer_names = None, []
    for mention in people.mentions:
        found = tracker.find_user_by_email(mention.email)
        if not found or not found.get('username'):
            logger.warning("Issue %s for %s: %s (user %s) was not found in GitLab by e-mail; not mentioned.", ref,
                           subject, mention.role, mention.user_id)
            continue
        if mention.role == 'owner':
            owner_name = owner_name or found['username']
        elif found['username'] not in developer_names:
            developer_names.append(found['username'])
    if not owner_name and not developer_names:
        return
    ok, error = tracker.add_comment(project_ref, number, comment_text(owner_name, developer_names))
    if not ok:
        logger.warning("Issue %s for %s: the mention comment was refused (%s).", ref, subject, error)
