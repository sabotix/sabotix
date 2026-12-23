import logging
from services.issue_tracker.base import BaseIssueTrackerService

logger = logging.getLogger(__name__)


def _issue_result(issue):
    """A GitLab issue document as the common create/lookup result: `iid` is the number people see, `id` the stable
    global id (R12), `project_id` the numeric project (its path can change)."""
    return {
        'number': str(issue.get('iid', '')),
        'url': issue.get('web_url', ''),
        'issue_id': str(issue.get('id', '')) if issue.get('id') is not None else None,
        'project_id': issue.get('project_id'),
        'raw': issue,
    }


#: K10 (a), organizer 2026-10-04: an issue that carries a finding's details is confidential on GitLab. Members with
#: Reporter access and up see it; a Guest, and the public on a public project, do not. A code constant, not a
#: setting: the per-target choice belongs to INTG-05's tracker binding.
CONFIDENTIAL_ISSUES = True


class GitLabTrackerService(BaseIssueTrackerService):
    """Adapter wrapping GitLabService for the common tracker interface. Since INTG-03 part C2 it serves one connection
    (saved, or the bridge's virtual one) and its requests go through that connection's `IntegrationHttp`."""

    #: Plan §3.6 (D12). `confidential`: every issue is (K10 a, `CONFIDENTIAL_ISSUES`). No `close_reason` (GitLab has
    #: no reason field). The `SUPPORTS_*` flags come from this set (part E).
    capabilities = frozenset({'reopen', 'due_date', 'labels', 'assignee', 'confidential', 'read_back',
                              'marker_lookup', 'batch_read'})

    #: A `TrackerFailure` every call answers with, when no connection could serve (`registry.get_tracker`).
    _unavailable = None

    def __init__(self, settings_service=None, *, connection=None, unavailable=None):
        """Built from a connection (`registry.get_tracker_for`), or -- the INTG-02 shape, kept for its callers -- from
        `settings_service`, which builds the GitLab the legacy settings name (the bridge's rule: the saved connection
        that took the `GITLAB_URL` host, else the virtual one). `unavailable`, a `TrackerFailure`, is an adapter that
        answers every call with it and calls nobody (`registry.get_tracker` found no connection to use)."""
        from services.gitlab_service import GitLabService
        self._unavailable = unavailable
        if unavailable is not None:
            self._gl = None
            self._token = None
            return
        if connection is None and settings_service is None:
            from services.settings_service import SettingsService
            settings_service = SettingsService()
        default_url = None
        if connection is None:
            from flask import current_app, has_app_context
            default_url = current_app.config.get('GITLAB_URL') if has_app_context() else None
        self._gl = GitLabService(settings_service=settings_service, default_url=default_url, connection=connection)
        self._token = self._gl.get_app_token()

    @property
    def connection(self):
        """The connection the calls go through (saved or virtual), or None."""
        return self._gl.connection() if self._gl is not None else None

    @property
    def connection_id(self):
        """The saved connection's id, for `issue_link.connection_id`; None for the legacy (virtual) connection."""
        connection = self.connection
        return None if connection is None or connection.legacy else connection.id

    @property
    def connection_key(self):
        """The pacing key of the connection (`registry.connection_key`)."""
        from services.issue_tracker.registry import adapter_connection_key
        return adapter_connection_key('gitlab', self.connection, self.connection_id)

    def create_issue(self, project_ref, title, description, labels=None, assignee_email=None,
                     start_date=None, due_date=None):
        """`description` is Markdown, sent as it is: the default body is `render.IssueBody.to_markdown()`
        (`issue_creation_service.default_description`, INTG-05 part E) with the marker from `embed_marker`; an edited
        body is the person's own Markdown."""
        if self._unavailable is not None:
            return False, {'error': self._unavailable}
        assignee_ids = []
        if assignee_email:
            uid = self._gl.get_user_by_email(self._token, assignee_email)
            if uid:
                assignee_ids = [uid]
        ok, result = self._gl.create_issue(
            self._token, project_ref, title, description,
            labels=labels or ['Vulnerability', 'Security'],
            assignee_ids=assignee_ids,
            start_date=start_date,
            due_date=due_date,
            confidential=CONFIDENTIAL_ISSUES,
        )
        if not ok:
            return False, {'error': result}
        return True, _issue_result(result)

    def find_issues_by_marker(self, project_ref, marker, created_after=None):
        if self._unavailable is not None:
            return False, str(self._unavailable)
        ok, result = self._gl.find_issues_by_marker(self._token, project_ref, marker, created_after=created_after)
        if not ok:
            return False, str(result)
        return True, [_issue_result(issue) for issue in result]

    # The service's failure is a `TrackerFailure` (INTG-02 part C); it is passed on as it is, so its class arrives.
    def close_issue(self, project_ref, issue_number, reason=None):
        if self._unavailable is not None:
            return False, self._unavailable
        ok, result = self._gl.close_issue(self._token, project_ref, issue_number)
        return ok, '' if ok else result

    def reopen_issue(self, project_ref, issue_number):
        if self._unavailable is not None:
            return False, self._unavailable
        ok, result = self._gl.reopen_issue(self._token, project_ref, issue_number)
        return ok, '' if ok else result

    def update_issue_due_date(self, project_ref, issue_number, due_date):
        if self._unavailable is not None:
            return False, self._unavailable
        ok, result = self._gl.update_issue_due_date(self._token, project_ref, issue_number, due_date)
        return ok, '' if ok else result

    def add_comment(self, project_ref, issue_number, body):
        if self._unavailable is not None:
            return False, self._unavailable
        ok, result = self._gl.create_issue_note(self._token, project_ref, issue_number, body)
        return ok, '' if ok else result

    @staticmethod
    def _state_of(issue):
        """The poll's state dict for a GitLab issue document (INTG-09 part A1). GitLab has no reason field, so there
        is no `detail`, except `moved` for an issue GitLab closed because it was moved to another project
        (`moved_to_id`; the new issue's project is not in the document); `changed_at` is `closed_at` for a closed
        issue, else `updated_at`."""
        issue = issue or {}
        closed = issue.get('state') == 'closed'
        return {'state': 'closed' if closed else 'opened',
                'detail': 'moved' if issue.get('moved_to_id') else None,
                'changed_at': (issue.get('closed_at') if closed else None) or issue.get('updated_at'),
                'moved_to': None}

    def get_issue_state(self, project_ref, issue_number):
        if self._unavailable is not None:
            return False, self._unavailable
        ok, result = self._gl.get_issue(self._token, project_ref, issue_number)
        if not ok:
            return False, result
        return True, self._state_of(result)

    def get_issue_states(self, project_ref, numbers, *, max_requests=None):
        """One `GET /projects/:id/issues?iids[]=...&state=all` for up to 100 issues (INTG-09 part A1, `batch_read`);
        an iid GitLab does not return (deleted, or moved away) is absent from the answer."""
        if self._unavailable is not None:
            return False, self._unavailable
        ok, result = self._gl.list_issues_by_iids(self._token, project_ref, numbers)
        if not ok:
            return False, result
        return True, {str(issue.get('iid')): self._state_of(issue) for issue in result if issue.get('iid') is not None}

    def is_configured(self):
        return self._unavailable is None and bool(self._token) and self._gl.is_configured('issues')

    def target_exists(self, project_ref):
        if self._unavailable is not None:
            return None
        return self._gl.project_exists(self._token, project_ref)

    def get_user_by_email(self, email):
        if self._unavailable is not None:
            return None
        return self._gl.get_user_by_email(self._token, email)

    def find_user_by_email(self, email):
        """{'id', 'username'} of the GitLab user with exactly this e-mail, or None (ISSUE-ASSIGN-01)."""
        if self._unavailable is not None:
            return None
        return self._gl.find_user_by_email(self._token, email)

    def update_issue_assignees(self, project_ref, issue_number, user_ids):
        """Sets the issue's assignees; (ok, '' or the failure)."""
        if self._unavailable is not None:
            return False, self._unavailable
        ok, result = self._gl.update_issue_assignees(self._token, project_ref, issue_number, user_ids)
        return ok, '' if ok else result

    def get_issue_document(self, project_ref, issue_number):
        """The issue as GitLab has it: (True, the document) or (False, the failure)."""
        if self._unavailable is not None:
            return False, self._unavailable
        return self._gl.get_issue(self._token, project_ref, issue_number)

    def build_issue_url(self, project_ref, issue_number):
        base = self._gl.gitlab_url if self._gl is not None else ''
        return f"{base}/{project_ref}/-/issues/{issue_number}" if base else ""
