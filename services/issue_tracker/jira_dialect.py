"""services/issue_tracker/jira_dialect.py -- what differs between Jira Cloud and Jira Data Center (INTG-06 part B, D3).

`JiraTrackerService` is one class for both; it holds a dialect, chosen by its connection (`dialect_of`), and asks it
for the few things the two REST APIs do differently. Everything else -- the paths (`/issue`, `/issue/{key}/transitions`,
`/issue/createmeta/{key}/issuetypes[/{id}]`, `/project/{key}/statuses`, `/myself`, `/serverInfo`), the transition
documents, the status category keys (`new`, `indeterminate`, `done`) and the workflow engine -- is shared.

| | Cloud (REST v3) | Data Center (REST v2) |
|---|---|---|
| API address | `<site>/rest/api/3` | `<address with its context path>/rest/api/2` |
| Credential | `basic_email_token` | `pat` (`Authorization: Bearer`, Jira 8.14+, K21 a) |
| Body and comments | ADF (`render.to_adf`, `markdown_to_adf`) | wiki markup (`render.to_wiki`, `markdown_to_wiki`) |
| A user | `{"accountId": ...}` | `{"name": ...}` (`key` is never used, D10) |
| User search | `user/assignable/search?query=` | `user/assignable/search?username=` |
| Marker search | `POST /search/jql`, `nextPageToken` | `POST /search`, `startAt` and `total` (D11) |
| Many issues by key (the poll, INTG-09 A2) | `POST /issue/bulkfetch`, 100 keys | `POST /search` with `key in (...)`, `startAt` pages |
| Unavailable transitions | `includeUnavailableTransitions=true` | not offered: no diagnosis (D5) |
| Rate limit | `Retry-After`, `RateLimit-Reason` | `X-RateLimit-Limit/Remaining/Interval-Seconds/FillRate`, `retry-after` (D13) |

A legacy `JIRA_URL` connection keeps the Cloud dialect whatever its host: its links were opened with v3 and ADF before
INTG-06, and their requests do not change. A saved `self_hosted` connection is Data Center.
"""
from services.integrations.providers import SELF_HOSTED

CLOUD_NAME = 'cloud'
DATA_CENTER_NAME = 'data_center'


class CloudDialect:
    """Jira Cloud, REST v3."""

    name = CLOUD_NAME
    label = 'Jira Cloud'
    #: The user field a transition screen's user value and an assignee carry.
    user_key = 'accountId'
    search_path = '/search/jql'
    #: Whether `POST /issue/bulkfetch` exists (INTG-09 part A2, the poll's batch read): Cloud's v3 has it; Data Center
    #: reads many issues by key with a JQL search (`key in (...)`) instead.
    bulk_fetch = True
    #: The test's "a project is visible" request: (path, params).
    project_probe = ('/project/search', {'maxResults': 1})
    #: Whether `includeUnavailableTransitions` exists (the refusal diagnosis, the dry run).
    lists_unavailable_transitions = True

    # -- bodies -----------------------------------------------------------------------------------------------------

    @staticmethod
    def issue_body(body):
        """The description of an `IssueBody`."""
        return body.to_adf()

    @staticmethod
    def markdown_body(text, *, link_prefix, marker=None):
        """The description (or a comment) from Markdown a person or the sync wrote."""
        from services.issue_tracker import render
        return render.markdown_to_adf(text, link_prefix=link_prefix, marker=marker)

    @staticmethod
    def body_text(description):
        """The plain text of a description as Jira answers it (the marker search reads it)."""
        from services.issue_tracker import render
        return render.adf_text(description) if isinstance(description, dict) else str(description or '')

    # -- people -----------------------------------------------------------------------------------------------------

    def user_ref(self, user_id):
        return {self.user_key: str(user_id)}

    @staticmethod
    def assignable_params(project_key, email):
        return {'project': project_key, 'query': email, 'maxResults': 5}

    def user_id(self, user):
        return str(user.get(self.user_key) or '') if isinstance(user, dict) else ''

    # -- search -----------------------------------------------------------------------------------------------------

    @staticmethod
    def search_payload(jql, fields, size, cursor):
        payload = {'jql': jql, 'fields': list(fields), 'maxResults': size}
        if cursor:
            payload['nextPageToken'] = cursor
        return payload

    @staticmethod
    def next_cursor(body, cursor):
        """The next page's cursor, or None for the last page."""
        token = body.get('nextPageToken')
        return None if not token or body.get('isLast') is True else token

    # -- rate limits ------------------------------------------------------------------------------------------------

    @staticmethod
    def rate_limit_facts(headers):
        """The rate limit a Data Center answer reports; Cloud's are read by `IntegrationHttp` (`Remaining`/`Reset`)."""
        return {}


class DataCenterDialect(CloudDialect):
    """Jira Data Center (and a Jira Server, the same API), REST v2."""

    name = DATA_CENTER_NAME
    label = 'Jira Data Center'
    user_key = 'name'
    search_path = '/search'
    bulk_fetch = False
    project_probe = ('/project', {'maxResults': 1})
    lists_unavailable_transitions = False

    @staticmethod
    def issue_body(body):
        return body.to_wiki()

    @staticmethod
    def markdown_body(text, *, link_prefix, marker=None):
        from services.issue_tracker import render
        return render.markdown_to_wiki(text, link_prefix=link_prefix, marker=marker)

    @staticmethod
    def assignable_params(project_key, email):
        # Data Center's `username` matches the user name, the e-mail or the display name [J14].
        return {'project': project_key, 'username': email, 'maxResults': 5}

    @staticmethod
    def search_payload(jql, fields, size, cursor):
        return {'jql': jql, 'fields': list(fields), 'maxResults': size, 'startAt': int(cursor or 0)}

    @staticmethod
    def next_cursor(body, cursor):
        """`startAt` of the next page: `startAt` plus the issues answered, while that is below `total`."""
        issues = body.get('issues') if isinstance(body.get('issues'), list) else []
        start = body.get('startAt') if isinstance(body.get('startAt'), int) else int(cursor or 0)
        total = body.get('total')
        following = start + len(issues)
        if not issues or not isinstance(total, int) or isinstance(total, bool) or following >= total:
            return None
        return following

    @staticmethod
    def rate_limit_facts(headers):
        """Data Center's token bucket (D13, [J16]): what the answer said of it, as numbers; {} when it said nothing
        (rate limiting is off unless the administrator turned it on)."""
        from services.integrations.http import header_value
        facts = {}
        for key, header in (('limit', 'X-RateLimit-Limit'), ('remaining', 'X-RateLimit-Remaining'),
                            ('interval', 'X-RateLimit-Interval-Seconds'), ('fill_rate', 'X-RateLimit-FillRate')):
            value = header_value(headers, header)
            try:
                facts[key] = int(str(value).strip()) if value is not None else None
            except ValueError:
                facts[key] = None
        return {key: value for key, value in facts.items() if value is not None}


CLOUD = CloudDialect()
DATA_CENTER = DataCenterDialect()


def dialect_of(connection):
    """The dialect a connection speaks: Data Center for a saved `self_hosted` Jira connection, Cloud otherwise (a
    Cloud connection, and the legacy `JIRA_URL` connection whatever its host)."""
    if connection is None or getattr(connection, 'legacy', False):
        return CLOUD
    return DATA_CENTER if getattr(connection, 'edition', None) == SELF_HOSTED else CLOUD
