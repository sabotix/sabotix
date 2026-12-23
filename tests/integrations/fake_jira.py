"""INTG-05 part C test helper: a Jira Cloud-shaped HTTP server on 127.0.0.1 (plan §6 Parça C; K2 a: fakes and recorded
answers only, no real Jira).

Built on `FakeGitLabServer` (its thread, free port, optional TLS, `seen` log, scripted answers with `on`, clean
shutdown). Its REST v3 answers come from the server's own state, in the shapes of
`tests/fixtures/integrations/jira/*.json` (Atlassian's documentation examples, every value made up):

- Every request needs `Authorization: Basic <e-mail:API token>` for one of `accounts` (e-mail -> token); anything else
  is Jira's 401.
- `GET /myself`, `GET /serverInfo`.
- `GET /project/search` (INTG-06 part C: a paged list of the projects, `values`), `GET /project/{key}`, `GET /project/{key}/statuses`, `GET /issue/createmeta/{key}/issuetypes` and
  `.../issuetypes/{id}` (`startAt`/`maxResults` pages; `createmeta_page` caps a page so paging can be tested).
- `POST /issue`: checks the project, the issue type id (or the name `Bug`), every required field of the type without a
  default, a priority name the type's screen offers (Jira answers 400 for any other), a security level it offers. The
  issue starts in To Do.
- `GET /issue/{key}` (`fields=status`), `PUT /issue/{key}` (`duedate`), `POST /issue/{key}/comment`.
- `GET /issue/{key}/transitions?expand=transitions.fields` and `POST .../transitions` from the project's workflow:
  `simple` (Done needs nothing), `resolution` (its Done transition requires `resolution`, no default: a post without
  it is 400) or `no_todo` (reopening only goes to In Progress). Status categories are Cloud's keys (`new`,
  `indeterminate`, `done`). INTG-06 part A adds `required_field` (Close requires `resolution` and the custom field
  `Affected service`), `review` (no direct Done: To Do -> In Review -> Done) and `hidden` (the Done transition fails a
  workflow condition: listed only with `includeUnavailableTransitions=true`, as `isAvailable: false`, and refused when
  posted). Part A3 adds `option_fields` (Close also requires `Impact`, a select, `Fix versions`, an array of versions,
  and `Reviewer`, a user picker with no listed values; a posted option id must be one of the field's `allowedValues`).
  A posted `resolution` must be one of the field's `allowedValues` ids and is kept on the issue; reopening
  does not clear it (no post function), so `PUT /issue/{key}` with `resolution: null` is what clears it.
- `POST /issue/{key}/remotelink`: upserted by `globalId` (201 when new, 200 when updated), kept in `remote_links`.
- `GET /user/assignable/search?project=&query=`: the `users` whose e-mail contains the query; a user whose e-mail is
  hidden (the Cloud default) is found but answered without `emailAddress`.
- `POST /search/jql`: the project's issues whose description text contains the quoted phrase (a substring, so
  `secops-finding:41` also finds `secops-finding:412`: the caller's whole-token check is what is tested), or -- for
  `created >= -<n>m` -- all of them, in pages of `maxResults` with an opaque `nextPageToken`, `isLast`, and no
  `total`.

INTG-09 part A2 (the tracker poll's batch read):

- `POST /issue/bulkfetch` (Cloud only; Data Center has no such path): `issueIdsOrKeys` (more than 100 is 400) answered
  `{issues, issueErrors}`; a key or id the server does not know is left out of `issues`, and an old key of a moved issue
  (`move_issue`) answers the issue under its new key. Only the requested `fields` are given.
- `POST /search` and `/search/jql` with `key in (A-1, B-2)`: the listed issues (old keys of moved issues included),
  paged by `maxResults`, capped by `search_page_cap`; an unknown key is 400 `An issue with key 'X' does not exist for field
  'key'.`, as Jira's JQL answers one.
- `close_directly(key, resolution, ...)` puts an issue in Done with `resolution`, `resolutiondate` and
  `statuscategorychangedate` (`add_issue(..., changed=...)` sets the last one), which the answers carry when asked for.

Errors (429 with `Retry-After` and `RateLimit-Reason`, 400, 404) are scripted with `on(...)`, which wins over the
built-in answer for its method and path. Nothing here reaches another host.

INTG-06 part B adds a Jira Data Center mode (`mode='data_center'`, plan §3.12, D16), answered from
`tests/fixtures/integrations/jira/dc/*.json` (the DC 9.17 reference's shapes, the status category keys corrected):

- Every path is under `<context_path>/rest/api/2` (`context_path='/jira'`: the address of a Jira behind a context path).
- `Authorization: Bearer <PAT>` for one of `pats`; anything else is 401. `GET /serverInfo` answers without a credential
  (`deploymentType: DataCenter`, `version` and `versionNumbers` from `version`), and 401 for a wrong one.
- `description` and a comment's `body` must be text (wiki markup): an ADF document is 400 "Operation value must be a
  string". A user is `{"name": ...}`; an assignee with an `accountId` is 400.
- `GET /user/assignable/search` needs `username=` (Data Center has no `query=`), and answers `name`/`key` users.
- `POST /search` pages with `startAt`, `maxResults` and `total` (`/search/jql` does not exist there).
- createmeta pages are `values` with `isLast`; `GET /project` is a list of every project.
- Transitions have no `isAvailable`: `includeUnavailableTransitions` is ignored and a transition a condition hides is
  never listed. The resolution field offers Data Center's defaults (`Fixed`, `Won't Fix`, ..., `Done`).
- `rate_headers`, when set, are sent with every answer (`X-RateLimit-Limit`, `-Remaining`, `-Interval-Seconds`,
  `-FillRate`); a 429 is scripted with `on(...)` and `retry-after`.

INTG-06 part C adds the Atlassian API gateway's shape (`cloud_id='<uuid>'`, plan §3.7, D15): the REST API v3 lives under
`/ex/jira/<cloud id>/rest/api/3` (what `https://api.atlassian.com/ex/jira/<cloudId>/rest/api/3` is, served locally), and
the site answers `GET /_edge/tenant_info` -> `{"cloudId": ...}` without a credential. `scopes`, when set, are the scopes
the token holds: `GET /myself` and the user search need `read:jira-user`, every other read `read:jira-work`, every write
`write:jira-work`, `GET /serverInfo` none. A request outside the scopes is answered as the gateway answers one
(`scope_answer='plain'`: 401 `Unauthorized; scope does not match`, no scope named, from Atlassian's community reports;
`'named'`: 403 with an `errorMessages` line that names the scope -- the shape of that line is a guess, so the adapter
reads any `scope:name`-looking token in a scope message and nothing else).
"""
import base64
import copy
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

from tests.integrations.fake_gitlab import FakeGitLabServer, Seen

FIXTURES = Path(__file__).resolve().parent.parent / 'fixtures' / 'integrations' / 'jira'
PREFIX = '/rest/api/3'
DC_PREFIX = '/rest/api/2'
GATEWAY_PREFIX = '/ex/jira'
CLOUD, DATA_CENTER = 'cloud', 'data_center'

STATUSES = {
    'To Do': {'id': '10000', 'category': 'new', 'category_name': 'To Do'},
    'In Progress': {'id': '3', 'category': 'indeterminate', 'category_name': 'In Progress'},
    'Done': {'id': '10001', 'category': 'done', 'category_name': 'Done'},
    'In Review': {'id': '10005', 'category': 'indeterminate', 'category_name': 'In Progress'},
}
RESOLUTION_FIELD = None     # filled from the fixture on first use

#: INTG-06 part A: a required custom field on a transition screen (a text field, no default).
AFFECTED_SERVICE = {'required': True, 'hasDefaultValue': False, 'name': 'Affected service', 'key': 'customfield_10432',
                    'schema': {'type': 'string', 'customId': 10432,
                               'custom': 'com.atlassian.jira.plugin.system.customfieldtypes:textfield'},
                    'operations': ['set']}

#: INTG-06 part A3: required option-like screen fields, with the `allowedValues` Jira lists for them: a single select, a
#: multi-version picker, and a user picker that lists none (a field without `allowed`).
IMPACT = {'required': True, 'hasDefaultValue': False, 'name': 'Impact', 'key': 'customfield_10500',
          'schema': {'type': 'option', 'custom': 'com.atlassian.jira.plugin.system.customfieldtypes:select',
                     'customId': 10500},
          'operations': ['set'],
          'allowedValues': [{'id': '10600', 'value': 'Low'}, {'id': '10601', 'value': 'Medium'},
                            {'id': '10602', 'value': 'High'}]}
FIX_VERSIONS = {'required': True, 'hasDefaultValue': False, 'name': 'Fix versions', 'key': 'fixVersions',
                'schema': {'type': 'array', 'items': 'version', 'system': 'fixVersions'}, 'operations': ['set', 'add'],
                'allowedValues': [{'id': '10700', 'name': '1.0'}, {'id': '10701', 'name': '1.1'},
                                  {'id': '10702', 'name': '2.0'}]}
REVIEWER = {'required': True, 'hasDefaultValue': False, 'name': 'Reviewer', 'key': 'customfield_10503',
            'schema': {'type': 'user', 'custom': 'com.atlassian.jira.plugin.system.customfieldtypes:userpicker',
                       'customId': 10503},
            'operations': ['set']}
OPTION_FIELDS = {'customfield_10500': IMPACT, 'fixVersions': FIX_VERSIONS, 'customfield_10503': REVIEWER}

#: Workflows: status -> [(transition id, name, target status, requires resolution[, options])]. `options` (INTG-06):
#: `fields` (more required screen fields, by id) and `unavailable` (fails a workflow condition for this account).
WORKFLOWS = {
    'simple': {
        'To Do': [('21', 'Start progress', 'In Progress', False), ('31', 'Done', 'Done', False)],
        'In Progress': [('11', 'Stop progress', 'To Do', False), ('31', 'Done', 'Done', False)],
        'Done': [('41', 'Reopen', 'To Do', False)],
    },
    'resolution': {
        'To Do': [('51', 'Resolve', 'Done', True)],
        'In Progress': [('51', 'Resolve', 'Done', True)],
        'Done': [('41', 'Reopen', 'To Do', False)],
    },
    'no_todo': {
        'To Do': [('31', 'Done', 'Done', False)],
        'In Progress': [('31', 'Done', 'Done', False)],
        'Done': [('61', 'Back to work', 'In Progress', False)],
    },
    'required_field': {
        'To Do': [('71', 'Close', 'Done', True, {'fields': {'customfield_10432': AFFECTED_SERVICE}})],
        'In Progress': [('71', 'Close', 'Done', True, {'fields': {'customfield_10432': AFFECTED_SERVICE}})],
        'Done': [('41', 'Reopen', 'To Do', False)],
    },
    'option_fields': {
        'To Do': [('72', 'Close', 'Done', True, {'fields': OPTION_FIELDS})],
        'In Progress': [('72', 'Close', 'Done', True, {'fields': OPTION_FIELDS})],
        'Done': [('41', 'Reopen', 'To Do', False)],
    },
    'review': {
        'To Do': [('21', 'Start review', 'In Review', False)],
        'In Review': [('81', 'Approve', 'Done', True), ('12', 'Send back', 'To Do', False)],
        'Done': [('41', 'Reopen', 'To Do', False)],
    },
    'hidden': {
        'To Do': [('21', 'Start progress', 'In Progress', False), ('31', 'Done', 'Done', False, {'unavailable': True})],
        'In Progress': [('31', 'Done', 'Done', False, {'unavailable': True})],
        'Done': [('41', 'Reopen', 'To Do', False)],
    },
}


def _step_options(step):
    return step[4] if len(step) > 4 else {}


def fixture(name):
    return json.loads((FIXTURES / f'{name}.json').read_text(encoding='utf-8'))


def dc_fixture(name):
    """A Data Center answer (`fixtures/integrations/jira/dc/`)."""
    return json.loads((FIXTURES / 'dc' / f'{name}.json').read_text(encoding='utf-8'))


def text_of(description):
    """The text of a description as either edition stores it (ADF on Cloud, wiki text on Data Center)."""
    return description if isinstance(description, str) else adf_text(description)


def status_document(name):
    status = STATUSES[name]
    return {'self': f'https://acme.atlassian.net/rest/api/3/status/{status["id"]}', 'name': name, 'id': status['id'],
            'statusCategory': {'key': status['category'], 'name': status['category_name']}}


def adf_text(node):
    if isinstance(node, list):
        return ''.join(adf_text(item) for item in node)
    if not isinstance(node, dict):
        return ''
    if node.get('type') == 'text':
        return str(node.get('text') or '')
    return adf_text(node.get('content') or []) + ('\n' if node.get('type') not in ('doc', None) else '')


class FakeJiraServer(FakeGitLabServer):
    """A Jira Cloud REST v3 (or, with `mode='data_center'`, Jira Data Center REST v2) stand-in on 127.0.0.1 for one
    test; see the module docstring."""

    def __init__(self, *, tls=None, accounts=None, createmeta_page=None, users=None, mode=CLOUD, context_path='',
                 pats=(), version='10.3.4', cloud_id=None, scopes=None, scope_answer='plain', search_page_cap=None):
        super().__init__(tls=tls)
        self.search_page_cap = search_page_cap      # INTG-09 part A2: the most issues a search page holds
        self.mode = mode
        self.cloud_id = cloud_id            # the gateway shape (INTG-06 part C)
        self.scopes = None if scopes is None else set(scopes)
        self.scope_answer = scope_answer
        self.context_path = str(context_path or '').rstrip('/')
        self.pats = set(pats)
        self.version = version
        self.accounts = dict(accounts or {})
        self.createmeta_page = createmeta_page
        self.projects = {}
        self.issues = {}            # key -> issue document (with '_project', '_status', '_comments', '_created')
        self.remote_links = {}      # (issue key, globalId) -> link body
        self.users = list(users or [])
        self.transition_posts = []  # (issue key, transition id, body)
        self.rate_headers = {}      # Data Center's bucket headers, sent with every answer when set

    @property
    def dc(self):
        return self.mode == DATA_CENTER

    @property
    def prefix(self):
        if self.cloud_id:
            return f'{GATEWAY_PREFIX}/{self.cloud_id}{PREFIX}'
        return f'{self.context_path}{DC_PREFIX}' if self.dc else PREFIX

    @property
    def web_url(self):
        """The connection's address: the server with its context path (Data Center)."""
        return f'{self.url}{self.context_path}'

    @property
    def api_url(self):
        return f'{self.url}{self.prefix}'

    # -- state ------------------------------------------------------------------------------------------------------

    def add_project(self, key, *, project_id=None, name='Security', workflow='simple', issue_types=None,
                    fields=None, statuses=None):
        """A project the server knows. `issue_types` defaults to the fixture's four; `fields` maps an issue type id
        to its create fields (Bug's and Incident's from the fixtures by default, the others Bug's)."""
        project = dc_fixture('project') if self.dc else fixture('project')
        project.update({'id': str(project_id or 10200 + len(self.projects)), 'key': key, 'name': name})
        if self.dc:
            types = issue_types if issue_types is not None else dc_fixture('createmeta_issuetypes')['values']
            bug = dc_fixture('createmeta_fields_bug')['values']
            by_type = {'10004': bug, '10002': bug, '10010': fixture('createmeta_fields_incident')['fields']}
        else:
            types = issue_types if issue_types is not None else fixture('createmeta_issuetypes')['issueTypes']
            by_type = {'10004': fixture('createmeta_fields_bug')['fields'],
                       '10002': fixture('createmeta_fields_bug')['fields'],
                       '10010': fixture('createmeta_fields_incident')['fields']}
        by_type.update(fields or {})
        with self._lock:
            self.projects[key] = {'project': project, 'workflow': workflow, 'types': types, 'fields': by_type,
                                  'statuses': statuses if statuses is not None else fixture('project_statuses')}
        return project

    def add_user(self, email, *, visible=True, name=None):
        if self.dc:
            # Data Center: `name` and `key`; a hidden e-mail is the "User email visibility" setting's mask.
            user = copy.deepcopy(dc_fixture('user'))
            user['name'] = email.split('@')[0]
            user['key'] = f'JIRAUSER{10200 + len(self.users) + 1}'
            user['displayName'] = name or email.split('@')[0]
            user['_email'] = email
            user['emailAddress'] = email if visible else email.replace('@', ' at ').replace('.', ' dot ')
            self.users.append(user)
            return user
        user = copy.deepcopy(fixture('user_visible' if visible else 'user_hidden'))
        user['accountId'] = f'712020:{len(self.users) + 1:08d}-1111-2222-3333-444455556666'
        user['displayName'] = name or email.split('@')[0]
        user['_email'] = email
        if visible:
            user['emailAddress'] = email
        self.users.append(user)
        return user

    def add_issue(self, project, *, status='To Do', description_text='', key=None, created=None, changed=None):
        """An issue straight into the store (for the read, transition and search tests)."""
        with self._lock:
            number = len([k for k in self.issues if k.startswith(f'{project}-')]) + 1
            key = key or f'{project}-{number}'
            issue_id = str(10000 + len(self.issues) + 1)
            created = created or (datetime(2026, 10, 1, tzinfo=timezone.utc) + timedelta(minutes=len(self.issues)))
            description = (description_text or 'body') if self.dc else {'type': 'doc', 'version': 1, 'content': [
                {'type': 'paragraph', 'content': [{'type': 'text', 'text': description_text or 'body'}]}]}
            self.issues[key] = {
                'id': issue_id, 'key': key, '_project': project, '_status': status, '_comments': [],
                'fields': {'summary': 'T', 'description': description,
                           'created': created.strftime('%Y-%m-%dT%H:%M:%S.000+0000')},
            }
            if changed is not None:
                self.issues[key]['_changed'] = changed
        return key

    def issue(self, key):
        with self._lock:
            return self.issues.get(key) or next((i for i in self.issues.values() if key in i.get('_aliases', ())), None)

    def move_issue(self, key, new_key):
        """Jira moved the issue to another project (or renamed its project): it has `new_key` now, and the old key still
        finds it (INTG-09 part A2)."""
        with self._lock:
            issue = self.issues.pop(key)
            issue['key'] = new_key
            issue['_project'] = new_key.rsplit('-', 1)[0]
            issue.setdefault('_aliases', []).append(key)
            self.issues[new_key] = issue
        return new_key

    def close_directly(self, key, *, resolution='Fixed', at='2026-10-03T14:12:00.000+0000', status='Done'):
        """An issue closed in Jira itself: Done, its resolution, `resolutiondate` and `statuscategorychangedate`."""
        with self._lock:
            issue = self.issues[key]
            issue['_status'] = status
            issue['fields']['resolution'] = {'name': resolution} if resolution else None
            issue['_resolutiondate'] = at
            issue['_changed'] = at

    # -- answers ----------------------------------------------------------------------------------------------------

    @staticmethod
    def _error(status, messages=(), errors=None):
        return status, {'errorMessages': list(messages), 'errors': dict(errors or {})}, {}

    def _authorised(self, headers):
        value = headers.get('authorization') or ''
        if self.dc:
            return value.startswith('Bearer ') and value[len('Bearer '):] in self.pats
        if not value.startswith('Basic '):
            return False
        try:
            email, _, token = base64.b64decode(value[len('Basic '):]).decode('utf-8').partition(':')
        except ValueError:
            return False
        return bool(email) and self.accounts.get(email) == token

    def _page(self, items, query, list_key):
        start = int(query.get('startAt') or 0)
        size = int(query.get('maxResults') or 50)
        if self.createmeta_page:
            size = min(size, self.createmeta_page)
        page = items[start:start + size]
        if self.dc:
            # Data Center 8.4+: `values`, with `isLast` [J14].
            return 200, {'maxResults': size, 'startAt': start, 'total': len(items),
                         'isLast': start + size >= len(items), 'values': page}, {}
        return 200, {'maxResults': size, 'startAt': start, 'total': len(items), list_key: page}, {}

    def _resolution_field(self):
        global RESOLUTION_FIELD
        if self.dc:
            return dc_fixture('transitions_resolution')['transitions'][0]['fields']['resolution']
        if RESOLUTION_FIELD is None:
            RESOLUTION_FIELD = fixture('transitions_resolution')['transitions'][0]['fields']['resolution']
        return RESOLUTION_FIELD

    def _transitions_of(self, issue, *, unavailable=False):
        if self.dc:
            unavailable = False     # Data Center has no includeUnavailableTransitions: a hidden one is not listed
        resolution_field = self._resolution_field()
        workflow = WORKFLOWS[self.projects[issue['_project']]['workflow']]
        found = []
        for step in workflow.get(issue['_status'], []):
            transition_id, name, target, resolution = step[:4]
            options = _step_options(step)
            if options.get('unavailable') and not unavailable:
                continue
            fields = {'resolution': copy.deepcopy(resolution_field)} if resolution else {}
            fields.update(copy.deepcopy(options.get('fields') or {}))
            document = copy.deepcopy(fixture('transitions_simple')['transitions'][1])
            document.update({'id': transition_id, 'name': name, 'hasScreen': bool(fields), 'fields': fields,
                             'isAvailable': not options.get('unavailable'),
                             'isConditional': bool(options.get('unavailable'))})
            document['to'] = status_document(target)
            if self.dc:
                for key in ('hasScreen', 'isAvailable', 'isConditional', 'isGlobal', 'isInitial', 'isLooped'):
                    document.pop(key, None)
                document['opsbarSequence'] = 10 * (len(found) + 1)
            found.append(document)
        return found

    def _create(self, payload):
        fields = (payload or {}).get('fields') or {}
        key = ((fields.get('project') or {}).get('key') or '')
        project = self.projects.get(key)
        if project is None:
            return self._error(400, errors={'project': 'valid project is required'})
        issuetype = fields.get('issuetype') or {}
        types = project['types']
        chosen = next((t for t in types if issuetype.get('id') and t['id'] == str(issuetype['id'])), None) or next(
            (t for t in types if issuetype.get('name') and t['name'] == issuetype['name']), None)
        if chosen is None or chosen.get('subtask'):
            return self._error(400, errors={'issuetype': 'Specify a valid issue type'})
        screen = {item['fieldId']: item for item in project['fields'].get(chosen['id'], [])}
        for field_id, item in screen.items():
            if item.get('required') and not item.get('hasDefaultValue') and field_id not in fields:
                return self._error(400, errors={field_id: f"{item.get('name')} is required."})
        if 'priority' in fields:
            allowed = [value['name'] for value in (screen.get('priority') or {}).get('allowedValues') or []]
            if 'priority' not in screen:
                return self._error(400, errors={'priority': "Field 'priority' cannot be set. It is not on the "
                                                            "appropriate screen, or unknown."})
            if fields['priority'].get('name') not in allowed:
                return self._error(400, errors={'priority': 'Specify the Priority (name) in the string format'})
        if 'security' in fields:
            allowed = [value['id'] for value in (screen.get('security') or {}).get('allowedValues') or []]
            if fields['security'].get('id') not in allowed:
                return self._error(400, errors={'security': 'Security level is not valid.'})
        for label in fields.get('labels') or []:
            if re.search(r'\s', label):
                return self._error(400, errors={'labels': 'The label cannot contain spaces.'})
        if self.dc and 'description' in fields and not isinstance(fields['description'], str):
            return self._error(400, errors={'description': 'Operation value must be a string'})
        if self.dc and 'assignee' in fields:
            assignee = fields['assignee'] or {}
            wanted = 'name'
            if set(assignee) != {wanted} or not any(user.get(wanted) == assignee[wanted] for user in self.users):
                return self._error(400, errors={'assignee': f"User '{assignee}' does not exist."})
        with self._lock:
            number = len([k for k in self.issues if k.startswith(f'{key}-')]) + 1
            issue_key = f'{key}-{number}'
            issue_id = str(10000 + len(self.issues) + 1)
            stored = dict(fields)
            stored['created'] = (datetime(2026, 10, 4, tzinfo=timezone.utc)
                                 + timedelta(minutes=len(self.issues))).strftime('%Y-%m-%dT%H:%M:%S.000+0000')
            self.issues[issue_key] = {'id': issue_id, 'key': issue_key, '_project': key, '_status': 'To Do',
                                      '_comments': [], 'fields': stored}
        answer = fixture('create_issue')
        answer.update({'id': issue_id, 'key': issue_key, 'self': f'{self.api_url}/issue/{issue_id}'})
        answer.pop('transition', None)
        return 201, answer, {}

    def _issue_answer(self, issue, only=None):
        document = {'id': issue['id'], 'key': issue['key'], 'self': f"{self.api_url}/issue/{issue['id']}",
                    'fields': dict(issue['fields'])}
        document['fields']['status'] = status_document(issue['_status'])
        document['fields'].setdefault('project', {'key': issue['_project']})
        document['fields'].setdefault('issuetype', {'id': '10004', 'name': 'Bug'})
        document['fields'].setdefault('resolution', None)
        if issue.get('_resolutiondate'):
            document['fields']['resolutiondate'] = issue['_resolutiondate']
        if issue.get('_changed'):
            document['fields']['statuscategorychangedate'] = issue['_changed']
        if only is not None:
            # The poll asks for the fields it reads (INTG-09 part A2): nothing else is sent.
            document['fields'] = {name: value for name, value in document['fields'].items() if name in only}
        return document

    def _bulkfetch(self, payload):
        """`POST /issue/bulkfetch` (Cloud): up to 100 ids or keys; the ones the server does not know are left out."""
        wanted = (payload or {}).get('issueIdsOrKeys')
        if not isinstance(wanted, list) or not wanted or not all(isinstance(item, str) for item in wanted):
            return self._error(400, ["issueIdsOrKeys must be a list of ids or keys."])
        if len(wanted) > 100:
            return self._error(400, ['The number of issues requested exceeds the limit of 100.'])
        only = set((payload or {}).get('fields') or []) or None
        found, errors = [], []
        for item in wanted:
            issue = self.issue(item) or next((i for i in self.issues.values() if i['id'] == item), None)
            if issue is None:
                errors.append({'id': item, 'elementErrors': {'errorMessages': ['Issue does not exist or you do not '
                                                                              'have permission to see it.'],
                                                             'errors': {}, 'status': 404}})
            elif all(issue is not seen for seen in found):
                found.append(issue)
        return 200, {'issues': [self._issue_answer(issue, only) for issue in found], 'issueErrors': errors}, {}

    def _search_keys(self, payload, keys):
        """`key in (...)` (INTG-09 part A2): the listed issues, an unknown key making the whole query a 400."""
        size = int((payload or {}).get('maxResults') or 50)
        if self.search_page_cap:
            size = min(size, self.search_page_cap)
        only = set((payload or {}).get('fields') or []) or None
        found = []
        for key in keys:
            issue = self.issue(key)
            if issue is None:
                return self._error(400, [f"An issue with key '{key}' does not exist for field 'key'."])
            if all(issue is not seen for seen in found):
                found.append(issue)
        start = int((payload or {}).get('startAt') or 0)
        token = (payload or {}).get('nextPageToken')
        if token and not self.dc:
            start = int(base64.b64decode(token).decode('ascii').split(':')[1])
        page = found[start:start + size]
        if self.dc:
            return 200, {'startAt': start, 'maxResults': size, 'total': len(found),
                         'issues': [self._issue_answer(issue, only) for issue in page]}, {}
        body = {'issues': [self._issue_answer(issue, only) for issue in page], 'isLast': start + size >= len(found)}
        if not body['isLast']:
            body['nextPageToken'] = base64.b64encode(f'page:{start + size}'.encode()).decode('ascii')
        return 200, body, {}

    def _search(self, payload):
        jql = str((payload or {}).get('jql') or '')
        listed = re.match(r'^\s*key\s+in\s*\(([^)]*)\)\s*$', jql, re.IGNORECASE)
        if listed:
            return self._search_keys(payload, [part.strip().strip('"') for part in listed.group(1).split(',')
                                               if part.strip()])
        project = re.search(r'project\s*=\s*"?([A-Z][A-Z0-9_]+)"?', jql)
        phrase = re.search(r'text\s*~\s*"\\"([^"\\]+)\\""', jql) or re.search(r'text\s*~\s*"([^"]+)"', jql)
        size = int((payload or {}).get('maxResults') or 50)
        start = 0
        token = (payload or {}).get('nextPageToken')
        if self.dc:
            start = int((payload or {}).get('startAt') or 0)
        elif token:
            start = int(base64.b64decode(token).decode('ascii').split(':')[1])
        recent = re.search(r'created\s*>=\s*-(\d+)m', jql)
        with self._lock:
            # A phrase search matches a substring; `created >= -<n>m` (the caller's listing) every issue of the
            # project (this server's issues all count as recent).
            matches = [issue for issue in self.issues.values()
                       if project and issue['_project'] == project.group(1)
                       and ((phrase and phrase.group(1) in text_of(issue['fields'].get('description')))
                            or (phrase is None and recent is not None))]
        matches.sort(key=lambda issue: issue['fields'].get('created') or '')
        page = matches[start:start + size]
        if self.dc:
            return 200, {'expand': 'names,schema', 'startAt': start, 'maxResults': size, 'total': len(matches),
                         'issues': [self._issue_answer(issue) for issue in page]}, {}
        body = {'issues': [self._issue_answer(issue) for issue in page], 'isLast': start + size >= len(matches)}
        if not body['isLast']:
            body['nextPageToken'] = base64.b64encode(f'page:{start + size}'.encode()).decode('ascii')
        return 200, body, {}

    def _server_info(self):
        info = dc_fixture('server_info')
        numbers = [int(part) for part in re.findall(r'\d+', self.version)[:3]]
        info.update(version=self.version, versionNumbers=numbers, baseUrl=self.web_url)
        return info

    @staticmethod
    def _required_scope(method, path):
        """The scope a gateway call needs (INTG-06 part C): None for `serverInfo`."""
        if path == '/serverInfo':
            return None
        if path == '/myself' or path.startswith('/user/'):
            return 'read:jira-user'
        reads = ('/search', '/search/jql', '/issue/bulkfetch')
        return 'read:jira-work' if method == 'GET' or path in reads else 'write:jira-work'

    def _scope_denied(self, method, path):
        needed = self._required_scope(method, path)
        if self.scopes is None or needed is None or needed in self.scopes:
            return None
        if self.scope_answer == 'named':
            return 403, {'errorMessages': [f'The API token is missing the required scope: {needed}'], 'errors': {}}, {}
        return 401, {'code': 401, 'message': 'Unauthorized; scope does not match'}, {}

    def _builtin(self, method, path, query, headers, payload):
        if self.cloud_id and method == 'GET' and path == '/_edge/tenant_info':
            return 200, {'cloudId': self.cloud_id}, {}      # the site answers it to anyone
        prefix = self.prefix
        if not path.startswith(prefix):
            return None
        path = path[len(prefix):]
        if self.dc and method == 'GET' and path == '/serverInfo' and not headers.get('authorization'):
            return 200, self._server_info(), {}       # Data Center answers it to anyone [J14]
        if not self._authorised(headers):
            return 401, {'errorMessages': ['Client must be authenticated to access this resource.'], 'errors': {}}, {}
        denied = self._scope_denied(method, path)
        if denied is not None:
            return denied
        if method == 'GET' and path == '/myself':
            return 200, dc_fixture('myself') if self.dc else fixture('myself'), {}
        if method == 'GET' and path == '/serverInfo':
            return 200, self._server_info() if self.dc else fixture('server_info'), {}
        if method == 'GET' and path == '/user/assignable/search':
            if self.dc and 'username' not in query:
                return self._error(400, ["The parameter 'username' is required."])
            text = str(query.get('username' if self.dc else 'query') or '').casefold()
            found = [{k: v for k, v in user.items() if k != '_email'} for user in self.users
                     if text and text in user['_email'].casefold()]
            return 200, found[:int(query.get('maxResults') or 50)], {}
        if self.dc and method == 'GET' and path == '/project':
            with self._lock:
                return 200, [project['project'] for project in self.projects.values()], {}
        if not self.dc and method == 'GET' and path == '/project/search':
            # Cloud's paged project list (INTG-06 part C: the scoped token's test reads one).
            with self._lock:
                found = [project['project'] for project in self.projects.values()]
            return self._page(found, query, 'values')
        if method == 'POST' and path == ('/search' if self.dc else '/search/jql'):
            return self._search(payload)
        if not self.dc and method == 'POST' and path == '/issue/bulkfetch':
            return self._bulkfetch(payload)
        if method == 'POST' and path == '/issue':
            return self._create(payload)
        match = re.match(r'^/project/([^/]+)(/statuses)?$', path)
        if match and method == 'GET':
            project = self.projects.get(unquote(match.group(1)))
            if project is None:
                return self._error(404, [f"No project could be found with key '{unquote(match.group(1))}'."])
            return 200, (project['statuses'] if match.group(2) else project['project']), {}
        match = re.match(r'^/issue/createmeta/([^/]+)/issuetypes(?:/(\d+))?$', path)
        if match and method == 'GET':
            project = self.projects.get(unquote(match.group(1)))
            if project is None:
                return self._error(404, ['No project could be found.'])
            if match.group(2) is None:
                return self._page(project['types'], query, 'issueTypes')
            if not any(t['id'] == match.group(2) for t in project['types']):
                return self._error(404, ['Issue type not found.'])
            return self._page(project['fields'].get(match.group(2), []), query, 'fields')
        match = re.match(r'^/issue/([^/]+)(/transitions|/comment|/remotelink)?$', path)
        if match is None:
            return None
        issue = self.issue(unquote(match.group(1)))
        if issue is None:
            return self._error(404, ['Issue does not exist or you do not have permission to see it.'])
        suffix = match.group(2)
        if suffix is None and method == 'GET':
            return 200, self._issue_answer(issue), {}
        if suffix is None and method == 'PUT':
            with self._lock:
                issue['fields'].update((payload or {}).get('fields') or {})
            return 204, None, {}
        if suffix == '/comment' and method == 'POST':
            if self.dc and not isinstance((payload or {}).get('body'), str):
                return self._error(400, errors={'comment': 'Operation value must be a string'})
            with self._lock:
                issue['_comments'].append((payload or {}).get('body'))
            return 201, {'id': str(20000 + len(issue['_comments'])), 'body': (payload or {}).get('body')}, {}
        if suffix == '/remotelink' and method == 'POST':
            global_id = (payload or {}).get('globalId')
            with self._lock:
                updated = (issue['key'], global_id) in self.remote_links and global_id is not None
                self.remote_links[(issue['key'], global_id)] = payload
            answer = fixture('remote_link')
            answer['self'] = f"{self.api_url}/issue/{issue['key']}/remotelink/{answer['id']}"
            return (200 if updated else 201), answer, {}
        if suffix == '/transitions' and method == 'GET':
            unavailable = str(query.get('includeUnavailableTransitions') or '').lower() == 'true'
            transitions = self._transitions_of(issue, unavailable=unavailable)
            return 200, {'expand': 'transitions', 'transitions': transitions}, {}
        if suffix == '/transitions' and method == 'POST':
            wanted = str(((payload or {}).get('transition') or {}).get('id') or '')
            with self._lock:
                self.transition_posts.append((issue['key'], wanted, payload))
            workflow = WORKFLOWS[self.projects[issue['_project']]['workflow']]
            step = next((item for item in workflow.get(issue['_status'], []) if item[0] == wanted), None)
            if step is None or _step_options(step).get('unavailable'):
                return self._error(400, [f"Transition id '{wanted}' is not valid for this issue."])
            sent = (payload or {}).get('fields') or {}
            screen = {'resolution'} if step[3] else set()
            screen |= set((_step_options(step).get('fields') or {}))
            for field_id in sent:
                if field_id not in screen:
                    return self._error(400, errors={field_id: f"Field '{field_id}' cannot be set. It is not on the "
                                                              f"appropriate screen, or unknown."})
            if step[3] and not sent.get('resolution'):
                return self._error(400, errors={'resolution': 'Resolution is required.'})
            resolution = None
            if sent.get('resolution'):
                wanted_id = str((sent['resolution'] or {}).get('id') or '')
                resolution = next((value for value in self._resolution_field()['allowedValues']
                                   if value['id'] == wanted_id), None)
                if resolution is None:
                    return self._error(400, errors={'resolution': 'Specify a valid resolution.'})
            for field_id, screen_field in (_step_options(step).get('fields') or {}).items():
                if sent.get(field_id) in (None, '', [], {}):
                    return self._error(400, errors={field_id: 'This field is required.'})
                offered = {str(value['id']) for value in screen_field.get('allowedValues') or []}
                chosen = sent[field_id] if isinstance(sent[field_id], list) else [sent[field_id]]
                if offered and any(str((item or {}).get('id')) not in offered for item in chosen):
                    return self._error(400, errors={field_id: 'Specify a valid value for this field.'})
            with self._lock:
                issue['_status'] = step[2]
                if resolution is not None:
                    issue['fields']['resolution'] = {'id': resolution['id'], 'name': resolution['name']}
                for field_id, value in sent.items():
                    if field_id != 'resolution':
                        issue['fields'][field_id] = value
            return 204, None, {}
        return None

    def _serve(self, handler):
        method = handler.command
        target = handler.path
        parts = urlsplit(target)
        with self._lock:
            scripted = any(rule.method == method and rule.path == parts.path and rule.times != 0
                           for rule in self._rules)
        if scripted or method == 'CONNECT':
            return super()._serve(handler)
        length = int(handler.headers.get('Content-Length') or 0)
        body = handler.rfile.read(length) if length else b''
        headers = {name.lower(): value for name, value in handler.headers.items()}
        query = dict(parse_qsl(parts.query, keep_blank_values=True))
        with self._lock:
            self.seen.append(Seen(method, target, parts.path, query, headers, body))
        try:
            payload = json.loads(body) if body else None
        except ValueError:
            payload = None
        answer = self._builtin(method, parts.path, query, headers, payload)
        if answer is None:
            answer = self._error(404, ['Not Found'])
        status, document, extra = answer
        data = json.dumps(document).encode() if document is not None else b''
        response_headers = {'Content-Type': 'application/json'} if document is not None else {}
        if self.dc:
            response_headers.update(self.rate_headers)
        response_headers.update(extra)
        return self._send(handler, status, data, response_headers)
