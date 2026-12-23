"""INTG-07 test helper: an Azure DevOps-shaped HTTP server on 127.0.0.1, with Microsoft Entra's token endpoint
(plan §3.14, D24).

Built on `FakeGitLabServer` (its thread, free port, optional TLS, `seen` log, scripted answers with `on`, clean
shutdown). A scripted rule wins over the built-in answer for its method and path.

- **Two address shapes on one server.** `mode='services'` answers under `/{organization}` (`dev.azure.com/{org}`'s
  shape); `mode='server'` under `/{collection_path}` (`tfs/DefaultCollection`). `web_url` is the address a connection
  is saved with.
- **`api-version` is required** on every Azure DevOps request (400 without it). In server mode an `api-version` the
  server does not know (`api_versions`) is answered 400 with `VssVersionOutOfRangeException`, as an older Azure
  DevOps Server does.
- **The Entra token endpoint** is `POST /{tenant}/oauth2/v2.0/token` on the same server (tests point
  `azure_devops_auth.ENTRA_AUTHORITY` at `url`). It takes `grant_type=client_credentials` and
  `scope=499b84ac-1321-427f-aa17-267ca6975798/.default` only, and either `client_secret` (compared with the one given
  to the server) or `client_assertion` + `client_assertion_type`, a JWT it really verifies: split, base64url-decoded,
  its RS256 signature checked with the test certificate's public key through `cryptography` (not through the library
  that signed it), `x5t` the certificate's SHA-1 thumbprint (base64url), `aud` this endpoint's address, `iss` and
  `sub` the client id, `nbf` not in the future, `exp` in the future and `exp - nbf` at most 600 seconds. An unknown
  tenant is AADSTS90002, an unknown client id AADSTS700016, a wrong secret AADSTS7000215, a refused assertion
  AADSTS700027 (Entra's error body, `token_error_invalid_client.json`'s shape). A good request mints an opaque
  `eyJ...` token longer than 512 characters (D4: it does not fit `IntegrationHttp.secret`) with `expires_in`.
- **Azure DevOps endpoints** (`_apis/projects`, `_apis/git/repositories`) take only `Authorization: Bearer <a token
  this server minted>` or `Authorization: Basic base64(<any user>:<a PAT given to the server>)` -- never "any bearer"
  (D24). Anything else gets what `unauthenticated` says: `redirect` (Services: 302 to a sign-in page), `basic` (401 with
  `WWW-Authenticate: Basic` and `Bearer`), `negotiate` (a Windows-only Server: 401 with `Negotiate` and `NTLM`).
- Every Azure DevOps answer carries `ActivityId`, `X-TFS-Session` and, with `tstu=True`, the TSTU headers
  (`X-RateLimit-Resource/Limit/Remaining/Reset`); `retry_after` adds `Retry-After` to a 200 as Services may.

Bodies are `tests/fixtures/integrations/azure_devops/*.json`: shapes from Microsoft Learn, every value made up. Test
certificates are generated in the test (`entra_certificate`). Nothing here reaches another host.

**Azure Boards (INTG-05 part D).** `add_project(name, process=...)` adds a project of one of three processes
(`PROCESSES`: Agile's Bug, Basic's Issue, Scrum's Bug, with their states and categories [A2], [A3]) with its area and
iteration paths. Then, under `{prefix}/{project}/_apis/wit/`, with the same credential and `api-version` rules:

- `GET /_apis/projects/{project}` (404 `TF200016` for an unknown one);
- `GET workitemtypes` and `GET workitemtypes/{type}/states` (404 `TF401326` for a type the process does not have);
- `POST workitems/${type}` (`application/json-patch+json` only, else 415): `System.Title` required, an area or
  iteration path the project does not have is 400 `TF401347`, a field the type does not have (`Microsoft.VSTS.Common.
  Priority` when the project has `priority=False`) 400 `TF51535`, a `System.State` op 400; `validateOnly=true` checks
  the same and creates nothing (`validated` keeps the documents);
- `GET` and `PATCH workitems/{id}`: a state the type does not have is 400 `TF401320`; `blocked_states` makes a state
  refused once per name (a process rule), so a client's re-read can be tested;
- `POST workItems/{id}/comments?format=html` (`7.1-preview.4`; Server's `<v>-preview.3` without `format`);
- `POST wiql` (`CONTAINS WORDS '<word>'` matches by substring, as a tokenised index may, so a client has to check
  the whole token; `[System.CreatedDate] >= '<iso>'` lists what was created since) and `GET workitems?ids=`.

**Azure Boards batch read (INTG-09 part A2).** `POST {prefix}/_apis/wit/workitemsbatch` is organization-level (no
project in the path): `ids` (more than 200 is 400 `VS402337`) and `fields`, `errorPolicy` `Omit` (an id that does not
exist, or was deleted, is a `null` in `value`, as Services answers) or `Fail` (404 `TF401232` for the whole call).
`set_state(number, state, reason=, at=)` changes a work item the way a person does (`System.Reason` and
`Microsoft.VSTS.Common.StateChangeDate` follow); `delete_work_item(number)` sends it to the recycle bin (gone for a
read).

`work_items[id]` is the state (`fields`, `relations`, `comments`); `on()` scripts a 429 with `Retry-After`, and the
server's `retry_after` puts `Retry-After` on every answer, a 200 included.
"""
import base64
import hashlib
import json
import re
import secrets
import time
import uuid
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

from tests.integrations.fake_gitlab import FakeGitLabServer, Seen

FIXTURES = Path(__file__).resolve().parent.parent / 'fixtures' / 'integrations' / 'azure_devops'
ENTRA_SCOPE = '499b84ac-1321-427f-aa17-267ca6975798/.default'
ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
ASSERTION_MAX_LIFETIME = 600
#: The length of a minted token: well over `IntegrationHttp.SECRET_MAX_LEN` (512), as Entra's are (~1.5-2 KB).
TOKEN_LENGTH = 1600

#: INTG-05 part D: three processes' work item types, and the states of the type a finding's issue is (Microsoft Learn,
#: "Workflow states and categories" [A3]). The other types have the Basic task flow; nothing here needs more.
_TASK_STATES = (('To Do', 'Proposed'), ('Doing', 'InProgress'), ('Done', 'Completed'))
PROCESSES = {
    'agile': {
        'types': ('Bug', 'Epic', 'Feature', 'Issue', 'Task', 'Test Case', 'User Story'),
        'states': {'Bug': (('New', 'Proposed'), ('Active', 'InProgress'), ('Resolved', 'Resolved'),
                           ('Closed', 'Completed'), ('Removed', 'Removed'))},
    },
    'basic': {
        'types': ('Epic', 'Issue', 'Task'),
        'states': {'Issue': _TASK_STATES},
    },
    'scrum': {
        'types': ('Bug', 'Epic', 'Feature', 'Impediment', 'Product Backlog Item', 'Task'),
        'states': {'Bug': (('New', 'Proposed'), ('Approved', 'Proposed'), ('Committed', 'InProgress'),
                           ('Done', 'Completed'), ('Removed', 'Removed'))},
    },
}
_STATE_COLORS = {'Proposed': 'b2b2b2', 'InProgress': '007acc', 'Resolved': 'ff9d00', 'Completed': '339933',
                 'Removed': 'ffffff'}
PATCH_JSON = 'application/json-patch+json'
WIQL_WORDS = re.compile(r"CONTAINS WORDS '([^']*)'")
WIQL_SINCE = re.compile(r"\[System\.CreatedDate\] >= '([^']+)'")


def fixture(name):
    return json.loads((FIXTURES / f'{name}.json').read_text(encoding='utf-8'))


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def _b64url_decode(part):
    return base64.urlsafe_b64decode(part + '=' * (-len(part) % 4))


def basic_value(pat, user=''):
    """`Basic base64(<user>:<pat>)`, Azure DevOps' PAT header (user name empty by default)."""
    return 'Basic ' + base64.b64encode(f'{user}:{pat}'.encode('utf-8')).decode('ascii')


@lru_cache(maxsize=8)
def entra_certificate(label='default', *, days=30, expired=False, bits=2048):
    """(PEM text: unencrypted RSA private key then the self-signed certificate, the certificate object) for a test.
    Made once per test process and arguments; `expired` gives a certificate that ended yesterday."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f'secops-intg07-{label}')])
    now = datetime.now(timezone.utc)
    start, end = (now - timedelta(days=60), now - timedelta(days=1)) if expired else \
        (now - timedelta(days=1), now + timedelta(days=days))
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                   .serial_number(x509.random_serial_number()).not_valid_before(start).not_valid_after(end)
                   .sign(key, hashes.SHA256()))
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()).decode('ascii')
    cert_pem = certificate.public_bytes(serialization.Encoding.PEM).decode('ascii')
    return key_pem + cert_pem, certificate


def x5t_of(certificate):
    """The certificate's SHA-1 thumbprint, base64url without padding (the assertion header's `x5t`)."""
    from cryptography.hazmat.primitives import serialization
    return b64url(hashlib.sha1(certificate.public_bytes(serialization.Encoding.DER)).digest())  # noqa: S324


def verify_assertion(token, certificate, client_id, audience, now=None):
    """(header, claims) when `token` is a client assertion Entra would take; otherwise ValueError naming the reason."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    parts = str(token).split('.')
    if len(parts) != 3:
        raise ValueError('not three parts')
    try:
        header = json.loads(_b64url_decode(parts[0]))
        claims = json.loads(_b64url_decode(parts[1]))
        signature = _b64url_decode(parts[2])
    except ValueError:
        raise ValueError('not base64url JSON') from None
    if header.get('alg') != 'RS256':
        raise ValueError(f"alg {header.get('alg')!r}")
    if header.get('x5t') != x5t_of(certificate):
        raise ValueError('x5t is not the certificate thumbprint')
    try:
        certificate.public_key().verify(signature, f'{parts[0]}.{parts[1]}'.encode('ascii'), padding.PKCS1v15(),
                                        hashes.SHA256())
    except InvalidSignature:
        raise ValueError('bad signature') from None
    now = int(now if now is not None else time.time())
    nbf, exp = claims.get('nbf'), claims.get('exp')
    if not isinstance(nbf, int) or not isinstance(exp, int):
        raise ValueError('nbf/exp missing')
    if nbf > now:
        raise ValueError('nbf in the future')
    if exp <= now:
        raise ValueError('expired')
    if exp - nbf > ASSERTION_MAX_LIFETIME:
        raise ValueError('lifetime over 10 minutes')
    if claims.get('aud') != audience:
        raise ValueError(f"aud {claims.get('aud')!r}")
    if claims.get('iss') != client_id or claims.get('sub') != client_id:
        raise ValueError('iss/sub is not the client id')
    if not claims.get('jti'):
        raise ValueError('no jti')
    return header, claims


class FakeAzureDevOpsServer(FakeGitLabServer):
    """An Azure DevOps REST stand-in (with Entra's token endpoint) on 127.0.0.1; see the module docstring."""

    def __init__(self, *, tls=None, mode='services', organization='fabrikam', collection_path='tfs/DefaultCollection',
                 tenant_id='contoso.onmicrosoft.com', client_id='6731de76-14a6-49ae-97bc-6eba6914391e',
                 client_secret=None, certificate=None, pats=(), api_versions=('7.1',), unauthenticated='redirect',
                 tstu=True, rate_remaining=187, retry_after=None, expires_in=3599):
        super().__init__(tls=tls)
        self.mode = mode
        self.prefix = f'/{organization}' if mode == 'services' else f"/{collection_path.strip('/')}"
        self.tenant_id = tenant_id
        self.client_id = client_id
        self.client_secret = client_secret
        self.certificate = certificate
        self.pats = set(pats)
        self.api_versions = tuple(api_versions)
        self.unauthenticated = unauthenticated
        self.tstu = tstu
        self.rate_remaining = rate_remaining
        self.retry_after = retry_after
        self.expires_in = expires_in
        self.tokens = {}                # minted token -> expiry (epoch)
        self.token_requests = []        # the token requests' form fields, as dicts
        self.assertion_headers = []
        self.assertion_claims = []
        self.assertion_refusals = []
        # INTG-05 part D: Azure Boards.
        self.projects = {}              # name -> {'id', 'name', 'process', 'areas', 'iterations', 'priority'}
        self.work_items = {}            # id -> {'id', 'rev', 'project', 'fields', 'relations', 'comments'}
        self.validated = []             # the documents `validateOnly=true` checked
        self.blocked_states = set()     # a PATCH to one of these is refused once (then the name is forgotten)
        self._next_id = 100

    # -- Azure Boards (INTG-05 part D) --------------------------------------------------------------------------

    def add_project(self, name, *, process='agile', areas=(), iterations=(), priority=True):
        """A project of `process` ('agile', 'basic', 'scrum'). Its root area and iteration are its name; `areas` and
        `iterations` are the paths under it (`Payments\\Security`). `priority=False`: the type has no Priority."""
        project = {'id': str(uuid.uuid5(uuid.NAMESPACE_URL, f'fabrikam/{name}')), 'name': name, 'process': process,
                   'areas': {name} | {f'{name}\\{area}' for area in areas},
                   'iterations': {name} | {f'{name}\\{iteration}' for iteration in iterations},
                   'priority': priority}
        with self._lock:
            self.projects[name] = project
        return project

    def add_work_item(self, project, *, work_item_type=None, state=None, description='', created=None):
        """A work item made outside the client (for the read-back, close and marker tests): its id."""
        process = PROCESSES[self.projects[project]['process']]
        work_item_type = work_item_type or next(iter(process['states']))
        state = state or process['states'][work_item_type][0][0]
        with self._lock:
            self._next_id += 1
            number = self._next_id
            self.work_items[number] = {
                'id': number, 'rev': 1, 'project': project, 'relations': [], 'comments': [],
                'fields': {'System.TeamProject': project, 'System.WorkItemType': work_item_type,
                           'System.State': state, 'System.Title': f'Item {number}',
                           'System.Description': description,
                           'System.CreatedDate': created or datetime.now(timezone.utc).strftime(
                               '%Y-%m-%dT%H:%M:%S.%fZ')}}
        return number

    def work_item(self, number):
        with self._lock:
            return self.work_items[int(number)]

    def set_state(self, number, state, *, reason=None, at='2026-10-03T14:12:00.000Z'):
        """A work item moved to `state` outside the client: its reason and state-change date follow."""
        with self._lock:
            fields = self.work_items[int(number)]['fields']
            fields['System.State'] = state
            fields['System.Reason'] = reason or 'Moved to state ' + state
            fields['Microsoft.VSTS.Common.StateChangeDate'] = at

    def delete_work_item(self, number):
        with self._lock:
            self.work_items.pop(int(number), None)

    def _workitems_batch(self, query, headers, body):
        """`POST _apis/wit/workitemsbatch`: org-level, `ids` up to 200, `errorPolicy` Omit (a null) or Fail (404)."""
        if not query.get('api-version'):
            return 400, {'$id': '1', 'message': 'No api-version was supplied for the "POST" request.',
                         'typeKey': 'VssInvalidApiVersionException'}, {}
        if not self._authorised(headers):
            return self._unauthenticated()
        try:
            payload = json.loads(body or b'{}') or {}
        except ValueError:
            payload = {}
        ids = payload.get('ids')
        if not isinstance(ids, list) or not ids or not all(isinstance(number, int) and not isinstance(number, bool)
                                                           for number in ids):
            return 400, {'$id': '1', 'message': 'VS402337: ids must be a list of work item ids.',
                         'typeKey': 'ArgumentException'}, {}
        if len(ids) > 200:
            return 400, {'$id': '1', 'message': 'VS402337: The maximum number of work items in a batch is 200.',
                         'typeKey': 'ArgumentException'}, {}
        policy = str(payload.get('errorPolicy') or 'Fail').lower()
        fields = ','.join(payload['fields']) if payload.get('fields') else None
        with self._lock:
            known = [self.work_items.get(number) for number in ids]
        if None in known and policy != 'omit':
            missing = ids[known.index(None)]
            return self._tf(404, 'TF401232', f'Work item {missing} does not exist, or you do not have permissions to '
                                             'read it.', 'WorkItemUnauthorizedAccessException')
        value = [self._work_item_doc(item, fields) if item is not None else None for item in known]
        return 200, {'count': len(value), 'value': value}, {}

    @staticmethod
    def _states_of(process, work_item_type):
        found = PROCESSES[process]['states'].get(work_item_type)
        if found is None and work_item_type in PROCESSES[process]['types']:
            found = _TASK_STATES
        return found

    @staticmethod
    def _tf(status, code, message, type_key):
        return status, {'$id': '1', 'innerException': None, 'message': f'{code}: {message}', 'typeName':
                        f'Microsoft.TeamFoundation.WorkItemTracking.Server.{type_key}, '
                        'Microsoft.TeamFoundation.WorkItemTracking.Server', 'typeKey': type_key,
                        'errorCode': 0, 'eventId': 3200}, {}

    def _work_item_doc(self, item, fields=None):
        wanted = None if not fields else set(fields.split(','))
        values = {k: v for k, v in item['fields'].items() if wanted is None or k in wanted}
        doc = {'id': item['id'], 'rev': item['rev'], 'fields': values,
               'url': f"{self.web_url}/_apis/wit/workItems/{item['id']}"}
        if wanted is None and item['relations']:
            doc['relations'] = item['relations']
        return doc

    def _check_fields(self, project, work_item_type, ops):
        """(fields, relations) of a create's JSON patch, or a TF error answer."""
        fields, relations = {}, []
        for op in ops if isinstance(ops, list) else []:
            path = str(op.get('path') or '')
            if op.get('op') != 'add':
                return None, self._tf(400, 'TF401349', 'An unexpected error has occurred.', 'WorkItemPatchException')
            if path == '/relations/-':
                relations.append(op.get('value'))
            elif path.startswith('/fields/'):
                fields[path[len('/fields/'):]] = op.get('value')
        if not str(fields.get('System.Title') or '').strip():
            return None, self._tf(400, 'TF401320', 'Rule Error for field Title. Error code: Required.',
                                  'RuleValidationException')
        if 'System.State' in fields:
            return None, self._tf(400, 'TF401320', 'Rule Error for field State. Error code: InvalidNotOldValue.',
                                  'RuleValidationException')
        for name, known in (('System.AreaPath', project['areas']), ('System.IterationPath', project['iterations'])):
            if name in fields and fields[name] not in known:
                return None, self._tf(400, 'TF401347', f"Invalid tree name given for work item -1, field '{name}'.",
                                      'WorkItemFieldInvalidTreeNameException')
        if 'Microsoft.VSTS.Common.Priority' in fields and (
                not project['priority'] or fields['Microsoft.VSTS.Common.Priority'] not in (1, 2, 3, 4)):
            return None, self._tf(400, 'TF51535', 'Cannot find field Microsoft.VSTS.Common.Priority.',
                                  'WorkItemFieldNotFoundException' if not project['priority']
                                  else 'RuleValidationException')
        return (fields, relations), None

    def _boards(self, method, path, query, headers, body):
        """An Azure Boards answer, or None when `path` is none of its endpoints."""
        if not path.startswith(self.prefix + '/'):
            return None
        segments = [unquote(segment) for segment in path[len(self.prefix) + 1:].split('/')]
        if segments == ['_apis', 'wit', 'workitemsbatch'] and method == 'POST':
            return self._workitems_batch(query, headers, body)
        if len(segments) == 3 and segments[:2] == ['_apis', 'projects'] and method == 'GET':
            project_name = segments[2]
        elif len(segments) >= 4 and segments[1:3] == ['_apis', 'wit']:
            project_name = segments[0]
        else:
            return None
        version = query.get('api-version')
        if not version:
            return 400, {'$id': '1', 'message': f'No api-version was supplied for the "{method}" request.',
                         'typeKey': 'VssInvalidApiVersionException'}, {}
        if not self._authorised(headers):
            return self._unauthenticated()
        with self._lock:
            project = self.projects.get(project_name) or next(
                (p for p in self.projects.values() if p['id'] == project_name), None)
        if project is None:
            return self._tf(404, 'TF200016', f'The following project does not exist: {project_name}.',
                            'ProjectDoesNotExistWithNameException')
        if segments[1] == 'projects':
            return 200, {'id': project['id'], 'name': project['name'], 'state': 'wellFormed',
                         'visibility': 'private', 'revision': 12}, {}
        rest = segments[3:]
        process = project['process']
        if rest == ['workitemtypes'] and method == 'GET':
            types = [{'name': name, 'referenceName': f"Microsoft.VSTS.WorkItemTypes.{name.replace(' ', '')}",
                      'isDisabled': False} for name in PROCESSES[process]['types']]
            return 200, {'count': len(types), 'value': types}, {}
        if len(rest) == 3 and rest[0] == 'workitemtypes' and rest[2] == 'states' and method == 'GET':
            states = self._states_of(process, rest[1])
            if states is None:
                return self._tf(404, 'TF401326', f"Invalid work item type: '{rest[1]}'.",
                                'WorkItemTypeNotFoundException')
            value = [{'name': name, 'color': _STATE_COLORS[category], 'category': category}
                     for name, category in states]
            return 200, {'count': len(value), 'value': value}, {}
        if len(rest) == 2 and rest[0] == 'workitems' and rest[1].startswith('$') and method == 'POST':
            return self._create(project, rest[1][1:], query, headers, body)
        if rest == ['workitems'] and method == 'GET':
            ids = [int(part) for part in query.get('ids', '').split(',') if part.isdigit()]
            with self._lock:
                found = [self._work_item_doc(self.work_items[number], query.get('fields'))
                         for number in ids if number in self.work_items]
            return 200, {'count': len(found), 'value': found}, {}
        if len(rest) == 2 and rest[0].lower() == 'workitems' and rest[1].isdigit():
            return self._item(project, int(rest[1]), method, query, headers, body)
        if len(rest) == 3 and rest[0].lower() == 'workitems' and rest[2] == 'comments' and method == 'POST':
            return self._comment(project, int(rest[1]) if rest[1].isdigit() else 0, query, body)
        if rest == ['wiql'] and method == 'POST':
            return self._wiql(project, query, body)
        return None

    def _create(self, project, work_item_type, query, headers, body):
        if (headers.get('content-type') or '').split(';')[0].strip() != PATCH_JSON:
            return 415, {'$id': '1', 'message': 'VS403453: The request content type must be '
                                                f'{PATCH_JSON}.'}, {}
        if self._states_of(project['process'], work_item_type) is None:
            return self._tf(404, 'TF401326', f"Invalid work item type: '{work_item_type}'.",
                            'WorkItemTypeNotFoundException')
        try:
            ops = json.loads(body or b'null')
        except ValueError:
            ops = None
        checked, refusal = self._check_fields(project, work_item_type, ops)
        if refusal is not None:
            return refusal
        fields, relations = checked
        if query.get('validateOnly') == 'true':
            with self._lock:
                self.validated.append({'type': work_item_type, 'fields': fields, 'relations': relations})
            doc_fields = dict(fields, **{'System.WorkItemType': work_item_type,
                                         'System.State': self._states_of(project['process'], work_item_type)[0][0]})
            return 200, {'fields': doc_fields, 'relations': relations}, {}
        with self._lock:
            self._next_id += 1
            number = self._next_id
            states = self._states_of(project['process'], work_item_type)
            stored = dict(fields)
            stored.update({'System.TeamProject': project['name'], 'System.WorkItemType': work_item_type,
                           'System.State': states[0][0],
                           'System.CreatedDate': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')})
            stored.setdefault('System.AreaPath', project['name'])
            stored.setdefault('System.IterationPath', project['name'])
            item = {'id': number, 'rev': 1, 'project': project['name'], 'fields': stored,
                    'relations': [dict(r, attributes=dict((r or {}).get('attributes') or {})) for r in relations],
                    'comments': []}
            self.work_items[number] = item
            return 200, self._work_item_doc(item), {}

    def _item(self, project, number, method, query, headers, body):
        with self._lock:
            item = self.work_items.get(number)
        if item is None or item['project'] != project['name']:
            return self._tf(404, 'TF401232', f'Work item {number} does not exist, or you do not have permissions '
                                             'to read it.', 'WorkItemUnauthorizedAccessException')
        if method == 'GET':
            return 200, self._work_item_doc(item, query.get('fields')), {}
        if method != 'PATCH':
            return None
        if (headers.get('content-type') or '').split(';')[0].strip() != PATCH_JSON:
            return 415, {'$id': '1', 'message': f'VS403453: The request content type must be {PATCH_JSON}.'}, {}
        try:
            ops = json.loads(body or b'null')
        except ValueError:
            ops = None
        states = self._states_of(project['process'], item['fields']['System.WorkItemType'])
        changes = {}
        for op in ops if isinstance(ops, list) else []:
            path = str(op.get('path') or '')
            if op.get('op') in ('add', 'replace') and path.startswith('/fields/'):
                changes[path[len('/fields/'):]] = op.get('value')
        state = changes.get('System.State')
        if state is not None:
            with self._lock:
                blocked = state in self.blocked_states
                self.blocked_states.discard(state)
            if blocked or state not in {name for name, _category in states}:
                return self._tf(400, 'TF401320', 'Rule Error for field State. Error code: Required, HasValues, '
                                                 'LimitedToValues, AllowsOldValue, InvalidEmpty.',
                                'RuleValidationException')
        with self._lock:
            item['fields'].update(changes)
            item['rev'] += 1
            return 200, self._work_item_doc(item), {}

    def _comment(self, project, number, query, body):
        with self._lock:
            item = self.work_items.get(number)
        if item is None or item['project'] != project['name']:
            return self._tf(404, 'TF401232', f'Work item {number} does not exist.',
                            'WorkItemUnauthorizedAccessException')
        version = query.get('api-version', '')
        if not version.endswith(('-preview.4', '-preview.3')):
            return 400, {'$id': '1', 'message': f'The requested version "{version}" of the resource is under '
                                                'preview. The -preview flag must be supplied in the api-version.',
                         'typeKey': 'VssInvalidPreviewVersionException'}, {}
        try:
            text = (json.loads(body or b'{}') or {}).get('text')
        except ValueError:
            text = None
        comment = {'workItemId': number, 'id': len(item['comments']) + 1, 'version': 1, 'text': text,
                   'format': query.get('format'), 'api_version': version}
        with self._lock:
            item['comments'].append(comment)
        return 200, comment, {}

    def _wiql(self, project, query, body):
        try:
            wiql = str((json.loads(body or b'{}') or {}).get('query') or '')
        except ValueError:
            wiql = ''
        words = WIQL_WORDS.search(wiql)
        since = WIQL_SINCE.search(wiql)
        with self._lock:
            items = [item for item in self.work_items.values() if item['project'] == project['name']]
        if words:
            items = [item for item in items if words.group(1) in str(item['fields'].get('System.Description'))]
        elif since:
            items = [item for item in items if str(item['fields']['System.CreatedDate']) >= since.group(1)]
        else:
            return 400, {'$id': '1', 'message': 'TF51006: The query statement is missing a WHERE clause.',
                         'typeKey': 'WiqlSyntaxException'}, {}
        items.sort(key=lambda item: (item['fields']['System.CreatedDate'], item['id']))
        top = int(query.get('$top') or 20000)
        refs = [{'id': item['id'], 'url': f"{self.web_url}/_apis/wit/workItems/{item['id']}"} for item in items][:top]
        return 200, {'queryType': 'flat', 'queryResultType': 'workItem', 'asOf': '2026-10-04T00:00:00Z',
                     'columns': [{'referenceName': 'System.Id', 'name': 'ID'}], 'workItems': refs}, {}

    @property
    def web_url(self):
        return f'{self.url}{self.prefix}'

    @property
    def token_path(self):
        return f'/{self.tenant_id}/oauth2/v2.0/token'

    @property
    def token_url(self):
        return f'{self.url}{self.token_path}'

    def token_requests_made(self):
        with self._lock:
            return len(self.token_requests)

    # -- answers ------------------------------------------------------------------------------------------------

    def _ado_headers(self, extra=None):
        headers = {'Content-Type': 'application/json; charset=utf-8; api-version=7.1',
                   'ActivityId': str(uuid.uuid4()), 'X-TFS-Session': str(uuid.uuid4())}
        if self.tstu:
            headers.update({'X-RateLimit-Resource': 'Core', 'X-RateLimit-Limit': '200',
                            'X-RateLimit-Remaining': str(self.rate_remaining),
                            'X-RateLimit-Reset': str(int(time.time()) + 300)})
        if self.retry_after is not None:
            headers['Retry-After'] = str(self.retry_after)
        headers.update(extra or {})
        return headers

    def _entra_error(self, status, error, code, description):
        body = fixture('token_error_invalid_client')
        body.update({'error': error, 'error_codes': [code],
                     'error_description': f'AADSTS{code}: {description} Trace ID: {uuid.uuid4()} '
                                          f'Correlation ID: {uuid.uuid4()}'})
        return status, body, {'Content-Type': 'application/json; charset=utf-8'}

    def _token(self, path, body):
        if path != self.token_path:
            return self._entra_error(400, 'invalid_request', 90002, "Tenant not found.")
        form = dict(parse_qsl(body.decode('utf-8'), keep_blank_values=True))
        with self._lock:
            self.token_requests.append(form)
        if form.get('grant_type') != 'client_credentials' or form.get('scope') != ENTRA_SCOPE:
            return self._entra_error(400, 'invalid_scope', 70011, 'The provided value for scope is not valid.')
        if form.get('client_id') != self.client_id:
            return self._entra_error(400, 'unauthorized_client', 700016,
                                     "Application with identifier was not found in the directory.")
        if 'client_assertion' in form:
            if form.get('client_assertion_type') != ASSERTION_TYPE or self.certificate is None:
                return self._entra_error(401, 'invalid_client', 700027, 'Client assertion failed signature validation.')
            try:
                header, claims = verify_assertion(form['client_assertion'], self.certificate, self.client_id,
                                                  self.token_url)
            except ValueError as exc:
                with self._lock:
                    self.assertion_refusals.append(str(exc))
                return self._entra_error(401, 'invalid_client', 700027, 'Client assertion failed signature validation.')
            with self._lock:
                self.assertion_headers.append(header)
                self.assertion_claims.append(claims)
        elif self.client_secret is None or form.get('client_secret') != self.client_secret:
            return self._entra_error(401, 'invalid_client', 7000215, 'Invalid client secret provided.')
        token = 'eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.' + secrets.token_urlsafe(TOKEN_LENGTH)[:TOKEN_LENGTH] + '.' + \
            secrets.token_urlsafe(256)
        with self._lock:
            self.tokens[token] = time.time() + self.expires_in
        return 200, {'token_type': 'Bearer', 'expires_in': self.expires_in, 'ext_expires_in': self.expires_in,
                     'access_token': token}, {'Content-Type': 'application/json; charset=utf-8'}

    def _authorised(self, headers):
        value = headers.get('authorization') or ''
        if value.startswith('Bearer '):
            with self._lock:
                expiry = self.tokens.get(value[len('Bearer '):])
            return expiry is not None and expiry > time.time()
        if value.startswith('Basic '):
            try:
                decoded = base64.b64decode(value[len('Basic '):]).decode('utf-8')
            except ValueError:
                return False
            return decoded.partition(':')[2] in self.pats
        return False

    def _unauthenticated(self):
        if self.unauthenticated == 'negotiate':
            return 401, '<html><body>401 - Unauthorized</body></html>', {
                'Content-Type': 'text/html', 'WWW-Authenticate': 'Negotiate, NTLM'}
        if self.unauthenticated == 'basic':
            return 401, {'$id': '1', 'message': 'TF400813: The user is not authorized to access this resource.'}, {
                'WWW-Authenticate': 'Bearer authorization_uri=https://login.microsoftonline.com/x, Basic realm="'
                                    f'{self.url}/", TFS-Federated'}
        return 302, '<html><head><title>Object moved</title></head><body>Sign in</body></html>', {
            'Content-Type': 'text/html; charset=utf-8',
            'Location': 'https://spsprodweu5.vssps.visualstudio.com/_signin?realm=dev.azure.com'}

    def _ado(self, method, path, query, headers):
        if not path.startswith(self.prefix + '/'):
            return None
        rest = path[len(self.prefix):]
        if method != 'GET' or rest not in ('/_apis/projects', '/_apis/git/repositories'):
            return None
        version = query.get('api-version')
        if not version:
            return 400, {'$id': '1', 'message': 'No api-version was supplied for the "GET" request.',
                         'typeKey': 'VssInvalidApiVersionException'}, {}
        if self.mode == 'server' and version not in self.api_versions:
            body = fixture('server_api_version_out_of_range')
            body['message'] = (f'The requested REST API version of {version} is out of range for this server. The '
                               f'latest REST API version for this server is {self.api_versions[-1]}.')
            return 400, body, {}
        if not self._authorised(headers):
            return self._unauthenticated()
        if rest == '/_apis/projects':
            return 200, fixture('projects'), {'x-ms-continuationtoken': '1'}
        return 200, fixture('repositories'), {}

    def _serve(self, handler):
        method = handler.command
        target = handler.path
        if method == 'CONNECT':
            return super()._serve(handler)
        parts = urlsplit(target)
        with self._lock:
            scripted = any(rule.method == method and rule.path == parts.path and rule.times != 0
                           for rule in self._rules)
        if scripted:
            return super()._serve(handler)
        length = int(handler.headers.get('Content-Length') or 0)
        body = handler.rfile.read(length) if length else b''
        headers = {name.lower(): value for name, value in handler.headers.items()}
        query = dict(parse_qsl(parts.query, keep_blank_values=True))
        with self._lock:
            self.seen.append(Seen(method, target, parts.path, query, headers, body))
        if method == 'POST' and parts.path.endswith('/oauth2/v2.0/token'):
            status, payload, extra = self._token(parts.path, body)
        else:
            answer = self._ado(method, parts.path, query, headers)
            if answer is None:
                answer = self._boards(method, parts.path, query, headers, body)
            if answer is None:
                answer = (404, {'$id': '1', 'message': 'TF400898: An Internal Error Occurred.'}, {})
            status, payload, extra = answer
            extra = self._ado_headers(extra)
        content = payload.encode() if isinstance(payload, str) else json.dumps(payload).encode()
        extra.setdefault('Content-Type', 'application/json')
        return self._send(handler, status, content, extra)
