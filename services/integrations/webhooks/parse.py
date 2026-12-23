"""INTG-09 part D: the hint in a delivery (plan §3.6, D7). Only identifiers leave this module: the event's name, the
delivery id and which issue (or which push) the provider talks about. The state a body claims is never read; the
dispatch asks the tracker (`tracker_poll_service.read_link`).

`classify` answers (kind, event_name, hint): `kind` is `issue`, `push` or None (an event that is not read: a comment,
a label, a ping); `event_name` is the provider's own word for the event, shortened for the row; `hint` holds the
identifiers the dispatch matches a link with (`project_refs`, `number`, `issue_id`) or, for a push, the repository's
identifiers and the refs that moved (`changes`; part E). No address in a body is kept: a scan clones the
Environment's own stored address.
"""
import hashlib

KIND_ISSUE = 'issue'
KIND_PUSH = 'push'

#: The longest delivery id kept as it is; a longer one is hashed, so the outbox's `event_key` (200) always fits.
DELIVERY_ID_MAX = 120


def _text(value, limit=200):
    if value is None or isinstance(value, bool):
        return ''
    text = str(value).strip()
    return text[:limit]


def _header(headers, name):
    value = headers.get(name)
    return value.strip() if isinstance(value, str) else ''


def _doc(body):
    return body if isinstance(body, dict) else {}


def body_hash(body):
    return 'sha256:' + hashlib.sha256(body or b'').hexdigest()


def _bounded(delivery_id, body):
    delivery_id = _text(delivery_id, DELIVERY_ID_MAX + 1)
    if not delivery_id:
        return body_hash(body)
    if len(delivery_id) > DELIVERY_ID_MAX:
        return 'sha256:' + hashlib.sha256(delivery_id.encode('utf-8')).hexdigest()
    return delivery_id


def delivery_id(provider, headers, body, doc):
    """The provider's own id of this delivery (the same on a retry), else a hash of the body (plan §3.6 table)."""
    doc = _doc(doc)
    if provider == 'gitlab':
        for name in ('webhook-id', 'Idempotency-Key', 'X-Gitlab-Event-UUID'):
            if _header(headers, name):
                return _bounded(_header(headers, name), body)
        return body_hash(body)
    if provider == 'github':
        return _bounded(_header(headers, 'X-GitHub-Delivery'), body)
    if provider == 'jira':
        return _bounded(_header(headers, 'X-Atlassian-Webhook-Identifier'), body)
    if provider == 'bitbucket':
        return _bounded(_header(headers, 'X-Request-UUID') or _header(headers, 'X-Request-Id'), body)
    if provider == 'azure_devops':
        notification, subscription = _text(doc.get('id'), 80), _text(doc.get('subscriptionId'), 80)
        if notification:
            return _bounded(f'{notification}:{subscription}' if subscription else notification, body)
        return body_hash(body)
    return body_hash(body)


def _refs(*values):
    refs = []
    for value in values:
        text = _text(value, 500)
        if text and text not in refs:
            refs.append(text)
    return refs


def _issue(project_refs, number, issue_id=None):
    return {'project_refs': project_refs, 'number': _text(number, 50), 'issue_id': _text(issue_id, 50) or None}


#: The most refs one push hint keeps (Bitbucket and Azure DevOps name several in one delivery).
MAX_PUSH_REFS = 20


def _change(ref, after=None, deleted=False):
    return {'ref': _text(ref, 300), 'after': _text(after, 64) or None, 'deleted': bool(deleted)}


def _push(repository_refs, ref, after=None, *, changes=None, project=None):
    """A push hint: the repository's identifiers and the refs that moved (part E, plan §3.7). `ref`/`after` are the
    first change, as part D queued them; `changes` lists every one, each `{'ref': 'refs/heads/<b>' |
    'refs/tags/<t>', 'after', 'deleted'}`. Never an address: the scan clones the Environment's own."""
    changes = list(changes if changes is not None else [_change(ref, after)])[:MAX_PUSH_REFS]
    first = changes[0] if changes else _change('')
    hint = {'repository_refs': repository_refs, 'ref': first['ref'], 'after': first['after'], 'changes': changes}
    if project:
        hint['repository_project'] = _text(project, 200)
    return hint


def _bitbucket_cloud_changes(doc):
    """Bitbucket Cloud `repo:push`: `push.changes[]`, each with `new` (null when the ref was deleted) and `old`."""
    changes = []
    for change in _doc(doc.get('push')).get('changes') or []:
        change = _doc(change)
        new, old = _doc(change.get('new')), _doc(change.get('old'))
        side = new or old
        kind = 'refs/tags/' if _text(side.get('type'), 30) in ('tag', 'annotated_tag') else 'refs/heads/'
        name = _text(side.get('name'), 280)
        if name:
            changes.append(_change(kind + name, _doc(new.get('target')).get('hash') if new else None,
                                   deleted=not new or bool(change.get('closed'))))
    return changes


def _bitbucket_dc_changes(doc):
    """Bitbucket Data Center `repo:refs_changed`: `changes[]` with `ref.id` (or `ref.type`/`displayId`), `toHash`
    and `type` (`ADD`, `UPDATE`, `DELETE`)."""
    changes = []
    for change in doc.get('changes') or []:
        change = _doc(change)
        ref = _doc(change.get('ref'))
        full = _text(ref.get('id') or change.get('refId'), 300)
        if not full.startswith('refs/'):
            name = _text(ref.get('displayId'), 280)
            full = (('refs/tags/' if _text(ref.get('type'), 20).upper() == 'TAG' else 'refs/heads/') + name
                    if name else '')
        if full:
            deleted = _text(change.get('type'), 20).upper() == 'DELETE'
            changes.append(_change(full, None if deleted else change.get('toHash'), deleted=deleted))
    return changes


def classify(provider, headers, doc):
    """(kind, event name, hint) for a parsed body; (None, event name, {}) for an event that is not read."""
    doc = _doc(doc)
    if provider == 'gitlab':
        event = _header(headers, 'X-Gitlab-Event') or _text(doc.get('object_kind'), 60)
        kind = _text(doc.get('object_kind'), 60)
        project = _doc(doc.get('project'))
        if event == 'Issue Hook' or kind == 'issue':
            attributes = _doc(doc.get('object_attributes'))
            if attributes.get('iid') is None:
                return None, event[:60], {}
            return KIND_ISSUE, event[:60], _issue(_refs(project.get('path_with_namespace'), project.get('id')),
                                                  attributes.get('iid'), attributes.get('id'))
        if event in ('Push Hook', 'Tag Push Hook') or kind in ('push', 'tag_push'):
            return KIND_PUSH, event[:60], _push(_refs(project.get('path_with_namespace'), project.get('id')),
                                                doc.get('ref'), doc.get('after'))
        return None, event[:60], {}
    if provider == 'github':
        event = _header(headers, 'X-GitHub-Event')
        repository = _doc(doc.get('repository'))
        refs = _refs(repository.get('full_name'), repository.get('id'))
        if event == 'issues':
            issue = _doc(doc.get('issue'))
            if issue.get('number') is None:
                return None, event[:60], {}
            return KIND_ISSUE, event[:60], _issue(refs, issue.get('number'), issue.get('id'))
        if event == 'push':
            return KIND_PUSH, event[:60], _push(refs, doc.get('ref'), doc.get('after'),
                                                changes=[_change(doc.get('ref'), doc.get('after'),
                                                                 deleted=doc.get('deleted') is True)])
        if event == 'create':
            ref_type = _text(doc.get('ref_type'), 20)
            prefix = 'refs/tags/' if ref_type == 'tag' else 'refs/heads/'
            return KIND_PUSH, event[:60], _push(refs, prefix + _text(doc.get('ref'), 280))
        return None, event[:60], {}
    if provider == 'jira':
        event = _text(doc.get('webhookEvent'), 60)
        if event in ('jira:issue_updated', 'jira:issue_created', 'jira:issue_deleted'):
            issue = _doc(doc.get('issue'))
            key = _text(issue.get('key'), 50)
            if not key:
                return None, event, {}
            project = _doc(_doc(issue.get('fields')).get('project'))
            return KIND_ISSUE, event, _issue(_refs(project.get('key'), key.rpartition('-')[0]), key, issue.get('id'))
        return None, event, {}
    if provider == 'bitbucket':
        event = _header(headers, 'X-Event-Key')
        repository = _doc(doc.get('repository'))
        if event in ('repo:push', 'repo:refs_changed'):
            project = _doc(repository.get('project'))
            refs = _refs(repository.get('uuid'), repository.get('full_name'), repository.get('id'),
                         f"{_text(project.get('key'))}/{_text(repository.get('slug'))}"
                         if project.get('key') and repository.get('slug') else None)
            changes = _bitbucket_cloud_changes(doc) if event == 'repo:push' else _bitbucket_dc_changes(doc)
            return KIND_PUSH, event[:60], _push(refs, '', changes=changes)
        return None, event[:60], {}
    if provider == 'azure_devops':
        event = _text(doc.get('eventType'), 60)
        resource = _doc(doc.get('resource'))
        if event in ('workitem.updated', 'workitem.created', 'workitem.deleted', 'workitem.restored'):
            number = resource.get('workItemId')
            if number is None:
                number = resource.get('id')
            if number is None:
                return None, event, {}
            fields = _doc(resource.get('fields')) or _doc(_doc(resource.get('revision')).get('fields'))
            return KIND_ISSUE, event, _issue(_refs(fields.get('System.TeamProject')), number, resource.get('id'))
        if event == 'git.push':
            repository = _doc(resource.get('repository'))
            updates = resource.get('refUpdates') if isinstance(resource.get('refUpdates'), list) else []
            changes = []
            for update in updates:
                update = _doc(update)
                after = _text(update.get('newObjectId'), 64)
                changes.append(_change(update.get('name'), after, deleted=bool(after) and not after.strip('0')))
            return KIND_PUSH, event, _push(_refs(repository.get('id'), repository.get('name')), '',
                                           changes=[c for c in changes if c['ref']],
                                           project=_doc(repository.get('project')).get('name'))
        return None, event, {}
    return None, '', {}
