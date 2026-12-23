"""services/issue_tracker/jira_workflow.py -- which Jira transition closes or reopens an issue, and with which fields
(INTG-06 part A, plan §3.2-§3.3, D5-D8, D18; K19 a, K20 a).

Pure functions: no request is made here. The adapter (`jira.py`) reads the issue's status and its transitions
(`GET /issue/{key}/transitions?expand=transitions.fields`), hands them to this module, and posts what it plans; the
binding's validation hands it a reference issue's transitions and posts nothing (the dry run).

- **Short-circuit (D6, part C's C-4):** an issue already in the target category needs no transition
  (`already_there`): closing wants `done`; reopening wants anything but `done` (an `undefined` category counts as
  open, as the read-back has always said).
- **Candidates (D5):** closing takes the transitions into the `done` category; reopening those into `new`, and only
  when there is none, into `indeterminate`. The binding's own transition (`Policy.close` / `.reopen`, by id or name)
  comes first when this issue offers it into that category; otherwise the category rule applies with the note
  `policy_transition_unavailable`. Then the candidates whose required fields can be filled, then the name preference
  (`CLOSE_NAME_PREFERENCE` / `REOPEN_NAME_PREFERENCE`, case-insensitive prefix), then Jira's own order.
- **Fields (D7):** only the screen fields that are `required` without a default are sent. `resolution` comes from the
  close reason: the binding's name for that reason if it set one (never guessed past: a name the project lacks is
  unfillable), else the first name of `DEFAULT_RESOLUTION_NAMES[reason]` the project offers (K19 a). Any other field
  comes from the binding's `fields`, shaped by the field's schema. A required field nothing fills makes the plan a
  refusal that is `settled`: the delivery makes it a dead letter on its first attempt instead of retrying the same
  sentence for three hours.
- **Several steps (D8, K20 a):** only when the binding turns `multi_step` on, only for closing, only forward (into
  `indeterminate`, never `new`), never into a status already passed, and at most `MAX_TRANSITION_HOPS` transitions
  per close, the last one into Done included. An issue that cannot get further stays where it got to.
- **Diagnosis:** with Cloud's `includeUnavailableTransitions=true` read, "no transition" is told apart into a
  transition a workflow condition hides, an empty list (the account may lack *Transition issues*), or none at all.

Constants here are code, not settings (O4).
"""
import re
from dataclasses import dataclass, field

from services.issue_tracker.errors import REJECTED, TrackerFailure

CLOSE, REOPEN = 'close', 'reopen'
DONE, NEW, IN_PROGRESS = 'done', 'new', 'indeterminate'

#: K20 (a): the transitions one close may post at most, the last one into Done included.
MAX_TRANSITION_HOPS = 3

#: D5: the names a candidate is preferred by, in order (case-insensitive prefix).
CLOSE_NAME_PREFERENCE = ('Done', 'Close', 'Closed', 'Resolve', 'Resolved', 'Complete')
REOPEN_NAME_PREFERENCE = ('Reopen', 'Reopened', 'To Do', 'Backlog', 'Open')

#: K19 (a): the close reason -> the resolution names tried, in order; the first one the project offers wins. Cloud's
#: defaults are Done / Won't Do / Duplicate / Cannot Reproduce, Data Center's Fixed / Won't Fix / Duplicate /
#: Incomplete / Cannot Reproduce; the lists cover both. `inactive` is a finding closed with no flag (no longer seen).
DEFAULT_RESOLUTION_NAMES = {
    'mitigated': ('Done', 'Fixed', 'Resolved'),
    'false_p': ("Won't Do", "Won't Fix", 'Cannot Reproduce', 'Not a Bug'),
    'duplicate': ('Duplicate', "Won't Do", "Won't Fix"),
    'out_of_scope': ("Won't Do", "Won't Fix"),
    'risk_accepted': ("Won't Do", "Won't Fix", 'Accepted Risk'),
    'inactive': ('Done', 'Fixed'),
}
CLOSE_REASONS = tuple(DEFAULT_RESOLUTION_NAMES)
INACTIVE = 'inactive'

#: The policy's limits (what the binding form can store).
MAX_POLICY_FIELDS = 20
MAX_ARRAY_VALUES = 20
NAME_MAX_LEN = 255
FIELD_KINDS = ('string', 'number', 'option', 'array', 'user')
MODES = ('category', 'transition')

#: Field schema types a value is sent for as `{id}` (matched in `allowedValues`) or `{name}`.
_OPTION_TYPES = frozenset({'option', 'priority', 'resolution', 'version', 'component', 'securitylevel'})
_ARRAY_ITEMS = frozenset({'option', 'string', 'version', 'component'})

#: INTG-06 part A3: the screen field types whose `allowedValues` the binding form offers as a choice, the array item
#: types among them (those `field_body` fills from a list; an array of users or strings is typed text), and the most
#: values drawn (a longer list stays a text box, never a cut one that would refuse a value Jira does offer).
CHOICE_TYPES = frozenset({'option', 'priority', 'resolution', 'version', 'component', 'user'})
CHOICE_ITEMS = frozenset({'option', 'version', 'component'})
MAX_CHOICES = 300

_TRANSITION_ID = re.compile(r'^\d{1,20}$')
_FIELD_ID = re.compile(r'^(customfield_\d{1,20}|[a-z][A-Za-z0-9_]{0,63})$')
_ISSUE_KEY = re.compile(r'^[A-Z][A-Z0-9_]+-\d{1,12}$')
_USER = re.compile(r'^[A-Za-z0-9:_.@+-]{1,128}$')
_POLICY_KEYS = frozenset({'close', 'reopen', 'resolutions', 'fields', 'multi_step', 'reference_issue', 'checked_at'})
_TRUE = {'1', 'true', 'on'}
_FALSE = {'0', 'false', 'off', ''}


def _fold(text):
    return str(text or '').strip().casefold()


def _clean_text(value, max_len=NAME_MAX_LEN):
    """`value` as a one-line string of at most `max_len` characters, or None when it is not one."""
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        return None
    text = str(value).strip()
    if not text or len(text) > max_len or any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        return None
    return text


# -- the policy --------------------------------------------------------------------------------------------------------

class PolicyError(ValueError):
    """A policy the binding form cannot store; `code` names what is wrong (the service has its sentence)."""

    def __init__(self, code, **params):
        super().__init__(code)
        self.code = code
        self.params = params


@dataclass(frozen=True)
class StepRule:
    """How one direction is chosen: by status category, or the transition the binding names (`transition_id`, else
    `transition_name`)."""

    mode: str = 'category'
    transition_id: str | None = None
    transition_name: str | None = None

    def to_json(self):
        if self.mode != 'transition':
            return None
        data = {'mode': 'transition'}
        if self.transition_id:
            data['transition_id'] = self.transition_id
        if self.transition_name:
            data['transition_name'] = self.transition_name
        return data

    def describe(self):
        if self.mode != 'transition':
            return 'category'
        return f"transition {self.transition_id or self.transition_name}"


@dataclass(frozen=True)
class Policy:
    """A binding's Jira workflow policy (`state_names['jira']`, D1). The default is part C's behaviour plus filling:
    category rules, the default resolution table, no several steps."""

    close: StepRule = field(default_factory=StepRule)
    reopen: StepRule = field(default_factory=StepRule)
    resolutions: dict = field(default_factory=dict)
    fields: dict = field(default_factory=dict)
    multi_step: bool = False
    reference_issue: str | None = None
    checked_at: str | None = None

    @classmethod
    def from_json(cls, data):
        """Lenient: whatever a stored row holds, a usable policy (a part that does not parse is the default)."""
        if not isinstance(data, dict):
            return cls()
        try:
            return parse_policy({key: value for key, value in data.items() if key in _POLICY_KEYS})
        except PolicyError:
            pass
        parts = {}
        for key in ('close', 'reopen', 'resolutions', 'fields', 'multi_step', 'reference_issue', 'checked_at'):
            if key not in data:
                continue
            try:
                parts.update(_parse_part(key, data[key]))
            except PolicyError:
                continue
        return cls(**parts)

    def rule(self, goal):
        return self.close if goal == CLOSE else self.reopen

    @property
    def is_default(self):
        return not self.to_json()

    def to_json(self):
        """What the binding stores: only what differs from the default (K15's pattern); {} for the default."""
        data = {}
        for key in ('close', 'reopen'):
            rule = getattr(self, key).to_json()
            if rule:
                data[key] = rule
        if self.resolutions:
            data['resolutions'] = dict(self.resolutions)
        if self.fields:
            data['fields'] = {key: dict(value) for key, value in self.fields.items()}
        if self.multi_step:
            data['multi_step'] = True
        if self.reference_issue:
            data['reference_issue'] = self.reference_issue
        if self.checked_at:
            data['checked_at'] = self.checked_at
        return data

    def describe(self):
        """One line for the audit row (no secret is ever part of a policy)."""
        if self.is_default:
            return 'default'
        parts = [f'close={self.close.describe()}', f'reopen={self.reopen.describe()}']
        if self.resolutions:
            parts.append('resolutions=' + ', '.join(f'{k}:{v}' for k, v in self.resolutions.items()))
        if self.fields:
            parts.append('fields=' + ', '.join(self.fields))
        parts.append(f"multi_step={'on' if self.multi_step else 'off'}")
        if self.reference_issue:
            parts.append(f'reference={self.reference_issue}')
        return ', '.join(parts)


def _parse_rule(data):
    if data is None:
        return StepRule()
    if not isinstance(data, dict):
        raise PolicyError('mode')
    mode = str(data.get('mode') or 'category')
    if mode not in MODES:
        raise PolicyError('mode')
    if mode == 'category':
        return StepRule()
    transition_id = data.get('transition_id')
    transition_name = data.get('transition_name')
    transition_id = str(transition_id).strip() if transition_id not in (None, '') else None
    if transition_id is not None and not _TRANSITION_ID.match(transition_id):
        raise PolicyError('transition')
    if transition_name not in (None, ''):
        transition_name = _clean_text(transition_name)
        if transition_name is None:
            raise PolicyError('transition')
    else:
        transition_name = None
    if not transition_id and not transition_name:
        raise PolicyError('transition')
    return StepRule('transition', transition_id, transition_name)


def _parse_field(field_id, data):
    if not isinstance(field_id, str) or not _FIELD_ID.match(field_id) or field_id == 'resolution':
        raise PolicyError('field_id', field=str(field_id)[:64])
    if not isinstance(data, dict) or set(data) - {'kind', 'value'}:
        raise PolicyError('field_value', field=field_id)
    kind = data.get('kind')
    if kind not in FIELD_KINDS:
        raise PolicyError('field_kind', field=field_id)
    value = data.get('value')
    if kind == 'array':
        if not isinstance(value, list) or not value or len(value) > MAX_ARRAY_VALUES:
            raise PolicyError('field_value', field=field_id)
        cleaned = [_clean_text(item) for item in value]
        if any(item is None for item in cleaned):
            raise PolicyError('field_value', field=field_id)
        return {'kind': kind, 'value': cleaned}
    if kind == 'number':
        if isinstance(value, bool):
            raise PolicyError('field_value', field=field_id)
        try:
            number = float(str(value).strip())
        except (TypeError, ValueError):
            raise PolicyError('field_value', field=field_id) from None
        if number != number or number in (float('inf'), float('-inf')):
            raise PolicyError('field_value', field=field_id)
        return {'kind': kind, 'value': int(number) if number.is_integer() else number}
    text = _clean_text(value)
    if text is None or (kind == 'user' and not _USER.match(text)):
        raise PolicyError('field_value', field=field_id)
    return {'kind': kind, 'value': text}


def _parse_part(key, value):
    """One key of a policy document: a dict of `Policy` keyword arguments, or PolicyError."""
    if key in ('close', 'reopen'):
        return {key: _parse_rule(value)}
    if key == 'resolutions':
        if value in (None, {}):
            return {}
        if not isinstance(value, dict):
            raise PolicyError('reason')
        cleaned = {}
        for reason, name in value.items():
            if reason not in CLOSE_REASONS:
                raise PolicyError('reason')
            text = _clean_text(name)
            if text is None:
                raise PolicyError('resolution')
            cleaned[reason] = text
        return {'resolutions': cleaned}
    if key == 'fields':
        if value in (None, {}):
            return {}
        if not isinstance(value, dict):
            raise PolicyError('field_id')
        if len(value) > MAX_POLICY_FIELDS:
            raise PolicyError('too_many_fields', max=MAX_POLICY_FIELDS)
        return {'fields': {field_id: _parse_field(field_id, data) for field_id, data in value.items()}}
    if key == 'multi_step':
        if isinstance(value, bool):
            return {'multi_step': value}
        text = str(value if value is not None else '').strip().lower()
        if text in _TRUE:
            return {'multi_step': True}
        if text in _FALSE:
            return {'multi_step': False}
        raise PolicyError('multi_step')
    if key == 'reference_issue':
        if value in (None, ''):
            return {}
        text = str(value).strip()
        if not _ISSUE_KEY.match(text):
            raise PolicyError('reference_issue')
        return {'reference_issue': text}
    if key == 'checked_at':
        if value in (None, ''):
            return {}
        text = _clean_text(value, 40)
        if text is None:
            raise PolicyError('shape')
        return {'checked_at': text}
    raise PolicyError('shape')


def parse_policy(data):
    """Strict: the `Policy` a binding form sent, or PolicyError naming the first thing wrong."""
    if data is None:
        return Policy()
    if not isinstance(data, dict):
        raise PolicyError('shape')
    parts = {}
    for key, value in data.items():
        if key not in _POLICY_KEYS:
            raise PolicyError('shape')
        parts.update(_parse_part(key, value))
    return Policy(**parts)


# -- transitions -------------------------------------------------------------------------------------------------------

def category_of(transition):
    """The status category key a transition leads into (`new`, `indeterminate`, `done`, `undefined`), or ''."""
    return str((((transition or {}).get('to') or {}).get('statusCategory') or {}).get('key') or '')


def target_status(transition):
    return str(((transition or {}).get('to') or {}).get('name') or '')


def already_there(goal, category):
    """D6 / C-4: whether an issue in status category `category` needs no transition for `goal`. An unread category
    (None, '') is never a reason to skip."""
    if not category:
        return False
    if goal == CLOSE:
        return category == DONE
    return category != DONE


def target_categories(goal):
    """The category groups tried in order: one for closing; To Do, then In Progress for reopening."""
    return ((DONE,),) if goal == CLOSE else ((NEW,), (IN_PROGRESS,))


def _available(transition):
    return isinstance(transition, dict) and transition.get('isAvailable', True) is not False and transition.get('id')


def _matches_rule(transition, rule):
    if rule.transition_id:
        return str(transition.get('id')) == rule.transition_id
    return _fold(transition.get('name')) == _fold(rule.transition_name)


def _name_rank(transition, preference):
    name = _fold(transition.get('name'))
    for index, preferred in enumerate(preference):
        if name.startswith(preferred.casefold()):
            return index
    return len(preference)


def normalise_reason(reason):
    """The close reason as `DEFAULT_RESOLUTION_NAMES` keys it; None or anything unknown is `inactive`."""
    return reason if reason in DEFAULT_RESOLUTION_NAMES else INACTIVE


def _is_resolution(field_id, document):
    schema = (document or {}).get('schema') or {}
    return field_id == 'resolution' or schema.get('system') == 'resolution'


def _value_label(item):
    return str(item.get('name') or item.get('value') or item.get('id') or '')


def resolution_for(reason, policy, allowed_values):
    """K19 (a): ({'id': ...} or {'name': ...}, the name) for closing because of `reason`, or (None, None). The binding's
    own name when it set one for this reason (not guessed past when the project lacks it), else the first default name
    the project offers. Without `allowedValues` (Jira did not list them) the name is sent as it is."""
    reason = normalise_reason(reason)
    own = (policy.resolutions if isinstance(policy, Policy) else {}).get(reason)
    names = (own,) if own else DEFAULT_RESOLUTION_NAMES[reason]
    allowed = [item for item in (allowed_values or []) if isinstance(item, dict)]
    if not allowed:
        return ({'name': names[0]}, names[0]) if allowed_values is None else (None, None)
    for name in names:
        match = next((item for item in allowed if _fold(_value_label(item)) == _fold(name)), None)
        if match is not None:
            if match.get('id') is not None:
                return {'id': str(match['id'])}, _value_label(match)
            return {'name': _value_label(match)}, _value_label(match)
    return None, None


def _match_allowed(allowed, value):
    wanted = _fold(value)
    for item in allowed:
        if not isinstance(item, dict):
            continue
        if str(item.get('id')) == str(value).strip() or _fold(_value_label(item)) == wanted:
            return item
    return None


def field_body(document, value, *, user_key='accountId'):
    """The body of one screen field for a policy value (`{'kind', 'value'}`), shaped by the field's schema; None when
    the value does not fit (a name the field does not offer, a number that is not one) or the schema is one this
    application does not fill (dates, cascading selects, anything else)."""
    if not isinstance(value, dict) or 'value' not in value:
        return None
    raw = value['value']
    schema = (document or {}).get('schema') or {}
    kind = schema.get('type')
    custom = str(schema.get('custom') or '')
    allowed = (document or {}).get('allowedValues')
    if 'cascadingselect' in custom:
        return None
    if kind == 'string':
        return str(raw) if not isinstance(raw, list) else None
    if kind == 'number':
        try:
            number = float(str(raw))
        except (TypeError, ValueError):
            return None
        return int(number) if number.is_integer() else number
    if kind in _OPTION_TYPES:
        if isinstance(raw, list):
            return None
        if allowed:
            match = _match_allowed(allowed, raw)
            return {'id': str(match['id'])} if match is not None and match.get('id') is not None else None
        return {'value': str(raw)} if kind == 'option' else {'name': str(raw)}
    if kind == 'array' and schema.get('items') in _ARRAY_ITEMS:
        items = raw if isinstance(raw, list) else [raw]
        if schema.get('items') == 'string':
            return [str(item) for item in items]
        if allowed:
            matches = [_match_allowed(allowed, item) for item in items]
            if any(match is None or match.get('id') is None for match in matches):
                return None
            return [{'id': str(match['id'])} for match in matches]
        key = 'value' if schema.get('items') == 'option' else 'name'
        return [{key: str(item)} for item in items]
    if kind == 'user':
        return {user_key: str(raw)} if not isinstance(raw, list) else None
    return None


def field_choices(document, *, user_key='accountId'):
    """INTG-06 part A3: the values a required screen field offers, as `[{'id', 'name'}]` (what the policy stores is the
    name, or the id for a user and for a name another value shares; `field_body` matches either), or None when the
    field is not one the form can offer a list for: another type, an array of something `field_body` does not fill
    from a list, no `allowedValues` (Jira lists none for a user field), or more than `MAX_CHOICES`."""
    schema = (document or {}).get('schema') or {}
    kind = schema.get('type')
    if kind == 'array':
        if schema.get('items') not in CHOICE_ITEMS:
            return None
    elif kind not in CHOICE_TYPES:
        return None
    allowed = (document or {}).get('allowedValues')
    if not isinstance(allowed, list) or not allowed:
        return None
    choices = []
    for item in allowed:
        if not isinstance(item, dict):
            continue
        if kind == 'user':
            identity = item.get(user_key) or item.get('accountId') or item.get('name') or item.get('key')
            name = item.get('displayName') or item.get('name') or identity
        else:
            identity = item.get('id')
            name = _value_label(item)
        identity = str(identity if identity is not None else '').strip()
        name = str(name or '').strip()
        if identity or name:
            choices.append({'id': identity, 'name': name or identity})
    if not choices or len(choices) > MAX_CHOICES:
        return None
    return choices


def match_choice(choices, value):
    """The `{'id', 'name'}` of `choices` that `value` names (by id, or by name in any case), else None: the rule
    `field_body` fills by."""
    return _match_allowed(choices or [], value)


@dataclass(frozen=True)
class FieldFill:
    """The fields one transition is posted with: `values` (field id -> body), `filled` ((field name, shown value)
    pairs), `missing` (the names of the required fields nothing fills)."""

    values: dict
    filled: tuple = ()
    missing: tuple = ()

    @property
    def ok(self):
        return not self.missing


def required_fields(transition):
    """(field id, document) of the screen fields that are required and have no default."""
    found = []
    for field_id, document in ((transition or {}).get('fields') or {}).items():
        if isinstance(document, dict) and document.get('required') and not document.get('hasDefaultValue'):
            found.append((str(document.get('key') or field_id), document))
    return found


def fill_fields(transition, *, reason=None, policy=None, user_key='accountId', goal=CLOSE):
    """D7: the values of `transition`'s required fields without a default; nothing else is sent (Jira answers 400 for a
    field that is not on the screen)."""
    policy = policy if isinstance(policy, Policy) else Policy()
    values, filled, missing = {}, [], []
    for field_id, document in required_fields(transition):
        name = str(document.get('name') or field_id)
        if _is_resolution(field_id, document) and goal == CLOSE:
            body, shown = resolution_for(reason, policy, document.get('allowedValues'))
        else:
            body = field_body(document, policy.fields.get(field_id), user_key=user_key)
            value = (policy.fields.get(field_id) or {}).get('value')
            shown = ', '.join(map(str, value)) if isinstance(value, list) else str(value)
        if body is None:
            missing.append(name)
        else:
            values[field_id] = body
            filled.append((name, shown))
    return FieldFill(values, tuple(filled), tuple(missing))


@dataclass(frozen=True)
class TransitionPlan:
    """What to do: `kind` is `none` (already there), `direct` (into the target category), `hop` (one forward step of
    several) or `refused` (`refusal`: `no_transition`, `unfillable`, `no_path`; `settled` when retrying cannot help)."""

    kind: str
    transition: dict | None = None
    fields: dict = field(default_factory=dict)
    filled: tuple = ()
    missing: tuple = ()
    refusal: str | None = None
    settled: bool = False
    notes: tuple = ()

    @property
    def transition_id(self):
        return str(self.transition.get('id')) if self.transition else None

    @property
    def transition_name(self):
        return str(self.transition.get('name') or '') if self.transition else None

    @property
    def to_status(self):
        return target_status(self.transition) if self.transition else None

    @property
    def to_category(self):
        return category_of(self.transition) if self.transition else None


def _rank(candidates, fills, preference, rule):
    def key(item):
        index, transition = item
        chosen = rule.mode == 'transition' and _matches_rule(transition, rule)
        return (0 if chosen else 1, 0 if fills[index].ok else 1, _name_rank(transition, preference), index)
    return sorted(enumerate(candidates), key=key)


def plan_transition(transitions, goal, policy=None, reason=None, current_category=None, *, visited=(),
                    allow_hop=True, user_key='accountId'):
    """The engine's single entry (plan §3.2): which of `transitions` (the issue's, as Jira listed them) moves it for
    `goal`, with which fields. `visited` are the status names already passed (several steps); `allow_hop` is False when
    no transition is left for a step before the last one."""
    policy = policy if isinstance(policy, Policy) else Policy()
    if already_there(goal, current_category):
        return TransitionPlan('none')
    available = [item for item in (transitions or []) if _available(item)]
    rule = policy.rule(goal)
    preference = CLOSE_NAME_PREFERENCE if goal == CLOSE else REOPEN_NAME_PREFERENCE
    notes = []
    groups = [[item for item in available if category_of(item) in group] for group in target_categories(goal)]
    candidates = []
    if rule.mode == 'transition':
        # The binding's transition may lead into any of the goal's categories (reopening: To Do or In Progress).
        candidates = next((group for group in groups if any(_matches_rule(item, rule) for item in group)), [])
        if not candidates:
            notes.append('policy_transition_unavailable')
    if not candidates:
        candidates = next((group for group in groups if group), [])
    if candidates:
        fills = [fill_fields(item, reason=reason, policy=policy, user_key=user_key, goal=goal) for item in candidates]
        index, chosen = _rank(candidates, fills, preference, rule)[0]
        fill = fills[index]
        if not fill.ok:
            return TransitionPlan('refused', chosen, fill.values, fill.filled, fill.missing, refusal='unfillable',
                                  settled=True, notes=tuple(notes))
        return TransitionPlan('direct', chosen, fill.values, fill.filled, notes=tuple(notes))
    if goal == CLOSE and policy.multi_step and allow_hop:
        seen = {_fold(name) for name in visited}
        steps = [item for item in available
                 if category_of(item) == IN_PROGRESS and _fold(target_status(item)) not in seen]
        for item in steps:
            fill = fill_fields(item, reason=reason, policy=policy, user_key=user_key, goal=goal)
            if fill.ok:
                return TransitionPlan('hop', item, fill.values, fill.filled, notes=tuple(notes))
    refusal = 'no_path' if visited and len(visited) > 1 else 'no_transition'
    return TransitionPlan('refused', refusal=refusal, notes=tuple(notes))


def diagnose_refusal(goal, transitions):
    """Why no transition was offered, from a read with `includeUnavailableTransitions=true` (Cloud): `hidden` (one
    into the target category fails a workflow condition), `no_permission` (Jira listed nothing at all: the account may
    lack *Transition issues*), else `none`."""
    items = [item for item in (transitions or []) if isinstance(item, dict)]
    if not items:
        return 'no_permission'
    wanted = {category for group in target_categories(goal) for category in group}
    if any(category_of(item) in wanted and item.get('isAvailable') is False for item in items):
        return 'hidden'
    return 'none'


def _what(goal):
    return 'close' if goal == CLOSE else 'reopen'


def refusal_failure(plan, goal, issue_number, status_name, diagnosis=None):
    """The `rejected` failure of a refused plan (SEC-10: fixed words and Jira's own names only). `settled` for a
    field nothing fills."""
    what = _what(goal)
    status = f' from status {status_name}' if status_name else ''
    if plan.refusal == 'unfillable':
        return TrackerFailure(
            f"The Jira transition {plan.transition_name!r} to {what} {issue_number} requires "
            f"{', '.join(plan.missing)}, which nothing fills; set it in the issue tracker target settings.",
            error_class=REJECTED, settled=True)
    if plan.refusal == 'no_path':
        return TrackerFailure(
            f"Jira issue {issue_number} stopped at {status_name}: no path into the Done category within "
            f"{MAX_TRANSITION_HOPS} transitions.".replace('issue  ', 'issue '), error_class=REJECTED)
    categories = ' or '.join(group[0] for group in target_categories(goal))
    sentence = (f"Jira offers this account no transition to {what} {issue_number}{status} (none into the "
                f"{categories} category)")
    if diagnosis == 'hidden':
        sentence += ': a workflow condition hides it from this account.'
    elif diagnosis == 'no_permission':
        sentence += ': Jira listed no transition at all, so the account may lack the Transition issues permission.'
    elif diagnosis == 'none':
        sentence += '.'
    else:
        sentence += '; a workflow condition may hide it.'
    return TrackerFailure(sentence, error_class=REJECTED)


@dataclass(frozen=True)
class WalkResult:
    """A close or reopen as the adapter carried it out: `ok`, the `failure` (a TrackerFailure) otherwise, the
    statuses passed on the way (`steps`, several-step closes only), the last `plan`, and Cloud's `diagnosis`."""

    ok: bool
    failure: object = None
    steps: tuple = ()
    plan: TransitionPlan | None = None
    diagnosis: str | None = None
    notes: tuple = ()


def walk(goal, policy, reason, *, status, category, read, post, read_unavailable=None, user_key='accountId',
         issue_number=''):
    """Carry `goal` out on one issue: `read()` gives (transitions, failure) for the issue's current status,
    `post(plan)` gives (ok, failure); `read_unavailable()` (Cloud only) the same read with
    `includeUnavailableTransitions=true`, asked once when nothing was offered. Several steps as `Policy.multi_step`
    allows (`MAX_TRANSITION_HOPS`)."""
    if already_there(goal, category):
        return WalkResult(True)
    policy = policy if isinstance(policy, Policy) else Policy()
    visited, steps, posts, notes = [status], [], 0, []
    while True:
        transitions, failure = read()
        if failure is not None:
            return WalkResult(False, failure, tuple(steps), notes=tuple(notes))
        plan = plan_transition(transitions, goal, policy, reason, visited=visited,
                               allow_hop=posts + 1 < MAX_TRANSITION_HOPS, user_key=user_key)
        notes.extend(note for note in plan.notes if note not in notes)
        if plan.kind == 'refused':
            diagnosis = None
            if plan.refusal == 'no_transition' and not steps and read_unavailable is not None:
                every, failed = read_unavailable()
                if failed is None:
                    diagnosis = diagnose_refusal(goal, every)
            if plan.refusal == 'no_transition' and steps:
                plan = TransitionPlan('refused', refusal='no_path', notes=plan.notes)
            return WalkResult(False, refusal_failure(plan, goal, issue_number, status, diagnosis), tuple(steps), plan,
                              diagnosis, tuple(notes))
        ok, failure = post(plan)
        posts += 1
        if not ok:
            return WalkResult(False, failure, tuple(steps), plan, notes=tuple(notes))
        if plan.kind == 'direct':
            return WalkResult(True, None, tuple(steps), plan, notes=tuple(notes))
        status = plan.to_status
        steps.append(status)
        visited.append(status)
