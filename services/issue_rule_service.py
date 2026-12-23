"""services/issue_rule_service.py -- rules that open tracker issues for the findings they match (INTG-12 part A).

A rule (`models.native.NativeIssueRule`, migration 228) says which open findings of a Project, a portfolio or the whole
installation (ISSUE-RULES-02, migration 258: `scope_type='installation'`, `scope_id` NULL, written by admin and
`sec_admin` only) are worth a tracker issue: severity, risk level, live KEV or EPSS, scanner, source category, CWE, CVE,
component, environment, age. A finding that already has an issue is skipped, so overlapping rules open one issue. The
`issue_rules` job (`issue_rules_job`, every 20 minutes: the sweep, the safety net and the path a rule's `min_age_days`
ages findings in by) evaluates the enabled rules; since ISSUE-EVENTS-01 part C a scan import (and a reopen) also
queues a hint per Project, and `issue_rule_hints_job` (every minute) evaluates the rules covering that Project
(`run_issue_rule_hints`). **The engine never calls a tracker.**
For a live rule it stages one `issue_create` obligation per finding in the transactional outbox, and the issue delivery
queue (`services/issue_delivery_service.py`) opens the issue through `create_issue_for_finding`: the same claim, the same
binding, the same pace as a person's bulk action. A dry-run rule writes `would_create` decisions and nothing else.

Nothing is on by default. The installation switch `ISSUE_RULES_ENABLED` is off (K6 a, K57 a: the user turns it on), and
a new rule is born in `dry_run`; going live is a confirmed, audited act (`set_mode`).

What the engine will not do (plan §3.5), all in the candidate query or the checks after it:

- Open an issue for a finding that is not robust-active (a person closed it as a false positive, risk accepted, out of
  scope or duplicate; or it is mitigated), or a derived one of the relocation kinds (ADV-14: `advisory_relocation`,
  `advisory_absent_package`; the scanner finding on the wrong package stays open and carries the issue). An Inventory
  Watch finding (`inventory_match`, ISSUE-RULES-06) is the exception: no scanner finding stands behind it, it is the
  only record of the risk, so rules see it like any other finding.
- Open a second issue for the scanner finding that verified an Inventory Watch finding (K2: that finding closed as the
  scanner finding's `duplicate_of_id` duplicate) while the Inventory Watch finding's issue is not closed (its
  `issue_link` row has any link state and an applied `status` other than `closed`): the issue it carries is the one for
  that risk (`REASON_INVENTORY_ISSUE`). The issue sync closes that issue once the finding is a duplicate, and from then
  on a rule may open a fresh issue for the scanner finding, whose risk is still open (K3).
- Open a second issue for a finding that has any `issue_link` row (linked, `creating`, `orphaned`: INTG-02 part C's
  restore and replace are a person's choice), or for one a person excluded (`n_issue_rule_exclusion`).
- Open an issue while a risk acceptance request for the finding is pending (K58 a): the finding is looked at again on
  the next run, after the approval or the rejection.
- Open an issue where the Project has no usable target: INTG-05's binding (none, disabled, or its connection disabled
  or with Issues off) or, while `ISSUE_AUTO_TARGET_ENABLED` is on, the GitLab project its repository address names
  (ISSUE-AUTOBIND-01 part A: `issue_target_service.resolve_targets`, which also gives the reason a Project has none).
  The bridge's legacy targets are not offered to rules. Nor while the tracker connection is paused by the poll
  (`poll_paused_until`).
- Decide twice: `n_issue_rule_decision` is unique on (rule, finding), and the obligation's event key
  (`issue_create:rule:<rule id>:<finding id>:<decision id>`) is the same on every run while the decision stands, so a
  double run stages nothing new.
- Exceed the limits: `RUN_STAGE_CAP` creations waiting per connection (the queue's and this run's), the rule's
  `daily_cap` per UTC day, `RULE_CANDIDATE_LIMIT` candidates per rule per run (`RULE_SCAN_LIMIT` rows read with a
  category criterion), `RULES_RUN_BUDGET_SECONDS` per run. The tracker's own pace is the delivery queue's.
- Open what it staged once that is no longer allowed: the delivery reads the switch, the rule, the finding, the
  exclusion, a pending risk acceptance and the binding again (`delivery_gate`, `binding_refusal_reason`), and settles a
  creation that fails one with a terminal `skipped` decision and no tracker call (`note_skipped`).
- Store anything outside its own tables: the source category of an unclassified finding is computed in memory
  (`classify_findings`), never written to `finding_classification`, in dry run and live alike.

A rule is validated as a whole, when saved and again when it runs (`clean_rule`): a rule that no longer reads (an
unknown severity, a scanner that is gone, a grouping this build does not do) is skipped and opens nothing; it is never
narrowed or widened to what could be understood.

Decisions the plan left to the user (K6, K7, K53 to K61) are built as its recommended option (a): rules are optional
per Project or portfolio and additive (K53), grouping is the SCA component-and-version grouping (K7 a, K54 a; part C,
`services/issue_group_service.py`; see "Grouping" below), a finding waits one minute (ISSUE-EVENTS-01, Q1 a; K56 a
was 60 minutes) and the rule's `min_age_days` (default 1), a pending risk acceptance waits (K58 a), a Project's rules
are written by whoever may bind it and a portfolio's by admin and `sec_admin` (K59 a).

Audit (plan §3.6): every write of a rule is a person's (`human_actor`) and commits with its audit row; a run that stages
an obligation or fails is audited as `system_actor('Issue rules')`, in the transaction that stages it.

Grouping (part C). A rule with `grouping='component_version'` puts each matching package or OS-package finding with a
component version (`issue_group_service.GROUPABLE_CATEGORIES`) into the open group of its Project, component and
version, and owes one `issue_group_create` per new group (key `issue_group_create:<group id>`); any other finding of
the rule gets its own issue as with `none`. A new group counts once against the daily limit and the run's per
connection limit; a finding that joins a group made in the same run costs nothing more (the creation lists it), one
that joins a group made earlier owes a comment (`stage_issue_group_member_comment`, counted against the run's limit,
not the daily one). Its decision is `staged` with `reason='group_member'` and the group's id; the group's first
finding's decision has no reason. A finding is added under its transaction lock (`issue_group_service.
finding_is_free`), the lock a person's single issue takes too (K55 a). A dry-run rule makes no group: it writes
`would_create` decisions, grouped the same way within the run (an open group of a live rule is joined by id).
"""
import logging
import re
import time
import unicodedata
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import and_, exists, func, not_, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from models import db
from services.issue_audit_detail import rule_suffix
from utils.errors import AdminInputError, N_, log_internal_error

logger = logging.getLogger(__name__)

SETTING_KEY = 'ISSUE_RULES_ENABLED'
JOB_NAME = 'issue_rules'
ACTOR_NAME = 'Issue rules'
#: Added to every issue a rule opens, on a tracker that takes labels (plan §3.3), so a person can filter them there.
RULE_LABEL = 'secops-auto'

#: Limits (plan §3.4). Code constants: nobody tunes them (`daily_cap` is the rule's own field, its author changes it).
RUN_STAGE_CAP = 50
DEFAULT_DAILY_CAP = 20
MAX_DAILY_CAP = 500
RULE_CANDIDATE_LIMIT = 500
#: With a category criterion the category is read in memory (`classify_findings`: the engine stores no
#: `finding_classification` row), so the query cannot leave out the findings of other categories. A rule pass reads
#: the candidates in keyset pages of `RULE_CANDIDATE_LIMIT` until it has `RULE_CANDIDATE_LIMIT` matches or has read
#: `RULE_SCAN_LIMIT` rows; a pass stopped by this bound keeps its position on the rule (`last_run_summary`'s
#: `resume_after`) and the next run goes on from there, so findings of other categories at the top of the list cannot
#: keep a matching one out of reach run after run.
RULE_SCAN_LIMIT = 2000
RULES_RUN_BUDGET_SECONDS = 60
#: The engine's floor: a finding is looked at a minute after it was created at the earliest, so the import's own
#: suppressions and the advisory verdict have settled (ISSUE-EVENTS-01, owner Q1 a; K56 a had an hour). It equals
#: `HINT_DEBOUNCE_SECONDS`, the window a scan import's hint waits.
MIN_AGE_SECONDS = 60
#: ISSUE-EVENTS-01 part C: the hints that make a rule look at one Project soon after a scan import or a reopen,
#: instead of at the next sweep. A hint is an `n_lifecycle_outbox` row (destination `issue_rules`), one per Project
#: and UTC minute; `issue_rule_hints_job` consumes them (`run_issue_rule_hints`).
HINT_DESTINATION = 'issue_rules'
HINT_EVENT = 'issue_rules_hint'
HINT_DEBOUNCE_SECONDS = 60
HINT_BATCH = 20
#: A hint run ends its last Project after this long (the job ticks every minute and its claim window is 60 s).
HINT_RUN_BUDGET_SECONDS = 45
DEFAULT_MIN_AGE_DAYS = 1
MAX_MIN_AGE_DAYS = 365
NAME_MAX_LEN = 100
PATTERN_MAX_LEN = 200
LIST_MAX = 100

SCOPE_PROJECT = 'project'
SCOPE_PORTFOLIO = 'portfolio'
#: ISSUE-RULES-02: every Project of the installation (a company policy). Stored with `scope_id` NULL: there is no row
#: it points at, and a made-up id would match a real Project or Product the day one has it.
SCOPE_INSTALLATION = 'installation'
SCOPES = (SCOPE_PROJECT, SCOPE_PORTFOLIO, SCOPE_INSTALLATION)
MODE_DRY_RUN = 'dry_run'
MODE_LIVE = 'live'
MODES = (MODE_DRY_RUN, MODE_LIVE)
GROUPING_NONE = 'none'
GROUPING_COMPONENT = 'component_version'
GROUPINGS = (GROUPING_NONE, GROUPING_COMPONENT)
#: Only what this build does: both, since part C (the group tables and `issue_link.group_id`, migration 229).
IMPLEMENTED_GROUPINGS = (GROUPING_NONE, GROUPING_COMPONENT)

SEVERITIES = ('Critical', 'High', 'Medium', 'Low', 'Info')
RISK_LEVELS = ('urgent', 'needs_action', 'medium', 'low')
UNSCORED = 'unscored'
CATEGORIES = ('os', 'package', 'sast', 'dast', 'secret', 'license')

#: Decision outcomes.
OUTCOME_WOULD_CREATE = 'would_create'
OUTCOME_STAGED = 'staged'
OUTCOME_CREATED = 'created'
OUTCOME_SKIPPED = 'skipped'
#: What counts against a rule's daily cap, and what makes other rules leave a finding alone.
CAP_OUTCOMES = (OUTCOME_WOULD_CREATE, OUTCOME_STAGED, OUTCOME_CREATED)
OWED_OUTCOMES = (OUTCOME_STAGED, OUTCOME_CREATED)

#: Reason codes (fixed; a page turns them into sentences). The first group is stored on a decision, the second is only
#: ever computed (`blocker_of`) because the engine writes no row for it: it looks again on its next run.
REASON_ALREADY_LINKED = 'already_linked'
REASON_PERSON_EXCLUDED = 'person_excluded'
REASON_PENDING_RA = 'pending_risk_acceptance'
REASON_IN_PROGRESS = 'in_progress'
REASON_ORPHANED = 'orphaned'
REASON_NO_BINDING = 'no_binding'
REASON_BINDING_DISABLED = 'binding_disabled'
#: ISSUE-AUTOBIND-01 part A: why the Project has no automatic target (the problem codes of
#: `issue_target_service.PROBLEM_MSGID`, same strings; `switched_off` is not among them: while the switch is off the
#: reason stays `no_binding`, as before, since `switched_off` is the delivery's own word for the rules' switch).
REASON_NO_REPOSITORY_ADDRESS = 'no_repository_address'
REASON_HOST_WITHOUT_CONNECTION = 'host_without_connection'
REASON_CONNECTION_DISABLED = 'connection_disabled'
REASON_CONNECTION_ISSUES_OFF = 'connection_issues_off'
REASON_PROVIDER_NOT_AUTOMATIC = 'provider_not_automatic'
REASON_ADDRESS_NOT_A_TARGET = 'address_not_a_target'
REASON_AMBIGUOUS_ADDRESSES = 'ambiguous_addresses'
AUTO_TARGET_REASONS = (REASON_NO_REPOSITORY_ADDRESS, REASON_HOST_WITHOUT_CONNECTION, REASON_CONNECTION_DISABLED,
                       REASON_CONNECTION_ISSUES_OFF, REASON_PROVIDER_NOT_AUTOMATIC, REASON_ADDRESS_NOT_A_TARGET,
                       REASON_AMBIGUOUS_ADDRESSES)
REASON_CONNECTION_PAUSED = 'connection_paused'
REASON_NOT_ACTIVE = 'not_active'
#: A derived finding of a relocation kind (ADV-14): the scanner finding it comes from gets the issue. Inventory Watch's
#: own kind is not one (ISSUE-RULES-06).
REASON_DERIVED = 'derived'
#: ISSUE-RULES-06 (K2): the scanner finding verified an Inventory Watch finding that has an issue (computed by
#: `blocker_of`, said in words by the preview and the finding card; the engine writes no row for it).
REASON_INVENTORY_ISSUE = 'inventory_issue'
#: `IssueLink.status` of an issue the sync has closed on its tracker (the other value is `opened`); there is no
#: constant for it in `models.dashboard`, and `link_state` (creating, linked, orphaned) does not say it.
LINK_STATUS_CLOSED = 'closed'
REASON_TOO_YOUNG = 'too_young'
REASON_DAILY_CAP = 'daily_cap'
REASON_RUN_CAP = 'run_cap'
#: Written only by the delivery (`delivery_gate`), when a creation a rule staged is settled without an issue because
#: something changed after the staging (review F1, F4): the switch went off, the rule was disabled or put back to
#: dry run, or the Project's binding no longer offers the target the rule staged for.
REASON_SWITCHED_OFF = 'switched_off'
REASON_RULE_DISABLED = 'rule_disabled'
REASON_RULE_DRY_RUN = 'rule_dry_run'
REASON_TARGET_CHANGED = 'target_changed'
#: Written only by the delivery, when a creation a rule staged became a dead letter (five failed attempts, or a
#: refusal retrying cannot change): the decision is settled `skipped` with this reason, so the engine does not stage
#: the same finding again at every run and "Evaluate again" is the person's retry (final review N1, N2).
REASON_CREATION_FAILED = 'creation_failed'
#: The rule was deleted after the staging: its decisions went with it, so this one is never stored.
REASON_RULE_GONE = 'rule_gone'
#: Part C: the finding is in an SCA group, whose issue tracks it (computed by `blocker_of`).
REASON_COVERED_BY_GROUP = 'covered_by_group'
REASONS = (REASON_ALREADY_LINKED, REASON_PERSON_EXCLUDED, REASON_PENDING_RA, REASON_IN_PROGRESS, REASON_ORPHANED,
           REASON_NO_BINDING, REASON_BINDING_DISABLED, REASON_CONNECTION_PAUSED, REASON_NOT_ACTIVE, REASON_DERIVED,
           REASON_INVENTORY_ISSUE, REASON_TOO_YOUNG, REASON_DAILY_CAP, REASON_RUN_CAP, REASON_SWITCHED_OFF, REASON_RULE_DISABLED,
           REASON_RULE_DRY_RUN, REASON_TARGET_CHANGED, REASON_COVERED_BY_GROUP, REASON_CREATION_FAILED
           ) + AUTO_TARGET_REASONS
#: ISSUE-EVENTS-01 part D (owner Q3 a): the skip reasons a finding's reactivation by a re-import takes away; the import
#: deletes the `skipped` decisions with these reasons (every rule's) so the rules look at the finding again.
REACTIVATION_RESET_REASONS = (REASON_NOT_ACTIVE, REASON_PENDING_RA)
#: Part C: stored on the decision (`staged`, `would_create`, `created`) of a finding that joined a group another
#: decision opened. Not a reason the finding was skipped: it says the decision costs no issue of the daily limit.
DECISION_GROUP_MEMBER = 'group_member'
#: The decisions "Evaluate again" deletes (review, part B note 3): what the rule would do or skipped. `staged` and
#: `created` stay, so a creation already owed is not owed twice and today's limit still counts it.
RESET_OUTCOMES = (OUTCOME_WOULD_CREATE, OUTCOME_SKIPPED)

_CWE = re.compile(r'^(?:CWE-?)?(\d{1,5})$', re.IGNORECASE)
#: A CVE id as written by a person: any case, and the year and the number as in `advisory_identity._CVE_RE`.
_CVE = re.compile(r'^CVE-(\d{4})-(\d{4,12})$', re.IGNORECASE)
CVE_LIST_MAX = LIST_MAX

#: Audit.
AUDIT_TARGET = 'issue_rule'


class RuleInputError(AdminInputError):
    """A rule the form (or the stored row) does not pass: written for the person who sent it. Raised with the whole
    rule unsaved (and, for a stored rule, unrun)."""


def _now():
    """Naive UTC, the form the columns store."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


# -- the switch ---------------------------------------------------------------------------------------------------------

def _settings():
    from flask import current_app
    service = current_app.config.get('SETTINGS_SERVICE')
    if service is None:
        from services.settings_service import SettingsService
        service = SettingsService()
    return service


def engine_enabled(settings=None):
    """The installation switch (K57 a). A switch that cannot be read is off."""
    try:
        return bool((settings or _settings()).get_bool(SETTING_KEY, False))
    except Exception:
        logger.warning("Issue rules: the switch could not be read; treated as off.", exc_info=True)
        return False


def rules_needed(session, settings=None):
    """Whether a run has anything to do: the switch is on and a rule is enabled. The job asks this before its claim
    (a conditional job, `job_health_service.CONDITIONAL_JOBS`)."""
    from models.native import NativeIssueRule
    if not engine_enabled(settings):
        return False
    return session.query(NativeIssueRule.id).filter(NativeIssueRule.enabled.is_(True)).first() is not None


# -- validating a rule, as a whole --------------------------------------------------------------------------------------

def _names(value, *, label):
    """A list of non-empty strings from a list, a tuple or a comma / line separated string; [] for nothing."""
    if value is None or value == '':
        return []
    if isinstance(value, str):
        parts = re.split(r'[,\n]', value)
    elif isinstance(value, (list, tuple, set, frozenset)):
        parts = list(value)
    else:
        raise RuleInputError(N_('%(field)s is not a list.'), field=label)
    names = []
    for part in parts:
        if isinstance(part, int) and not isinstance(part, bool):
            part = str(part)        # an id list read back from JSON
        if not isinstance(part, str):
            raise RuleInputError(N_('%(field)s holds a value that is not text.'), field=label)
        part = part.strip()
        if part and part not in names:
            names.append(part)
    if len(names) > LIST_MAX:
        raise RuleInputError(N_('%(field)s names more than %(max)s values.'), field=label, max=LIST_MAX)
    return names


def _subset(value, allowed, *, label):
    """The listed values, each one of `allowed` (compared as written, then case-insensitively), in `allowed` order."""
    wanted = _names(value, label=label)
    by_fold = {str(a).casefold(): a for a in allowed}
    chosen = set()
    for name in wanted:
        match = by_fold.get(name.casefold())
        if match is None:
            raise RuleInputError(N_('%(field)s does not offer "%(value)s".'), field=label, value=name[:60])
        chosen.add(match)
    return [a for a in allowed if a in chosen]


def _int(value, *, label, minimum, maximum):
    if isinstance(value, bool):
        raise RuleInputError(N_('%(field)s must be a whole number from %(min)s to %(max)s.'),
                             field=label, min=minimum, max=maximum)
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        raise RuleInputError(N_('%(field)s must be a whole number from %(min)s to %(max)s.'),
                             field=label, min=minimum, max=maximum) from None
    if number < minimum or number > maximum:
        raise RuleInputError(N_('%(field)s must be a whole number from %(min)s to %(max)s.'),
                             field=label, min=minimum, max=maximum)
    return number


def _bool(value):
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return str(value).strip().lower() in ('1', 'true', 'yes', 'on')


def _cwe_list(value):
    cleaned = []
    for name in _names(value, label='CWE'):
        match = _CWE.match(name)
        if not match:
            raise RuleInputError(N_('"%(value)s" is not a CWE number. Write CWE-89 or 89.'), value=name[:30])
        canonical = f'CWE-{int(match.group(1))}'
        if canonical not in cleaned:
            cleaned.append(canonical)
    return cleaned


def _cve_list(value):
    """The CVE ids of a list or a comma / line separated text, each as `CVE-YYYY-NNNN`, once, in the order written. A
    value that is not a CVE id is refused (nothing is dropped); the list holds at most `CVE_LIST_MAX`.
    A GHSA id is not a CVE id and is refused: a finding's advisory id is read into its CVE by the advisory check
    (`resolved_cve`), and the rule matches that CVE."""
    cleaned = []
    for name in _names(value, label='CVE'):
        match = _CVE.match(name)
        if not match:
            raise RuleInputError(N_('"%(value)s" is not a CVE id. Write CVE-2021-44228.'), value=name[:30])
        canonical = f'CVE-{match.group(1)}-{match.group(2)}'
        if canonical not in cleaned:
            cleaned.append(canonical)
    return cleaned


def epss_percent_text(fraction):
    """A stored EPSS minimum (0 to 1) as the percentage the form shows: 0.5 is '50', 0.123 is '12.3'; '' for none."""
    if fraction is None:
        return ''
    return f'{round(float(fraction) * 100, 4):g}'


def _epss_fraction(raw_percent):
    """The EPSS minimum, as the 0 to 1 the column keeps, from the percentage a person writes (decimals allowed, a
    comma too); None for nothing. RuleInputError, worded in percent, for anything that is not 0 to 100."""
    if raw_percent in (None, ''):
        return None
    refusal = RuleInputError(N_('The EPSS minimum must be a percentage from 0 to 100.'))
    if isinstance(raw_percent, bool):
        raise refusal
    try:
        percent = float(str(raw_percent).strip().replace(',', '.').rstrip('%').strip())
    except ValueError:
        raise refusal from None
    if percent != percent or not 0.0 <= percent <= 100.0:
        raise refusal
    return round(percent / 100.0, 10)


@dataclass(frozen=True)
class RuleSpec:
    """A rule that passed `clean_rule`: the values the engine evaluates, nothing else."""
    scope_type: str
    scope_id: int | None
    severities: tuple
    risk_levels: tuple
    kev_only: bool
    epss_min: float | None
    scanners: tuple
    categories: tuple
    cwes: tuple
    component_pattern: str
    environments: tuple
    min_age_days: int
    grouping: str
    mode: str
    daily_cap: int
    cves: tuple = ()

    @classmethod
    def of(cls, values):
        """The spec of a `clean_rule` result: the one place that turns the validated dict into the engine's values."""
        return cls(
            scope_type=values['scope_type'], scope_id=values['scope_id'], severities=tuple(values['severities']),
            risk_levels=tuple(values['risk_levels']), kev_only=values['kev_only'], epss_min=values['epss_min'],
            scanners=tuple(values['scanners']), categories=tuple(values['categories']), cwes=tuple(values['cwes']),
            component_pattern=values['component_pattern'] or '', environments=tuple(values['environments']),
            min_age_days=values['min_age_days'], grouping=values['grouping'], mode=values['mode'],
            daily_cap=values['daily_cap'], cves=tuple(values['cves']))


def clean_rule(data, *, session=None, stored=False):
    """The rule `data` describes, validated as a whole: a dict of the columns' values, or RuleInputError for the first
    thing wrong (nothing is dropped to make a rule pass). `data` has the rule's field names (see the model); a list
    field is a list or a comma separated string; a missing key is the field's default. The scope must exist, and an
    environment must belong to the Project; a Product rule and an installation rule have no environment list. An
    installation rule has no scope id (any id given is ignored; it names nothing).

    The EPSS minimum is `epss_min`, a fraction from 0 to 1 (the column's unit, what a stored rule and the code give),
    or `epss_percent`, a percentage from 0 to 100 (what the form writes); when the key `epss_percent` is present it
    wins, empty meaning none.

    The same function reads a stored rule at run time (`spec_of`), so a rule saved before something changed (a scanner
    removed, a build that no longer does a grouping) is refused then too. `stored=True` is that reading: the name is
    not checked for its characters again (a rule named before that check keeps running; its author is stopped at the
    next edit)."""
    from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanTool
    session = session or db.session
    scope_type = str(data.get('scope_type') or '').strip()
    if scope_type not in SCOPES:
        raise RuleInputError(N_('A rule applies to a Project, to a Product or to all projects.'))
    if scope_type == SCOPE_INSTALLATION:
        scope_id = None
    else:
        scope_id = _int(data.get('scope_id'), label='Scope', minimum=1, maximum=2_147_483_647)
        if scope_type == SCOPE_PROJECT:
            if session.get(NativeProject, scope_id) is None:
                raise RuleInputError(N_('The Project does not exist.'))
        elif session.get(NativeProduct, scope_id) is None:
            raise RuleInputError(N_('The Product does not exist.'))

    name = str(data.get('name') or '').strip()
    if not name:
        raise RuleInputError(N_('A rule needs a name.'))
    if len(name) > NAME_MAX_LEN:
        raise RuleInputError(N_('The name is longer than %(max)s characters.'), max=NAME_MAX_LEN)
    if not stored and any(unicodedata.category(character) in ('Cc', 'Cf') for character in name):
        # A line break, an escape, a NUL or a right-to-left override lets the author shape what a reader of the
        # finding page, the audit text and the Project window sees (review F3); PostgreSQL refuses a NUL as well.
        raise RuleInputError(N_('The name must not contain control or direction characters.'))

    severities = _subset(data.get('severities'), SEVERITIES, label='Severity')
    risk_levels = _subset(data.get('risk_levels'), RISK_LEVELS + (UNSCORED,), label='Risk level')

    if 'epss_percent' in data:
        epss_min = _epss_fraction(data.get('epss_percent'))
    else:
        epss_min = data.get('epss_min')
        if epss_min in (None, ''):
            epss_min = None
        else:
            try:
                epss_min = float(str(epss_min).strip().replace(',', '.'))
            except ValueError:
                raise RuleInputError(N_('The EPSS minimum must be a percentage from 0 to 100.')) from None
            if not 0.0 <= epss_min <= 1.0 or epss_min != epss_min:
                raise RuleInputError(N_('The EPSS minimum must be a percentage from 0 to 100.'))

    scanners = _names(data.get('scanners'), label='Scanner')
    if scanners:
        known = {name for (name,) in session.query(NativeScanTool.name).filter(NativeScanTool.name.in_(scanners))}
        unknown = [s for s in scanners if s not in known]
        if unknown:
            raise RuleInputError(N_('No scanner is called "%(value)s".'), value=unknown[0][:60])
    categories = _subset(data.get('categories'), CATEGORIES, label='Source')
    cwes = _cwe_list(data.get('cwes'))
    cves = _cve_list(data.get('cves'))

    pattern = str(data.get('component_pattern') or '').strip()
    if len(pattern) > PATTERN_MAX_LEN:
        raise RuleInputError(N_('The component pattern is longer than %(max)s characters.'), max=PATTERN_MAX_LEN)

    environments = []
    raw_environments = data.get('environments')
    if raw_environments not in (None, '', [], ()):
        if scope_type != SCOPE_PROJECT:
            raise RuleInputError(N_('Only a rule for one Project can name environments.'))
        wanted = []
        for value in _names(raw_environments, label='Environment'):
            wanted.append(_int(value, label='Environment', minimum=1, maximum=2_147_483_647))
        owned = {row[0] for row in session.query(NativeEnvironment.id).filter(
            NativeEnvironment.id.in_(wanted), NativeEnvironment.product_id == scope_id)}
        if len(owned) != len(set(wanted)):
            raise RuleInputError(N_('An environment does not belong to the Project.'))
        environments = sorted(set(wanted))

    min_age_days = data.get('min_age_days')
    min_age_days = DEFAULT_MIN_AGE_DAYS if min_age_days in (None, '') else _int(
        min_age_days, label='Minimum age (days)', minimum=0, maximum=MAX_MIN_AGE_DAYS)

    grouping = str(data.get('grouping') or GROUPING_NONE).strip()
    if grouping not in GROUPINGS:
        raise RuleInputError(N_('Group by must be one of: none, component and version.'))
    if grouping not in IMPLEMENTED_GROUPINGS:
        raise RuleInputError(N_('Grouping findings into one issue is not available yet.'))

    mode = str(data.get('mode') or MODE_DRY_RUN).strip()
    if mode not in MODES:
        raise RuleInputError(N_('The mode must be dry run or live.'))

    daily_cap = data.get('daily_cap')
    daily_cap = DEFAULT_DAILY_CAP if daily_cap in (None, '') else _int(
        daily_cap, label='Daily limit', minimum=1, maximum=MAX_DAILY_CAP)

    return {
        'name': name, 'scope_type': scope_type, 'scope_id': scope_id,
        'severities': severities, 'risk_levels': risk_levels, 'kev_only': _bool(data.get('kev_only')),
        'epss_min': epss_min, 'scanners': scanners, 'categories': categories, 'cwes': cwes,
        'cves': cves, 'component_pattern': pattern or None, 'environments': environments, 'min_age_days': min_age_days,
        'grouping': grouping, 'mode': mode, 'daily_cap': daily_cap,
    }


_FIELDS = ('name', 'scope_type', 'scope_id', 'severities', 'risk_levels', 'kev_only', 'epss_min', 'scanners',
           'categories', 'cwes', 'cves', 'component_pattern', 'environments', 'min_age_days', 'grouping', 'mode',
           'daily_cap')


def _stored(rule):
    return {field: getattr(rule, field) for field in _FIELDS}


def spec_of(rule, *, session=None):
    """The stored rule, validated again as a whole: a `RuleSpec`, or RuleInputError (the rule is skipped, opens nothing)."""
    return RuleSpec.of(clean_rule(_stored(rule), session=session, stored=True))


# -- who may write a rule -----------------------------------------------------------------------------------------------

#: Who writes a Product rule and an installation rule (the name says portfolio from before the rename).
PORTFOLIO_ROLES = frozenset({'admin', 'sec_admin'})


def may_write(user, scope_type, scope_id):
    """K59 a: a Project's rules are written by whoever may bind its issue tracker (admin, `sec_admin`, the Project's
    owners); a portfolio's and the installation's by admin and `sec_admin`. A developer reads and writes nothing."""
    if user is None or not getattr(user, 'is_authenticated', False):
        return False
    if scope_type in (SCOPE_PORTFOLIO, SCOPE_INSTALLATION):
        return getattr(user, 'role', None) in PORTFOLIO_ROLES
    if scope_type == SCOPE_PROJECT:
        from services import issue_binding_service as bindings
        return bool(bindings.may_bind(user, scope_id))
    return False


#: The one answer a writer gets for a rule or a scope it may not change, and for one that does not exist (review F8):
#: the two are not told apart, so the answer says nothing about which ids exist.
_NOT_HERE = N_('You may not change issue rules here.')


def _require_writer(user, scope_type, scope_id):
    if not may_write(user, scope_type, scope_id):
        raise RuleInputError(_NOT_HERE)


def _require_writer_of_new(data, user):
    """The authority check of a new rule, before anything is read about its scope: a person who may not write rules for
    the scope `data` names is refused with the same sentence whether the scope exists or not. A scope type or id that
    does not even parse is left to `clean_rule`, whose refusal names no id."""
    scope_type = str(data.get('scope_type') or '').strip()
    if scope_type == SCOPE_INSTALLATION:
        _require_writer(user, scope_type, None)
        return
    try:
        scope_id = int(str(data.get('scope_id')).strip())
    except (TypeError, ValueError):
        return
    if scope_type in SCOPES:
        _require_writer(user, scope_type, scope_id)


def _rule_for_writer(rule_id, user):
    """The rule `rule_id`, locked (FOR UPDATE) for the caller's transaction, when `user` may change it; RuleInputError
    with one sentence when the rule does not exist or the person may not change it (review F8).

    The lock makes a change wait for a run's pass over the rule (`run_issue_rules` holds the row for the pass), so a
    mode switch never lands in the middle of a pass that read the old mode (review F6)."""
    from models.native import NativeIssueRule
    try:
        rule_id = int(rule_id)
    except (TypeError, ValueError):
        raise RuleInputError(_NOT_HERE) from None
    rule = (db.session.query(NativeIssueRule).filter(NativeIssueRule.id == rule_id)
            .populate_existing().with_for_update().one_or_none())
    if rule is None or not may_write(user, rule.scope_type, rule.scope_id):
        db.session.rollback()
        raise RuleInputError(_NOT_HERE)
    return rule


# -- writing rules (a person's act; each commits with its audit row) -----------------------------------------------------

def _commit_audited(action, rule_id, detail, user):
    from utils.audit import commit_audited_transaction, human_actor
    commit_audited_transaction(action, target_type=AUDIT_TARGET, target_id=rule_id, detail=detail,
                               session=db.session, actor=human_actor(user))


def _describe(rule):
    if rule.scope_type == SCOPE_INSTALLATION:
        where = 'all Projects'
    else:
        where = f"{'Project' if rule.scope_type == SCOPE_PROJECT else 'portfolio'} #{rule.scope_id}"
    return f"'{rule.name}' ({where}, {rule.mode}, limit {rule.daily_cap} a day)"


def create_rule(data, user):
    """Save a new rule, in **dry run** whatever `data` says about the mode (K57 a: a rule is made live by `set_mode`,
    confirmed). The rule; RuleInputError (nothing saved) when the person may not or the rule does not pass. Who may
    write is checked before the scope is read (review F8)."""
    from models.native import NativeIssueRule
    _require_writer_of_new(data, user)
    values = clean_rule(dict(data, mode=MODE_DRY_RUN))
    _require_writer(user, values['scope_type'], values['scope_id'])
    rule = NativeIssueRule(**values, enabled=True, created_by=getattr(user, 'email', None) or getattr(user, 'id', None))
    db.session.add(rule)
    try:
        db.session.flush()
        _commit_audited('issue_rule_create', rule.id, f"Created issue rule {_describe(rule)}", user)
    except Exception:
        db.session.rollback()
        raise
    return rule


#: What a change of a live rule needs a confirmation for (review, part B note 2): everything that decides which
#: findings get an issue, and how many a day. The name and the enabled switch do not.
LIVE_CONFIRMED_FIELDS = ('severities', 'risk_levels', 'kev_only', 'epss_min', 'scanners', 'categories', 'cwes', 'cves',
                         'component_pattern', 'environments', 'min_age_days', 'grouping', 'daily_cap')
LIVE_CHANGE_NEEDS_CONFIRMATION = N_('This rule is live. Tick the box to confirm the change of its criteria or its '
                                    'daily limit.')


def _criteria_changed(rule, values):
    """Whether `values` (cleaned) change what the live `rule` selects or its daily limit. A stored rule that no longer
    passes validation counts as changed."""
    try:
        before = clean_rule(_stored(rule), stored=True)
    except RuleInputError:
        return True
    return any(before[field] != values[field] for field in LIVE_CONFIRMED_FIELDS)


def update_rule(rule_id, data, user, *, confirmed_live_change=False):
    """Change a rule's criteria, limit and name. Its scope and its mode are not changed here (`set_mode` is the only
    way to go live), and the decisions it already made stay. A live rule's criteria or daily limit change only with
    `confirmed_live_change` (the form's confirmation box). The rule; RuleInputError when it does not pass."""
    rule = _rule_for_writer(rule_id, user)
    merged = dict(_stored(rule), **{k: v for k, v in data.items() if k in _FIELDS})
    if 'epss_percent' in data:
        merged['epss_percent'] = data['epss_percent']        # the form's unit; it wins over the stored fraction
    merged.update(scope_type=rule.scope_type, scope_id=rule.scope_id, mode=rule.mode)
    values = clean_rule(merged)
    if rule.mode == MODE_LIVE and not confirmed_live_change and _criteria_changed(rule, values):
        raise RuleInputError(LIVE_CHANGE_NEEDS_CONFIRMATION)
    for field in _FIELDS:
        setattr(rule, field, values[field])
    try:
        _commit_audited('issue_rule_update', rule.id, f"Changed issue rule {_describe(rule)}", user)
    except Exception:
        db.session.rollback()
        raise
    return rule


def set_enabled(rule_id, enabled, user):
    rule = _rule_for_writer(rule_id, user)
    if bool(rule.enabled) == bool(enabled):
        db.session.rollback()       # the row lock
        return rule
    rule.enabled = bool(enabled)
    try:
        _commit_audited('issue_rule_enable' if enabled else 'issue_rule_disable', rule.id,
                        f"{'Enabled' if enabled else 'Disabled'} issue rule {_describe(rule)}", user)
    except Exception:
        db.session.rollback()
        raise
    return rule


def set_mode(rule_id, mode, user, *, confirmed=False):
    """Switch a rule between dry run and live. Going live needs `confirmed` (the page's confirmation) and starts the
    rule afresh: its `would_create` decisions are deleted, so the findings are looked at again and each is decided once
    (K57 a; the daily limit holds from the first day). Going back to dry run keeps the decisions. The rule row is
    locked first, so the switch waits for a run's pass over the rule (review F6)."""
    from models.native import NativeIssueRuleDecision
    if mode not in MODES:
        raise RuleInputError(N_('The mode must be dry run or live.'))
    rule = _rule_for_writer(rule_id, user)
    if rule.mode == mode:
        db.session.rollback()
        return rule
    if mode == MODE_LIVE:
        if not confirmed:
            db.session.rollback()
            raise RuleInputError(N_('Making a rule live needs your confirmation.'))
        # The rule is read again as a whole before it can open anything.
        try:
            clean_rule(dict(_stored(rule), mode=MODE_LIVE), stored=True)
        except RuleInputError:
            db.session.rollback()
            raise
    previous = rule.mode
    rule.mode = mode
    removed = 0
    try:
        if mode == MODE_LIVE:
            removed = (db.session.query(NativeIssueRuleDecision)
                       .filter(NativeIssueRuleDecision.rule_id == rule.id,
                               NativeIssueRuleDecision.outcome == OUTCOME_WOULD_CREATE)
                       .delete(synchronize_session=False))
        _commit_audited('issue_rule_mode_change', rule.id,
                        f"Changed issue rule {_describe(rule)} from {previous} to {mode}"
                        f"{f'; {removed} dry-run decision(s) cleared' if removed else ''}", user)
    except Exception:
        db.session.rollback()
        raise
    return rule


def reset_decisions(rule_id, user):
    """"Evaluate again": delete the rule's `would_create` and `skipped` decisions so those findings are looked at once
    more (review, part B note 3). `staged` and `created` decisions stay: a creation still in the queue is not owed a
    second time, a finding that got its issue keeps it, and today's limit still counts both. A skipped finding staged
    again gets a new decision, and with it a new outbox key (`event_key_for`). The number of decisions deleted."""
    from models.native import NativeIssueRuleDecision
    rule = _rule_for_writer(rule_id, user)
    try:
        removed = (db.session.query(NativeIssueRuleDecision)
                   .filter(NativeIssueRuleDecision.rule_id == rule.id,
                           NativeIssueRuleDecision.outcome.in_(RESET_OUTCOMES))
                   .delete(synchronize_session=False))
        _commit_audited('issue_rule_decision_reset', rule.id,
                        f"Cleared {removed} decision(s) of issue rule {_describe(rule)}", user)
    except Exception:
        db.session.rollback()
        raise
    return removed


def delete_rule(rule_id, user):
    """Delete a rule and, with it (ON DELETE CASCADE), its decisions. Issues it already opened stay where they are; a
    creation it staged and the delivery has not opened yet is settled without an issue (`delivery_gate`)."""
    rule = _rule_for_writer(rule_id, user)
    rule_id = rule.id
    detail = f"Deleted issue rule {_describe(rule)}"
    try:
        db.session.delete(rule)
        db.session.flush()
        _commit_audited('issue_rule_delete', rule_id, detail, user)
    except Exception:
        db.session.rollback()
        raise


def exclude_finding(finding_id, user):
    """A person says "do not open issues for this finding automatically" (plan §3.5): every rule leaves it alone while
    the row exists. True when this call added it. Who may ask is the route's check (it can see the finding)."""
    from models.native import NativeFinding, NativeIssueRuleExclusion
    from utils.audit import commit_audited_transaction, human_actor
    finding_id = int(finding_id)
    if db.session.get(NativeFinding, finding_id) is None:
        raise RuleInputError(N_('The finding does not exist.'))
    result = db.session.execute(
        pg_insert(NativeIssueRuleExclusion).values(finding_id=finding_id, user_id=getattr(user, 'id', None),
                                                   created_at=_now())
        .on_conflict_do_nothing(index_elements=['finding_id']))
    if not result.rowcount:
        db.session.rollback()
        return False
    commit_audited_transaction('issue_rule_exclusion_add', target_type='finding', target_id=finding_id,
                               detail='Excluded the finding from automatic issue creation',
                               session=db.session, actor=human_actor(user))
    return True


def allow_finding(finding_id, user):
    """The reverse of `exclude_finding`. True when a row was removed."""
    from models.native import NativeIssueRuleExclusion
    from utils.audit import commit_audited_transaction, human_actor
    finding_id = int(finding_id)
    removed = (db.session.query(NativeIssueRuleExclusion).filter(NativeIssueRuleExclusion.finding_id == finding_id)
               .delete(synchronize_session=False))
    if not removed:
        db.session.rollback()
        return False
    commit_audited_transaction('issue_rule_exclusion_remove', target_type='finding', target_id=finding_id,
                               detail='Allowed automatic issue creation for the finding again',
                               session=db.session, actor=human_actor(user))
    return True


# -- where the issues would go ------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Destination:
    """Where a Project's rule-made issues go: the binding's target on its connection (INTG-05 part A)."""
    project_id: int
    tracker_type: str
    project_ref: str
    connection_id: int


def project_ids_of(session, spec):
    """The Projects a rule covers: its own, every Project of its portfolio, or every Project there is (an installation
    rule, so a Project added later is covered at once). Which of them have a destination is `destinations_for`'s."""
    from models.native import NativeProject
    if spec.scope_type == SCOPE_PROJECT:
        return [spec.scope_id]
    if spec.scope_type == SCOPE_INSTALLATION:
        return [row[0] for row in session.query(NativeProject.id)]
    return [row[0] for row in session.query(NativeProject.id).filter(NativeProject.prod_type_id == spec.scope_id)]


def refusal_reason_of(resolved):
    """The reason code for a Project whose resolution (`issue_target_service.ResolvedTarget`) offers no target: its own
    row, or the default of its Product or the installation that it inherits, switched off (`binding_disabled`), the
    automatic layer's problem code, or `no_binding` while the automatic switch is off (and for a Project without a
    target of any kind, as before)."""
    from services import issue_target_service as targets
    if resolved.layer in targets.ROW_LAYERS:
        return REASON_BINDING_DISABLED
    if resolved.problem in AUTO_TARGET_REASONS:
        return resolved.problem
    return REASON_NO_BINDING


def destinations_for(session, project_ids, now=None):
    """({project id: Destination}, {project id: reason}) for the Projects a rule covers. A Project is usable when its
    resolved target (`issue_target_service.resolve_targets`: its enabled binding on a saved connection that takes
    issues, or, while `ISSUE_AUTO_TARGET_ENABLED` is on, the GitLab project its repository address names) is there and
    the poll has not paused the connection. The bridge's legacy targets are not offered to rules (plan §0.2). A Project
    without a destination is left out, with `no_binding`, `binding_disabled`, an automatic-target problem code
    (`AUTO_TARGET_REASONS`) or `connection_paused`. The resolution reads through `db.session`."""
    from services import issue_target_service as targets
    now = now or _now()
    usable, refused = {}, {}
    if not project_ids:
        return usable, refused
    resolved = targets.resolve_targets(list(project_ids), preview=False)
    for project_id in project_ids:
        answer = resolved[int(project_id)]
        target = answer.offered()
        if target is None:
            refused[project_id] = refusal_reason_of(answer)
            continue
        paused = getattr(target.connection, 'poll_paused_until', None)
        if paused is not None and paused > now:
            refused[project_id] = REASON_CONNECTION_PAUSED
            continue
        usable[project_id] = Destination(project_id, target.tracker_type, target.ref, target.connection.id)
    return usable, refused


# -- the candidates -----------------------------------------------------------------------------------------------------

def _escape_like(text):
    """The pattern for ILIKE: a percent sign stays a wildcard (organizer answer 5 of the mock review), and the
    underscore, the other LIKE wildcard, and the escape character are literal."""
    return text.replace('\\', '\\\\').replace('_', '\\_')


def pending_revision_finding_ids(session):
    """The findings a pending risk-acceptance revision lists (`NativeRiskAcceptanceRevision.finding_ids`, review F3).
    `risk_approval_service.propose_revision` adds findings to an approved bundle this way: the bundle stays
    `approved` and its `NativeRiskAcceptanceFinding` rows come only with the approval, so for K58 a person is asking to
    accept these findings now. Pending revisions are few; their JSON is read the way the model reads it."""
    from models.native import NativeRiskAcceptanceRevision
    ids = set()
    for revision in session.query(NativeRiskAcceptanceRevision).filter(
            NativeRiskAcceptanceRevision.status == 'pending',
            NativeRiskAcceptanceRevision.finding_ids_json.isnot(None)):
        ids.update(revision.finding_ids)
    return ids


def pending_risk_acceptance_ids(session, finding_ids):
    """The findings of `finding_ids` with a pending risk acceptance request (K58 a): a pending bundle that holds them,
    or a pending revision that lists them (review F3)."""
    from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding
    ids = {int(fid) for fid in finding_ids}
    if not ids:
        return set()
    found = {row[0] for row in session.query(NativeRiskAcceptanceFinding.finding_id)
             .join(NativeRiskAcceptance, NativeRiskAcceptance.id == NativeRiskAcceptanceFinding.risk_acceptance_id)
             .filter(NativeRiskAcceptanceFinding.finding_id.in_(list(ids)), NativeRiskAcceptance.status == 'pending')}
    return found | (pending_revision_finding_ids(session) & ids)


def _verified_inventory_issue_exists():
    """SQL (correlated to `NativeFinding`): an Inventory Watch finding closed as this finding's duplicate
    (`scanner_verified`, `duplicate_of_id`) has an `issue_link` row (any link state) whose issue is not closed
    (ISSUE-RULES-06, K2 with the owner's K3 decision: once the sync has closed the old issue, a rule may open a fresh
    one for this finding)."""
    from sqlalchemy.orm import aliased
    from models.dashboard import IssueLink
    from models.native import NativeFinding
    from services.derived_finding_service import DERIVED_KIND_INVENTORY
    verified = aliased(NativeFinding)
    return exists().where(and_(verified.duplicate_of_id == NativeFinding.id,
                               verified.derived_kind == DERIVED_KIND_INVENTORY,
                               IssueLink.finding_id == verified.id,
                               IssueLink.status.is_distinct_from(LINK_STATUS_CLOSED)))


def covered_by_inventory_issue(session, finding_ids):
    """The findings of `finding_ids` that verified an Inventory Watch finding whose issue is not closed (K2): the set the
    preview and `blocker_of` read in bulk, by the test `candidate_query` applies."""
    from models.native import NativeFinding
    if not finding_ids:
        return set()
    return {row[0] for row in session.query(NativeFinding.id).filter(
        NativeFinding.id.in_(list(finding_ids)), _verified_inventory_issue_exists())}


def candidate_query(session, spec, rule_id, project_ids, now, *, criteria_only=False, exclude_decided=False):
    """The findings `spec` selects among the Projects `project_ids`: (finding id, project id, stored source type or
    None, priority), highest priority first, then by id (the keyset `_after` pages on). The base: robust-active
    (`FindingsService._robust_active_filter`), not derived (a relocation kind; Inventory Watch's `inventory_match` is a
    candidate, ISSUE-RULES-06), older than the floor, no `issue_link` row of any state, in no SCA
    group (part C), no person's exclusion, no pending risk acceptance (a pending bundle or a pending revision), no decision of this rule
    yet, not the scanner finding that verified an Inventory Watch finding whose issue is not closed (K2); then the rule's own criteria. Threat intel is read from `NativeVulnIntel`, never from the finding's own stale
    columns. A category filter keeps findings that have no stored classification (`finding_classification` is
    written lazily, by the finding page): `matching_findings` classifies those in memory and stores nothing.

    `criteria_only` (the preview and the finding page's card, INTG-12 part B) returns the findings the rule's own
    criteria select, whatever else stops them (a link, a person's exclusion, a pending risk acceptance, their age,
    an earlier decision): those are the reasons the page says in words, so they are not filtered out here.
    `exclude_decided` (with `criteria_only`, for the preview and the rule page's "checked again"): leave out the
    findings this rule already decided (staged, created or skipped), as a run does, so work the rule has done is not
    listed as held back again by its own daily limit (review F4). A `would_create` of a dry run stays."""
    from models.dashboard import FindingClassification, IssueLink
    from models.native import (NativeEnvironment, NativeFinding, NativeIssueGroupMember, NativeIssueRuleDecision,
                               NativeIssueRuleExclusion, NativeRiskAcceptance, NativeRiskAcceptanceFinding,
                               NativeScanTool, NativeTest, NativeVulnIntel)
    from services.advisory_identity import effective_cve_expr, effective_cve_in
    from services.derived_finding_service import DERIVED_KIND_INVENTORY
    from services.findings_service import FindingsService

    cutoff = now - max(timedelta(seconds=MIN_AGE_SECONDS), timedelta(days=spec.min_age_days))
    query = (session.query(NativeFinding.id, NativeEnvironment.product_id, FindingClassification.source_type,
                           NativeFinding.priority)
             .select_from(NativeFinding)
             .join(NativeTest, NativeFinding.test_id == NativeTest.id)
             .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
             .outerjoin(FindingClassification, FindingClassification.finding_id == NativeFinding.id)
             .filter(FindingsService._robust_active_filter(),
                     or_(NativeFinding.derived_kind.is_(None), NativeFinding.derived_kind == DERIVED_KIND_INVENTORY),
                     NativeEnvironment.product_id.in_(list(project_ids))))
    if not criteria_only:
        query = query.filter(
            or_(NativeFinding.created.is_(None), NativeFinding.created <= cutoff),
            not_(exists().where(IssueLink.finding_id == NativeFinding.id)),
            not_(_verified_inventory_issue_exists()),
            not_(exists().where(NativeIssueGroupMember.finding_id == NativeFinding.id)),
            not_(exists().where(NativeIssueRuleExclusion.finding_id == NativeFinding.id)),
            not_(exists().where(and_(NativeRiskAcceptanceFinding.finding_id == NativeFinding.id,
                                     NativeRiskAcceptanceFinding.risk_acceptance_id == NativeRiskAcceptance.id,
                                     NativeRiskAcceptance.status == 'pending'))),
            not_(exists().where(and_(NativeIssueRuleDecision.finding_id == NativeFinding.id,
                                     NativeIssueRuleDecision.rule_id == rule_id))))
        in_revision = pending_revision_finding_ids(session)
        if in_revision:
            query = query.filter(NativeFinding.id.notin_(sorted(in_revision)))
    elif exclude_decided and rule_id is not None:
        query = query.filter(not_(exists().where(and_(
            NativeIssueRuleDecision.finding_id == NativeFinding.id, NativeIssueRuleDecision.rule_id == rule_id,
            NativeIssueRuleDecision.outcome.in_((OUTCOME_STAGED, OUTCOME_CREATED, OUTCOME_SKIPPED))))))
    if spec.environments:
        query = query.filter(NativeEnvironment.id.in_(list(spec.environments)))
    if spec.severities:
        query = query.filter(NativeFinding.severity.in_(list(spec.severities)))
    if spec.risk_levels:
        levels = [level for level in spec.risk_levels if level != UNSCORED]
        clauses = []
        if levels:
            clauses.append(NativeFinding.risk_level.in_(levels))
        if UNSCORED in spec.risk_levels:
            clauses.append(or_(NativeFinding.risk_level.is_(None), NativeFinding.risk_level == ''))
        query = query.filter(or_(*clauses))
    if spec.kev_only:
        query = query.filter(exists().where(and_(NativeVulnIntel.cve == effective_cve_expr(),
                                                 NativeVulnIntel.kev_listed.is_(True))))
    if spec.epss_min is not None:
        query = query.filter(exists().where(and_(NativeVulnIntel.cve == effective_cve_expr(),
                                                 NativeVulnIntel.epss_score >= spec.epss_min)))
    if spec.scanners:
        query = query.filter(NativeTest.scan_tool_id.in_(
            select(NativeScanTool.id).where(NativeScanTool.name.in_(list(spec.scanners)))))
    if spec.categories:
        query = query.filter(or_(FindingClassification.id.is_(None),
                                 FindingClassification.source_type.in_(list(spec.categories))))
    if spec.cwes:
        numbers = [int(cwe.split('-')[1]) for cwe in spec.cwes]
        query = query.filter(FindingsService._cwe_filter(numbers))
    if spec.cves:
        # The one matcher of the preview, the dry run, a run and the finding page: the finding's effective CVE (its
        # own, else the one its advisory id resolved to) is one of the listed.
        query = query.filter(effective_cve_in(list(spec.cves)))
    if spec.component_pattern:
        query = query.filter(NativeFinding.component_name.ilike(f'%{_escape_like(spec.component_pattern)}%',
                                                                escape='\\'))
    return query.order_by(NativeFinding.priority.desc().nulls_last(), NativeFinding.id.asc())


def _after(query, position):
    """`query` (ordered by priority descending, NULLs last, then id) from just after `position` (priority, id)."""
    from models.native import NativeFinding
    if position is None:
        return query
    priority, finding_id = position
    if priority is None:
        return query.filter(NativeFinding.priority.is_(None), NativeFinding.id > finding_id)
    return query.filter(or_(NativeFinding.priority < priority,
                            and_(NativeFinding.priority == priority, NativeFinding.id > finding_id),
                            NativeFinding.priority.is_(None)))


def classify_findings(session, finding_ids):
    """{finding id: source type} computed the way the finding page does
    (`FindingsService._determine_auto_classification_values`), in memory only (review F5): the engine and the preview
    never write `finding_classification`. A stored row outranks the live reading elsewhere (AI review's OS gate), so a
    bulk write by the engine would freeze the category of findings nobody opened."""
    from models.native import NativeFinding, NativeScanTool, NativeTest
    from services.findings_service import FindingsService
    found = {}
    if not finding_ids:
        return found
    rows = (session.query(NativeFinding.id, NativeScanTool.name, NativeFinding.description, NativeFinding.file_path,
                          NativeFinding.component_name, NativeFinding.tags)
            .select_from(NativeFinding).join(NativeTest, NativeFinding.test_id == NativeTest.id)
            .outerjoin(NativeScanTool, NativeTest.scan_tool_id == NativeScanTool.id)
            .filter(NativeFinding.id.in_(list(finding_ids))).all())
    for finding_id, tool, description, file_path, component, tags in rows:
        found[finding_id] = FindingsService._determine_auto_classification_values(
            test_type=tool or '', description=description, file_path=file_path, component_name=component, tags=tags)
    return found


def source_types_of(session, finding_ids):
    """{finding id: source type}: the stored classification (`finding_classification`), else `classify_findings`'s
    reading in memory. Nothing is written (review F5)."""
    from models.dashboard import FindingClassification
    ids = [int(fid) for fid in finding_ids]
    if not ids:
        return {}
    found = {fid: source for fid, source in session.query(FindingClassification.finding_id,
                                                          FindingClassification.source_type)
             .filter(FindingClassification.finding_id.in_(ids)) if source}
    found.update(classify_findings(session, [fid for fid in ids if fid not in found]))
    return found


def matching_findings(session, spec, rule_id, project_ids, now, *, limit, criteria_only=False, resume_after=None,
                      exclude_decided=False):
    """([(finding id, project id)], more, resume position): at most `limit` findings `spec` selects among
    `project_ids`, in `candidate_query`'s order. `more` says the list was cut (more matches, or rows not read).

    Without a category criterion the query decides alone: one read of `limit` + 1 rows. With one, a finding without a
    stored classification is classified in memory (`classify_findings`), so the rows are read in keyset pages of
    `RULE_CANDIDATE_LIMIT`, at most `RULE_SCAN_LIMIT` of them, starting after `resume_after` (a run's saved position).
    The position returned is where the next run starts: None when the read reached the end, `resume_after` again when
    the matches filled the list (those are decided now and leave the query), and the last row read when the scan bound
    stopped it, so the next run reads on instead of reading the same rows of other categories again (review F5)."""
    base = candidate_query(session, spec, rule_id, project_ids, now, criteria_only=criteria_only,
                           exclude_decided=exclude_decided)
    if not spec.categories:
        rows = base.limit(limit + 1).all()
        return [(fid, pid) for fid, pid, _source, _priority in rows[:limit]], len(rows) > limit, None
    wanted = set(spec.categories)
    page_size = max(1, RULE_CANDIDATE_LIMIT)
    position = tuple(resume_after) if resume_after else None
    matches, scanned, exhausted = [], 0, False
    while len(matches) <= limit:
        size = min(page_size, RULE_SCAN_LIMIT - scanned)
        if size <= 0:
            break
        page = _after(base, position).limit(size).all()
        scanned += len(page)
        if page:
            position = (page[-1][3], page[-1][0])
            unknown = classify_findings(session, [fid for fid, _pid, source, _p in page if source is None])
            for fid, pid, source, _priority in page:
                if (source or unknown.get(fid)) in wanted:
                    matches.append((fid, pid))
        if len(page) < size:
            exhausted = True
            break
    filled = len(matches) > limit
    if exhausted:
        resume = None
    elif filled:
        resume = tuple(resume_after) if resume_after else None
    else:
        resume = position
    return matches[:limit], filled or not exhausted, resume


def owed_elsewhere(session, rule_id, finding_ids):
    """The findings of `finding_ids` another rule already owes an issue (decision `staged` or `created`)."""
    from models.native import NativeIssueRuleDecision as D
    if not finding_ids:
        return set()
    return {row[0] for row in session.query(D.finding_id).filter(
        D.finding_id.in_(list(finding_ids)), D.rule_id != rule_id, D.outcome.in_(OWED_OUTCOMES))}


def costs_an_issue(decision):
    """SQL: the decision is one issue's worth: not a finding that joined a group (`DECISION_GROUP_MEMBER`), which
    costs none. Every count of "issues opened today" uses it, so the list, the preview and a run agree."""
    return or_(decision.reason.is_(None), decision.reason != DECISION_GROUP_MEMBER)


def decided_today(session, rule_id, now, project_id=None):
    """How many decisions of `rule_id` count against its daily limit since 00:00 UTC: one per issue (a finding of
    its own, or the first finding of a group); a finding that joined a group (`DECISION_GROUP_MEMBER`) costs none.
    With `project_id`, only the decisions on findings of that Project (a product rule counts across its Projects
    otherwise; a person who may not read the rule is told the Project's share only, review F1)."""
    from models.native import NativeEnvironment, NativeFinding, NativeIssueRuleDecision as D, NativeTest
    start = datetime(now.year, now.month, now.day)
    query = session.query(func.count(D.id)).filter(
        D.rule_id == rule_id, D.outcome.in_(CAP_OUTCOMES), D.decided_at >= start, costs_an_issue(D))
    if project_id is not None:
        query = (query.join(NativeFinding, NativeFinding.id == D.finding_id)
                 .join(NativeTest, NativeTest.id == NativeFinding.test_id)
                 .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
                 .filter(NativeEnvironment.product_id == int(project_id)))
    return query.scalar() or 0


# -- one rule, one run --------------------------------------------------------------------------------------------------

def event_key_for(rule_id, decision_ids):
    """The outbox key of a rule's creation for a finding: `issue_create:rule:<rule id>:<finding id>:<decision id>`.
    It is the same on every run while the decision stands (plan §3.3), so staging it twice is a no-op under the
    outbox's unique (event_key, destination); a decision "Evaluate again" deleted and a later run made again has a
    new id, so its creation is a new obligation and not swallowed by the settled one (review F4). `decision_ids`
    maps a finding id to its decision's id."""
    return lambda finding_id: (f"issue_create:rule:{int(rule_id)}:{int(finding_id)}:"
                               f"{int(decision_ids[int(finding_id)])}")


def _record_decision(session, rule_id, finding_id, outcome, reason, now, group_id=None):
    """Insert the decision; its id when this call made it, else None. ON CONFLICT DO NOTHING on (rule, finding): when
    another process decided first, this one stages nothing. `group_id` names the SCA group the decision put the
    finding in (part C)."""
    from models.native import NativeIssueRuleDecision
    result = session.execute(
        pg_insert(NativeIssueRuleDecision)
        .values(rule_id=rule_id, finding_id=finding_id, outcome=outcome, reason=reason, group_id=group_id,
                decided_at=now)
        .on_conflict_do_nothing(constraint='uq_issue_rule_decision_rule_finding')
        .returning(NativeIssueRuleDecision.id))
    row = result.first()
    return row[0] if row is not None else None


def waiting_creations_per_connection(session):
    """{connection id: issue creations still waiting in the delivery queue} (pending, being delivered or to be
    retried), for the Projects whose resolved target (`issue_target_service.resolve_targets`: the Project's binding, or
    the automatic target) names that connection: a rule's and a person's alike, a finding's (`issue_create`) and an SCA
    group's (`issue_group_create`, part C). `RUN_STAGE_CAP` counts them (review F7), so while a tracker is slow or
    down the queue does not grow by a cap every run. A Project's own binding counts even when it is disabled, as
    before; a Project that resolves to nothing counts nowhere."""
    from models.native import NativeEnvironment, NativeFinding, NativeIssueGroup, NativeLifecycleOutbox as O, NativeTest
    from services import issue_target_service as targets
    from services.issue_delivery_service import DESTINATION, EVENT_CREATE, EVENT_GROUP_CREATE
    waiting = (O.destination == DESTINATION, O.status.in_((O.STATUS_PENDING, O.STATUS_PROCESSING, O.STATUS_FAILED)))
    per_project = Counter()
    findings = (session.query(NativeEnvironment.product_id, func.count(O.id))
                .select_from(O)
                .join(NativeFinding, NativeFinding.id == O.aggregate_id)
                .join(NativeTest, NativeTest.id == NativeFinding.test_id)
                .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
                .filter(*waiting, O.event_type == EVENT_CREATE, O.aggregate_type == 'finding')
                .group_by(NativeEnvironment.product_id))
    groups = (session.query(NativeIssueGroup.project_id, func.count(O.id))
              .select_from(O)
              .join(NativeIssueGroup, NativeIssueGroup.id == O.aggregate_id)
              .filter(*waiting, O.event_type == EVENT_GROUP_CREATE, O.aggregate_type == 'issue_group')
              .group_by(NativeIssueGroup.project_id))
    for project_id, count in list(findings) + list(groups):
        per_project[project_id] += count
    counts = Counter()
    if per_project:
        resolved = targets.resolve_targets(list(per_project), preview=False)
        for project_id, count in per_project.items():
            answer = resolved[int(project_id)]
            if answer.row is not None:
                counts[answer.row.connection_id] += count
            elif answer.offered() is not None:
                counts[answer.target.connection.id] += count
    return dict(counts)


class RunState:
    """What one run shares between its rules: the obligations owed per connection (`RUN_STAGE_CAP`: the creations
    still waiting in the queue when the run began, plus the creations and group comments this run staged), the
    findings already owed in this run (a finding two rules match is opened once) and the groups opened in this run (a
    finding that joins one owes no comment: the creation lists it)."""

    def __init__(self, waiting=None):
        self.staged_per_connection = Counter(waiting or {})
        self.staged_findings = set()
        self.groups_created = set()


def _resume_position(rule):
    summary = rule.last_run_summary if isinstance(rule.last_run_summary, dict) else {}
    position = summary.get('resume_after')
    if isinstance(position, (list, tuple)) and len(position) == 2 and isinstance(position[1], int):
        priority = position[0]
        if priority is None or (isinstance(priority, int) and not isinstance(priority, bool)):
            return (priority, position[1])
    return None


def evaluate_rule(session, rule, state, *, now=None, dashboard_url='', only_projects=None):
    """Run one rule against the database and write what it decided, in the caller's transaction (nothing committed).
    The summary dict the rule keeps as `last_run_summary`. RuleInputError when the rule no longer passes validation.

    `only_projects` (ISSUE-EVENTS-01 part C, a hint's pass) narrows the Projects the rule covers to those of them in
    this list; everything else (the caps, the decisions, the grouping, the creation keys) is the sweep's. Such a pass
    does not read the rule's saved `resume_after` position and returns none: that position belongs to the sweep."""
    from services import issue_delivery_service as delivery
    from utils.audit import log_action, system_actor

    now = now or _now()
    spec = spec_of(rule, session=session)
    live = spec.mode == MODE_LIVE
    grouping = spec.grouping == GROUPING_COMPONENT
    summary = {'mode': spec.mode, 'matched': 0, 'would_create': 0, 'staged': 0, 'skipped': {}, 'deferred': {}}
    if grouping:
        summary.update(groups=0, members_added=0, comments=0)
    project_ids = project_ids_of(session, spec)
    if only_projects is not None:
        wanted = set(only_projects)
        project_ids = [pid for pid in project_ids if pid in wanted]
    destinations, refused = destinations_for(session, project_ids, now)
    if refused:
        summary['projects_without_destination'] = dict(Counter(refused.values()))
    remaining_today = max(0, spec.daily_cap - decided_today(session, rule.id, now))
    if not destinations:
        return summary

    candidates, _more, resume = matching_findings(
        session, spec, rule.id, list(destinations), now, limit=RULE_CANDIDATE_LIMIT,
        resume_after=_resume_position(rule) if spec.categories and only_projects is None else None)
    if resume is not None and only_projects is None:
        summary['resume_after'] = list(resume)
    summary['matched'] = len(candidates)
    owed = owed_elsewhere(session, rule.id, [fid for fid, _p in candidates])
    identities = {}
    if grouping:
        # Part C: only package and OS-package findings are grouped. Their category is the stored one, else read in
        # memory as the category criterion reads it (review F5: nothing is written).
        from services import issue_group_service as groups
        sources = source_types_of(session, [fid for fid, _p in candidates])
        identities = groups.identities_of(session, [fid for fid, _p in candidates
                                                    if sources.get(fid) in groups.GROUPABLE_CATEGORIES])
    run = _GroupRun(session, rule, state, summary, live=live, now=now, dashboard_url=dashboard_url)

    def defer(reason):
        summary['deferred'][reason] = summary['deferred'].get(reason, 0) + 1

    staged_by_project = defaultdict(list)
    decision_ids = {}
    for finding_id, project_id in candidates:
        if finding_id in owed or finding_id in state.staged_findings:
            # Another rule opens it (the first wins, K53 a): this rule remembers that and does not look again.
            run.skip_linked(finding_id)
            continue
        destination = destinations[project_id]
        identity = identities.get(finding_id)
        if identity is not None:
            joined = run.join(finding_id, project_id, identity, destination)
            if joined is not None:
                if joined == REASON_RUN_CAP:
                    defer(REASON_RUN_CAP)
                continue
            # No open group: this finding opens one, which costs one issue as a finding of its own does.
        if remaining_today <= 0:
            defer(REASON_DAILY_CAP)
            continue
        if live and state.staged_per_connection[destination.connection_id] >= RUN_STAGE_CAP:
            defer(REASON_RUN_CAP)
            continue
        if identity is not None:
            if run.open(finding_id, project_id, identity, destination):
                remaining_today -= 1
            continue
        decision_id = _record_decision(session, rule.id, finding_id,
                                       OUTCOME_STAGED if live else OUTCOME_WOULD_CREATE, None, now)
        if decision_id is None:
            continue        # decided meanwhile by another process: nothing to stage
        remaining_today -= 1
        if not live:
            summary['would_create'] += 1
            continue
        state.staged_per_connection[destination.connection_id] += 1
        state.staged_findings.add(finding_id)
        staged_by_project[project_id].append(finding_id)
        decision_ids[finding_id] = decision_id
        summary['staged'] += 1

    for project_id, finding_ids in staged_by_project.items():
        destination = destinations[project_id]
        delivery.stage_issue_creations(
            session, finding_ids, destination.project_ref, destination.tracker_type, dashboard_url,
            actor=system_actor(ACTOR_NAME), event_key=event_key_for(rule.id, decision_ids),
            detail_suffix=rule_suffix(rule.id, rule.name),
            payload_extra={'rule_id': rule.id, 'added_labels': [RULE_LABEL]})
    if summary['staged']:
        log_action('issue_rule_run', target_type=AUDIT_TARGET, target_id=rule.id,
                   detail=(f"Rule '{rule.name}' (#{rule.id}) staged {summary['staged']} issue creation(s) of "
                           f"{summary['matched']} matching finding(s); skipped {sum(summary['skipped'].values())}, "
                           f"deferred {sum(summary['deferred'].values())}"
                           + (f"; {summary['groups']} new issue group(s), {summary['members_added']} finding(s) "
                              f"added to open groups" if grouping else '')),
                   actor=system_actor(ACTOR_NAME), session=session, commit=False)
    return summary


class _GroupRun:
    """The grouping half of one rule's evaluation (part C): which group a finding joins or opens, and what that
    writes. In the rule's transaction; nothing committed. `keys` remembers the groups this evaluation met:
    (project id, group key) -> group id, or None for a dry run's group (no row is made for it)."""

    def __init__(self, session, rule, state, summary, *, live, now, dashboard_url):
        self.session = session
        self.rule = rule
        self.state = state
        self.summary = summary
        self.live = live
        self.now = now
        self.dashboard_url = dashboard_url
        self.keys = {}

    def _count(self, field, n=1):
        self.summary[field] = self.summary.get(field, 0) + n

    def skip_linked(self, finding_id):
        if _record_decision(self.session, self.rule.id, finding_id, OUTCOME_SKIPPED, REASON_ALREADY_LINKED, self.now):
            self.summary['skipped'][REASON_ALREADY_LINKED] = self.summary['skipped'].get(REASON_ALREADY_LINKED, 0) + 1

    def _known(self, project_id, identity):
        """(known, group id): whether this evaluation or the database has an open group for the key that can take a
        member. An open group without an issue and without one owed (`issue_group_service.issue_owed_or_present`,
        R12C-01) cannot: a live run closes it and lets its findings go (`dissolve_group`), a dry run only does not
        count it; either way the finding opens a new group with its own creation."""
        from services import issue_group_service as groups
        from utils.audit import system_actor
        key = (project_id, identity.key)
        if key in self.keys:
            return True, self.keys[key]
        group = groups.open_group(self.session, project_id, identity.key)
        if group is None:
            return False, None
        if not groups.issue_owed_or_present(self.session, group.id):
            if self.live:
                # Every member is let go: the open ones are regrouped by the next run, and that group's own
                # creation then settles them (a refusal keeps their decisions, so nothing loops).
                groups.dissolve_group(self.session, group.id, actor=system_actor(ACTOR_NAME), free=groups.FREE_ALL,
                                      why='it had no issue and none was owed when a new finding of its component '
                                          f'matched rule #{self.rule.id}')
            return False, None
        self.keys[key] = group.id
        return True, group.id

    def join(self, finding_id, project_id, identity, destination):
        """Add the finding to the open group of its key, if there is one. None when there is none (the caller opens
        it); 'joined', 'skipped' or REASON_RUN_CAP otherwise."""
        from services import issue_delivery_service as delivery
        from services import issue_group_service as groups
        from utils.audit import log_action, system_actor
        known, group_id = self._known(project_id, identity)
        if not known:
            return None
        if not self.live:
            if _record_decision(self.session, self.rule.id, finding_id, OUTCOME_WOULD_CREATE, DECISION_GROUP_MEMBER,
                                self.now, group_id=group_id):
                self.summary['would_create'] += 1
                self._count('members_added')
            return 'joined'
        announce = group_id not in self.state.groups_created
        if announce and self.state.staged_per_connection[destination.connection_id] >= RUN_STAGE_CAP:
            return REASON_RUN_CAP
        if not groups.finding_is_free(self.session, finding_id):
            # A person opened an issue for it (or it joined a group) since the candidates were read.
            self.skip_linked(finding_id)
            return 'skipped'
        if not groups.lock_open_group(self.session, group_id):
            # The delivery closed the group meanwhile (its issue was not created, R12C-01): the finding opens a new
            # one. The row lock holds the group open until this run commits.
            self.keys.pop((project_id, identity.key), None)
            return None
        if not _record_decision(self.session, self.rule.id, finding_id, OUTCOME_STAGED, DECISION_GROUP_MEMBER,
                                self.now, group_id=group_id):
            return 'skipped'
        groups.add_member(self.session, group_id, finding_id, self.now)
        self.state.staged_findings.add(finding_id)
        self.summary['staged'] += 1
        self._count('members_added')
        if announce:
            # The group's issue was owed by an earlier run: the new member is announced by a comment (plan §3.2).
            lines = groups.member_lines(self.session, group_id, open_only=False, finding_ids=[finding_id])
            if lines:
                delivery.stage_issue_group_member_comment(
                    self.session, group_id, finding_id, groups.member_comment(lines[0], self.dashboard_url),
                    tracker_type=destination.tracker_type, project_ref=destination.project_ref)
                self.state.staged_per_connection[destination.connection_id] += 1
                self._count('comments')
            log_action('issue_group_member_added', target_type=groups.AUDIT_TARGET, target_id=group_id,
                       detail=f"Added finding #{int(finding_id)} to issue group #{int(group_id)} "
                              f"(rule #{self.rule.id})",
                       actor=system_actor(ACTOR_NAME), session=self.session, commit=False)
        return 'joined'

    def open(self, finding_id, project_id, identity, destination):
        """Open the group of the finding's key with the finding as its first member, and owe its issue (a dry run:
        only the decision). True when it cost an issue of the daily limit."""
        from services import issue_delivery_service as delivery
        from services import issue_group_service as groups
        from utils.audit import log_action, system_actor
        key = (project_id, identity.key)
        if not self.live:
            if not _record_decision(self.session, self.rule.id, finding_id, OUTCOME_WOULD_CREATE, None, self.now):
                return False
            self.keys[key] = None
            self.summary['would_create'] += 1
            self._count('groups')
            return True
        if not groups.finding_is_free(self.session, finding_id):
            self.skip_linked(finding_id)
            return False
        group, created = groups.create_group(self.session, rule_id=self.rule.id, project_id=project_id,
                                             identity=identity, now=self.now)
        self.keys[key] = group.id
        if not created:
            # Another writer opened the group meanwhile: the finding joins it.
            self.join(finding_id, project_id, identity, destination)
            return False
        if not _record_decision(self.session, self.rule.id, finding_id, OUTCOME_STAGED, None, self.now,
                                group_id=group.id):
            return False
        groups.add_member(self.session, group.id, finding_id, self.now)
        self.state.groups_created.add(group.id)
        self.state.staged_findings.add(finding_id)
        self.state.staged_per_connection[destination.connection_id] += 1
        self.summary['staged'] += 1
        self._count('groups')
        delivery.stage_issue_group_creation(
            self.session, group.id, destination.project_ref, destination.tracker_type, self.dashboard_url,
            actor=system_actor(ACTOR_NAME), detail_suffix=rule_suffix(self.rule.id, self.rule.name),
            payload_extra={'rule_id': self.rule.id, 'added_labels': [RULE_LABEL]})
        log_action('issue_group_created', target_type=groups.AUDIT_TARGET, target_id=group.id,
                   detail=f"Opened issue group #{group.id} in Project #{int(project_id)} (rule #{self.rule.id})",
                   actor=system_actor(ACTOR_NAME), session=self.session, commit=False)
        return True


def _lock_rule_for_pass(session, rule_id):
    """The enabled rule `rule_id`, its row locked (FOR NO KEY UPDATE) until the pass commits or rolls back (review
    F6): a mode switch, an edit or a delete waits for the pass, so a pass that read the rule in dry run cannot write
    `would_create` decisions onto a rule that went live meanwhile. The lock is per rule pass, not for the run."""
    from models.native import NativeIssueRule
    rule = (session.query(NativeIssueRule).filter(NativeIssueRule.id == rule_id)
            .populate_existing().with_for_update(key_share=True).one_or_none())
    if rule is None or not rule.enabled:
        session.rollback()
        return None
    return rule


def run_issue_rules(app, *, session=None, now=None, clock=None, outcome=None, budget_seconds=RULES_RUN_BUDGET_SECONDS):
    """One run of the `issue_rules` job: the enabled rules one after the other, each in a transaction of its own that
    holds its decisions, its obligations, its audit row and its `last_run_*`, with the rule's row locked for the pass.
    The counts as a dict, and reported to `outcome` (Job Health). Off (the switch), it does nothing. A rule that no
    longer passes validation is skipped and logged; one that raises is rolled back, logged under a reference and
    counted failed, and the next rule still runs."""
    from models.native import NativeIssueRule
    from services.settings_service import get_dashboard_url

    session = session if session is not None else db.session
    now = now or _now()
    clock = clock or time.monotonic
    counts = {'rules': 0, 'staged': 0, 'would_create': 0, 'skipped_rules': 0, 'failed_rules': 0, 'deferred_rules': 0}
    if not engine_enabled():
        return counts
    rules = session.query(NativeIssueRule).filter(NativeIssueRule.enabled.is_(True)).order_by(NativeIssueRule.id).all()
    rule_ids = [rule.id for rule in rules]
    state = RunState(waiting_creations_per_connection(session) if rule_ids else None)
    session.rollback()
    deadline = clock() + budget_seconds
    dashboard_url = get_dashboard_url(fallback='')
    for position, rule_id in enumerate(rule_ids):
        if clock() >= deadline:
            counts['deferred_rules'] = len(rule_ids) - position
            break
        try:
            rule = _lock_rule_for_pass(session, rule_id)
        except Exception as exc:
            session.rollback()
            counts['failed_rules'] += 1
            logger.error("Issue rules: rule #%s could not be read (reference %s).", rule_id,
                         log_internal_error('ISSUE_RULES', exc))
            continue
        if rule is None:
            continue
        counts['rules'] += 1
        try:
            summary = evaluate_rule(session, rule, state, now=now, dashboard_url=dashboard_url)
            rule.last_run_at = now
            rule.last_run_summary = summary
            session.commit()
        except RuleInputError:
            session.rollback()
            counts['skipped_rules'] += 1
            logger.warning("Issue rules: rule #%s no longer passes validation; it was skipped and opened nothing.",
                           rule_id)
            _note_rule_problem(session, rule_id, 'invalid', now)
            continue
        except Exception as exc:
            session.rollback()
            counts['failed_rules'] += 1
            logger.error("Issue rules: rule #%s failed (reference %s).", rule_id, log_internal_error('ISSUE_RULES', exc))
            continue
        counts['staged'] += summary['staged']
        counts['would_create'] += summary['would_create']
    if outcome is not None:
        outcome.report(succeeded=counts['staged'] + counts['would_create'], failed=counts['failed_rules'],
                       skipped=counts['skipped_rules'], processed=counts['rules'])
        if counts['failed_rules'] or counts['skipped_rules']:
            outcome.note(f"{counts['failed_rules']} rule(s) failed, {counts['skipped_rules']} skipped as invalid")
    return counts


def _note_rule_problem(session, rule_id, problem, now):
    """Keep on the rule that its last run could not read it, so the rule's page can say so. Its own small transaction;
    a failure here is only logged."""
    from models.native import NativeIssueRule
    try:
        rule = session.get(NativeIssueRule, rule_id)
        if rule is not None:
            rule.last_run_at = now
            rule.last_run_summary = {'mode': rule.mode, 'problem': problem}
            session.commit()
    except Exception:
        session.rollback()
        logger.warning("Issue rules: rule #%s's problem could not be recorded.", rule_id, exc_info=True)


# -- hints: a rule looks at one Project soon after a scan import or a reopen (ISSUE-EVENTS-01 part C) ---------------------

def hint_event_key(project_id, moment):
    """One hint per Project and UTC minute: every import of the Project inside that minute collapses onto it."""
    return f"issue_rules:project:{int(project_id)}:{moment.strftime('%Y%m%d%H%M')}"


def queue_hints(session, *, project_ids=None, finding_ids=None, reason, now=None, new=0, reactivated=0,
                test_import_id=None, follow_up=False):
    """Queue one hint per Project (named by `project_ids`, or the Projects of `finding_ids`) for
    `issue_rule_hints_job`, in the caller's transaction: the hint commits with the change that caused it and a
    rollback takes it back. The number of Projects hinted; 0 while the switch is off or no rule is on
    (`rules_needed`), or when the hint could not be written.

    It never raises and never poisons the caller's transaction: its statements run in a savepoint, and a failure is
    logged only. The row is claimable `HINT_DEBOUNCE_SECONDS` after the latest import of the minute
    (`postpone_pending`): a finding must be `MIN_AGE_SECONDS` old to be a candidate, so a second import of the same
    minute is not left for the sweep.

    `follow_up` (part D, a burst's next window): the hint of the UTC minute after `now`, claimable then. Its key is
    that minute's, so it never meets the row of the hint being served (that one is an import's minute, at least a
    debounce back) and, if an import already hinted that minute, joins it."""
    from services import outbox_service

    now = now or _now()
    try:
        with session.begin_nested():
            if not rules_needed(session):
                return 0
            wanted = {int(pid) for pid in (project_ids or ()) if pid is not None}
            if finding_ids:
                from models.native import NativeEnvironment, NativeFinding, NativeTest
                wanted.update(row[0] for row in (
                    session.query(NativeEnvironment.product_id).select_from(NativeFinding)
                    .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                    .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
                    .filter(NativeFinding.id.in_(list(finding_ids)), NativeEnvironment.product_id.isnot(None))
                    .distinct()))
            if not wanted:
                return 0
            due = now + timedelta(seconds=HINT_DEBOUNCE_SECONDS)
            key_moment = due if follow_up else now
            outbox_service.enqueue_many(session, [{
                'event_type': HINT_EVENT, 'event_key': hint_event_key(project_id, key_moment),
                'destinations': [HINT_DESTINATION], 'aggregate_type': 'product', 'aggregate_id': project_id,
                'payload': {'reason': reason, 'new': new, 'reactivated': reactivated,
                            'test_import_id': test_import_id},
                'not_before': due,
            } for project_id in sorted(wanted)], postpone_pending=True)
            return len(wanted)
    except Exception:
        logger.warning("Issue rules: a hint (%s) could not be queued; the sweep covers it.", reason, exc_info=True)
        return 0


def _rule_ids_covering(session, project_id):
    """The enabled rules whose scope covers the Project (its own, its portfolio's, or an installation rule), in id
    order. Empty when the Project is gone."""
    from models.native import NativeIssueRule, NativeProject
    prod_type_id = session.query(NativeProject.prod_type_id).filter(NativeProject.id == project_id).first()
    if prod_type_id is None:
        return []
    scope = or_(NativeIssueRule.scope_type == SCOPE_INSTALLATION,
                and_(NativeIssueRule.scope_type == SCOPE_PROJECT, NativeIssueRule.scope_id == project_id),
                and_(NativeIssueRule.scope_type == SCOPE_PORTFOLIO, NativeIssueRule.scope_id == prod_type_id[0]))
    return [row[0] for row in (session.query(NativeIssueRule.id)
                               .filter(NativeIssueRule.enabled.is_(True), scope).order_by(NativeIssueRule.id))]


def _run_hint(session, project_id, state, now, dashboard_url, counts):
    """One hint's pass: every enabled rule that covers the Project, each in a transaction of its own with the rule's
    row locked, as in `run_issue_rules`. A hint's pass leaves the rule's `last_run_*` (the sweep's report) as it is;
    its decisions, its obligations and its audit row are the record.

    Returns `(failed, more)`: `failed` when a rule raised; `more` when a rule's pass was cut short by `RUN_STAGE_CAP`
    (`run_cap` deferrals) and is worth another window: it staged at least one creation (progress: a pass that
    staged none, because the connection's queue was already full, ends the chain and the sweep covers the rest)
    and deferred nothing for the `daily_cap` (that changes at the next UTC day, not in a minute)."""
    failed = False
    more = False
    rule_ids = _rule_ids_covering(session, project_id)
    session.rollback()
    for rule_id in rule_ids:
        try:
            rule = _lock_rule_for_pass(session, rule_id)
        except Exception as exc:
            session.rollback()
            failed = True
            logger.error("Issue rule hints: rule #%s could not be read (reference %s).", rule_id,
                         log_internal_error('ISSUE_RULE_HINTS', exc))
            continue
        if rule is None:
            continue
        counts['rules'] += 1
        try:
            summary = evaluate_rule(session, rule, state, now=now, dashboard_url=dashboard_url,
                                    only_projects=[project_id])
            session.commit()
        except RuleInputError:
            session.rollback()
            counts['skipped_rules'] += 1
            logger.warning("Issue rule hints: rule #%s no longer passes validation; it opened nothing.", rule_id)
            _note_rule_problem(session, rule_id, 'invalid', now)
            continue
        except Exception as exc:
            session.rollback()
            failed = True
            logger.error("Issue rule hints: rule #%s failed (reference %s).", rule_id,
                         log_internal_error('ISSUE_RULE_HINTS', exc))
            continue
        counts['staged'] += summary['staged']
        counts['would_create'] += summary['would_create']
        deferred = summary['deferred']
        if deferred.get(REASON_RUN_CAP) and summary['staged'] and not deferred.get(REASON_DAILY_CAP):
            more = True
    return failed, more


def run_issue_rule_hints(app, *, session=None, now=None, clock=None, outcome=None, owner=None,
                         budget_seconds=HINT_RUN_BUDGET_SECONDS):
    """One run of the `issue_rule_hints` job: claim up to `HINT_BATCH` due hints (the outbox's batch claim, each claim
    its own commit) and run, for each hinted Project, every enabled rule that covers it (`evaluate_rule(only_projects=)`:
    the sweep's caps, grouping, decision uniqueness and creation keys). A served hint is `delivered`; one whose pass
    raised is `failed` (the outbox's backoff, a dead letter after `MAX_ATTEMPTS`); one the run's budget did not
    reach is handed back untouched. Counts as a dict, also reported to `outcome` (Job Health). With the switch off
    hints are delivered with nothing done. Nothing here calls a tracker."""
    from services import outbox_service
    from services.settings_service import get_dashboard_url

    session = session if session is not None else db.session
    clock = clock or time.monotonic
    counts = {'hints': 0, 'rules': 0, 'staged': 0, 'would_create': 0, 'skipped_rules': 0, 'failed_hints': 0,
              'released': 0, 'follow_ups': 0}
    owner = owner or outbox_service.worker_identity()
    rows = outbox_service.claim_batch(session, destination=HINT_DESTINATION, owner=owner, limit=HINT_BATCH,
                                      now=now, event_types=[HINT_EVENT])
    if not rows:
        return counts
    claimed = [(row.id, row.aggregate_id) for row in rows]
    enabled = engine_enabled()
    state = RunState(waiting_creations_per_connection(session)) if enabled else None
    session.rollback()
    deadline = clock() + budget_seconds
    dashboard_url = get_dashboard_url(fallback='') if enabled else ''
    for row_id, project_id in claimed:
        if clock() >= deadline:
            outbox_service.release_claim(session, row_id, owner, now=now)
            counts['released'] += 1
            continue
        counts['hints'] += 1
        if project_id is None:
            outbox_service.mark_dead_letter(session, row_id, 'the hint names no Project', owner, now=now)
            counts['failed_hints'] += 1
            continue
        failed = more = False
        if enabled:
            failed, more = _run_hint(session, project_id, state, now or _now(), dashboard_url, counts)
        if more and not failed:
            # A burst: the pass staged its cap and candidates remain. One more hint, for the next minute, so a big
            # import drains at about `RUN_STAGE_CAP` a minute per connection. It cannot loop: it is written only
            # after a pass that staged something (every staged finding leaves the candidates for good, and the
            # daily cap bounds the rest), and the next pass writes the next one only if it again staged something.
            if queue_hints(session, project_ids=[project_id], reason='follow_up', now=now or _now(),
                           follow_up=True):
                counts['follow_ups'] += 1
            session.commit()
        if failed:
            counts['failed_hints'] += 1
            outbox_service.mark_failed(session, row_id, "a rule failed in this hint's pass; see the log", owner,
                                       now=now)
        else:
            outbox_service.mark_delivered(session, row_id, owner, now=now)
    if outcome is not None:
        outcome.report(succeeded=counts['hints'] - counts['failed_hints'], failed=counts['failed_hints'],
                       skipped=counts['skipped_rules'], processed=counts['hints'])
        if counts['failed_hints'] or counts['skipped_rules']:
            outcome.note(f"{counts['failed_hints']} hint(s) failed, {counts['skipped_rules']} rule(s) skipped as invalid")
    return counts


# -- the delivery's checks and its report back --------------------------------------------------------------------------

def delivery_gate(session, rule_id, finding_id):
    """Whether a creation `rule_id` staged for `finding_id` may still be opened now (review F1): None when it may,
    else the reason code it is settled with. Read again at delivery, in this order: the installation switch, the rule
    (exists, enabled, live), the finding (robust-active), a person's exclusion, a pending risk acceptance (a bundle or
    a revision, review F3). The binding is the delivery's own check (`creation_decision` with `binding_only`)."""
    from models.native import NativeFinding, NativeIssueRule, NativeIssueRuleExclusion
    from services.findings_service import FindingsService
    if not engine_enabled():
        return REASON_SWITCHED_OFF
    rule = (session.query(NativeIssueRule).filter(NativeIssueRule.id == int(rule_id))
            .populate_existing().one_or_none())
    if rule is None:
        return REASON_RULE_GONE
    if not rule.enabled:
        return REASON_RULE_DISABLED
    if rule.mode != MODE_LIVE:
        return REASON_RULE_DRY_RUN
    robust = session.query(NativeFinding.id).filter(NativeFinding.id == int(finding_id),
                                                    FindingsService._robust_active_filter()).first()
    if robust is None:
        return REASON_NOT_ACTIVE
    if session.query(NativeIssueRuleExclusion.id).filter_by(finding_id=int(finding_id)).first() is not None:
        return REASON_PERSON_EXCLUDED
    if pending_risk_acceptance_ids(session, [finding_id]):
        return REASON_PENDING_RA
    return None


def group_delivery_gate(session, rule_id, group_id):
    """`delivery_gate` for the creation of SCA group `group_id`'s issue, which rule `rule_id` staged (part C with
    review F1): (reason, {member finding id: reason}). `reason` is the group's own, None when the issue may still be
    opened: the switch, then the rule that opened the group (exists, enabled, live). The members' own tests are per
    member: a person's exclusion or a pending risk acceptance (a bundle or a revision) takes that member out of the
    issue (the dict). A member that is no longer open stays a member and is simply not listed (part D follows it)."""
    from models.native import NativeIssueGroupMember as Member, NativeIssueRule, NativeIssueRuleExclusion
    if not engine_enabled():
        return REASON_SWITCHED_OFF, {}
    rule = (session.query(NativeIssueRule).filter(NativeIssueRule.id == int(rule_id))
            .populate_existing().one_or_none())
    if rule is None:
        return REASON_RULE_GONE, {}
    if not rule.enabled:
        return REASON_RULE_DISABLED, {}
    if rule.mode != MODE_LIVE:
        return REASON_RULE_DRY_RUN, {}
    members = [row[0] for row in session.query(Member.finding_id)
               .filter(Member.group_id == int(group_id), Member.removed_at.is_(None))]
    if not members:
        return None, {}
    held = {row[0]: REASON_PERSON_EXCLUDED for row in session.query(NativeIssueRuleExclusion.finding_id)
            .filter(NativeIssueRuleExclusion.finding_id.in_(members))}
    for finding_id in pending_risk_acceptance_ids(session, members):
        held.setdefault(finding_id, REASON_PENDING_RA)
    return None, held


def member_comment_gate(session, finding_id):
    """Whether the comment that announces `finding_id` on its SCA group's issue may still be posted (final review F2):
    None when it may, else the reason it is settled with, without a tracker call. Read again at delivery: the
    installation switch, then a person's exclusion. The rule's state is not read: the comment goes to an issue that
    already exists, for a member that already joined it."""
    from models.native import NativeIssueRuleExclusion
    if not engine_enabled():
        return REASON_SWITCHED_OFF
    if session.query(NativeIssueRuleExclusion.id).filter_by(finding_id=int(finding_id)).first() is not None:
        return REASON_PERSON_EXCLUDED
    return None


def binding_refusal_reason_for_group(session, group_id):
    """`binding_refusal_reason` for an SCA group's Project."""
    from models.native import NativeIssueGroup
    group = session.get(NativeIssueGroup, int(group_id))
    return _target_refusal_reason(group.project_id if group is not None else None)


def _target_refusal_reason(project_id):
    """The reason code for a Project's resolution that no longer offers the target a rule staged for: none (the
    Project has no target any more), switched off, a problem of the automatic layer, or another target since."""
    from services import issue_target_service as targets
    resolved = targets.resolve_target(project_id, preview=False) if project_id else None
    if resolved is None or resolved.offered() is None:
        return refusal_reason_of(resolved) if resolved is not None else REASON_NO_BINDING
    return REASON_TARGET_CHANGED


def note_group_skipped(group_id, reason, rule_id=None):
    """The delivery settled SCA group `group_id`'s creation without an issue (part C with review F1, F2, F4): the
    group's `staged` decisions become the terminal `skipped` with `reason`, those of rule `rule_id` only when it is
    given (a reason about one rule), else every rule's (the switch, the binding). Commits; idempotent."""
    from models.native import NativeIssueRuleDecision as D
    query = db.session.query(D).filter(D.group_id == int(group_id), D.outcome == OUTCOME_STAGED)
    if rule_id is not None:
        query = query.filter(D.rule_id == int(rule_id))
    query.update({D.outcome: OUTCOME_SKIPPED, D.reason: reason}, synchronize_session=False)
    db.session.commit()


def note_group_creation_failed(session, group_id):
    """SCA group `group_id`'s creation became a dead letter (final review N1): the `staged` decisions of its open
    findings become the terminal `skipped:creation_failed`, in `session`'s transaction (nothing committed), so the
    next evaluation does not group the same findings again and "Evaluate again" is the retry. The decisions of
    members that are not open are left `staged`: closing the group deletes them, and such a finding is a candidate
    again when it reopens. The number settled."""
    from models.native import NativeFinding, NativeIssueRuleDecision as D
    from services.findings_service import FindingsService
    open_ids = db.select(NativeFinding.id).where(FindingsService._robust_active_filter())
    return session.query(D).filter(
        D.group_id == int(group_id), D.outcome == OUTCOME_STAGED, D.finding_id.in_(open_ids)).update(
        {D.outcome: OUTCOME_SKIPPED, D.reason: REASON_CREATION_FAILED}, synchronize_session=False)


def binding_refusal_reason(session, finding_id):
    """The reason code for a rule's creation the Project's resolved target no longer takes: no target, one that offers
    nothing (disabled, its connection off or without Issues), the automatic layer's problem, or another target since
    the staging."""
    from services.issue_target_service import project_id_of_finding
    return _target_refusal_reason(project_id_of_finding(finding_id))


def note_created(rule_id, finding_id, link_id):
    """The delivery opened the issue a rule staged: its decision becomes `created` and names the link. Idempotent."""
    from models.native import NativeIssueRuleDecision as D
    db.session.query(D).filter(D.rule_id == rule_id, D.finding_id == finding_id).update(
        {D.outcome: OUTCOME_CREATED, D.reason: None, D.issue_link_id: link_id}, synchronize_session=False)
    db.session.commit()


def note_skipped(rule_id, finding_id, reason):
    """The delivery settled a creation a rule staged without an issue (review F4): its `staged` decision becomes the
    terminal `skipped` with `reason`, so it no longer counts against the daily limit nor makes other rules leave the
    finding alone, and "Evaluate again" can clear it. A decision that is not `staged` is left as it is. Idempotent."""
    from models.native import NativeIssueRuleDecision as D
    db.session.query(D).filter(D.rule_id == rule_id, D.finding_id == finding_id, D.outcome == OUTCOME_STAGED).update(
        {D.outcome: OUTCOME_SKIPPED, D.reason: reason}, synchronize_session=False)
    db.session.commit()


# -- why a finding gets no issue ----------------------------------------------------------------------------------------

def blocker_of(session, finding_id, *, now=None, min_age_days=DEFAULT_MIN_AGE_DAYS):
    """The first fixed reason (`REASONS`) a finding is not an issue candidate for any rule, or None when nothing in
    the general checks stops it. Computed, not stored: it is what the finding page and the preview say, and it applies
    the same tests as `candidate_query`, one finding at a time. Rule criteria (severity, scanner, ...) are not here."""
    from models.dashboard import IssueLink, LINK_CREATING, LINK_ORPHANED
    from models.native import NativeEnvironment, NativeFinding, NativeIssueRuleExclusion, NativeTest
    from services.findings_service import FindingsService
    now = now or _now()
    finding = session.get(NativeFinding, finding_id)
    if finding is None:
        return None
    robust = session.query(NativeFinding.id).filter(NativeFinding.id == finding_id,
                                                    FindingsService._robust_active_filter()).first()
    if robust is None:
        return REASON_NOT_ACTIVE
    from services.derived_finding_service import DERIVED_KIND_INVENTORY
    if finding.derived_kind and finding.derived_kind != DERIVED_KIND_INVENTORY:
        return REASON_DERIVED
    link = session.query(IssueLink).filter(IssueLink.finding_id == finding_id).first()
    if link is not None:
        if link.link_state == LINK_CREATING:
            return REASON_IN_PROGRESS
        if link.link_state == LINK_ORPHANED:
            return REASON_ORPHANED
        return REASON_ALREADY_LINKED
    if covered_by_inventory_issue(session, [finding_id]):
        return REASON_INVENTORY_ISSUE
    from services.issue_group_service import group_of_finding
    if group_of_finding(session, finding_id) is not None:
        return REASON_COVERED_BY_GROUP
    if session.query(NativeIssueRuleExclusion.id).filter_by(finding_id=finding_id).first() is not None:
        return REASON_PERSON_EXCLUDED
    if pending_risk_acceptance_ids(session, [finding_id]):
        return REASON_PENDING_RA
    created = finding.created
    if created is not None:
        created = created.astimezone(timezone.utc).replace(tzinfo=None) if created.tzinfo else created
        if created > now - max(timedelta(seconds=MIN_AGE_SECONDS), timedelta(days=min_age_days)):
            return REASON_TOO_YOUNG
    project_id = (session.query(NativeEnvironment.product_id)
                  .join(NativeTest, NativeTest.environment_id == NativeEnvironment.id)
                  .filter(NativeTest.id == finding.test_id).scalar())
    _usable, refused = destinations_for(session, [project_id], now)
    return refused.get(project_id)
