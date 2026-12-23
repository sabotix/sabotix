"""Centralized Action Capability & Authorization Service (ACT-01).

Single point of truth for evaluating whether a user is permitted and a target
is eligible to perform an action across the Sabotix application.

Ensures that UI rendering and backend route/service enforcement consume
the exact same capability decisions (fail-closed, no duplicate policy tables).
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Dict, Iterable, Optional, Set, Tuple

from flask import current_app, has_request_context
from flask_babel import gettext

logger = logging.getLogger(__name__)


_OPEN_FIELDS = {'active': True, 'mitigated': None, 'false_p': False, 'duplicate': False, 'out_of_scope': False,
                'risk_accepted': False}


def _finding_is_open(finding) -> bool:
    """Is the finding open, by `FindingsService.is_robust_active`? A row or a dict; a field it does not carry reads as
    "not closed" (`active` as True), so a partial dict or a stand-in is judged by the fields it has."""
    from services.findings_service import FindingsService
    if isinstance(finding, dict):
        return FindingsService.is_robust_active({**_OPEN_FIELDS, **finding})
    return FindingsService.is_robust_active({name: getattr(finding, name, default)
                                             for name, default in _OPEN_FIELDS.items()})


def _request_cache(name: str) -> Optional[dict]:
    """A dict that lives exactly as long as the current request, or None.

    On the request object rather than `g`: `g` belongs to the app context,
    which an outer context (a test, a CLI command, a worker) can keep alive
    across requests -- and then yesterday's decision answers today's request.
    """
    if not has_request_context():
        return None
    from flask import request
    req = request._get_current_object()
    cache = req.__dict__.get(name)
    if cache is None:
        cache = req.__dict__[name] = {}
    return cache


@dataclass(frozen=True)
class CapabilityDecision:
    """Represents the authorization and eligibility outcome for an action.

    Truthiness evaluates directly to `allowed` so that:
        `{% if caps.run_scan %}` or `{% if decision %}` works transparently in Jinja2.
    """
    action: str
    allowed: bool
    permitted: bool
    eligible: bool
    reason_code: str
    reason: str = ""

    def __bool__(self) -> bool:
        return self.allowed

    def to_dict(self) -> Dict[str, Any]:
        return {
            'action': self.action,
            'allowed': self.allowed,
            'permitted': self.permitted,
            'eligible': self.eligible,
            'reason_code': self.reason_code,
            'reason': self.reason,
        }


class ActionCapabilityService:
    """Evaluates granular permissions and target state eligibility."""

    # Standard action keys
    PROJECT_RUN_SCAN = 'project.run_scan'
    PROJECT_SCHEDULE = 'project.schedule'
    PROJECT_MANAGE_ACCESS = 'project.manage_access'
    PROJECT_EDIT_SETTINGS = 'project.edit_settings'
    PROJECT_NEW_FINDING = 'project.new_finding'
    PROJECT_EXPORT_JSON = 'project.export_json'
    PROJECT_EXPORT_SUPPRESSIONS = 'project.export_suppressions'
    PROJECT_SCAN_REPORT = 'project.scan_report'
    PROJECT_DELETE_SCAN = 'project.delete_scan'

    PRODUCT_VIEW_DAST_ROUTES = 'product.view_dast_routes'
    PRODUCT_MANAGE_DAST_ROUTES = 'product.manage_dast_routes'
    PRODUCT_DAST_HOSTS = 'product.dast_hosts'
    PRODUCT_SCAN_REPORT = 'product.scan_report'

    FINDING_EDIT = 'finding.edit'
    FINDING_MARK_FP = 'finding.mark_false_positive'
    FINDING_REVERT_FP = 'finding.revert_false_positive'
    FINDING_REQUEST_RA = 'finding.request_risk_acceptance'
    FINDING_REVERT_RA = 'finding.revert_risk_acceptance'
    FINDING_CREATE_ISSUE = 'finding.create_issue'
    FINDING_ADD_NOTE = 'finding.add_note'
    FINDING_APPLY_AI_FP = 'finding.apply_ai_fp'
    FINDING_RETRY_AI_REVIEW = 'finding.retry_ai_review'
    FINDING_ASSESS_AI_REVIEW = 'finding.assess_ai_review'
    FINDING_TRIAGE_ADVISORY = 'finding.triage_advisory_verdict'
    FINDING_AGREE_ADVISORY_FP = 'finding.agree_advisory_fp'
    FINDING_CPE_FEEDBACK = 'finding.cpe_check_feedback'
    FINDING_AGREE_CPE_FP = 'finding.agree_cpe_fp'
    FINDING_CROSS_ECOSYSTEM_FEEDBACK = 'finding.cross_ecosystem_feedback'
    FINDING_AGREE_CROSS_ECOSYSTEM_FP = 'finding.agree_cross_ecosystem_fp'
    FINDING_DECIDE = 'finding.decide'
    FINDING_DECIDE_FP = 'finding.decide_fp'

    NOTE_EDIT = 'note.edit'
    NOTE_DELETE = 'note.delete'

    RA_APPROVE = 'risk_acceptance.approve'
    RA_REJECT = 'risk_acceptance.reject'

    BULK_FALSE_POSITIVE = 'bulk.false_positive'
    BULK_RISK_ACCEPTANCE = 'bulk.risk_acceptance'
    BULK_CREATE_ISSUE = 'bulk.create_issue'
    BULK_MITIGATED = 'bulk.mitigated'

    @staticmethod
    def _read_only_refusal(action: str, user: Any) -> Optional['CapabilityDecision']:
        """KC-03: a read-only role (manager) may do nothing that writes, whatever its level says. Asked by the
        decisions a baseline viewer passes (notes); every other write decision already fails at the manager's
        'viewer' level, and the central guard (services/read_only_guard.py) refuses the request itself."""
        from utils.roles import is_read_only
        if is_read_only(user):
            return CapabilityDecision(action, False, False, True, 'insufficient_role',
                                      "The read-only manager role cannot change anything.")
        return None

    @staticmethod
    def _rank(level: Optional[str]) -> int:
        from services.access_service import _rank
        return _rank(level)

    @classmethod
    def get_project_access(cls, user: Any, project_id: int, access_map: Optional[Dict[int, str]] = None) -> Optional[str]:
        """Resolves project access level for user, using cache/access_map if available."""
        if not user or not getattr(user, 'is_authenticated', False):
            return None

        if access_map is not None and project_id in access_map:
            return access_map[project_id]

        # Keyed by user as well as project: a cache that outlives one user's
        # decision must never answer for another.
        cache = _request_cache('_act_project_access')
        key = (getattr(user, 'id', None), project_id)
        if cache is not None and key in cache:
            return cache[key]

        from services.access_service import get_project_access_level
        lvl = get_project_access_level(user, project_id)
        if cache is not None:
            cache[key] = lvl
        return lvl

    @classmethod
    def is_project_excluded(cls, session: Any, project_id: int) -> bool:
        """Evaluates whether project is currently excluded by ProjectPolicyService.

        Cached for the request, like the access level: a findings page asks for
        every row, and the answer cannot change mid-request. Not cached across
        requests -- an exclusion must take effect on the next one.
        """
        cache = _request_cache('_act_project_excluded')
        if cache is not None and project_id in cache:
            return cache[project_id]
        from services.project_policy_service import ProjectPolicyService
        verdict = ProjectPolicyService.evaluate_project_id(session, project_id)
        excluded = bool(verdict.is_excluded)
        if cache is not None:
            cache[project_id] = excluded
        return excluded

    @classmethod
    def prefetch_project_exclusions(cls, session: Any, project_ids: Iterable[int]) -> None:
        """`is_project_excluded` for several projects at once, into the same request cache (PERF-03).

        A findings page asked once per distinct project on it, two queries each (the project, then its portfolio).
        This loads them with their portfolio in one query and evaluates each with `ProjectPolicyService.evaluate_project`,
        the call `evaluate_project_id` makes. A project not found is left to `is_project_excluded`, which answers it
        as before. Outside a request there is no cache to fill, so nothing is done.
        """
        cache = _request_cache('_act_project_excluded')
        if cache is None:
            return
        pending = [pid for pid in dict.fromkeys(project_ids) if pid and pid not in cache]
        if not pending:
            return
        from sqlalchemy.orm import joinedload
        from models.native import NativeProject
        from services.project_policy_service import ProjectPolicyService
        excluded_types, included_projects = ProjectPolicyService.get_exclusion_settings()
        projects = (session.query(NativeProject).options(joinedload(NativeProject.product))
                    .filter(NativeProject.id.in_(pending)).all())
        for project in projects:
            cache[project.id] = bool(ProjectPolicyService.evaluate_project(
                project, excluded_types=excluded_types, included_projects=included_projects).is_excluded)

    # -------------------------------------------------------------------------
    # Project Actions
    # -------------------------------------------------------------------------

    @classmethod
    def can_project_run_scan(cls, session: Any, user: Any, project_id: int,
                             environment_id: Optional[int] = None,
                             access_map: Optional[Dict[int, str]] = None) -> CapabilityDecision:
        action = cls.PROJECT_RUN_SCAN
        if not user or not getattr(user, 'is_authenticated', False):
            return CapabilityDecision(action, False, False, False, 'unauthenticated', "User is not authenticated.")

        user_role = getattr(user, 'role', '')
        level = cls.get_project_access(user, project_id, access_map=access_map)
        # MS-RUN-DEV-01: a developer of the Project starts a scan too (`SCAN_START_LEVELS`); a schedule stays maintainer+.
        from services.manual_scan_service import SCAN_START_LEVELS
        from utils.roles import is_read_only
        permitted = (user_role in ('admin', 'sec_admin') or level in SCAN_START_LEVELS) and not is_read_only(user)

        if not permitted:
            return CapabilityDecision(action, False, False, True, 'insufficient_role',
                                      "Developer, Maintainer, Owner, or Security Admin privileges required.")

        # Check project exclusion
        if cls.is_project_excluded(session, project_id):
            return CapabilityDecision(action, False, True, False, 'project_excluded',
                                      "Project is excluded by policy and cannot run scans.")

        # Check manual scan settings
        from services.settings_service import SettingsService
        settings = SettingsService(current_app if has_request_context() else None)
        if not settings.get_bool('MANUAL_SCAN_ENABLED', False):
            return CapabilityDecision(action, False, True, False, 'manual_scans_disabled',
                                      "Manual scans are currently disabled system-wide.")

        if not settings.get('MANUAL_SCAN_CALLBACK_BASE_URL'):
            return CapabilityDecision(action, False, True, False, 'missing_callback_url',
                                      "MANUAL_SCAN_CALLBACK_BASE_URL is not configured.")

        # Check environment readiness if environment_id provided
        if environment_id is not None:
            from models.native import NativeEnvironment
            from services.scan_readiness_service import check_readiness
            env = session.get(NativeEnvironment, environment_id)
            if not env:
                return CapabilityDecision(action, False, True, False, 'environment_not_found',
                                          "Environment not found.")
            readiness = check_readiness(session, environment=env)
            # Only a known stop hides the control (MANUAL-SCAN-09). `unknown` (the Kubernetes API could not be
            # asked) keeps it: the run form explains readiness. This read a `runnable` key readiness never had,
            # so every environment was blocked.
            if readiness.get('status') == 'blocked':
                return CapabilityDecision(action, False, True, False, 'environment_blocked',
                                          "Environment is not ready for scanning.")

        return CapabilityDecision(action, True, True, True, 'ok', "Allowed")

    @classmethod
    def can_project_schedule(cls, session: Any, user: Any, project_id: int,
                             access_map: Optional[Dict[int, str]] = None) -> CapabilityDecision:
        action = cls.PROJECT_SCHEDULE
        if not user or not getattr(user, 'is_authenticated', False):
            return CapabilityDecision(action, False, False, False, 'unauthenticated', "User is not authenticated.")

        user_role = getattr(user, 'role', '')
        level = cls.get_project_access(user, project_id, access_map=access_map)
        permitted = user_role in ('admin', 'sec_admin') or level in ('maintainer', 'owner')

        if not permitted:
            return CapabilityDecision(action, False, False, True, 'insufficient_role',
                                      "Maintainer, Owner, or Security Admin privileges required.")

        if cls.is_project_excluded(session, project_id):
            return CapabilityDecision(action, False, True, False, 'project_excluded',
                                      "Project is excluded by policy and cannot be scheduled.")

        return CapabilityDecision(action, True, True, True, 'ok', "Allowed")

    @classmethod
    def can_project_manage_access(cls, session: Any, user: Any, project_id: int,
                                  access_map: Optional[Dict[int, str]] = None) -> CapabilityDecision:
        action = cls.PROJECT_MANAGE_ACCESS
        if not user or not getattr(user, 'is_authenticated', False):
            return CapabilityDecision(action, False, False, False, 'unauthenticated', "User is not authenticated.")

        user_role = getattr(user, 'role', '')
        level = cls.get_project_access(user, project_id, access_map=access_map)
        permitted = user_role in ('admin', 'sec_admin') or level == 'owner'

        if not permitted:
            return CapabilityDecision(action, False, False, True, 'insufficient_role',
                                      "Owner access, Administrator or Security Admin role required to manage project access.")

        return CapabilityDecision(action, True, True, True, 'ok', "Allowed")

    @classmethod
    def can_project_edit_settings(cls, session: Any, user: Any, project_id: int,
                                  access_map: Optional[Dict[int, str]] = None) -> CapabilityDecision:
        action = cls.PROJECT_EDIT_SETTINGS
        if not user or not getattr(user, 'is_authenticated', False):
            return CapabilityDecision(action, False, False, False, 'unauthenticated', "User is not authenticated.")

        user_role = getattr(user, 'role', '')
        level = cls.get_project_access(user, project_id, access_map=access_map)
        permitted = user_role in ('admin', 'sec_admin') or level in ('maintainer', 'owner')

        if not permitted:
            return CapabilityDecision(action, False, False, True, 'insufficient_role',
                                      "Maintainer, Owner, or Security Admin privileges required.")

        return CapabilityDecision(action, True, True, True, 'ok', "Allowed")

    @classmethod
    def can_project_delete_scan(cls, session: Any, user: Any, project_id: int,
                                access_map: Optional[Dict[int, str]] = None) -> CapabilityDecision:
        """DAST-06: deleting a scan (an upload, its imports and the findings first reported in it) is the Environment
        delete's rule: admin, sec_admin, and the Project's maintainer or owner. A developer or viewer never."""
        action = cls.PROJECT_DELETE_SCAN
        if not user or not getattr(user, 'is_authenticated', False):
            return CapabilityDecision(action, False, False, False, 'unauthenticated', "User is not authenticated.")

        user_role = getattr(user, 'role', '')
        level = cls.get_project_access(user, project_id, access_map=access_map)
        permitted = user_role in ('admin', 'sec_admin') or level in ('maintainer', 'owner')

        if not permitted:
            return CapabilityDecision(action, False, False, True, 'insufficient_role',
                                      "Maintainer, Owner, or Security Admin privileges required.")

        return CapabilityDecision(action, True, True, True, 'ok', "Allowed")

    @classmethod
    def can_project_scan_report(cls, session: Any, user: Any, project_id: int,
                                access_map: Optional[Dict[int, str]] = None) -> CapabilityDecision:
        """RPT-01, user decision K1: admin, sec_admin and the project's owners request, list and download its scan
        reports; maintainer, developer and viewer do not. The routes check the same rule with
        `require_product_access('owner', ...)`; this decision only shows or hides the entry points."""
        action = cls.PROJECT_SCAN_REPORT
        if not user or not getattr(user, 'is_authenticated', False):
            return CapabilityDecision(action, False, False, False, 'unauthenticated', "User is not authenticated.")

        user_role = getattr(user, 'role', '')
        permitted = user_role in ('admin', 'sec_admin') or \
            cls.get_project_access(user, project_id, access_map=access_map) == 'owner'
        if not permitted:
            return CapabilityDecision(action, False, False, True, 'insufficient_role',
                                      "Owner access, Administrator or Security Admin role required for scan reports.")

        return CapabilityDecision(action, True, True, True, 'ok', "Allowed")

    # -------------------------------------------------------------------------
    # Product Actions (DAST-02: a Product's DAST routing rules)
    # -------------------------------------------------------------------------

    @classmethod
    def can_product_scan_report(cls, session: Any, user: Any, product_id: int) -> CapabilityDecision:
        """RPT-08 (K1 extended): a Product's (portfolio's) scan report is for admin, sec_admin, an owner grant on the
        Product, or the owner of every one of its projects; owning some of them is not enough. The rule is
        `scan_report_access.may_request_portfolio`, which the routes ask too; this decision only shows or hides the
        entry point."""
        action = cls.PRODUCT_SCAN_REPORT
        if not user or not getattr(user, 'is_authenticated', False):
            return CapabilityDecision(action, False, False, False, 'unauthenticated', "User is not authenticated.")
        from services.scan_report_access import may_request_portfolio
        if not may_request_portfolio(user, product_id):
            return CapabilityDecision(action, False, False, True, 'insufficient_role',
                                      "Owner access to the product or to every one of its projects, Administrator or "
                                      "Security Admin role required for product scan reports.")
        return CapabilityDecision(action, True, True, True, 'ok', "Allowed")

    @classmethod
    def can_product_view_dast_routes(cls, session: Any, user: Any, product_id: int) -> CapabilityDecision:
        """Any signed-in user, as for the Product page itself; what the page counts is limited to the Projects the
        user can see (`dast_route_service.unrouted_overview`), like the findings workbench."""
        action = cls.PRODUCT_VIEW_DAST_ROUTES
        if not user or not getattr(user, 'is_authenticated', False):
            return CapabilityDecision(action, False, False, False, 'unauthenticated', "User is not authenticated.")
        return CapabilityDecision(action, True, True, True, 'ok', "Allowed")

    @classmethod
    def can_product_manage_dast_routes(cls, session: Any, user: Any, product_id: int) -> CapabilityDecision:
        """Write, change or remove a Product's routing rules, and move findings by them (DAST-02 K2): an admin, a
        security admin, or the Product's maintainer or owner, the rule the Product's own settings follow."""
        action = cls.PRODUCT_MANAGE_DAST_ROUTES
        if not user or not getattr(user, 'is_authenticated', False):
            return CapabilityDecision(action, False, False, False, 'unauthenticated', "User is not authenticated.")
        if getattr(user, 'role', '') in ('admin', 'sec_admin'):
            return CapabilityDecision(action, True, True, True, 'ok', "Allowed")
        from services.access_service import get_product_access_level
        cache = _request_cache('_act_product_access')
        key = (getattr(user, 'id', None), product_id)
        if cache is not None and key in cache:
            level = cache[key]
        else:
            level = get_product_access_level(user, product_id)
            if cache is not None:
                cache[key] = level
        if level not in ('maintainer', 'owner'):
            return CapabilityDecision(action, False, False, True, 'insufficient_role',
                                      "Maintainer, Owner, or Security Admin privileges required.")
        return CapabilityDecision(action, True, True, True, 'ok', "Allowed")

    @classmethod
    def can_product_manage_dast_hosts(cls, session: Any, user: Any, product_id: int) -> CapabilityDecision:
        """Write a Product's DAST host allow-list rows (DAST-20-A, owner decision Q1): an admin, a security admin or the
        Product's owner. Narrower than the routing rules above: a Product maintainer writes rules, not hosts, and a
        Project maintainer writes definitions that must name a listed host. The rule itself is
        `dast_scan_host_service.can_manage_product_hosts`, which the writes ask again."""
        action = cls.PRODUCT_DAST_HOSTS
        if not user or not getattr(user, 'is_authenticated', False):
            return CapabilityDecision(action, False, False, False, 'unauthenticated', "User is not authenticated.")
        from services.dast_scan_host_service import can_manage_product_hosts
        if not can_manage_product_hosts(user, product_id):
            return CapabilityDecision(action, False, False, True, 'insufficient_role',
                                      "Product owner, Administrator or Security Admin privileges required.")
        return CapabilityDecision(action, True, True, True, 'ok', "Allowed")

    @classmethod
    def can_project_new_finding(cls, session: Any, user: Any, project_id: int,
                                access_map: Optional[Dict[int, str]] = None) -> CapabilityDecision:
        action = cls.PROJECT_NEW_FINDING
        if not user or not getattr(user, 'is_authenticated', False):
            return CapabilityDecision(action, False, False, False, 'unauthenticated', "User is not authenticated.")

        user_role = getattr(user, 'role', '')
        level = cls.get_project_access(user, project_id, access_map=access_map)
        permitted = user_role in ('admin', 'sec_admin') or cls._rank(level) >= cls._rank('developer')

        if not permitted:
            return CapabilityDecision(action, False, False, True, 'insufficient_role',
                                      "Developer access or higher required to create findings.")

        if cls.is_project_excluded(session, project_id):
            return CapabilityDecision(action, False, True, False, 'project_excluded',
                                      "Project is excluded by policy and cannot intake findings.")

        return CapabilityDecision(action, True, True, True, 'ok', "Allowed")

    @classmethod
    def can_project_export_json(cls, session: Any, user: Any, project_id: int) -> CapabilityDecision:
        action = cls.PROJECT_EXPORT_JSON
        if not user or not getattr(user, 'is_authenticated', False):
            return CapabilityDecision(action, False, False, False, 'unauthenticated', "User is not authenticated.")

        from services.access_service import has_explicit_project_access
        permitted = has_explicit_project_access(user, project_id, 'viewer')
        if not permitted:
            return CapabilityDecision(action, False, False, True, 'insufficient_role',
                                      "Explicit project grant or Security Admin required for machine exports.")

        return CapabilityDecision(action, True, True, True, 'ok', "Allowed")

    @classmethod
    def can_project_export_suppressions(cls, session: Any, user: Any, project_id: int,
                                        access_map: Optional[Dict[int, str]] = None) -> CapabilityDecision:
        action = cls.PROJECT_EXPORT_SUPPRESSIONS
        if not user or not getattr(user, 'is_authenticated', False):
            return CapabilityDecision(action, False, False, False, 'unauthenticated', "User is not authenticated.")

        level = cls.get_project_access(user, project_id, access_map=access_map)
        user_role = getattr(user, 'role', '')
        permitted = user_role in ('admin', 'sec_admin') or cls._rank(level) >= cls._rank('viewer')

        if not permitted:
            return CapabilityDecision(action, False, False, True, 'insufficient_role',
                                      "Viewer access required.")

        return CapabilityDecision(action, True, True, True, 'ok', "Allowed")

    # -------------------------------------------------------------------------
    # Finding Actions
    # -------------------------------------------------------------------------

    @classmethod
    def _resolve_finding_project(cls, session: Any, finding_or_id: Any) -> Optional[int]:
        from utils.auth import resolve_finding_project_id
        if isinstance(finding_or_id, int):
            return resolve_finding_project_id(finding_or_id, session=session)
        finding_id = getattr(finding_or_id, 'id', None)
        if finding_id is not None:
            return resolve_finding_project_id(finding_id, session=session)
        return None

    @classmethod
    def can_finding_mark_false_positive(cls, session: Any, user: Any, finding: Any,
                                        project_id: Optional[int] = None,
                                        access_map: Optional[Dict[int, str]] = None) -> CapabilityDecision:
        action = cls.FINDING_MARK_FP
        if not user or not getattr(user, 'is_authenticated', False):
            return CapabilityDecision(action, False, False, False, 'unauthenticated', "User is not authenticated.")

        pid = project_id or cls._resolve_finding_project(session, finding)
        if not pid:
            return CapabilityDecision(action, False, False, False, 'project_not_found', "Parent project not found.")

        user_role = getattr(user, 'role', '')
        level = cls.get_project_access(user, pid, access_map=access_map)
        permitted = user_role in ('admin', 'sec_admin') or cls._rank(level) >= cls._rank('developer')

        if not permitted:
            return CapabilityDecision(action, False, False, True, 'insufficient_role',
                                      "Developer access required to mark false positive.")

        if cls.is_project_excluded(session, pid):
            return CapabilityDecision(action, False, True, False, 'project_excluded',
                                      "Project is excluded by policy.")

        # A closed finding stays markable on purpose: correcting the record on a
        # finding that was never real is a genuine workflow, and the status
        # route accepts it. The finding page warns that it is already closed.
        is_false_p = getattr(finding, 'false_p', False) if not isinstance(finding, dict) else finding.get('false_p', False)

        if is_false_p:
            return CapabilityDecision(action, False, True, False, 'already_false_positive',
                                      "Finding is already marked as False Positive.")

        return CapabilityDecision(action, True, True, True, 'ok', "Allowed")

    @classmethod
    def can_finding_revert_false_positive(cls, session: Any, user: Any, finding: Any,
                                          project_id: Optional[int] = None,
                                          access_map: Optional[Dict[int, str]] = None) -> CapabilityDecision:
        action = cls.FINDING_REVERT_FP
        if not user or not getattr(user, 'is_authenticated', False):
            return CapabilityDecision(action, False, False, False, 'unauthenticated', "User is not authenticated.")

        pid = project_id or cls._resolve_finding_project(session, finding)
        if not pid:
            return CapabilityDecision(action, False, False, False, 'project_not_found', "Parent project not found.")

        user_role = getattr(user, 'role', '')
        level = cls.get_project_access(user, pid, access_map=access_map)
        permitted = user_role in ('admin', 'sec_admin') or cls._rank(level) >= cls._rank('developer')

        if not permitted:
            return CapabilityDecision(action, False, False, True, 'insufficient_role',
                                      "Developer access required to revert false positive.")

        is_false_p = getattr(finding, 'false_p', False) if not isinstance(finding, dict) else finding.get('false_p', False)
        if not is_false_p:
            return CapabilityDecision(action, False, True, False, 'not_false_positive',
                                      "Finding is not marked as False Positive.")

        return CapabilityDecision(action, True, True, True, 'ok', "Allowed")

    @classmethod
    def can_finding_request_risk_acceptance(cls, session: Any, user: Any, finding: Any,
                                            project_id: Optional[int] = None,
                                            access_map: Optional[Dict[int, str]] = None) -> CapabilityDecision:
        action = cls.FINDING_REQUEST_RA
        if not user or not getattr(user, 'is_authenticated', False):
            return CapabilityDecision(action, False, False, False, 'unauthenticated', "User is not authenticated.")

        pid = project_id or cls._resolve_finding_project(session, finding)
        if not pid:
            return CapabilityDecision(action, False, False, False, 'project_not_found', "Parent project not found.")

        user_role = getattr(user, 'role', '')
        level = cls.get_project_access(user, pid, access_map=access_map)
        permitted = user_role in ('admin', 'sec_admin') or cls._rank(level) >= cls._rank('developer')

        if not permitted:
            return CapabilityDecision(action, False, False, True, 'insufficient_role',
                                      "Developer access required to request risk acceptance.")

        if cls.is_project_excluded(session, pid):
            return CapabilityDecision(action, False, True, False, 'project_excluded',
                                      "Project is excluded by policy.")

        is_active = _finding_is_open(finding)
        is_ra = getattr(finding, 'risk_accepted', False) if not isinstance(finding, dict) else finding.get('risk_accepted', False)

        if is_ra:
            return CapabilityDecision(action, False, True, False, 'already_risk_accepted',
                                      "Finding is already risk accepted.")

        if not is_active:
            return CapabilityDecision(action, False, True, False, 'already_closed',
                                      "Risk acceptance applies to active findings only.")

        return CapabilityDecision(action, True, True, True, 'ok', "Allowed")

    @classmethod
    def can_finding_revert_risk_acceptance(cls, session: Any, user: Any, finding: Any,
                                           project_id: Optional[int] = None,
                                           access_map: Optional[Dict[int, str]] = None) -> CapabilityDecision:
        action = cls.FINDING_REVERT_RA
        if not user or not getattr(user, 'is_authenticated', False):
            return CapabilityDecision(action, False, False, False, 'unauthenticated', "User is not authenticated.")

        pid = project_id or cls._resolve_finding_project(session, finding)
        if not pid:
            return CapabilityDecision(action, False, False, False, 'project_not_found', "Parent project not found.")

        user_role = getattr(user, 'role', '')
        level = cls.get_project_access(user, pid, access_map=access_map)
        permitted = user_role in ('admin', 'sec_admin') or cls._rank(level) >= cls._rank('developer')

        if not permitted:
            return CapabilityDecision(action, False, False, True, 'insufficient_role',
                                      "Developer access required to revert risk acceptance.")

        is_ra = getattr(finding, 'risk_accepted', False) if not isinstance(finding, dict) else finding.get('risk_accepted', False)
        if not is_ra:
            return CapabilityDecision(action, False, True, False, 'not_risk_accepted',
                                      "Finding is not risk accepted.")

        return CapabilityDecision(action, True, True, True, 'ok', "Allowed")

    @classmethod
    def can_finding_create_issue(cls, session: Any, user: Any, finding: Any,
                                 project_id: Optional[int] = None,
                                 access_map: Optional[Dict[int, str]] = None) -> CapabilityDecision:
        action = cls.FINDING_CREATE_ISSUE
        if not user or not getattr(user, 'is_authenticated', False):
            return CapabilityDecision(action, False, False, False, 'unauthenticated', "User is not authenticated.")

        pid = project_id or cls._resolve_finding_project(session, finding)
        if not pid:
            return CapabilityDecision(action, False, False, False, 'project_not_found', "Parent project not found.")

        user_role = getattr(user, 'role', '')
        level = cls.get_project_access(user, pid, access_map=access_map)
        permitted = user_role in ('admin', 'sec_admin') or cls._rank(level) >= cls._rank('developer')

        if not permitted:
            return CapabilityDecision(action, False, False, True, 'insufficient_role',
                                      "Developer access required to create issues.")

        # Where the Project's issues go is its binding's connection or the legacy bridge, not the legacy GitLab token
        # alone (INTG-05): the rule creation applies on the server, with no request to a tracker.
        from services.issue_target_service import creation_blockers
        reason = creation_blockers([pid]).get(pid)
        if reason:
            return cls._no_issue_target(action, reason)

        return CapabilityDecision(action, True, True, True, 'ok', "Allowed")

    @staticmethod
    def _no_issue_target(action: str, reason: str, project_id: Optional[int] = None) -> 'CapabilityDecision':
        if reason == 'missing_gitlab_token':
            return CapabilityDecision(action, False, True, False, reason,
                                      gettext("No issue tracker (GITLAB_API_TOKEN) is configured."))
        if project_id is not None:
            message = gettext("Project ID %(id)s has no issue tracker to create issues in.", id=project_id)
        else:
            message = gettext("This project has no issue tracker to create issues in.")
        return CapabilityDecision(action, False, True, False, reason, message)

    @classmethod
    def can_finding_add_note(cls, session: Any, user: Any, finding: Any,
                             project_id: Optional[int] = None,
                             access_map: Optional[Dict[int, str]] = None) -> CapabilityDecision:
        """The finding page's rule, as the note route applies it (BUG-05): admin or sec_admin, or viewer access."""
        action = cls.FINDING_ADD_NOTE
        if not user or not getattr(user, 'is_authenticated', False):
            return CapabilityDecision(action, False, False, False, 'unauthenticated', "User is not authenticated.")
        refused = cls._read_only_refusal(action, user)
        if refused is not None:
            return refused

        if getattr(user, 'role', '') in ('admin', 'sec_admin'):
            return CapabilityDecision(action, True, True, True, 'ok', "Allowed")
        pid = project_id or cls._resolve_finding_project(session, finding)
        if not pid:
            return CapabilityDecision(action, False, False, False, 'project_not_found', "Parent project not found.")
        level = cls.get_project_access(user, pid, access_map=access_map)
        if cls._rank(level) < cls._rank('viewer'):
            return CapabilityDecision(action, False, False, True, 'insufficient_role',
                                      "Access to this finding's project is required to add a note.")
        return CapabilityDecision(action, True, True, True, 'ok', "Allowed")

    @classmethod
    def can_finding_apply_ai_fp(cls, session: Any, user: Any, finding: Any,
                                ai_review: Optional[Any] = None,
                                project_id: Optional[int] = None,
                                access_map: Optional[Dict[int, str]] = None) -> CapabilityDecision:
        action = cls.FINDING_APPLY_AI_FP
        if not user or not getattr(user, 'is_authenticated', False):
            return CapabilityDecision(action, False, False, False, 'unauthenticated', "User is not authenticated.")

        pid = project_id or cls._resolve_finding_project(session, finding)
        if not pid:
            return CapabilityDecision(action, False, False, False, 'project_not_found', "Parent project not found.")

        user_role = getattr(user, 'role', '')
        level = cls.get_project_access(user, pid, access_map=access_map)
        permitted = user_role in ('admin', 'sec_admin') or cls._rank(level) >= cls._rank('developer')

        if not permitted:
            return CapabilityDecision(action, False, False, True, 'insufficient_role',
                                      "Developer access required to apply AI recommendation.")

        is_false_p = getattr(finding, 'false_p', False) if not isinstance(finding, dict) else finding.get('false_p', False)
        is_active = _finding_is_open(finding)

        if is_false_p or not is_active:
            return CapabilityDecision(action, False, True, False, 'finding_not_active',
                                      "Finding must be active and not already false positive.")

        if ai_review is None:
            return CapabilityDecision(action, False, True, False, 'no_ai_review',
                                      "No AI review recommendation found.")

        return CapabilityDecision(action, True, True, True, 'ok', "Allowed")

    @classmethod
    def can_finding_retry_ai_review(cls, session: Any, user: Any, finding: Any,
                                    latest_review: Optional[Any] = None,
                                    project_id: Optional[int] = None,
                                    access_map: Optional[Dict[int, str]] = None) -> CapabilityDecision:
        action = cls.FINDING_RETRY_AI_REVIEW
        if not user or not getattr(user, 'is_authenticated', False):
            return CapabilityDecision(action, False, False, False, 'unauthenticated', "User is not authenticated.")

        pid = project_id or cls._resolve_finding_project(session, finding)
        if not pid:
            return CapabilityDecision(action, False, False, False, 'project_not_found', "Parent project not found.")

        user_role = getattr(user, 'role', '')
        level = cls.get_project_access(user, pid, access_map=access_map)
        permitted = user_role in ('admin', 'sec_admin') or level in ('maintainer', 'owner')

        if not permitted:
            return CapabilityDecision(action, False, False, True, 'insufficient_role',
                                      "Maintainer access or higher required to retry AI review.")

        verdict = getattr(latest_review, 'verdict', None) if latest_review else None
        if verdict not in ('failed', 'needs_review'):
            return CapabilityDecision(action, False, True, False, 'verdict_not_retryable',
                                      "AI review can only be retried if failed or needs review.")

        # This return was missing: the allowed case fell off the end as None,
        # which a template reads as "hidden" and to_dict() cannot serialise.
        return CapabilityDecision(action, True, True, True, 'ok', "Allowed")

    @classmethod
    def can_finding_assess_ai_review(cls, session: Any, user: Any, finding: Any,
                                     ai_review: Optional[Any] = None) -> CapabilityDecision:
        action = cls.FINDING_ASSESS_AI_REVIEW
        if not user or not getattr(user, 'is_authenticated', False):
            return CapabilityDecision(action, False, False, False, 'unauthenticated',
                                      "User is not authenticated.")
        if getattr(user, 'role', '') not in ('admin', 'sec_admin'):
            return CapabilityDecision(action, False, False, True, 'insufficient_role',
                                      "Security Administrator privileges required.")
        finding_id = finding.get('id') if isinstance(finding, dict) else getattr(finding, 'id', None)
        if ai_review is None or getattr(ai_review, 'finding_id', None) != finding_id:
            return CapabilityDecision(action, False, True, False, 'review_not_found',
                                      "No completed AI review belongs to this finding.")
        return CapabilityDecision(action, True, True, True, 'ok', "Allowed")

    @classmethod
    def can_finding_triage_advisory_verdict(cls, session: Any, user: Any, finding: Any,
                                            project_id: Optional[int] = None,
                                            access_map: Optional[Dict[int, str]] = None) -> CapabilityDecision:
        """Agree or disagree with a finding's deterministic advisory mismatch (ADV-04).

        ADV-06 measures precision from these decisions, so only a persisted,
        still-undecided mismatch on a finding that is not already a false
        positive can take one.
        """
        action = cls.FINDING_TRIAGE_ADVISORY
        if not user or not getattr(user, 'is_authenticated', False):
            return CapabilityDecision(action, False, False, False, 'unauthenticated', gettext("User is not authenticated."))

        pid = project_id or cls._resolve_finding_project(session, finding)
        if not pid:
            return CapabilityDecision(action, False, False, False, 'project_not_found', gettext("Parent project not found."))

        user_role = getattr(user, 'role', '')
        level = cls.get_project_access(user, pid, access_map=access_map)
        permitted = user_role in ('admin', 'sec_admin') or cls._rank(level) >= cls._rank('developer')
        if not permitted:
            return CapabilityDecision(action, False, False, True, 'insufficient_role',
                                      gettext("Developer access required to triage an advisory verdict."))

        if cls.is_project_excluded(session, pid):
            return CapabilityDecision(action, False, True, False, 'project_excluded',
                                      gettext("Project is excluded by policy."))

        if (finding.get('false_p') if isinstance(finding, dict) else getattr(finding, 'false_p', False)):
            return CapabilityDecision(action, False, True, False, 'already_false_positive',
                                      gettext("Finding is already marked as False Positive."))

        from models.native import NativeFinding
        fid = finding.get('id') if isinstance(finding, dict) else getattr(finding, 'id', None)
        # Through the finding's one-to-one relationship, not a query of its own: the finding page already holds the
        # NativeFinding, its verdict is read once per request, and this runs twice there (triage, then agree).
        native = finding if isinstance(finding, NativeFinding) else (session.get(NativeFinding, fid) if fid else None)
        verdict = native.advisory_verdict if native is not None else None
        if not verdict or verdict.verdict != 'mismatch':
            return CapabilityDecision(action, False, True, False, 'not_a_mismatch',
                                      gettext("Only a recorded advisory mismatch can be triaged."))
        if verdict.human_action:
            return CapabilityDecision(action, False, True, False, 'already_decided',
                                      gettext("A decision has already been recorded for this verdict."))

        return CapabilityDecision(action, True, True, True, 'ok', "Allowed")

    @classmethod
    def can_finding_agree_advisory_fp(cls, session: Any, user: Any, finding: Any,
                                      project_id: Optional[int] = None,
                                      access_map: Optional[Dict[int, str]] = None) -> CapabilityDecision:
        """Agree with an advisory mismatch by marking the finding false positive (ADV-09).

        Everything the triage needs, and one more condition: this finding must
        not be the CVE's only record in its test while the package the advisory
        names is there at a version not shown to be patched. The mismatch can be
        right and closing this row still hide the risk; "agree, keep open"
        records the same agreement without the false positive.
        """
        action = cls.FINDING_AGREE_ADVISORY_FP
        triage = cls.can_finding_triage_advisory_verdict(session, user, finding, project_id=project_id,
                                                         access_map=access_map)
        if not triage:
            return CapabilityDecision(action, False, triage.permitted, triage.eligible,
                                      triage.reason_code, triage.reason)
        from models.native import NativeFinding
        from services.advisory_verdict_service import fp_agreement_blocker, named_package_status
        fid = finding.get('id') if isinstance(finding, dict) else getattr(finding, 'id', None)
        native = finding if isinstance(finding, NativeFinding) else session.get(NativeFinding, fid)
        reason = fp_agreement_blocker(named_package_status(session, native)) if native is not None else None
        if reason:
            return CapabilityDecision(action, False, True, False, 'risk_would_be_untracked', reason)
        return CapabilityDecision(action, True, True, True, 'ok', "Allowed")

    @classmethod
    def can_finding_cross_ecosystem_feedback(cls, session: Any, user: Any, finding: Any,
                                             project_id: Optional[int] = None,
                                             access_map: Optional[Dict[int, str]] = None) -> CapabilityDecision:
        """Answer a cross-ecosystem advisory candidate (ADV-19 K2): agree, agree and keep open, or disagree.

        Developer and up on the project, for a stored `no_local_advisory` verdict that is a candidate
        (`cross_ecosystem_candidate_for`: stored, or judged live for a row from before ADV-19) and that no person has
        answered yet, on a finding that is not already a false positive. Precision is measured from these answers, so
        a second answer never replaces the first. Not behind CPE_CHECK_ENABLED: the candidate is derived from the
        local advisory table alone and needs no NVD data.
        """
        action = cls.FINDING_CROSS_ECOSYSTEM_FEEDBACK
        if not user or not getattr(user, 'is_authenticated', False):
            return CapabilityDecision(action, False, False, False, 'unauthenticated', gettext("User is not authenticated."))
        pid = project_id or cls._resolve_finding_project(session, finding)
        if not pid:
            return CapabilityDecision(action, False, False, False, 'project_not_found', gettext("Parent project not found."))
        level = cls.get_project_access(user, pid, access_map=access_map)
        if not (getattr(user, 'role', '') in ('admin', 'sec_admin') or cls._rank(level) >= cls._rank('developer')):
            return CapabilityDecision(action, False, False, True, 'insufficient_role',
                                      gettext("Developer access required to answer an advisory candidate."))
        if cls.is_project_excluded(session, pid):
            return CapabilityDecision(action, False, True, False, 'project_excluded',
                                      gettext("Project is excluded by policy."))
        if (finding.get('false_p') if isinstance(finding, dict) else getattr(finding, 'false_p', False)):
            return CapabilityDecision(action, False, True, False, 'already_false_positive',
                                      gettext("Finding is already marked as False Positive."))
        from models.native import NativeFinding, NativeFindingAdvisoryVerdict
        from services.advisory_verdict_service import cross_ecosystem_candidate_for
        fid = finding.get('id') if isinstance(finding, dict) else getattr(finding, 'id', None)
        native = finding if isinstance(finding, NativeFinding) else (session.get(NativeFinding, fid) if fid else None)
        verdict = session.query(NativeFindingAdvisoryVerdict).filter_by(finding_id=fid).first() if fid else None
        status, _ = cross_ecosystem_candidate_for(session, native, verdict)
        if status is None:
            return CapabilityDecision(action, False, True, False, 'not_a_candidate',
                                      gettext("Only a cross-ecosystem advisory candidate takes an answer."))
        if verdict.human_action:
            return CapabilityDecision(action, False, True, False, 'already_decided',
                                      gettext("A decision has already been recorded for this verdict."))
        return CapabilityDecision(action, True, True, True, 'ok', "Allowed")

    @classmethod
    def can_finding_agree_cross_ecosystem_fp(cls, session: Any, user: Any, finding: Any,
                                             project_id: Optional[int] = None,
                                             access_map: Optional[Dict[int, str]] = None) -> CapabilityDecision:
        """Agree with a cross-ecosystem candidate by marking the finding false positive (ADV-19 K2).

        Everything the answer needs, and ADV-09's one more condition, on the same rule as a mismatch
        (`fp_agreement_blocker`): when the package the advisory names, in its own ecosystem, is in this test at a
        version not shown to be patched and no finding carries the CVE on it, this finding is the CVE's only record;
        "agree, keep open" records the same agreement without the false positive.
        """
        action = cls.FINDING_AGREE_CROSS_ECOSYSTEM_FP
        feedback = cls.can_finding_cross_ecosystem_feedback(session, user, finding, project_id=project_id,
                                                            access_map=access_map)
        if not feedback:
            return CapabilityDecision(action, False, feedback.permitted, feedback.eligible,
                                      feedback.reason_code, feedback.reason)
        from models.native import NativeFinding, NativeFindingAdvisoryVerdict
        from services.advisory_verdict_service import cross_ecosystem_candidate_for, fp_agreement_blocker
        fid = finding.get('id') if isinstance(finding, dict) else getattr(finding, 'id', None)
        native = finding if isinstance(finding, NativeFinding) else session.get(NativeFinding, fid)
        verdict = session.query(NativeFindingAdvisoryVerdict).filter_by(finding_id=fid).first()
        status, _ = cross_ecosystem_candidate_for(session, native, verdict)
        reason = fp_agreement_blocker(status)
        if reason:
            return CapabilityDecision(action, False, True, False, 'risk_would_be_untracked', reason)
        return CapabilityDecision(action, True, True, True, 'ok', "Allowed")

    @classmethod
    def can_finding_cpe_feedback(cls, session: Any, user: Any, finding: Any,
                                 project_id: Optional[int] = None,
                                 access_map: Optional[Dict[int, str]] = None) -> CapabilityDecision:
        """Answer the CPE check's card (CPE-02 part 8): agree and keep open, or disagree.

        Developer and up on the project, while the check is on, for a stored refuted or likely refuted result that
        no person has answered yet, on a finding that is not already a false positive. Part 10 measures precision
        from these answers, so a second answer never replaces the first.
        """
        action = cls.FINDING_CPE_FEEDBACK
        if not user or not getattr(user, 'is_authenticated', False):
            return CapabilityDecision(action, False, False, False, 'unauthenticated', gettext("User is not authenticated."))
        pid = project_id or cls._resolve_finding_project(session, finding)
        if not pid:
            return CapabilityDecision(action, False, False, False, 'project_not_found', gettext("Parent project not found."))
        level = cls.get_project_access(user, pid, access_map=access_map)
        if not (getattr(user, 'role', '') in ('admin', 'sec_admin') or cls._rank(level) >= cls._rank('developer')):
            return CapabilityDecision(action, False, False, True, 'insufficient_role',
                                      gettext("Developer access required to answer the CPE check."))
        if cls.is_project_excluded(session, pid):
            return CapabilityDecision(action, False, True, False, 'project_excluded',
                                      gettext("Project is excluded by policy."))
        if (finding.get('false_p') if isinstance(finding, dict) else getattr(finding, 'false_p', False)):
            return CapabilityDecision(action, False, True, False, 'already_false_positive',
                                      gettext("Finding is already marked as False Positive."))
        from sqlalchemy.orm import undefer_group
        from models.native import NativeFindingAdvisoryVerdict
        from services import cpe_check_service as ccs
        if not ccs.cpe_check_enabled():
            return CapabilityDecision(action, False, True, False, 'check_off', gettext("The CPE check is off."))
        fid = finding.get('id') if isinstance(finding, dict) else getattr(finding, 'id', None)
        verdict = (session.query(NativeFindingAdvisoryVerdict).options(undefer_group(ccs.CPE_COLUMN_GROUP))
                   .filter_by(finding_id=fid).first()) if fid else None
        if (verdict is None or verdict.verdict != 'no_local_advisory'
                or verdict.cpe_result not in ccs.FP_SUGGESTED_RESULTS):
            return CapabilityDecision(action, False, True, False, 'not_refuted',
                                      gettext("Only a refuted or likely refuted CPE check result takes an answer."))
        if verdict.cpe_human_action:
            return CapabilityDecision(action, False, True, False, 'already_decided',
                                      gettext("A decision has already been recorded for this result."))
        return CapabilityDecision(action, True, True, True, 'ok', "Allowed")

    @classmethod
    def can_finding_agree_cpe_fp(cls, session: Any, user: Any, finding: Any,
                                 project_id: Optional[int] = None,
                                 access_map: Optional[Dict[int, str]] = None) -> CapabilityDecision:
        """Agree with the CPE check by marking the finding (and its same-jar set) false positive (K1 = a).

        Everything the feedback needs, K1's switch (`cpe_check_service.MANUAL_FP_SUGGESTION`), nothing at package
        level for the match, and the finding itself in its same-jar set. A person closes; nothing closes by itself.
        """
        action = cls.FINDING_AGREE_CPE_FP
        feedback = cls.can_finding_cpe_feedback(session, user, finding, project_id=project_id, access_map=access_map)
        if not feedback:
            return CapabilityDecision(action, False, feedback.permitted, feedback.eligible,
                                      feedback.reason_code, feedback.reason)
        from sqlalchemy.orm import undefer_group
        from models.native import NativeFinding, NativeFindingAdvisoryVerdict
        from services import cpe_check_service as ccs
        if not ccs.MANUAL_FP_SUGGESTION:
            return CapabilityDecision(action, False, True, False, 'manual_fp_off',
                                      gettext("The CPE check does not suggest false positives."))
        fid = finding.get('id') if isinstance(finding, dict) else getattr(finding, 'id', None)
        native = finding if isinstance(finding, NativeFinding) else session.get(NativeFinding, fid)
        verdict = (session.query(NativeFindingAdvisoryVerdict).options(undefer_group(ccs.CPE_COLUMN_GROUP))
                   .filter_by(finding_id=fid).first())
        if not ccs.suggests_fp(verdict.cpe_result, verdict.cpe_evidence):
            return CapabilityDecision(action, False, True, False, 'package_confirmed',
                                      gettext("Something at package level argues for the match; no false positive is "
                                              "suggested."))
        jar = ccs.same_jar_set(session, native, verdict)
        if not any(item['this'] for item in jar['included']):
            return CapabilityDecision(action, False, True, False, 'not_in_set',
                                      gettext("This finding is not open in the CPE check's scope."))
        return CapabilityDecision(action, True, True, True, 'ok', "Allowed")

    @classmethod
    def can_finding_decide(cls, session: Any, user: Any, finding: Any,
                           project_id: Optional[int] = None,
                           access_map: Optional[Dict[int, str]] = None,
                           checks: Optional[list] = None) -> CapabilityDecision:
        """Decide on the finding page's decision card (FP-DECISION-CARD-01): "Valid — keep open", and the base of
        "Mark false positive".

        Composed of today's checks: `can_finding_mark_false_positive` (developer and up on the project, admin and
        sec_admin always; not excluded by policy; not already a false positive), an open finding, and at least one
        check on it that leans false positive and that no person has answered (`fp_decision_service.answerable`).
        The template and `POST /finding/<id>/decision` ask this same decision.
        """
        action = cls.FINDING_DECIDE
        base = cls.can_finding_mark_false_positive(session, user, finding, project_id=project_id,
                                                   access_map=access_map)
        if not base:
            return CapabilityDecision(action, False, base.permitted, base.eligible, base.reason_code,
                                      {'insufficient_role': gettext("Developer access is required to decide."),
                                       'project_excluded': gettext("Project is excluded by policy."),
                                       'already_false_positive': gettext(
                                           "Finding is already marked as False Positive.")}.get(
                                          base.reason_code, base.reason))
        from models.native import NativeFinding
        from services import fp_decision_service as fps
        fid = finding.get('id') if isinstance(finding, dict) else getattr(finding, 'id', None)
        native = finding if isinstance(finding, NativeFinding) else (session.get(NativeFinding, fid) if fid else None)
        if native is None or not _finding_is_open(native):
            return CapabilityDecision(action, False, True, False, 'finding_not_active',
                                      gettext("This finding is already closed."))
        if checks is None:
            checks = fps.checks_for(session, native)
        if not fps.answerable(checks):
            return CapabilityDecision(action, False, True, False, 'nothing_to_decide',
                                      gettext("No check on this finding waits for a decision."))
        return CapabilityDecision(action, True, True, True, 'ok', "Allowed")

    @classmethod
    def can_finding_decide_fp(cls, session: Any, user: Any, finding: Any,
                              project_id: Optional[int] = None,
                              access_map: Optional[Dict[int, str]] = None,
                              checks: Optional[list] = None, verdict_row: Any = None) -> CapabilityDecision:
        """"Mark false positive" on the decision card: `can_finding_decide`, and the identity check's ADV-09 rule (this
        finding is the CVE's only record in the test; `advisory_verdict_service.fp_agreement_blocker`, the rule the
        old "Agree — mark false positive" buttons asked) and the CPE check's `not_in_set`, both through
        `fp_decision_service.fp_blocker`. Refused with `risk_would_be_untracked` and the blocker's sentence."""
        action = cls.FINDING_DECIDE_FP
        from models.native import NativeFinding
        from services import fp_decision_service as fps
        fid = finding.get('id') if isinstance(finding, dict) else getattr(finding, 'id', None)
        native = finding if isinstance(finding, NativeFinding) else (session.get(NativeFinding, fid) if fid else None)
        if native is not None and checks is None:
            checks = fps.checks_for(session, native)
        decide = cls.can_finding_decide(session, user, native if native is not None else finding,
                                        project_id=project_id, access_map=access_map, checks=checks)
        if not decide:
            return CapabilityDecision(action, False, decide.permitted, decide.eligible, decide.reason_code,
                                      decide.reason)
        kwargs = {} if verdict_row is None else {'verdict_row': verdict_row}
        reason = fps.fp_blocker(session, native, checks, **kwargs)
        if reason:
            return CapabilityDecision(action, False, True, False, 'risk_would_be_untracked', reason)
        return CapabilityDecision(action, True, True, True, 'ok', "Allowed")

    @classmethod
    def can_finding_edit(cls, session: Any, user: Any, finding: Any,
                         project_id: Optional[int] = None,
                         access_map: Optional[Dict[int, str]] = None) -> CapabilityDecision:
        action = cls.FINDING_EDIT
        if not user or not getattr(user, 'is_authenticated', False):
            return CapabilityDecision(action, False, False, False, 'unauthenticated', "User is not authenticated.")

        pid = project_id or cls._resolve_finding_project(session, finding)
        if not pid:
            return CapabilityDecision(action, False, False, False, 'project_not_found', "Parent project not found.")

        user_role = getattr(user, 'role', '')
        level = cls.get_project_access(user, pid, access_map=access_map)
        permitted = user_role in ('admin', 'sec_admin') or cls._rank(level) >= cls._rank('developer')

        if not permitted:
            return CapabilityDecision(action, False, False, True, 'insufficient_role',
                                      "Developer access required to edit finding.")

        return CapabilityDecision(action, True, True, True, 'ok', "Allowed")

    # -------------------------------------------------------------------------
    # Note Actions
    # -------------------------------------------------------------------------

    @classmethod
    def _extract_note_author_id(cls, session: Any, note: Any) -> Optional[int]:
        if note is None:
            return None
        if isinstance(note, dict):
            aid = note.get('author_id')
            if aid is not None:
                return aid
            nid = note.get('id')
            if nid:
                from models.native import NativeNote
                n_db = session.get(NativeNote, nid)
                return getattr(n_db, 'author_id', None) if n_db else None
            return None
        if isinstance(note, int):
            from models.native import NativeNote
            n_db = session.get(NativeNote, note)
            return getattr(n_db, 'author_id', None) if n_db else None
        return getattr(note, 'author_id', None)

    @classmethod
    def can_note_edit(cls, session: Any, user: Any, note: Any) -> CapabilityDecision:
        action = cls.NOTE_EDIT
        if not user or not getattr(user, 'is_authenticated', False):
            return CapabilityDecision(action, False, False, False, 'unauthenticated', "User is not authenticated.")
        refused = cls._read_only_refusal(action, user)
        if refused is not None:
            return refused

        if getattr(user, 'role', '') == 'admin':
            return CapabilityDecision(action, True, True, True, 'ok', "Admin allowed")

        # Resolve user's native app user ID
        from services.findings_service import find_native_user_by_email
        app_user = find_native_user_by_email(session, getattr(user, 'email', None))  # LOGIN-07-F1: ignores case

        note_author_id = cls._extract_note_author_id(session, note)
        author_matches = False
        if app_user and note_author_id is not None and note_author_id == app_user.id:
            author_matches = True
        elif getattr(user, 'id', None) is not None and note_author_id == user.id:
            author_matches = True

        if author_matches:
            return CapabilityDecision(action, True, True, True, 'ok', "Note author allowed")

        return CapabilityDecision(action, False, False, True, 'not_note_author',
                                  "Only the note author or an administrator can edit this note.")

    @classmethod
    def can_note_delete(cls, session: Any, user: Any, note: Any) -> CapabilityDecision:
        action = cls.NOTE_DELETE
        if not user or not getattr(user, 'is_authenticated', False):
            return CapabilityDecision(action, False, False, False, 'unauthenticated', "User is not authenticated.")
        refused = cls._read_only_refusal(action, user)
        if refused is not None:
            return refused

        if getattr(user, 'role', '') == 'admin':
            return CapabilityDecision(action, True, True, True, 'ok', "Admin allowed")

        from services.findings_service import find_native_user_by_email
        app_user = find_native_user_by_email(session, getattr(user, 'email', None))  # LOGIN-07-F1: ignores case

        note_author_id = cls._extract_note_author_id(session, note)
        author_matches = False
        if app_user and note_author_id is not None and note_author_id == app_user.id:
            author_matches = True
        elif getattr(user, 'id', None) is not None and note_author_id == user.id:
            author_matches = True

        if author_matches:
            return CapabilityDecision(action, True, True, True, 'ok', "Note author allowed")

        return CapabilityDecision(action, False, False, True, 'not_note_author',
                                  "Only the note author or an administrator can delete this note.")

    # -------------------------------------------------------------------------
    # Bulk Actions
    # -------------------------------------------------------------------------

    @classmethod
    def can_bulk_action(cls, session: Any, user: Any, target_project_ids: Iterable[int],
                        action_type: str,
                        access_map: Optional[Dict[int, str]] = None) -> CapabilityDecision:
        pids = list(dict.fromkeys(pid for pid in target_project_ids if pid))
        if not pids:
            return CapabilityDecision(f"bulk.{action_type}", False, False, False, 'empty_targets',
                                      gettext("No projects specified."))

        if not user or not getattr(user, 'is_authenticated', False):
            return CapabilityDecision(f"bulk.{action_type}", False, False, False, 'unauthenticated',
                                      gettext("User is not authenticated."))

        user_role = getattr(user, 'role', '')
        if user_role not in ('admin', 'sec_admin'):
            # Must have developer on ALL projects
            for pid in pids:
                lvl = cls.get_project_access(user, pid, access_map=access_map)
                if cls._rank(lvl) < cls._rank('developer'):
                    return CapabilityDecision(
                        f"bulk.{action_type}", False, False, True, 'insufficient_role',
                        gettext("Insufficient privileges on project ID %(id)s (developer required).", id=pid)
                    )

        norm_action = {
            'false_p': 'false_positive',
            'risk_accepted': 'risk_acceptance',
        }.get(action_type, action_type)

        # Action-specific eligibility checks
        if norm_action == 'false_positive':
            # None of the targets can be excluded projects
            for pid in pids:
                if cls.is_project_excluded(session, pid):
                    return CapabilityDecision(
                        cls.BULK_FALSE_POSITIVE, False, True, False, 'project_excluded',
                        gettext("Project ID %(id)s is excluded by policy.", id=pid)
                    )
            return CapabilityDecision(cls.BULK_FALSE_POSITIVE, True, True, True, 'ok', "Allowed")

        elif norm_action == 'risk_acceptance':
            for pid in pids:
                if cls.is_project_excluded(session, pid):
                    return CapabilityDecision(
                        cls.BULK_RISK_ACCEPTANCE, False, True, False, 'project_excluded',
                        gettext("Project ID %(id)s is excluded by policy.", id=pid)
                    )
            return CapabilityDecision(cls.BULK_RISK_ACCEPTANCE, True, True, True, 'ok', "Allowed")

        elif norm_action == 'create_issue':
            # Every selected Project must have somewhere to create an issue (its binding, or the legacy bridge).
            from services.issue_target_service import creation_blockers
            blockers = creation_blockers(pids)
            for pid in pids:
                if blockers.get(pid):
                    return cls._no_issue_target(cls.BULK_CREATE_ISSUE, blockers[pid], project_id=pid)
            return CapabilityDecision(cls.BULK_CREATE_ISSUE, True, True, True, 'ok', "Allowed")

        elif norm_action == 'mitigated':
            for pid in pids:
                if cls.is_project_excluded(session, pid):
                    return CapabilityDecision(
                        cls.BULK_MITIGATED, False, True, False, 'project_excluded',
                        gettext("Project ID %(id)s is excluded by policy.", id=pid)
                    )
            return CapabilityDecision(cls.BULK_MITIGATED, True, True, True, 'ok', "Allowed")

        return CapabilityDecision(f"bulk.{action_type}", False, False, False, 'unknown_action',
                                  gettext("Unknown bulk action '%(action)s'.", action=action_type))

    # -------------------------------------------------------------------------
    # Convenience Aggregation Helpers
    # -------------------------------------------------------------------------

    @classmethod
    def get_project_capabilities(cls, session: Any, user: Any, project_id: int,
                                 access_map: Optional[Dict[int, str]] = None,
                                 environment_id: Optional[int] = None) -> Dict[str, CapabilityDecision]:
        """Returns a dictionary of all project-level CapabilityDecisions for a project."""
        return {
            'run_scan': cls.can_project_run_scan(session, user, project_id, environment_id=environment_id, access_map=access_map),
            'schedule': cls.can_project_schedule(session, user, project_id, access_map=access_map),
            'manage_access': cls.can_project_manage_access(session, user, project_id, access_map=access_map),
            'edit_settings': cls.can_project_edit_settings(session, user, project_id, access_map=access_map),
            'new_finding': cls.can_project_new_finding(session, user, project_id, access_map=access_map),
            'export_json': cls.can_project_export_json(session, user, project_id),
            'export_suppressions': cls.can_project_export_suppressions(session, user, project_id, access_map=access_map),
            'scan_report': cls.can_project_scan_report(session, user, project_id, access_map=access_map),
            'delete_scan': cls.can_project_delete_scan(session, user, project_id, access_map=access_map),
        }

    @classmethod
    def get_finding_capabilities(cls, session: Any, user: Any, finding: Any,
                                 project_id: Optional[int] = None,
                                 access_map: Optional[Dict[int, str]] = None,
                                 latest_review: Optional[Any] = None,
                                 completed_review: Optional[Any] = None) -> Dict[str, CapabilityDecision]:
        """Returns a dictionary of all finding-level CapabilityDecisions for a finding."""
        pid = project_id or cls._resolve_finding_project(session, finding)
        return {
            'edit': cls.can_finding_edit(session, user, finding, project_id=pid, access_map=access_map),
            'mark_false_positive': cls.can_finding_mark_false_positive(session, user, finding, project_id=pid, access_map=access_map),
            'revert_false_positive': cls.can_finding_revert_false_positive(session, user, finding, project_id=pid, access_map=access_map),
            'request_risk_acceptance': cls.can_finding_request_risk_acceptance(session, user, finding, project_id=pid, access_map=access_map),
            'revert_risk_acceptance': cls.can_finding_revert_risk_acceptance(session, user, finding, project_id=pid, access_map=access_map),
            'create_issue': cls.can_finding_create_issue(session, user, finding, project_id=pid, access_map=access_map),
            'add_note': cls.can_finding_add_note(session, user, finding, project_id=pid, access_map=access_map),
            'apply_ai_fp': cls.can_finding_apply_ai_fp(session, user, finding, ai_review=latest_review, project_id=pid, access_map=access_map),
            'retry_ai_review': cls.can_finding_retry_ai_review(session, user, finding, latest_review=latest_review, project_id=pid, access_map=access_map),
            'assess_ai_review': cls.can_finding_assess_ai_review(
                session, user, finding, ai_review=completed_review),
            'triage_advisory_verdict': cls.can_finding_triage_advisory_verdict(session, user, finding, project_id=pid, access_map=access_map),
            'agree_advisory_fp': cls.can_finding_agree_advisory_fp(session, user, finding, project_id=pid, access_map=access_map),
        }

    @classmethod
    def get_bulk_capabilities(cls, session: Any, user: Any, target_project_ids: Iterable[int],
                              access_map: Optional[Dict[int, str]] = None) -> Dict[str, bool]:
        """Returns boolean capability map for bulk operations across target project IDs."""
        pids = list(dict.fromkeys(pid for pid in target_project_ids if pid))
        if not pids:
            return {'false_positive': False, 'risk_acceptance': False, 'create_issue': False}
        return {
            'false_positive': bool(cls.can_bulk_action(session, user, pids, 'false_positive', access_map=access_map)),
            'risk_acceptance': bool(cls.can_bulk_action(session, user, pids, 'risk_acceptance', access_map=access_map)),
            'create_issue': bool(cls.can_bulk_action(session, user, pids, 'create_issue', access_map=access_map)),
        }
