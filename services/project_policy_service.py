"""Project Exclusion Policy Service (EXC-01).

Centralizes the policy for effective project exclusion across UI visibility,
reporting, and scan intake (API import, reimport, manual scan, scheduled scan).

DECISION TABLE (Karar Tablosu):
========================================================================================================================
#  Target Type      DB Portfolio  Req Portfolio  DB Name     Req Name         INCLUDED_PROJECTS  EXCLUDED_TYPES  Verdict   Reason Code
------------------------------------------------------------------------------------------------------------------------
1  Existing Project Excluded      (Any / None)   proj-a      proj-a           No match           Matched (DB)    EXCLUDED  portfolio_excluded
2  Existing Project Excluded      (Any / None)   proj-a      proj-a           Matched (proj-a)   Matched (DB)    ACTIVE    included_override
3  Existing Project Allowed       (Any / None)   proj-a      proj-a           (Any)              No match (DB)   ACTIVE    not_excluded
4  Existing Project None (null)   (Any / None)   proj-a      proj-a           (Any)              No match (null) ACTIVE    no_portfolio
5  Renamed Project  Excluded      (Any / None)   proj-new    proj-old (hist)  No match           Matched (DB)    EXCLUDED  portfolio_excluded
6  Renamed Project  Excluded      (Any / None)   proj-new    proj-old (hist)  Matched (proj-new) Matched (DB)    ACTIVE    included_override
7  Renamed Project  Excluded      (Any / None)   proj-new    proj-old (hist)  Matched (proj-old) Matched (DB)    EXCLUDED  portfolio_excluded
8  New Project      (None)        Excluded       (None)      new-proj         No match           Matched (Req)   EXCLUDED  portfolio_excluded
9  New Project      (None)        Excluded       (None)      new-proj         Matched (new-proj) Matched (Req)   ACTIVE    included_override
10 New Project      (None)        Allowed        (None)      new-proj         (Any)              No match (Req)  ACTIVE    not_excluded
11 New Project      (None)        None / Empty   (None)      new-proj         (Any)              No match (null) ACTIVE    no_portfolio
12 Any Project      Excluded      (Any)          proj-a      proj-a           No match           Default types   EXCLUDED  portfolio_excluded
13 Any Project      (Any)         (Any)          proj-a      proj-a           (Any)              Explicit []     ACTIVE    not_excluded
14 Existing Project Fallback list (Any / None)   proj-a      proj-a           No match           Blank/missing   POLICY    configured fallback
========================================================================================================================

Rules & Invariants:
1. Existing projects ALWAYS resolve policy against their real DB portfolio. A request-supplied
   `product_type_name` cannot bypass exclusion or re-target an existing project to evade policy.
2. Renamed projects resolved via `NativeProjectNameHistory` are evaluated against their canonical,
   current DB project name. An `INCLUDED_PROJECTS` exception must match the canonical name (row 6 vs 7).
3. Brand new projects (not in DB and not in history) evaluate candidate `product_type_name`
   before creation. If excluded and not exempt, creation is aborted side-effect-free (row 8).
4. Projects without a portfolio (`prod_type_id IS NULL`) are active by default (matching existing
   filter semantics where `NativeProduct.name == None` is not excluded).
5. All resolution queries are strictly read-only; no session flush, commit, or entity creation occurs.
6. A blank/missing EXCLUDED_TYPES database setting falls back to the environment
   value, then to an empty list: no Product name is built into the code (DASH-01).
   An explicit empty list passed by an internal caller disables filtering only for
   that call; the Settings UI does not use that internal override.
7. ``get_exclusion_settings()`` is the one reader of the two lists. Every page, job and
   report asks it and never reads ``EXCLUDED_TYPES`` / ``INCLUDED_PROJECTS`` with a default of
   its own; ``listed_projects_by_portfolio()`` applies them to a Product list.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Optional, List, Tuple
from sqlalchemy.orm import Session
from sqlalchemy import or_, true, text

from utils.errors import LocalizedError, N_


@dataclass(frozen=True)
class ProjectExclusionVerdict:
    """The immutable outcome of an exclusion policy check."""

    is_excluded: bool
    reason_code: str  # 'portfolio_excluded' | 'included_override' | 'not_excluded' | 'no_portfolio'
    reason_detail: str
    project_id: Optional[int] = None
    canonical_project_name: Optional[str] = None
    effective_portfolio_name: Optional[str] = None
    requested_project_name: Optional[str] = None
    requested_portfolio_name: Optional[str] = None
    is_existing: bool = False
    resolved_via_history: bool = False
    included_exception_matched: bool = False

    @property
    def project_name(self) -> Optional[str]:
        """Convenience alias for canonical project name, falling back to requested name."""
        return self.canonical_project_name or self.requested_project_name

    @property
    def portfolio_name(self) -> Optional[str]:
        """Convenience alias for effective portfolio name."""
        return self.effective_portfolio_name

    @property
    def is_exception(self) -> bool:
        """Returns True if this project was excluded by portfolio but overridden by INCLUDED_PROJECTS."""
        return self.included_exception_matched


class ProjectExcludedError(LocalizedError, ValueError):
    """Raised when an operation (like scan import) targets an excluded project.

    `str(exc)` / `.message` is English (API `detail`, the stored scan error); a page shows `exc.user_message()`
    (I18N-09).
    """

    code: str = "project_excluded"
    http_status: int = 403

    def __init__(self, verdict: ProjectExclusionVerdict):
        self.verdict = verdict
        super().__init__(
            N_("Project '%(project)s' is excluded from scan intake by policy (portfolio: '%(portfolio)s', "
               "reason: %(reason)s)."),
            project=verdict.project_name, portfolio=verdict.portfolio_name or 'None', reason=verdict.reason_code)
        self.message = str(self)

    def to_dict(self) -> dict:
        return {
            "success": False,
            "code": self.code,
            "error": "Project is excluded by policy and does not accept scan imports.",
            "detail": self.message,
            "project_name": self.verdict.project_name,
            "portfolio_name": self.verdict.portfolio_name,
            "reason_code": self.verdict.reason_code,
        }


@dataclass(frozen=True)
class ResolvedProjectTarget:
    """Side-effect-free resolution of a project target."""

    project: Optional[object]  # NativeProject instance or None
    is_existing: bool
    project_id: Optional[int]
    canonical_project_name: str
    effective_portfolio_name: Optional[str]
    requested_project_name: str
    requested_portfolio_name: Optional[str]
    resolved_via_history: bool


class ProjectPolicyService:
    """Policy service for project exclusion and target resolution."""

    DEFAULT_EXCLUDED_TYPES: List[str] = []
    DEFAULT_INCLUDED_PROJECTS: List[str] = []
    # Transaction-scoped PostgreSQL advisory lock shared by the final import
    # gate and SettingsService's two policy writers.  The two-int namespace is
    # deliberately stable; changing it would let old and new workers cross
    # during a rolling deployment.
    POLICY_LOCK_CLASS_ID = 1936028271
    POLICY_LOCK_OBJECT_ID = 1

    @classmethod
    def acquire_policy_mutation_lock(cls, session: Session) -> None:
        """Serialize policy setting writes with an import's final decision.

        The lock is transaction-scoped, so callers cannot forget to release it.
        It is intentionally acquired only at the final gate; parsing an upload
        must not hold a database lock for its whole duration.
        """
        session.execute(
            text("SELECT pg_advisory_xact_lock(:class_id, :object_id)"),
            {
                'class_id': cls.POLICY_LOCK_CLASS_ID,
                'object_id': cls.POLICY_LOCK_OBJECT_ID,
            },
        )

    @classmethod
    def get_exclusion_settings(
        cls, settings=None, session: Optional[Session] = None
    ) -> Tuple[List[str], List[str]]:
        """Reads EXCLUDED_TYPES and INCLUDED_PROJECTS from SettingsService or context.

        Returns (excluded_types, included_projects) as clean string lists.
        """
        if session is not None:
            # The commit-time gate must read through the same transaction that
            # owns the advisory lock.  Going through Flask's scoped session here
            # would make the apparent lock and the policy snapshot unrelated.
            from models import SystemSetting

            rows = (
                session.query(SystemSetting.key, SystemSetting.value)
                .filter(SystemSetting.key.in_(('EXCLUDED_TYPES', 'INCLUDED_PROJECTS')))
                .all()
            )
            stored = {key: value for key, value in rows}

            def _list_value(key, default):
                value = stored.get(key)
                if value in (None, ''):
                    value = os.environ.get(key)
                if not value:
                    return list(default)
                if isinstance(value, (list, tuple, set)):
                    return [str(item).strip() for item in value if str(item).strip()]
                return [item.strip() for item in str(value).split(',') if item.strip()]

            return (
                _list_value('EXCLUDED_TYPES', cls.DEFAULT_EXCLUDED_TYPES),
                _list_value('INCLUDED_PROJECTS', cls.DEFAULT_INCLUDED_PROJECTS),
            )

        if settings is None:
            try:
                from flask import current_app, has_app_context
                if has_app_context():
                    settings = current_app.config.get('SETTINGS_SERVICE')
            except Exception:
                settings = None

        if settings is None:
            try:
                from services.settings_service import SettingsService
                settings = SettingsService()
            except Exception:
                settings = None

        if settings is not None:
            excluded = settings.get_list('EXCLUDED_TYPES', cls.DEFAULT_EXCLUDED_TYPES)
            included = settings.get_list('INCLUDED_PROJECTS', cls.DEFAULT_INCLUDED_PROJECTS)
        else:
            excluded = cls.DEFAULT_EXCLUDED_TYPES
            included = cls.DEFAULT_INCLUDED_PROJECTS

        # Normalize whitespace
        clean_excluded = [t.strip() for t in excluded if t and t.strip()] if excluded else []
        clean_included = [p.strip() for p in included if p and p.strip()] if included else []
        return clean_excluded, clean_included

    @classmethod
    def listed_projects_by_portfolio(cls, portfolios, excluded_types=None, included_projects=None):
        """The (Product, Projects) pairs a Products overview may list (DASH-01).

        Same rule as ``active_project_filter()`` applied to a Product's own Projects: a Product that is not excluded
        keeps every Project (an empty Product is listed too); an excluded Product is listed only when
        ``INCLUDED_PROJECTS`` keeps at least one of its Projects, and then with only those Projects.
        """
        excluded = {t.strip() for t in (excluded_types or []) if t and t.strip()}
        included = {p.strip() for p in (included_projects or []) if p and p.strip()}
        listed = []
        for portfolio in portfolios:
            projects = list(portfolio.projects)
            if portfolio.name in excluded:
                projects = [p for p in projects if p.name in included]
                if not projects:
                    continue
            listed.append((portfolio, projects))
        return listed

    @classmethod
    def lock_and_evaluate_project(
        cls,
        session: Session,
        project_id: int,
    ) -> ProjectExclusionVerdict:
        """Take the commit barrier and evaluate the latest project/policy state.

        The advisory lock orders this decision against SettingsService writes.
        ``FOR UPDATE`` orders it against a concurrent portfolio move.  Both are
        held until the caller commits or rolls back, closing the check/commit
        gap that a plain second read leaves open.
        """
        from models.native import NativeProject

        cls.acquire_policy_mutation_lock(session)
        project = (
            session.query(NativeProject)
            .filter(NativeProject.id == project_id)
            .with_for_update()
            .populate_existing()
            .one_or_none()
        )
        if project is None:
            return ProjectExclusionVerdict(
                is_excluded=False,
                reason_code="not_found",
                reason_detail=f"Project ID {project_id} not found in database.",
                project_id=project_id,
                is_existing=False,
            )

        # A relationship loaded before FOR UPDATE may still point at the old
        # portfolio even though populate_existing refreshed prod_type_id.
        session.expire(project, ['product'])
        excluded_types, included_projects = cls.get_exclusion_settings(session=session)
        return cls.evaluate_project(
            project,
            excluded_types=excluded_types,
            included_projects=included_projects,
        )

    @classmethod
    def resolve_project_target(
        cls,
        session: Session,
        product_name: str,
        product_type_name: Optional[str] = None,
    ) -> ResolvedProjectTarget:
        """Resolves a project target strictly without writes (side-effect-free).

        Checks live NativeProject name first, then NativeProjectNameHistory fallback.
        Does NOT insert, update, or flush any database entities.
        """
        from models.native import NativeProject, NativeProjectNameHistory

        raw_req_name = product_name or ""
        clean_req_name = raw_req_name.strip()
        req_portfolio = product_type_name.strip() if (product_type_name and product_type_name.strip()) else None

        # 1. Exact match on current project name
        project = session.query(NativeProject).filter_by(name=clean_req_name).first()
        resolved_via_history = False

        # 2. History fallback if not found under current name
        if not project and clean_req_name:
            hist = (
                session.query(NativeProjectNameHistory)
                .filter_by(old_name=clean_req_name)
                .order_by(NativeProjectNameHistory.changed_at.desc())
                .first()
            )
            if hist:
                project = session.get(NativeProject, hist.product_id)
                if project:
                    resolved_via_history = True

        if project:
            # Existing project: DB portfolio is canonical; request portfolio is ignored for exclusion decision
            effective_portfolio = project.product.name if project.product else None
            return ResolvedProjectTarget(
                project=project,
                is_existing=True,
                project_id=project.id,
                canonical_project_name=project.name,
                effective_portfolio_name=effective_portfolio,
                requested_project_name=raw_req_name,
                requested_portfolio_name=req_portfolio,
                resolved_via_history=resolved_via_history,
            )
        else:
            # Candidate new project: candidate portfolio is what request specified
            return ResolvedProjectTarget(
                project=None,
                is_existing=False,
                project_id=None,
                canonical_project_name=clean_req_name,
                effective_portfolio_name=req_portfolio,
                requested_project_name=raw_req_name,
                requested_portfolio_name=req_portfolio,
                resolved_via_history=False,
            )

    @classmethod
    def evaluate_target(
        cls,
        target: ResolvedProjectTarget,
        excluded_types: Optional[List[str]] = None,
        included_projects: Optional[List[str]] = None,
        settings=None,
    ) -> ProjectExclusionVerdict:
        """Evaluates exclusion verdict for a resolved target."""
        if excluded_types is None or included_projects is None:
            s_exc, s_inc = cls.get_exclusion_settings(settings=settings)
            excluded_types = s_exc if excluded_types is None else excluded_types
            included_projects = s_inc if included_projects is None else included_projects

        canonical_name = target.canonical_project_name
        portfolio = target.effective_portfolio_name

        # Rule 2 & 9: INCLUDED_PROJECTS exception check (matched against canonical project name)
        if canonical_name and canonical_name in included_projects:
            return ProjectExclusionVerdict(
                is_excluded=False,
                reason_code="included_override",
                reason_detail=f"Project '{canonical_name}' is explicitly included via INCLUDED_PROJECTS.",
                project_id=target.project_id,
                canonical_project_name=canonical_name,
                effective_portfolio_name=portfolio,
                requested_project_name=target.requested_project_name,
                requested_portfolio_name=target.requested_portfolio_name,
                is_existing=target.is_existing,
                resolved_via_history=target.resolved_via_history,
                included_exception_matched=True,
            )

        # Rule 4 & 11: Portfolio is None or empty -> not excluded
        if not portfolio:
            return ProjectExclusionVerdict(
                is_excluded=False,
                reason_code="no_portfolio",
                reason_detail="Target has no associated product portfolio (portfolio-less projects are active).",
                project_id=target.project_id,
                canonical_project_name=canonical_name,
                effective_portfolio_name=None,
                requested_project_name=target.requested_project_name,
                requested_portfolio_name=target.requested_portfolio_name,
                is_existing=target.is_existing,
                resolved_via_history=target.resolved_via_history,
                included_exception_matched=False,
            )

        # Rule 1, 5, 8, 12: Check if portfolio is in EXCLUDED_TYPES
        if excluded_types and portfolio in excluded_types:
            return ProjectExclusionVerdict(
                is_excluded=True,
                reason_code="portfolio_excluded",
                reason_detail=(
                    f"Portfolio '{portfolio}' is in EXCLUDED_TYPES and project '{canonical_name}' "
                    f"is not in INCLUDED_PROJECTS."
                ),
                project_id=target.project_id,
                canonical_project_name=canonical_name,
                effective_portfolio_name=portfolio,
                requested_project_name=target.requested_project_name,
                requested_portfolio_name=target.requested_portfolio_name,
                is_existing=target.is_existing,
                resolved_via_history=target.resolved_via_history,
                included_exception_matched=False,
            )

        # Rule 3, 10, 13: Portfolio is allowed
        return ProjectExclusionVerdict(
            is_excluded=False,
            reason_code="not_excluded",
            reason_detail=f"Portfolio '{portfolio}' is not in EXCLUDED_TYPES.",
            project_id=target.project_id,
            canonical_project_name=canonical_name,
            effective_portfolio_name=portfolio,
            requested_project_name=target.requested_project_name,
            requested_portfolio_name=target.requested_portfolio_name,
            is_existing=target.is_existing,
            resolved_via_history=target.resolved_via_history,
            included_exception_matched=False,
        )

    @classmethod
    def evaluate_project(
        cls,
        project,  # NativeProject
        settings=None,
        excluded_types: Optional[List[str]] = None,
        included_projects: Optional[List[str]] = None,
    ) -> ProjectExclusionVerdict:
        """Evaluates exclusion for an existing NativeProject ORM instance."""
        portfolio = project.product.name if project.product else None
        target = ResolvedProjectTarget(
            project=project,
            is_existing=True,
            project_id=project.id,
            canonical_project_name=project.name,
            effective_portfolio_name=portfolio,
            requested_project_name=project.name,
            requested_portfolio_name=portfolio,
            resolved_via_history=False,
        )
        return cls.evaluate_target(
            target,
            excluded_types=excluded_types,
            included_projects=included_projects,
            settings=settings,
        )

    @classmethod
    def evaluate_project_id(
        cls,
        session: Session,
        project_id: int,
        excluded_types: Optional[List[str]] = None,
        included_projects: Optional[List[str]] = None,
        settings=None,
    ) -> ProjectExclusionVerdict:
        """Evaluates exclusion for a project specified by its integer ID."""
        from models.native import NativeProject
        project = session.get(NativeProject, project_id)
        if not project:
            return ProjectExclusionVerdict(
                is_excluded=False,
                reason_code="not_found",
                reason_detail=f"Project ID {project_id} not found in database.",
                project_id=project_id,
                canonical_project_name=None,
                effective_portfolio_name=None,
                is_existing=False,
            )
        return cls.evaluate_project(
            project,
            excluded_types=excluded_types,
            included_projects=included_projects,
            settings=settings,
        )

    @classmethod
    def evaluate_environment_id(
        cls,
        session: Session,
        environment_id: int,
        excluded_types: Optional[List[str]] = None,
        included_projects: Optional[List[str]] = None,
        settings=None,
    ) -> ProjectExclusionVerdict:
        """Evaluates exclusion for an environment specified by its integer ID.

        Directly navigates NativeEnvironment.product_id -> NativeProject.
        Does NOT traverse deprecated engagement chains.
        """
        from models.native import NativeEnvironment
        env = session.get(NativeEnvironment, environment_id)
        if not env or not env.product_id:
            return ProjectExclusionVerdict(
                is_excluded=False,
                reason_code="not_found",
                reason_detail=f"Environment ID {environment_id} (or parent project) not found in database.",
                is_existing=False,
            )
        return cls.evaluate_project_id(
            session,
            env.product_id,
            excluded_types=excluded_types,
            included_projects=included_projects,
            settings=settings,
        )

    @classmethod
    def resolve_and_evaluate(
        cls,
        session: Session,
        product_name: str,
        product_type_name: Optional[str] = None,
        excluded_types: Optional[List[str]] = None,
        included_projects: Optional[List[str]] = None,
        settings=None,
    ) -> ProjectExclusionVerdict:
        """Combined resolve target (read-only) and evaluate exclusion policy."""
        target = cls.resolve_project_target(
            session=session,
            product_name=product_name,
            product_type_name=product_type_name,
        )
        return cls.evaluate_target(
            target,
            excluded_types=excluded_types,
            included_projects=included_projects,
            settings=settings,
        )

    @classmethod
    def is_project_excluded(
        cls,
        session: Session,
        product_name: str,
        product_type_name: Optional[str] = None,
        excluded_types: Optional[List[str]] = None,
        included_projects: Optional[List[str]] = None,
        settings=None,
    ) -> bool:
        """Simple boolean check for project exclusion."""
        verdict = cls.resolve_and_evaluate(
            session=session,
            product_name=product_name,
            product_type_name=product_type_name,
            excluded_types=excluded_types,
            included_projects=included_projects,
            settings=settings,
        )
        return verdict.is_excluded

    @classmethod
    def assert_scan_intake_allowed(
        cls,
        session: Session,
        product_name: Optional[str] = None,
        product_type_name: Optional[str] = None,
        project_id: Optional[int] = None,
        environment_id: Optional[int] = None,
        excluded_types: Optional[List[str]] = None,
        included_projects: Optional[List[str]] = None,
        settings=None,
    ) -> ProjectExclusionVerdict:
        """Asserts that a target project is allowed to receive scan intake.

        Raises ProjectExcludedError (HTTP 403) if the project is excluded.
        Returns the verdict if allowed.
        """
        if environment_id is not None:
            verdict = cls.evaluate_environment_id(
                session=session,
                environment_id=environment_id,
                excluded_types=excluded_types,
                included_projects=included_projects,
                settings=settings,
            )
        elif project_id is not None:
            verdict = cls.evaluate_project_id(
                session=session,
                project_id=project_id,
                excluded_types=excluded_types,
                included_projects=included_projects,
                settings=settings,
            )
        else:
            verdict = cls.resolve_and_evaluate(
                session=session,
                product_name=product_name or "",
                product_type_name=product_type_name,
                excluded_types=excluded_types,
                included_projects=included_projects,
                settings=settings,
            )
        if verdict.is_excluded:
            raise ProjectExcludedError(verdict)
        return verdict

    @classmethod
    def active_project_filter(
        cls,
        excluded_types: Optional[List[str]] = None,
        included_projects: Optional[List[str]] = None,
    ):
        """Generates the canonical SQLAlchemy filter expression for queries against NativeProject.

        Matches the logic of get_all_products:
        - If NativeProduct.name is NULL -> allowed
        - If NativeProduct.name is not in excluded_types -> allowed
        - If NativeProject.name is in included_projects -> allowed (overrides exclusion)
        """
        from models.native import NativeProject, NativeProduct

        if not excluded_types:
            return true()

        clean_excluded = [t.strip() for t in excluded_types if t and t.strip()]
        clean_included = [p.strip() for p in included_projects if p and p.strip()] if included_projects else []

        if not clean_excluded:
            return true()

        if clean_included:
            return or_(
                NativeProduct.name.notin_(clean_excluded),
                NativeProduct.name == None,
                NativeProject.name.in_(clean_included),
            )
        else:
            return or_(
                NativeProduct.name.notin_(clean_excluded),
                NativeProduct.name == None,
            )

    @classmethod
    def get_exclusion_transition_inventory(cls, session: Session, settings=None) -> dict:
        """Generates a read-only inventory of all projects affected by exclusion policy.

        Useful for administrators, migration planning, and transition audits.
        Provides counts of affected environments, schedules, active jobs, and historical tests.
        Does NOT mutate any database records, findings, or settings.
        """
        from models.native import NativeProject, NativeEnvironment, NativeTest, NativeFinding
        from models.manual_scan import ScanSchedule, ManualScanJob
        from sqlalchemy import func

        excluded_types, included_projects = cls.get_exclusion_settings(settings)
        all_projects = session.query(NativeProject).order_by(NativeProject.id).all()

        environment_counts = dict(
            session.query(NativeEnvironment.product_id, func.count(NativeEnvironment.id))
            .filter(NativeEnvironment.product_id.isnot(None))
            .group_by(NativeEnvironment.product_id)
            .all()
        )
        schedule_counts = dict(
            session.query(ScanSchedule.project_id, func.count(ScanSchedule.id))
            .group_by(ScanSchedule.project_id)
            .all()
        )
        active_job_counts = dict(
            session.query(NativeEnvironment.product_id, func.count(ManualScanJob.id))
            .join(ManualScanJob, ManualScanJob.environment_id == NativeEnvironment.id)
            .filter(
                NativeEnvironment.product_id.isnot(None),
                ManualScanJob.status.in_(ManualScanJob.ACTIVE_STATUSES),
            )
            .group_by(NativeEnvironment.product_id)
            .all()
        )
        test_counts = dict(
            session.query(NativeEnvironment.product_id, func.count(NativeTest.id))
            .join(NativeTest, NativeTest.environment_id == NativeEnvironment.id)
            .filter(NativeEnvironment.product_id.isnot(None))
            .group_by(NativeEnvironment.product_id)
            .all()
        )
        finding_counts = dict(
            session.query(NativeEnvironment.product_id, func.count(NativeFinding.id))
            .join(NativeTest, NativeFinding.test_id == NativeTest.id)
            .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
            .filter(NativeEnvironment.product_id.isnot(None))
            .group_by(NativeEnvironment.product_id)
            .all()
        )

        inventory_items = []
        excluded_count = 0
        exception_count = 0

        for proj in all_projects:
            verdict = cls.evaluate_project(
                project=proj,
                excluded_types=excluded_types,
                included_projects=included_projects,
            )
            # Record if the project's portfolio is in excluded_types (either excluded or exception)
            if verdict.is_excluded or verdict.is_exception:
                if verdict.is_excluded:
                    excluded_count += 1
                if verdict.is_exception:
                    exception_count += 1

                inventory_items.append({
                    'project_id': proj.id,
                    'project_name': proj.name,
                    'portfolio_id': proj.prod_type_id,
                    'portfolio_name': verdict.portfolio_name,
                    'is_excluded': verdict.is_excluded,
                    'is_exception': verdict.is_exception,
                    'reason_code': verdict.reason_code,
                    'reason_detail': verdict.reason_detail,
                    'environments_count': environment_counts.get(proj.id, 0),
                    'schedules_count': schedule_counts.get(proj.id, 0),
                    'active_jobs_count': active_job_counts.get(proj.id, 0),
                    'tests_count': test_counts.get(proj.id, 0),
                    'findings_count': finding_counts.get(proj.id, 0),
                })

        return {
            'policy': {
                'excluded_types': excluded_types,
                'included_projects': included_projects,
            },
            'total_projects_evaluated': len(all_projects),
            'excluded_projects_count': excluded_count,
            'exception_projects_count': exception_count,
            'affected_projects': inventory_items,
        }
