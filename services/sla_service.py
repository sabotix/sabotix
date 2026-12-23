from models import NativeProject, SLAProjectConfig, SLAProductConfig, SLAInstanceConfig
from models import db

import logging

logger = logging.getLogger(__name__)

#: The five severities an SLA policy row can name (the finding severities, in this spelling).
SLA_SEVERITIES = ('Critical', 'High', 'Medium', 'Low', 'Info')
#: The days an SLA policy may carry. A code constant, not a setting: below 1 every new finding is born breached,
#: above ten years `date + timedelta` overflows (SLA-DAYS-BOUNDS).
SLA_DAYS_MIN = 1
SLA_DAYS_MAX = 3650


def parse_sla_days(value):
    """SLA days out of request text: an ASCII integer in SLA_DAYS_MIN..SLA_DAYS_MAX, else None. Never raises."""
    from utils.helpers import ascii_int
    return ascii_int(value, minimum=SLA_DAYS_MIN, maximum=SLA_DAYS_MAX)


def valid_sla_severity(severity):
    """Is `severity` one of the five names a policy row may carry?"""
    return isinstance(severity, str) and severity in SLA_SEVERITIES


class SLAService:
    @staticmethod
    def enabled_policy_pairs():
        """(project_id, severity) pairs whose effective SLA policy is enabled.

        Precedence is project > portfolio > instance > disabled. The set is small (projects x severities) and does
        not depend on the outer row, so PostgreSQL builds it once instead of once per finding (PERF-01). Every table
        is aliased and correlation is off: an outer query that already joins n_product must not leak into it.
        """
        from sqlalchemy import select, func, union, and_, true
        from sqlalchemy.orm import aliased
        project = aliased(NativeProject)
        project_cfg = aliased(SLAProjectConfig)
        portfolio_cfg = aliased(SLAProductConfig)
        instance_cfg = aliased(SLAInstanceConfig)
        severities = union(select(SLAProjectConfig.severity), select(SLAProductConfig.severity),
                           select(SLAInstanceConfig.severity)).subquery('sla_severity')
        return (select(project.id, severities.c.severity)
                .select_from(project).join(severities, true())
                .outerjoin(project_cfg, and_(project_cfg.product_id == project.id,
                                             project_cfg.severity == severities.c.severity))
                .outerjoin(portfolio_cfg, and_(portfolio_cfg.product_type_id == project.prod_type_id,
                                               portfolio_cfg.severity == severities.c.severity))
                .outerjoin(instance_cfg, instance_cfg.severity == severities.c.severity)
                .where(func.coalesce(project_cfg.enabled, portfolio_cfg.enabled, instance_cfg.enabled, False).is_(True))
                .correlate(None))

    @staticmethod
    def enabled_pairs_table(name='sla_enabled_pairs'):
        """`enabled_policy_pairs()` as a derived table (columns ``id`` = project id and ``severity``, one row per pair).

        For an aggregate over every finding: LEFT JOIN it with ``pairs_join_condition()`` and hand it to
        ``enabled_filter(..., pairs=...)`` / ``breach_filter(..., pairs=...)``. The `IN (subquery)` form of the same
        test is only fast while PostgreSQL decides to hash the subquery, and it decides on its row estimate: the
        config tables are tiny and rarely analysed, the estimate for the project x severity product comes out near
        135,000 rows, and the planner then re-reads the whole set for every finding (a 1.8 s snapshot, api-latency
        report 5.1, measured with EXPLAIN on the VM). A join does not depend on the estimate.
        """
        return SLAService.enabled_policy_pairs().distinct().subquery(name)

    @staticmethod
    def pairs_join_condition(pairs, project_id_expr, severity_expr):
        """The ON clause that attaches `enabled_pairs_table()` to the finding rows (a NULL project never matches)."""
        from sqlalchemy import and_
        return and_(pairs.c.id == project_id_expr, pairs.c.severity == severity_expr)

    @staticmethod
    def enabled_filter(project_id_expr, severity_expr, pairs=None):
        """Policy predicate for live SLA aggregates: never NULL, usable in WHERE, CASE and a SELECT column.

        A finding without a project (an environment whose product_id is NULL) has no project or portfolio policy and
        falls through to the instance policy, as it always has.

        ``pairs``: the query LEFT JOINs ``enabled_pairs_table()`` on ``pairs_join_condition()``; the test is then a
        NULL check on the joined row. Same truth value as the `IN (subquery)` form, which stays the default.
        """
        from sqlalchemy import select, tuple_, or_, and_
        instance_enabled = select(SLAInstanceConfig.severity).where(SLAInstanceConfig.enabled.is_(True)).correlate(None)
        in_pairs = (pairs.c.id.isnot(None) if pairs is not None
                    else tuple_(project_id_expr, severity_expr).in_(SLAService.enabled_policy_pairs()))
        return or_(
            in_pairs,
            and_(project_id_expr.is_(None), severity_expr.in_(instance_enabled)),
        ).is_(True)

    @staticmethod
    def get_priority_adjusted_sla_days(severity: str, product_id: int, risk_level: str, engine_id: int, session=None, cache: dict | None = None) -> int | None:
        """
        Returns the stricter of the severity-based SLA and the risk-level-based SLA.
        Falls back to severity SLA if no risk config exists. A disabled/missing
        severity policy is not re-enabled by a risk policy.

        cache: optional dict for memoizing repeated (severity, product_id,
        risk_level, engine_id) lookups -- pass the same dict across many
        findings in a loop (e.g. recompute_finding_priority scoring an
        entire scan import for one product) instead of re-querying
        SLA*Config/SLARiskConfig for every finding that shares the same
        combination (severity has <=5 values and risk_level a handful, so
        this collapses to a few DB round trips regardless of finding count).
        """
        key = (severity, product_id, risk_level, engine_id)
        if cache is not None and key in cache:
            return cache[key]

        session = session or db.session
        severity_days = SLAService.get_sla_days(severity, product_id, session=session)

        if severity_days is None or not risk_level or not engine_id:
            result = severity_days
        else:
            from models.native import SLARiskConfig
            risk_cfg = session.query(SLARiskConfig).filter_by(
                engine_id=engine_id, risk_level=risk_level, enabled=True
            ).first()

            if not risk_cfg:
                result = severity_days
            else:
                result = min(severity_days, risk_cfg.days)

        if cache is not None:
            cache[key] = result
        return result

    @staticmethod
    def policy_days(severity, product_id, risk_level, session=None):
        """The days today's policy gives a finding of `severity` and `risk_level` in project `product_id`: the
        project's engine, then `get_priority_adjusted_sla_days`. None when no policy applies."""
        from services.priority_service import PriorityService
        session = session or db.session
        engine = PriorityService(session).get_engine_for_product(product_id)
        return SLAService.get_priority_adjusted_sla_days(severity, product_id, risk_level,
                                                         engine.id if engine else None, session=session)

    @staticmethod
    def deadline_from_days(finding, days, base_date=None):
        """The deadline `days` after the finding's SLA start (its restart date, else its date, else today)."""
        from datetime import date, timedelta
        # A stored policy may predate SLA-DAYS-BOUNDS: an out-of-range value gives no deadline instead of raising
        # OverflowError in the middle of an import.
        if isinstance(days, bool) or not isinstance(days, int) or not SLA_DAYS_MIN <= days <= SLA_DAYS_MAX:
            logger.warning("SLA days %r is outside %d..%d; no deadline set", days, SLA_DAYS_MIN, SLA_DAYS_MAX)
            return None
        return (base_date or finding.sla_start_date or finding.date or date.today()) + timedelta(days=days)

    @staticmethod
    def deadline_for_finding(finding, product_id, *, base_date=None, session=None, authority_cache=None):
        """One policy for initial deadlines, explicit RA restart dates and RETRO-01's lengthening.

        FREV-01 part 4 (K2): the policy is read for the higher of the scanner's severity and the official rating of
        the finding's CVE (`effective_severity`), one query for a finding that has a CVE. `authority_cache`: a dict a
        loop keeps across findings so each CVE is read once."""
        from services.effective_severity import authority_for_finding, effective_severity
        authority = authority_for_finding(session or db.session, finding, cache=authority_cache)
        severity, _source = effective_severity(finding, authority=authority)
        days = SLAService.policy_days(severity, product_id, finding.risk_level, session=session)
        if days is None:
            return None
        return SLAService.deadline_from_days(finding, days, base_date=base_date)

    @staticmethod
    def today():
        """The day a deadline is measured against, as the SLA metrics measure it (UTC)."""
        from datetime import datetime, timezone
        return datetime.now(timezone.utc).date()

    @staticmethod
    def deadline_breached(deadline, today=None):
        """Is a deadline past? The date half of `breach_filter`, for a deadline not stored yet."""
        return deadline is not None and deadline < (today or SLAService.today())

    @staticmethod
    def finding_breached(finding, project_id, *, session=None, policy_state=None, today=None):
        """`breach_filter` for one finding already loaded: open, under an enabled policy, deadline before today.

        `policy_state` is the finding's severity policy state when the caller has it already (a loop over many
        findings of a few severities); otherwise it is looked up.
        """
        from services.findings_service import FindingsService
        if not FindingsService.is_robust_active(finding) or not SLAService.deadline_breached(finding.sla_expiration_date, today):
            return False
        if policy_state is None:
            policy_state = SLAService.get_sla_policy(finding.severity, project_id, session)['state']
        return policy_state == 'enabled'

    @staticmethod
    def breach_filter(project_id_expr, severity_expr, today=None, pairs=None):
        """The SLA metrics' breach: an open finding (robust-active) under an enabled policy whose deadline is past.

        The one definition (RETRO-02): the breach counts, the findings filter, the posture page, the Activity Center,
        the metrics snapshot and, through `finding_breached`, the finding page and the CI gate all use it.

        ``pairs``: see `enabled_filter()`; the caller joins `enabled_pairs_table()` itself.
        """
        from sqlalchemy import and_
        from models.native import NativeFinding
        from services.findings_service import FindingsService
        return and_(FindingsService._robust_active_filter(),
                    SLAService.enabled_filter(project_id_expr, severity_expr, pairs=pairs),
                    NativeFinding.sla_expiration_date.isnot(None),
                    NativeFinding.sla_expiration_date < (today or SLAService.today()))

    @staticmethod
    def get_sla_days(severity: str, product_id: int, session=None) -> int | None:
        return SLAService.get_sla_policy(severity, product_id, session)['days']

    @staticmethod
    def get_sla_policy(severity: str, product_id: int, session=None) -> dict:
        """
        Calculates SLA days based on severity and project_id.
        Resolution order:
        1. SLAProjectConfig (Project level)
        2. SLAProductConfig (Product Portfolio level)
        3. SLAInstanceConfig (Global Instance level)
        """
        session = session or db.session
        
        # 1. Check SLAProjectConfig (project level)
        proj_config = session.query(SLAProjectConfig).filter_by(
            product_id=product_id, severity=severity
        ).first()
        
        if proj_config:
            return {'state': 'enabled' if proj_config.enabled else 'disabled',
                    'days': proj_config.days if proj_config.enabled else None, 'source': 'project'}

        # Get project to find prod_type_id (parent product portfolio)
        project = session.get(NativeProject, product_id)
        return SLAService.inherited_policy(severity, project.prod_type_id if project else None, session)

    @staticmethod
    def get_sla_policies(pairs, session=None) -> dict:
        """`{(product_id, severity): get_sla_policy(severity, product_id)}` for many pairs, in one query.

        PERF-03: a findings page asked `get_sla_policy` once per distinct (project, severity) pair on it, two to four
        queries each, so the page's cost grew with the number of projects it showed. Same resolution order and the
        same answer per pair: project override, then the project's portfolio, then the instance, else unknown. One
        UNION ALL reads the four inputs: the projects' overrides, the projects' portfolios, those portfolios'
        overrides and the instance policies. The config tables are unique on (owner, severity), so reading them whole
        for these owners loses nothing `.first()` would have picked.
        """
        from sqlalchemy import select, union_all, literal, null, Integer, String, Boolean
        session = session or db.session
        pairs = set(pairs)
        if not pairs:
            return {}
        project_ids = sorted({pid for pid, _sev in pairs if pid is not None})

        def row(kind, owner, severity, days, enabled):
            return select(literal(kind, String).label('kind'), owner.label('owner'), severity.label('severity'),
                          days.label('days'), enabled.label('enabled'))

        parts = [row('instance', null().cast(Integer), SLAInstanceConfig.severity, SLAInstanceConfig.days,
                     SLAInstanceConfig.enabled)]
        if project_ids:
            parts += [
                row('project', SLAProjectConfig.product_id, SLAProjectConfig.severity, SLAProjectConfig.days,
                    SLAProjectConfig.enabled).where(SLAProjectConfig.product_id.in_(project_ids)),
                # A project's portfolio, in the `days` column: (owner = project, days = portfolio id).
                row('portfolio_of', NativeProject.id, null().cast(String), NativeProject.prod_type_id,
                    null().cast(Boolean)).where(NativeProject.id.in_(project_ids)),
                row('portfolio', SLAProductConfig.product_type_id, SLAProductConfig.severity, SLAProductConfig.days,
                    SLAProductConfig.enabled).where(SLAProductConfig.product_type_id.in_(
                        select(NativeProject.prod_type_id).where(NativeProject.id.in_(project_ids)))),
            ]
        project_cfg, portfolio_of, portfolio_cfg, instance_cfg = {}, {}, {}, {}
        for r in session.execute(union_all(*parts)).all():
            if r.kind == 'project':
                project_cfg[(r.owner, r.severity)] = r
            elif r.kind == 'portfolio_of':
                portfolio_of[r.owner] = r.days
            elif r.kind == 'portfolio':
                portfolio_cfg[(r.owner, r.severity)] = r
            else:
                instance_cfg[r.severity] = r

        def policy(config, source):
            return {'state': 'enabled' if config.enabled else 'disabled',
                    'days': config.days if config.enabled else None, 'source': source}

        result = {}
        for pid, severity in pairs:
            config = project_cfg.get((pid, severity))
            if config is not None:
                result[(pid, severity)] = policy(config, 'project')
                continue
            portfolio_id = portfolio_of.get(pid)
            config = portfolio_cfg.get((portfolio_id, severity)) if portfolio_id else None
            if config is not None:
                result[(pid, severity)] = policy(config, 'portfolio')
                continue
            config = instance_cfg.get(severity)
            result[(pid, severity)] = (policy(config, 'instance') if config is not None
                                       else {'state': 'unknown', 'days': None, 'source': None})
        return result

    @staticmethod
    def inherited_policy(severity: str, prod_type_id, session=None) -> dict:
        """What a project of portfolio `prod_type_id` gets for `severity` when it
        sets no override of its own: steps 2 and 3 of `get_sla_policy`. The
        project settings form stores an override only where the value differs
        from this (BUG-02), so a later portfolio or instance change still
        reaches the project."""
        session = session or db.session
        if prod_type_id:
            # 2. Check SLAProductConfig (product portfolio level)
            type_config = session.query(SLAProductConfig).filter_by(
                product_type_id=prod_type_id, severity=severity
            ).first()

            if type_config:
                return {'state': 'enabled' if type_config.enabled else 'disabled',
                        'days': type_config.days if type_config.enabled else None, 'source': 'portfolio'}

        # 3. Fallback: Check SLAInstanceConfig
        inst_config = session.query(SLAInstanceConfig).filter_by(
            severity=severity
        ).first()
        
        if inst_config:
            return {'state': 'enabled' if inst_config.enabled else 'disabled',
                    'days': inst_config.days if inst_config.enabled else None, 'source': 'instance'}

        return {'state': 'unknown', 'days': None, 'source': None}
