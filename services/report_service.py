import logging
from datetime import datetime, timezone, date, timedelta
from io import BytesIO
from xhtml2pdf import pisa
import reportlab.rl_config
from flask import render_template
from flask_babel import force_locale, gettext, ngettext
from services import mail_logo
from services.app_mode import current_mode
from services.settings_service import get_dashboard_url, parse_bool, read_secret
from services.locale_service import default_locale, group_emails_by_locale

# Mitigate SSRF vulnerability in reportlab (CVE-2020-28463) by restricting URL schemes & hosts
reportlab.rl_config.trustedSchemes = ['file', 'data']
reportlab.rl_config.trustedHosts = ['localhost', '127.0.0.1']

from utils.errors import log_internal_error
from utils.helpers import ascii_int

logger = logging.getLogger(__name__)

# Rows per table in a weekly developer PDF. xhtml2pdf's time and memory grow
# faster than the row count (4,000 rows: 33 s, +600 MB), and a developer with
# developer access to many projects had 9,000 active findings, 8,500 of them
# in the red zone. On 2026-09-28 one such report took the scheduler's pod past
# its 4 GiB limit and 30 of 33 developers got no report. The PDF lists the most
# urgent rows and says how many there are in total; the dashboard has the rest.
# A memory guard, not a setting (SET-02 group F, "who changes it?": nobody). More rows bring the OOM back; fewer
# helps no one. The dashboard lists the rest.
DEV_REPORT_MAX_ROWS = 100


# -- when the weekly reports go out (OPS-02, user decision S4) ------------------------------------------------------

def _registry_value(key, raw):
    """A stored weekly-report setting as its registry type; its default, with a warning, when the stored value is not
    one the settings page would accept (a hand-written row or environment value)."""
    from services.setting_registry import SettingValueError, parse, spec_for
    spec = spec_for(key)
    if raw is None or str(raw).strip() == '':
        return spec.default
    try:
        return parse(spec, raw)
    except SettingValueError:
        logger.warning("Setting %s has a value the weekly report schedule cannot use; using %s.", key, spec.default)
        return spec.default


def weekly_report_slot(settings, report):
    """(weekday, time) of `report` ('weekly_manager_report' or 'weekly_developer_report') from the Mail settings, in
    the scheduler's zone. Weekday 0 is Monday."""
    from datetime import time as time_of_day
    from services.schedule import WEEKDAYS
    if report == 'weekly_manager_report':
        day = _registry_value('WEEKLY_MANAGER_REPORT_DAY', settings.get('WEEKLY_MANAGER_REPORT_DAY'))
        at = _registry_value('WEEKLY_MANAGER_REPORT_TIME', settings.get('WEEKLY_MANAGER_REPORT_TIME'))
    elif report == 'weekly_developer_report':
        day = _registry_value('WEEKLY_DEVELOPER_REPORT_DAY', settings.get('WEEKLY_DEVELOPER_REPORT_DAY'))
        at = _registry_value('WEEKLY_DEVELOPER_REPORT_TIME', settings.get('WEEKLY_DEVELOPER_REPORT_TIME'))
    else:
        raise ValueError(f'No weekly report called {report!r}')
    hour, minute = (int(part) for part in at.split(':'))
    return WEEKDAYS.index(day), time_of_day(hour, minute)


def claim_weekly_report(session, settings, report, now=None) -> bool:
    """Whether this check sends `report` now: this week's day and time (Mail settings) have come, at most an hour ago,
    and this check took the week's claim (keyed by the Monday of the scheduler's week).

    The reports' job checks every five minutes (services/schedule.py, `weekly_reports_job`), because a save on the Mail
    settings page lands in any worker and cannot reschedule the one scheduler. A changed day or time therefore applies
    from the next check: this week if the report has not gone out yet and the new time has not passed by more than
    an hour, otherwise next week.

    A run recorded since this week's time without a claim is the week's report too: the version before OPS-02 sent it
    and claimed nothing, and a deploy in that hour must not send it again.
    """
    from models import ScheduledJobRun
    from services.job_claim_service import claim_date, utc_now
    from services.schedule import due_weekly_slot

    weekday, at = weekly_report_slot(settings, report)
    slot = due_weekly_slot(weekday, at, now or utc_now())
    if slot is None:
        return False
    monday, due = slot
    already_ran = session.query(ScheduledJobRun.id).filter(
        ScheduledJobRun.job_name == report,
        ScheduledJobRun.started_at >= due.astimezone(timezone.utc)).first() is not None
    if already_ran:
        claim_date(session, report, monday)
        return False
    if not claim_date(session, report, monday):
        logger.info("Weekly report %s: this week's run is already claimed.", report)
        return False
    return True


def next_weekly_report(settings, report, now=None):
    """When `report` goes out next, in the scheduler's zone: what the Mail settings page shows."""
    from services.job_claim_service import utc_now
    from services.schedule import next_weekly_run
    weekday, at = weekly_report_slot(settings, report)
    return next_weekly_run(weekday, at, now or utc_now())


def weekly_report_schedule_changes(session) -> dict:
    """{report: when its day or time setting was last changed, aware UTC}, for the reports whose schedule is stored
    (a report on the defaults has none). Job Health judges a slot only when the setting that set it was in force by
    then (OPS-05): a slot moved to a time already past this week is skipped by `claim_weekly_report`, not missed."""
    from models import SystemSetting
    rows = session.query(SystemSetting.key, SystemSetting.updated_at).filter(SystemSetting.key.in_((
        'WEEKLY_MANAGER_REPORT_DAY', 'WEEKLY_MANAGER_REPORT_TIME',
        'WEEKLY_DEVELOPER_REPORT_DAY', 'WEEKLY_DEVELOPER_REPORT_TIME'))).all()
    changes = {}
    for key, updated_at in rows:
        if updated_at is None:
            continue
        if updated_at.tzinfo is None:
            updated_at = updated_at.replace(tzinfo=timezone.utc)
        report = 'weekly_manager_report' if key.startswith('WEEKLY_MANAGER_') else 'weekly_developer_report'
        changes[report] = max(changes.get(report, updated_at), updated_at)
    return changes


def _site_name():
    """The instance name for a report's <title>. Passed explicitly: a scheduled report renders outside any request,
    and the branding value must not depend on which context processors ran."""
    from services.branding_service import BrandingService
    return BrandingService.get_branding_context()['site_name']


def manager_report_recipients(configured_raw):
    """KC-03 part 2: who the weekly manager report goes to.

    `MANAGER_REPORT_RECIPIENTS` (a comma-separated setting; outside addresses with no account stay as written) plus
    every user whose role is `manager`, minus a deactivated account and a person whose general notification setting
    refuses reports (the report is not about one project, so a project's own setting does not count). One address once,
    compared ignoring case; the setting's spelling wins, then the managers in e-mail order. A manager gets this
    report and no other mail (`user_identity.drop_read_only_role_emails` is the other half).
    """
    from sqlalchemy import func
    from models import db
    from models.dashboard import User
    from services.notification_pref_service import KIND_REPORTS, allows, effective_prefs
    from utils.roles import READ_ONLY_ROLES

    candidates, seen = [], set()

    def add(address):
        address = (address or '').strip()
        if address and address.lower() not in seen:
            seen.add(address.lower())
            candidates.append(address)

    for address in (configured_raw or '').split(','):
        add(address)
    managers = (db.session.query(User.email)
                .filter(User.role.in_(list(READ_ONLY_ROLES)), User.email.isnot(None))
                .all())
    for (address,) in sorted(managers, key=lambda row: ((row[0] or '').lower(), row[0] or '')):  # not the database's collation
        add(address)
    if not candidates:
        return []

    rows = (db.session.query(User)
            .filter(func.lower(User.email).in_(seen)).all())
    by_address = {}
    for row in rows:
        by_address.setdefault((row.email or '').strip().lower(), []).append(row)
    prefs = effective_prefs(db.session, [row.id for row in rows], None)
    kept = []
    for address in candidates:
        accounts = by_address.get(address.lower(), [])
        if any(account.role == 'deactivated' for account in accounts):
            continue
        if any(not allows(prefs.get(account.id), KIND_REPORTS) for account in accounts):
            continue
        kept.append(address)
    return kept


def dast_email_line(class_breakdown):
    """DAST-16: the one sentence the weekly e-mail adds about DAST, in the active language; None when the portfolio has
    no open DAST finding (no DAST row in `class_breakdown`), so a mail with no DAST says nothing about it."""
    row = next((r for r in class_breakdown or [] if r['key'] == 'dast'), None)
    if row is None:
        return None
    return ngettext('DAST: %(open)s open finding (%(critical)s Critical, %(high)s High, %(medium)s Medium, '
                    '%(low)s Low).',
                    'DAST: %(open)s open findings (%(critical)s Critical, %(high)s High, %(medium)s Medium, '
                    '%(low)s Low).', row['open'], open=row['open'], critical=row['critical'], high=row['high'],
                    medium=row['medium'], low=row['low'])


class ReportService:
    def __init__(self, app=None):
        self.app = app

    def get_weekly_metrics(self, dojo_service, products):
        """Calculates global metrics and weekly trend using live findings data"""
        # Out-of-development projects are not part of this week's picture. The
        # trend and MTTR calls below drop them at the query level already.
        from services.scope_service import metric_scope
        products = metric_scope(products)

        
        # Current totals from live product data (same source as dashboard)
        g = {
            "total": 0, "active": 0, "mitigated": 0, "critical": 0,
            "high": 0, "breaches": 0, "score": 0
        }
        for p in products:
            g['total'] += p['stats']['total']
            g['active'] += p['stats']['active']
            g['mitigated'] += p['stats']['mitigated']
            g['critical'] += p['stats']['critical']
            g['high'] += p['stats']['high']
            g['breaches'] += p['stats']['breaches']
            g['score'] += p['stats']['score']

        # This week's flow (MCON-05): the same definitions as the Flow page.
        # get_trend_data counted every finding row dated this week, so the
        # first import of a new scan stream -- often thousands of findings that
        # had always been there -- was reported as "new this week", and a
        # retired stream's sweep as "fixed".
        today = date.today()
        week = self._flow(products, today - timedelta(days=6), today)['totals']

        return {
            'total_findings': g['total'],
            'active_findings': g['active'],
            'mitigated_findings': g['mitigated'],
            'critical_findings': g['critical'],
            'high_findings': g['high'],
            'new_this_week': week['new'],
            'closed_this_week': week['technical_fix'],
            'onboarded_this_week': week['onboarding'],
            'net_this_week': week['net'],
            'sla_breaches': g['breaches'],
            'mttr_global': dojo_service.get_mttr_stats().get('global', 0)
        }

    @staticmethod
    def _flow(products, start_date, end_date, granularity=None):
        """compute_flow over the report's projects (already out-of-development-free)."""
        from models import db
        from services.metrics_flow_service import compute_flow
        project_ids = [p['info']['id'] for p in products if p.get('info', {}).get('id')]
        return compute_flow(db.session, start_date, end_date, project_ids=project_ids,
                            granularity=granularity)

    def get_product_performance(self, products):
        """Finds top 5 most improved and top 5 needs-attention products using live data"""
        from services.scope_service import metric_scope
        products = metric_scope(products)

        
        # Top Improved: Highest mitigation rate (must have mitigated at least 1)
        with_mitigations = [p for p in products if p['stats']['mitigated'] > 0]
        top_improved = sorted(with_mitigations, key=lambda x: (x['stats']['rate'], x['stats']['mitigated']), reverse=True)[:5]
        
        # Needs Attention: Highest active findings count
        with_actives = [p for p in products if p['stats']['active'] > 0]
        needs_attention = sorted(with_actives, key=lambda x: x['stats']['active'], reverse=True)[:5]

        return top_improved, needs_attention

    def _generate_trend_chart_base64(self, products):
        import matplotlib
        matplotlib.use('Agg')
        import matplotlib.pyplot as plt
        import base64
        import io
        import numpy as np
        
        # The last 10 ISO weeks, the current one included. New leaves out a
        # scan stream's first import and Fixed leaves out retired-stream
        # sweeps (compute_flow), matching the Flow page.
        today = date.today()
        start = today - timedelta(days=today.weekday()) - timedelta(weeks=9)
        flow = self._flow(products, start, today, granularity='week')

        labels = flow['labels']
        new_data = flow['series']['new']
        closed_data = flow['series']['technical_fix']
        
        # Create figure matching the aspect ratio
        fig, ax = plt.subplots(figsize=(8, 3.5))
        
        # Light theme colors
        bg_color = 'white'
        text_color = '#475569' # Tailwind slate-600
        grid_color = '#e2e8f0' # Tailwind slate-200
        
        fig.patch.set_facecolor(bg_color)
        ax.set_facecolor(bg_color)
        
        # Plot lines with dashboard UI colors
        line_new = ax.plot(labels, new_data, color='#dc2626', marker='o', markersize=6, 
                           markerfacecolor='white', markeredgewidth=2, linewidth=2.5, label='New Findings')
        line_closed = ax.plot(labels, closed_data, color='#16a34a', marker='o', markersize=6, 
                              markerfacecolor='white', markeredgewidth=2, linewidth=2.5, label='Fixed Findings')
        
        # Area fills under the lines
        ax.fill_between(labels, new_data, color='#dc2626', alpha=0.1)
        ax.fill_between(labels, closed_data, color='#16a34a', alpha=0.1)
        
        # Aesthetics
        ax.spines['top'].set_visible(False)
        ax.spines['right'].set_visible(False)
        ax.spines['left'].set_color(grid_color)
        ax.spines['bottom'].set_color(grid_color)
        
        ax.tick_params(axis='x', colors=text_color, rotation=25, labelsize=9)
        ax.tick_params(axis='y', colors=text_color, labelsize=9)
        ax.grid(axis='y', color=grid_color, linestyle='--', linewidth=1, alpha=0.8)
        
        # Format Y axis to avoid decimals if data is small
        from matplotlib.ticker import MaxNLocator
        ax.yaxis.set_major_locator(MaxNLocator(integer=True))
        
        # Add legend
        legend = ax.legend(frameon=False, loc='upper right', ncol=2, fontsize=10)
        for text in legend.get_texts():
            text.set_color('#1e293b')
            
        plt.tight_layout()
        
        # Save to buffer
        buf = io.BytesIO()
        plt.savefig(buf, format='png', dpi=200, bbox_inches='tight', facecolor=fig.get_facecolor(), edgecolor='none')
        plt.close(fig)
        
        buf.seek(0)
        return base64.b64encode(buf.getvalue()).decode('utf-8')

    # A user who signed in within this many days counts as active. Anyone
    # quieter than that is listed as dormant, not removed -- the report says
    # who to follow up with, it does not decide anything.
    ACTIVE_LOGIN_DAYS = 7

    def get_user_activity(self, days=ACTIVE_LOGIN_DAYS):
        """Who is actually using the dashboard, split by last sign-in.

        Deactivated accounts are left out entirely: they cannot log in, so
        listing them as dormant would pad the follow-up list with people who
        are already gone.
        """
        from models import User

        role_labels = {
            'admin': 'Admin', 'sec_admin': 'Security Admin',
            'po': 'Product Owner', 'user': 'User',
        }
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(days=days)

        active, dormant = [], []
        users = (User.query
                 .filter(User.role != 'deactivated')
                 .order_by(User.last_login.desc())
                 .all())

        for u in users:
            last = u.last_login
            if last is not None and last.tzinfo is None:
                last = last.replace(tzinfo=timezone.utc)

            row = {
                'name': u.name or u.email,
                'email': u.email,
                'role': role_labels.get(u.role, u.role),
                'last_login': last,
                'days_since': (now - last).days if last else None,
            }

            if last is not None and last >= cutoff:
                active.append(row)
            else:
                dormant.append(row)

        # Active: most recent first, so the report opens on who is here now.
        active.sort(key=lambda r: r['last_login'], reverse=True)
        # Dormant: longest-quiet first (never-logged-in at the very top), which
        # is the order someone chasing licences or stale accounts reads in.
        dormant.sort(key=lambda r: (r['last_login'] is not None, r['last_login'] or now))

        return {
            'active': active,
            'dormant': dormant,
            'threshold_days': days,
            'total': len(active) + len(dormant),
        }

    def generate_pdf_report(self):
        """Generates a PDF report using live findings data, in the active language."""
        return self.render_manager_pdf(self.manager_report_context())

    def manager_report_context(self):
        """The manager report's numbers, gathered once: they do not depend on the reader's language (I18N-07)."""
        from flask import current_app

        dojo_service = current_app.config['DOJO_SERVICE']
        
        # Fetch live product data (same source as the dashboard index page)
        from routes.dashboard import get_cached_products
        # Every number in this report is a cross-project one, so the parked
        # projects come out once, here, rather than in each section.
        from services.scope_service import metric_scope
        products = metric_scope(get_cached_products()['products'])

        metrics = self.get_weekly_metrics(dojo_service, products)
        top_improved, needs_attention = self.get_product_performance(products)
        
        # Extra data for executive summary page
        total_projects = len(products)
        projects_with_critical = len([p for p in products if p['stats']['critical'] > 0])
        projects_with_breaches = len([p for p in products if p['stats']['breaches'] > 0])
        clean_projects = len([p for p in products if p['stats']['active'] == 0])
        
        # Severity distribution
        severity_dist = {
            'critical': sum(p['stats']['critical'] for p in products),
            'high': sum(p['stats']['high'] for p in products),
            'medium': sum(p['stats']['medium'] for p in products),
            'low': sum(p['stats']['low'] for p in products),
        }
        
        # DAST-16: open findings by scanner class (DAST among them), over the same Projects as every number above.
        from models import db
        from services.dast_metrics_service import scanner_class_breakdown
        class_breakdown = scanner_class_breakdown(
            db.session, [p['info']['id'] for p in products if p.get('info', {}).get('id')])

        # Performance Leaderboard
        from routes.performance import calculate_performance
        leaderboard = calculate_performance(products)
        champs = leaderboard[:5] if leaderboard else []
        needs_improving = list(reversed(leaderboard[-5:])) if leaderboard else []

        # Generate the trend chart
        trend_chart_b64 = self._generate_trend_chart_base64(products)

        user_activity = self.get_user_activity()

        return dict(
            metrics=metrics,
            top_improved=top_improved,
            needs_attention=needs_attention,
            champs=champs,
            needs_improving=needs_improving,
            total_projects=total_projects,
            projects_with_critical=projects_with_critical,
            projects_with_breaches=projects_with_breaches,
            clean_projects=clean_projects,
            severity_dist=severity_dist,
            class_breakdown=class_breakdown,
            mttr=metrics['mttr_global'],
            trend_chart_b64=trend_chart_b64,
            user_activity=user_activity,
            generated_at=datetime.now(timezone.utc),
        )

    def render_manager_pdf(self, context):
        """The manager report PDF for `manager_report_context()`, in the active language (callers set it with
        `force_locale`). Dates with month names are formatted here, not gathered, so each language gets its own."""
        from flask import current_app
        import os
        from services.locale_service import format_ldate

        # Font directory (for Turkish character support)
        fonts_dir = os.path.join(current_app.root_path, 'static', 'fonts')
        html_content = render_template(
            'reports/manager_weekly.html',
            site_name=_site_name(),
            fonts_dir=fonts_dir,
            date=format_ldate(context['generated_at'], 'yMMMMd'),
            **{k: v for k, v in context.items() if k != 'generated_at'}
        )

        pdf_bytes = BytesIO()
        pisa_status = pisa.CreatePDF(
            BytesIO(html_content.encode("UTF-8")),
            dest=pdf_bytes
        )

        if pisa_status.err:
            logger.error("Failed to generate PDF report using xhtml2pdf.")
            return None

        return pdf_bytes.getvalue()

    def generate_developer_report(self, developer_name, findings, red_zone, findings_total=None,
                                  red_zone_total=None, severity_counts=None, dashboard_url=None):
        """Generates a detailed PDF report for a specific developer.

        `findings` and `red_zone` are the rows to print, already cut to
        `DEV_REPORT_MAX_ROWS`; the totals are the real counts before the cut.
        """
        from flask import current_app
        import os
        from services.locale_service import format_ldate

        fonts_dir = os.path.join(current_app.root_path, 'static', 'fonts')

        html_content = render_template(
            'reports/developer_weekly.html',
            site_name=_site_name(),
            developer_name=developer_name,
            findings=findings,
            red_zone=red_zone,
            findings_total=len(findings) if findings_total is None else findings_total,
            red_zone_total=len(red_zone) if red_zone_total is None else red_zone_total,
            severity_counts=severity_counts or {},
            dashboard_url=dashboard_url,
            fonts_dir=fonts_dir,
            date=format_ldate(datetime.now(timezone.utc), 'yMMMMd')
        )

        pdf_bytes = BytesIO()
        pisa_status = pisa.CreatePDF(
            BytesIO(html_content.encode("UTF-8")),
            dest=pdf_bytes
        )

        if pisa_status.err:
            logger.error(f"Failed to generate developer PDF report for {developer_name}")
            return None

        return pdf_bytes.getvalue()

    def send_all_developer_reports(self, outcome=None):
        """
        Main loop for developer reports:
        1. Groups all projects by Technical Contact email
        2. Generates individual detailed PDFs
        3. Sends emails sequentially to save resources

        `outcome` (the scheduled job's `JobOutcome`, OPS-02) gets one count per
        developer: succeeded for a report sent, failed for one that could not be
        built or sent. Each failure is caught here, so without the counts a run
        in which every send failed was recorded as a success.
        """
        from flask import current_app, Flask
        from flask_mail import Message, Mail

        def _report(**counts):
            if outcome is not None:
                outcome.report(**counts)

        dojo_service = current_app.config['DOJO_SERVICE']
        settings = current_app.config.get('SETTINGS_SERVICE')

        # Check if enabled
        if not parse_bool(settings.get('ENABLE_DEV_REPORTS'), False, key='ENABLE_DEV_REPORTS'):
            logger.info("Developer reports are disabled in settings. Skipping.")
            _report(skipped=1)
            return False

        # Get SMTP settings
        server = settings.get('MAIL_SERVER')
        port = settings.get('MAIL_PORT', 587)
        use_tls = settings.get('MAIL_USE_TLS', 'true')
        user = settings.get('MAIL_USERNAME')
        password, password_unreadable = read_secret(settings, 'MAIL_PASSWORD')

        if not server or not user:
            logger.warning("SMTP not configured. Skipping developer reports.")
            _report(failed=1)
            return False
        if password_unreadable:
            # SEC-24: Flask-Mail skips the login when it has no password, so the reports would go out without
            # authentication. A stored password that cannot be read is not "no password": nothing is sent.
            from services.email_service import MAIL_PASSWORD_UNREADABLE
            logger.error(MAIL_PASSWORD_UNREADABLE)
            _report(failed=1)
            return False

        # Create temporary Flask app for Mail
        temp_app = Flask(__name__)
        temp_app.config.update(
            MAIL_SERVER=server,
            MAIL_PORT=ascii_int(str(port or ''), minimum=1, maximum=65535) or 587,
            MAIL_USE_TLS=parse_bool(use_tls, True, key='MAIL_USE_TLS'),
            MAIL_USERNAME=user,
            MAIL_PASSWORD=password
        )
        # send_with_timeout: Flask-Mail has no timeout of its own.
        from services.email_service import notification_settings_url, send_with_timeout
        temp_mail = Mail(temp_app)
        sender = user
        report_date = datetime.now(timezone.utc).strftime('%Y-%m-%d')
        app_mode = current_mode(settings)
        is_production = app_mode == 'production'

        # Get filters from settings
        from services.project_policy_service import ProjectPolicyService
        excluded_types, included_projects = ProjectPolicyService.get_exclusion_settings(settings)
        
        # Group projects by RBAC developer+ grantees
        from models import db, NativeProject, NativeProduct, User
        from sqlalchemy.orm import joinedload
        from sqlalchemy import or_, not_
        
        # Re-fetch projects with filters to match dashboard
        query = db.session.query(NativeProject).options(
            joinedload(NativeProject.product)
        ).filter(NativeProject.out_of_development == False)
        # ^ this query never goes through get_all_products(), so the flag has to
        #   be spelled out once here. A developer gets no weekly mail about a
        #   project that is not being developed.

        if excluded_types:
            for t in excluded_types:
                if included_projects:
                    # Match dashboard logic: Allow if not excluded OR if explicitly included
                    query = query.filter(or_(
                        not_(NativeProject.product.has(NativeProduct.name == t)),
                        NativeProject.name.in_(included_projects)
                    ))
                else:
                    query = query.filter(not_(NativeProject.product.has(NativeProduct.name == t)))
        
        db_products = query.all()
        db_products_map = {p.id: p.name for p in db_products}

        dev_map = {} # email -> {name: str, product_ids: [], product_names: {}}
        from models.dashboard import User
        from services.access_service import get_user_product_access_map, _rank

        # NOTIF-01: a project where the person's own setting refuses reports is left out of theirs; with none left they
        # get no report. Every preference in one query, not one per person.
        from services.notification_pref_service import KIND_REPORTS, all_prefs, allows, pick

        min_rank = _rank('developer')
        prefs = all_prefs(db.session)
        all_users = db.session.query(User).all()
        for u in all_users:
            if not u.email:
                continue
            access_map = get_user_product_access_map(u)
            user_product_ids = [
                pid for pid, level in access_map.items()
                if pid in db_products_map and _rank(level) >= min_rank
                and allows(pick(prefs, u.id, pid), KIND_REPORTS)
            ]
            if user_product_ids:
                name = u.name or u.email.split('@')[0]
                dev_map[u.email] = {
                    'name': name,
                    'product_ids': user_product_ids,
                    'product_names': {pid: db_products_map[pid] for pid in user_product_ids}
                }

        # KC-03: a manager gets the weekly manager report only, even where a grant of theirs is still stored.
        from services.user_identity import drop_read_only_role_emails
        kept = set(drop_read_only_role_emails(list(dev_map)))
        dev_map = {email: data for email, data in dev_map.items() if email in kept}

        if not dev_map:
            logger.warning("No users with developer+ access who take report e-mails. Skipping developer reports.")
            _report(skipped=1)
            return False

        logger.info(f"Starting sequential generation of {len(dev_map)} developer reports...")

        success_count = 0
        from datetime import date, timedelta
        import gc
        from collections import Counter
        max_rows = DEV_REPORT_MAX_ROWS
        dashboard_url = get_dashboard_url(settings, fallback=None)

        for email, data in dev_map.items():
            all_findings = red_zone = pdf_data = None
            try:
                # 1. Fetch detailed findings for this dev
                red_zone = []
                all_findings = []
                today = datetime.now(timezone.utc).date()
                severity_order = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3}

                for pid in data['product_ids']:
                    pname = data['product_names'][pid]
                    findings = dojo_service.get_findings_for_product(pid, active_only=True)
                    
                    for f in findings:
                        f['product_name'] = pname
                        # Age
                        f['age'] = (today - f['date']).days
                        
                        # SLA
                        from utils.helpers import calculate_sla_status
                        sla = calculate_sla_status(
                            f.get('date'), f.get('severity'), f.get('sla_expiration_date'),
                            product_id=pid)
                        sla_date = f.get('sla_expiration_date')
                        f['sla_class'] = "ok"
                        f['sla_label'] = sla['label']
                        
                        if sla_date and sla.get('state') not in ('disabled', 'unknown', 'missing_deadline'):
                            if sla_date < today:
                                f['sla_class'] = "breached"
                                f['sla_label'] = "BREACHED"
                            elif sla_date <= (today + timedelta(days=7)):
                                f['sla_class'] = "warning"
                                f['sla_label'] = f"Breaching in {(sla_date - today).days}d"
                                # The PDF says it in the reader's language (developer_weekly.html).
                                f['sla_days_left'] = (sla_date - today).days
                        
                        if f['sla_class'] in ["breached", "warning"]:
                            red_zone.append(f)
                        all_findings.append(f)

                # Sort
                red_zone.sort(key=lambda x: (severity_order.get(x['severity'], 99), -x['age']))
                all_findings.sort(key=lambda x: (severity_order.get(x['severity'], 99), -x['age']))

                # 2. Generate PDF and e-mail in the developer's own language (I18N-07): the loop runs in a
                # scheduler job, whose language is nobody's.
                (locale,) = group_emails_by_locale([email]) or [default_locale()]
                with force_locale(locale):
                    # The most urgent rows only, with the real totals
                    pdf_data = self.generate_developer_report(
                        data['name'], all_findings[:max_rows], red_zone[:max_rows],
                        findings_total=len(all_findings), red_zone_total=len(red_zone),
                        severity_counts=dict(Counter(f['severity'] for f in all_findings)),
                        dashboard_url=dashboard_url)
                    if not pdf_data:
                        _report(failed=1)
                        continue

                    # 3. Send Email
                    filename = f"SecOps_Developer_Report_{report_date}.pdf"
                    # Render with the real app's Jinja loader (current_app is still
                    # the ambient app here) — temp_app is a bare Flask(__name__)
                    # rooted at services/, so rendering inside its context raises
                    # TemplateNotFound even though the file exists in templates/.
                    email_html = render_template(
                        'email/report_notification.html',
                        dashboard_url=get_dashboard_url(fallback=''),
                        manage_url=notification_settings_url(settings),
                        intro_text=gettext('Hello %(name)s,', name=data['name']),
                        report_name=gettext('Weekly Security Action Items'),
                        body_text=ngettext(
                            "Your personalized weekly security report is ready. You currently have %(num)d critical "
                            "item in the 'Red Zone' requiring immediate attention. Please review the attached PDF for "
                            "full details.",
                            "Your personalized weekly security report is ready. You currently have %(num)d critical "
                            "items in the 'Red Zone' requiring immediate attention. Please review the attached PDF for "
                            "full details.", len(red_zone))
                    )
                    from services.email_service import subject_line
                    subject = subject_line(f"[{_site_name()}] "
                                           + gettext('Weekly Security Action Items — %(name)s', name=data['name']))
                logo = mail_logo.prepare()
                with temp_app.app_context():
                    msg = Message(
                        subject=subject,
                        sender=sender,
                        recipients=[email]
                    )
                    msg.html = email_html
                    msg.attach(filename, "application/pdf", pdf_data)
                    mail_logo.add_logo(msg, logo)
                    
                    if is_production:
                        send_with_timeout(temp_mail, msg, timeout=30)
                        logger.info(f"Sent developer report to {email}")
                    else:
                        logger.info(f"[{app_mode.upper()}] Suppressed developer report email to {email} (PDF would have been attached)")
                
                success_count += 1
                _report(succeeded=1)

            except Exception as e:
                logger.error(f"Failed to process developer report for {email}: {e}")
                _report(failed=1)
            finally:
                # Cleanup session to prevent memory growth across many developers
                dojo_service.session.expire_all()
                # Drop this developer's rows and PDF before the next one is built:
                # the loop runs in a web worker, and each report's garbage would
                # otherwise add up across 30+ reports.
                all_findings = red_zone = pdf_data = None
                gc.collect()

        logger.info(f"Developer report cycle complete. Successfully sent {success_count} reports.")
        return True

    def send_weekly_report(self, return_details=False, is_scheduled=False, outcome=None):
        """Generates and emails the weekly PDF report to all configured recipients.

        `outcome` (the scheduled job's `JobOutcome`, OPS-02) gets one count per
        recipient language: succeeded for a send, failed for a send, or a whole
        report, that could not go out. No recipients is skipped: nothing to send.
        """
        from flask import current_app, Flask
        from flask_mail import Message, Mail

        def _report(**counts):
            if outcome is not None:
                outcome.report(**counts)

        def _log_scheduled_result(action, detail):
            if is_scheduled:
                from utils.audit import log_action, system_actor
                log_action(
                    action, detail=detail,
                    actor=system_actor('Weekly report', email='system@scheduler'),
                )

        settings = current_app.config.get('SETTINGS_SERVICE')
        
        # Get recipients
        recipients = manager_report_recipients(settings.get('MANAGER_REPORT_RECIPIENTS', ''))
        
        if not recipients:
            err_msg = "No manager report recipients configured. Please add email addresses in Mail Settings."
            logger.warning(err_msg)
            _log_scheduled_result('weekly_report_failed', err_msg)
            _report(skipped=1)
            if return_details:
                return False, err_msg, 0
            return False

        # Get SMTP settings
        server = settings.get('MAIL_SERVER')
        port = settings.get('MAIL_PORT', 587)
        use_tls = settings.get('MAIL_USE_TLS', 'true')
        user = settings.get('MAIL_USERNAME')
        password, password_unreadable = read_secret(settings, 'MAIL_PASSWORD')
        
        if not server or not user:
            err_msg = "SMTP server or username is not configured. Please configure Mail Settings."
            logger.warning(err_msg)
            _log_scheduled_result('weekly_report_failed', err_msg)
            _report(failed=1)
            if return_details:
                return False, err_msg, 0
            return False
        if password_unreadable:
            # SEC-24: Flask-Mail skips the login when it has no password, so the report would go out without
            # authentication. A stored password that cannot be read is not "no password": nothing is sent. The answer
            # is the fixed English line, like this function's other answers (the manual send writes it to its audit
            # row, which stays English); it names the setting and nothing of a value.
            from services.email_service import MAIL_PASSWORD_UNREADABLE
            logger.error(MAIL_PASSWORD_UNREADABLE)
            _log_scheduled_result('weekly_report_failed', MAIL_PASSWORD_UNREADABLE)
            _report(failed=1)
            if return_details:
                return False, MAIL_PASSWORD_UNREADABLE, 0
            return False

        # The numbers once; a PDF per recipient language (I18N-07), only for the languages present. Each language
        # group is rendered and sent on its own below, so one group's failure never keeps another from its report.
        groups = group_emails_by_locale(recipients)
        context = self.manager_report_context()

        # Create temporary Flask app for Mail
        temp_app = Flask(__name__)
        temp_app.config.update(
            MAIL_SERVER=server,
            MAIL_PORT=ascii_int(str(port or ''), minimum=1, maximum=65535) or 587,
            MAIL_USE_TLS=parse_bool(use_tls, True, key='MAIL_USE_TLS'),
            MAIL_USERNAME=user,
            MAIL_PASSWORD=password
        )
        from services.email_service import send_with_timeout  # Flask-Mail has no timeout of its own
        temp_mail = Mail(temp_app)

        sender = user
        report_date = datetime.now(timezone.utc).strftime('%Y-%m-%d')
        app_mode = current_mode(settings)
        is_production = app_mode == 'production'
        filename = f"SecOps_Weekly_Report_{report_date}.pdf"

        sent, failed = [], []   # language codes only
        references, pdf_failed = [], []
        for locale, group in groups.items():
            try:
                with force_locale(locale):
                    pdf = self.render_manager_pdf(context)
                if not pdf:
                    logger.error(f"Failed to generate weekly PDF report ({locale})")
                    pdf_failed.append(locale)
                    failed.append(locale)
                    _report(failed=1)
                    continue
                with force_locale(locale):
                    # Render with the real app's Jinja loader (current_app is still the
                    # ambient app here) — temp_app is a bare Flask(__name__) rooted at
                    # services/, so rendering inside its context raises TemplateNotFound
                    # even though the file exists in templates/.
                    email_html = render_template(
                        'email/report_notification.html',
                        dashboard_url=get_dashboard_url(fallback=''),
                        intro_text=gettext('Hello,'),
                        report_name=gettext('Weekly Manager Security Report'),
                        body_text=gettext('The weekly security aggregation report for %(date)s is now available. '
                                          'Please find the executive summary attached.', date=report_date),
                        dast_line=dast_email_line(context.get('class_breakdown'))
                    )
                    from services.email_service import subject_line
                    subject = subject_line(f"[{_site_name()}] " + gettext('Weekly Manager Report'))
                logo = mail_logo.prepare()
                with temp_app.app_context():
                    msg = Message(
                        subject=subject,
                        sender=sender,
                        recipients=group
                    )
                    msg.html = email_html
                    msg.attach(filename, "application/pdf", pdf)
                    mail_logo.add_logo(msg, logo)

                    if is_production:
                        send_with_timeout(temp_mail, msg, timeout=30)
                        logger.info(f"Weekly manager report ({locale}) sent to {len(group)} recipient(s): {', '.join(group)}")
                    else:
                        logger.info(f"[{app_mode.upper()}] Suppressed weekly manager report ({locale}) to {group} (PDF would have been attached)")
            except Exception as e:
                # SEC-10: the exception (an SMTP answer) stays in the log under a reference the message carries.
                references.append(log_internal_error('WEEKLY_REPORT_SEND', e))
                failed.append(locale)
                _report(failed=1)
                continue
            finally:
                pdf = None  # one language's PDF is gone before the next one is built
            sent.append(locale)
            _report(succeeded=1)

        if failed:
            # Every language group was attempted. A partial send is still a failure (the rule of the notification
            # e-mails): a retry may send the languages that already went out once more.
            parts = []
            if references:
                parts.append(f"Failed to send weekly manager report (reference {', reference '.join(references)}).")
            if pdf_failed:
                parts.append(f"Failed to generate weekly PDF report ({', '.join(pdf_failed)}).")
            err_msg = (' '.join(parts) + f" Languages sent: {', '.join(sent) or 'none'}."
                       f" Languages failed: {', '.join(failed)}.")
            if sent:
                logger.warning(f"Weekly manager report: sent in {', '.join(sent)}, failed in {', '.join(failed)}")
            _log_scheduled_result('weekly_report_failed', err_msg)
            if return_details:
                return False, err_msg, 0
            return False

        if is_production:
            msg_text = f"Weekly report sent to {len(recipients)} recipient(s) (languages: {', '.join(sent)})."
        else:
            msg_text = (f"Weekly report generated for {len(recipients)} recipient(s) "
                        f"(email sending suppressed in {app_mode.upper()} mode; languages: {', '.join(sent)}).")

        _log_scheduled_result('weekly_report_sent', msg_text)

        if return_details:
            return True, msg_text, len(recipients)
        return True
