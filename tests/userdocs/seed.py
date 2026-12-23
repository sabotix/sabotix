"""DOCS-INFRA-04: the fictional portfolio every user guide screenshot is taken from.

`seed(app)` writes it into an empty database that `create_app()` has just migrated. Nothing here reads a real
database, `dumps/`, `.env` or a cluster: every name, address, CVE number and version below is made up. CVE numbers
are `CVE-2026-9xxxx` (a range no real advisory uses), e-mail addresses are `@example.com`, repository addresses are
`https://git.example.com/...`, and the people carry the names of historical figures.

Two guards make it safe to call by mistake:

- it refuses a database that is not the disposable test database (`pg_support`'s checks, plus a schema that starts
  with `dbtest_`), so it can never write into an application database;
- it refuses a database that already holds a Product, so a second call without a reset can never mix two portfolios.
  "Idempotent" here means: reset the schema, seed again, and the numbers are the same (they come from fixed lists, not
  from a random generator).

Dates are relative to the day the seed runs (a finding found "12 days ago" stays 12 days old), so a screenshot that
shows an age or an SLA clock changes from one capture day to the next; that is what `shoot.py --check` tolerates.

`capture_environment()` is the third guard (F8 of the review of the guide infrastructure): the capture builds and serves
the app with an explicit allow-list of environment variables and nothing else, so a settings page can show only the
seed's values, never the machine's (a settings page falls back to the environment for every setting the seed does not
write, and the PNG it produces ships in the in-app guide, the offline zip and the public site, where no text check
can read it).

`install_sign_in(app)` is the capture harness's way in: the five users cannot sign in through `/auth/dev_login` (it
signs in one fixed "Dev User"), so the harness wraps that view *on its own app object* to accept `?as=<role>`. The
product code is untouched and a deployed application never has the wrapper.
"""
import contextlib
import hashlib
import os
from datetime import date, datetime, timedelta, timezone

from sqlalchemy import text

from tests import pg_support

#: The five people a shot can be taken as (the `role` of a shot in userdocs/shots.yml). A sixth value, `anon`
#: (shoot.ANON), is nobody: a signed-out visitor, for the sign-in page. It is not a person and has no row here.
ROLES = ('admin', 'sec_admin', 'po', 'user_maintainer', 'user_viewer')

#: A signed-out visitor has no language of their own (it is the admin's DEFAULT_LOCALE). The capture asks for one with
#: this request header, and install_sign_in honours it for a signed-out request on the capture's own app only.
LOCALE_HEADER = 'X-Docs-Shots-Locale'

#: (role key) -> (id, name, e-mail, application role). Keycloak ids are made up.
USERS = {
    'admin': ('kc-0001-ada', 'Ada Lovelace', 'ada.lovelace@example.com', 'admin'),
    'sec_admin': ('kc-0002-alan', 'Alan Turing', 'alan.turing@example.com', 'sec_admin'),
    'po': ('kc-0003-grace', 'Grace Hopper', 'grace.hopper@example.com', 'po'),
    'user_maintainer': ('kc-0004-margaret', 'Margaret Hamilton', 'margaret.hamilton@example.com', 'user'),
    'user_viewer': ('kc-0005-katherine', 'Katherine Johnson', 'katherine.johnson@example.com', 'user'),
}

SEVERITY_DAYS = {'Critical': 7, 'High': 30, 'Medium': 90, 'Low': 180, 'Info': 0}

#: Settings the seed writes so a page never shows a real host or a default that depends on the machine.
SETTINGS = {
    'DEFAULT_LOCALE': 'en',
    'DASHBOARD_URL': 'https://secops.example.com',
    'KEYCLOAK_URL': 'https://sso.example.com',
    'KEYCLOAK_REALM': 'secops',
    'KEYCLOAK_CLIENT_ID': 'secops-dashboard',
    'HINTS_ENABLED': 'false',
    'MAIL_SERVER': 'smtp.example.com',
    'MAIL_PORT': '587',
    'MAIL_USERNAME': 'secops@example.com',
    'MAIL_USE_TLS': 'true',
    'MAIL_DEFAULT_SENDER': 'secops@example.com',
    'MANAGER_REPORT_RECIPIENTS': 'security-leads@example.com',
    # DOCS-SHOT wire 2: the switches whose "off" state hides the page a shot is about. Scans are on and configured (no
    # "Scans need configuration" band on the run form and the scan page; the digest is a hash of a made-up text, no
    # image has it), Dependency updates tracking is on (its list is `seed_dependency_updates`), and the rules that
    # open issues are switched on (no red band above the rule list).
    'MANUAL_SCAN_ENABLED': 'true',
    # 0.8.27 re-shoot: container image scans are on, so the Run scan form offers Trivy Image and its Registry login.
    'MANUAL_SCAN_IMAGE_SCAN_ENABLED': 'true',
    'MANUAL_SCAN_SCANNERS': 'Trivy,Semgrep,Trivy Image',
    'MANUAL_SCAN_CALLBACK_BASE_URL': 'https://secops.example.com',
    'MANUAL_SCAN_AGENT_IMAGE_DIGEST': 'sha256:' + hashlib.sha256(b'docs shots: a runner image that does not exist')
    .hexdigest(),
    'RENOVATE_REFRESH_ENABLED': 'true',
    'ISSUE_RULES_ENABLED': 'true',
    # NOFIX-REV-01 re-shoot: the awaiting-fix acceptances switch is on, as it is where acceptances exist (the monitoring
    # page shows a Feature disabled badge, a red band and a disabled Run sweep now button when it is off).
    'NO_FIX_AUTO_RA_ENABLED': 'true',
    # INTEL-ON-01: the threat intelligence question is answered, so no shot of the Projects page, the setup checklist or
    # Vuln intelligence carries its card; the two download switches stay as they are.
    'THREAT_INTEL_DOWNLOADS_DECISION': 'off',
}

#: The environment variables the capture keeps from the machine: what Python and the browser need to start, the
#: disposable database and the pytest worker (`pg_support` reads them). None of them is a setting of the dashboard, and
#: `tests/test_review_userdocs_capture.py` checks that none is named in `inventory.json`. Everything else is removed
#: while the capture runs (`capture_environment`): the dashboard reads a setting from the database first and from the
#: environment of the process second, so an inherited variable would reach a page the capture photographs.
CAPTURE_ENV_KEEP = frozenset({
    'PATH', 'HOME', 'USER', 'LOGNAME', 'LANG', 'LANGUAGE', 'LC_ALL', 'LC_CTYPE', 'TMPDIR', 'TMP', 'TEMP', 'TZ',
    'VIRTUAL_ENV', 'PYTHONPATH', 'PYTHONHOME', 'PYTHONIOENCODING', 'PYTHONUTF8', 'PYTHONDONTWRITEBYTECODE',
    'LD_LIBRARY_PATH', 'FONTCONFIG_PATH', 'FONTCONFIG_FILE', 'XDG_CACHE_HOME', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME',
    'XDG_RUNTIME_DIR', 'DISPLAY', 'WAYLAND_DISPLAY', 'PLAYWRIGHT_BROWSERS_PATH',
    'DATABASE_URL', 'NATIVE_DATABASE_URL', 'TEST_DATABASE_URL', 'LIFECYCLE_TEST_PG_URL', 'TEST_DATABASE_ALLOW_HOST',
    'PYTEST_CURRENT_TEST', 'PYTEST_XDIST_WORKER', 'PYTEST_XDIST_WORKER_COUNT', 'PYTEST_XDIST_TESTRUNUID',
})

#: The values the capture sets itself, the same on every machine: no dotenv, no scheduler, development mode (the
#: sign-in wrapper needs it), the English locale, an in-process cache and no Valkey/Redis, a fixed session key.
CAPTURE_ENV_PINS = {
    'SECOPS_SKIP_DOTENV': '1', 'DISABLE_SCHEDULER': '1', 'TESTING': '1', 'APP_MODE': 'development',
    'DEFAULT_LOCALE': 'en', 'FLASK_SECRET_KEY': 'docs-shots-secret', 'CACHE_TYPE': 'SimpleCache',
    'VALKEY_URL': '', 'CACHE_REDIS_URL': '', 'REDIS_URL': '',
}


@contextlib.contextmanager
def capture_environment():
    """Run the block with `os.environ` reduced to `CAPTURE_ENV_KEEP` plus `CAPTURE_ENV_PINS`; the machine's
    environment comes back when the block ends. Wrap the whole capture in it (building the app, seeding, serving and
    taking the shots): the settings pages read the environment when they are rendered, not only when the app is built."""
    saved = dict(os.environ)
    clean = {key: value for key, value in saved.items() if key in CAPTURE_ENV_KEEP}
    clean.update(CAPTURE_ENV_PINS)
    os.environ.clear()
    os.environ.update(clean)
    try:
        yield
    finally:
        os.environ.clear()
        os.environ.update(saved)


#: (name, version, ecosystem). Real open source package names, made-up versions.
PACKAGES = [
    ('lodash', '4.17.11', 'npm'), ('express', '4.16.0', 'npm'), ('minimist', '1.2.0', 'npm'),
    ('axios', '0.18.0', 'npm'), ('jackson-databind', '2.9.8', 'maven'), ('log4j-core', '2.14.0', 'maven'),
    ('spring-web', '5.2.0', 'maven'), ('django', '3.2.1', 'pypi'), ('requests', '2.19.0', 'pypi'),
    ('pyyaml', '5.3', 'pypi'), ('urllib3', '1.24.1', 'pypi'), ('openssl', '1.1.1k', 'os'),
    ('zlib', '1.2.8', 'os'), ('curl', '7.64.0', 'os'),
]

#: Packages every Trivy stream lists besides the vulnerable ones its findings name (the component inventory).
CLEAN_PACKAGES = [
    ('react', '18.3.1', 'npm'), ('uuid', '9.0.1', 'npm'), ('flask', '3.0.3', 'pypi'),
    ('gunicorn', '22.0.0', 'pypi'), ('guava', '33.2.1-jre', 'maven'),
]

SAST_RULES = [
    ('python.flask.security.injection.tainted-sql-string', '89', 'High', 'src/orders/repository.py'),
    ('python.django.security.audit.xss.template-var-unescaped', '79', 'Medium', 'src/web/templates/cart.html'),
    ('javascript.express.security.audit.express-open-redirect', '601', 'Medium', 'server/routes/login.js'),
    ('javascript.lang.security.audit.detect-child-process', '78', 'High', 'server/jobs/export.js'),
    ('java.spring.security.injection.tainted-url-host', '918', 'High', 'src/main/java/pay/Client.java'),
    ('generic.secrets.security.detected-generic-secret', '798', 'Critical', 'config/settings.yaml'),
    ('python.lang.security.audit.insecure-hash-algorithm-md5', '327', 'Low', 'src/auth/tokens.py'),
    ('java.lang.security.audit.crypto.use-of-default-aes', '326', 'Medium', 'src/main/java/pay/Crypto.java'),
]

#: Severity of the 80 findings, in the order they are created: 8 Critical, 22 High, 30 Medium, 16 Low, 4 Info.
SEVERITY_PLAN = (['Critical'] * 8 + ['High'] * 22 + ['Medium'] * 30 + ['Low'] * 16 + ['Info'] * 4)

#: Ids are fixed so a shot can say `/finding/1`: products 1 Atlas, 2 Orion; projects 1 atlas-web, 2 atlas-api,
#: 3 orion-mobile, 4 orion-batch; environments 1..6 and streams 1..10 in the order of STREAMS below; findings 1..80 in
#: creation order (finding 1 is the Critical lodash finding of atlas-web, listed in KEV, with an issue link).
#: Streams (a scanner on an Environment): (project, environment, scanner, how many findings). 80 in all.
STREAMS = [
    ('atlas-web', 'main', 'Trivy Scan', 12), ('atlas-web', 'main', 'Semgrep JSON Report', 8),
    ('atlas-web', 'release', 'Trivy Scan', 8),
    ('atlas-api', 'main', 'Trivy Scan', 12), ('atlas-api', 'main', 'Semgrep JSON Report', 8),
    ('atlas-api', 'release', 'Trivy Scan', 8),
    ('orion-mobile', 'main', 'Trivy Scan', 8), ('orion-mobile', 'main', 'Semgrep JSON Report', 6),
    ('orion-batch', 'main', 'Trivy Scan', 6), ('orion-batch', 'main', 'Semgrep JSON Report', 4),
]


def _fictional_cve(serial):
    """A distinct made-up id for the serial-th finding (0-based): CVE-2026-90001 for the first, then a spread of
    ids in 90100..99899 (173 is coprime to 9800, so no two of the fewer than 9800 findings share one)."""
    return f'CVE-2026-{90001 if serial == 0 else 90100 + (serial * 173) % 9800}'


class SeedError(RuntimeError):
    """The seed refused to run (not the disposable database, or already seeded)."""


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _sha(text_value):
    return hashlib.sha256(text_value.encode('utf-8')).hexdigest()


def _guard(db):
    """Refuse anything but the disposable test database in a `dbtest_` schema, and a database already seeded."""
    # The app's URL carries the schema pin (`options=-csearch_path...`), which `_assert_disposable` refuses on a
    # test URL; host, database and role are what it checks, and the schema is checked below.
    url = db.engine.url.set(query={}).render_as_string(hide_password=False)
    pg_support._assert_disposable(url)
    schema = db.session.execute(text('select current_schema()')).scalar()
    if not str(schema).startswith('dbtest_'):
        raise SeedError(f'The seed writes only into a dbtest_ schema of the test database, not {schema!r}.')
    from models.native import NativeProduct
    if db.session.query(NativeProduct).count():
        raise SeedError('The database already holds a Product: reset the schema (pg_support.reset_schema()) '
                        'and create the app again before seeding.')


def seed(app):
    """Write the fictional portfolio; returns the counts a test can pin (`summary(app)` reads them again)."""
    from models import db
    with app.app_context():
        _guard(db)
        context = _Seed(db)
        context.run()
        seed_dependency_updates(app)
        return summary(app)


#: Open Renovate merge requests of the fictional GitLab: (project, number, package, version, age in days, labels).
#: The Dependency updates page reads them from the application's cache (`routes/renovate.py`, RENOVATE_CACHE_KEY), the
#: way the refresh job leaves them; there is no table. The cache lives as long as the process, which is the capture.
DEPENDENCY_UPDATES = (
    ('atlas-web', 31, 'lodash', '4.17.21', 41, ['dependencies', 'security']),
    ('atlas-web', 35, 'express', '4.19.2', 23, ['dependencies']),
    ('atlas-web', 38, 'axios', '1.7.4', 9, ['dependencies']),
    ('atlas-web', 40, 'minimist', '1.2.8', 3, ['dependencies', 'security']),
    ('atlas-api', 17, 'django', '4.2.15', 36, ['dependencies', 'security']),
    ('atlas-api', 21, 'requests', '2.32.3', 16, ['dependencies']),
    ('atlas-api', 24, 'urllib3', '2.2.2', 5, ['dependencies']),
    ('orion-mobile', 9, 'axios', '1.7.4', 27, ['dependencies']),
    ('orion-mobile', 12, 'pyyaml', '6.0.2', 12, ['dependencies']),
    ('orion-batch', 6, 'jackson-databind', '2.17.2', 52, ['dependencies', 'security']),
    ('orion-batch', 8, 'spring-web', '6.1.12', 1, ['dependencies']),
)
DEPENDENCY_UPDATES_KEY = 'renovate_mrs_global'      # routes.renovate.RENOVATE_CACHE_KEY, pinned by test_seed.py


def dependency_updates_entries(now=None):
    """The cache entries `DEPENDENCY_UPDATES` stand for, in the shape `GitLabScmProvider.list_dependency_updates`
    leaves them, oldest first."""
    now = now or datetime.now(timezone.utc)
    rows = []
    for project, number, package, version, age, labels in DEPENDENCY_UPDATES:
        path = f'{project.split("-")[0]}/{project}'
        rows.append({
            'id': number, 'title': f'Update dependency {package} to v{version}', 'project_path': path,
            'project_name': project, 'web_url': f'https://git.example.com/{path}/-/merge_requests/{number}',
            'created_at': (now - timedelta(days=age, hours=3)).isoformat(), 'author': 'Renovate Bot',
            'labels': list(labels), 'provider': 'gitlab', 'connection_name': 'Fictional GitLab (git.example.com)',
            'host': 'git.example.com', 'bot': 'renovate', 'age_days': age,
        })
    rows.sort(key=lambda row: row['age_days'], reverse=True)
    return rows


def seed_dependency_updates(app):
    """Put the open merge requests where the Dependency updates page reads them. Nothing is done without a cache."""
    cache = app.config.get('CACHE')
    if cache is None:
        return 0
    rows = dependency_updates_entries()
    cache.set(DEPENDENCY_UPDATES_KEY, {'mrs': rows, 'projects': sorted({row['project_path'] for row in rows}),
                                       'last_update': datetime.now(timezone.utc).isoformat()}, timeout=86400)
    return len(rows)


def dependency_updates_cached(app):
    """The merge requests the cache holds now (empty when there is no cache or it holds none)."""
    cache = app.config.get('CACHE')
    entry = cache.get(DEPENDENCY_UPDATES_KEY) if cache is not None else None
    return list((entry or {}).get('mrs') or [])


def summary(app):
    """What the database holds now, by table: the numbers REPORT.md and test_seed.py quote."""
    from models import db
    from models.dashboard import AIReview, ApiToken, IssueLink, ScheduledJobRun, User
    from models.manual_scan import ManualScanJob, ScanDefinition
    from models.native import (NativeAdvisoryIntel, NativeDastRoute, NativeEnvironment, NativeFinding,
                               NativeFalsePositive, NativeIssueRule, NativeIssueTrackerBinding, NativeNoFixAutoRA,
                               NativeProduct,
                               NativeProject, NativeReviewCase, NativeRiskAcceptance, NativeScanReport, NativeTeam,
                               NativeTest, NativeVulnIntel)
    with app.app_context():
        count = lambda model: db.session.query(model).count()  # noqa: E731
        by_severity = dict(db.session.query(NativeFinding.severity, db.func.count()).group_by(
            NativeFinding.severity).all())
        return {
            'products': count(NativeProduct), 'projects': count(NativeProject),
            'environments': count(NativeEnvironment), 'streams': count(NativeTest),
            'findings': count(NativeFinding), 'by_severity': by_severity,
            'active_findings': db.session.query(NativeFinding).filter(
                NativeFinding.active.is_(True), NativeFinding.mitigated.is_(None),
                NativeFinding.false_p.is_(False), NativeFinding.duplicate.is_(False),
                NativeFinding.out_of_scope.is_(False), NativeFinding.risk_accepted.is_(False)).count(),
            'false_positive_findings': db.session.query(NativeFinding).filter(NativeFinding.false_p.is_(True)).count(),
            'vuln_intel': count(NativeVulnIntel), 'kev': db.session.query(NativeVulnIntel).filter(
                NativeVulnIntel.kev_listed.is_(True)).count(),
            'risk_acceptances': count(NativeRiskAcceptance), 'false_positives': count(NativeFalsePositive),
            'teams': count(NativeTeam), 'users': count(User), 'manual_scan_jobs': count(ManualScanJob),
            'scan_reports': count(NativeScanReport), 'issue_links': count(IssueLink), 'api_tokens': count(ApiToken),
            # DOCS-SHOT wire 2: what keeps the pages of the retaken shots from being empty states.
            'issue_bindings': count(NativeIssueTrackerBinding), 'issue_rules': count(NativeIssueRule),
            'review_cases': count(NativeReviewCase), 'dast_routes': count(NativeDastRoute),
            'ai_reviews': count(AIReview), 'advisory_intel': count(NativeAdvisoryIntel),
            'scheduled_job_runs': count(ScheduledJobRun),
            # NOFIX-REV-01 re-shoot: one tracking row per state of the Awaiting-fix acceptances page.
            'no_fix_rows': count(NativeNoFixAutoRA),
            # 0.8.26 re-shoot: the Scan definitions list (two of atlas-web, one product template).
            'scan_definitions': count(ScanDefinition),
            'dependency_updates': len(dependency_updates_cached(app)),
        }


class _Seed:
    def __init__(self, db):
        self.db = db
        self.now = _now()
        self.today = self.now.date()
        self.users = {}
        self.contacts = {}
        self.products = {}
        self.projects = {}
        self.environments = {}
        self.tools = {}
        self.streams = []
        self.findings = []

    # -- the whole portfolio ---------------------------------------------------------------------------------

    def run(self):
        self.settings()
        self.people()
        self.portfolio()
        self.streams_and_findings()
        self.states()
        self.intel()
        self.governance()
        self.awaiting_fix()
        self.access()
        self.extras()
        self.inventory_and_definitions()
        self.db.session.commit()
        self.advance_sequences()
        self.recompute()
        self.history()
        self.working_state()

    def advance_sequences(self):
        """The ids above are written by hand (so a shot's url never depends on how many ids a migration used);
        the sequences must move past them or the next insert would collide."""
        for table in ('n_product_type', 'n_product', 'n_environment', 'n_test', 'n_finding',
                      'n_integration_connection'):
            self.db.session.execute(text(
                f"SELECT setval(pg_get_serial_sequence('{table}', 'id'), (SELECT max(id) FROM {table}))"))
        self.db.session.commit()

    def settings(self):
        from models.dashboard import SystemSetting
        for key, value in SETTINGS.items():
            row = self.db.session.get(SystemSetting, key)
            if row is None:
                self.db.session.add(SystemSetting(key=key, value=value))
            else:
                row.value = value

    def people(self):
        from models.dashboard import User
        from models.native import NativeAppUser
        from utils.helpers import get_app_version
        current = get_app_version()
        for key in ROLES:
            uid, name, email, role = USERS[key]
            user = User(uid, name, email)
            user.role = role
            user.locale = None
            user.last_login = self.now - timedelta(hours=2)
            # The what's-new window and the page hints must not cover a screenshot.
            user.whats_new_dismissed_version = current
            user.hints_enabled = False
            self.db.session.add(user)
            self.users[key] = user
        for username, first, last in (('rritchie', 'Dennis', 'Ritchie'), ('bliskov', 'Barbara', 'Liskov'),
                                      ('jvonneumann', 'John', 'von Neumann'), ('ckeller', 'Karen', 'Sparck Jones')):
            contact = NativeAppUser(username=username, first_name=first, last_name=last,
                                    email=f'{username}@example.com')
            self.db.session.add(contact)
            self.contacts[username] = contact
        self.db.session.flush()

    def portfolio(self):
        from models.native import (NativeEnvironment, NativeNotificationConfig, NativeProduct, NativeProject,
                                   NativeScanTool)
        atlas = NativeProduct(id=1, name='Atlas', description='Customer portal and its API (fictional).',
                              criticality='high', data_classification='confidential', has_auth=True,
                              external_audience=True, internet_accessible=True, compliance_scope=['pci'])
        orion = NativeProduct(id=2, name='Orion', description='Field mobile app and nightly batch jobs (fictional).',
                              criticality='medium', data_classification='internal', has_auth=True,
                              external_audience=False, internet_accessible=False, compliance_scope=[])
        self.db.session.add_all([atlas, orion])
        self.db.session.flush()
        self.products = {'Atlas': atlas, 'Orion': orion}
        layout = [
            ('atlas-web', atlas, 'Web front end of the customer portal.', 'rritchie', 'bliskov'),
            ('atlas-api', atlas, 'REST API behind the portal.', 'rritchie', 'bliskov'),
            ('orion-mobile', orion, 'Field mobile app.', 'jvonneumann', 'ckeller'),
            ('orion-batch', orion, 'Nightly batch jobs.', 'jvonneumann', 'ckeller'),
        ]
        for number, (name, portfolio, description, manager, contact) in enumerate(layout, 1):
            project = NativeProject(id=number, name=name, description=description, prod_type_id=portfolio.id,
                                    product_manager_id=self.contacts[manager].id,
                                    technical_contact_id=self.contacts[contact].id)
            self.db.session.add(project)
            self.projects[name] = project
        self.db.session.flush()
        for name, project in self.projects.items():
            self.db.session.add(NativeNotificationConfig(
                product_id=project.id, scan_notifications_enabled=True, stale_alerts_enabled=True,
                threshold_severity='High', stale_threshold_days=30, manager_reports_enabled=True,
                extra_recipients=['security-leads@example.com']))
        environments = {'atlas-web': ('main', 'release'), 'atlas-api': ('main', 'release'),
                        'orion-mobile': ('main',), 'orion-batch': ('main',)}
        number = 0
        for project_name, names in environments.items():
            project = self.projects[project_name]
            for env_name in names:
                number += 1
                environment = NativeEnvironment(
                    id=number, product_id=project.id, name=env_name, type='ci_cd', status='active',
                    source_code_management_uri=f'https://git.example.com/{project_name.split("-")[0]}/{project_name}',
                    start_date=self.today - timedelta(days=120))
                self.db.session.add(environment)
                self.environments[(project_name, env_name)] = environment
        for name, category, parser_key in (('Trivy Scan', 'sca', 'trivy'), ('Semgrep JSON Report', 'sast', 'semgrep')):
            tool = self.db.session.query(NativeScanTool).filter_by(name=name).first()
            if tool is None:
                tool = NativeScanTool(name=name, category=category, parser_key=parser_key, import_enabled=True,
                                      static_tool=category == 'sast')
                self.db.session.add(tool)
            self.tools[name] = tool
        self.db.session.flush()

    # -- streams and findings --------------------------------------------------------------------------------

    def streams_and_findings(self):
        from models.native import NativeFinding, NativeTest, NativeTestImport
        severities = iter(SEVERITY_PLAN)
        serial = 0
        for number, (project_name, env_name, tool_name, how_many) in enumerate(STREAMS):
            environment = self.environments[(project_name, env_name)]
            scan_day = self.today - timedelta(days=1 + (number % 4))
            test = NativeTest(
                id=number + 1, environment_id=environment.id, scan_tool_id=self.tools[tool_name].id,
                title=f'{tool_name} {env_name}', service=project_name, branch_tag='main' if env_name == 'main'
                else 'v2.4.0', commit_hash=_sha(f'{project_name}/{env_name}/{tool_name}')[:40],
                build_id=str(1000 + number), scan_date=scan_day,
                version=None, tags=[])
            self.db.session.add(test)
            self.db.session.flush()
            self.db.session.add(NativeTestImport(
                test_id=test.id, findings_new=how_many, findings_closed=0, findings_reactivated=0, status='ok',
                import_channel='api', initiator_type='api_token', executor_name='ci-runner'))
            self.streams.append(test)
            for index in range(how_many):
                severity = next(severities)
                found = self.today - timedelta(days=2 + (serial * 7) % 60)
                if tool_name == 'Trivy Scan':
                    package, version, ecosystem = PACKAGES[(serial * 5 + index) % len(PACKAGES)]
                    cve = _fictional_cve(serial)
                    title = f'{cve} in {package} {version}'
                    unique_id = f'trivy|{project_name}|{cve}|{package}@{version}'
                    fields = dict(component_name=package, component_version=version, cve=cve,
                                  cwe='1035', cvssv3_score={'Critical': 9.8, 'High': 8.1, 'Medium': 5.9,
                                                                'Low': 3.1, 'Info': 0.0}[severity],
                                  mitigation=f'Upgrade {package} to {self._fixed_version(version)} or later.',
                                  description=f'{package} {version} ({ecosystem}) is affected by {cve}, a '
                                              f'fictional advisory used only in this sample portfolio.',
                                  file_path={'npm': 'package-lock.json', 'maven': 'pom.xml', 'pypi':
                                             'requirements.txt', 'os': 'os-release'}[ecosystem])
                else:
                    rule, cwe, _sev, path = SAST_RULES[(serial + index) % len(SAST_RULES)]
                    title = rule.rsplit('.', 1)[-1].replace('-', ' ').capitalize()
                    line = 10 + (serial * 13 + index * 7) % 400
                    unique_id = f'semgrep|{project_name}|{rule}|{path}:{line}'
                    fields = dict(cwe=cwe, file_path=path, line=line, cve=None,
                                  description=f'Semgrep rule {rule} matched in {path}.',
                                  mitigation='See the rule documentation for the recommended change.')
                finding = NativeFinding(
                    id=serial + 1, test_id=test.id, title=title, severity=severity, active=True, verified=False,
                    date=found, created=datetime.combine(found, datetime.min.time()) + timedelta(hours=9),
                    sla_start_date=found,
                    sla_expiration_date=(found + timedelta(days=SEVERITY_DAYS[severity])
                                         if SEVERITY_DAYS[severity] else None),
                    unique_id_from_tool=unique_id, hash_code=_sha(unique_id), hash_algorithm=1,
                    tags=[], **fields)
                self.db.session.add(finding)
                self.findings.append(finding)
                serial += 1
        self.db.session.flush()

    @staticmethod
    def _fixed_version(version):
        parts = version.split('.')
        try:
            parts[-1] = str(int(''.join(ch for ch in parts[-1] if ch.isdigit()) or 0) + 4)
        except ValueError:
            pass
        return '.'.join(parts)

    def states(self):
        """Close, dismiss and duplicate some findings so every status chip has something to show."""
        findings = self.findings
        # indexes are spread over the list so every project has a few of each state
        mitigated = [3, 9, 14, 21, 27, 33, 40, 47, 53]
        false_positive = [5, 31, 62]
        duplicate = [11, 38, 66]
        accepted = [17, 58]
        pending_acceptance = [24]
        self.state = {'mitigated': mitigated, 'fp': false_positive, 'dup': duplicate, 'ra': accepted,
                      'pending': pending_acceptance}
        for position in mitigated:
            finding = findings[position]
            finding.active = False
            finding.mitigated = self.now - timedelta(days=1 + position % 9)
        for position in false_positive:
            findings[position].active = False
            findings[position].false_p = True
        for position in duplicate:
            findings[position].active = False
            findings[position].duplicate = True
            findings[position].duplicate_detected_at = self.now - timedelta(days=3)
            findings[position].duplicate_algorithm = 'hash'
            # the original is the same-position finding of the previous stream's first finding in the list
            findings[position].duplicate_of_id = findings[position - 1].id
        for position in accepted:
            findings[position].active = False
            findings[position].risk_accepted = True
        self.db.session.flush()

    # -- threat intelligence ---------------------------------------------------------------------------------

    def intel(self):
        from models.native import NativeVulnIntel
        # (finding id, EPSS, listed in KEV): the intel row belongs to that finding's own, unique CVE id.
        picks = [(1, 0.9712, True), (4, 0.4421, False), (7, 0.1180, False), (73, 0.0334, False), (22, 0.0057, False)]
        rows = [(self.findings[finding_id - 1].cve, epss, kev) for finding_id, epss, kev in picks]
        for cve, epss, kev in rows:
            self.db.session.add(NativeVulnIntel(
                cve=cve, epss_score=epss, kev_listed=kev, updated_at=self.now,
                kev_date_added=(self.today - timedelta(days=20)) if kev else None,
                kev_due_date=(self.today + timedelta(days=10)) if kev else None,
                kev_ransomware_use='Unknown' if kev else None))
        self.db.session.flush()

    # -- risk acceptances, false positives, teams -------------------------------------------------------------

    def governance(self):
        from models.native import (NativeFalsePositive, NativeFalsePositiveFinding, NativeRiskAcceptance,
                                   NativeRiskAcceptanceFinding, NativeTeam, NativeTeamMember)
        owner = self.contacts['rritchie']
        approved = NativeRiskAcceptance(
            name='Accept: legacy build tooling (fictional)', owner_id=owner.id,
            security_recommendation='Upgrade when the build image is replaced.',
            proof='Build tooling is not shipped and has no network access.',
            expiration_date=self.today + timedelta(days=90), created_at=self.now - timedelta(days=14),
            origin='manual', status='approved', approved_at=self.now - timedelta(days=13),
            notes='Reviewed by the security team.')
        pending = NativeRiskAcceptance(
            name='Accept: vendor SDK without a fix (fictional)', owner_id=owner.id,
            security_recommendation='Track the vendor roadmap.', proof='Vendor confirmed no fix before next quarter.',
            expiration_date=self.today + timedelta(days=60), created_at=self.now - timedelta(days=2),
            origin='manual', status='pending')
        self.db.session.add_all([approved, pending])
        self.db.session.flush()
        for position in self.state['ra']:
            self.db.session.execute(NativeRiskAcceptanceFinding.__table__.insert().values(
                risk_acceptance_id=approved.id, finding_id=self.findings[position].id))
        for position in self.state['pending']:
            self.db.session.execute(NativeRiskAcceptanceFinding.__table__.insert().values(
                risk_acceptance_id=pending.id, finding_id=self.findings[position].id))
        fp_rows = []
        for number, position in enumerate(self.state['fp']):
            fp = NativeFalsePositive(
                name=f'False positive {number + 1}: test fixture only (fictional)',
                justification='The matched code only exists in unit test fixtures that are never deployed.',
                review_date=self.today + timedelta(days=180), created_at=self.now - timedelta(days=5 + number))
            self.db.session.add(fp)
            fp_rows.append((fp, position))
        self.db.session.flush()
        for fp, position in fp_rows:
            self.db.session.add(NativeFalsePositiveFinding(false_positive_id=fp.id,
                                                           finding_id=self.findings[position].id))
        team = NativeTeam(name='Atlas Platform Team', description='Builds and runs the Atlas portal (fictional).',
                          created_by=self.users['admin'].id)
        self.db.session.add(team)
        self.db.session.flush()
        self.team = team
        self.db.session.add_all([
            NativeTeamMember(team_id=team.id, user_id=self.users['user_maintainer'].id, role='owner'),
            NativeTeamMember(team_id=team.id, user_id=self.users['user_viewer'].id, role='member'),
        ])

    # -- awaiting-fix acceptances (NOFIX-REV-01) ----------------------------------------------------------------

    def awaiting_fix(self):
        """Twelve tracking rows, one per state the monitoring page counts, so every tile of the Awaiting-fix
        acceptances page shows a number and the finding page has an evidence block: three acceptances in force with
        evidence (`last_success_at` set), two in force without (one that says Could not decide, one decided before
        outcomes were recorded), and one row each for pending, fix published, two undecided (no acceptance), failed
        check, no ecosystem match and reopened. Written as rows (the nightly job that makes them needs a registry and
        a scheduler). The advisories are the made-up `GHSA-` ids with a 0 or 1 in them, which GitHub's alphabet never
        has; nothing here names a real package advisory. Findings are picked among the Trivy findings no other part
        of the seed uses (the review queue, the issue links, the relocated-risk advisories)."""
        import json
        from models.native import NativeNoFixAutoRA, NativeRiskAcceptance, NativeRiskAcceptanceFinding
        from services import feed_version_source
        now, day = self.now, timedelta(days=1)
        no_fix_reason = ('a fresh advisory covering this exact package at this exact version names no patched version, '
                         'and the registry has nothing newer that is claimed to fix it')
        no_entry_reason = 'the advisory names no entry for this package in this ecosystem, so it establishes nothing about it'

        def evidence(advisories, ranges, latest):
            return json.dumps({'advisory_ids': advisories, 'advisory_source': 'github_advisory_database',
                               'matched_ranges': ranges, 'registry_name': feed_version_source.REGISTRY_NAME,
                               'registry_latest_version': latest})

        def accept(finding, accepted_days_ago, status='approved'):
            acceptance = NativeRiskAcceptance(
                name=f'Awaiting-fix acceptance ({finding.component_name})',
                proof=f"Checked on {(self.today - accepted_days_ago * day).isoformat()}: an advisory covers "
                      f"'{finding.component_name}' {finding.component_version} and names no patched version, and "
                      f"its registry lists no newer release. Accepted until a fix is published.",
                status=status, origin='no_fix', created_at=now - accepted_days_ago * day,
                approved_at=now - accepted_days_ago * day)
            self.db.session.add(acceptance)
            self.db.session.flush()
            self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=acceptance.id, finding_id=finding.id))
            if status == 'approved':
                finding.risk_accepted = True
                finding.active = False
            return acceptance

        # (finding id, ecosystem, status, days since the acceptance (None: none), outcome, reason, evidence, days since
        #  the last check that established evidence (None: never), failure streak, error, extras)
        plan = [
            (57, 'npm', 'active', 9, 'confirmed_no_fix', no_fix_reason,
             evidence(['GHSA-9f2m-0jq1-8vwx'], ['>= 4.0.0'], '4.17.11'), 1, 0, None, {}),
            (60, 'maven', 'active', 6, 'confirmed_no_fix', no_fix_reason,
             evidence(['GHSA-3x1p-qv07-j8cm', 'GHSA-7wr4-m2h1-9fgc'], ['>= 2.9.0, <= 2.9.8'], '2.9.8'), 2, 0, None, {}),
            (61, 'pypi', 'active', 3, 'confirmed_no_fix', no_fix_reason,
             evidence(['GHSA-5g8c-1xq2-vm0p'], ['>= 1.24.0, <= 1.24.1'], '1.24.1'), 1, 0, None, {}),
            (71, 'npm', 'active', 34, 'unknown', no_entry_reason, None, None, 1, None, {}),
            (72, 'maven', 'active', 21, None, None, None, None, 0, None, {}),
            (75, 'pypi', 'pending', None, None, None, None, None, 0, None, {'next_check_at': None}),
            (74, 'maven', 'fix_available', None, 'confirmed_fix_available',
             'GHSA-8v0c-2fmq-x1jh names 2.9.10.8 as patched and the registry lists it', None, 1, 0, None, {}),
            (76, 'npm', 'needs_review', None, 'newer_release_needs_review',
             'a newer release (1.2.8) exists but no advisory says it fixes this vulnerability', None, None, 3, None,
             {'next_check_at': now + 2 * day}),
            (56, 'npm', 'needs_review', None, 'unknown', no_entry_reason, None, None, 1, None,
             {'next_check_at': now + 1 * day}),
            (58, 'maven', 'check_failed', None, 'check_failed', None, None, None, 2,
             'Registry request timed out after 10 seconds', {'next_check_at': now + 1 * day}),
            (73, 'unknown', 'no_ecosystem_match', None, None, None, None, None, 0,
             'Registry lookup was inconclusive; ecosystem could not be determined', {}),
            (64, 'npm', 'reopened', None, 'confirmed_fix_available',
             'GHSA-2c1w-pf4v-mxq8 names 4.17.12 as patched and the registry lists it', None, 3, 0, None,
             {'reopened_at': now - 3 * day, 'reopened_version': '4.17.12'}),
        ]
        for finding_id, ecosystem, status, accepted_days, outcome, reason, proof, verified_days, streak, error, extra \
                in plan:
            finding = self.findings[finding_id - 1]
            row = NativeNoFixAutoRA(
                finding_id=finding.id, ecosystem=ecosystem, package_name=finding.component_name,
                installed_version=finding.component_version, status=status, outcome=outcome, outcome_reason=reason,
                outcome_evidence=proof, first_checked_at=now - 40 * day, last_checked_at=now - day // 2 - day // 4,
                last_success_at=(now - verified_days * day) if verified_days is not None else None,
                next_check_at=extra.pop('next_check_at', now + day), failure_streak=streak, last_check_error=error,
                **extra)
            if accepted_days is not None:
                row.risk_acceptance_id = accept(finding, accepted_days).id
            if status == 'reopened':
                row.retired_risk_acceptance_id = accept(finding, 20, status='rejected').id
            self.db.session.add(row)
        self.db.session.flush()

    # -- who sees what ----------------------------------------------------------------------------------------

    def access(self):
        from models.native import NativeProductMember, NativeProjectMember, NativeProjectTeam
        po = self.users['po'].id
        maintainer = self.users['user_maintainer'].id
        admin = self.users['admin'].id
        self.db.session.add(NativeProductMember(product_type_id=self.products['Atlas'].id, user_id=po,
                                                access_level='owner', granted_by=admin))
        self.db.session.add(NativeProductMember(product_type_id=self.products['Orion'].id, user_id=po,
                                                access_level='owner', granted_by=admin))
        for name in ('atlas-web', 'atlas-api'):
            self.db.session.add(NativeProjectMember(product_id=self.projects[name].id, user_id=maintainer,
                                                    access_level='maintainer', granted_by=admin))
        self.db.session.add(NativeProjectMember(product_id=self.projects['orion-mobile'].id,
                                                user_id=self.users['user_viewer'].id, access_level='viewer',
                                                granted_by=admin))
        self.db.session.add(NativeProjectTeam(product_id=self.projects['atlas-web'].id,
                                              team_id=self.team.id, access_level='viewer', granted_by=admin))

    # -- component inventory and scan definitions (DOCS-SHOT 0.8.26 re-shoot) ----------------------------------

    def inventory_and_definitions(self):
        """What keeps the Components overview and the Scan definitions list of a project from being empty states: the
        package list of every Trivy stream (the packages its findings name, which are the vulnerable ones, plus a few
        clean packages), and saved scan definitions (two of atlas-web and one template of the Atlas product)."""
        from models.manual_scan import ScanDefinition, ScanDefinitionRevision
        from models.native import NativeFinding, NativeScanComponent, NativeTestImport
        from services.scan_component_service import component_key
        ecosystems = {package: ecosystem for package, _version, ecosystem in PACKAGES}
        for test in self.streams:
            if self.tools['Trivy Scan'].id != test.scan_tool_id:
                continue
            import_id = self.db.session.query(NativeTestImport.id).filter_by(test_id=test.id).scalar()
            listed = {(name, version) for name, version in self.db.session.query(
                NativeFinding.component_name, NativeFinding.component_version).filter_by(test_id=test.id)
                if name and ecosystems.get(name, 'os') != 'os'}
            listed |= {(name, version) for name, version, _eco in CLEAN_PACKAGES}
            for name, version in sorted(listed):
                ecosystem = ecosystems.get(name) or next(eco for n, _v, eco in CLEAN_PACKAGES if n == name)
                self.db.session.add(NativeScanComponent(
                    test_id=test.id, test_import_id=import_id or 0, ecosystem=ecosystem,
                    package=component_key(ecosystem, name), name=name, version=version))
        atlas_web = self.projects['atlas-web']
        owner = self.users['sec_admin']
        main_env = self.environments[('atlas-web', 'main')]
        # (project, product, name, scanner, environment, options, scope, version history)
        rows = (
            (atlas_web.id, None, 'sca-main', 'Trivy', main_env.id,
             {'severity': ['CRITICAL', 'HIGH'], 'ignore_unfixed': True}, ['.'], 2,
             'severity CRITICAL,HIGH; ignore_unfixed on'),
            (atlas_web.id, None, 'sast-services', 'Semgrep', None,
             {'severity_min': 'WARNING', 'exclude': ['**/test/**']}, ['services/api', 'services/web'], 1, None),
            (None, self.products['Atlas'].id, 'weekly-sca', 'Trivy', None, {'severity': ['CRITICAL']}, ['.'], 1, None),
        )
        for project_id, product_id, name, scanner, environment_id, options, scope, version, note in rows:
            created = self.now - timedelta(days=30)
            definition = ScanDefinition(
                project_id=project_id, product_type_id=product_id, environment_id=environment_id, name=name,
                scanner=scanner, options=options, extra_args=[], scope_paths=scope, enabled=True, version=version,
                created_by_email=owner.email, updated_by_email=owner.email, created_at=created,
                updated_at=self.now - timedelta(days=5) if version > 1 else None)
            self.db.session.add(definition)
            self.db.session.flush()
            for number in range(1, version + 1):
                self.db.session.add(ScanDefinitionRevision(
                    definition_id=definition.id, version=number, action='created' if number == 1 else 'updated',
                    name=name, environment_id=environment_id, enabled=True, options=options, extra_args=[],
                    scope_paths=scope, actor_email=owner.email, actor_type='human',
                    at=created if number == 1 else self.now - timedelta(days=5),
                    change_summary=note if number > 1 else None))

    # -- one of everything else -------------------------------------------------------------------------------

    def _image_registry(self):
        """One login for a private container image registry (an `oci` package registry profile, MS-07C-SEL), open to
        every Project: the Run scan form's "Registry login" under the image offers it, preselected. Only the name of the
        setting that would hold the credential is stored; no credential is."""
        from models.native import NativePackageRegistry
        self.db.session.add(NativePackageRegistry(
            name='Atlas image registry', ecosystem='oci', protocol='oci_registry',
            base_url='https://registry.example.com', auth_type='basic', username='secops-reader',
            secret_setting_key='PACKAGE_REGISTRY_SECRET_ATLAS_IMAGE_REGISTRY', verify_tls=True, enabled=True,
            bound_only=False))

    def _scan_page_state(self, job, task, started):
        """What the live scan page (SCAN-DETAIL-01) draws for the one finished scan: the stage timeline the pod left, the
        runner log kept in the archive (one row per container) and the report the scanner delivered, so the rail shows
        Checkout, Trivy and Upload & import with their times, a Delivered line, and the log has lines to follow."""
        from models.manual_scan import ManualScanLogArchive, ManualScanReport
        from models.native import NativeTestImport

        def at(minutes, seconds=0):
            return (started + timedelta(minutes=minutes, seconds=seconds)).strftime('%Y-%m-%dT%H:%M:%SZ')

        from services import k8s_scan_job_service as k8s
        job.k8s_job_name = k8s.job_name(job.id, 1)       # a finished scan's log is read from the archive by this name
        job.k8s_namespace = 'secops-scans'
        job.stage_timeline = {
            'checkout': {'started_at': at(1), 'finished_at': at(1, 6), 'exit_code': 0},
            'scanner-trivy': {'started_at': at(1, 6), 'finished_at': at(7, 40), 'exit_code': 0},
            'uploader': {'started_at': at(7, 40), 'finished_at': at(8), 'exit_code': 0},
        }
        short = job.commit_sha[:12]
        logs = {
            'checkout': [
                (at(1, 1), 'cloning https://git.example.com/atlas/atlas-web (ref main)'),
                (at(1, 4), f'checked out main at {short}'),
                (at(1, 5), 'scope: whole repository; 3 dependency manifests found'),
            ],
            'scanner-trivy': [
                (at(1, 8), 'Trivy 0.0.0-sample: reading the vulnerability database'),
                (at(1, 31), 'scanning package-lock.json, requirements.txt, pom.xml'),
                (at(5, 12), 'analysed 412 packages in 3 manifests'),
                (at(7, 38), 'wrote trivy-report.json (48 KB)'),
            ],
            'uploader': [
                (at(7, 42), 'uploading trivy_report (trivy-report.json)'),
                (at(7, 55), 'the dashboard accepted the report'),
            ],
        }
        for container, lines in logs.items():
            text = ''.join(f'{stamp} {line}\n' for stamp, line in lines)
            self.db.session.add(ManualScanLogArchive(
                job_id=job.id, attempt=1, pod_name='scan-1-sample', pod_uid='00000000-0000-4000-8000-000000000001',
                container_name=container, text=text, checksum_sha256=_sha(text), truncated=False, source='capture',
                expires_at=None))
        imported = (self.db.session.query(NativeTestImport).filter_by(test_id=1).order_by(NativeTestImport.id).first())
        self.db.session.add(ManualScanReport(
            job_id=job.id, task_id=task.id, attempt=1, report_kind='trivy_report', filename='trivy-report.json',
            checksum_sha256=_sha('sample-trivy-report'), size_bytes=48 * 1024, status='imported',
            result_test_import_id=imported.id if imported else None, findings_new=imported.findings_new,
            findings_closed=0, findings_reactivated=0, scan_status='succeeded'))

    def extras(self):
        from models.dashboard import IssueLink
        from models.manual_scan import ManualScanJob, ManualScanTask
        from models.native import NativeScanReport
        from services.api_token_service import generate_api_token
        environment = self.environments[('atlas-web', 'main')]
        project = self.projects['atlas-web']
        started = self.now - timedelta(days=2, minutes=9)
        job = ManualScanJob(
            environment_id=environment.id, project_id=project.id, requested_by_id=self.users['sec_admin'].id,
            requested_by_email=self.users['sec_admin'].email, requested_by_name=self.users['sec_admin'].name,
            requested_by_role='sec_admin', scm_project_path='atlas/atlas-web', scm_host='git.example.com',
            scm_uri='https://git.example.com/atlas/atlas-web', ref='main', commit_sha=_sha('atlas-web/main')[:40],
            status='succeeded', generation=1, attempt=1, queued_at=started, started_at=started + timedelta(minutes=1),
            finished_at=started + timedelta(minutes=8), created_at=started)
        self.db.session.add(job)
        self.db.session.flush()
        task = ManualScanTask(job_id=job.id, scanner='Trivy', status='succeeded', attempt=1,
                              exit_code=0, scanner_version='0.0.0-sample',
                              started_at=started + timedelta(minutes=1, seconds=6),
                              finished_at=started + timedelta(minutes=8))
        self.db.session.add(task)
        self.db.session.flush()
        self._scan_page_state(job, task, started)
        self._image_registry()
        # a ready report whose file has been removed: the row (number, hashes, counts) stays, there is no PDF
        self.db.session.add(NativeScanReport(
            report_no=NativeScanReport.next_report_no(self.db.session), environment_id=environment.id,
            project_id=project.id, requested_by_id=self.users['sec_admin'].id, status='ready', format='pdf',
            language='en', title='Atlas web, main: scan report (sample)', classification='Internal',
            prepared_for='Atlas Platform Team', counts={'Critical': 1, 'High': 3, 'Medium': 4, 'Low': 2, 'Info': 0},
            snapshot_sha256=_sha('sample-snapshot'), pdf_sha256=_sha('sample-file'), size_bytes=0,
            requested_at=self.now - timedelta(days=6), generated_at=self.now - timedelta(days=6),
            finished_at=self.now - timedelta(days=6), pruned_at=self.now - timedelta(days=1)))
        for position, number in ((0, 41), (2, 42)):
            finding = self.findings[position]
            self.db.session.add(IssueLink(
                finding_id=finding.id, tracker_type='gitlab', issue_number=str(number),
                gitlab_issue_iid=number, tracker_project_ref='atlas/atlas-web',
                issue_url=f'https://git.example.com/atlas/atlas-web/-/issues/{number}',
                gitlab_issue_url=f'https://git.example.com/atlas/atlas-web/-/issues/{number}',
                status='opened', link_state='linked', created_at=self.now - timedelta(days=3)))
        # One saved connection to the fictional GitLab, so the Integrations pages show a row. The credential is a
        # placeholder that no server accepts; nothing here is called (no scheduler runs in the capture).
        from models import SystemSetting
        from models.native import NativeIntegrationConnection
        connection = NativeIntegrationConnection(
            id=1, provider='gitlab', edition='self_hosted', name='Fictional GitLab (git.example.com)',
            web_url='https://git.example.com', api_url='https://git.example.com/api/v4', host='git.example.com',
            auth_kind='private_token', scm_enabled=True, issues_enabled=True, enabled=True,
            last_ok_at=self.now - timedelta(hours=5), poll_enabled=True)
        self.db.session.add(connection)
        self.db.session.flush()
        self.db.session.add(SystemSetting(
            key='INTEGRATION_CONNECTION_1_SECRET', value='placeholder-not-a-real-token', is_secret=True,
            description='Credential of integration connection 1'))
        connection.secret_setting_key = 'INTEGRATION_CONNECTION_1_SECRET'
        # The GitLab address and token of the retired SCM Integration tab, so Connections shows its Legacy settings
        # card: the saved connection above has taken the host over (the two older issue links above still read the
        # settings, so the card says so). Placeholders; nothing calls a host.
        self.db.session.add(SystemSetting(key='GITLAB_URL', value='https://git.example.com'))
        self.db.session.add(SystemSetting(key='GITLAB_API_TOKEN', value='placeholder-not-a-real-token',
                                          is_secret=True, description='Legacy GitLab token'))
        token, _raw = generate_api_token('ci-sample-pipeline', 'read,import', self.users['admin'].email,
                                         all_projects=True)
        del _raw  # the plain text exists only inside this call; it is never written anywhere

    def history(self):
        """Twelve weekly snapshots per project, ending at today's numbers, so the trend charts (the project page's SLA
        compliance, the product sparklines) have a line to draw. The past is made up: a backlog a little larger, and
        fewer SLA breaches, the further back it goes."""
        from models.dashboard import ProductSnapshot, SyncSnapshot
        from models.native import NativeFinding, NativeTest, NativeEnvironment
        today = self.today
        rows = {}
        for project in self.projects.values():
            findings = (self.db.session.query(NativeFinding).join(NativeTest, NativeFinding.test_id == NativeTest.id)
                        .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
                        .filter(NativeEnvironment.product_id == project.id).all())
            active = [f for f in findings if f.active]
            rows[project.id] = dict(
                name=project.name, total=len(findings), active=len(active),
                mitigated=sum(1 for f in findings if f.mitigated is not None),
                critical=sum(1 for f in active if f.severity == 'Critical'),
                high=sum(1 for f in active if f.severity == 'High'),
                breaches=sum(1 for f in active if f.sla_expiration_date and f.sla_expiration_date < today))
        for weeks_ago in range(11, -1, -1):
            stamp = self.now - timedelta(weeks=weeks_ago, hours=1)
            grown = lambda n: int(round(n * (1 + 0.03 * weeks_ago)))          # noqa: E731
            shrunk = lambda n: max(0, int(round(n * (1 - 0.06 * weeks_ago))))  # noqa: E731
            snapshot = SyncSnapshot(
                timestamp=stamp, total_findings=sum(r['total'] for r in rows.values()),
                mitigated_findings=sum(r['mitigated'] for r in rows.values()),
                active_findings=sum(grown(r['active']) for r in rows.values()),
                critical_findings=sum(grown(r['critical']) for r in rows.values()),
                high_findings=sum(grown(r['high']) for r in rows.values()),
                sla_breaches=sum(shrunk(r['breaches']) for r in rows.values()))
            self.db.session.add(snapshot)
            self.db.session.flush()
            for project_id, r in rows.items():
                self.db.session.add(ProductSnapshot(
                    snapshot_id=snapshot.id, product_id=project_id, name=r['name'], total=r['total'],
                    active=grown(r['active']), mitigated=r['mitigated'], critical=grown(r['critical']),
                    high=grown(r['high']), score=float(r['active']), sla_breaches=shrunk(r['breaches'])))
        self.db.session.commit()

    # -- what keeps a retaken shot from being an empty page (DOCS-SHOT wire 2) ---------------------------------------

    def working_state(self):
        """The small states the first capture round left out, so the pages they feed show work instead of "nothing
        yet": the issue tracker target of atlas-web, three issue rules, a review queue, three DAST routing rules, a
        completed AI assessment, its local advisory verdict and two CVEs a scanner put on the wrong package. They are
        made of the findings above (no finding is added)."""
        self.tracker_binding()
        self.issue_rules()
        self.review_queue()
        self.dast_routes()
        self.completed_assessment()
        self.relocated_risk()
        self.job_health_note()
        self.db.session.commit()

    def job_health_note(self):
        """A successful CPE sweep with a registry-read note, for the Job Health documentation shot."""
        from models.dashboard import ScheduledJobRun
        self.db.session.add(ScheduledJobRun(
            job_name='cpe_check_sweep', started_at=self.now - timedelta(minutes=8),
            finished_at=self.now - timedelta(minutes=7, seconds=42), status='success',
            items_processed=24, error='registry reads not ok: 3 HTTP 401, 1 version list unreadable',
            host='secops-scheduler.example.com:417'))

    def _finding(self, finding_id):
        """The finding as the session holds it now (`self.findings` was detached when the scoring code committed)."""
        from models.native import NativeFinding
        return self.db.session.get(NativeFinding, finding_id)

    def tracker_binding(self):
        """atlas-web issues go to the fictional GitLab connection (id 1): the issue form shows its bound target and the
        Project Settings window its validated one. Nothing is called; the validation is a made-up earlier answer."""
        from models.native import NativeIssueTrackerBinding
        self.db.session.add(NativeIssueTrackerBinding(
            project_id=self.projects['atlas-web'].id, connection_id=1, target_ref='atlas/atlas-web',
            target_external_id='1042', target_name='atlas/atlas-web', enabled=True,
            last_validated_at=self.now - timedelta(days=1)))

    def issue_rules(self):
        # The live rule is for High findings on purpose: finding 1 (Critical, atlas-web) is the one the finding page
        # shots use, and a rule that matches it adds an "Automatic issues" card to its right column.
        from models.native import NativeIssueRule
        author = self.users['sec_admin'].email
        yesterday = self.now - timedelta(days=1, hours=4)
        self.db.session.add_all([
            NativeIssueRule(
                name='High findings of atlas-web', scope_type='project', scope_id=self.projects['atlas-web'].id,
                severities=['High'], min_age_days=1, grouping='none', mode='live', daily_cap=10, enabled=True,
                created_by=author, created_at=self.now - timedelta(days=20), last_run_at=yesterday,
                last_run_summary={'mode': 'live', 'matched': 5, 'staged': 2, 'would_create': 0,
                                  'skipped': {'already_linked': 3}, 'deferred': {}}),
            NativeIssueRule(
                name='Urgent and needs-action findings of Atlas', scope_type='portfolio',
                scope_id=self.products['Atlas'].id, risk_levels=['urgent', 'needs_action'], min_age_days=7,
                grouping='component_version', mode='dry_run', daily_cap=20, enabled=True, created_by=author,
                created_at=self.now - timedelta(days=6), last_run_at=yesterday,
                last_run_summary={'mode': 'dry_run', 'matched': 14, 'staged': 0, 'would_create': 9,
                                  'skipped': {'already_linked': 2, 'no_target': 3}, 'deferred': {}}),
            NativeIssueRule(
                name='Secrets in orion-mobile', scope_type='project', scope_id=self.projects['orion-mobile'].id,
                categories=['secret'], min_age_days=0, grouping='none', mode='dry_run', daily_cap=5, enabled=False,
                created_by=author, created_at=self.now - timedelta(days=3)),
        ])

    def review_queue(self):
        """Seven open cases of four kinds, two unassigned, one overdue. Written as rows (the sweeps that open them
        in the product need a scheduler); the findings are left as they are."""
        from models.native import NativeReviewCase
        today = self.today
        owners = {'rritchie': self.contacts['rritchie'].id, 'bliskov': self.contacts['bliskov'].id,
                  'jvonneumann': self.contacts['jvonneumann'].id}
        # (finding id, case type, reason, detail, owner, days until due)
        plan = [
            (13, 'ai_needs_review', 'The AI review could not decide whether this finding is reachable.',
             'The model answered needs_review: the call to the vulnerable function is not in the scanned files.',
             'rritchie', 9),
            (29, 'ai_needs_review', 'The AI review could not decide whether this finding is reachable.',
             'The model answered needs_review: the finding sits in a generated file.', None, 12),
            (20, 'ai_failed', 'AI review gave up after 3 attempt(s) (dead_letter).',
             'The provider did not answer in time on every attempt.', 'jvonneumann', -2),
            (6, 'fp_review_due', "False positive 'False positive 1: test fixture only (fictional)' was due for "
                                 f"re-review on {today - timedelta(days=4)}.",
             'The matched code only exists in unit test fixtures that are never deployed.', 'bliskov', 3),
            (32, 'fp_review_due', "False positive 'False positive 2: test fixture only (fictional)' was due for "
                                  f"re-review on {today - timedelta(days=1)}.",
             'The matched code only exists in unit test fixtures that are never deployed.', None, 6),
            (36, 'stale_verification', 'The verification no longer describes the evidence it was made against.',
             'verified_source=ai_review, verified_at=' + str(today - timedelta(days=40)), 'rritchie', 21),
            (44, 'stale_verification', 'The verification no longer describes the evidence it was made against.',
             'verified_source=manual, verified_at=' + str(today - timedelta(days=55)), 'bliskov', 14),
        ]
        for finding_id, case_type, reason, detail, owner, due in plan:
            finding = self._finding(finding_id)
            self.db.session.add(NativeReviewCase(
                finding_id=finding_id, product_id=finding.test.environment.product_id, case_type=case_type,
                case_key=f'{case_type}:{finding_id}:', reason=reason, detail=detail,
                owner_id=owners.get(owner), due_date=today + timedelta(days=due), status='open',
                created_at=self.now - timedelta(days=5 + finding_id % 7)))

    def dast_routes(self):
        """Three routing rules of Atlas, so the rules tab of the DAST routing page has rows. The hosts are made up."""
        from models.native import NativeDastRoute
        author = self.users['sec_admin'].email
        for host, prefix, project, age in (('shop.example.com', '', 'atlas-web', 12),
                                           ('shop.example.com', '/api', 'atlas-api', 12),
                                           ('api.example.com', '/v2/payments', 'atlas-api', 5)):
            self.db.session.add(NativeDastRoute(
                product_id=self.products['Atlas'].id, host=host, path_prefix=prefix,
                target_project_id=self.projects[project].id, enabled=True, created_by=author,
                created_at=self.now - timedelta(days=age)))

    def completed_assessment(self):
        """Finding 1 has one finished, machine-verified AI assessment and the local advisory mismatch it explains.

        The advisory names a package that is present in the same scan at a patched version, so the sample does not
        create another relocated-risk candidate. The made-up GHSA contains digits GitHub ids never use."""
        from models.dashboard import AIReview
        from models.native import NativeAdvisoryIntel
        from services.advisory_verdict_service import recompute_advisory_verdicts
        finding = self._finding(1)
        advisory_id = 'GHSA-9v10-4qr1-s3wx'
        self.db.session.add(NativeAdvisoryIntel(
            advisory_id=advisory_id, cve=finding.cve, ecosystem='npm', package_name='minimist',
            vulnerable_version_range='<1.0.0', first_patched_version='1.0.0', source='github_advisory',
            summary='minimist before 1.0.0 is affected (a fictional advisory used only in this sample).',
            advisory_url=f'https://advisories.example.com/{advisory_id}'))
        self.db.session.commit()
        recompute_advisory_verdicts(session=self.db.session, finding_ids=[finding.id])
        self.db.session.add(AIReview(
            finding_id=finding.id, status_type='AUTO_TRIAGE', user_email='ai-review@example.com',
            user_name='AI Review Bot', verdict='flagged', assessment='false_positive', confidence=0.98,
            evidence_quality='authoritative', reason_code='advisory_package_mismatch',
            missing_evidence_json='[]', prompt_version='docs-seed-v1', parse_mode='strict_json',
            machine_verified=True,
            reasoning='The local advisory names minimist, while the scanner reported lodash for this CVE.',
            created_at=self.now - timedelta(hours=6)))

    def relocated_risk(self):
        """Two CVEs a scanner reported on the wrong package of atlas-web's Trivy scan: the advisory names another
        package that the same scan holds at an affected version, and no finding carries the CVE on it. The verdicts
        come from the product's own judge, for these two findings only."""
        from models.native import NativeAdvisoryIntel
        from services.advisory_verdict_service import recompute_advisory_verdicts
        wrong = [  # (finding id, the package the advisory names, ecosystem, vulnerable range, first patched, id)
            (8, 'minimist', 'npm', '<1.2.6', '1.2.6', 'GHSA-9x20-4pq1-r3vw'),
            (7, 'urllib3', 'pypi', '<1.26.5', '1.26.5', 'GHSA-9c30-7hw1-2xpm'),
        ]
        for finding_id, package, ecosystem, vulnerable, patched, advisory_id in wrong:
            finding = self._finding(finding_id)
            self.db.session.add(NativeAdvisoryIntel(
                advisory_id=advisory_id, cve=finding.cve, ecosystem=ecosystem, package_name=package,
                vulnerable_version_range=vulnerable, first_patched_version=patched, source='github_advisory',
                summary=f'{package} before {patched} is affected (a fictional advisory used only in this sample).',
                advisory_url=f'https://advisories.example.com/{advisory_id}'))
        self.db.session.commit()
        recompute_advisory_verdicts(session=self.db.session, finding_ids=[row[0] for row in wrong])

    def recompute(self):
        """Priority and risk level from the real scoring code, per project, so the columns are not made up."""
        from services.priority_service import recompute_findings_for_product
        for project in self.projects.values():
            recompute_findings_for_product(project.id)
        self.db.session.commit()


#: The files the fictional repository of `atlas-web` holds at the capture's commit: what the Run scan form's Scope check
#: lists (three manifests) once a branch is chosen. Nothing here is read from a repository.
SCOPE_PREVIEW_PATHS = ['package-lock.json', 'requirements.txt', 'services/api/pom.xml', 'src/index.js', 'README.md']


def install_scope_preview():
    """Make the Run scan form's Scope check answer from the fictional repository above instead of asking a GitLab
    server (the capture has no network): the real `detect_manifests` still reads the file list, only the two
    repository calls (resolve the ref, list the tree) are replaced. Returns a function that puts the original back."""
    from routes import manual_scans

    original = manual_scans._manifest_preview

    def preview(environment, ref, scope_paths, settings):
        scope = manual_scans.ms.normalize_scope_paths(scope_paths)
        snapshot = manual_scans.scm.detect_manifests(SCOPE_PREVIEW_PATHS, scope, truncated=False)
        snapshot.update({'commit_sha': _sha('atlas-web/main')[:40], 'ref': manual_scans.ms.validate_ref(ref)})
        return snapshot

    manual_scans._manifest_preview = preview

    def restore():
        manual_scans._manifest_preview = original
    return restore


def install_sign_in(app):
    """Let `/auth/dev_login?as=<role>` sign in one of the five seeded users, on this app object only.

    The application's own view (a fixed "Dev User") stays the answer without `as`, so `scripts/ui_layout_check.py`
    works against the same app. Call it after `create_app()` and before the first request. It does nothing unless
    the app is in debug mode, like the view it wraps.

    It also lets a *signed-out* request pick its language with the `X-Docs-Shots-Locale` header (the sign-in page has
    no user to hold one) and echoes the language it used in the same header, so shoot.py can refuse a page that
    came out in the wrong one. A signed-in request ignores the header: a person's own language wins, as in the product.
    """
    from flask import abort, redirect, request, url_for
    from flask_login import login_user
    from models import db
    from models.dashboard import User

    original = app.view_functions['auth.dev_login']

    def dev_login():
        role = request.args.get('as')
        if role is None:
            return original()
        if not app.debug or role not in USERS:
            abort(404)
        user = db.session.get(User, USERS[role][0])
        if user is None:
            abort(404)
        login_user(user)
        answer = redirect(url_for('dashboard.index'))
        # shoot.py refuses an app that does not say who it signed in: the plain view signs in a fixed "Dev User".
        answer.headers['X-Docs-Shots-Role'] = role
        return answer

    app.view_functions['auth.dev_login'] = dev_login

    babel = app.extensions.get('babel')
    if babel is not None and babel.locale_selector is not None:
        from flask_login import current_user
        from services.locale_service import normalize_locale
        product_selector = babel.locale_selector

        def asked_locale():
            if not app.debug or current_user.is_authenticated:
                return None
            return normalize_locale(request.headers.get(LOCALE_HEADER))

        def locale_selector():
            return asked_locale() or product_selector()

        babel.locale_selector = locale_selector

        @app.after_request
        def echo_locale(response):
            asked = asked_locale()
            if asked:
                response.headers[LOCALE_HEADER] = asked
            return response
