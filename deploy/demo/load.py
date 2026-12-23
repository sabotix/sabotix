"""Load a generated demo (generate.py) into a freshly migrated, empty schema, through the product's own paths.

Uploads go through `ImportService.reimport_scan`, decisions through the false positive and risk acceptance services,
licence verdicts through their service, settings through `SettingsService`, priority through `priority_service`.
Products, projects, teams, memberships and the invented people have no service (their routes write the models), so they
are written through the models here. The dates of uploads and decisions are moved by backdate.py; scans, reports,
policies and rules, with their dates, are operations.py's.

`load` refuses a schema that already holds a Product: it only ever fills an empty one (seed.py makes it one).
"""
import io
import json
import logging
import os
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from deploy.demo import backdate, catalog, company, guard, operations, work

logger = logging.getLogger(__name__)

_DOMAIN = 'example.com'

#: Settings every reset writes: what would reach outside, or let a visitor start work, is off.
SETTINGS = {
    'DEFAULT_LOCALE': 'en',
    'HINTS_ENABLED': 'false',
    # Scanning looks switched on and can start nothing: see operations.py. No public address is cloned, and in `runner`
    # mode the application only ever waits for a runner, of which the demo has none that could connect.
    'MANUAL_SCAN_ENABLED': 'true',
    'MANUAL_SCAN_DISPATCH_MODE': 'runner',
    'MANUAL_SCAN_PUBLIC_CLONE_ENABLED': 'false',
    'MANUAL_SCAN_SCANNERS': 'Trivy,Semgrep,Gitleaks',
    'MANUAL_SCAN_IMAGE_SCAN_ENABLED': 'false',
    'AI_REVIEW_ENABLED': 'false',
    'NO_FIX_AUTO_RA_ENABLED': 'false',
    'ISSUE_RULES_ENABLED': 'false',
    'INTEGRATION_WEBHOOKS_ENABLED': 'false',
    'RENOVATE_REFRESH_ENABLED': 'false',
    # INTEL-ON-01: the first-run question about threat intelligence downloads is recorded as answered, so no card is
    # drawn and nobody can start a download that would replace the seeded EPSS and KEV values. The two switches stay as
    # the migrations seed them: off.
    'THREAT_INTEL_DOWNLOADS_DECISION': 'off',
}

#: Where a visitor asks for a demo of their own. `{: ...}` is Markdown's attribute list: the link opens a new tab, and the
#: sanitizer adds the `rel`.
_ASK_EN = '**[Request a demo](https://sabotix.app/#demo){: target="_blank"}**'
_ASK_TR = '**[Demo isteyin](https://sabotix.app/tr/#demo){: target="_blank"}**'

#: Shown on every page after sign-in (the branding setting HEADER_TEXT). One text for both languages: the setting is not
#: translated. One paragraph of three lines: the strip lays paragraphs side by side.
BANNER = ('**Limited demo account:** you can look at everything here except administrator pages, and change nothing. '
          f'Want to try it with your own data? {_ASK_EN}  \n'
          '**Kısıtlı demo hesabı:** yönetici sayfaları dışında her şeye bakabilir, hiçbir şeyi değiştiremezsiniz. '
          f'Kendi verinizle denemek ister misiniz? {_ASK_TR}  \n'
          '<span class="small">Fictitious company Wobblewick Freight · AI reviews made beforehand · reset every night / '
          'Hayali Wobblewick Freight şirketi · AI incelemeleri önceden yapıldı · her gece sıfırlanır</span>')


def sign_in_note(email, password):
    """FOOTER_TEXT: the foot of the sign-in page and of every page. Without an account to show, the banner alone."""
    if not email or not password:
        return BANNER
    return (f'**Limited account / Kısıtlı hesap:** `{email}` · **Password / Parola:** `{password}`  \n'
            f'Read only. Everybody shares it. {_ASK_EN}  \n'
            f'Salt okunur. Herkes aynı hesabı kullanır. {_ASK_TR}')


class LoadError(RuntimeError):
    """A step of the load did not do what the demo needs; nothing of the live data has been touched yet."""


def load(app, plan_dir, *, database, environ=None, carried=None):
    """Fill the application's (empty) database from `plan_dir`; returns `summary`'s counts.

    `database` is written into the marker that lets a later run replace this data (guard.py). `carried` is what
    seed.py read from the data being replaced: the accounts people sign in with and their trial memberships.
    """
    environ = os.environ if environ is None else environ
    plan_dir = Path(plan_dir)
    plan = json.loads((plan_dir / 'plan.json').read_text(encoding='utf-8'))
    with app.app_context(), app.test_request_context('/'):
        loader = _Loader(app, plan, plan_dir, database, environ, carried or {})
        loader.run()
        return summary(app)


class _Loader:
    def __init__(self, app, plan, plan_dir, database, environ, carried):
        from models import db
        self.app, self.db, self.plan, self.plan_dir = app, db, plan, plan_dir
        self.database, self.environ, self.carried = database, environ, carried
        self.today = date.fromisoformat(plan['as_of'])
        self.findings_service = app.config['DOJO_SERVICE']
        self.users, self.native_ids, self.products, self.projects, self.teams = {}, {}, {}, {}, {}

    def run(self):
        from models.native import NativeProduct
        if self.today != date.today():
            raise LoadError('the plan was generated for another day; generate it again')
        if self.db.session.query(NativeProduct).count():
            raise LoadError('the database already holds a Product: load fills an empty one only')
        self.settings()
        self.people()
        self.portfolio()
        self.teams_and_access()
        self.intel()
        self.advisories()
        self.licence_policy()
        operations.before_uploads(self)
        self.timeline()
        self.ai_reviews()
        self.first_views()
        work.fill(self)
        self.recompute()
        operations.after_uploads(self)
        backdate.snapshots(self.db.session, today=self.today)
        self.carried_accounts()
        self.mark_seeded()

    # -- who and what -------------------------------------------------------------------------------------------

    def settings(self):
        from services.settings_service import SettingsService
        service = SettingsService()
        values = dict(SETTINGS)
        values['HEADER_TEXT'] = BANNER
        values['FOOTER_TEXT'] = sign_in_note(self.environ.get('DEMO_SHARED_ACCOUNT', '').strip(),
                                             self.environ.get('DEMO_SHARED_PASSWORD', '').strip())
        for key, value in values.items():
            service.set(key, value)

    def people(self):
        from models.dashboard import User
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        for number, (key, name, role, _team) in enumerate(company.PEOPLE):
            email = f'{key}@{_DOMAIN}'
            user = User(f'demo-{key}', name, email)
            user.role = role
            user.last_login = now - timedelta(days=1 + number % 5, hours=number)
            self.db.session.add(user)
            self.users[key] = user
        self.db.session.commit()
        for key, name, _role, _team in company.PEOPLE:
            native_id = self.findings_service.resolve_native_user_id(f'{key}@{_DOMAIN}', display_name=name)
            if native_id is None:
                raise LoadError(f'no contact row for {key}')
            self.native_ids[key] = native_id
        self.db.session.commit()

    def portfolio(self):
        from models.native import NativeProduct, NativeProject
        from services.licence_usage_service import claim_project_slot
        for name, description, criticality, classification, internet, compliance in (
                company.PRODUCTS + ((company.TRIAL_PRODUCT,) if self.plan['trial_projects'] else ())):
            product = NativeProduct(name=name, description=description, criticality=criticality,
                                    data_classification=classification, has_auth=True, external_audience=internet,
                                    internet_accessible=internet, compliance_scope=list(compliance))
            self.db.session.add(product)
            self.products[name] = product
        self.db.session.flush()
        projects = list(company.PROJECTS) + [
            (name, company.TRIAL_PRODUCT[0], 'A trial project: upload your own reports. Deleted every night.')
            for name in self.plan['trial_projects']]
        for name, product_name, description in projects:
            owner, developer, _team = company.PRODUCT_PEOPLE.get(product_name, (None, None, None))
            project = NativeProject(name=name, description=description, prod_type_id=self.products[product_name].id,
                                    dedup_enabled=True, product_manager_id=self.native_ids.get(owner),
                                    technical_contact_id=self.native_ids.get(developer))
            self.db.session.add(project)
            self.db.session.flush()
            claim_project_slot(self.db.session, project)
            self.projects[name] = (project, product_name)
        self.db.session.commit()

    def teams_and_access(self):
        from models.native import (NativeProductMember, NativeProjectMember, NativeProjectTeam, NativeTeam,
                                   NativeTeamMember)
        granted_by = self.users['tansy.brambleworth'].id
        leads = set()
        for name, description in company.TEAMS:
            team = NativeTeam(name=name, description=description, created_by=granted_by)
            self.db.session.add(team)
            self.db.session.flush()
            self.teams[name] = team
        for key, _name, _role, team_name in company.PEOPLE:
            first = team_name not in leads
            leads.add(team_name)
            self.db.session.add(NativeTeamMember(team_id=self.teams[team_name].id, user_id=self.users[key].id,
                                                 role='owner' if first else 'member'))
        for product_name, (owner, _developer, _team) in company.PRODUCT_PEOPLE.items():
            self.db.session.add(NativeProductMember(
                product_type_id=self.products[product_name].id, user_id=self.users[owner].id, access_level='owner',
                granted_by=granted_by))
        for name, (project, product_name) in self.projects.items():
            if product_name not in company.PRODUCT_PEOPLE:
                continue
            _owner, developer, team_name = company.PRODUCT_PEOPLE[product_name]
            self.db.session.add(NativeProjectMember(product_id=project.id, user_id=self.users[developer].id,
                                                    access_level='developer', granted_by=granted_by))
            self.db.session.add(NativeProjectTeam(product_id=project.id, team_id=self.teams[team_name].id,
                                                  access_level='developer', granted_by=granted_by))
        self.db.session.commit()

    def intel(self):
        """EPSS and KEV of the CVEs the demo names (catalog.py says from where and when), so the lists are ranked from
        the first minute and nothing has to be fetched."""
        from models.native import NativeVulnIntel
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        seen = set()
        for vuln in catalog.VULNERABILITIES.values():
            if vuln['cve'] in seen:
                continue
            seen.add(vuln['cve'])
            self.db.session.add(NativeVulnIntel(
                cve=vuln['cve'], epss_score=vuln['epss'], kev_listed=bool(vuln['kev']), updated_at=now,
                kev_date_added=date.fromisoformat(vuln['kev']) if vuln['kev'] else None))
        self.db.session.commit()

    def advisories(self):
        """The GitHub advisories of the language packages the demo names (advisories.json: the affected ranges as OSV
        published them on 2026-12-23, our own short titles), through the application's own ingest. Before the uploads,
        so each finding is judged against them as it arrives. The Debian packages have none here: the application does
        not match distribution packages against this source."""
        from services.vuln_intel_service import ingest_advisory_file
        content = Path(__file__).with_name('advisories.json').read_bytes()
        if not ingest_advisory_file(content, self.db.session)['processed']:
            raise LoadError('no advisory of advisories.json was stored')

    def licence_policy(self):
        from services import oss_licence_policy_service
        staff = self.users['tansy.brambleworth']
        for licence_id, verdict, note in company.LICENCE_POLICY:
            oss_licence_policy_service.set_entry(self.db.session, staff, licence_id=licence_id, verdict=verdict,
                                                 note=note)

    # -- what happened ------------------------------------------------------------------------------------------

    def timeline(self):
        """Uploads and decisions in the order they happened, oldest first; on one day the uploads come first."""
        events = [(-upload['days_ago'], 0, index, self.upload, upload)
                  for index, upload in enumerate(self.plan['uploads'])]
        events += [(-entry[3], 1, index, self.false_positive, entry)
                   for index, entry in enumerate(company.FALSE_POSITIVES)]
        for index, entry in enumerate(company.RISK_ACCEPTANCES):
            events.append((-entry['requested'], 2, index, self.request_acceptance, entry))
        self.pending = {}
        for index, entry in enumerate(company.RISK_ACCEPTANCES):
            if entry['decided'] is not None:
                events.append((-entry['decided'], 3, index, self.approve_acceptance, entry))
        for _day, _kind, _index, step, data in sorted(events, key=lambda e: e[:3]):
            step(data)

    def upload(self, upload):
        from services.import_service import ImportProvenance, ImportService
        from utils.audit import system_actor
        project = upload['project']
        _row, product_name = self.projects[project]
        content = (self.plan_dir / upload['file']).read_bytes()
        before = backdate.mark(self.db.session)
        provenance = ImportProvenance(channel='api', actor=system_actor('CI pipeline (demo)'),
                                      executor_name='CI pipeline (demo)')
        test_import = ImportService(self.db.session).reimport_scan(
            product_name=project, project_name=upload['environment'], environment_name=upload['environment'],
            scan_type=upload['scan_type'], file_obj=io.BytesIO(content), filename=upload['file'],
            product_type_name=product_name, branch_tag=upload['environment'], build_id=upload['build_id'],
            commit_hash=upload['commit'], scan_date=self.today - timedelta(days=upload['days_ago']),
            source_code_management_uri=f'https://git.wobblewick.example.com/{project}', provenance=provenance)
        if test_import.status != 'ok':
            raise LoadError(f"{upload['file']}: the import ended {test_import.status!r}")
        backdate.move(self.db.session, before, upload['days_ago'], today=self.today)

    def find(self, project, scanner, item):
        """The finding of `item` in the project's stream of `scanner`, an open one first."""
        from models.native import NativeEnvironment, NativeFinding, NativeProject, NativeScanTool, NativeTest
        query = (self.db.session.query(NativeFinding)
                 .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                 .join(NativeScanTool, NativeTest.scan_tool_id == NativeScanTool.id)
                 .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
                 .join(NativeProject, NativeEnvironment.product_id == NativeProject.id)
                 .filter(NativeProject.name == project))
        tool = {'grype': 'Anchore Grype', 'semgrep': 'Semgrep', 'gitleaks': 'Gitleaks Scan', 'trivy': 'Trivy Scan'}
        query = query.filter(NativeScanTool.name == tool[scanner])
        if item in catalog.VULNERABILITIES:
            query = query.filter(NativeFinding.cve == catalog.VULNERABILITIES[item]['cve'])
        elif item in catalog.CODE_RULES:
            query = query.filter(NativeFinding.file_path == catalog.CODE_RULES[item]['file'])
        else:
            query = query.filter(NativeFinding.file_path == company.SECRETS[item][2])
        rows = query.order_by(NativeFinding.active.desc(), NativeFinding.id).all()
        if not rows:
            raise LoadError(f'no {item} finding of {scanner} in {project}')
        return rows[0]

    def false_positive(self, entry):
        from services.false_positive_service import mark_false_positive
        from utils.audit import human_actor
        project, scanner, item, days_ago, by, reason = entry
        finding = self.find(project, scanner, item)
        user = self.users[by]
        before = backdate.mark(self.db.session)
        if mark_false_positive(finding.id, dojo_service=self.findings_service, actor=human_actor(user),
                               actor_email=user.email, actor_name=user.name, justification=reason) is None:
            raise LoadError(f'the false positive for {item} in {project} was not recorded')
        backdate.move(self.db.session, before, days_ago, hour=10, today=self.today)

    def request_acceptance(self, entry):
        from services.risk_approval_service import create_pending_request
        finding = self.find(entry['project'], entry['scanner'], entry['item'])
        before = backdate.mark(self.db.session)
        acceptance, skipped = create_pending_request(
            self.db.session, self.users[entry['requester']], self.findings_service, [finding.id], entry['name'],
            entry['proof'], security_recommendation=entry['recommendation'],
            expiration_date=self.today + timedelta(days=entry['expires_in']))
        if acceptance is None or skipped:
            raise LoadError(f"the risk acceptance request {entry['name']!r} was not recorded")
        self.db.session.commit()
        self.pending[entry['name']] = acceptance.id
        backdate.move(self.db.session, before, entry['requested'], hour=9, today=self.today)

    def approve_acceptance(self, entry):
        from services.risk_approval_service import approve_request
        acceptance_id = self.pending[entry['name']]
        before = backdate.mark(self.db.session)
        done, message = approve_request(self.db.session, acceptance_id, self.users[entry['approver']],
                                        self.findings_service)
        if not done:
            raise LoadError(f"the approval of {entry['name']!r} failed: {message}")
        backdate.move(self.db.session, before, entry['decided'], hour=14, today=self.today)
        backdate.decided(self.db.session, acceptance_id, entry['decided'], today=self.today)

    def ai_reviews(self):
        """AI reviews a model really gave for these findings, written beforehand (ai_reviews.json): the demo itself
        calls no model and AI_REVIEW_ENABLED stays off. A finding the generator no longer makes is skipped."""
        from models.dashboard import AIReview
        from models.native import NativeEnvironment, NativeFinding, NativeProject, NativeTest
        entries = json.loads((Path(__file__).with_name('ai_reviews.json')).read_text(encoding='utf-8'))
        for entry in entries:
            finding = (self.db.session.query(NativeFinding)
                       .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                       .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
                       .join(NativeProject, NativeEnvironment.product_id == NativeProject.id)
                       .filter(NativeProject.name == entry['project'], NativeFinding.title == entry['title'],
                               NativeFinding.component_version == entry['version'],
                               NativeFinding.file_path == entry['file_path'], NativeFinding.active.is_(True))
                       .order_by(NativeFinding.id.desc()).first())
            if finding is None:
                continue
            self.db.session.add(AIReview(
                finding_id=finding.id, status_type='AUTO_TRIAGE', user_email='system@ai-review',
                user_name='AI-Review-Bot', created_at=(finding.created or datetime.now(timezone.utc)) + timedelta(minutes=5),
                evidence_json=json.dumps(entry['evidence'], ensure_ascii=False),
                missing_evidence_json=json.dumps(entry['missing_evidence'], ensure_ascii=False),
                **{key: entry[key] for key in ('verdict', 'assessment', 'confidence', 'evidence_quality', 'reason_code',
                                               'reasoning', 'prompt_version', 'parse_mode', 'model_used',
                                               'machine_verified')}))
        self.db.session.commit()

    def first_views(self):
        """What a page would write the first time somebody opens it: the scanner catalog and each finding's source. A
        visitor's reading then writes nothing."""
        from models.native import NativeFinding
        from services import scanner_catalog_service
        scanner_catalog_service.list_catalog(self.db.session)
        for finding in self.db.session.query(NativeFinding).all():
            self.findings_service.set_finding_classification(
                finding.id, self.findings_service._determine_auto_classification(finding), commit=False)
        self.db.session.commit()

    def recompute(self):
        from services.priority_service import recompute_findings_for_product
        for project, _product in self.projects.values():
            recompute_findings_for_product(project.id)
        self.db.session.commit()

    # -- what survives a reset ----------------------------------------------------------------------------------

    def carried_accounts(self):
        """The accounts people sign in with stay (their passwords live in Keycloak), and so do their memberships of
        trial projects. Everything they uploaded or wrote is gone with the old data."""
        from models.dashboard import User
        from models.native import NativeProjectMember
        ids = set()
        for row in self.carried.get('users', ()):
            user = User(row['id'], row['name'], row['email'])
            for column in ('role', 'last_login', 'locale', 'keycloak_subject', 'whats_new_dismissed_version'):
                setattr(user, column, row.get(column))
            self.db.session.add(user)
            ids.add(row['id'])
        self.db.session.flush()
        for user_id, project_name, level in self.carried.get('memberships', ()):
            entry = self.projects.get(project_name)
            if entry and project_name in self.plan['trial_projects'] and user_id in ids:
                self.db.session.add(NativeProjectMember(product_id=entry[0].id, user_id=user_id, access_level=level))
        self.db.session.commit()

    def mark_seeded(self):
        from services.settings_service import SettingsService
        SettingsService().set(guard.MARKER_KEY, json.dumps(
            {'database': self.database, 'as_of': self.plan['as_of'],
             'seeded_at': datetime.now(timezone.utc).isoformat(timespec='seconds')}))


def summary(app):
    """What the loaded demo shows, counted from the database."""
    from sqlalchemy import func

    from models import db
    from models.dashboard import AIReview, IssueLink
    from models.native import (NativeEnvironment, NativeFalsePositive, NativeFinding, NativeNote, NativeProduct,
                               NativeProject, NativeReviewCase, NativeRiskAcceptance, NativeTeam, NativeTest,
                               NativeTestImport)
    from services.findings_service import FindingsService
    with app.app_context():
        session = db.session
        robust = FindingsService._robust_active_filter()
        today = date.today()

        def count(model, *where):
            return session.query(func.count(model.id)).filter(*where).scalar()

        return {
            'products': count(NativeProduct), 'projects': count(NativeProject),
            'environments': count(NativeEnvironment), 'streams_uploads': count(NativeTest),
            'imports': count(NativeTestImport), 'teams': count(NativeTeam), 'findings': count(NativeFinding),
            'active': count(NativeFinding, robust),
            'active_critical': count(NativeFinding, robust, NativeFinding.severity == 'Critical'),
            'active_high': count(NativeFinding, robust, NativeFinding.severity == 'High'),
            'overdue': count(NativeFinding, robust, NativeFinding.sla_expiration_date < today),
            'fixed': count(NativeFinding, NativeFinding.mitigated.isnot(None)),
            'false_positives': count(NativeFalsePositive),
            'risk_acceptances': count(NativeRiskAcceptance), 'ai_reviews': count(AIReview),
            'risk_acceptances_approved': count(NativeRiskAcceptance, NativeRiskAcceptance.status == 'approved'),
            'notes': count(NativeNote), 'issues': count(IssueLink),
            'review_cases': count(NativeReviewCase, NativeReviewCase.status == 'open'),
        }
