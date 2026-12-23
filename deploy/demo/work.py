"""What the people of the demo did: notes, decisions, review cases, tracker issues, and the shared account's Projects.

`fill` runs once inside `load._Loader.run`, after the uploads, the big decisions and the AI reviews. Everything goes
through the service its page uses and is then moved to its day by `backdate.happened`. The one exception is the tracker
issue: opening one would call a tracker, so its row and its audit entry are written here.

Nobody acts on a finding before it exists, and nobody without access to its Project: each Product has its crew
(company.PRODUCT_PEOPLE) and the Security Guild works on all of them. A row of these tables that no longer fits the
generated reports stops the load (`LoadError`), and the demo keeps yesterday's data.

Nothing here gives a scheduled job anything to do: an issue is open exactly when its finding wants it open, no
connection exists to read it through, and what the lifecycle queued for the trackers is settled before the first issue
is written.

Days are "days ago" as everywhere in the demo; `item` and `scanner` are the names of company.py and generate.py.
"""
from datetime import datetime, time, timedelta

from sqlalchemy import func

from deploy.demo import backdate, catalog, company

#: The Products the shared account has a grant on, so that My queue, Home and Profile have something to show. The grant
#: allows nothing: the account's stored role is read only, for which no grant counts (access_service, KC-03), and
#: services/demo_mode.py refuses whatever is not a read.
SHARED_PRODUCTS = ('Parcel Platform', 'Customer Portal')

#: scanner -> (scan tool, Environment it uploads to)
_STREAMS = {'trivy': ('Trivy Scan', 'main'), 'trivy-image': ('Trivy Scan', 'release'),
            'grype': ('Anchore Grype', 'release'), 'dependency-check': ('Dependency Check Scan', 'main'),
            'semgrep': ('Semgrep', 'main'), 'gitleaks': ('Gitleaks Scan', 'main'), 'zap': ('ZAP Scan', 'main'),
            'cyclonedx': ('CycloneDX SBOM', 'main')}

TANSY, COSMO, ODO, JUNIPER, BARNABY, WREN, ELIF, FERRIS, INES, MERT, DILARA = (person[0] for person in company.PEOPLE)

#: (project, scanner, item, days ago, by, text)
NOTES = (
    ('portal-web', 'trivy', 'react2shell', 2, WREN,
     'This is the one from the news. Elif, please take it before anything else.'),
    ('portal-web', 'trivy', 'react2shell', 1, ELIF,
     'The upgrade to 19.0.1 is on a branch. The public exploit no longer works on the test stand.'),
    ('portal-web', 'trivy', 'react2shell', 1, COSMO,
     'A blocking rule is active at the edge until the new version is out.'),
    ('portal-web', 'trivy', 'lodash-template', 28, ELIF,
     'It comes in through two build plugins and our own package.json. Ours is a one line change.'),
    ('portal-web', 'trivy', 'lodash-template', 12, ELIF, 'Ours is done. Waiting for one of the plugins to release.'),
    ('portal-web', 'trivy', 'semver-redos', 15, TANSY,
     'Only our build reads version ranges here, nothing a visitor sends. I would rate this lower than the review did. '
     'It stays open until the next lock file update.'),
    ('portal-web', 'trivy', 'next-middleware', 104, WREN,
     'The middleware does the login check of the portal, so this one matters.'),
    ('portal-web', 'trivy', 'next-middleware', 88, ELIF, 'Upgraded. It goes out with the next release.'),
    ('portal-web', 'zap', 'csp-missing', 60, ELIF,
     'A report-only policy is live. We switch it on once the reports stay quiet.'),
    ('portal-bff', 'trivy', 'lodash-template', 5, COSMO,
     'The ticket was closed by hand, but the last scan still finds 4.17.20. Please have another look.'),
    ('portal-bff', 'trivy', 'axios-ssrf', 18, ELIF,
     'The addresses we call are fixed in the code. No customer input decides them.'),
    ('portal-bff', 'trivy', 'jwt-algorithm', 70, ELIF,
     'We pin the algorithm when we verify. The upgrade needs the new key format, so it is planned separately.'),
    ('portal-bff', 'trivy', 'ws-headers', 14, WREN,
     'The portal opens no socket from the browser yet. It is planned for the next sprint anyway.'),
    ('portal-notify', 'trivy', 'pillow-eval', 1, ELIF, 'We only open images from our own templates.'),
    ('portal-notify', 'trivy', 'werkzeug-debugger', 8, WREN,
     'Elif, can you check whether this service ships the development server at all?'),
    ('portal-notify', 'trivy', 'licence-mysql-connector', 95, COSMO,
     'This is GPL in something we ship. Can we move to PyMySQL?'),
    ('portal-notify', 'trivy', 'licence-mysql-connector', 90, ELIF,
     'Yes, we use very little of it. Planned together with the next database change.'),
    ('office-billing', 'grype', 'log4shell', 38, MERT,
     'The base image brings it, not our own code. A new image is being built.'),
    ('office-billing', 'grype', 'log4shell', 30, DILARA, 'The invoicing run blocks releases this week.'),
    ('office-billing', 'grype', 'log4shell', 21, TANSY, 'This is past its deadline. What is holding the new image?'),
    ('office-billing', 'grype', 'log4shell', 20, MERT,
     'The old PDF library does not start on the new base image. Working on it.'),
    ('office-billing', 'grype', 'log4shell', 4, MERT, 'The PDF part works now. The image goes to testing this week.'),
    ('office-billing', 'grype', 'log4shell', 3, DILARA, 'Testing has a slot reserved for the new image.'),
    ('office-billing', 'grype', 'expat-overflow', 45, MERT, 'Same base image as Log4Shell. Both go away together.'),
    ('warehouse-api', 'trivy', 'spring4shell', 9, INES, 'We run on Tomcat as a WAR, so we are affected.'),
    ('warehouse-api', 'trivy', 'spring4shell', 7, COSMO,
     'Not reachable from the internet, but every hand scanner is on that network. Please treat it as urgent.'),
    ('warehouse-api', 'trivy', 'spring4shell', 4, INES,
     '5.3.18 builds and passes the tests. Waiting for the next night window.'),
    ('warehouse-sorter', 'trivy', 'jinja-attribute', 19, INES,
     'It came back: the lock file was restored from an old branch.'),
    ('warehouse-sorter', 'trivy', 'jinja-attribute', 10, FERRIS,
     'The pipeline now refuses a lock file older than the last release.'),
    ('warehouse-scanner-app', 'trivy', 'lodash-template', 16, FERRIS,
     'The app is rebuilt once a month. This goes into the next build.'),
    ('warehouse-scanner-app', 'trivy', 'minimist-pollution', 40, FERRIS,
     'Only the build uses it. Still worth the upgrade.'),
    ('parcel-tracking-web', 'zap', 'reflected-xss', 25, BARNABY,
     'The search word is printed without escaping on the empty result page.'),
    ('parcel-tracking-web', 'zap', 'reflected-xss', 13, JUNIPER, 'The fix is in review.'),
    ('parcel-tracking-web', 'zap', 'reflected-xss', 8, ODO, 'This page is public, so it goes out first.'),
    ('parcel-tracking-web', 'trivy', 'lodash-template', 22, JUNIPER,
     'We use it for one date label. I will drop the library instead of upgrading it.'),
    ('parcel-label-service', 'dependency-check', 'commons-io-dos', 58, BARNABY,
     'Only our own label files are read here.'),
    ('parcel-label-service', 'dependency-check', 'snakeyaml-deserialise', 20, ODO,
     'Planned together with the framework upgrade.'),
    ('parcel-label-service', 'dependency-check', 'snakeyaml-deserialise', 10, BARNABY,
     'The label templates are the only YAML we read, and they come with the build.'),
    ('parcel-label-service', 'dependency-check', 'snakeyaml-wrong-jar', 12, BARNABY,
     'Right, this is the engine library, a project of its own. The advisory is about the other one.'),
    ('parcel-label-service', 'dependency-check', 'log4shell-wrong-jar', 1, ODO,
     'There is no log4j-core in this service. This jar only passes old log4j calls on to SLF4J.'),
    ('parcel-api', 'trivy', 'jackson-nesting', 44, JUNIPER,
     'Raising the version alone breaks two endpoints. This needs the framework upgrade.'),
    ('parcel-api', 'semgrep', 'sql-format', 22, BARNABY,
     'The sender comes straight from the request. A bound parameter will do.'),
    ('parcel-api', 'semgrep', 'sql-format', 11, ODO, 'It goes into the next release. Juniper has it.'),
    ('parcel-api', 'trivy', 'log4shell', 150, ODO, 'All hands on this one. No release until it is gone.'),
    ('parcel-api', 'trivy', 'log4shell', 126, JUNIPER, '2.17.1 is in. The next scan should confirm it.'),
    ('office-reports', 'trivy', 'werkzeug-debugger', 49, MERT, 'The debugger is switched off on the server.'),
    ('office-reports', 'trivy', 'pyyaml-load', 100, DILARA,
     'The report templates are our own files, but let us use the safe loader anyway.'),
    ('office-reports', 'trivy', 'pyyaml-load', 6, MERT,
     'safe_load everywhere, and the upgrade is in. It should be gone with the next scan.'),
    ('office-hr-portal', 'trivy', 'pyyaml-load', 58, DILARA,
     'The pipeline of this project has not run since the server move. We fix that first.'),
)

#: (project, scanner, item, days ago, by, status, value, reason). A finding is only verified after the last upload of
#: its stream: a later one would replace the evidence the person looked at.
DECISIONS = (
    ('office-hr-portal', 'trivy', 'pyyaml-load', 60, TANSY, 'verified', True,
     'The import of staff lists loads a file people upload.'),
    ('office-hr-portal', 'trivy', 'gunicorn-smuggling', 59, COSMO, 'verified', True,
     'The server answers both halves of a smuggled request.'),
    ('parcel-tracking-web', 'zap', 'csp-missing', 55, TANSY, 'out_of_scope', True,
     'The header is set at the edge, in front of this host. The scanner talks to the host directly.'),
    ('portal-web', 'semgrep', 'path-join', 47, COSMO, 'out_of_scope', True,
     'A build script that runs on a developer machine. It is not part of what we ship.'),
    ('office-hr-portal', 'gitleaks', 'hr-cloud-key', 40, MERT, 'active', False,
     'The key is revoked and the backup script reads its credentials from the vault.'),
    ('portal-web', 'trivy', 'react2shell', 2, COSMO, 'verified', True, 'Reproduced on the test stand.'),
    ('warehouse-api', 'trivy', 'spring4shell', 2, COSMO, 'verified', True, 'Reproduced against the test server.'),
    ('warehouse-sorter', 'trivy', 'pyyaml-load', 2, INES, 'verified', True,
     'sorter/config.py loads its file with yaml.load.'),
    ('office-reports', 'trivy', 'pillow-eval', 1, DILARA, 'verified', True,
     'The report logo upload reaches this code.'),
)

#: A person's word on an AI review: (project, scanner, item, days ago, 'correct' or 'incorrect'). The review itself is
#: not touched. Only an administrator or a security administrator may give one, so all are Tansy's.
ASSESSMENTS = (
    ('parcel-label-service', 'dependency-check', 'commons-io-dos', 57, 'correct'),
    ('parcel-label-service', 'dependency-check', 'snakeyaml-wrong-jar', 13, 'correct'),
    ('parcel-api', 'trivy', 'jackson-nesting', 43, 'correct'),
    ('office-billing', 'grype', 'log4shell', 37, 'correct'),
    ('portal-web', 'trivy', 'lodash-template', 27, 'correct'),
    ('warehouse-sorter', 'trivy', 'gunicorn-smuggling', 17, 'correct'),
    ('portal-web', 'trivy', 'semver-redos', 15, 'incorrect'),
    ('warehouse-api', 'trivy', 'spring4shell', 7, 'correct'),
    ('portal-web', 'trivy', 'react2shell', 1, 'correct'),
)

#: Review cases of the AI reviews that could not decide, handed out by Tansy:
#: (project, scanner, item, days ago, owner, due in days or None for the usual two weeks)
ASSIGNMENTS = (
    ('parcel-api', 'semgrep', 'sql-format', 23, JUNIPER, None),         # the one that is late
    ('parcel-api', 'semgrep', 'xml-external-entity', 2, BARNABY, 6),
    ('warehouse-sorter', 'semgrep', 'subprocess-shell', 2, INES, None),
    ('warehouse-api', 'semgrep', 'sql-format', 1, INES, 4),
)

#: (project, scanner, item, days ago, by, resolution)
RESOLUTIONS = (
    ('warehouse-sorter', 'semgrep', 'subprocess-shell', 1, INES,
     'Checked: the lane comes from a fixed list of the belt controller. It stays open until the shell call is gone.'),
)

#: Tracker issues: (project, scanner, item, days ago, by). Open or closed follows from the finding.
ISSUES = (
    ('parcel-api', 'trivy', 'log4shell', 151, ODO),
    ('office-hr-portal', 'gitleaks', 'hr-cloud-key', 150, DILARA),
    ('warehouse-api', 'trivy', 'text4shell', 140, INES),
    ('parcel-label-service', 'dependency-check', 'text4shell', 130, BARNABY),
    ('parcel-api', 'trivy', 'snakeyaml-deserialise', 120, JUNIPER),
    ('portal-web', 'trivy', 'next-middleware', 104, ELIF),
    ('office-reports', 'trivy', 'pyyaml-load', 90, MERT),
    ('warehouse-scanner-app', 'trivy', 'minimist-pollution', 80, INES),
    ('portal-notify', 'gitleaks', 'webhook-url', 77, ELIF),
    ('warehouse-sorter', 'trivy', 'pillow-eval', 70, INES),
    ('parcel-label-service', 'dependency-check', 'commons-io-dos', 60, ODO),
    ('office-billing', 'grype', 'expat-overflow', 51, MERT),
    ('office-reports', 'trivy', 'werkzeug-debugger', 50, DILARA),
    ('parcel-api', 'trivy', 'jackson-nesting', 45, JUNIPER),
    ('office-billing', 'grype', 'log4shell', 38, MERT),
    ('portal-web', 'trivy', 'lodash-template', 27, WREN),
    ('parcel-tracking-web', 'trivy', 'lodash-template', 25, JUNIPER),
    ('parcel-tracking-web', 'zap', 'reflected-xss', 24, BARNABY),
    ('parcel-label-service', 'dependency-check', 'snakeyaml-deserialise', 23, JUNIPER),
    ('portal-bff', 'trivy', 'lodash-template', 20, ELIF),
    ('portal-bff', 'trivy', 'axios-ssrf', 19, ELIF),
    ('warehouse-sorter', 'trivy', 'jinja-attribute', 19, INES),
    ('warehouse-scanner-app', 'trivy', 'lodash-template', 18, FERRIS),
    ('portal-web', 'trivy', 'semver-redos', 16, ELIF),
    ('warehouse-api', 'trivy', 'spring4shell', 8, INES),
    ('portal-web', 'trivy', 'react2shell', 2, ELIF),
)
#: The issue somebody closed in the tracker while its finding is still open: (project, scanner, item, days ago)
CLOSED_BY_HAND = ('portal-bff', 'trivy', 'lodash-template', 6)

#: The false alarm that is due for another look today (company.FALSE_POSITIVES): (project, scanner, item)
SECOND_LOOK = ('parcel-api', 'semgrep', 'sql-format-test')

#: How many days before the reset the licence policy was written (load.licence_policy leaves its audit rows at now).
POLICY_DAYS_AGO = 125


def fill(loader):
    """Everything above, oldest first. `loader` is the running load._Loader."""
    work = _Work(loader)
    work.guild_access()
    work.shared_account()
    work.false_alarms()
    work.open_cases()
    work.history()
    work.due_cases()
    work.issues()


class _Work:
    def __init__(self, loader):
        self.loader, self.session, self.today = loader, loader.db.session, loader.today
        self.service = loader.findings_service

    # -- finding things and people ------------------------------------------------------------------------------

    def finding(self, project, scanner, item):
        from deploy.demo.load import LoadError
        from models.native import NativeEnvironment, NativeFinding, NativeProject, NativeScanTool, NativeTest
        tool, environment = _STREAMS[scanner]
        query = (self.session.query(NativeFinding)
                 .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                 .join(NativeScanTool, NativeTest.scan_tool_id == NativeScanTool.id)
                 .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
                 .join(NativeProject, NativeEnvironment.product_id == NativeProject.id)
                 .filter(NativeProject.name == project, NativeEnvironment.name == environment,
                         NativeScanTool.name == tool))
        if item in catalog.VULNERABILITIES:
            entry = catalog.VULNERABILITIES[item]
            query = query.filter(NativeFinding.cve == entry['cve'], NativeFinding.component_name.in_(
                (entry['package'], entry['package'].split(':', 1)[-1])))
        elif item in catalog.CODE_RULES:
            query = query.filter(NativeFinding.file_path == catalog.CODE_RULES[item]['file'])
        elif item in company.SECRETS:
            query = query.filter(NativeFinding.file_path == company.SECRETS[item][2])
        elif item in company.ALERTS:
            query = query.filter(NativeFinding.title == company.ALERTS[item][1])
        else:
            query = query.filter(NativeFinding.component_name == company.LICENCES[item][0],
                                 NativeFinding.license_name == company.LICENCES[item][2])
        found = query.order_by(NativeFinding.id).all()
        if len(found) != 1:
            raise LoadError(f'{len(found)} findings for {item} of {scanner} in {project}, not one')
        return found[0]

    def moment(self, days_ago, number):
        """A time in the working day (UTC, as the database keeps it), different for each `number`."""
        return datetime.combine(self.today - timedelta(days=days_ago), time(6 + number * 5 % 9, number * 17 % 60))

    def person(self, key):
        from utils.audit import human_actor
        user = self.loader.users[key]
        return user, human_actor(user)

    @staticmethod
    def after(when, start, what):
        from deploy.demo.load import LoadError
        if start is None or when <= start.replace(tzinfo=None):
            raise LoadError(f'{what} would have happened before it could')

    # -- who may work on what -----------------------------------------------------------------------------------

    def guild_access(self):
        """The Security Guild reviews findings of every Project, so it has access to every Project."""
        from models.native import NativeProjectTeam
        for project, product_name in self.loader.projects.values():
            if product_name in company.PRODUCT_PEOPLE:
                self.session.add(NativeProjectTeam(
                    product_id=project.id, team_id=self.loader.teams['Security Guild'].id, access_level='developer',
                    granted_by=self.loader.users[TANSY].id))
        self.session.commit()

    def shared_account(self):
        """The shared account's row with its grants. The sign-in finds the row by its Keycloak id, which only an earlier
        sign-in tells (seed.read_carried): a made-up id would have to be linked by e-mail, and the sign-in refuses that
        for an address Keycloak does not call verified. So after a first load the account has no Project until the next
        reset. What visitors before left on the row (language, last window) is not kept."""
        from models.dashboard import User
        from models.native import NativeProductMember
        from utils.roles import MANAGER
        known = self.loader.carried.get('shared')
        if not known:
            return
        visitor = User(known['id'], known.get('name') or 'Demo Visitor', known['email'])
        visitor.role = MANAGER
        visitor.keycloak_subject = known.get('keycloak_subject')
        visitor.last_login = known.get('last_login')
        self.session.add(visitor)
        for name in SHARED_PRODUCTS:
            self.session.add(NativeProductMember(
                product_type_id=self.loader.products[name].id, user_id=visitor.id, access_level='developer',
                granted_by=self.loader.users[TANSY].id))
        self.session.commit()

    # -- what they did ------------------------------------------------------------------------------------------

    def false_alarms(self):
        """What the pages write around the decisions load.py makes through the services: the audit entry of a false
        positive (its counter on the Profile), and the day on which the licence policy was set."""
        from models.dashboard import AuditLog
        from services import oss_licence_policy_service
        from utils.audit import log_action
        for project, scanner, item, days_ago, by, reason in company.FALSE_POSITIVES:
            finding = self.finding(project, scanner, item)
            when = datetime.combine(self.today - timedelta(days=days_ago), time(10))
            with backdate.happened(self.session, when):
                log_action('mark_false_positive', target_type='finding', target_id=finding.id,
                           detail=f'Marked finding #{finding.id} as FP: {reason}', actor=self.person(by)[1],
                           session=self.session, commit=False)
        self.session.query(AuditLog).filter(
            AuditLog.target_type == oss_licence_policy_service.TARGET_TYPE, AuditLog.user_id.isnot(None)).update(
            {'timestamp': datetime.combine(self.today - timedelta(days=POLICY_DAYS_AGO), time(9))},
            synchronize_session=False)
        self.session.commit()

    def open_cases(self):
        """The case the application opens when an AI review cannot decide (ai_review_service)."""
        from models.dashboard import AIReview
        from services import review_case_service as cases
        self.cases = {}
        for review in self.session.query(AIReview).filter_by(verdict='needs_review').order_by(AIReview.id).all():
            when = review.created_at
            due = when.date() + timedelta(days=cases.DEFAULT_DUE_DAYS[cases.TYPE_NEEDS_REVIEW])
            with backdate.happened(self.session, when):
                case = cases.open_case(
                    self.session, review.finding_id, cases.TYPE_NEEDS_REVIEW,
                    'Auto-triage could not decide and asked for manual review.', detail=review.reasoning,
                    source_ref=f'review:{review.id}', due_date=due)
            self.cases[case.finding_id] = case

    def history(self):
        steps = [(entry[3], self.note, entry) for entry in NOTES]
        steps += [(entry[3], self.decide, entry) for entry in DECISIONS]
        steps += [(entry[3], self.assess, entry) for entry in ASSESSMENTS]
        steps += [(entry[3], self.assign, entry) for entry in ASSIGNMENTS]
        steps += [(entry[3], self.resolve, entry) for entry in RESOLUTIONS]
        dated = [(self.moment(days_ago, number), number, step, entry)
                 for number, (days_ago, step, entry) in enumerate(steps)]
        for when, _number, step, entry in sorted(dated, key=lambda row: row[:2]):
            finding = self.finding(*entry[:3])
            self.after(when, finding.created, f'{step.__name__} on {entry[2]} in {entry[0]}')
            step(when, finding, *entry[4:])

    def note(self, when, finding, by, text):
        from deploy.demo.load import LoadError
        from utils.audit import log_action
        with backdate.happened(self.session, when):
            if not self.service.add_finding_note(finding.id, text, self.loader.native_ids[by]):
                raise LoadError(f'a note of {by} was not written')
            log_action('note_add', target_type='finding', target_id=finding.id,
                       detail=f'Added note to finding #{finding.id}', actor=self.person(by)[1], session=self.session,
                       commit=False)

    def decide(self, when, finding, by, status, value, reason):
        from deploy.demo.load import LoadError
        from models.native import NativeFindingObservation
        from services.finding_state_service import transition_finding_status
        if status == 'verified':
            seen = self.session.query(func.max(NativeFindingObservation.observed_at)).filter_by(
                finding_id=finding.id).scalar()
            self.after(when, seen, f'verifying finding {finding.title!r}')
        user, actor = self.person(by)
        with backdate.happened(self.session, when, finding=finding):
            done, message = transition_finding_status(
                self.session, finding.id, status, value, actor=actor, actor_email=user.email, actor_name=user.name,
                reason=reason, dojo_service=self.service)
            if not done:
                raise LoadError(f'{status} of {finding.title!r} was not recorded: {message}')

    def assess(self, when, finding, assessment):
        from deploy.demo.load import LoadError
        from models.dashboard import AIReview
        from utils.audit import log_action
        review = self.session.query(AIReview).filter_by(finding_id=finding.id).one_or_none()
        if review is None:
            raise LoadError(f'no AI review of {finding.title!r} to assess')
        self.after(when, review.created_at, f'assessing the review of {finding.title!r}')
        user, actor = self.person(TANSY)
        with backdate.happened(self.session, when):
            review.human_assessment, review.assessed_by_email, review.assessed_at = assessment, user.email, when
            log_action('assess_ai_review', target_type='ai_review', target_id=review.id,
                       detail=f"Assessed AI review #{review.id} for finding #{finding.id} as '{assessment}'",
                       actor=actor, session=self.session, commit=False)

    def case_of(self, finding):
        from deploy.demo.load import LoadError
        if finding.id not in self.cases:
            raise LoadError(f'no review case for {finding.title!r}')
        return self.cases[finding.id]

    def assign(self, when, finding, owner, due_in):
        from services import review_case_service as cases
        case = self.case_of(finding)
        due = None if due_in is None else self.today + timedelta(days=due_in)
        with backdate.happened(self.session, when, case=case):
            cases.assign_case(self.session, case.id, owner_id=self.loader.native_ids[owner],
                              actor=self.person(TANSY)[1], due_date=due)

    def resolve(self, when, finding, by, resolution):
        from deploy.demo.load import LoadError
        from services import review_case_service as cases
        case = self.case_of(finding)
        with backdate.happened(self.session, when, case=case):
            if cases.resolve_case(self.session, case.id, resolution=resolution, actor_id=self.loader.native_ids[by],
                                  actor=self.person(by)[1]) is None:
                raise LoadError(f'the review case of {finding.title!r} was not closed')

    def due_cases(self):
        """The two reminders the nightly sweep (review_case_service.run_daily_sweeps) would open in the morning: a risk
        acceptance that ends soon, and a false alarm somebody wanted to look at again."""
        from deploy.demo.load import LoadError
        from models.native import NativeFalsePositive, NativeFalsePositiveFinding
        from services import review_case_service as cases
        finding = self.finding(*SECOND_LOOK)
        bundle = (self.session.query(NativeFalsePositive)
                  .join(NativeFalsePositiveFinding,
                        NativeFalsePositiveFinding.false_positive_id == NativeFalsePositive.id)
                  .filter(NativeFalsePositiveFinding.finding_id == finding.id).one())
        bundle.review_date = self.today
        self.session.commit()
        opened = [cases.sync_due_risk_acceptance_revalidations(self.session, today=self.today, commit=True)['cases'],
                  cases.sync_due_false_positive_reviews(self.session, today=self.today, commit=True)['cases']]
        if not all(opened):
            raise LoadError(f'the reminders were not opened: {opened}')

    # -- the tracker --------------------------------------------------------------------------------------------

    def settle_lifecycle(self):
        """What the uploads and decisions queued for the trackers is owed to nobody while no issue exists. Settled
        before the first issue is written, so the delivery job never has a reason to look for a tracker."""
        from services.issue_delivery_service import retire_unlinked_lifecycle_obligations
        while retire_unlinked_lifecycle_obligations(self.session):
            pass

    def issues(self):
        from deploy.demo.load import LoadError
        from models.dashboard import LINK_LINKED, IssueLink
        from services.findings_service import FindingsService
        from services.issue_audit_detail import finding_phrase, url_tail
        from services.issue_drift_service import drifted_links
        from utils.audit import log_action
        self.settle_lifecycle()
        names = sorted(self.loader.projects)
        last_read = datetime.combine(self.today - timedelta(days=1), time(21, 40))
        numbers = {}
        for index, entry in enumerate(ISSUES):
            project, scanner, item, days_ago, by = entry
            finding = self.finding(project, scanner, item)
            when = self.moment(days_ago, index)
            self.after(when, finding.created, f'the issue for {item} in {project}')
            # The next free number of a tracker project that other work uses as well.
            number = numbers.get(project, 40 + names.index(project) * 37) + 3 + index % 5
            numbers[project] = number
            path = f"{project.split('-')[0]}/{project}"
            address = f'https://git.example.com/{path}/-/issues/{number}'
            closed_at = None
            if not FindingsService.is_robust_active(finding):
                if finding.mitigated is None:
                    raise LoadError(f'{item} in {project} is neither open nor fixed: it gets no issue')
                closed_at = finding.mitigated.replace(tzinfo=None) + timedelta(minutes=8)
                self.after(closed_at, when, f'closing the issue for {item} in {project}')
            state = 'closed' if closed_at else 'opened'
            link = IssueLink(
                finding_id=finding.id, tracker_type='gitlab', tracker_project_ref=path, issue_number=str(number),
                issue_url=address, gitlab_issue_iid=number, gitlab_issue_url=address,
                tracker_issue_id=str(7000 + index * 13), link_state=LINK_LINKED, status=state, created_at=when,
                closed_at=closed_at, tracker_state=state, tracker_state_at=last_read, tracker_state_source='poll',
                tracker_state_changed_at=closed_at or when)
            if (project, scanner, item) == CLOSED_BY_HAND[:3]:
                link.tracker_state = 'closed'
                link.tracker_state_changed_at = self.moment(CLOSED_BY_HAND[3], index)
            about = finding_phrase(finding.id, self.service.get_finding_by_id(finding.id))
            with backdate.happened(self.session, when):
                self.session.add(link)
                log_action('issue_create', target_type='finding', target_id=finding.id,
                           detail=f'Created gitlab issue #{number} in {path} for {about}{url_tail(address)}',
                           actor=self.person(by)[1], session=self.session, commit=False)
        if drifted_links(self.session, today=self.today):
            raise LoadError('an issue does not follow its finding: the nightly sync would look for a tracker')
