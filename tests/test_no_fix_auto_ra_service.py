import os
import sys
import unittest
from datetime import date, datetime, timezone, timedelta
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models.dashboard import AuditLog, FindingClassification, SystemSetting, User
from models.native import (
    NativeEnvironment,
    NativeFinding,
    NativeNoFixAutoRA,
    NativePackageRegistry,
    NativePackageRegistryRoute,
    NativeProduct,
    NativeProject,
    NativeRiskAcceptance,
    NativeRiskAcceptanceFinding,
    NativeScanTool,
    NativeTest,
)
from services.findings_service import FindingsService
from services.no_fix_auto_ra_service import (
    _check_registry,
    _clean_version_string,
    _perform_no_fix_check,
    _probe_registries_for_ecosystem,
    _probe_maven_group_for_ecosystem,
    create_no_fix_risk_acceptance,
    get_no_fix_auto_ra_summary,
    is_no_fix_eligible,
    reopen_no_fix_finding,
    resolve_ecosystem_and_package,
    trigger_no_fix_check,
)
from services.registry_clients import RegistryCheckResult

from sqlalchemy import text

from tests import pg_support


class TestNoFixAutoRAService(unittest.TestCase):
    @classmethod
    def setUpClass(cls):

        pg_support.reset_schema()
        os.environ["DISABLE_SCHEDULER"] = "1"
        os.environ["VALKEY_URL"] = ""
        os.environ["REDIS_URL"] = ""
        os.environ["CACHE_REDIS_URL"] = ""

        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = False
        cls.client = cls.app.test_client()
        cls.ctx = cls.app.app_context()
        cls.ctx.push()

        from models import db as _db
        cls.db = _db

        # Build hierarchy
        pt = NativeProduct(name="Type A")
        cls.db.session.add(pt); cls.db.session.flush()
        prod = NativeProject(name="Prod A", prod_type_id=pt.id)
        cls.db.session.add(prod); cls.db.session.flush()
        env = NativeEnvironment(name="dev", product_id=prod.id)
        cls.db.session.add(env); cls.db.session.flush()
        tool = NativeScanTool(name="Trivy Scan")
        cls.db.session.add(tool); cls.db.session.flush()
        cls.test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        cls.db.session.add(cls.test); cls.db.session.flush()

        cls.admin_user = User(id="admin_no_fix_test", name="Admin User", email="admin@test.com")
        cls.admin_user.role = "admin"
        cls.plain_user = User(id="plain_no_fix_test", name="Plain User", email="user@test.com")
        cls.plain_user.role = "user"
        cls.db.session.add_all([cls.admin_user, cls.plain_user])
        cls.db.session.commit()

        cls.dojo_service = FindingsService(cls.db.session)

    # Lifecycle-14: a registry's "latest version" is no longer read as the
    # CVE's fix status. A check now needs authoritative advisory evidence before
    # it can conclude anything, so these tests state what the advisory says
    # instead of letting a version number imply it. The default is the case they
    # were written for: an advisory covering this exact package that names no
    # patched version — a confirmed no-fix.
    # Round 2: a `package_match` flag and an empty `affected_packages` are no
    # longer enough. The classifier now requires an entry for THIS ecosystem and
    # THIS package whose vulnerable range actually contains the installed
    # version, plus a real fetched-at. These helpers build that.
    GITHUB_ECOSYSTEM = {'pypi': 'pip', 'npm': 'npm', 'maven': 'maven', 'nuget': 'nuget'}

    @classmethod
    def _advisory_envelope(cls, entries):
        from datetime import datetime as _dt, timezone as _tz
        return {
            'source': 'github_advisory_database', 'lookup_status': 'found',
            'package_match': True, 'advisory_ids': ['GHSA-test'], 'advisory_urls': [],
            'affected_packages': entries, 'machine_verified_package_mismatch': False,
            'fetched_at': _dt.now(_tz.utc).isoformat(),
        }

    @classmethod
    def _advisory_no_fix_for(cls, cve=None, ecosystem=None, package_name=None, **kw):
        """A covering advisory entry for whatever package is being asked about,
        naming no patched version — the confirmed no-fix case these tests assume."""
        return cls._advisory_envelope([{
            'ecosystem': cls.GITHUB_ECOSYSTEM.get(ecosystem, ecosystem),
            'name': package_name,
            # Always covers the installed version; these tests are not about
            # range membership.
            'vulnerable_version_range': '>= 0',
            'first_patched_version': None,
        }])

    @classmethod
    def _advisory_with_patch(cls, package_name='test-pkg', patched_version='99.0.0',
                             ecosystem='pypi'):
        """An advisory that names a patched version for this exact package."""
        return cls._advisory_envelope([{
            'ecosystem': cls.GITHUB_ECOSYSTEM.get(ecosystem, ecosystem),
            'name': package_name,
            'vulnerable_version_range': '< ' + patched_version,
            'first_patched_version': patched_version,
        }])

    def _expect_fix_available(self, package_name='test-pkg', patched_version='99.0.0',
                              ecosystem='pypi'):
        """A newer release only counts as a fix when an advisory says it fixes
        THIS CVE. Tests that expect reopen/fix_available say so explicitly."""
        self.advisory_stub = self._advisory_with_patch(package_name, patched_version, ecosystem)

    def setUp(self):
        self.client = self.app.test_client()

        # Per-test advisory stub; see the note above. Tests about the fix/no-fix
        # decision call _expect_fix_available(); the rest keep the default and
        # go on testing what they were written to test.
        self.advisory_stub = self._advisory_no_fix_for
        # A dict for the common case; a callable when a test needs a different
        # answer per package (an advisory that patches one dependency says
        # nothing about another).
        self._advisory_patcher = patch(
            'services.advisory_evidence_service.collect_advisory_evidence',
            side_effect=lambda *a, **kw: (self.advisory_stub(*a, **kw)
                                          if callable(self.advisory_stub)
                                          else self.advisory_stub))
        self._advisory_patcher.start()
        self.addCleanup(self._advisory_patcher.stop)

        # Round 2 also requires that a named patched version be provably
        # published, and the ONLY accepted proof is the registry answering that
        # the version exists. The production probe talks to a registry; these
        # tests must not, so it is stubbed to confirm. What happens when the
        # probe cannot confirm is exercised directly in
        # tests/test_lifecycle_14_no_fix_evidence.py, where no registry is
        # involved at all.
        self._publication_patcher = patch(
            'services.no_fix_auto_ra_service._publication_checker',
            return_value=lambda version: True)
        self._publication_patcher.start()
        self.addCleanup(self._publication_patcher.stop)

    def _login_as(self, user):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(user.id)
            sess["_fresh"] = True

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()
    def tearDown(self):
        self.db.session.rollback()
        # Clean up per-test artifacts.
        #
        # One TRUNCATE ... CASCADE rather than a hand-ordered list of DELETEs:
        # eight tables carry a foreign key to n_finding and the list here named
        # only the ones this file writes directly, so `DELETE FROM n_finding`
        # failed outright as soon as a test left a note behind. SQLite did not
        # enforce those references, so the incomplete list looked correct.
        # CASCADE clears the dependents by definition, which is what keeps this
        # from having to be updated every time a new child table appears.
        #
        # Deliberately NOT `RESTART IDENTITY`: the sequences have to keep
        # advancing, for exactly the reason described below -- reusing ids is
        # what lets a stale ORM object collide with a fresh row.
        tables = ', '.join(model.__table__.name for model in (
            NativeFinding, NativeNoFixAutoRA, NativePackageRegistryRoute,
            NativePackageRegistry, NativeRiskAcceptance, FindingClassification,
            AuditLog))
        self.db.session.execute(text(f'TRUNCATE {tables} CASCADE'))
        self.db.session.query(SystemSetting).filter(
            SystemSetting.key.like('PACKAGE_REGISTRY_%')
        ).delete(synchronize_session=False)
        self.db.session.commit()
        # The bulk deletes above only ever named the tables a test in this file
        # touches directly — anything reachable only through an ORM
        # relationship (a cascade-loaded collection, a lazy backref) can be
        # left behind in the identity map, pointing at a row that is now gone.
        # SQLite reuses a deleted table's rowids from 1 once it is empty (no
        # AUTOINCREMENT keyword), so the next test's _create_finding() gets the
        # very id a stale object still claims — "Identity map already had an
        # identity ... replacing it" on the next flush, and a later
        # DetachedInstanceError when something still holds the stale instance.
        # Reproduced by running this file after
        # test_lifecycle_23_bulk_cascade_delete.py's registry-route test, which
        # happens to shift GC timing enough to keep a stale object alive long
        # enough to collide. expunge_all() makes every test start against an
        # empty identity map regardless of what got left holding a reference.
        self.db.session.expunge_all()
        # setUpClass built cls.test/admin_user/plain_user once and every test
        # reads them; expunge_all() detaches those too, so without this the
        # very next test's self.test.id raises DetachedInstanceError.
        # merge(load=False) re-attaches them from their already-loaded state
        # rather than re-querying — they were not modified by the test that
        # just ran.
        cls = type(self)
        cls.test = self.db.session.merge(cls.test, load=False)
        cls.admin_user = self.db.session.merge(cls.admin_user, load=False)
        cls.plain_user = self.db.session.merge(cls.plain_user, load=False)

    def _create_finding(self, **kwargs):
        defaults = {
            'test_id': self.test.id,
            'title': 'Vulnerability in test-pkg',
            'severity': 'High',
            'active': True,
            'component_name': 'test-pkg',
            'component_version': '1.0.0',
            'tags': ['sca'],
            'mitigation': '',
            'risk_level': 'high',
            # Lifecycle-14: a no-fix acceptance claims this VULNERABILITY has no
            # fix, which can only be established from an advisory — and an
            # advisory can only be looked up by CVE. A finding with no CVE now
            # resolves to 'unknown' and is never auto-accepted, so a fixture
            # without one would block these tests for the wrong reason.
            'cve': 'CVE-2024-0001',
            'date': date.today(),
        }
        defaults.update(kwargs)
        f = NativeFinding(**defaults)
        self.db.session.add(f)
        self.db.session.commit()
        return f

    # -----------------------------------------------------------------------
    # 1. is_no_fix_eligible
    # -----------------------------------------------------------------------

    def test_eligible_finding_passes_all_gates(self):
        f = self._create_finding(tags=['sca'], mitigation='', component_version='1.0.0', risk_level='high')
        eligible, reason, _ = is_no_fix_eligible(f, session=self.db.session)
        self.assertTrue(eligible)
        self.assertEqual(reason, "")

    def test_ineligible_non_sca(self):
        f = self._create_finding(tags=['sast'], mitigation='', component_version='1.0.0')
        eligible, reason, _ = is_no_fix_eligible(f, session=self.db.session)
        self.assertFalse(eligible)
        self.assertIn("not classified as SCA", reason)

    def test_trivy_os_package_is_never_eligible(self):
        f = self._create_finding(
            tags=['trivy', 'sca', 'os-package'], mitigation='',
            component_name='linux-libc-dev', component_version='6.1.177-1',
        )
        eligible, reason, _ = is_no_fix_eligible(f, session=self.db.session)
        self.assertFalse(eligible)
        self.assertIn('Operating-system packages', reason)

    def test_stored_trivy_sca_finding_on_an_os_target_is_never_eligible(self):
        """ADV-23-F2: stored before the parser wrote `os-package`: `sca` alone, the OS in the target."""
        f = self._create_finding(
            tags=['trivy', 'sca'], mitigation='', file_path='reg/app:1 (amazon 2023.12.20260727 (Amazon Linux))',
            component_name='glibc', component_version='2.34-1.amzn2023',
        )
        eligible, reason, _ = is_no_fix_eligible(f, session=self.db.session)
        self.assertFalse(eligible)
        self.assertIn('Operating-system packages', reason)

    def test_trivy_library_finding_is_still_eligible(self):
        f = self._create_finding(tags=['trivy', 'sca'], mitigation='', file_path='package-lock.json',
                                 component_name='lodash', component_version='4.17.20')
        eligible, reason, _ = is_no_fix_eligible(f, session=self.db.session)
        self.assertTrue(eligible)
        self.assertEqual(reason, "")

    @patch('services.no_fix_auto_ra_service._check_registry')
    def test_the_check_of_a_stored_os_row_only_marks_the_tracking_row(self, mock_check):
        """The sweep keeps the row (status `ineligible`, reason, a re-check date) and writes nothing else."""
        from models.native import NativeRiskAcceptance
        f = self._create_finding(
            tags=['trivy', 'sca'], mitigation='', file_path='reg/app:1 (amazon 2023.12.20260727 (Amazon Linux))',
            component_name='glibc', component_version='2.34-1.amzn2023')
        # The state a row reaches when the daily retry's registry probe has named a same-named library (the retry
        # pass itself does not ask eligibility; the recheck pass that follows does, and this is that pass).
        row = NativeNoFixAutoRA(finding_id=f.id, ecosystem='pypi', package_name='glibc',
                                installed_version='2.34-1.amzn2023', status='pending')
        self.db.session.add(row)
        self.db.session.commit()
        ras_before = self.db.session.query(NativeRiskAcceptance).count()

        _perform_no_fix_check(self.db.session, row, self.dojo_service)

        self.db.session.refresh(row)
        self.db.session.refresh(f)
        self.assertEqual(row.status, 'ineligible')
        self.assertIn('Operating-system packages', row.skip_reason)
        self.assertIsNotNone(row.next_check_at)
        self.assertIsNone(row.risk_acceptance_id)
        self.assertEqual(self.db.session.query(NativeRiskAcceptance).count(), ras_before)
        self.assertEqual((f.active, f.risk_accepted), (True, False))
        mock_check.assert_not_called()

    def test_cyclonedx_os_package_is_never_eligible(self):
        """PARSE-12 follow-up: the CycloneDX parser tags a deb, rpm or apk component `os-package` (it was `sca`, and its
        `cyclonedx` tag counts as SCA here), so an SBOM's OS package leaves this lifecycle as a Trivy one does."""
        f = self._create_finding(
            tags=['cyclonedx', 'os-package'], mitigation='',
            component_name='libc6', component_version='2.35-0ubuntu3.5',
        )
        eligible, reason, _ = is_no_fix_eligible(f, session=self.db.session)
        self.assertFalse(eligible)
        self.assertIn('Operating-system packages', reason)

    def test_cyclonedx_library_is_still_eligible(self):
        f = self._create_finding(tags=['cyclonedx', 'sca'], mitigation='', component_version='1.0.0',
                                 risk_level='high')
        eligible, reason, _ = is_no_fix_eligible(f, session=self.db.session)
        self.assertTrue(eligible)
        self.assertEqual(reason, "")

    def test_eligible_via_finding_classification(self):
        f = self._create_finding(tags=[], mitigation='', component_version='1.0.0')
        c = FindingClassification(finding_id=f.id, source_type='package')
        self.db.session.add(c)
        self.db.session.commit()

        eligible, _, _ = is_no_fix_eligible(f, session=self.db.session)
        self.assertTrue(eligible)

    def _get_or_create_tool(self, name):
        tool = self.db.session.query(NativeScanTool).filter_by(name=name).first()
        if not tool:
            tool = NativeScanTool(name=name)
            self.db.session.add(tool)
            self.db.session.flush()
        return tool

    def test_eligible_via_auto_classification_fallback(self):
        """When no FindingClassification row exists, auto-classify by scan tool name."""
        tool = self._get_or_create_tool("Dependency Check Scan")
        test_dc = NativeTest(environment_id=self.test.environment_id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test_dc); self.db.session.flush()

        f = NativeFinding(
            test_id=test_dc.id,
            title="DC Finding Without Tags Or Classification Row",
            severity="High",
            active=True,
            tags=[],  # No 'sca' tag
            mitigation="",
            component_name="org.springframework:spring-core",
            component_version="5.1.8.RELEASE",
            # Built inline rather than through _create_finding, so it needs the
            # same scored risk_level: the shared threat-intel gate refuses an
            # UNSCORED finding, which would fail this test for the wrong reason.
            risk_level="high",
        )
        self.db.session.add(f); self.db.session.commit()

        # Ensure NO FindingClassification row exists
        c_before = self.db.session.query(FindingClassification).filter_by(finding_id=f.id).first()
        self.assertIsNone(c_before)

        eligible, reason, _ = is_no_fix_eligible(f, session=self.db.session)
        self.assertTrue(eligible)
        self.assertEqual(reason, "")

        # Verify function is strictly read-only and did NOT persist a row
        c_after = self.db.session.query(FindingClassification).filter_by(finding_id=f.id).first()
        self.assertIsNone(c_after)

    def test_ineligible_when_auto_classification_returns_os(self):
        """When no FindingClassification row exists and auto-classify returns 'os', remain ineligible."""
        tool = self._get_or_create_tool("Trivy OS Scan")
        test_os = NativeTest(environment_id=self.test.environment_id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test_os); self.db.session.flush()

        f = NativeFinding(
            test_id=test_os.id,
            title="Debian libssl vulnerability",
            severity="Medium",
            active=True,
            tags=[],  # No 'sca' tag
            mitigation="",
            file_path="/var/lib/dpkg/status",
            component_name="libssl1.1",
            component_version="1.1.1n-0+deb11u5",
        )
        self.db.session.add(f); self.db.session.commit()

        eligible, reason, _ = is_no_fix_eligible(f, session=self.db.session)
        self.assertFalse(eligible)
        self.assertIn("not classified as SCA", reason)

    def test_ineligible_when_explicit_os_classification_row_exists(self):
        """An explicit 'os' FindingClassification row takes precedence over auto-classification."""
        tool = self._get_or_create_tool("Dependency Check Scan")
        test_dc = NativeTest(environment_id=self.test.environment_id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test_dc); self.db.session.flush()

        f = NativeFinding(
            test_id=test_dc.id,
            title="Manual Override to OS",
            severity="Medium",
            active=True,
            tags=[],
            mitigation="",
            component_name="curl",
            component_version="7.74.0-1.3+deb11u11",
        )
        self.db.session.add(f); self.db.session.flush()
        c = FindingClassification(finding_id=f.id, source_type='os')
        self.db.session.add(c); self.db.session.commit()

        eligible, reason, _ = is_no_fix_eligible(f, session=self.db.session)
        self.assertFalse(eligible)
        self.assertIn("not classified as SCA", reason)

    def test_ineligible_mitigation_present(self):
        f = self._create_finding(tags=['sca'], mitigation='Upgrade to 1.0.1', component_version='1.0.0')
        eligible, reason, _ = is_no_fix_eligible(f, session=self.db.session)
        self.assertFalse(eligible)
        self.assertIn("Mitigation instructions/version already provided", reason)

    def test_ineligible_snyk_with_mitigation_no_network_call(self):
        f = self._create_finding(tags=['snyk', 'sca'], mitigation="Upgrade to ['1.0.1']", component_version='1.0.0')
        with patch('services.no_fix_auto_ra_service._check_registry') as mock_check:
            eligible, reason, _ = is_no_fix_eligible(f, session=self.db.session)
            self.assertFalse(eligible)
            self.assertIn("Snyk finding has mitigation data present", reason)
            mock_check.assert_not_called()

    def test_ineligible_missing_component_version(self):
        f = self._create_finding(tags=['sca'], mitigation='', component_version='')
        eligible, reason, _ = is_no_fix_eligible(f, session=self.db.session)
        self.assertFalse(eligible)
        self.assertIn("Missing component version", reason)

    def test_ineligible_urgent_risk_level_guardrail(self):
        f = self._create_finding(tags=['sca'], mitigation='', component_version='1.0.0', risk_level='urgent')
        eligible, reason, _ = is_no_fix_eligible(f, session=self.db.session)
        self.assertFalse(eligible)
        self.assertIn("Urgent risk level findings cannot be auto risk-accepted", reason)

    def test_eligible_dependency_check_boilerplate_mitigation(self):
        """DC generic boilerplate string must be treated as empty mitigation."""
        f = self._create_finding(
            tags=['sca', 'dependency-check'],
            mitigation="Update io.netty:netty-transport:4.1.130.Final to at least the version recommended in the description",
            component_version="4.1.130.Final",
            risk_level="high"
        )
        eligible, reason, _ = is_no_fix_eligible(f, session=self.db.session)
        self.assertTrue(eligible)
        self.assertEqual(reason, "")

        # Also test Spring-Core sample
        f2 = self._create_finding(
            tags=['sca'],
            mitigation="Update org.springframework:spring-core:5.1.8.RELEASE to at least the version recommended in the description",
            component_version="5.1.8.RELEASE",
            risk_level="high"
        )
        eligible2, reason2, _ = is_no_fix_eligible(f2, session=self.db.session)
        self.assertTrue(eligible2)
        self.assertEqual(reason2, "")

    def test_ineligible_dependency_check_boilerplate_urgent_guardrail(self):
        """Even with DC boilerplate, urgent risk_level must remain ineligible."""
        f = self._create_finding(
            tags=['sca', 'dependency-check'],
            mitigation="Update org.springframework:spring-core:5.1.8.RELEASE to at least the version recommended in the description",
            component_version="5.1.8.RELEASE",
            risk_level="urgent"
        )
        eligible, reason, _ = is_no_fix_eligible(f, session=self.db.session)
        self.assertFalse(eligible)
        self.assertIn("Urgent risk level findings cannot be auto risk-accepted", reason)

    def test_ineligible_genuine_human_mitigation(self):
        """Genuine mitigation instructions must NOT match the boilerplate regex."""
        f = self._create_finding(
            tags=['sca'],
            mitigation="Upgrade to spring-core 5.3.18 or later, see GHSA-xxxx",
            component_version="5.1.8.RELEASE",
            risk_level="high"
        )
        eligible, reason, _ = is_no_fix_eligible(f, session=self.db.session)
        self.assertFalse(eligible)
        self.assertIn("Mitigation instructions/version already provided", reason)

    def test_eligible_empty_and_none_mitigation(self):
        """Empty string and None mitigation values pass gate (b)."""
        f_empty = self._create_finding(tags=['sca'], mitigation="", component_version="1.0.0")
        eligible, _, _ = is_no_fix_eligible(f_empty, session=self.db.session)
        self.assertTrue(eligible)

        f_none = self._create_finding(tags=['sca'], mitigation=None, component_version="1.0.0")
        eligible, _, _ = is_no_fix_eligible(f_none, session=self.db.session)
        self.assertTrue(eligible)

    # -----------------------------------------------------------------------
    # 2. resolve_ecosystem_and_package
    # -----------------------------------------------------------------------

    # 2. resolve_ecosystem_and_package
    # -----------------------------------------------------------------------

    def test_resolve_purl_hints_priority(self):
        f = self._create_finding(component_name='reportlab')
        eco, pkg, ver = resolve_ecosystem_and_package(f, purl_ecosystem='pypi')
        self.assertEqual(eco, 'pypi')
        self.assertEqual(pkg, 'reportlab')
        self.assertIsNone(ver)

        f_npm = self._create_finding(component_name='core')
        eco, pkg, ver = resolve_ecosystem_and_package(f_npm, purl_ecosystem='npm', purl_namespace='@angular')
        self.assertEqual(eco, 'npm')
        self.assertEqual(pkg, '@angular/core')
        self.assertIsNone(ver)

        f_maven = self._create_finding(component_name='log4j-core')
        eco, pkg, ver = resolve_ecosystem_and_package(f_maven, purl_ecosystem='maven', purl_namespace='org.apache.logging.log4j')
        self.assertEqual(eco, 'maven')
        self.assertEqual(pkg, 'org.apache.logging.log4j:log4j-core')
        self.assertIsNone(ver)

    def test_resolve_uses_persisted_parser_tags_on_daily_retry(self):
        f = self._create_finding(
            component_name='shared-logging-logback-opentelemetry',
            tags=['dependency-check', 'sca', 'ecosystem:maven', 'purl-namespace:com.example.northwind'],
        )
        eco, pkg, ver = resolve_ecosystem_and_package(f)
        self.assertEqual(eco, 'maven')
        self.assertEqual(pkg, 'com.example.northwind:shared-logging-logback-opentelemetry')
        self.assertIsNone(ver)

    def test_resolve_fallback_heuristics(self):
        f_scoped = self._create_finding(component_name='@types/node')
        eco, pkg, ver = resolve_ecosystem_and_package(f_scoped)
        self.assertEqual(eco, 'npm')
        self.assertEqual(pkg, '@types/node')
        self.assertIsNone(ver)

        f_colon = self._create_finding(component_name='org.springframework:spring-core')
        eco, pkg, ver = resolve_ecosystem_and_package(f_colon)
        self.assertEqual(eco, 'maven')
        self.assertEqual(pkg, 'org.springframework:spring-core')
        self.assertIsNone(ver)

        f_req = self._create_finding(component_name='flask', file_path='/app/requirements.txt')
        eco, pkg, ver = resolve_ecosystem_and_package(f_req)
        self.assertEqual(eco, 'pypi')
        self.assertEqual(pkg, 'flask')
        self.assertIsNone(ver)

        f_npm_manifest = self._create_finding(component_name='express', file_path='/app/package.json')
        eco, pkg, ver = resolve_ecosystem_and_package(f_npm_manifest)
        self.assertEqual(eco, 'npm')
        self.assertEqual(pkg, 'express')
        self.assertIsNone(ver)

    def test_resolve_ambiguous_returns_none(self):
        f = self._create_finding(component_name='commons-io', file_path='/app/unknown/path')
        eco, pkg, ver = resolve_ecosystem_and_package(f)
        self.assertIsNone(eco)
        self.assertIsNone(pkg)
        self.assertIsNone(ver)

    def test_resolve_shaded_jar_maven(self):
        f = self._create_finding(
            component_name='hive-jdbc-4.2.0-standalone.jar (shaded:org.apache.commons:commons-lang3)',
            file_path='/app/lib/hive-jdbc.jar'
        )
        eco, pkg, ver = resolve_ecosystem_and_package(f)
        self.assertEqual(eco, 'maven')
        self.assertEqual(pkg, 'org.apache.commons:commons-lang3')
        self.assertIsNone(ver)

    def test_resolve_pipe_separated_shaded_jar_with_version_override(self):
        """Regression (graphql-java): split shaded string across name and version with space after shaded:"""
        f = self._create_finding(
            component_name='graphql-java-230521-nf-execution.jar (shaded: com.google.guava:guava',
            component_version='30.0-jre)'
        )
        eco, pkg, ver = resolve_ecosystem_and_package(f)
        self.assertEqual(eco, 'maven')
        self.assertEqual(pkg, 'com.google.guava:guava')
        self.assertEqual(ver, '30.0-jre')

    def test_resolve_camunda_spin_shaded_jar_with_version_override(self):
        """Regression (camunda-spin): shaded jackson-databind with version override."""
        f = self._create_finding(
            component_name='camunda-spin-dataformat-all-1.22.0.jar (shaded: com.fasterxml.jackson.core:jackson-databind',
            component_version='2.17.0)'
        )
        eco, pkg, ver = resolve_ecosystem_and_package(f)
        self.assertEqual(eco, 'maven')
        self.assertEqual(pkg, 'com.fasterxml.jackson.core:jackson-databind')
        self.assertEqual(ver, '2.17.0')

    def test_resolve_webjar_name_and_version_extraction(self):
        """Regression (swagger-ui WebJar): extract bare package name and version from .jar filename."""
        f = self._create_finding(
            component_name='swagger-ui-5.32.2.jar',
            component_version=' swagger-ui-es-bundle.js'
        )
        eco, pkg, ver = resolve_ecosystem_and_package(f)
        self.assertIsNone(eco)
        self.assertIsNone(pkg)
        self.assertEqual(ver, '5.32.2')

    def test_resolve_spaces_and_parentheses_returns_none(self):
        f1 = self._create_finding(component_name='apache tomcat (embedded) 9.0', file_path='pom.xml')
        eco1, pkg1, _ = resolve_ecosystem_and_package(f1)
        self.assertIsNone(eco1)
        self.assertIsNone(pkg1)

        f2 = self._create_finding(component_name='some invalid name with space', file_path='requirements.txt')
        eco2, pkg2, _ = resolve_ecosystem_and_package(f2)
        self.assertIsNone(eco2)
        self.assertIsNone(pkg2)

    def test_resolve_percent_encoded_npm_and_pypi(self):
        f_npm = self._create_finding(component_name='%40babel%2Fcore')
        eco_npm, pkg_npm, _ = resolve_ecosystem_and_package(f_npm)
        self.assertEqual(eco_npm, 'npm')
        self.assertEqual(pkg_npm, '@babel/core')

        with patch('requests.get') as mock_get:
            mock_get.return_value.status_code = 200
            mock_get.return_value.json.return_value = {"dist-tags": {"latest": "7.24.0"}}
            res = _check_registry(eco_npm, pkg_npm, '7.20.0')
            self.assertTrue(res.ok)
            self.assertEqual(res.latest_version, "7.24.0")
            mock_get.assert_called_once()
            called_url = mock_get.call_args[0][0]
            self.assertEqual(called_url, "https://registry.npmjs.org/@babel%2Fcore")
            self.assertNotIn("%2540", called_url)

    def test_resolve_pypi_extras_syntax(self):
        f1 = self._create_finding(component_name='examplepkg[smb,s3,azure-blob]', file_path='requirements.txt')
        eco1, pkg1, _ = resolve_ecosystem_and_package(f1)
        self.assertEqual(eco1, 'pypi')
        self.assertEqual(pkg1, 'examplepkg')

        f2 = self._create_finding(component_name='examplepkg%5Bsmb%2Cs3%2Cazure-blob%5D', file_path='requirements.txt')
        eco2, pkg2, _ = resolve_ecosystem_and_package(f2)
        self.assertEqual(eco2, 'pypi')
        self.assertEqual(pkg2, 'examplepkg')

        f3 = self._create_finding(component_name='celery[redis]')
        eco3, pkg3, _ = resolve_ecosystem_and_package(f3, purl_ecosystem='pypi')
        self.assertEqual(eco3, 'pypi')
        self.assertEqual(pkg3, 'celery')

    @patch('services.no_fix_auto_ra_service.nuget_version_exists')
    @patch('services.no_fix_auto_ra_service.npm_version_exists')
    @patch('services.no_fix_auto_ra_service.pypi_version_exists')
    def test_probe_registries_pypi_only(self, mock_pypi, mock_npm, mock_nuget):
        mock_pypi.return_value = True
        mock_npm.return_value = False
        mock_nuget.return_value = False

        eco, pkg = _probe_registries_for_ecosystem("litellm", "1.91.1")
        self.assertEqual(eco, 'pypi')
        self.assertEqual(pkg, 'litellm')

    @patch('services.no_fix_auto_ra_service.nuget_version_exists')
    @patch('services.no_fix_auto_ra_service.npm_version_exists')
    @patch('services.no_fix_auto_ra_service.pypi_version_exists')
    def test_probe_registries_npm_only(self, mock_pypi, mock_npm, mock_nuget):
        mock_pypi.return_value = False
        mock_npm.return_value = True
        mock_nuget.return_value = False

        eco, pkg = _probe_registries_for_ecosystem("axios", "1.10.0")
        self.assertEqual(eco, 'npm')
        self.assertEqual(pkg, 'axios')

    @patch('services.no_fix_auto_ra_service.nuget_version_exists')
    @patch('services.no_fix_auto_ra_service.npm_version_exists')
    @patch('services.no_fix_auto_ra_service.pypi_version_exists')
    def test_probe_registries_npm_lowercases_package_name(self, mock_pypi, mock_npm, mock_nuget):
        """Uppercase npm package name (e.g. DOMPurify) must be resolved and stored as lowercase."""
        mock_pypi.return_value = False
        mock_npm.return_value = True
        mock_nuget.return_value = False

        eco, pkg = _probe_registries_for_ecosystem("DOMPurify", "3.2.6")
        self.assertEqual(eco, 'npm')
        self.assertEqual(pkg, 'dompurify')
        mock_npm.assert_called_once_with('DOMPurify', '3.2.6')

    @patch('services.no_fix_auto_ra_service.nuget_version_exists')
    @patch('services.no_fix_auto_ra_service.npm_version_exists')
    @patch('services.no_fix_auto_ra_service.pypi_version_exists')
    def test_probe_registries_nuget_only(self, mock_pypi, mock_npm, mock_nuget):
        mock_pypi.return_value = False
        mock_npm.return_value = False
        mock_nuget.return_value = True

        eco, pkg = _probe_registries_for_ecosystem("Newtonsoft.Json", "13.0.3")
        self.assertEqual(eco, 'nuget')
        self.assertEqual(pkg, 'Newtonsoft.Json')

    @patch('services.no_fix_auto_ra_service.nuget_version_exists')
    @patch('services.no_fix_auto_ra_service.npm_version_exists')
    @patch('services.no_fix_auto_ra_service.pypi_version_exists')
    def test_probe_registries_collision_both_exist_returns_none(self, mock_pypi, mock_npm, mock_nuget):
        """Exact version exists on multiple registries must return None to avoid guessing."""
        mock_pypi.return_value = True
        mock_npm.return_value = True
        mock_nuget.return_value = False

        eco, pkg = _probe_registries_for_ecosystem("ambiguous-pkg", "1.0.0")
        self.assertIsNone(eco)
        self.assertIsNone(pkg)

    @patch('services.no_fix_auto_ra_service.nuget_version_exists')
    @patch('services.no_fix_auto_ra_service.npm_version_exists')
    @patch('services.no_fix_auto_ra_service.pypi_version_exists')
    def test_probe_registries_neither_exists_returns_none(self, mock_pypi, mock_npm, mock_nuget):
        mock_pypi.return_value = False
        mock_npm.return_value = False
        mock_nuget.return_value = False

        eco, pkg = _probe_registries_for_ecosystem("unknown-pkg", "1.0.0")
        self.assertIsNone(eco)
        self.assertIsNone(pkg)

    @patch('services.no_fix_auto_ra_service.nuget_version_exists')
    @patch('services.no_fix_auto_ra_service.npm_version_exists')
    @patch('services.no_fix_auto_ra_service.pypi_version_exists')
    def test_probe_registries_does_not_guess_when_one_registry_is_unavailable(self, mock_pypi, mock_npm, mock_nuget):
        mock_pypi.return_value = True
        mock_npm.return_value = None
        mock_nuget.return_value = False

        eco, pkg = _probe_registries_for_ecosystem('collision-risk', '1.0.0')

        self.assertIsNone(eco)
        self.assertIsNone(pkg)

    @patch('services.no_fix_auto_ra_service.nuget_version_exists')
    @patch('services.no_fix_auto_ra_service.npm_version_exists')
    @patch('services.no_fix_auto_ra_service.pypi_version_exists')
    def test_probe_registries_cleans_pypi_extras_syntax(self, mock_pypi, mock_npm, mock_nuget):
        mock_pypi.return_value = True
        mock_npm.return_value = False
        mock_nuget.return_value = False

        eco, pkg = _probe_registries_for_ecosystem("googleapis-common-protos[grpc]", "1.75.0")
        self.assertEqual(eco, 'pypi')
        self.assertEqual(pkg, 'googleapis-common-protos')
        mock_pypi.assert_called_once_with('googleapis-common-protos', '1.75.0')
        mock_npm.assert_called_once_with('googleapis-common-protos[grpc]', '1.75.0')
        mock_nuget.assert_called_once_with('googleapis-common-protos[grpc]', '1.75.0')

    @patch('services.no_fix_auto_ra_service.nuget_version_exists')
    @patch('services.no_fix_auto_ra_service.npm_version_exists')
    @patch('services.no_fix_auto_ra_service.pypi_version_exists')
    def test_probe_registries_echarts_version_disambiguation(self, mock_pypi, mock_npm, mock_nuget):
        """When package name exists in multiple but exact version only in npm, resolve to npm."""
        mock_npm.return_value = True
        mock_pypi.return_value = False
        mock_nuget.return_value = False

        eco, pkg = _probe_registries_for_ecosystem("echarts", "5.6.0")
        self.assertEqual(eco, 'npm')
        self.assertEqual(pkg, 'echarts')
        mock_npm.assert_called_once_with('echarts', '5.6.0')
        mock_pypi.assert_called_once_with('echarts', '5.6.0')
        mock_nuget.assert_called_once_with('echarts', '5.6.0')

    def test_clean_version_string_helper(self):
        self.assertEqual(_clean_version_string("1.8.2.min"), "1.8.2")
        self.assertEqual(_clean_version_string("4.17.21"), "4.17.21")
        self.assertEqual(_clean_version_string("3.0.0.slim.js"), "3.0.0")
        self.assertEqual(_clean_version_string("2.1.0.esm"), "2.1.0")
        self.assertEqual(_clean_version_string("1.0.0.prod.js"), "1.0.0")
        self.assertEqual(_clean_version_string(""), "")
        self.assertIsNone(_clean_version_string(None))

    @patch('services.no_fix_auto_ra_service.nuget_version_exists')
    @patch('services.no_fix_auto_ra_service.npm_version_exists')
    @patch('services.no_fix_auto_ra_service.pypi_version_exists')
    def test_probe_registries_cleans_version_suffix_jquery(self, mock_pypi, mock_npm, mock_nuget):
        """Regression (jquery): version string '1.8.2.min' cleaned to '1.8.2' for registry probing."""
        mock_pypi.return_value = False
        mock_npm.return_value = True
        mock_nuget.return_value = False

        eco, pkg = _probe_registries_for_ecosystem("jquery", "1.8.2.min")
        self.assertEqual(eco, 'npm')
        self.assertEqual(pkg, 'jquery')
        mock_npm.assert_called_once_with('jquery', '1.8.2')
        mock_pypi.assert_called_once_with('jquery', '1.8.2')
        mock_nuget.assert_called_once_with('jquery', '1.8.2')

    @patch('services.no_fix_auto_ra_service.find_maven_group')
    def test_probe_maven_group_for_ecosystem_success(self, mock_maven):
        mock_maven.return_value = "org.apache.tomcat.embed"
        eco, pkg = _probe_maven_group_for_ecosystem("tomcat-embed-core", "10.1.55")
        self.assertEqual(eco, 'maven')
        self.assertEqual(pkg, "org.apache.tomcat.embed:tomcat-embed-core")
        mock_maven.assert_called_once_with("tomcat-embed-core", "10.1.55")

    @patch('services.no_fix_auto_ra_service.find_maven_group')
    def test_probe_maven_group_for_ecosystem_none(self, mock_maven):
        mock_maven.return_value = None
        eco, pkg = _probe_maven_group_for_ecosystem("ambiguous-artifact", "1.0.0")
        self.assertIsNone(eco)
        self.assertIsNone(pkg)

    @patch('services.no_fix_auto_ra_service.check_nuget')
    def test_check_registry_nuget(self, mock_check_nuget):
        mock_check_nuget.return_value = RegistryCheckResult(ok=True, latest_version="13.0.3")
        res = _check_registry('nuget', 'Newtonsoft.Json', '12.0.1')
        self.assertTrue(res.ok)
        self.assertEqual(res.latest_version, "13.0.3")
        mock_check_nuget.assert_called_once_with('Newtonsoft.Json', '12.0.1')

    # -----------------------------------------------------------------------
    # 3. create_no_fix_risk_acceptance & reopen_no_fix_finding
    # -----------------------------------------------------------------------

    def test_create_no_fix_risk_acceptance_lifecycle(self):
        f = self._create_finding(active=True, risk_accepted=False)
        row = NativeNoFixAutoRA(
            finding_id=f.id,
            ecosystem='pypi',
            package_name='reportlab',
            installed_version='4.5.1',
            status='pending',
        )
        self.db.session.add(row)
        self.db.session.commit()

        ra = create_no_fix_risk_acceptance(self.db.session, row, self.dojo_service)
        self.assertIsNotNone(ra)
        self.assertEqual(ra.status, 'approved')
        self.assertEqual("Awaiting-fix acceptance (reportlab)", ra.name)
        self.assertEqual(ra.origin, "no_fix")

        # Finding status toggled
        self.db.session.refresh(f)
        self.assertTrue(f.risk_accepted)

        # Link exists
        link = self.db.session.query(NativeRiskAcceptanceFinding).filter_by(risk_acceptance_id=ra.id, finding_id=f.id).first()
        self.assertIsNotNone(link)

        # AuditLog written
        audit = self.db.session.query(AuditLog).filter_by(action='auto_risk_accept', target_id=str(ra.id)).first()
        self.assertIsNotNone(audit)

        # Tracking row updated
        self.assertEqual(row.status, 'active')
        self.assertEqual(row.risk_acceptance_id, ra.id)

    def test_reopen_no_fix_finding_preserves_link(self):
        f = self._create_finding(active=True, risk_accepted=False)
        row = NativeNoFixAutoRA(
            finding_id=f.id,
            ecosystem='pypi',
            package_name='reportlab',
            installed_version='4.5.1',
            status='pending',
        )
        self.db.session.add(row)
        self.db.session.commit()

        ra = create_no_fix_risk_acceptance(self.db.session, row, self.dojo_service)
        self.assertEqual(row.status, 'active')

        # Now reopen when 4.5.2 is published
        reopen_no_fix_finding(self.db.session, row, self.dojo_service, new_version='4.5.2')

        self.db.session.refresh(f)
        self.assertFalse(f.risk_accepted)
        self.assertTrue(f.active)

        db_ra = self.db.session.get(NativeRiskAcceptance, ra.id)
        self.assertEqual(db_ra.status, 'rejected')
        self.assertIn("Fix 4.5.2 was published", db_ra.rejection_reason)

        # CRITICAL ASSERTION: Link must NOT be deleted
        link = self.db.session.query(NativeRiskAcceptanceFinding).filter_by(risk_acceptance_id=ra.id, finding_id=f.id).first()
        self.assertIsNotNone(link, "NativeRiskAcceptanceFinding link must remain preserved for audit retention")

        # Tracking row updated to reopened
        self.assertEqual(row.status, 'reopened')
        self.assertEqual(row.reopened_version, '4.5.2')
        self.assertIsNotNone(row.reopened_at)

    # -----------------------------------------------------------------------
    # 4. _perform_no_fix_check Scenarios
    # -----------------------------------------------------------------------

    @patch('services.no_fix_auto_ra_service._check_registry')
    def test_perform_check_no_newer_version_creates_ra(self, mock_check):
        mock_check.return_value = RegistryCheckResult(ok=True, latest_version=None)
        f = self._create_finding(active=True, risk_accepted=False)
        row = NativeNoFixAutoRA(
            finding_id=f.id,
            ecosystem='pypi',
            package_name='reportlab',
            installed_version='4.5.1',
            status='pending',
        )
        self.db.session.add(row)
        self.db.session.commit()

        _perform_no_fix_check(self.db.session, row, self.dojo_service)

        self.assertEqual(row.status, 'active')
        self.assertIsNotNone(row.risk_acceptance_id)

    @patch('services.no_fix_auto_ra_service._check_registry')
    @patch('services.package_registry_service.check_pypi_simple')
    def test_perform_check_routes_to_matching_private_registry(
        self, mock_private_check, mock_public_check
    ):
        mock_private_check.return_value = RegistryCheckResult(ok=True, latest_version=None)
        profile = NativePackageRegistry(
            name='Internal PyPI',
            ecosystem='pypi',
            protocol='pypi_simple',
            base_url='https://packages.example/simple/',
            auth_type='none',
            verify_tls=True,
            timeout_seconds=10,
            enabled=True,
        )
        self.db.session.add(profile)
        self.db.session.flush()
        self.db.session.add(NativePackageRegistryRoute(
            name='konggro private source',
            registry_id=profile.id,
            project_id=self.test.environment.product_id,
            ecosystem='pypi',
            match_type='exact',
            pattern='konggro',
            priority=100,
            fallback_policy='authoritative',
            enabled=True,
        ))
        finding = self._create_finding(
            active=True,
            risk_accepted=False,
            component_name='konggro',
            component_version='0.2.14',
            file_path='requirements.txt',
        )
        row = NativeNoFixAutoRA(
            finding_id=finding.id,
            ecosystem='pypi',
            package_name='konggro',
            installed_version='0.2.14',
            status='pending',
        )
        self.db.session.add(row)
        self.db.session.commit()

        _perform_no_fix_check(self.db.session, row, self.dojo_service)

        self.assertEqual(row.status, 'active')
        self.assertEqual(row.registry_profile_id, profile.id)
        mock_private_check.assert_called_once()
        mock_public_check.assert_not_called()

    @patch('services.no_fix_auto_ra_service._check_registry')
    def test_perform_check_newer_version_exists_pending_row_no_ra(self, mock_check):
        mock_check.return_value = RegistryCheckResult(ok=True, latest_version='4.5.2')
        self._expect_fix_available('reportlab', '4.5.2')
        f = self._create_finding(active=True, risk_accepted=False)
        row = NativeNoFixAutoRA(
            finding_id=f.id,
            ecosystem='pypi',
            package_name='reportlab',
            installed_version='4.5.1',
            status='pending',
        )
        self.db.session.add(row)
        self.db.session.commit()

        _perform_no_fix_check(self.db.session, row, self.dojo_service)

        # Never became active -> no RA created
        self.assertIsNone(row.risk_acceptance_id)
        self.assertEqual(row.status, 'fix_available')

    # -- Review round 1, R2/R4: what a check writes down --------------------

    @patch('services.no_fix_auto_ra_service._check_registry')
    def test_a_failed_check_replaces_a_stale_confirmed_outcome(self, mock_check):
        """R4. The registry-failure path used to return before the classifier,
        so a row kept its old `confirmed_no_fix` outcome and its old evidence
        while `last_checked_at` moved forward — a check that never succeeded
        looked exactly like one that had just re-confirmed the acceptance."""
        import json
        mock_check.return_value = RegistryCheckResult(
            ok=False, latest_version=None, error='TLS handshake failed')
        f = self._create_finding(active=True, risk_accepted=False)
        row = NativeNoFixAutoRA(
            finding_id=f.id, ecosystem='pypi', package_name='reportlab',
            installed_version='4.5.1', status='pending',
            outcome='confirmed_no_fix', outcome_reason='an earlier successful check',
            outcome_evidence=json.dumps({'stored_at': '2020-01-01T00:00:00+00:00',
                                         'advisory_fetched_at': '2020-01-01T00:00:00+00:00'}),
        )
        self.db.session.add(row)
        self.db.session.commit()

        _perform_no_fix_check(self.db.session, row, self.dojo_service)

        self.assertEqual(row.outcome, 'check_failed')
        self.assertIn('TLS handshake failed', row.outcome_reason)
        evidence = json.loads(row.outcome_evidence)
        self.assertEqual(evidence['registry_error'], 'TLS handshake failed')
        # The previous evidence's own dates survive, so the record still shows
        # when the last successful lookup actually happened.
        self.assertEqual(evidence['superseded']['advisory_fetched_at'],
                         '2020-01-01T00:00:00+00:00')

    @patch('services.no_fix_auto_ra_service._check_registry')
    def test_a_failed_check_never_leaves_an_auto_acceptable_outcome(self, mock_check):
        from services import no_fix_outcome
        mock_check.return_value = RegistryCheckResult(
            ok=False, latest_version=None, error='timeout')
        f = self._create_finding(active=True, risk_accepted=False)
        row = NativeNoFixAutoRA(finding_id=f.id, ecosystem='pypi',
                                package_name='reportlab', installed_version='4.5.1',
                                status='pending')
        self.db.session.add(row)
        self.db.session.commit()

        _perform_no_fix_check(self.db.session, row, self.dojo_service)

        self.assertFalse(no_fix_outcome.may_auto_accept(row.outcome))
        self.assertIsNone(row.risk_acceptance_id)

    @patch('services.no_fix_auto_ra_service.reopen_no_fix_finding')
    @patch('services.no_fix_auto_ra_service._check_registry')
    def test_reopen_targets_the_verified_patch_not_the_registry_latest(
            self, mock_check, mock_reopen):
        """R2. `result.latest_version` is whatever the registry serves as newest
        — it may be a different release from the one the advisory says fixes
        this CVE. Telling someone to upgrade to the wrong target is worse than
        telling them nothing."""
        mock_check.return_value = RegistryCheckResult(ok=True, latest_version='9.9.9')
        self._expect_fix_available('reportlab', '4.5.2')
        f = self._create_finding(active=True, risk_accepted=True)
        ra = NativeRiskAcceptance(name='Auto RA: No Fix Available (reportlab 4.5.1)',
                                  status='approved')
        self.db.session.add(ra)
        self.db.session.flush()
        row = NativeNoFixAutoRA(
            finding_id=f.id, ecosystem='pypi', package_name='reportlab',
            installed_version='4.5.1', status='active', risk_acceptance_id=ra.id)
        self.db.session.add(row)
        self.db.session.commit()

        _perform_no_fix_check(self.db.session, row, self.dojo_service)

        mock_reopen.assert_called_once()
        self.assertEqual(mock_reopen.call_args.args[-1], '4.5.2')

    @patch('services.no_fix_auto_ra_service._check_registry')
    def test_perform_check_registry_error_on_initial_check(self, mock_check):
        mock_check.return_value = RegistryCheckResult(ok=False, latest_version=None, error="500 Server Error")
        f = self._create_finding(active=True, risk_accepted=False)
        row = NativeNoFixAutoRA(
            finding_id=f.id,
            ecosystem='pypi',
            package_name='reportlab',
            installed_version='4.5.1',
            status='pending',
        )
        self.db.session.add(row)
        self.db.session.commit()

        _perform_no_fix_check(self.db.session, row, self.dojo_service)

        self.assertEqual(row.status, 'check_failed')
        self.assertEqual(row.last_check_error, "500 Server Error")

    @patch('services.no_fix_auto_ra_service._check_registry')
    def test_perform_check_registry_error_on_active_row_remains_active(self, mock_check):
        mock_check.return_value = RegistryCheckResult(ok=True, latest_version=None)
        f = self._create_finding(active=True, risk_accepted=False)
        row = NativeNoFixAutoRA(
            finding_id=f.id,
            ecosystem='pypi',
            package_name='reportlab',
            installed_version='4.5.1',
            status='pending',
        )
        self.db.session.add(row)
        self.db.session.commit()

        create_no_fix_risk_acceptance(self.db.session, row, self.dojo_service)
        self.assertEqual(row.status, 'active')

        # Now simulate next check encountering network failure
        mock_check.return_value = RegistryCheckResult(ok=False, latest_version=None, error="Connection timeout")
        _perform_no_fix_check(self.db.session, row, self.dojo_service)

        self.assertEqual(row.status, 'active', "Active row must remain active during transient network failure")
        self.assertEqual(row.last_check_error, "Connection timeout")

    @patch('services.no_fix_auto_ra_service._check_registry')
    def test_pending_row_revalidates_urgent_guardrail_before_acceptance(self, mock_check):
        f = self._create_finding(active=True, risk_accepted=False, risk_level='high')
        row = NativeNoFixAutoRA(
            finding_id=f.id,
            ecosystem='pypi',
            package_name='reportlab',
            installed_version='4.5.1',
            status='pending',
        )
        self.db.session.add(row)
        self.db.session.commit()

        # Priority/KEV enrichment can change after dispatch but before the
        # asynchronous registry result is applied.
        f.risk_level = 'urgent'
        self.db.session.commit()
        _perform_no_fix_check(self.db.session, row, self.dojo_service)

        self.assertEqual(row.status, 'ineligible')
        self.assertIsNone(row.risk_acceptance_id)
        self.assertFalse(f.risk_accepted)
        mock_check.assert_not_called()

    @patch('services.no_fix_auto_ra_service._check_registry')
    def test_active_auto_ra_is_revoked_if_finding_becomes_urgent(self, mock_check):
        f = self._create_finding(active=True, risk_accepted=False, risk_level='high')
        row = NativeNoFixAutoRA(
            finding_id=f.id,
            ecosystem='pypi',
            package_name='reportlab',
            installed_version='4.5.1',
            status='pending',
        )
        self.db.session.add(row)
        self.db.session.commit()
        ra = create_no_fix_risk_acceptance(self.db.session, row, self.dojo_service)

        f.risk_level = 'urgent'
        self.db.session.commit()
        _perform_no_fix_check(self.db.session, row, self.dojo_service)

        self.db.session.refresh(ra)
        self.db.session.refresh(f)
        self.assertEqual(row.status, 'ineligible')
        self.assertEqual(ra.status, 'rejected')
        self.assertFalse(f.risk_accepted)
        self.assertTrue(f.active)
        mock_check.assert_not_called()

    @patch('services.no_fix_auto_ra_service._check_registry')
    def test_reopen_preserves_another_approved_risk_acceptance(self, mock_check):
        mock_check.return_value = RegistryCheckResult(ok=True, latest_version='4.5.2')
        self._expect_fix_available('reportlab', '4.5.2')
        f = self._create_finding(active=True, risk_accepted=False)
        row = NativeNoFixAutoRA(
            finding_id=f.id,
            ecosystem='pypi',
            package_name='reportlab',
            installed_version='4.5.1',
            status='pending',
        )
        self.db.session.add(row)
        self.db.session.commit()
        auto_ra = create_no_fix_risk_acceptance(self.db.session, row, self.dojo_service)

        manual_ra = NativeRiskAcceptance(name='Manual RA', status='approved')
        self.db.session.add(manual_ra)
        self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(
            risk_acceptance_id=manual_ra.id,
            finding_id=f.id,
        ))
        self.db.session.commit()

        _perform_no_fix_check(self.db.session, row, self.dojo_service)

        self.db.session.refresh(auto_ra)
        self.db.session.refresh(f)
        self.assertEqual(auto_ra.status, 'rejected')
        self.assertEqual(row.status, 'superseded')
        self.assertTrue(f.risk_accepted)
        self.assertFalse(f.active)

    @patch('services.no_fix_auto_ra_service._check_registry')
    def test_already_claimed_row_is_not_processed_twice(self, mock_check):
        f = self._create_finding(active=True, risk_accepted=False)
        row = NativeNoFixAutoRA(
            finding_id=f.id,
            ecosystem='pypi',
            package_name='reportlab',
            installed_version='4.5.1',
            status='checking',
        )
        self.db.session.add(row)
        self.db.session.commit()

        result = _perform_no_fix_check(self.db.session, row, self.dojo_service)

        self.assertIsNone(result)
        mock_check.assert_not_called()

    @patch('services.no_fix_auto_ra_service._check_registry')
    def test_perform_no_fix_check_cache_key_includes_version(self, mock_check):
        """Cache must not share result across different installed versions of the same package."""
        def check_side_effect(eco, pkg, ver):
            if ver == '1.0.0':
                return RegistryCheckResult(ok=True, latest_version='2.0.0')
            return RegistryCheckResult(ok=True, latest_version=None)

        mock_check.side_effect = check_side_effect
        f1 = self._create_finding(active=True, risk_accepted=False)
        r1 = NativeNoFixAutoRA(finding_id=f1.id, ecosystem='pypi', package_name='pkg-a', installed_version='1.0.0', status='pending')
        f2 = self._create_finding(active=True, risk_accepted=False)
        r2 = NativeNoFixAutoRA(finding_id=f2.id, ecosystem='pypi', package_name='pkg-a', installed_version='2.0.0', status='pending')
        self.db.session.add_all([r1, r2])
        self.db.session.commit()

        cache = {}
        res1 = _perform_no_fix_check(self.db.session, r1, self.dojo_service, cache=cache)
        res2 = _perform_no_fix_check(self.db.session, r2, self.dojo_service, cache=cache)

        self.assertEqual(res1.latest_version, '2.0.0')
        self.assertIsNone(res2.latest_version)
        self.assertEqual(len(cache), 2)

    # -----------------------------------------------------------------------
    # 5. FindingsService Query Enrichment & Template Badges
    # -----------------------------------------------------------------------

    def test_dojo_service_includes_active_no_fix_auto_ra(self):
        f1 = self._create_finding(title="Auto RA Finding")
        f2 = self._create_finding(title="Normal Finding")

        row1 = NativeNoFixAutoRA(
            finding_id=f1.id,
            ecosystem='npm',
            package_name='lodash',
            installed_version='4.17.20',
            status='active',
        )
        row2 = NativeNoFixAutoRA(
            finding_id=f2.id,
            ecosystem='pypi',
            package_name='flask',
            installed_version='2.0.0',
            status='check_failed',  # Not active
        )
        self.db.session.add_all([row1, row2])
        self.db.session.commit()

        # 1. get_findings_for_product
        findings = self.dojo_service.get_findings_for_product(self.test.environment.product.id)
        f_map = {f['id']: f for f in findings}
        self.assertIsNotNone(f_map[f1.id]['no_fix_auto_ra'])
        self.assertEqual(f_map[f1.id]['no_fix_auto_ra'].package_name, 'lodash')
        self.assertIsNone(f_map[f2.id]['no_fix_auto_ra'])

        # 2. get_all_findings
        all_findings = self.dojo_service.get_all_findings()
        all_f_map = {f['id']: f for f in all_findings}
        self.assertIsNotNone(all_f_map[f1.id]['no_fix_auto_ra'])
        self.assertIsNone(all_f_map[f2.id]['no_fix_auto_ra'])

        # 3. get_finding_by_id
        f1_detail = self.dojo_service.get_finding_by_id(f1.id)
        f2_detail = self.dojo_service.get_finding_by_id(f2.id)
        self.assertIsNotNone(f1_detail['no_fix_auto_ra'])
        self.assertIsNone(f2_detail['no_fix_auto_ra'])

    def test_template_badge_rendering(self):
        from flask import render_template_string
        row = NativeNoFixAutoRA(
            finding_id=1,
            ecosystem='pypi',
            package_name='reportlab',
            installed_version='4.5.1',
            status='active',
            last_checked_at=datetime.now(timezone.utc),
        )

        template_detail = """
        {% if finding.no_fix_auto_ra %}
        <span class="badge bg-warning text-dark ms-2">
            <i class="fa-solid fa-robot me-1"></i> Auto RA — No Fix Available
        </span>
        {% endif %}
        """
        html_with = render_template_string(template_detail, finding={'no_fix_auto_ra': row})
        html_without = render_template_string(template_detail, finding={'no_fix_auto_ra': None})
        self.assertIn("Auto RA — No Fix Available", html_with)
        self.assertNotIn("Auto RA — No Fix Available", html_without)

    # -----------------------------------------------------------------------
    # 6. Daily Recheck Job, Atomic Slot Claim & Notifications
    # -----------------------------------------------------------------------

    def test_claim_no_fix_daily_slot(self):
        from services.job_claim_service import claim_date
        today = date(2026, 8, 26)
        tomorrow = date(2026, 8, 27)

        # 1. First claim on today -> True
        self.assertTrue(claim_date(self.db.session, 'test_no_fix_claim', today))

        # 2. Second claim on today -> False
        self.assertFalse(claim_date(self.db.session, 'test_no_fix_claim', today))

        # 3. Next day claim -> True
        self.assertTrue(claim_date(self.db.session, 'test_no_fix_claim', tomorrow))

    @patch('services.no_fix_auto_ra_service._check_registry')
    def test_run_no_fix_daily_job_catchup_sweep(self, mock_check):
        from services.no_fix_auto_ra_service import run_no_fix_daily_job
        mock_check.return_value = RegistryCheckResult(ok=True, latest_version=None)

        # Create active SCA finding with no existing NativeNoFixAutoRA row
        f = self._create_finding(
            active=True, risk_accepted=False,
            component_name='requests', component_version='2.25.0',
            file_path='requirements.txt'
        )

        run_no_fix_daily_job(self.app)

        # Catch-up sweep should have created a row and auto-accepted the finding
        row = self.db.session.query(NativeNoFixAutoRA).filter_by(finding_id=f.id).first()
        self.assertIsNotNone(row)
        self.assertEqual(row.status, 'active')
        self.assertEqual(row.package_name, 'requests')
        self.assertEqual(row.ecosystem, 'pypi')

        self.db.session.refresh(f)
        self.assertTrue(f.risk_accepted)

    @patch('services.no_fix_auto_ra_service._check_registry')
    def test_run_no_fix_daily_job_bounds_catchup_discovery(self, mock_check):
        import services.no_fix_auto_ra_service as svc
        from services.no_fix_auto_ra_service import run_no_fix_daily_job
        # Lifecycle-15: the catch-up page size is a SettingsService-backed
        # value now, not a module constant; patch the resolver.
        real_setting = svc._no_fix_queue_setting
        self._setting_patcher = patch(
            'services.no_fix_auto_ra_service._no_fix_queue_setting',
            side_effect=lambda key, default=None: (
                1 if key == 'NO_FIX_CATCHUP_PAGE_SIZE' else real_setting(key, default)))
        self._setting_patcher.start()
        self.addCleanup(self._setting_patcher.stop)
        mock_check.return_value = RegistryCheckResult(ok=True, latest_version=None)

        first = self._create_finding(
            active=True,
            risk_accepted=False,
            component_name='requests',
            component_version='2.25.0',
            file_path='requirements.txt',
        )
        second = self._create_finding(
            active=True,
            risk_accepted=False,
            component_name='urllib3',
            component_version='1.26.0',
            file_path='requirements.txt',
        )

        run_no_fix_daily_job(self.app)

        tracked_ids = {
            row.finding_id for row in self.db.session.query(NativeNoFixAutoRA).all()
        }
        self.assertEqual(tracked_ids, {first.id})
        self.assertNotIn(second.id, tracked_ids)

    @patch('services.no_fix_auto_ra_service.npm_version_exists')
    @patch('services.no_fix_auto_ra_service.pypi_version_exists')
    @patch('services.no_fix_auto_ra_service._check_registry')
    @patch('services.no_fix_auto_ra_service.nuget_version_exists', return_value=False)
    def test_run_no_fix_daily_job_catchup_sweep_with_registry_probe(self, mock_nuget, mock_check_reg, mock_pypi, mock_npm):
        """When resolve_ecosystem_and_package returns (None, None), probe resolves ecosystem in sweep."""
        from services.no_fix_auto_ra_service import run_no_fix_daily_job
        mock_pypi.return_value = False
        mock_npm.return_value = True
        mock_check_reg.return_value = RegistryCheckResult(ok=True, latest_version=None)

        # Finding with ambiguous file_path and no tags
        tool = self._get_or_create_tool("Dependency Check Scan")
        test_dc = NativeTest(environment_id=self.test.environment_id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test_dc); self.db.session.flush()

        f = self._create_finding(
            test_id=test_dc.id,
            active=True,
            risk_accepted=False,
            component_name='axios',
            component_version='1.10.0',
            file_path='axios:1.10.0',  # Ambiguous path without manifest extension
            tags=[],
        )

        # Confirm resolve_ecosystem_and_package returns (None, None, None)
        eco_direct, pkg_direct, _ = resolve_ecosystem_and_package(f)
        self.assertIsNone(eco_direct)
        self.assertIsNone(pkg_direct)

        run_no_fix_daily_job(self.app)

        # Catch-up sweep should have probed, resolved npm, created row, and auto-accepted finding
        row = self.db.session.query(NativeNoFixAutoRA).filter_by(finding_id=f.id).first()
        self.assertIsNotNone(row)
        self.assertEqual(row.status, 'active')
        self.assertEqual(row.package_name, 'axios')
        self.assertEqual(row.ecosystem, 'npm')

        self.db.session.refresh(f)
        self.assertTrue(f.risk_accepted)

    @patch('services.no_fix_auto_ra_service._check_registry')
    def test_run_no_fix_daily_job_catchup_sweep_with_version_override_shaded_jar(self, mock_check_reg):
        """When resolve_ecosystem_and_package returns version_override, tracking row uses override version."""
        from services.no_fix_auto_ra_service import run_no_fix_daily_job
        mock_check_reg.return_value = RegistryCheckResult(ok=True, latest_version=None)

        tool = self._get_or_create_tool("Dependency Check Scan")
        test_dc = NativeTest(environment_id=self.test.environment_id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test_dc); self.db.session.flush()

        f = self._create_finding(
            test_id=test_dc.id,
            active=True,
            risk_accepted=False,
            component_name='graphql-java-230521-nf-execution.jar (shaded: com.google.guava:guava',
            component_version='30.0-jre)',
            file_path='/app/graphql-java.jar',
            tags=[],
        )

        run_no_fix_daily_job(self.app)

        row = self.db.session.query(NativeNoFixAutoRA).filter_by(finding_id=f.id).first()
        self.assertIsNotNone(row)
        self.assertEqual(row.status, 'active')
        self.assertEqual(row.ecosystem, 'maven')
        self.assertEqual(row.package_name, 'com.google.guava:guava')
        self.assertEqual(row.installed_version, '30.0-jre')

    @patch('services.no_fix_auto_ra_service.nuget_version_exists')
    @patch('services.no_fix_auto_ra_service.npm_version_exists')
    @patch('services.no_fix_auto_ra_service.pypi_version_exists')
    @patch('services.no_fix_auto_ra_service._check_registry')
    def test_run_no_fix_daily_job_catchup_sweep_with_webjar_extraction(self, mock_check_reg, mock_pypi, mock_npm, mock_nuget):
        """WebJar .jar name/version extraction followed by probe resolution on npm."""
        from services.no_fix_auto_ra_service import run_no_fix_daily_job
        mock_pypi.return_value = False
        mock_npm.return_value = True
        mock_nuget.return_value = False
        mock_check_reg.return_value = RegistryCheckResult(ok=True, latest_version=None)

        tool = self._get_or_create_tool("Dependency Check Scan")
        test_dc = NativeTest(environment_id=self.test.environment_id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test_dc); self.db.session.flush()

        f = self._create_finding(
            test_id=test_dc.id,
            active=True,
            risk_accepted=False,
            component_name='swagger-ui-5.32.2.jar',
            component_version=' swagger-ui-es-bundle.js',
            file_path='/root/.m2/repository/org/webjars/swagger-ui/5.32.2/swagger-ui-5.32.2.jar/META-INF/resources/webjars/swagger-ui/5.32.2/swagger-ui-es-bundle.js',
            tags=[],
        )

        run_no_fix_daily_job(self.app)

        row = self.db.session.query(NativeNoFixAutoRA).filter_by(finding_id=f.id).first()
        self.assertIsNotNone(row)
        self.assertEqual(row.status, 'active')
        self.assertEqual(row.ecosystem, 'npm')
        self.assertEqual(row.package_name, 'swagger-ui')
        self.assertEqual(row.installed_version, '5.32.2')

    @patch('services.no_fix_auto_ra_service.find_maven_group')
    @patch('services.no_fix_auto_ra_service.nuget_version_exists')
    @patch('services.no_fix_auto_ra_service.npm_version_exists')
    @patch('services.no_fix_auto_ra_service.pypi_version_exists')
    @patch('services.no_fix_auto_ra_service._check_registry')
    def test_run_no_fix_daily_job_probe_fallback_to_maven(self, mock_check_reg, mock_pypi, mock_npm, mock_nuget, mock_maven):
        """When PyPI/npm/NuGet probe fails, search Maven Central as fallback."""
        from services.no_fix_auto_ra_service import run_no_fix_daily_job
        mock_pypi.return_value = False
        mock_npm.return_value = False
        mock_nuget.return_value = False
        mock_maven.return_value = "org.apache.tomcat.embed"
        mock_check_reg.return_value = RegistryCheckResult(ok=True, latest_version=None)

        tool = self._get_or_create_tool("Dependency Check Scan")
        test_dc = NativeTest(environment_id=self.test.environment_id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test_dc); self.db.session.flush()

        f = self._create_finding(
            test_id=test_dc.id,
            active=True,
            risk_accepted=False,
            component_name='tomcat-embed-core',
            component_version='10.1.55',
            file_path='tomcat-embed-core:10.1.55',
            tags=[],
        )

        run_no_fix_daily_job(self.app)

        row = self.db.session.query(NativeNoFixAutoRA).filter_by(finding_id=f.id).first()
        self.assertIsNotNone(row)
        self.assertEqual(row.status, 'active')
        self.assertEqual(row.package_name, 'org.apache.tomcat.embed:tomcat-embed-core')
        self.assertEqual(row.ecosystem, 'maven')

        self.db.session.refresh(f)
        self.assertTrue(f.risk_accepted)

    @patch('services.no_fix_auto_ra_service._get_product_contacts')
    @patch('services.no_fix_auto_ra_service.send_no_fix_reopened')
    @patch('services.no_fix_auto_ra_service._check_registry')
    def test_run_no_fix_daily_job_reopen_and_notify(self, mock_check, mock_send, mock_contacts):
        from services.no_fix_auto_ra_service import run_no_fix_daily_job
        mock_contacts.return_value = [{'email': 'owner@example.com', 'name': 'Owner'}]
        # Registry returns newer version, and an advisory confirms it fixes
        # this CVE — a newer release alone is no longer read as a fix.
        mock_check.return_value = RegistryCheckResult(ok=True, latest_version='2.32.0')
        self._expect_fix_available('requests', '2.32.0')

        f = self._create_finding(active=True, risk_accepted=False, component_name='requests', component_version='2.25.0')
        row = NativeNoFixAutoRA(
            finding_id=f.id,
            ecosystem='pypi',
            package_name='requests',
            installed_version='2.25.0',
            status='active',
        )
        self.db.session.add(row)
        self.db.session.commit()

        # Create initial RA to test container status update
        ra = create_no_fix_risk_acceptance(self.db.session, row, self.dojo_service)

        run_no_fix_daily_job(self.app)

        self.db.session.refresh(row)
        self.db.session.refresh(f)
        self.db.session.refresh(ra)

        # Verify status transitions
        self.assertEqual(row.status, 'reopened')
        self.assertTrue(f.active)
        self.assertFalse(f.risk_accepted)
        self.assertEqual(ra.status, 'rejected')

        # Verify note was created
        notes = self.dojo_service.get_finding_notes(f.id)
        self.assertTrue(any('awaiting-fix acceptance ended' in n['entry'] for n in notes))

        # Verify notification was dispatched
        mock_send.assert_called_once()

    @patch('services.no_fix_auto_ra_service._check_registry')
    def test_run_no_fix_daily_job_recovers_check_failed_row(self, mock_check):
        from services.no_fix_auto_ra_service import run_no_fix_daily_job
        mock_check.return_value = RegistryCheckResult(ok=True, latest_version=None)

        f = self._create_finding(active=True, risk_accepted=False)
        row = NativeNoFixAutoRA(
            finding_id=f.id,
            ecosystem='pypi',
            package_name='reportlab',
            installed_version='4.5.1',
            status='check_failed',
            last_check_error='Connection timeout'
        )
        self.db.session.add(row)
        self.db.session.commit()

        run_no_fix_daily_job(self.app)

        self.db.session.refresh(row)
        self.assertEqual(row.status, 'active')
        self.assertIsNone(row.last_check_error)

    @patch('services.no_fix_auto_ra_service._get_product_contacts', return_value=[])
    @patch('services.no_fix_auto_ra_service.send_no_fix_reopened')
    @patch('services.no_fix_auto_ra_service._check_registry')
    def test_disabled_mode_rechecks_active_ra_without_creating_new_acceptances(
        self, mock_check, mock_send, mock_contacts
    ):
        from services.no_fix_auto_ra_service import run_no_fix_daily_job
        mock_check.return_value = RegistryCheckResult(ok=True, latest_version='4.5.2')
        # The advisory has to name THIS package; a patched version listed
        # against a different package says nothing about this one.
        self._expect_fix_available('reportlab', '4.5.2')

        active_finding = self._create_finding(active=True, risk_accepted=False)
        active_row = NativeNoFixAutoRA(
            finding_id=active_finding.id,
            ecosystem='pypi',
            package_name='reportlab',
            installed_version='4.5.1',
            status='pending',
        )
        self.db.session.add(active_row)
        self.db.session.commit()
        create_no_fix_risk_acceptance(self.db.session, active_row, self.dojo_service)

        untracked = self._create_finding(
            title='Must not be auto accepted while disabled',
            active=True,
            risk_accepted=False,
        )

        run_no_fix_daily_job(self.app, allow_new_acceptances=False)

        self.db.session.refresh(active_row)
        self.assertEqual(active_row.status, 'reopened')
        self.assertIsNone(
            self.db.session.query(NativeNoFixAutoRA).filter_by(finding_id=untracked.id).first()
        )

    @patch('services.no_fix_auto_ra_service._check_registry')
    @patch('services.no_fix_auto_ra_service.nuget_version_exists', return_value=False)
    @patch('services.no_fix_auto_ra_service.npm_version_exists')
    @patch('services.no_fix_auto_ra_service.pypi_version_exists')
    def test_run_no_fix_daily_job_deduplicates_and_concurrency(self, mock_pypi, mock_npm, mock_nuget, mock_check):
        """Multiple untracked findings for the same package/version probe registries only once."""
        from services.no_fix_auto_ra_service import run_no_fix_daily_job
        mock_pypi.return_value = True
        mock_npm.return_value = False
        mock_check.return_value = RegistryCheckResult(ok=True, latest_version=None)

        tool = self._get_or_create_tool("Dependency Check Scan")
        test_dc = NativeTest(environment_id=self.test.environment_id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test_dc); self.db.session.flush()

        # 3 distinct findings for same package & version
        f1 = self._create_finding(test_id=test_dc.id, component_name='litellm', component_version='1.91.1', file_path='litellm:1.91.1', tags=['sca'])
        f2 = self._create_finding(test_id=test_dc.id, component_name='litellm', component_version='1.91.1', file_path='litellm:1.91.1', tags=['sca'])
        f3 = self._create_finding(test_id=test_dc.id, component_name='litellm', component_version='1.91.1', file_path='litellm:1.91.1', tags=['sca'])

        run_no_fix_daily_job(self.app)

        # Probed only once for the deduplicated pair
        mock_pypi.assert_called_once_with('litellm', '1.91.1')
        mock_npm.assert_called_once_with('litellm', '1.91.1')

    @patch('services.no_fix_auto_ra_service._probe_maven_group_for_ecosystem', return_value=(None, None))
    @patch('services.no_fix_auto_ra_service.nuget_version_exists', return_value=False)
    @patch('services.no_fix_auto_ra_service.npm_version_exists')
    @patch('services.no_fix_auto_ra_service.pypi_version_exists')
    def test_run_no_fix_daily_job_creates_no_ecosystem_match_row(self, mock_pypi, mock_npm, mock_nuget, mock_maven):
        """Finding that fails both heuristic and probe creates status='no_ecosystem_match' row."""
        from services.no_fix_auto_ra_service import run_no_fix_daily_job
        mock_pypi.return_value = False
        mock_npm.return_value = False

        tool = self._get_or_create_tool("Dependency Check Scan")
        test_dc = NativeTest(environment_id=self.test.environment_id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test_dc); self.db.session.flush()

        f = self._create_finding(
            test_id=test_dc.id,
            component_name='unmatched-custom-artifact',
            component_version='0.9.1',
            file_path='unmatched-custom-artifact:0.9.1',
            tags=['sca']
        )

        run_no_fix_daily_job(self.app)

        row = self.db.session.query(NativeNoFixAutoRA).filter_by(finding_id=f.id).first()
        self.assertIsNotNone(row)
        self.assertEqual(row.status, 'no_ecosystem_match')
        self.assertEqual(row.ecosystem, 'unknown')
        self.assertIn("ecosystem could not be determined", row.last_check_error)

    @patch('services.no_fix_auto_ra_service._check_registry')
    @patch('services.no_fix_auto_ra_service.nuget_version_exists', return_value=False)
    @patch('services.no_fix_auto_ra_service.npm_version_exists')
    @patch('services.no_fix_auto_ra_service.pypi_version_exists')
    def test_run_no_fix_daily_job_retries_and_recovers_no_ecosystem_match(self, mock_pypi, mock_npm, mock_nuget, mock_check):
        """no_ecosystem_match rows are retried on daily sweep and graduate to pending/active if resolved."""
        from services.no_fix_auto_ra_service import run_no_fix_daily_job
        mock_pypi.return_value = False
        mock_npm.return_value = True
        mock_check.return_value = RegistryCheckResult(ok=True, latest_version=None)

        tool = self._get_or_create_tool("Dependency Check Scan")
        test_dc = NativeTest(environment_id=self.test.environment_id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test_dc); self.db.session.flush()

        f = self._create_finding(
            test_id=test_dc.id,
            component_name='axios',
            component_version='1.10.0',
            file_path='axios:1.10.0',
            tags=['sca']
        )
        row = NativeNoFixAutoRA(
            finding_id=f.id,
            ecosystem='unknown',
            package_name='axios',
            installed_version='1.10.0',
            status='no_ecosystem_match',
            last_check_error='Package not found on PyPI or npm; ecosystem could not be determined',
            last_checked_at=datetime.now(timezone.utc) - timedelta(days=8),
        )
        self.db.session.add(row)
        self.db.session.commit()

        run_no_fix_daily_job(self.app)

        self.db.session.refresh(row)
        self.assertEqual(row.status, 'active')
        self.assertEqual(row.ecosystem, 'npm')
        self.assertEqual(row.package_name, 'axios')

    @patch('services.no_fix_auto_ra_service._check_registry')
    @patch('services.no_fix_auto_ra_service.nuget_version_exists', return_value=False)
    @patch('services.no_fix_auto_ra_service.npm_version_exists')
    @patch('services.no_fix_auto_ra_service.pypi_version_exists')
    def test_run_no_fix_daily_job_deduplicates_no_ecosystem_match_retry_probes(self, mock_pypi, mock_npm, mock_nuget, mock_check):
        """Multiple no_ecosystem_match rows sharing a package/version probe registries only once."""
        from services.no_fix_auto_ra_service import run_no_fix_daily_job
        mock_pypi.return_value = False
        mock_npm.return_value = True
        mock_check.return_value = RegistryCheckResult(ok=True, latest_version=None)

        tool = self._get_or_create_tool("Dependency Check Scan")
        test_dc = NativeTest(environment_id=self.test.environment_id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test_dc); self.db.session.flush()

        rows = []
        for i in range(3):
            f = self._create_finding(
                test_id=test_dc.id,
                component_name='axios',
                component_version='1.10.0',
                file_path='axios:1.10.0',
                tags=['sca'],
            )
            row = NativeNoFixAutoRA(
                finding_id=f.id,
                ecosystem='unknown',
                package_name='axios',
                installed_version='1.10.0',
                status='no_ecosystem_match',
                last_check_error='Package not found on PyPI or npm; ecosystem could not be determined',
                last_checked_at=datetime.now(timezone.utc) - timedelta(days=8),
            )
            self.db.session.add(row)
            rows.append(row)
        self.db.session.commit()

        run_no_fix_daily_job(self.app)

        mock_pypi.assert_called_once_with('axios', '1.10.0')
        mock_npm.assert_called_once_with('axios', '1.10.0')
        for row in rows:
            self.db.session.refresh(row)
            self.assertEqual(row.status, 'active')
            self.assertEqual(row.ecosystem, 'npm')

    # -----------------------------------------------------------------------
    # 6. get_no_fix_auto_ra_summary & Dashboard Routes
    # -----------------------------------------------------------------------

    def test_get_no_fix_auto_ra_summary(self):
        # Create findings with various statuses
        f1 = self._create_finding(active=True, risk_accepted=True, title="Finding 1")
        r1 = NativeNoFixAutoRA(finding_id=f1.id, ecosystem='pypi', package_name='p1', installed_version='1.0', status='active')

        f2 = self._create_finding(active=True, risk_accepted=False, title="Finding 2")
        r2 = NativeNoFixAutoRA(finding_id=f2.id, ecosystem='npm', package_name='p2', installed_version='2.0', status='check_failed', last_check_error='HTTP 404')

        f3 = self._create_finding(active=True, risk_accepted=False, title="Finding 3")
        r3 = NativeNoFixAutoRA(finding_id=f3.id, ecosystem='maven', package_name='g:p3', installed_version='3.0', status='reopened', reopened_version='3.1', reopened_at=datetime.now(timezone.utc))

        f4 = self._create_finding(active=True, risk_accepted=False, title="Finding 4")
        r4 = NativeNoFixAutoRA(finding_id=f4.id, ecosystem='unknown', package_name='unmatched-pkg', installed_version='0.1.0', status='no_ecosystem_match', last_check_error='Package not found')

        self.db.session.add_all([r1, r2, r3, r4])
        self.db.session.commit()

        summary = get_no_fix_auto_ra_summary(self.db.session, limit=10)
        self.assertGreaterEqual(summary['counts']['active'], 1)
        self.assertGreaterEqual(summary['counts']['check_failed'], 1)
        self.assertGreaterEqual(summary['counts']['reopened'], 1)
        self.assertGreaterEqual(summary['counts']['no_ecosystem_match'], 1)

        # Verify check_failed row structure
        cf_matches = [r for r in summary['check_failed_rows'] if r['finding_id'] == f2.id]
        self.assertEqual(len(cf_matches), 1)
        self.assertEqual(cf_matches[0]['package_name'], 'p2')
        self.assertEqual(cf_matches[0]['last_check_error'], 'HTTP 404')

        # Verify reopened row structure
        ro_matches = [r for r in summary['recently_reopened_rows'] if r['finding_id'] == f3.id]
        self.assertEqual(len(ro_matches), 1)
        self.assertEqual(ro_matches[0]['reopened_version'], '3.1')

        # Verify active row structure
        act_matches = [r for r in summary['recently_active_rows'] if r['finding_id'] == f1.id]
        self.assertEqual(len(act_matches), 1)
        self.assertEqual(act_matches[0]['package_name'], 'p1')

        # Verify no_ecosystem_match row structure
        nem_matches = [r for r in summary['no_ecosystem_match_rows'] if r['finding_id'] == f4.id]
        self.assertEqual(len(nem_matches), 1)
        self.assertEqual(nem_matches[0]['package_name'], 'unmatched-pkg')

    def test_no_fix_auto_ra_dashboard_route_admin(self):
        self._login_as(self.admin_user)
        resp = self.client.get("/config/no-fix-auto-ra")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Dependency findings whose risk is accepted automatically while no fix exists", resp.data)

    def test_no_fix_auto_ra_dashboard_route_renders_with_populated_rows(self):
        """The empty-state route test above never exercises the per-row
        template loops (finding link, badges, etc.) since it runs against
        an empty table -- this seeds one row per status so the actual
        row-rendering path (including url_for('projects.finding_details', ...))
        gets hit and any template/endpoint-name error surfaces as a 500."""
        f1 = self._create_finding(active=True, risk_accepted=True, title="Active Finding")
        r1 = NativeNoFixAutoRA(finding_id=f1.id, ecosystem='pypi', package_name='p1', installed_version='1.0', status='active')
        f2 = self._create_finding(active=True, risk_accepted=False, title="Failed Finding")
        r2 = NativeNoFixAutoRA(finding_id=f2.id, ecosystem='npm', package_name='p2', installed_version='2.0', status='check_failed', last_check_error='HTTP 404')
        f3 = self._create_finding(active=True, risk_accepted=False, title="Reopened Finding")
        r3 = NativeNoFixAutoRA(finding_id=f3.id, ecosystem='maven', package_name='g:p3', installed_version='3.0', status='reopened', reopened_version='3.1', reopened_at=datetime.now(timezone.utc))
        self.db.session.add_all([r1, r2, r3])
        self.db.session.commit()

        self._login_as(self.admin_user)
        resp = self.client.get("/config/no-fix-auto-ra")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Active Finding", resp.data)
        self.assertIn(b"Failed Finding", resp.data)
        self.assertIn(b"Reopened Finding", resp.data)
        self.assertIn(f"/finding/{f1.id}".encode(), resp.data)

    def test_no_fix_auto_ra_dashboard_route_renders_with_no_ecosystem_match_rows(self):
        f = self._create_finding(active=True, risk_accepted=False, title="Unmatched Finding")
        r = NativeNoFixAutoRA(
            finding_id=f.id,
            ecosystem='unknown',
            package_name='my-custom-pkg',
            installed_version='1.0.0',
            status='no_ecosystem_match',
            last_check_error='Package not found on PyPI or npm; ecosystem could not be determined'
        )
        self.db.session.add(r)
        self.db.session.commit()

        self._login_as(self.admin_user)
        resp = self.client.get("/config/no-fix-auto-ra")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Ecosystem Not Determined", resp.data)
        self.assertIn(b"Unmatched Finding", resp.data)
        self.assertIn(f"/finding/{f.id}".encode(), resp.data)

    def test_no_fix_auto_ra_dashboard_route_unauthorized(self):
        self._login_as(self.plain_user)
        resp = self.client.get("/config/no-fix-auto-ra")
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/", resp.headers["Location"])

    @patch('services.job_claim_service.claim_date', return_value=True)
    @patch('services.settings_service.SettingsService.get', return_value='true')
    @patch('services.no_fix_auto_ra_service.run_no_fix_daily_job')
    def test_trigger_no_fix_sweep_route(self, mock_sweep, mock_setting, mock_claim):
        self._login_as(self.admin_user)
        resp = self.client.post("/config/no-fix-auto-ra/trigger-sweep")
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/config/no-fix-auto-ra", resp.headers["Location"])
        mock_claim.assert_called_once()

    @patch('services.no_fix_auto_ra_service.run_no_fix_daily_job')
    @patch('services.settings_service.SettingsService.get', return_value='false')
    def test_trigger_no_fix_sweep_refuses_when_disabled(self, mock_setting, mock_sweep):
        self._login_as(self.admin_user)
        resp = self.client.post("/config/no-fix-auto-ra/trigger-sweep")

        self.assertEqual(resp.status_code, 302)
        mock_sweep.assert_not_called()

    # -----------------------------------------------------------------------
    # 7. Digest Email & Daily Job Digest Dispatch
    # -----------------------------------------------------------------------

    def test_send_no_fix_digest_lifecycle(self):
        from services.email_service import send_no_fix_digest
        users = [{'name': 'Dev Lead', 'email': 'dev@example.com', 'role': 'Tech Contact'}]
        accepted = [{
            'finding_id': 101,
            'title': 'Vulnerability in urllib3',
            'severity': 'High',
            'package_name': 'urllib3',
            'installed_version': '1.26.4',
            'ecosystem': 'pypi',
            'product_id': 1,
            'product_name': 'Core API'
        }]
        reopened = [{
            'finding_id': 102,
            'title': 'Vulnerability in lodash',
            'severity': 'Critical',
            'package_name': 'lodash',
            'installed_version': '4.17.20',
            'new_version': '4.17.21',
            'ecosystem': 'npm',
            'product_id': 1,
            'product_name': 'Core API'
        }]

        # Suppressed in non-production
        res = send_no_fix_digest(users, "Core API", 1, accepted, reopened)
        self.assertTrue(res)

        # Empty recipients returns False
        self.assertFalse(send_no_fix_digest([], "Core API", 1, accepted, reopened))

    @patch('services.no_fix_auto_ra_service.send_no_fix_digest')
    @patch('services.no_fix_auto_ra_service.send_no_fix_reopened')
    @patch('services.no_fix_auto_ra_service._check_registry')
    def test_run_no_fix_daily_job_dispatches_product_digests(self, mock_check, mock_reopen_notify, mock_digest):
        from services.no_fix_auto_ra_service import run_no_fix_daily_job
        # Per package: urllib3 has no fix, express does. An advisory that
        # patches one dependency says nothing about another.
        def _advisory(cve, ecosystem, package_name, **kw):
            if package_name == 'express':
                return self._advisory_with_patch('express', '4.17.1', ecosystem='npm')
            return self._advisory_no_fix_for(cve, ecosystem, package_name)
        self.advisory_stub = _advisory

        # Product 2 setup
        prod2 = NativeProject(name="Prod B", prod_type_id=self.test.environment.product.prod_type_id)
        self.db.session.add(prod2); self.db.session.flush()
        env2 = NativeEnvironment(name="prod", product_id=prod2.id)
        self.db.session.add(env2); self.db.session.flush()
        tool2 = NativeScanTool(name="CycloneDX")
        self.db.session.add(tool2); self.db.session.flush()
        test2 = NativeTest(environment_id=env2.id, scan_tool_id=tool2.id, scan_date=date.today())
        self.db.session.add(test2); self.db.session.flush()

        # Finding 1 on Prod A (pending -> active)
        f1 = self._create_finding(title="No Fix in P1", active=True, risk_accepted=False)
        r1 = NativeNoFixAutoRA(
            finding_id=f1.id, ecosystem='pypi', package_name='urllib3',
            installed_version='1.26.4', status='pending'
        )

        # Finding 2 on Prod B (active -> reopened)
        f2 = NativeFinding(
            test_id=test2.id, title="Fix Available in P2", severity="Critical",
            active=True, risk_accepted=True, component_name="express",
            component_version="4.17.0", tags=['sca'], risk_level='high',
            cve='CVE-2024-0002',
        )
        self.db.session.add(f2); self.db.session.flush()
        ra_container = NativeRiskAcceptance(name="Auto RA: No Fix Available (express 4.17.0)", status='approved')
        self.db.session.add(ra_container); self.db.session.flush()
        r2 = NativeNoFixAutoRA(
            finding_id=f2.id, ecosystem='npm', package_name='express',
            installed_version='4.17.0', status='active', risk_acceptance_id=ra_container.id
        )

        self.db.session.add_all([r1, r2])
        self.db.session.commit()

        # mock_check behavior: r1 -> no fix (ok=True, latest=None), r2 -> fix (ok=True, latest='4.17.1')
        def check_side_effect(eco, pkg, ver):
            if pkg == 'urllib3':
                return RegistryCheckResult(ok=True, latest_version=None)
            return RegistryCheckResult(ok=True, latest_version='4.17.1')

        mock_check.side_effect = check_side_effect

        with patch('services.no_fix_auto_ra_service._get_product_contacts') as mock_contacts:
            mock_contacts.return_value = [{'email': 'owner@example.com', 'name': 'Owner'}]
            run_no_fix_daily_job(self.app)

        # Verify digest calls: 2 calls (one for Prod A with accepted, one for Prod B with reopened)
        self.assertEqual(mock_digest.call_count, 2)

        # Check call arguments
        call_products = {call.args[1]: call.args for call in mock_digest.call_args_list}
        self.assertIn("Prod A", call_products)
        self.assertIn("Prod B", call_products)

        prod_a_call = call_products["Prod A"]
        # args: (contacts, product_name, product_id, accepted, reopened)
        self.assertEqual(len(prod_a_call[3]), 1)
        self.assertEqual(prod_a_call[3][0]['package_name'], 'urllib3')
        self.assertEqual(len(prod_a_call[4]), 0)

        prod_b_call = call_products["Prod B"]
        self.assertEqual(len(prod_b_call[3]), 0)
        self.assertEqual(len(prod_b_call[4]), 1)
        self.assertEqual(prod_b_call[4][0]['package_name'], 'express')
        self.assertEqual(prod_b_call[4][0]['new_version'], '4.17.1')

    @patch('services.no_fix_auto_ra_service.send_no_fix_digest')
    @patch('services.no_fix_auto_ra_service._check_registry')
    def test_run_no_fix_daily_job_no_changes_no_digest(self, mock_check, mock_digest):
        from services.no_fix_auto_ra_service import run_no_fix_daily_job
        mock_check.return_value = RegistryCheckResult(ok=True, latest_version=None)

        f = self._create_finding(active=True, risk_accepted=True)
        r = NativeNoFixAutoRA(
            finding_id=f.id, ecosystem='pypi', package_name='urllib3',
            installed_version='1.26.4', status='active'
        )
        self.db.session.add(r)
        self.db.session.commit()

        run_no_fix_daily_job(self.app)
        mock_digest.assert_not_called()

    # -----------------------------------------------------------------------
    # Import-time queueing (no-fix-ra-20; NOFIX-IMPORT-01, 0.8.27): the import
    # only queues rows, the nightly sweep resolves and checks them.
    # -----------------------------------------------------------------------

    @patch('services.no_fix_auto_ra_service._check_registry')
    @patch('services.no_fix_auto_ra_service._probe_registries_for_ecosystem')
    def test_trigger_no_fix_check_ambiguous_resolved_by_the_night(self, mock_probe, mock_check):
        from services.no_fix_auto_ra_service import run_no_fix_daily_job, trigger_no_fix_check

        # Ambiguous finding with synthetic file_path (no manifest/heuristic match)
        f = self._create_finding(
            component_name='axios',
            component_version='1.10.0',
            file_path='app.bin',
            active=True,
            risk_accepted=False
        )

        mock_probe.return_value = ('npm', 'axios')
        mock_check.return_value = RegistryCheckResult(ok=True, latest_version=None)

        trigger_no_fix_check(self.app, [f.id])

        # The import queued the row with the identity it could name without a network call, and asked nothing.
        row = self.db.session.query(NativeNoFixAutoRA).filter_by(finding_id=f.id).first()
        self.assertIsNotNone(row)
        self.assertEqual((row.status, row.ecosystem, row.package_name), ('pending', 'unknown', 'axios'))
        self.assertIsNone(row.next_check_at)
        mock_probe.assert_not_called()
        mock_check.assert_not_called()

        # The night's unknown-ecosystem slice names it and checks it in the same page.
        run_no_fix_daily_job(self.app)
        self.db.session.expire_all()
        row = self.db.session.query(NativeNoFixAutoRA).filter_by(finding_id=f.id).first()
        self.assertEqual(row.ecosystem, 'npm')
        self.assertEqual(row.package_name, 'axios')
        self.assertEqual(row.installed_version, '1.10.0')
        self.assertEqual(row.status, 'active')

    @patch('services.no_fix_auto_ra_service._check_registry')
    @patch('services.no_fix_auto_ra_service._probe_registries_for_ecosystem')
    def test_trigger_no_fix_check_mixed_batch_static_and_ambiguous(self, mock_probe, mock_check):
        from services.no_fix_auto_ra_service import run_no_fix_daily_job, trigger_no_fix_check

        # Finding 1: Statically resolved via requirements.txt
        f1 = self._create_finding(
            component_name='requests',
            component_version='2.25.1',
            file_path='requirements.txt',
            active=True,
            risk_accepted=False
        )

        # Finding 2: Ambiguous finding
        f2 = self._create_finding(
            component_name='lodash',
            component_version='4.17.21',
            file_path='bundle.min.js',
            active=True,
            risk_accepted=False
        )

        mock_probe.return_value = ('npm', 'lodash')
        mock_check.return_value = RegistryCheckResult(ok=True, latest_version=None)

        counts = trigger_no_fix_check(self.app, [f1.id, f2.id])
        self.assertEqual(counts['queued'], 2)

        # Queued: f1 with its static ecosystem, f2 waiting for the unknown-ecosystem slice; nothing checked.
        row_f1 = self.db.session.query(NativeNoFixAutoRA).filter_by(finding_id=f1.id).first()
        row_f2 = self.db.session.query(NativeNoFixAutoRA).filter_by(finding_id=f2.id).first()
        self.assertEqual((row_f1.status, row_f1.ecosystem), ('pending', 'pypi'))
        self.assertEqual((row_f2.status, row_f2.ecosystem), ('pending', 'unknown'))
        mock_check.assert_not_called()

        run_no_fix_daily_job(self.app)
        self.db.session.expire_all()

        # Both rows should now be active
        row_f1_after = self.db.session.query(NativeNoFixAutoRA).filter_by(finding_id=f1.id).first()
        row_f2_after = self.db.session.query(NativeNoFixAutoRA).filter_by(finding_id=f2.id).first()
        self.assertEqual(row_f1_after.status, 'active')
        self.assertEqual(row_f2_after.ecosystem, 'npm')
        self.assertEqual(row_f2_after.status, 'active')

    @patch('services.no_fix_auto_ra_service._probe_maven_group_for_ecosystem')
    @patch('services.no_fix_auto_ra_service._probe_registries_for_ecosystem')
    def test_trigger_no_fix_check_ambiguous_no_ecosystem_match(self, mock_probe, mock_maven):
        from services.no_fix_auto_ra_service import run_no_fix_daily_job, trigger_no_fix_check

        f = self._create_finding(
            component_name='completely-unknown-package',
            component_version='9.9.9',
            file_path='unknown.file',
            active=True,
            risk_accepted=False
        )

        mock_probe.return_value = (None, None)
        mock_maven.return_value = (None, None)

        trigger_no_fix_check(self.app, [f.id])
        mock_probe.assert_not_called()

        run_no_fix_daily_job(self.app)
        self.db.session.expire_all()

        row = self.db.session.query(NativeNoFixAutoRA).filter_by(finding_id=f.id).first()
        self.assertIsNotNone(row)
        self.assertEqual(row.ecosystem, 'unknown')
        self.assertIn('inconclusive', row.last_check_error or '')
        self.assertIsNotNone(row.next_check_at, 'an unresolved ecosystem backs off')

    # --- AUDIT-09: no-fix acceptance and reopen rows name their actor and commit with the decision -----------------

    def _pending_no_fix_row(self):
        f = self._create_finding(active=True, risk_accepted=False)
        row = NativeNoFixAutoRA(finding_id=f.id, ecosystem='pypi', package_name='reportlab',
                                installed_version='4.5.1', status='pending')
        self.db.session.add(row)
        self.db.session.commit()
        return f, row

    def test_the_no_fix_rows_name_the_no_fix_actor(self):
        f, row = self._pending_no_fix_row()
        ra = create_no_fix_risk_acceptance(self.db.session, row, self.dojo_service)
        reopen_no_fix_finding(self.db.session, row, self.dojo_service, new_version='4.5.2')
        accept = self.db.session.query(AuditLog).filter_by(action='auto_risk_accept', target_id=str(ra.id)).one()
        reopen = self.db.session.query(AuditLog).filter_by(action='auto_reopen_no_fix', target_id=str(f.id)).one()
        for audit in (accept, reopen):
            self.assertEqual((audit.actor_type, audit.user_name, audit.user_role),
                             ('system', 'Awaiting-fix acceptance', 'system'))
            self.assertIsNone(audit.ip_address)

    def test_a_no_fix_acceptance_whose_audit_row_cannot_be_built_is_not_recorded(self):
        from tests.audit_helpers import audit_row_fails_for
        f, row = self._pending_no_fix_row()
        with audit_row_fails_for('auto_risk_accept'), self.assertRaises(RuntimeError):
            create_no_fix_risk_acceptance(self.db.session, row, self.dojo_service)
        self.db.session.expire_all()
        self.assertFalse(self.db.session.get(NativeFinding, f.id).risk_accepted)
        self.assertEqual(self.db.session.query(NativeRiskAcceptanceFinding).filter_by(finding_id=f.id).count(), 0)
        row = self.db.session.get(NativeNoFixAutoRA, row.id)
        self.assertEqual(row.status, 'pending')
        self.assertIsNone(row.risk_acceptance_id)

    def test_a_no_fix_reopen_whose_audit_row_cannot_be_built_is_not_recorded(self):
        from tests.audit_helpers import audit_row_fails_for
        f, row = self._pending_no_fix_row()
        ra = create_no_fix_risk_acceptance(self.db.session, row, self.dojo_service)
        with audit_row_fails_for('auto_reopen_no_fix'), self.assertRaises(RuntimeError):
            reopen_no_fix_finding(self.db.session, row, self.dojo_service, new_version='4.5.2')
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(NativeRiskAcceptance, ra.id).status, 'approved')
        self.assertTrue(self.db.session.get(NativeFinding, f.id).risk_accepted)
        self.assertEqual(self.db.session.get(NativeNoFixAutoRA, row.id).status, 'active')

    # SEC-07 (e) for the no-fix check: the dashboard shows last_check_error, so it never carries exception text.
    _FAKE_SECRET = 'glpat-FAKE-nofix-0929'

    def _check_error_after(self, row):
        self.db.session.expire_all()
        return self.db.session.get(NativeNoFixAutoRA, row.id).last_check_error

    def test_a_registry_call_that_raises_shows_the_mapped_reason_and_a_reference(self):
        import re
        import requests
        f, row = self._pending_no_fix_row()
        boom = requests.exceptions.ConnectionError(
            f'https://ci:{self._FAKE_SECRET}@registry.example/simple/reportlab/')
        with patch('services.no_fix_auto_ra_service._check_registry', side_effect=boom), \
             self.assertLogs('services.registry_clients', level='WARNING') as logs:
            _perform_no_fix_check(self.db.session, row, self.dojo_service)
        shown = self._check_error_after(row)
        self.assertNotIn(self._FAKE_SECRET, shown)
        self.assertRegex(shown, r'^Could not connect to PyPI: .* \(reference [0-9a-f]{12}\)$')
        ref = re.search(r'reference ([0-9a-f]{12})', shown).group(1)
        self.assertTrue(any(ref in line and self._FAKE_SECRET in line for line in logs.output),
                        'the log keeps the exception under the same reference')

    def test_a_check_that_fails_outside_the_registry_shows_a_fixed_text_and_a_reference(self):
        import re
        f, row = self._pending_no_fix_row()
        with patch('services.no_fix_auto_ra_service._registry_check_spec',
                   side_effect=RuntimeError(f'connection string password={self._FAKE_SECRET}')), \
             self.assertLogs('services.no_fix_auto_ra_service', level='ERROR') as logs:
            _perform_no_fix_check(self.db.session, row, self.dojo_service)
        shown = self._check_error_after(row)
        self.assertRegex(shown, r'^Check failed \(reference [0-9a-f]{12}\)$')
        ref = re.search(r'reference ([0-9a-f]{12})', shown).group(1)
        self.assertTrue(any(ref in line and self._FAKE_SECRET in line for line in logs.output),
                        'the log keeps the exception under the same reference')

    def test_a_failed_registry_result_is_shown_with_its_reference(self):
        f, row = self._pending_no_fix_row()
        failed = RegistryCheckResult(ok=False, latest_version=None, error='PyPI did not answer in time (timeout).',
                                     error_code='timeout', correlation_id='0123456789ab')
        with patch('services.no_fix_auto_ra_service._check_registry', return_value=failed):
            _perform_no_fix_check(self.db.session, row, self.dojo_service)
        self.assertEqual(self._check_error_after(row),
                         'PyPI did not answer in time (timeout). (reference 0123456789ab)')


if __name__ == "__main__":
    unittest.main()
