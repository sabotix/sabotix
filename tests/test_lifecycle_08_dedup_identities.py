"""
Lifecycle 08 — Scanner- and location-aware dedup identities.

Four independent ways two different findings were being merged into one row.

**A DAST alert's identity was the rule, not the request.** ZAP's hash fields
were `title|cwe|severity`, so the same rule firing on `/login` and on
`/admin/report` hashed identically. The scanner-supplied unique id kept them
apart when it was present, but anything falling through to the hash fallback
merged two different endpoints — and the unique id itself omitted the HTTP
method, so GET and POST of the same URI shared one identity too.

**A tool's unique id is unique within that tool.** The dedup cache and query
matched on the bare id string across the whole product scope, so two scanners
that both emit `1`, or both emit a bare CVE id, matched each other's findings.

**Case was folded everywhere.** `compute_hash` lowercased every field, so
`src/Main.java` and `src/main.java` — different files on any case-sensitive
filesystem — collided, as did `/Admin` and `/admin`, and `@Scope/Pkg`.

**Nothing recorded which rule produced a stored hash.** Changing the
computation therefore made every existing row incomparable, so the first import
after a parser fix would duplicate the entire database.
"""
import io
import json
import os
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")


def _zap_report(*instances, alert="SQL Injection", cwe="89", risk="High"):
    """A ZAP XML report with one alert and the given (uri, method, param) instances."""
    body = "".join(
        f"<instance><uri>{uri}</uri><method>{method}</method><param>{param}</param></instance>"
        for uri, method, param in instances
    )
    return (
        '<?xml version="1.0"?>'
        '<OWASPZAPReport><site name="https://app.example.com">'
        f'<alerts><alertitem>'
        f'<alert>{alert}</alert><riskdesc>{risk}</riskdesc><cweid>{cwe}</cweid>'
        f'<desc>d</desc><solution>s</solution>'
        f'<instances>{body}</instances>'
        f'</alertitem></alerts>'
        '</site></OWASPZAPReport>'
    ).encode()


def _file(content: bytes) -> io.BytesIO:
    return io.BytesIO(content)

from tests import pg_support


class Lifecycle08DedupIdentityTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db as _db
        self.db = _db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers -----------------------------------------------------------

    def _svc(self):
        from services.import_service import ImportService
        return ImportService(self.db.session)

    def _dedup(self):
        from services.dedup_service import DedupService
        return DedupService(self.db.session)

    def _pf(self, **kw):
        from services.parsers.base import ParsedFinding
        kw.setdefault('title', 'SQL Injection')
        kw.setdefault('severity', 'High')
        kw.setdefault('description', '')
        return ParsedFinding(**kw)

    def _import(self, payload, scan_type="ZAP Scan", **kw):
        kw.setdefault('product_name', 'App')
        kw.setdefault('project_name', 'App')
        kw.setdefault('environment_name', 'dev')
        return self._svc().import_scan(
            scan_type=scan_type, file_obj=_file(payload), filename="scan.xml", **kw)

    def _reimport(self, payload, scan_type="ZAP Scan", **kw):
        """A second run of the same scan stream — the path that matches
        findings against what is already there."""
        kw.setdefault('product_name', 'App')
        kw.setdefault('project_name', 'App')
        kw.setdefault('environment_name', 'dev')
        return self._svc().reimport_scan(
            scan_type=scan_type, file_obj=_file(payload), filename="scan.xml", **kw)

    def _findings(self):
        from models.native import NativeFinding
        return self.db.session.query(NativeFinding).all()

    # =====================================================================
    # 1. A DAST finding's identity is the request, not the rule
    # =====================================================================

    def test_same_rule_on_two_endpoints_stays_two_findings(self):
        self._import(_zap_report(
            ("https://app.example.com/login", "POST", "user"),
            ("https://app.example.com/admin/report", "GET", "q"),
        ))
        findings = self._findings()
        self.assertEqual(len(findings), 2)
        self.assertEqual(len({f.hash_code for f in findings}), 2,
                         "two endpoints must not share one identity hash")

    def test_same_rule_same_uri_different_method_stays_two_findings(self):
        """The method was missing from the identity entirely, so a rule firing
        on GET and on POST of the same URI collapsed onto one row."""
        self._import(_zap_report(
            ("https://app.example.com/search", "GET", "q"),
            ("https://app.example.com/search", "POST", "q"),
        ))
        self.assertEqual(len(self._findings()), 2)

    def test_same_rule_same_uri_different_param_stays_two_findings(self):
        self._import(_zap_report(
            ("https://app.example.com/search", "GET", "q"),
            ("https://app.example.com/search", "GET", "sort"),
        ))
        self.assertEqual(len(self._findings()), 2)

    def test_the_same_alert_reimports_as_one_finding(self):
        """The other half of the contract: a real repeat must still match."""
        report = _zap_report(("https://app.example.com/login", "POST", "user"))
        self._import(report)
        self._reimport(report)
        self.assertEqual(len(self._findings()), 1)

    def test_a_trailing_slash_is_not_a_new_finding(self):
        """ZAP reports the same resource with and without a trailing slash
        across runs; treating that as a new location would make every rescan
        look like a fresh finding."""
        self._import(_zap_report(("https://app.example.com/login", "POST", "user")))
        self._reimport(_zap_report(("https://app.example.com/login/", "POST", "user")))
        self.assertEqual(len(self._findings()), 1)

    def test_host_casing_is_not_a_new_finding_but_path_casing_is(self):
        """RFC 3986: scheme and authority are case-insensitive, the path is not."""
        from services.parsers.zap import normalize_uri
        self.assertEqual(normalize_uri("HTTPS://APP.Example.COM/Login"),
                         "https://app.example.com/Login")
        self.assertNotEqual(normalize_uri("https://app.example.com/Admin"),
                            normalize_uri("https://app.example.com/admin"))

    # =====================================================================
    # 2. A scanner's unique id is unique within that scanner
    # =====================================================================

    def test_two_scanners_sharing_a_unique_id_do_not_match(self):
        from models.native import NativeScanTool, NativeTest, NativeEnvironment, NativeFinding
        from models.native import NativeProduct, NativeProject
        pt = NativeProduct(name='Portfolio'); self.db.session.add(pt); self.db.session.flush()
        product = NativeProject(name='App', prod_type_id=pt.id)
        self.db.session.add(product); self.db.session.flush()
        env = NativeEnvironment(name='dev', product_id=product.id)
        self.db.session.add(env); self.db.session.flush()

        tools = {}
        for name in ('Trivy Scan', 'Snyk Scan'):
            tool = NativeScanTool(name=name)
            self.db.session.add(tool); self.db.session.flush()
            test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
            self.db.session.add(test); self.db.session.flush()
            tools[name] = (tool, test)

        trivy_tool, trivy_test = tools['Trivy Scan']
        snyk_tool, _snyk_test = tools['Snyk Scan']
        existing = NativeFinding(test_id=trivy_test.id, title='From Trivy', severity='High',
                                 date=date.today(), unique_id_from_tool='1', hash_code='h-trivy')
        self.db.session.add(existing); self.db.session.commit()

        dedup = self._dedup()
        cache = dedup.build_dedup_cache(product, env.id)
        incoming = self._pf(title='From Snyk', unique_id_from_tool='1')

        match, _ = dedup.find_duplicate(incoming, 'h-snyk', product, env.id,
                                        dedup_cache=cache, scan_tool_id=snyk_tool.id)
        self.assertIsNone(match, "a different scanner's id 1 is not this scanner's id 1")

        match, match_type = dedup.find_duplicate(incoming, 'h-snyk', product, env.id,
                                                 dedup_cache=cache, scan_tool_id=trivy_tool.id)
        self.assertIs(match, existing, "the same scanner's id must still match")
        self.assertEqual(match_type, 'unique_id')

    # =====================================================================
    # 3. Case-sensitive values keep their case
    # =====================================================================

    def test_case_sensitive_fields_are_not_folded(self):
        dedup = self._dedup()
        for scan_type, kwargs_a, kwargs_b, label in (
            ("SARIF",
             dict(file_path='src/Main.java', cwe='89', line=1),
             dict(file_path='src/main.java', cwe='89', line=1), 'file path'),
            ("CycloneDX SBOM",
             dict(component_name='@Scope/Pkg', component_version='1.0.0', cve='CVE-2024-1'),
             dict(component_name='@scope/pkg', component_version='1.0.0', cve='CVE-2024-1'),
             'scoped package'),
        ):
            with self.subTest(field=label):
                self.assertNotEqual(
                    dedup.compute_hash(self._pf(**kwargs_a), scan_type),
                    dedup.compute_hash(self._pf(**kwargs_b), scan_type))

    def test_case_insensitive_fields_are_still_folded(self):
        """Severity and CVE ids are genuinely case-insensitive; folding them is
        what keeps `CVE-2024-1` and `cve-2024-1` one finding."""
        dedup = self._dedup()
        a = self._pf(component_name='pkg', component_version='1.0.0', cve='CVE-2024-1')
        b = self._pf(component_name='pkg', component_version='1.0.0', cve='cve-2024-1')
        self.assertEqual(dedup.compute_hash(a, "CycloneDX SBOM"),
                         dedup.compute_hash(b, "CycloneDX SBOM"))

    def test_whitespace_is_still_ignored(self):
        dedup = self._dedup()
        a = self._pf(file_path='src/Main.java', cwe='89', line=1)
        b = self._pf(file_path='  src/Main.java  ', cwe='89', line=1)
        self.assertEqual(dedup.compute_hash(a, "SARIF"), dedup.compute_hash(b, "SARIF"))

    # =====================================================================
    # 4. The identity computation is versioned
    # =====================================================================

    def test_hash_carries_its_algorithm_version(self):
        dedup = self._dedup()
        pf = self._pf(file_path='src/Main.java', cwe='89', line=1)
        self.assertNotEqual(dedup.compute_hash(pf, "SARIF"),
                            dedup.compute_hash(pf, "SARIF", algorithm_version=1),
                            "a v1 and a v2 hash of the same finding must never collide")

    def test_new_findings_record_the_algorithm_that_hashed_them(self):
        self._import(_zap_report(("https://app.example.com/login", "POST", "user")))
        from services.dedup_service import DedupService
        for f in self._findings():
            self.assertEqual(f.hash_algorithm, DedupService.HASH_ALGORITHM_VERSION)

    def test_a_legacy_row_is_upgraded_not_duplicated(self):
        """The point of the version: a parser fix must recognise its own older
        rows. Without it the first import after the change would duplicate every
        finding already in the database.

        Lifecycle 07 Tur 8 R3/R4: the reimport must be a PROVABLY current run
        (build ids that establish order) — an unprovable arrival records an
        observation but writes no canonical evidence, identity re-stamp
        included. The second half of this test pins that gate."""
        report = _zap_report(("https://app.example.com/login", "POST", "user"))
        self._import(report, build_id='1')
        findings = self._findings()
        self.assertEqual(len(findings), 1)
        original = findings[0]

        # Rewrite the row as if it had been imported under the old rules.
        from services.dedup_service import DedupService
        dedup = DedupService(self.db.session)
        pf = self._pf(title='SQL Injection', cwe='89', file_path='https://app.example.com/login',
                      endpoint_method='POST', endpoint_param='user')
        original.hash_code = dedup.compute_legacy_hash(pf, "ZAP Scan")
        original.hash_algorithm = 1
        original.unique_id_from_tool = 'SQL Injection|https://app.example.com/login|user'
        self.db.session.commit()

        self._reimport(report, build_id='2')

        self.db.session.expire_all()
        findings = self._findings()
        self.assertEqual(len(findings), 1, "the legacy row must be matched, not duplicated")
        self.assertEqual(findings[0].id, original.id)
        self.assertEqual(findings[0].hash_algorithm, DedupService.HASH_ALGORITHM_VERSION,
                         "and re-stamped, so the next import matches directly")

        # An arrival that cannot PROVE it is the newest run must not re-stamp:
        # writing identity for an unprovable run is a canonical write.
        original.hash_code = dedup.compute_legacy_hash(pf, "ZAP Scan")
        original.hash_algorithm = 1
        self.db.session.commit()
        from datetime import date as _date
        self._reimport(report, scan_date=_date.today())  # no build id -> unordered
        self.db.session.expire_all()
        findings = self._findings()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].hash_algorithm, 1,
                         'an unprovable run rewrote the dedup identity')

    def test_legacy_matching_does_not_merge_two_distinct_endpoints(self):
        """The legacy path is a fallback, not a licence to re-merge: two
        endpoints that the OLD rule collapsed must not be collapsed again."""
        from services.dedup_service import DedupService
        dedup = DedupService(self.db.session)
        # DAST-08: ZAP's current hash is its uid alone (alert key | URL without query | METHOD | param).
        a = self._pf(cwe='89', file_path='https://app.example.com/login',
                     endpoint_method='POST', endpoint_param='user',
                     unique_id_from_tool='40018|https://app.example.com/login|POST|user')
        b = self._pf(cwe='89', file_path='https://app.example.com/admin',
                     endpoint_method='GET', endpoint_param='q',
                     unique_id_from_tool='40018|https://app.example.com/admin|GET|q')

        self.assertEqual(dedup.compute_legacy_hash(a, "ZAP Scan"),
                         dedup.compute_legacy_hash(b, "ZAP Scan"),
                         "this is exactly what the old rule did")
        self.assertNotEqual(dedup.compute_hash(a, "ZAP Scan"),
                            dedup.compute_hash(b, "ZAP Scan"))

    # =====================================================================
    # 5. SCA: same CVE in different artifacts stays separate
    # =====================================================================

    def test_same_cve_in_different_components_stays_separate(self):
        dedup = self._dedup()
        a = self._pf(component_name='libfoo', component_version='1.0.0', cve='CVE-2024-1')
        b = self._pf(component_name='libbar', component_version='1.0.0', cve='CVE-2024-1')
        self.assertNotEqual(dedup.compute_hash(a, "CycloneDX SBOM"),
                            dedup.compute_hash(b, "CycloneDX SBOM"))

    def test_same_component_different_version_stays_separate(self):
        dedup = self._dedup()
        a = self._pf(component_name='libfoo', component_version='1.0.0', cve='CVE-2024-1')
        b = self._pf(component_name='libfoo', component_version='2.0.0', cve='CVE-2024-1')
        self.assertNotEqual(dedup.compute_hash(a, "CycloneDX SBOM"),
                            dedup.compute_hash(b, "CycloneDX SBOM"))


if __name__ == '__main__':
    unittest.main()
