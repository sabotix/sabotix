"""
FDI-09: the Threat block as an assessment.

Two layers:

* `ThreatAssessmentServiceTest` drives the pure `assess_threat()` directly —
  every tier, its boundaries, the reasons, the next step and the priority
  summary — with no app and no database.
* `ThreatBlockRouteTest` renders the finding page and pins what the pure layer
  cannot: the block is wired into the route, the feed timestamp comes from the
  cache only, and the EPSS cut-off adds no SELECT once the cache is warm.
"""
import os
import re
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support
from tests import sql_counter
from services.threat_assessment_service import (
    TIER_ACTIVE, TIER_LIKELY, TIER_LOW, TIER_UNKNOWN, TIER_LOOKUP_FAILED,
    TIER_WEAKNESS, TIER_OBSERVED, TIER_POLICY, TIER_EXPOSURE, IMPORT_TIME_NOTE,
    assess_threat,
)
from services.threat_intel_service import ResolvedIntel

TODAY = date(2026, 9, 27)


def intel(epss=0.0, kev=False, has_row=True, epss_source='vuln_intel', kev_source='vuln_intel',
          lookup_failed=False, **extra):
    return ResolvedIntel(epss=epss, kev=kev, epss_source=epss_source, kev_source=kev_source,
                         has_intel_row=has_row, lookup_failed=lookup_failed, **extra)


def breakdown(**raw):
    """A priority breakdown with the given factors switched on (raw 100)."""
    keys = ['severity', 'exploitability', 'criticality', 'data_classification', 'compliance',
            'environment', 'has_auth', 'external_audience', 'internet_accessible']
    contributions = {'severity': 180, 'exploitability': 40, 'criticality': 60, 'data_classification': 25,
                     'compliance': 0, 'environment': 2, 'has_auth': 50, 'external_audience': 30,
                     'internet_accessible': 150}
    out = []
    for k in keys:
        on = raw.get(k, k in ('severity', 'exploitability', 'criticality', 'data_classification'))
        out.append({'key': k, 'label': k, 'raw_score': 100 if on else 0, 'raw_max': 100,
                    'weight_pct': 10, 'contribution': contributions[k] if on else 0})
    return out


def finding(**kw):
    base = {'cve': 'CVE-2021-44228', 'cwe': '502', 'cvssv3_score': 10.0,
            'component_name': 'log4j-core', 'component_version': '2.14.1'}
    base.update(kw)
    return base


def taxonomy(tag):
    table = {
        'CWE-502': {'code': 'A08', 'version': '2025', 'name': 'Software or Data Integrity Failures'},
        'OWASP-A08:2025': {'canonical_tag': 'A08:2025', 'name': 'Software or Data Integrity Failures'},
        'CWE-89': {'code': 'A05', 'version': '2025', 'name': 'Injection'},
        'OWASP-A05:2025': {'canonical_tag': 'A05:2025', 'name': 'Injection'},
        'CWE-79': {'code': 'A05', 'version': '2025', 'name': 'Injection'},
    }
    return table.get(tag)


def run(classification='package', **kw):
    kw.setdefault('finding', finding())
    kw.setdefault('priority_breakdown', breakdown())
    kw.setdefault('today', TODAY)
    kw.setdefault('resolve_taxonomy', taxonomy)
    return assess_threat(classification=classification, **kw)


def evidence(result, label):
    return next((r for r in result.evidence if r.label == label), None)


class ThreatAssessmentServiceTest(unittest.TestCase):

    # --- tiers -------------------------------------------------------------

    def test_kev_listing_is_active_with_date_ransomware_and_passed_deadline(self):
        r = run(resolved_intel=intel(epss=0.944, kev=True, kev_date_added=date(2021, 12, 10),
                                     kev_due_date=date(2021, 12, 24), kev_ransomware_use='Known'))
        self.assertEqual(r.tier, TIER_ACTIVE)
        self.assertEqual(r.tone, 'critical')
        self.assertIn('Dec 10, 2021', r.subline)
        self.assertIn('ransomware', r.subline)
        self.assertTrue(any('Dec 24, 2021' in x.text and 'passed' in x.text for x in r.reasons))
        self.assertEqual(evidence(r, 'CISA KEV').value, 'Listed')
        self.assertEqual(evidence(r, 'CISA KEV').note, 'added Dec 10, 2021')

    def test_future_kev_deadline_is_stated_not_called_passed(self):
        r = run(resolved_intel=intel(kev=True, kev_due_date=TODAY + timedelta(days=10)))
        deadline = [x.text for x in r.reasons if 'deadline' in x.text]
        self.assertEqual(len(deadline), 1)
        self.assertNotIn('passed', deadline[0])

    def test_unknown_ransomware_use_is_not_mentioned(self):
        r = run(resolved_intel=intel(kev=True, kev_ransomware_use='Unknown'))
        self.assertNotIn('ransomware', r.subline)

    def test_epss_at_the_threshold_is_likely_and_just_below_is_low(self):
        at = run(resolved_intel=intel(epss=0.10), epss_threshold=0.10)
        below = run(resolved_intel=intel(epss=0.0999), epss_threshold=0.10)
        self.assertEqual(at.tier, TIER_LIKELY)
        self.assertEqual(below.tier, TIER_LOW)

    def test_threshold_is_the_one_passed_in(self):
        self.assertEqual(run(resolved_intel=intel(epss=0.3), epss_threshold=0.5).tier, TIER_LOW)
        self.assertEqual(run(resolved_intel=intel(epss=0.3), epss_threshold=0.2).tier, TIER_LIKELY)

    def test_no_intel_row_is_unknown_not_low(self):
        r = run(resolved_intel=intel(has_row=False, epss_source='none', kev_source='none'))
        self.assertEqual(r.tier, TIER_UNKNOWN)
        self.assertEqual(evidence(r, 'CISA KEV').value, 'No record')
        self.assertEqual(evidence(r, 'EPSS').value, 'No record')

    def test_lookup_failure_is_its_own_tier_and_says_actions_are_blocked(self):
        r = run(resolved_intel=intel(has_row=False, lookup_failed=True, epss_source='none', kev_source='none'))
        self.assertEqual(r.tier, TIER_LOOKUP_FAILED)
        self.assertIn('automatic actions are blocked', r.subline)
        self.assertEqual(evidence(r, 'EPSS').value, 'Unavailable')

    def test_import_time_values_are_labelled(self):
        r = run(resolved_intel=intel(epss=0.45, kev=True, has_row=False,
                                     epss_source='finding', kev_source='finding'))
        self.assertEqual(evidence(r, 'EPSS').note, IMPORT_TIME_NOTE)
        self.assertEqual(evidence(r, 'CISA KEV').note, IMPORT_TIME_NOTE)

    def test_active_tier_never_disagrees_with_risk_level(self):
        """Display only, but it must not contradict the decision: KEV is always urgent."""
        from services.priority_service import compute_risk_level
        r = run(resolved_intel=intel(kev=True))
        self.assertEqual(r.tier, TIER_ACTIVE)
        self.assertEqual(compute_risk_level(0, None, kev_listed=True), 'urgent')

    # --- reasons -----------------------------------------------------------

    def test_exposure_reasons_follow_the_breakdown_not_the_project_columns(self):
        exposed = run(resolved_intel=intel(epss=0.5),
                      priority_breakdown=breakdown(internet_accessible=True, external_audience=True, has_auth=True))
        texts = [x.text for x in exposed.reasons]
        self.assertIn('Project is internet-facing, with an external audience', texts)
        self.assertIn('The service handles authentication', texts)

        internal = run(resolved_intel=intel(epss=0.5), priority_breakdown=breakdown(internet_accessible=False))
        self.assertIn('Internal project, not internet-facing', [x.text for x in internal.reasons])

    def test_low_tier_says_the_score_comes_from_severity(self):
        r = run(resolved_intel=intel(epss=0.004))
        self.assertEqual(r.tier, TIER_LOW)
        self.assertTrue(any('severity, not from exploit activity' in x.text for x in r.reasons))

    def test_first_found_epss_reason_appears_only_when_the_value_exists(self):
        with_anchor = SimpleNamespace(epss=0.382, kev=False, epss_source='vuln_intel', kev_source='vuln_intel',
                                      has_intel_row=True, lookup_failed=False, epss_first_found=0.041)
        r = run(resolved_intel=with_anchor)
        self.assertTrue(any('4.1% when this finding was first found' in x.text for x in r.reasons))
        self.assertFalse(any('first found' in x.text for x in run(resolved_intel=intel(epss=0.382)).reasons))

    def test_first_found_epss_reason_points_the_way_the_score_moved(self):
        def reason(now, first):
            ns = SimpleNamespace(epss=now, kev=False, epss_source='vuln_intel', kev_source='vuln_intel',
                                 has_intel_row=True, lookup_failed=False, epss_first_found=first)
            return next(x for x in run(resolved_intel=ns).reasons if 'first found' in x.text)
        self.assertEqual(reason(0.382, 0.041).icon, 'trending-up')
        self.assertEqual(reason(0.020, 0.900).icon, 'trending-down')

    def test_no_live_epss_means_no_first_found_trend(self):
        """Without today's EPSS there is no trend, and the first-found value must not stand in for it."""
        no_live = SimpleNamespace(epss=0.0, kev=True, epss_source='none', kev_source='finding',
                                  has_intel_row=False, lookup_failed=False, epss_first_found=0.45)
        self.assertFalse(any('first found' in x.text for x in run(resolved_intel=no_live).reasons))

    def test_first_found_epss_reason_carries_the_first_found_date(self):
        with_anchor = SimpleNamespace(epss=0.382, kev=False, epss_source='vuln_intel', kev_source='vuln_intel',
                                      has_intel_row=True, lookup_failed=False, epss_first_found=0.041)
        dated = run(resolved_intel=with_anchor, finding=finding(date='2026-09-12'))
        self.assertIn('EPSS was 4.1% when this finding was first found (Sep 12, 2026)', [x.text for x in dated.reasons])
        undated = run(resolved_intel=with_anchor, finding=finding(date=None))
        self.assertIn('EPSS was 4.1% when this finding was first found', [x.text for x in undated.reasons])

    def test_at_most_four_reasons(self):
        r = run(resolved_intel=intel(kev=True, kev_due_date=date(2021, 1, 1)),
                priority_breakdown=breakdown(internet_accessible=True, external_audience=True,
                                             has_auth=True, environment=True))
        self.assertLessEqual(len(r.reasons), 4)

    # --- priority summary --------------------------------------------------

    def test_top_three_contributions_and_the_rest_folded(self):
        r = run(resolved_intel=intel(epss=0.5), priority=812, risk_level='urgent',
                priority_breakdown=breakdown(internet_accessible=True, has_auth=True))
        self.assertEqual([c.label for c in r.contributions], ['Severity', 'Internet exposure', 'Business criticality'])
        self.assertEqual(r.other_factors['count'], 3)
        # Shares are bar widths, rounded one by one: they add up to 100 within rounding.
        self.assertAlmostEqual(sum(c.share_pct for c in r.contributions) + r.other_factors['share_pct'], 100, delta=2)

    def test_zero_contributions_are_not_listed(self):
        r = run(resolved_intel=intel(epss=0.5), priority_breakdown=breakdown(internet_accessible=False))
        self.assertNotIn('Internet exposure', [c.label for c in r.contributions])

    # --- next step ---------------------------------------------------------

    def test_upgrade_step_when_a_fix_version_is_known(self):
        r = run(resolved_intel=intel(kev=True), fix_version_inline='2.17.1')
        self.assertEqual(r.next_step['kind'], 'upgrade')
        self.assertEqual((r.next_step['installed'], r.next_step['fixed']), ('2.14.1', '2.17.1'))

    def test_no_fix_tracking_is_the_next_step_without_a_fix(self):
        r = run(resolved_intel=intel(epss=0.5), finding=finding(no_fix_auto_ra={'id': 1}))
        self.assertIn('awaiting-fix acceptance', r.next_step['text'])

    def test_no_next_step_when_nothing_is_known(self):
        self.assertIsNone(run(resolved_intel=intel(epss=0.5)).next_step)

    # --- other finding types ----------------------------------------------

    def test_sast_is_a_weakness_profile_without_exploit_feed_rows(self):
        r = run('sast', finding={'cwe': '89', 'file_path': 'orders/views.py', 'line': 88},
                resolved_intel=intel(has_row=False, epss_source='none', kev_source='none'))
        self.assertEqual(r.tier, TIER_WEAKNESS)
        self.assertEqual(r.headline, 'SQL injection in first-party code')
        self.assertIn('#3 in the CWE Top 25 (2024)', r.subline)
        self.assertIn('A05:2025', r.subline)
        self.assertEqual(evidence(r, 'CWE Top 25').value, '#3')
        self.assertIsNone(evidence(r, 'EPSS'))
        self.assertIsNone(evidence(r, 'CISA KEV'))
        self.assertEqual(evidence(r, 'CVSS v3').value, 'Not provided by the scanner')
        self.assertEqual(r.next_step['text'], 'Fix at orders/views.py:88')
        # The OWASP row points at the SAST OWASP Standards card on the same page.
        self.assertEqual(evidence(r, 'OWASP').href, '#owasp-standards')

    def test_dast_without_cve_is_observed_and_names_the_endpoint(self):
        r = run('dast', finding={'cwe': '79', 'engagement_name': 'Tag Release',
                                 'dast_evidence': {'uri': '/search', 'method': 'GET', 'param': 'q',
                                                   'attack': '<script>alert(1)</script>'}},
                resolved_intel=intel(has_row=False, epss_source='none', kev_source='none'))
        self.assertEqual(r.tier, TIER_OBSERVED)
        self.assertIn('GET /search', r.subline)
        self.assertIn('parameter q', r.subline)
        self.assertIn('Tag Release', r.next_step['note'])
        self.assertIsNone(evidence(r, 'EPSS'))

    def test_dast_with_cve_uses_the_exploit_feeds(self):
        r = run('dast', finding=finding(cve='CVE-2019-0193'), resolved_intel=intel(kev=True))
        self.assertEqual(r.tier, TIER_ACTIVE)
        self.assertEqual(evidence(r, 'CVE').value, 'CVE-2019-0193')

    def test_an_owasp_tag_is_shown_as_its_code_not_as_the_tag(self):
        # The real index's canonical tag keeps the "OWASP-" prefix; used as the
        # code it read "OWASP OWASP-A02:2025".
        def real_shape(tag):
            if tag == 'OWASP-A02:2025':
                return {'canonical_tag': 'OWASP-A02:2025', 'name': 'Security Misconfiguration'}
            return None
        r = run('sast', finding={'cwe': '1333', 'tags': ['OWASP-A02:2025']}, resolve_taxonomy=real_shape,
                resolved_intel=intel(has_row=False, epss_source='none', kev_source='none'))
        self.assertIn('OWASP A02:2025 Security Misconfiguration', r.subline)
        self.assertNotIn('OWASP OWASP-', r.subline)
        self.assertEqual(evidence(r, 'OWASP').value, 'A02:2025')

    def test_a_cwe_maps_to_owasp_even_when_the_index_knows_the_cwe_itself(self):
        # TaxonomyService.resolve('CWE-79') answers with the CWE's own entry when
        # the index has one (code "79"); that rendered as OWASP "79:2025".
        def real_shape(tag):
            return {'CWE-79': {'code': '79', 'name': 'Improper Neutralization of Input During Web Page Generation'},
                    'OWASP-A05:2025': {'canonical_tag': 'OWASP-A05:2025', 'name': 'Injection'}}.get(tag)
        r = run('dast', finding={'cwe': '79', 'dast_evidence': {'uri': '/search', 'method': 'GET', 'param': 'q'}},
                resolve_taxonomy=real_shape, resolved_intel=intel(has_row=False, epss_source='none', kev_source='none'))
        self.assertEqual(evidence(r, 'OWASP').value, 'A05:2025')
        self.assertEqual(evidence(r, 'OWASP').note, 'Injection')

    def test_the_environment_reason_is_about_the_project_not_the_finding(self):
        # The factor is the project's highest-risk environment, so a finding
        # from Development must not read "Found in a production environment".
        r = run('sast', finding={'cwe': '89', 'file_path': 'a.py', 'line': 1},
                priority_breakdown=breakdown(environment=True),
                resolved_intel=intel(has_row=False, epss_source='none', kev_source='none'))
        texts = [x.text for x in r.reasons]
        self.assertIn('The project has a production environment', texts)
        self.assertNotIn('Found in a production environment', texts)

    def test_the_secret_next_step_carries_the_revoke_advice(self):
        r = run('secret', finding={'file_path': 'cfg.json', 'line': 3})
        self.assertEqual(r.next_step['text'], 'Rotate the credential first, then remove it from git history.')
        self.assertIn('revoke it now', r.next_step['note'])

    def test_licence_is_policy_without_priority_and_only_structured_category(self):
        r = run('license', finding={'title': 'GPL-3.0-only', 'license_category': 'reciprocal'})
        self.assertEqual(r.tier, TIER_POLICY)
        self.assertEqual(r.contributions, [])
        self.assertEqual(evidence(r, 'Category').value, 'Reciprocal')
        guessed = run('license', finding={'title': 'commons-io', 'license_category': 'gpl-ish'})
        self.assertEqual(evidence(guessed, 'Category').value, 'Unknown')

    def test_secret_is_exposure_with_rotation_first(self):
        r = run('secret', finding={'file_path': 'src/config/settings.py', 'line': 14})
        self.assertEqual(r.tier, TIER_EXPOSURE)
        self.assertIn('src/config/settings.py:14', r.subline)
        self.assertTrue(r.next_step['text'].startswith('Rotate'))


class ThreatBlockRouteTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = False
        cls.client = cls.app.test_client()
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import db, User
            from models.native import (NativeProduct, NativeProject, NativeEngagement, NativeEnvironment,
                                       NativeScanTool, NativeTest, NativeProjectMember, NativeVulnIntel)
            admin = User(id="admin_fdi9", name="Admin FDI9", email="admin_fdi9@test.com")
            admin.role = "admin"
            db.session.add(admin)
            pt = NativeProduct(name="Type FDI9")
            db.session.add(pt)
            db.session.flush()
            prod = NativeProject(name="Prod FDI9", prod_type_id=pt.id)
            db.session.add(prod)
            db.session.flush()
            eng = NativeEngagement(name="Eng FDI9", product_id=prod.id)
            db.session.add(eng)
            db.session.flush()
            env = NativeEnvironment(name="prod", project_id=eng.id, product_id=prod.id)
            db.session.add(env)
            tool = (NativeScanTool.query.filter_by(name="Trivy Scan").first()  # get-or-create: the IAV-01 catalog may already have written this row (ensure_defaults)
                    or NativeScanTool(name="Trivy Scan"))
            db.session.add(tool)
            db.session.flush()
            test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
            db.session.add(test)
            db.session.add(NativeProjectMember(product_id=prod.id, user_id=admin.id, access_level="admin"))
            db.session.add(NativeVulnIntel(cve="CVE-2021-44228", epss_score=0.944, kev_listed=True,
                                           kev_date_added=date(2021, 12, 10), kev_due_date=date(2021, 12, 24),
                                           kev_ransomware_use="Known"))
            db.session.flush()
            from models.native import NativeFinding
            f = NativeFinding(test_id=test.id, title="Log4Shell", severity="Critical", date=date.today(),
                              component_name="log4j-core", component_version="2.14.1", cve="CVE-2021-44228",
                              cwe="502", cvssv3_score=10.0, mitigation="2.17.1", active=True, false_p=False,
                              duplicate=False, out_of_scope=False, risk_accepted=False)
            db.session.add(f)
            db.session.commit()
            cls.admin_id, cls.finding_id = admin.id, f.id
            db.session.remove()

    def setUp(self):
        from models import db
        self.db = db
        self.ctx = self.app.app_context()
        self.ctx.push()
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(self.admin_id)
            sess["_fresh"] = True
        self.app.config['CACHE'].clear()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _threat_html(self):
        resp = self.client.get(f"/finding/{self.finding_id}")
        self.assertEqual(resp.status_code, 200)
        html = resp.data.decode("utf-8")
        # Threat Analysis is its own card in the content column (layout E,
        # 2026-09-27); the feed freshness sits in its header, the tier on its body.
        m = re.search(r'(<section id="threat".*?)</section>', html, re.DOTALL)
        self.assertIsNotNone(m, "Threat block not rendered")
        return m.group(1)

    def test_kev_finding_renders_the_active_verdict_with_live_kev_details(self):
        block = self._threat_html()
        self.assertIn('data-threat-tier="active"', block)
        self.assertIn("Actively exploited", block)
        self.assertIn("In CISA KEV since Dec 10, 2021 · known use in ransomware campaigns", block)
        self.assertIn("CISA remediation deadline (Dec 24, 2021) has passed", block)
        self.assertIn("2.17.1", block)
        self.assertIn("94.4%", block)
        self.assertIn("Why this priority", block)

    def test_the_cve_evidence_row_opens_the_in_app_cve_page(self):
        """CVP-02: NVD is unreachable from an air-gapped install; the row goes to /cve/<id>, same tab."""
        block = self._threat_html()
        m = re.search(r'<a href="/cve/CVE-2021-44228"([^>]*)>', block)
        self.assertIsNotNone(m, "CVE evidence row does not link to the CVE page")
        self.assertNotIn('target="_blank"', m.group(1))
        self.assertNotIn("nvd.nist.gov", block)

    def test_old_dump_copy_is_gone(self):
        block = self._threat_html()
        for stale in ("Threat Intel Signals", "Uygulanamaz", "Veri yok", "EPSS kaydı yok",
                      "Karar", "FDI-", "Technical Severity"):
            self.assertNotIn(stale, block)

    def test_feed_freshness_comes_from_the_cache_only(self):
        self.assertNotIn("Feeds refreshed", self._threat_html())
        stamp = datetime(2026, 9, 26, 5, 30, tzinfo=timezone.utc).isoformat()
        from services.vuln_intel_service import FEED_REFRESH_CACHE_KEY
        self.app.config['CACHE'].set(FEED_REFRESH_CACHE_KEY, {'epss': stamp, 'kev': stamp}, timeout=0)
        self.assertIn("Feeds refreshed Sep 26, 08:30", self._threat_html())

    def test_successful_ingest_records_the_refresh_in_the_cache(self):
        from services.vuln_intel_service import ingest_epss_file, FEED_REFRESH_CACHE_KEY, feed_refreshed_at
        ingest_epss_file(b"#model_version:v2025\ncve,epss,percentile\nCVE-2021-44228,0.944,0.99\n", self.db.session)
        self.assertIn('epss', self.app.config['CACHE'].get(FEED_REFRESH_CACHE_KEY))
        # Only EPSS so far: "feeds refreshed" must be true of both, so still none.
        self.assertIsNone(feed_refreshed_at())
        from services.vuln_intel_service import _record_feed_refresh
        _record_feed_refresh('kev')
        self.assertIsNotNone(feed_refreshed_at())

    def test_warm_cache_adds_no_select_for_the_epss_threshold(self):
        """The cut-off is a setting; reading it per request would grow the page's SELECT budget."""
        self.client.get(f"/finding/{self.finding_id}")   # warm branding/settings/threshold caches

        def count(patched):
            with sql_counter.statements(self.db.engine, kinds=("select",)) as seen:
                if patched:
                    with patch("routes.projects._cached_epss_threshold", return_value=0.1):
                        self.client.get(f"/finding/{self.finding_id}")
                else:
                    self.client.get(f"/finding/{self.finding_id}")
            return len(seen)

        self.assertEqual(count(patched=False), count(patched=True))


if __name__ == "__main__":
    unittest.main()
