"""NOFIX-REV-01-F8: the evidence an awaiting-fix acceptance rests on is shown where the decision is.

Pins review finding U3 (internal plan NOFIX-REV-01) and the owner decision of 2026-10-23:
  * the finding page shows the advisory ids, the matched range, the registry asked, the last verified date and the
    outcome reason, read from the tracking row; a row no check ever verified says "Not verified yet" and "No evidence
    yet", and nothing is revoked;
  * the risk acceptance list shows "Last verified <date>" instead of "Rechecked Daily", the same evidence in its
    detail, and a link to the tracking row on the monitoring page (staff only);
  * the monitoring page has an "Accepted without evidence" tile and list (count, oldest acceptance, outcome reason),
    keeps its statement count independent of the row count, and opens one row with `?row=`;
  * Turkish renders all of it.
"""
import json
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from models.dashboard import AuditLog, SystemSetting, User  # noqa: E402
from models.native import (  # noqa: E402
    NativeEnvironment,
    NativeFinding,
    NativeNoFixAutoRA,
    NativeNote,
    NativePackageRegistry,
    NativeProduct,
    NativeProject,
    NativeReviewCase,
    NativeRiskAcceptance,
    NativeRiskAcceptanceFinding,
    NativeScanTool,
    NativeTest,
)
from services.findings_service import FindingsService  # noqa: E402
from tests import pg_support, sql_counter  # noqa: E402


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


EVIDENCE = {
    'advisory_ids': ['GHSA-aaaa-bbbb-cccc', 'GHSA-dddd-eeee-ffff'],
    'advisory_source': 'github_advisory_database',
    'matched_ranges': ['>= 4.0.0, < 99.0.0'],
    'registry_name': 'Intel feed',
    'registry_latest_version': '4.17.21',
}


class AwaitingFixEvidenceTestCase(unittest.TestCase):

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
        pt = NativeProduct(name="Type F8")
        cls.db.session.add(pt); cls.db.session.flush()
        prod = NativeProject(name="Prod F8", prod_type_id=pt.id)
        cls.db.session.add(prod); cls.db.session.flush()
        env = NativeEnvironment(name="dev", product_id=prod.id)
        cls.db.session.add(env); cls.db.session.flush()
        tool = NativeScanTool(name="Trivy Scan F8")
        cls.db.session.add(tool); cls.db.session.flush()
        cls.test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        cls.db.session.add(cls.test); cls.db.session.flush()
        for uid, locale in (('admin_f8', None), ('admin_f8_tr', 'tr')):
            user = User(id=uid, name=uid, email=f'{uid}@test.com')
            user.role = 'admin'
            user.locale = locale
            cls.db.session.add(user)
        cls.db.session.commit()

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.query(NativeNote).delete()
        self.db.session.query(AuditLog).delete()
        self.db.session.query(NativeReviewCase).delete()
        self.db.session.query(NativeNoFixAutoRA).delete()
        self.db.session.query(NativeRiskAcceptanceFinding).delete()
        self.db.session.query(NativeRiskAcceptance).delete()
        self.db.session.query(NativeFinding).delete()
        self.db.session.query(NativePackageRegistry).delete()
        self.db.session.query(SystemSetting).filter(
            SystemSetting.key.like('NO_FIX_%')).delete(synchronize_session=False)
        self.db.session.commit()

    # -- helpers ---------------------------------------------------------------------------------------------

    def _login(self, uid='admin_f8'):
        # Flask-Babel keeps the first request's language on `g`, and this class keeps one app context.
        from flask_babel import refresh
        refresh()
        with self.client.session_transaction() as sess:
            sess["_user_id"] = uid
            sess["_fresh"] = True

    def _body(self, path, uid='admin_f8'):
        self._login(uid)
        response = self.client.get(path)
        self.assertEqual(response.status_code, 200, path)
        return response.get_data(as_text=True)

    def _accepted(self, package='lodash', evidence=True, outcome=None, reason=None, accepted_days_ago=10,
                  ra_status='approved', row_status='active', evidence_data=None):
        """A finding with an acceptance in force and its tracking row.

        `evidence=True`: a check established it (last_success_at set, confirmed no fix). `evidence=False`: the legacy
        shape production has (outcome unknown, no successful check, last_success_at NULL)."""
        finding = NativeFinding(
            test_id=self.test.id, title=f'Vulnerability in {package}', severity='High', active=False,
            risk_accepted=True, component_name=package, component_version='4.17.21', tags=['sca'], mitigation='',
            risk_level='high', cve='CVE-2024-0001', date=date.today())
        self.db.session.add(finding)
        self.db.session.flush()
        ra = NativeRiskAcceptance(
            name=f'Awaiting-fix acceptance ({package})', proof='x', status=ra_status, origin='no_fix',
            approved_at=_now() - timedelta(days=accepted_days_ago))
        self.db.session.add(ra)
        self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=finding.id))
        row = NativeNoFixAutoRA(
            finding_id=finding.id, ecosystem='npm', package_name=package, installed_version='4.17.21',
            status=row_status, risk_acceptance_id=ra.id,
            outcome=outcome or ('confirmed_no_fix' if evidence else 'unknown'),
            outcome_reason=reason or ('a fresh advisory covering this exact package at this exact version names no '
                                      'patched version, and the registry has nothing newer that is claimed to fix it'
                                      if evidence else
                                      'the advisory names no entry for this package in this ecosystem, so it '
                                      'establishes nothing about it'),
            outcome_evidence=json.dumps(evidence_data if evidence_data is not None else EVIDENCE) if evidence else None,
            last_success_at=(_now() - timedelta(days=2)) if evidence else None,
            last_checked_at=_now() - timedelta(days=1), failure_streak=0 if evidence else 1)
        self.db.session.add(row)
        self.db.session.commit()
        return finding, ra, row

    # -- the finding page ------------------------------------------------------------------------------------

    def test_finding_page_shows_the_evidence(self):
        finding, _, _ = self._accepted()
        body = self._body(f'/finding/{finding.id}')
        self.assertIn('data-no-fix-evidence', body)
        self.assertIn('data-no-fix-evidence-state="verified"', body)
        self.assertIn('GHSA-aaaa-bbbb-cccc', body)
        self.assertIn('GHSA-dddd-eeee-ffff', body)
        self.assertIn('&gt;= 4.0.0, &lt; 99.0.0', body)
        self.assertIn('Intel feed', body)
        self.assertIn('Last verified', body)
        self.assertNotIn('Not verified yet', body)
        self.assertIn('Confirmed: no fix exists', body)
        self.assertIn('names no patched version', body)
        self.assertNotIn('No evidence yet', body)
        self.assertNotIn('Rechecked Daily', body)

    def test_finding_page_names_a_registry_profile_when_the_evidence_does_not(self):
        profile = NativePackageRegistry(name='Corp npm', ecosystem='npm', protocol='npm', base_url='https://r.example/')
        self.db.session.add(profile)
        self.db.session.commit()
        finding, _, row = self._accepted(evidence_data={**EVIDENCE, 'registry_name': None})
        row.registry_profile_id = profile.id
        self.db.session.commit()
        self.assertIn('Corp npm', self._body(f'/finding/{finding.id}'))

    def test_finding_page_without_evidence_says_so_and_stays_accepted(self):
        finding, ra, row = self._accepted(package='legacy-pkg', evidence=False)
        body = self._body(f'/finding/{finding.id}')
        self.assertIn('data-no-fix-evidence-state="none"', body)
        self.assertIn('No evidence yet', body)
        self.assertIn('Not verified yet', body)
        self.assertIn('names no entry for this package in this ecosystem', body)
        self.assertIn('Could not decide', body)
        self.assertNotIn('Last verified', body)
        # Nothing was decided by looking at it.
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(NativeRiskAcceptance, ra.id).status, 'approved')
        self.assertEqual(self.db.session.get(NativeNoFixAutoRA, row.id).status, 'active')
        self.assertTrue(self.db.session.get(NativeFinding, finding.id).risk_accepted)

    def test_a_finding_without_a_tracking_row_has_no_evidence_block(self):
        finding = NativeFinding(
            test_id=self.test.id, title='Plain finding', severity='High', active=True, component_name='x',
            component_version='1', tags=['sca'], date=date.today())
        self.db.session.add(finding)
        self.db.session.commit()
        body = self._body(f'/finding/{finding.id}')
        self.assertNotIn('data-no-fix-evidence', body)

    def test_finding_details_cost_the_same_statements_with_and_without_a_row(self):
        service = FindingsService(self.db.session)
        plain = NativeFinding(
            test_id=self.test.id, title='Plain finding', severity='High', active=True, component_name='x',
            component_version='1', tags=['sca'], date=date.today())
        self.db.session.add(plain)
        self.db.session.commit()
        finding, _, row = self._accepted()
        profile = NativePackageRegistry(name='Corp npm', ecosystem='npm', protocol='npm', base_url='https://r.example/')
        self.db.session.add(profile)
        self.db.session.commit()
        row.registry_profile_id = profile.id
        self.db.session.commit()

        def measure(finding_id):
            self.db.session.rollback()
            self.db.session.expire_all()
            with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
                details = service.get_finding_by_id(finding_id)
            return len(seen), details

        without_row, details = measure(plain.id)
        self.assertIsNone(details['no_fix_evidence'])
        with_row, details = measure(finding.id)
        self.assertEqual(details['no_fix_evidence']['registry_name'], 'Intel feed')
        self.assertLessEqual(with_row - without_row, 0, 'the evidence block adds statements to the finding page')

    # -- the evidence view -----------------------------------------------------------------------------------

    def test_view_reads_the_row_and_tolerates_bad_json(self):
        from services.no_fix_evidence_view import evidence_view
        _, _, row = self._accepted()
        view = evidence_view(row)
        self.assertTrue(view['has_evidence'])
        self.assertEqual(view['advisory_ids'], ['GHSA-aaaa-bbbb-cccc', 'GHSA-dddd-eeee-ffff'])
        self.assertEqual(view['matched_ranges'], ['>= 4.0.0, < 99.0.0'])
        self.assertTrue(view['via_feed'])
        row.outcome_evidence = '{not json'
        broken = evidence_view(row)
        self.assertEqual(broken['advisory_ids'], [])
        self.assertEqual(broken['matched_ranges'], [])
        self.assertIsNone(evidence_view(None))

    def test_an_unknown_reason_is_shown_as_stored(self):
        from services.no_fix_evidence_view import reason_text
        self.assertEqual(reason_text('connection reset by the registry'), 'connection reset by the registry')
        self.assertEqual(reason_text(None), '')

    # -- the risk acceptance list ----------------------------------------------------------------------------

    def test_list_shows_last_verified_and_the_evidence_and_the_link(self):
        _, ra, row = self._accepted()
        body = self._body('/risk-acceptances/?status=approved')
        self.assertIn('Last verified', body)
        self.assertNotIn('Rechecked Daily', body)
        self.assertIn('data-no-fix-ra-evidence', body)
        self.assertIn('GHSA-aaaa-bbbb-cccc', body)
        self.assertIn(f'/config/no-fix-auto-ra?row={row.id}', body)

    def test_list_without_evidence_says_not_verified_yet(self):
        self._accepted(package='legacy-pkg', evidence=False)
        body = self._body('/risk-acceptances/?status=approved')
        self.assertIn('Not verified yet', body)
        self.assertIn('data-no-fix-evidence-state="none"', body)
        self.assertNotIn('Rechecked Daily', body)

    def test_a_human_acceptance_is_not_given_the_block(self):
        finding = NativeFinding(
            test_id=self.test.id, title='Human RA finding', severity='High', active=False, risk_accepted=True,
            component_name='h', component_version='1', tags=['sca'], date=date.today())
        self.db.session.add(finding)
        self.db.session.flush()
        ra = NativeRiskAcceptance(name='A person asked', proof='x', status='approved', origin='human',
                                  approved_at=_now())
        self.db.session.add(ra)
        self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=finding.id))
        self.db.session.commit()
        body = self._body('/risk-acceptances/?status=approved')
        self.assertIn('A person asked', body)
        self.assertNotIn('data-no-fix-ra-evidence', body)

    def test_list_costs_the_same_statements_for_three_acceptances_and_twelve(self):
        def measure():
            self.db.session.rollback()
            self._login()
            with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
                response = self.client.get('/risk-acceptances/?status=approved')
            self.assertEqual(response.status_code, 200)
            return len(seen)

        for n in range(3):
            self._accepted(package=f'few-{n}', evidence=bool(n % 2))
        small = measure()
        for n in range(9):
            self._accepted(package=f'many-{n}', evidence=bool(n % 2))
        large = measure()
        self.assertEqual(small, large, 'the list issues more statements as the acceptances grow')

    def test_a_retired_acceptance_still_links_to_its_row(self):
        _, ra, row = self._accepted()
        row.risk_acceptance_id = None
        row.retired_risk_acceptance_id = ra.id
        row.status = 'ineligible'
        ra.status = 'expired'
        self.db.session.commit()
        body = self._body('/risk-acceptances/?status=all')
        self.assertIn(f'/config/no-fix-auto-ra?row={row.id}', body)

    # -- the monitoring page ---------------------------------------------------------------------------------

    def test_summary_counts_acceptances_in_force_without_evidence(self):
        from services.no_fix_auto_ra_service import get_no_fix_auto_ra_summary
        _, _, oldest = self._accepted(package='legacy-a', evidence=False, accepted_days_ago=30)
        self._accepted(package='legacy-b', evidence=False, accepted_days_ago=5)
        self._accepted(package='verified', evidence=True)                            # has evidence
        self._accepted(package='ended', evidence=False, ra_status='expired')         # no longer in force
        self._accepted(package='not-active', evidence=False, row_status='needs_review')
        summary = get_no_fix_auto_ra_summary(self.db.session)
        without = summary['without_evidence']
        self.assertEqual(without['total'], 2)
        self.assertEqual(without['oldest_accepted_at'], self.db.session.get(
            NativeRiskAcceptance, oldest.risk_acceptance_id).approved_at)
        rows = summary['without_evidence_rows']
        self.assertEqual([r['package_name'] for r in rows], ['legacy-a', 'legacy-b'])
        self.assertTrue(all(r['evidence']['outcome_reason'] for r in rows))
        self.assertEqual(rows[0]['evidence']['outcome_label'], 'Could not decide')
        # The existing tile still counts every acceptance in force, evidence or not.
        self.assertEqual(summary['counts']['active'], 4)

    def test_the_page_shows_the_tile_and_the_list(self):
        self._accepted(package='legacy-a', evidence=False, accepted_days_ago=30)
        self._accepted(package='legacy-b', evidence=False, accepted_days_ago=5)
        body = self._body('/config/no-fix-auto-ra')
        self.assertIn('data-no-fix-without-evidence-tile', body)
        self.assertIn('data-no-fix-without-evidence', body)
        self.assertIn('Accepted without evidence', body)
        self.assertIn('Oldest accepted', body)
        self.assertIn('legacy-a', body)
        self.assertIn('legacy-b', body)
        self.assertIn('names no entry for this package in this ecosystem', body)
        self.assertIn('Not verified yet', body)  # the active list's Last Verified column
        self.assertIn('?row=', body)

    def test_the_page_with_nothing_unverified_has_a_tile_and_no_list(self):
        self._accepted(package='verified', evidence=True)
        body = self._body('/config/no-fix-auto-ra')
        self.assertIn('data-no-fix-without-evidence-tile', body)
        self.assertIn('Every acceptance has been verified', body)
        self.assertNotIn('id="no-fix-without-evidence"', body)

    def test_a_row_can_be_opened_with_its_evidence(self):
        _, _, row = self._accepted()
        body = self._body(f'/config/no-fix-auto-ra?row={row.id}')
        self.assertIn('data-no-fix-selected', body)
        self.assertIn('GHSA-aaaa-bbbb-cccc', body)
        plain = self._body('/config/no-fix-auto-ra')
        self.assertNotIn('data-no-fix-selected', plain)
        missing = self._body('/config/no-fix-auto-ra?row=999999')
        self.assertNotIn('data-no-fix-selected', missing)

    def test_the_summary_costs_the_same_statements_for_three_rows_and_thirty(self):
        from services.no_fix_auto_ra_service import get_no_fix_auto_ra_summary

        def measure(**kw):
            self.db.session.rollback()
            with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
                get_no_fix_auto_ra_summary(self.db.session, **kw)
            return len(seen)

        for n in range(3):
            self._accepted(package=f'few-{n}', evidence=False)
        small = measure()
        _, _, first = self._accepted(package='first', evidence=False)
        for n in range(26):
            self._accepted(package=f'many-{n}', evidence=False)
        large = measure()
        with_row = measure(row_id=first.id)
        print(f'F8 summary SELECTs: 3 rows={small}, 30 rows={large}, with ?row={with_row}')
        self.assertEqual(small, large, 'the summary issues more statements as the list grows')
        self.assertLessEqual(large, 19)
        self.assertEqual(with_row, large + 1)

    # -- Turkish ---------------------------------------------------------------------------------------------

    def test_turkish_finding_page(self):
        verified, _, _ = self._accepted(package='lodash')
        unverified, _, _ = self._accepted(package='legacy-pkg', evidence=False)
        body = self._body(f'/finding/{verified.id}', uid='admin_f8_tr')
        self.assertIn('Son doğrulama', body)
        self.assertIn('Eşleşen aralık', body)
        self.assertIn('Sorulan depo', body)
        self.assertIn('Kesin: düzeltme yok', body)
        self.assertNotIn('Last verified', body)
        body = self._body(f'/finding/{unverified.id}', uid='admin_f8_tr')
        self.assertIn('Henüz kanıt yok', body)
        self.assertIn('Henüz doğrulanmadı', body)
        self.assertIn('Güvenlik duyurusu bu paket için bu ekosistemde hiçbir kayıt belirtmiyor', body)
        self.assertNotIn('No evidence yet', body)

    def test_turkish_monitoring_page_and_list(self):
        self._accepted(package='legacy-a', evidence=False)
        body = self._body('/config/no-fix-auto-ra', uid='admin_f8_tr')
        self.assertIn('Kanıtsız kabul', body)
        self.assertIn('Henüz doğrulanmadı', body)
        self.assertNotIn('Accepted without evidence', body)
        body = self._body('/risk-acceptances/?status=approved', uid='admin_f8_tr')
        self.assertIn('Henüz doğrulanmadı', body)
        self.assertIn('İzleme satırını aç', body)
        self.assertNotIn('Rechecked Daily', body)

    def test_the_catalogue_holds_the_new_words(self):
        from flask_babel import force_locale, gettext
        with self.app.test_request_context('/'), force_locale('tr'):
            self.assertEqual(gettext('Accepted without evidence'), 'Kanıtsız kabul')
            self.assertEqual(gettext('Not verified yet'), 'Henüz doğrulanmadı')
            self.assertEqual(gettext('No evidence yet'), 'Henüz kanıt yok')


if __name__ == '__main__':
    unittest.main()
