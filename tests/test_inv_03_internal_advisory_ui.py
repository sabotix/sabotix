"""INV-03 part 2: the internal advisory pages, the preview, publication (K2), the finding text and the /cve/ redirect.

Plan: internal plan INV-03. Run with
`vm_pytest.sh --guard-lite <wt> <label> tests/test_inv_03_internal_advisory_ui.py
tests/test_inv_03_internal_advisory_budget.py tests/test_inv_03_internal_rows_excluded.py -q -n 2`.

- roles: staff (admin, sec_admin) write; a manager reads everything and writes nothing (403); anyone else reads only a
  published advisory with a finding in a project they hold a grant on (404 otherwise, a draft or a withdrawn one too);
- the form refuses a missing title, an unreadable range and a malformed CVE with the service's message (400), writes
  nothing, and keeps what was typed;
- the preview counts this advisory's matches only, says why some would not open, names the projects and their owners,
  and writes nothing (a draft's rows exist only inside a rolled-back savepoint);
- publishing with Inventory Watch switched off writes the rows and opens no finding; switched on, it opens them at once
  (trigger `internal_advisory`), each with the `internal-advisory` tag and the text "Created by Inventory Watch from
  internal advisory INT-n", and the decision commits with its audit row under the person;
- the finding page says where the finding came from and links the advisory; `/cve/INT-n` opens the advisory's page;
- withdrawing needs a reason and closes the findings; the page escapes the stored text and the references.
"""
import os
import sys
from datetime import date, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import text

from tests.inventory_match_support import KEY, InventoryBase

RANGE = '>=1.0.0, <1.4.2'
TITLE = 'Left-pad RCE <script>alert(1)</script>'


class _Base(InventoryBase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        with cls.app.app_context():
            from models import db, User
            for user_id, role in (('ia_sec', 'sec_admin'), ('ia_mgr', 'manager'), ('ia_dev', 'user'),
                                  ('ia_out', 'user')):
                user = User(id=user_id, name=f'Name {user_id}', email=f'{user_id}@test.com')
                user.role = role
                db.session.add(user)
            db.session.commit()
            db.session.remove()

    def setUp(self):
        super().setUp()
        with self.db.engine.begin() as conn:
            for table in ('n_internal_advisory', 'n_review_case', 'n_product_member'):
                conn.execute(text(f'DELETE FROM {table}'))
            conn.execute(text("DELETE FROM audit_log WHERE action LIKE 'internal_advisory%' "
                              "OR action = 'inventory_match_finding_created'"))
        from models.native import NativeProjectMember
        self.db.session.add(NativeProjectMember(product_id=self.project1, user_id='ia_dev', access_level='viewer'))
        self.db.session.add(NativeProjectMember(product_id=self.project1, user_id='ia_sec', access_level='owner'))
        self.db.session.commit()
        from services import internal_advisory_service as ias
        self.ias = ias
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.admin.locale = 'en'
        self.db.session.commit()
        self.client = self.app.test_client()
        self.login(self.admin.id)

    def login(self, user_id):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user_id)
            sess['_fresh'] = True

    def _switch(self, on):
        self.settings.set(KEY, 'true' if on else 'false')

    def _draft(self, *, cve=None, rng=RANGE, package='left-pad', title='Left-pad RCE'):
        return self.ias.create_draft(
            self.db.session, self.admin, title=title, description='Seen in the wild.\nSecond line.',
            cve=cve, severity='Critical', references=['https://example.test/notice'],
            affected=[{'ecosystem': 'npm', 'package': package, 'vulnerable_version_range': rng,
                       'first_patched_version': '1.4.2'}])

    def _intel_count(self):
        from models.native import NativeAdvisoryIntel
        self.db.session.expire_all()
        return self.db.session.query(NativeAdvisoryIntel).count()

    def _findings(self):
        from models.native import NativeFinding
        self.db.session.expire_all()
        return (self.db.session.query(NativeFinding).filter(NativeFinding.derived_kind == 'inventory_match')
                .order_by(NativeFinding.id).all())

    def _audits(self, action):
        from models.dashboard import AuditLog
        self.db.session.expire_all()
        return self.db.session.query(AuditLog).filter_by(action=action).all()

    def _get(self, url, status=200):
        resp = self.client.get(url)
        self.assertEqual(resp.status_code, status, (url, resp.status_code))
        return resp.get_data(as_text=True)

    def _post(self, url, data=None):
        return self.client.post(url, data=data or {})

    def _form(self, **overrides):
        data = {'title': 'Foo-http RCE', 'description': 'A zero day.', 'cve': '', 'severity': 'High',
                'cvss_score': '', 'cvss_vector': '', 'references': 'https://example.test/a',
                'affected_ecosystem': ['npm', 'npm'], 'affected_package': ['left-pad', ''],
                'affected_range': [RANGE, ''], 'affected_fixed': ['1.4.2', '']}
        data.update(overrides)
        return data

    def _two_environments(self):
        """env1 (project one) lists left-pad 1.0.0 today; env2 (project two) lists 1.3.0 in a stale list."""
        from services.scan_stream_service import DEFAULT_STALE_DAYS
        self.scan([('npm', '', 'left-pad', '1.0.0')])
        self.scan([('npm', '', 'left-pad', '1.3.0'), ('npm', '', 'other', '9.0.0')], env=self.env2,
                  scan_date=date.today() - timedelta(days=DEFAULT_STALE_DAYS + 5))

    def _published_with_finding(self):
        self._two_environments()
        advisory = self._draft()
        self._switch(True)
        self.ias.publish(self.db.session, advisory.id, self.admin, settings=self.settings)
        findings = self._findings()
        self.assertEqual(len(findings), 1)
        return advisory, findings[0]


class RolesTest(_Base):

    def test_staff_write_and_a_manager_only_reads(self):
        advisory = self._draft()
        self.assertIn('data-internal-advisories', self._get('/advisories/internal/'))
        self.assertIn('data-new-advisory', self._get('/advisories/internal/'))
        self._get('/advisories/internal/new')
        self.login('ia_sec')
        self._get(f'/advisories/internal/{advisory.id}/edit')
        self.login('ia_mgr')
        page = self._get('/advisories/internal/')
        self.assertIn(advisory.advisory_id, page)
        self.assertNotIn('data-new-advisory', page)
        detail = self._get(f'/advisories/internal/{advisory.id}')
        self.assertNotIn('data-advisory-actions', detail)
        self._get('/advisories/internal/new', status=403)
        self._get(f'/advisories/internal/{advisory.id}/preview', status=403)
        for action in ('publish', 'withdraw'):
            self.assertEqual(self._post(f'/advisories/internal/{advisory.id}/{action}').status_code, 403)
        self.assertEqual(self._post('/advisories/internal/new', self._form()).status_code, 403)

    def test_a_viewer_reads_only_a_published_advisory_that_affects_a_granted_project(self):
        advisory, _finding = self._published_with_finding()
        draft = self._draft(title='Another draft')
        self.login('ia_dev')            # grant on project one, where the finding is
        self.assertIn(advisory.advisory_id, self._get('/advisories/internal/'))
        self.assertNotIn(draft.advisory_id, self._get('/advisories/internal/'))
        page = self._get(f'/advisories/internal/{advisory.id}')
        self.assertIn('s01-one', page)
        self.assertNotIn(' · s01_admin', page, 'people are named to staff and managers only')
        self._get(f'/advisories/internal/{draft.id}', status=404)
        self._get('/advisories/internal/new', status=403)
        self.login('ia_out')            # no grant at all: the baseline viewer access is not one
        self._get(f'/advisories/internal/{advisory.id}', status=404)
        self.assertNotIn(advisory.advisory_id, self._get('/advisories/internal/'))
        self.login('ia_dev')
        self.ias.withdraw(self.db.session, advisory.id, self.admin, reason='false alarm')
        self._get(f'/advisories/internal/{advisory.id}', status=404)


class FormTest(_Base):

    def test_a_new_draft_is_saved_and_audited(self):
        resp = self._post('/advisories/internal/new', self._form())
        self.assertEqual(resp.status_code, 302)
        from models.native import NativeInternalAdvisory
        advisory = self.db.session.query(NativeInternalAdvisory).one()
        self.assertEqual(advisory.status, 'draft')
        self.assertEqual([(r.ecosystem, r.package_name, r.vulnerable_version_range) for r in advisory.affected],
                         [('npm', 'left-pad', RANGE)])
        self.assertTrue(resp.headers['Location'].endswith(f'/advisories/internal/{advisory.id}'))
        self.assertEqual(self._intel_count(), 0)
        self.assertEqual(len(self._audits('internal_advisory_draft_saved')), 1)

    def test_refusals_show_the_message_keep_the_input_and_write_nothing(self):
        from models.native import NativeInternalAdvisory
        cases = (({'title': ''}, 'Enter a title.'),
                 ({'affected_range': ['~~what', '']}, 'cannot be read'),
                 ({'cve': 'CVE-12'}, 'Enter the CVE as CVE-YYYY-NNNN'))
        for overrides, message in cases:
            with self.subTest(overrides=overrides):
                resp = self._post('/advisories/internal/new', self._form(**overrides))
                self.assertEqual(resp.status_code, 400)
                page = resp.get_data(as_text=True)
                self.assertIn('data-form-error', page)
                self.assertIn(message, page)
                self.assertIn('left-pad', page, 'the typed rows are drawn again')
        self.assertEqual(self.db.session.query(NativeInternalAdvisory).count(), 0)

    def test_editing_a_published_advisory_keeps_its_cve_readonly(self):
        advisory = self._draft(cve='CVE-2026-12345')
        self.ias.publish(self.db.session, advisory.id, self.admin, settings=self.settings)
        page = self._get(f'/advisories/internal/{advisory.id}/edit')
        self.assertIn('readonly', page)
        resp = self._post(f'/advisories/internal/{advisory.id}/edit', self._form(cve='CVE-2026-99999'))
        self.assertEqual(resp.status_code, 400)
        self.assertIn('cannot be changed', resp.get_data(as_text=True))


class PreviewTest(_Base):

    def test_the_preview_counts_this_advisory_only_and_writes_nothing(self):
        from services import internal_advisory_view_service as view
        self._two_environments()
        other = self._draft(package='other', rng='>=9.0.0', title='Other package')
        self.ias.publish(self.db.session, other.id, self.admin, settings=self.settings)
        advisory = self._draft()
        before = self._intel_count()
        result = view.preview(self.db.session, advisory, settings=self.settings)
        self.db.session.rollback()
        self.assertEqual(result['counts']['environments'], 2, result)
        self.assertEqual(result['counts']['targets'], 2, result)
        self.assertEqual(result['counts']['would_open'], 1, result)
        self.assertEqual(result['reasons'], {'inventory_stale': 1})
        self.assertEqual([p['project'] for p in result['projects']], ['s01-one', 's01-two'])
        self.assertEqual(result['projects'][0]['owner'], 'Name ia_sec')
        self.assertFalse(result['switch_on'])
        self.assertEqual(self._intel_count(), before, 'the preview wrote nothing')
        page = self._get(f'/advisories/internal/{advisory.id}/preview')
        self.assertIn('data-reason="inventory_stale"', page)
        self.assertIn('Name ia_sec', page)
        self.assertIn('Inventory Watch is switched off', page)
        self.assertEqual(self._intel_count(), before)
        self.assertEqual(self._findings(), [])


class PublishTest(_Base):

    def test_switch_off_writes_the_rows_and_opens_nothing(self):
        self._two_environments()
        advisory = self._draft()
        resp = self._post(f'/advisories/internal/{advisory.id}/publish')
        self.assertEqual(resp.status_code, 302)
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(type(advisory), advisory.id).status, 'published')
        self.assertEqual(self._intel_count(), 1)
        self.assertEqual(self._findings(), [])
        self.assertIn('Inventory Watch is switched off', self._get(f'/advisories/internal/{advisory.id}'))
        audits = self._audits('internal_advisory_publish')
        self.assertEqual(len(audits), 1)

    def test_switch_on_opens_the_findings_at_once_with_their_text_and_tag(self):
        import json
        self._two_environments()
        advisory = self._draft()
        self._switch(True)
        resp = self._post(f'/advisories/internal/{advisory.id}/publish')
        self.assertEqual(resp.status_code, 302)
        findings = self._findings()
        self.assertEqual(len(findings), 1, 'the stale list opens nothing')
        finding = findings[0]
        self.assertIn('internal-advisory', finding.tags)
        self.assertIn('inventory-match', finding.tags)
        self.assertTrue(finding.description.startswith(
            f"Created by Inventory Watch from internal advisory {advisory.advisory_id} 'Left-pad RCE'."),
            finding.description)
        self.assertEqual(finding.advisory_id, advisory.advisory_id)
        self.assertIsNone(finding.cve)
        from models.native import NativeFindingLifecycleEvent as Event
        event = self.db.session.query(Event).filter_by(finding_id=finding.id,
                                                       event_type='inventory_match_created').one()
        self.assertEqual(json.loads(event.payload_json)['trigger'], 'internal_advisory')
        publish = self._audits('internal_advisory_publish')
        self.assertEqual(len(publish), 1)
        self.assertEqual(str(self._audits('inventory_match_finding_created')[0].target_id), str(finding.id))
        page = self._get(f'/finding/{finding.id}')
        self.assertIn(f'data-inventory-watch-internal="{advisory.advisory_id}"', page)
        self.assertIn(f'Created by Inventory Watch from internal advisory {advisory.advisory_id}', page)
        self.assertIn(f'/advisories/internal/{advisory.id}', page)
        detail = self._get(f'/advisories/internal/{advisory.id}')
        self.assertIn('data-affected-environment', detail)


class PagesTest(_Base):

    def test_cve_links_of_an_internal_id_open_its_page(self):
        advisory = self._draft()
        resp = self.client.get(f'/cve/{advisory.advisory_id}')
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(resp.headers['Location'].endswith(f'/advisories/internal/{advisory.id}'))
        resp = self.client.get(f'/cve/int-00{advisory.id}')
        self.assertEqual(resp.status_code, 301)
        self.assertTrue(resp.headers['Location'].endswith(f'/cve/{advisory.advisory_id}'))
        from services.cve_page_service import normalize_page_id
        self.assertEqual(normalize_page_id('INT-7'), 'INT-7')
        self.assertIsNone(normalize_page_id('INT-'))
        self.assertIsNone(normalize_page_id('INT-0'))

    def test_withdrawing_needs_a_reason_and_closes_the_findings(self):
        advisory, finding = self._published_with_finding()
        resp = self._post(f'/advisories/internal/{advisory.id}/withdraw', {'reason': '  '})
        self.assertEqual(resp.status_code, 302)
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(type(advisory), advisory.id).status, 'published')
        resp = self._post(f'/advisories/internal/{advisory.id}/withdraw', {'reason': 'Vendor says no impact'})
        self.assertEqual(resp.status_code, 302)
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(type(advisory), advisory.id).status, 'withdrawn')
        closed = self.db.session.get(type(finding), finding.id)
        self.assertTrue(closed.out_of_scope)
        self.assertEqual(len(self._audits('internal_advisory_withdraw')), 1)
        page = self._get(f'/advisories/internal/{advisory.id}')
        self.assertIn('Vendor says no impact', page)
        self.assertNotIn('data-withdraw-form', page)

    def test_the_page_escapes_stored_text_and_references(self):
        advisory = self._draft(title=TITLE)
        advisory.references_json = '["javascript:alert(1)", "https://example.test/ok"]'
        self.db.session.commit()
        page = self._get(f'/advisories/internal/{advisory.id}')
        self.assertNotIn('<script>alert(1)</script>', page)
        self.assertIn('&lt;script&gt;', page)
        self.assertNotIn('href="javascript:', page)
        self.assertIn('href="https://example.test/ok"', page)
        self.assertIn('Second line.', page)
