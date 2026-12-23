"""DERIVED-CARD-01: titles, suffix migration, and translated finding-page provenance.

Fixtures are invented; no production access. The application runs against the VM PostgreSQL harness.
"""
import json
import re
from datetime import date, datetime
from unittest import mock

from flask_babel import refresh

from models import User
from models.native import NativeAppUser, NativeFinding, NativeFindingLifecycleEvent as Event, NativeProjectMember
from services import derived_finding_service as derived
from services import inventory_match_service as inv
from services.derived_finding_view_service import finding_card
from tests.inventory_match_support import InventoryBase


class DerivedCardTest(InventoryBase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        with cls.app.app_context():
            from models import db
            member = User(id='card_member', name='Reader', email='card-reader@example.com')
            member.role = 'user'
            db.session.add(member)
            db.session.add(NativeAppUser(username='card-admin', email='s01_admin@test.com'))
            db.session.add(NativeAppUser(username='card-reader', email='card-reader@example.com'))
            db.session.flush()
            db.session.add(NativeProjectMember(product_id=cls.project1, user_id=member.id, access_level='developer'))
            db.session.commit()
            db.session.remove()

    def _finding(self, kind=derived.DERIVED_KIND_ADVISORY, *, cna=False, sources=(), version='1.0.0'):
        from services.cna_package_service import SIGNAL_TAG
        test = derived.derived_test(self.db.session, self.env1)
        tags = ['sca', 'derived', 'ecosystem:npm'] + ([SIGNAL_TAG] if cna else [])
        uid = derived.derived_uid('CVE-2026-40001', 'npm', 'left-pad', version)
        finding = NativeFinding(test_id=test.id, title=f'left-pad {version} - CVE-2026-40001',
                                component_name='left-pad', component_version=version, cve='CVE-2026-40001',
                                severity='High', active=True, date=date.today(), derived_kind=kind, tags=tags,
                                unique_id_from_tool=uid, hash_code=derived.derived_hash(uid),
                                derived_from_finding_ids=list(sources))
        self.db.session.add(finding)
        self.db.session.flush()
        inventory = kind in (derived.DERIVED_KIND_INVENTORY, derived.DERIVED_KIND_INVENTORY_WITHDRAWN)
        self.db.session.add(Event(finding_id=finding.id,
                                  event_type=inv.EVENT_CREATED if inventory else 'derived_created',
                                  actor_name=inv.SYSTEM_ACTOR_NAME if inventory else derived.SYSTEM_ACTOR_NAME,
                                  actor_email=inv.SYSTEM_ACTOR_EMAIL if inventory else derived.SYSTEM_ACTOR_EMAIL,
                                  payload_json=json.dumps({'advisory_ids': ['GHSA-aaaa-bbbb-cccc'],
                                                           'inventory_test_id': 123}),
                                  created_at=datetime(2026, 10, 29, 8, 0)))
        self.db.session.commit()
        return finding

    def _page(self, finding, language='en', admin=True):
        user = self.db.session.get(User, 's01_admin' if admin else 'card_member')
        user.locale = language
        self.db.session.commit()
        refresh()
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'], sess['_fresh'] = user.id, True
        response = client.get(f'/finding/{finding.id}')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_all_four_kinds_have_translated_badges_and_card_content(self):
        kinds = [
            (derived.DERIVED_KIND_ADVISORY, False, 'Derived · package relocation', 'Türetilmiş · Paket taşıma',
             'ADV-14', 'same scan', 'aynı tarama'),
            (derived.DERIVED_KIND_ABSENT, False, 'Derived · package not in any scan',
             'Türetilmiş · Hiçbir taramada olmayan paket', 'ADV-28', 'same Maven group', 'aynı Maven grubundaki'),
            (derived.DERIVED_KIND_INVENTORY, False, 'Inventory Watch', 'Inventory Watch',
             'SBOM-01', 'kept component list', 'saklanan bir bileşen listesi'),
            (derived.DERIVED_KIND_INVENTORY, True, 'CNA signal', 'CNA sinyali',
             'CNA-PKG-01', 'CNA affected data', 'CNA etkilenen sürüm verisi'),
        ]
        for index, (kind, cna, en, tr, rule, en_evidence, tr_evidence) in enumerate(kinds):
            finding = self._finding(kind, cna=cna, version=f'1.0.{index}')
            for language, label, evidence in (('en', en, en_evidence), ('tr', tr, tr_evidence)):
                with self.subTest(kind=kind, cna=cna, language=language):
                    html = self._page(finding, language)
                    card = re.search(r'<section id="why-this-finding".*?</section>', html, re.S)[0]
                    self.assertIn(label, html)
                    self.assertIn('href="#why-this-finding"', html)
                    self.assertIn('Why this finding exists' if language == 'en' else 'Bu bulgu neden var?', card)
                    self.assertIn(rule, card)
                    self.assertIn(evidence, card)
                    self.assertIn('GHSA-aaaa-bbbb-cccc', card)
                    self.assertIn('1.0.' + str(index), card)
                    self.assertIn(f'/docs/{language}/governance/relocated-risk.html#derived-findings-lifecycle', card)
                    self.assertIn(f'/advisory/relocated-risk?finding_id={finding.id}', card)
                    self.assertIn('data-derived-closes', card)
                    self.assertNotIn(derived.DERIVED_TOOL_NAME, re.search(r'<div class="d-flex align-items-center gap-2 flex-wrap small".*?</div>', html, re.S)[0])

    def test_non_derived_has_no_card_and_keeps_scanner_chip_without_provenance_queries(self):
        finding = self.scanner_finding('CVE-2026-40001', 'left-pad', '1.0.0')
        html = self._page(finding)
        self.assertNotIn('id="why-this-finding"', html)
        self.assertNotIn('data-derived-badge', html)
        meta = html[html.index('<!-- Meta row -->'):html.index('<!-- Identifiers:')]
        self.assertIn('Dependency Check Scan', meta)
        self.assertIn('<span class="chip" style="height: 20px; font-size: 11px;">', meta)
        with mock.patch.object(self.db.session, 'query', side_effect=AssertionError('ordinary finding queried provenance')):
            self.assertIsNone(finding_card(self.db.session, finding))

    def test_source_list_is_capped_and_does_not_link_another_project(self):
        sources = [self.scanner_finding('CVE-2026-40001', f'source-{i}', '1.0.0').id for i in range(8)]
        outside = self.scanner_finding('CVE-2026-40001', 'private-source', '1.0.0', env=self.env2)
        finding = self._finding(sources=sources + [outside.id])
        html = self._page(finding, admin=False)
        self.assertEqual(html.count('data-derived-source='), 5)
        self.assertIn('and 3 more source findings', html)
        self.assertNotIn(f'data-derived-source="{outside.id}"', html)
        self.assertNotIn('private-source', html)
        card = finding_card(self.db.session, finding)
        self.assertEqual([source['id'] for source in card['sources']], sources[:5])

    def test_withdraw_is_inside_the_card_for_admin_only_and_not_after_withdrawal(self):
        finding = self._finding()
        html = self._page(finding)
        card = re.search(r'<section id="why-this-finding".*?</section>', html, re.S)[0]
        self.assertIn('data-derived-withdraw', card)
        self.assertIn(f'name="next" value="/finding/{finding.id}"', card)
        self.assertEqual(html.count('data-derived-withdraw'), 1)
        self.assertNotIn('data-derived-withdraw', self._page(finding, admin=False))
        finding.derived_kind = derived.DERIVED_KIND_WITHDRAWN
        self.db.session.commit()
        html = self._page(finding)
        self.assertIn('id="why-this-finding"', html)
        self.assertNotIn('data-derived-withdraw', html)

    def test_latest_decision_is_recorded_not_recomputed_and_creator_missing_is_explicit(self):
        finding = self._finding(derived.DERIVED_KIND_INVENTORY)
        self.db.session.add(Event(finding_id=finding.id, event_type='mitigated',
                                  actor_email=inv.SYSTEM_ACTOR_EMAIL, created_at=datetime(2026, 10, 30, 9, 15)))
        self.db.session.add(Event(finding_id=finding.id, event_type=inv.EVENT_UNCONFIRMED,
                                  created_at=datetime(2026, 10, 30, 10, 15)))
        self.db.session.commit()
        with mock.patch.object(inv, 'lifecycle_decision', side_effect=AssertionError('read-only page ran lifecycle')):
            html = self._page(finding)
        self.assertIn('Closed as mitigated', html)
        self.assertIn('12:15', html)
        self.db.session.query(Event).filter_by(finding_id=finding.id, event_type=inv.EVENT_CREATED).delete()
        self.db.session.commit()
        self.assertIn('Creator was not recorded.', self._page(finding))

    def test_new_inventory_and_cna_titles_omit_suffix_and_keep_uid_identity(self):
        self.scan([('npm', '', 'left-pad', '1.0.0')])
        self.advisory('GHSA-aaaa-bbbb-cccc', 'CVE-2026-40001', 'npm', 'left-pad', fixed='1.1.0')
        target = self.only()
        for cna in (False, True):
            values = dict(target, cna_signal=cna)
            finding = inv.build_finding(self.db.session, values, None)
            self.assertEqual(finding.title, 'CVE-2026-40001: left-pad 1.0.0')
            self.assertEqual(finding.unique_id_from_tool, target['uid'])
            self.assertEqual(finding.hash_code, target['hash'])

    def test_migration_270_is_exact_rerun_safe_and_preserves_identity(self):
        from services.migration_service import _migrate_270_derived_finding_titles, _migration_list
        self.assertIn('270_derived_finding_titles', [name for name, _fn in _migration_list()])
        titles = ['package (derived)', 'package (from the component inventory)',
                  'package (derived) (from the component inventory)', 'package (derived) in the middle',
                  'package (derived) ', 'package (Derived)', 'package (derived-extra)']
        rows = [self._finding(version=f'2.0.{i}') for i in range(len(titles))]
        for finding, title in zip(rows, titles):
            finding.title = title
        ordinary = self.scanner_finding('CVE-2026-40001', 'ordinary', '1.0.0')
        ordinary.title = 'ordinary (derived)'
        self.db.session.commit()
        identities = [(row.unique_id_from_tool, row.hash_code) for row in rows]
        with mock.patch('services.migration_service.logger.info') as log:
            self.assertEqual(_migrate_270_derived_finding_titles(self.app), 3)
            self.assertEqual(_migrate_270_derived_finding_titles(self.app), 0)
            self.assertEqual([call.args[1] for call in log.call_args_list], [3, 0])
        self.db.session.expire_all()
        self.assertEqual([row.title for row in rows], ['package'] * 3 + titles[3:])
        self.assertEqual(ordinary.title, 'ordinary (derived)')
        self.assertEqual([(row.unique_id_from_tool, row.hash_code) for row in rows], identities)
