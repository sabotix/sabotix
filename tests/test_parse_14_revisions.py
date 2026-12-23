"""PARSE-14 part 2: activation, revisions, rollback and the identity-change block (K5 a).

Activation writes the definition, revision 1, the catalogue entry and the audit row in one commit; v3 resolves the new
scanner name at once. A later revision that changes the identity is blocked while active findings exist and allowed
with none; a rollback is a new revision under the same rule. The What's new entry for 0.8.4 names the feature for
admin and sec_admin.
"""
import json
import os
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from tests import pg_support  # noqa: E402
from tests.test_parse_14_schema_v2 import minimal_doc  # noqa: E402


class RevisionsTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from models import db, User
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['CACHE'] = None
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self.admin = User(id='pr-admin', name='A', email='a@pr.test'); self.admin.role = 'admin'
        self.sec = User(id='pr-sec', name='S', email='s@pr.test'); self.sec.role = 'sec_admin'
        db.session.add_all([self.admin, self.sec])
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.id); sess['_fresh'] = True

    def _activate(self, name='AcmeScan', doc=None, user=None, **extra):
        self._login(user or self.admin)
        data = {'name': name, 'category': 'sca', 'aliases': 'acme-sca, AcmeScan JSON',
                'definition': json.dumps(doc or minimal_doc()), 'origin': 'manual'}
        data.update(extra)
        return self.client.post('/config/parsers/builder/activate', data=data)

    def _definition(self, name='AcmeScan'):
        from models.native import NativeParserDefinition
        return self.db.session.query(NativeParserDefinition).filter_by(name=name).one()

    def _findings_for(self, definition, n):
        """`n` active findings imported through the scanner bound to `definition`."""
        from models.native import NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeScanTool, NativeTest
        tool = self.db.session.query(NativeScanTool).filter_by(parser_definition_id=definition.id).one()
        portfolio = NativeProduct(name='pr'); self.db.session.add(portfolio); self.db.session.flush()
        project = NativeProject(name='pr-api', prod_type_id=portfolio.id); self.db.session.add(project); self.db.session.flush()
        env = NativeEnvironment(name='main', product_id=project.id); self.db.session.add(env); self.db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title='AcmeScan', service='api', scan_date=date.today())
        self.db.session.add(test); self.db.session.flush()
        for i in range(n):
            self.db.session.add(NativeFinding(test_id=test.id, title=f'f{i}', severity='High', active=True, date=date.today()))
        self.db.session.add(NativeFinding(test_id=test.id, title='closed', severity='High', active=False, date=date.today()))
        self.db.session.commit()

    # -- activation ----------------------------------------------------------------------------------------------------

    def test_activation_writes_definition_revision_catalogue_and_audit_together(self):
        from models.dashboard import AuditLog
        from models.native import NativeParserDefinitionRevision, NativeScanTool
        from services import scanner_catalog_service as catalog
        from services import parser_definition_schema as schema
        resp = self._activate()
        self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))
        data = resp.get_json()
        self.assertTrue(data['ok'])
        self.assertIn('/config/parsers', data['redirect'])
        definition = self._definition()
        self.assertEqual(definition.schema_version, 2)
        self.assertEqual(definition.revision, 1)
        self.assertEqual(definition.origin, 'manual')
        self.assertEqual(definition.created_by, 'a@pr.test')
        self.assertEqual(definition.file_format, 'json')
        self.assertEqual(definition.dedup_fields, ['unique_id_from_tool'])
        self.assertTrue(schema.is_v2(definition))
        [revision] = self.db.session.query(NativeParserDefinitionRevision).filter_by(definition_id=definition.id).all()
        self.assertEqual(revision.revision, 1)
        self.assertEqual(revision.snapshot, minimal_doc())
        self.assertEqual(revision.identity_fields, schema.identity_fields(minimal_doc()))
        tool = self.db.session.query(NativeScanTool).filter_by(parser_definition_id=definition.id).one()
        self.assertEqual(tool.name, 'AcmeScan')
        self.assertEqual(tool.category, 'sca')
        self.assertEqual(tool.aliases, ['acme-sca', 'AcmeScan JSON'])
        self.assertTrue(tool.import_enabled)
        self.assertIs(catalog.resolve_scanner(self.db.session, 'acme-sca'), tool)
        self.assertEqual(catalog.closing_capability(tool), catalog.NEVER_CLOSES)
        audit = self.db.session.query(AuditLog).filter_by(action='parser_activate').all()
        self.assertEqual(len(audit), 1)
        self.assertEqual(str(audit[0].target_id), str(definition.id))
        self.assertIn('AcmeScan', audit[0].detail)
        # The import resolves the name to the v2 parser.
        from services.parsers import get_parser
        from services.parsers.universal import UniversalParser
        self.assertIsInstance(get_parser('AcmeScan', self.db.session), UniversalParser)

    def test_activation_refuses_a_taken_name_an_invalid_document_and_writes_nothing_then(self):
        from models.dashboard import AuditLog
        from models.native import NativeParserDefinition, NativeScanTool
        self.assertTrue(self._activate().get_json()['ok'])
        before = (self.db.session.query(NativeParserDefinition).count(), self.db.session.query(NativeScanTool).count(),
                  self.db.session.query(AuditLog).count())
        resp = self._activate()
        self.assertEqual(resp.status_code, 422)
        self.assertFalse(resp.get_json()['ok'])
        self.assertTrue(any('name' in e.lower() for e in resp.get_json()['errors']))
        doc = minimal_doc(dedup_fields=['severity'])
        resp = self._activate(name='Other', doc=doc)
        self.assertEqual(resp.status_code, 422)
        self.assertTrue(any('severity' in e for e in resp.get_json()['errors']))
        resp = self._activate(name='Trivy Scan')                 # a built-in scanner's name
        self.assertEqual(resp.status_code, 422)
        self.assertEqual((self.db.session.query(NativeParserDefinition).count(), self.db.session.query(NativeScanTool).count(),
                          self.db.session.query(AuditLog).count()), before)

    def test_sec_admin_activates_too(self):
        self.assertTrue(self._activate(user=self.sec).get_json()['ok'])
        self.assertEqual(self._definition().created_by, 's@pr.test')

    # -- revisions -------------------------------------------------------------------------------------------------------

    def test_a_revision_that_keeps_the_identity_is_saved_and_listed(self):
        from models.native import NativeParserDefinitionRevision
        self.assertTrue(self._activate().get_json()['ok'])
        definition = self._definition()
        doc = minimal_doc()
        doc['sections'][0]['severity']['mapping']['moderate'] = 'Medium'
        resp = self._activate(definition_id=str(definition.id), doc=doc, note='moderate added')
        self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))
        self.assertTrue(resp.get_json()['ok'])
        self.db.session.expire_all()
        definition = self._definition()
        self.assertEqual(definition.revision, 2)
        self.assertEqual(definition.definition['sections'][0]['severity']['mapping']['moderate'], 'Medium')
        self.assertEqual(definition.updated_by, 'a@pr.test')
        revisions = self.db.session.query(NativeParserDefinitionRevision).filter_by(definition_id=definition.id) \
            .order_by(NativeParserDefinitionRevision.revision).all()
        self.assertEqual([r.revision for r in revisions], [1, 2])
        self.assertEqual(revisions[1].note, 'moderate added')
        self._login(self.admin)
        html = self.client.get(f'/config/parsers/{definition.id}/revisions').get_data(as_text=True)
        self.assertIn('moderate added', html)
        self.assertIn('/revisions/1/rollback', html)
        self.assertNotIn('/revisions/2/rollback', html)        # the active revision has nothing to roll back to

    def test_an_identity_change_is_blocked_while_active_findings_exist_and_allowed_without(self):
        from models.dashboard import AuditLog
        self.assertTrue(self._activate().get_json()['ok'])
        definition = self._definition()
        changed = minimal_doc(dedup_fields=['title', 'file_path', 'line'])
        # No findings yet: allowed.
        resp = self._activate(definition_id=str(definition.id), doc=changed)
        self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))
        self.db.session.expire_all()
        self.assertEqual(self._definition().revision, 2)
        self._findings_for(self._definition(), 38)
        back = minimal_doc()
        resp = self._activate(definition_id=str(definition.id), doc=back)
        self.assertEqual(resp.status_code, 409, resp.get_data(as_text=True))
        data = resp.get_json()
        self.assertFalse(data['ok'])
        self.assertTrue(data['blocked'])
        self.assertEqual(data['active_findings'], 38)
        self.assertTrue(any('dedup_fields' in c for c in data['changes']))
        self.assertIn('38', data['html'])
        self.db.session.expire_all()
        self.assertEqual(self._definition().revision, 2)
        self.assertEqual(self.db.session.query(AuditLog).filter_by(action='parser_revision_blocked').count(), 1)
        # A change that leaves the identity alone still goes through.
        same = minimal_doc(dedup_fields=['title', 'file_path', 'line'])
        same['tags'] = ['acme']
        resp = self._activate(definition_id=str(definition.id), doc=same)
        self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))
        self.db.session.expire_all()
        self.assertEqual(self._definition().revision, 3)

    def test_rollback_is_a_new_revision_under_the_same_identity_rule(self):
        from models.native import NativeParserDefinitionRevision
        self.assertTrue(self._activate().get_json()['ok'])
        definition = self._definition()
        doc = minimal_doc()
        doc['tags'] = ['v2']
        self.assertTrue(self._activate(definition_id=str(definition.id), doc=doc).get_json()['ok'])
        self._login(self.admin)
        resp = self.client.post(f'/config/parsers/{definition.id}/revisions/1/rollback', follow_redirects=False)
        self.assertEqual(resp.status_code, 302)
        self.db.session.expire_all()
        definition = self._definition()
        self.assertEqual(definition.revision, 3)
        self.assertEqual(definition.definition, minimal_doc())
        rows = self.db.session.query(NativeParserDefinitionRevision).filter_by(definition_id=definition.id).all()
        self.assertEqual(sorted(r.revision for r in rows), [1, 2, 3])
        self.assertIn('rollback', (max(rows, key=lambda r: r.revision).note or '').lower())
        # Identity change through a rollback with active findings: blocked the same way.
        changed = minimal_doc(dedup_fields=['title', 'file_path', 'line'])
        self.assertTrue(self._activate(definition_id=str(definition.id), doc=changed).get_json()['ok'])
        self._findings_for(self._definition(), 2)
        resp = self.client.post(f'/config/parsers/{definition.id}/revisions/1/rollback', follow_redirects=True)
        self.assertEqual(resp.status_code, 200)
        self.db.session.expire_all()
        self.assertEqual(self._definition().revision, 4)
        self.assertIn('2 active findings', resp.get_data(as_text=True))

    def test_the_builder_opens_a_v1_definition_as_a_v2_draft(self):
        from models.native import NativeParserDefinition
        v1 = NativeParserDefinition(name='legacy', file_format='csv', findings_path=None,
                                    field_mappings={'title': 'Vulnerability', 'severity': 'Risk'}, severity_mapping={},
                                    dedup_fields=[])
        self.db.session.add(v1); self.db.session.commit()
        self._login(self.admin)
        html = self.client.get(f'/config/parsers/builder?definition={v1.id}').get_data(as_text=True)
        self.assertIn('"schema_version": 2', html)       # the page's JSON config (tojson keeps the quotes)
        self.assertIn('legacy', html)

    def test_whats_new_names_the_feature_for_admin_and_sec_admin(self):
        from services.whats_new import ENTRIES
        # The part 2 entry shipped with 0.8.5 (it did not ride 0.8.4); part 3 adds its own under 0.8.6.
        [entry] = [e for e in ENTRIES if e.version == '0.8.5' and e.link_endpoint == 'config.parser_builder']
        self.assertEqual(set(entry.roles), {'admin', 'sec_admin'})
        self.assertIn('dry run', str(entry.body).lower())


if __name__ == '__main__':
    unittest.main()
