"""A registry section a settings page renders can be saved (the "Automatic issues" Save answered 400).

`routes/config.py` `_registry_section(GROUP)` renders a section; `save_registry_settings` answers 400 for any group not
in `_REGISTRY_PAGES`. INTG-12's `ISSUE_RULES_PAGE` was rendered but never listed, so its Save could not work, and the
tests set the switch through `SettingsService.set`, which skips the form. These tests pin:

- the section's form, posted as an admin with its confirmation, saves `ISSUE_RULES_ENABLED`, audits it and returns to
  the tab's anchor; without the confirmation nothing is written; a sec_admin is refused (the spec's edit role is admin)
  and a manager is stopped by the guard;
- every group a settings page renders through `_registry_section(...)` is in `_REGISTRY_PAGES`, the list derived from
  the code of `routes/`, not copied by hand.
"""
import ast
import glob
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import setting_registry as registry

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAVE = '/config/settings/registry/save'
KEY = 'ISSUE_RULES_ENABLED'
GROUP = 'connected-features|Automatic issues'


def rendered_groups():
    """The (page, section) of every `_registry_section(NAME)` call in `routes/`, NAME resolved in `setting_registry`."""
    found = {}
    for path in sorted(glob.glob(os.path.join(ROOT, 'routes', '*.py'))):
        with open(path, encoding='utf-8') as handle:
            tree = ast.parse(handle.read(), path)
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                    and node.func.id == '_registry_section' and node.args):
                continue
            arg = node.args[0]
            if not isinstance(arg, ast.Name):
                raise AssertionError(f'{path}:{node.lineno}: _registry_section takes a named *_PAGE constant')
            found[getattr(registry, arg.id)] = f'{os.path.basename(path)}:{node.lineno}'
    return found


class EverySectionCanBeSavedTestCase(unittest.TestCase):

    def test_every_rendered_section_has_a_save_page(self):
        from routes.config import _REGISTRY_PAGES
        found = rendered_groups()
        self.assertIn(registry.ISSUE_RULES_PAGE, found)              # the derivation sees the section that broke
        self.assertGreaterEqual(len(found), 15)
        for group, where in found.items():
            with self.subTest(group=group, rendered_at=where):
                self.assertIn(group, _REGISTRY_PAGES, f'{group} is rendered at {where} but its Save answers 400')

    def test_every_listed_section_is_registered(self):
        from routes.config import _REGISTRY_PAGES
        for group in _REGISTRY_PAGES:
            with self.subTest(group=group):
                self.assertTrue(registry.specs_in(group))


class IssueRulesSaveTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        from tests import pg_support
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)

    def setUp(self):
        from models import AuditLog, SystemSetting, db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        db.session.query(SystemSetting).filter_by(key=KEY).delete(synchronize_session=False)
        db.session.query(AuditLog).filter_by(action='settings_update', target_id=KEY).delete(
            synchronize_session=False)
        db.session.commit()

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def client_for(self, role):
        from flask_babel import refresh
        from models import User
        uid = f'regsave-{role}'
        if self.db.session.get(User, uid) is None:
            user = User(id=uid, name=uid, email=f'{uid}@example.com')
            user.role = role
            self.db.session.add(user)
            self.db.session.commit()
        refresh()
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        return client

    def form(self, value='true', confirmed=True):
        """The section as the page posts it (the switch with the value it showed), and the confirmation step's field."""
        data = {'group': GROUP, KEY: value, f'original__{KEY}': 'false'}
        if confirmed:
            data[f'confirm__{KEY}'] = 'yes'
        return data

    def row(self):
        from models import SystemSetting
        self.db.session.expire_all()
        return self.db.session.get(SystemSetting, KEY)

    def audits(self):
        from models import AuditLog
        self.db.session.expire_all()
        return self.db.session.query(AuditLog).filter_by(action='settings_update', target_id=KEY).all()

    def test_an_admin_saves_the_switch_and_it_is_audited(self):
        response = self.client_for('admin').post(SAVE, data=self.form())
        self.assertEqual(response.status_code, 302)
        location = response.headers['Location']
        self.assertTrue(location.endswith('#' + registry.anchor_of(registry.ISSUE_RULES_PAGE)), location)
        self.assertIn('/config/connected-features#', location)
        self.assertEqual(self.row().value, 'true')
        [audit] = self.audits()
        self.assertEqual(audit.user_id, 'regsave-admin')
        self.assertIn(f'{KEY}:', audit.detail)
        self.assertIn('true', audit.detail)

    def test_without_the_confirmation_nothing_is_written(self):
        response = self.client_for('admin').post(SAVE, data=self.form(confirmed=False))
        self.assertEqual(response.status_code, 302)
        self.assertIsNone(self.row())
        self.assertEqual(self.audits(), [])

    def test_a_sec_admin_is_refused_because_the_switch_is_admin_only(self):
        response = self.client_for('sec_admin').post(SAVE, data=self.form())
        self.assertEqual(response.status_code, 302)
        self.assertIsNone(self.row())
        self.assertEqual(self.audits(), [])

    def test_a_manager_is_stopped_by_the_guard(self):
        response = self.client_for('manager').post(SAVE, data=self.form())
        self.assertEqual(response.status_code, 403)
        self.assertIsNone(self.row())


if __name__ == '__main__':
    unittest.main()
