"""CPE-02 part 14 (K3 = a): the mapping page on Settings, Advisory: who may write, CSRF, refusals, escaping.

Plan: internal plan CPE-02, Parça 14. The routes are `security_config_required`: sec_admin
and admin write; anyone else is sent away with a flash (the app's answer for this decorator) and nothing is written.
"""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = '/config/settings/advisory'
CREATE = '/config/advisory/cpe-mappings'
EVIDENCE = 'https://issues.example.test/THRIFT-1234'


def _form(**changes):
    data = {'ecosystem': 'maven', 'package_pattern': 'org.apache.thrift:libfb303', 'cpe_vendor': 'apache',
            'cpe_product': 'thrift', 'evidence_url': EVIDENCE, 'note': 'seen in the notes'}
    data.update(changes)
    return data


class _RouteCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        with cls.app.app_context():
            run_migrations(cls.app)

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        from models import AuditLog, db
        from models.native import NativeCpePackageMapping
        self.db = db
        self.addCleanup(db.session.remove)
        db.session.query(NativeCpePackageMapping).delete()
        db.session.commit()
        self.audit_floor = db.session.query(db.func.coalesce(db.func.max(AuditLog.id), 0)).scalar()

    def client_for(self, role, *, email=None, uid=None):
        from models import User
        uid = uid or f'cpe02p14-route-{role}'
        user = self.db.session.get(User, uid)
        if user is None:
            user = User(id=uid, name=f'Route {role}', email=email or f'{uid}@example.com')
            user.role = role
            self.db.session.add(user)
            self.db.session.commit()
        self.app.config['WTF_CSRF_ENABLED'] = False
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        return client

    def rows(self):
        from models.native import NativeCpePackageMapping
        self.db.session.expire_all()
        return self.db.session.query(NativeCpePackageMapping).order_by(NativeCpePackageMapping.id).all()

    def audits(self):
        from models import AuditLog
        self.db.session.expire_all()
        return (self.db.session.query(AuditLog).filter(AuditLog.target_type == 'cpe_package_mapping',
                                                       AuditLog.id > self.audit_floor).order_by(AuditLog.id).all())

    def seed(self, **changes):
        from services import cpe_mapping_service as cms
        from models import User
        actor = self.db.session.get(User, 'cpe02p14-route-sec_admin')
        if actor is None:
            self.client_for('sec_admin')
            actor = self.db.session.get(User, 'cpe02p14-route-sec_admin')
        data = _form(**changes)
        return cms.create_mapping(self.db.session, ecosystem=data['ecosystem'],
                                  package_pattern=data['package_pattern'], cpe_vendor=data['cpe_vendor'],
                                  cpe_product=data['cpe_product'], evidence_url=data['evidence_url'],
                                  note=data['note'], actor=actor)

    @staticmethod
    def flashes(client):
        with client.session_transaction() as sess:
            return [tuple(item) for item in sess.pop('_flashes', [])]


class WriteTestCase(_RouteCase):

    def test_sec_admin_and_admin_add_a_mapping_that_is_audited(self):
        for role, expected in (('sec_admin', 1), ('admin', 2)):
            with self.subTest(role):
                client = self.client_for(role)
                response = client.post(CREATE, data=_form(package_pattern=f'org.apache.thrift:{role}'))
                self.assertEqual(response.status_code, 302)
                self.assertTrue(response.headers['Location'].endswith(f'{PAGE}#cpe-mappings'))
                self.assertEqual([category for category, _ in self.flashes(client)], ['success'])
                self.assertEqual(len(self.rows()), expected)
        first, second = self.rows()
        self.assertEqual((first.created_by, second.created_by), ('cpe02p14-route-sec_admin@example.com',
                                                                 'cpe02p14-route-admin@example.com'))
        self.assertEqual([(a.action, a.user_role) for a in self.audits()],
                         [('cpe_mapping_create', 'sec_admin'), ('cpe_mapping_create', 'admin')])

    def test_nobody_else_writes(self):
        mapping = self.seed()
        self.db.session.expire_all()
        before_audits = len(self.audits())
        for role in ('po', 'user'):
            client = self.client_for(role)
            urls = {
                CREATE: _form(package_pattern='g:other'),
                f'{CREATE}/{mapping.id}/update': {'evidence_url': 'https://other.example.test/x', 'note': 'x'},
                f'{CREATE}/{mapping.id}/active': {'active': '0'},
                f'{CREATE}/{mapping.id}/delete': {},
            }
            for url, data in urls.items():
                with self.subTest((role, url)):
                    response = client.post(url, data=data)
                    self.assertEqual(response.status_code, 302)
                    self.assertFalse(response.headers['Location'].endswith('#cpe-mappings'),
                                     'sent away, not back to the mapping section')
                    self.assertEqual([category for category, _ in self.flashes(client)], ['danger'])
        [row] = self.rows()
        self.assertEqual((row.evidence_url, row.active, row.reviewed_by), (EVIDENCE, True,
                                                                         'cpe02p14-route-sec_admin@example.com'))
        self.assertEqual(len(self.audits()), before_audits)

    def test_someone_not_signed_in_writes_nothing(self):
        self.app.config['WTF_CSRF_ENABLED'] = False
        client = self.app.test_client()
        for url in (CREATE, f'{CREATE}/1/update', f'{CREATE}/1/active', f'{CREATE}/1/delete'):
            with self.subTest(url):
                response = client.post(url, data=_form())
                self.assertEqual(response.status_code, 302)
                self.assertIn('login', response.headers['Location'])
        self.assertEqual((len(self.rows()), len(self.audits())), (0, 0))

    def test_a_write_needs_a_csrf_token(self):
        client = self.client_for('sec_admin')
        self.app.config['WTF_CSRF_ENABLED'] = True
        try:
            html = client.get(PAGE).get_data(as_text=True)
            form = re.search(r'<form action="([^"]+)" method="POST"[^>]*data-cpe-mapping-add>(.*?)</form>', html, re.S)
            self.assertEqual(form.group(1), CREATE)
            token = re.search(r'name="csrf_token" value="([^"]+)"', form.group(2)).group(1)
            refused = client.post(CREATE, data=_form())
            self.assertEqual(refused.status_code, 400)
            self.assertEqual(self.rows(), [])
            accepted = client.post(CREATE, data={**_form(), 'csrf_token': token})
            self.assertEqual(accepted.status_code, 302)
            [row] = self.rows()
            for url, data in ((f'{CREATE}/{row.id}/update', {'evidence_url': 'https://o.example.test/x'}),
                              (f'{CREATE}/{row.id}/active', {'active': '0'}), (f'{CREATE}/{row.id}/delete', {})):
                with self.subTest(url):
                    self.assertEqual(client.post(url, data=data).status_code, 400, 'every write form has CSRF')
            self.assertEqual([r.id for r in self.rows()], [row.id])
            self.assertEqual((self.rows()[0].active, self.rows()[0].evidence_url), (True, EVIDENCE))
        finally:
            self.app.config['WTF_CSRF_ENABLED'] = False

    def test_every_form_on_the_page_carries_the_token(self):
        self.seed()
        client = self.client_for('sec_admin')
        html = client.get(PAGE).get_data(as_text=True)
        section = html[html.index('data-cpe-mappings'):]
        section = section[:section.index('</section>')]
        forms = re.findall(r'<form\b.*?</form>', section, re.S)
        self.assertEqual(len(forms), 3, 'add, then disable and remove for the one row; the edit dialog follows')
        self.assertTrue(all('name="csrf_token"' in form for form in forms))
        self.assertTrue(all('method="POST"' in form for form in forms))
        edit = html[html.index('id="cpeMappingEditForm"') - 200:]
        self.assertIn('name="csrf_token"', edit[:edit.index('</form>')])

    def test_a_refused_input_says_why_and_writes_nothing(self):
        client = self.client_for('sec_admin')
        cases = (
            ({'evidence_url': ''}, 'An evidence URL is required'),
            ({'evidence_url': 'javascript:alert(1)'}, 'must be an http or https address'),
            ({'evidence_url': 'https://u:p@x.test/'}, 'must not contain a user name or password'),
            ({'package_pattern': 'org.apache.*:x'}, 'A Maven pattern is groupId:artifactId'),
            ({'package_pattern': 'org.apache.thrift'}, 'A Maven pattern is groupId:artifactId'),
            ({'cpe_vendor': 'a:b'}, 'The CPE vendor is required'),
            ({'cpe_product': ''}, 'The CPE product is required'),
            ({'ecosystem': 'nuget'}, 'Choose an ecosystem'),
            ({'note': 'x' * 501}, 'The note is longer than 500'),
        )
        for changes, message in cases:
            with self.subTest(changes):
                response = client.post(CREATE, data=_form(**changes), follow_redirects=True)
                self.assertIn(message, response.get_data(as_text=True))
        self.assertEqual((len(self.rows()), len(self.audits())), (0, 0))

    def test_a_duplicate_is_refused(self):
        client = self.client_for('sec_admin')
        self.assertEqual(client.post(CREATE, data=_form()).status_code, 302)
        self.flashes(client)
        response = client.post(CREATE, data=_form(), follow_redirects=True)
        self.assertIn('already mapped to that product', response.get_data(as_text=True))
        self.assertEqual(len(self.rows()), 1)

    def test_a_form_that_lacks_fields_is_a_refusal_not_an_error(self):
        client = self.client_for('sec_admin')
        for data in ({}, {'ecosystem': 'maven'}):
            response = client.post(CREATE, data=data)
            self.assertEqual(response.status_code, 302)
        self.assertEqual(self.rows(), [])

    def test_update_active_and_delete(self):
        row = self.seed(note='first')
        client = self.client_for('admin')
        response = client.post(f'{CREATE}/{row.id}/update', data={'evidence_url': 'https://o.example.test/new',
                                                                  'note': 'second'})
        self.assertTrue(response.headers['Location'].endswith('#cpe-mappings'))
        [stored] = self.rows()
        self.assertEqual((stored.evidence_url, stored.note, stored.reviewed_by, stored.created_by),
                         ('https://o.example.test/new', 'second', 'cpe02p14-route-admin@example.com',
                          'cpe02p14-route-sec_admin@example.com'))
        client.post(f'{CREATE}/{row.id}/update', data={'evidence_url': 'javascript:alert(1)', 'note': 'x'})
        self.assertEqual(self.rows()[0].evidence_url, 'https://o.example.test/new')
        client.post(f'{CREATE}/{row.id}/active', data={'active': '0'})
        self.assertFalse(self.rows()[0].active)
        client.post(f'{CREATE}/{row.id}/active', data={'active': '1'})
        self.assertTrue(self.rows()[0].active)
        client.post(f'{CREATE}/{row.id}/delete')
        self.assertEqual(self.rows(), [])
        self.flashes(client)
        client.post(f'{CREATE}/{row.id}/delete')
        self.assertEqual([category for category, _ in self.flashes(client)], ['danger'], 'already gone: a refusal')
        self.assertEqual([a.action for a in self.audits()],
                         ['cpe_mapping_create', 'cpe_mapping_update', 'cpe_mapping_disable', 'cpe_mapping_enable',
                          'cpe_mapping_delete'])

    def test_writes_are_post_only(self):
        row = self.seed()
        client = self.client_for('sec_admin')
        for url in (CREATE, f'{CREATE}/{row.id}/update', f'{CREATE}/{row.id}/active', f'{CREATE}/{row.id}/delete'):
            with self.subTest(url):
                self.assertEqual(client.get(url).status_code, 405)
        self.assertEqual(len(self.rows()), 1)


class PageTestCase(_RouteCase):

    def test_the_advisory_tab_lists_mappings_next_to_the_cpe_check(self):
        self.seed(note='from the 0.9.3 release notes')
        self.seed(package_pattern='org.apache.thrift:*', cpe_product='thrift_compiler')
        for role in ('sec_admin', 'admin'):
            with self.subTest(role):
                html = self.client_for(role).get(PAGE).get_data(as_text=True)
                self.assertIn('data-cpe-mappings', html)
                self.assertLess(html.index('data-nvd-cve'), html.index('data-cpe-mappings'),
                                'after the CPE check section')
                for needle in ('org.apache.thrift:libfb303', 'org.apache.thrift:*', 'apache:thrift',
                               'apache:thrift_compiler', EVIDENCE, 'from the 0.9.3 release notes',
                               'data-cpe-mapping-table', 'id="cpeMappingEditModal"'):
                    self.assertIn(needle, html)
                self.assertEqual(html.count('data-cpe-mapping-row='), 2)
                self.assertIn('target="_blank" rel="noopener noreferrer nofollow"', html)

    def test_the_section_and_its_refusals_speak_turkish_to_a_turkish_user(self):
        from flask_babel import refresh
        from models import User
        client = self.client_for('sec_admin', uid='cpe02p14-route-tr')
        user = self.db.session.get(User, 'cpe02p14-route-tr')
        user.locale = 'tr'
        self.db.session.commit()
        refresh()
        html = client.get(PAGE).get_data(as_text=True).replace('&#39;', "'")
        for needle in ('CPE paket eşlemeleri', 'Eşleme ekle', 'CPE üreticisi', "Kanıt URL'si (zorunlu)"):
            self.assertIn(needle, html)
        refused = client.post(CREATE, data=_form(evidence_url='javascript:alert(1)'), follow_redirects=True)
        self.assertIn("Kanıt URL'si bir http ya da https adresi olmalıdır.",
                      refused.get_data(as_text=True).replace('&#39;', "'"))
        user.locale = None
        self.db.session.commit()
        refresh()

    def test_an_empty_list_says_so(self):
        html = self.client_for('sec_admin').get(PAGE).get_data(as_text=True)
        self.assertIn('data-cpe-mappings-empty', html)
        self.assertIn('data-cpe-mapping-add', html)
        self.assertNotIn('data-cpe-mapping-table', html)

    def test_the_page_is_not_for_everyone_else(self):
        self.seed()
        for role in ('po', 'user'):
            with self.subTest(role):
                response = self.client_for(role).get(PAGE)
                self.assertNotIn('data-cpe-mappings', response.get_data(as_text=True))

    def test_what_comes_from_a_form_is_escaped(self):
        from services import cpe_mapping_service as cms
        evil_url = 'https://x.test/a?q="><script>alert(1)</script>'
        evil_note = '<img src=x onerror=alert(1)> " autofocus onfocus="alert(2)'
        client = self.client_for('sec_admin', email='<b>evil</b>@example.com', uid='cpe02p14-route-evil')
        self.assertEqual(client.post(CREATE, data=_form(evidence_url=evil_url, note=evil_note)).status_code, 302)
        self.assertEqual(len(self.rows()), 1)
        html = client.get(PAGE).get_data(as_text=True)
        section = html[html.index('data-cpe-mappings'):]
        section = section[:section.index('id="cpeMappingEditForm"')]
        self.assertNotIn('<script>alert(1)</script>', section)
        self.assertNotIn('<img src=x', section)
        self.assertNotIn('<b>evil</b>', section)
        self.assertNotIn('" autofocus', section)
        self.assertNotIn('onerror=alert(1)>', section)
        self.assertIn('&lt;script&gt;alert(1)&lt;/script&gt;', section)
        self.assertIn('&lt;img src=x onerror=alert(1)&gt;', section)
        self.assertIn('&lt;b&gt;evil&lt;/b&gt;@example.com', section)
        self.assertIn('data-note="&lt;img src=x onerror=alert(1)&gt; &#34; autofocus onfocus=&#34;alert(2)"', section)
        self.assertEqual(cms.clean_evidence_url(evil_url), evil_url, 'the URL itself is plain, so it is the page that '
                                                                    'must escape it')

    def test_a_stored_address_that_is_not_http_never_becomes_a_link(self):
        """Rows from before a rule, or written by hand: the href goes through `safe_href` whatever the column holds."""
        from sqlalchemy import text
        self.db.session.execute(text(
            "INSERT INTO n_cpe_package_mapping (ecosystem, package_pattern, cpe_vendor, cpe_product, evidence_url, "
            "created_by, reviewed_by) VALUES ('maven', 'g:a', 'v', 'p', 'javascript:alert(document.domain)', 'x', 'x')"))
        self.db.session.commit()
        html = self.client_for('sec_admin').get(PAGE).get_data(as_text=True)
        self.assertNotIn('href="javascript:', html)
        self.assertIn('data-cpe-mapping-row=', html)

    def test_a_mapping_table_that_cannot_be_read_does_not_take_the_tab_down(self):
        from unittest import mock
        from services import cpe_mapping_service as cms
        with mock.patch.object(cms, 'list_mappings', side_effect=RuntimeError('boom')):
            response = self.client_for('sec_admin').get(PAGE)
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn('data-cpe-mappings-unavailable', html)
        self.assertIn('data-setting="CPE_CHECK_ENABLED"', html)


class AssetsTestCase(unittest.TestCase):
    """The template carries no script of its own, uses icons the sprite has, and the page's JS is in secops.js."""

    def _read(self, *parts):
        with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
            return fh.read()

    def test_no_inline_script_or_handler_in_the_template(self):
        source = self._read('templates', 'config', 'partials', 'advisory_cpe_mappings.html')
        self.assertNotIn('<script', source)
        self.assertIsNone(re.search(r'\son[a-z]+\s*=', source), 'an inline event handler')
        self.assertNotRegex(source, r'#[0-9a-fA-F]{3,8}\b', 'no raw hex colour')

    def test_its_icons_are_in_the_sprite(self):
        source = self._read('templates', 'config', 'partials', 'advisory_cpe_mappings.html')
        sprite = self._read('static', 'icons', 'lucide.svg')
        names = set()
        for first_argument in re.findall(r'icon\(([^,)]*)', source):          # 'a' or 'a' if x else 'b'
            names |= set(re.findall(r"'([a-z0-9-]+)'", first_argument))
        self.assertGreaterEqual(len(names), 7)
        for name in sorted(names):
            with self.subTest(name):
                self.assertIn(f'id="{name}"', sprite)

    def test_the_page_script_is_a_configurable_initialiser_in_secops_js(self):
        js = self._read('static', 'js', 'secops.js')
        self.assertIn('function initCpeMappingEditModal(modalId)', js)
        self.assertIn("initCpeMappingEditModal('cpeMappingEditModal')", js)
        self.assertNotIn('innerHTML', js[js.index('function initCpeMappingEditModal'):][:900])


if __name__ == '__main__':
    unittest.main()
