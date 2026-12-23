"""PROD-03 seam: the product identifiers that are not the site name live in services/product_identity.py.

Nothing visible changes today. Every value below is the literal the code sent before the seam existed (copied from
train087-base, not derived from the module), so a test that reads the constant back through the module would prove
nothing: a call site is proved by what it puts on the wire.

Checked here, one test per routed call site:
- SIEM: the CEF and LEEF vendor and product fields and the syslog APP-NAME;
- the intel feed client's User-Agent, including how the application version is made header-safe;
- the OSV download's User-Agent (vuln_intel_service);
- OpenRouter's HTTP-Referer and X-Title in the review request and in the Settings connection test.
And that the literals are gone from those files: a second copy would let the seam and the wire drift apart.
"""
import os
import re
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

#: What went on the wire before the seam (train087-base, 650313e).
OLD = {
    'cef_vendor': 'Sabotix',
    'cef_product': 'SecOpsDashboard',
    'syslog_app_name': 'secops-center',
    'threat_intel_ua': 'SecOps-Center-Threat-Intel',
    'referer': 'https://secops-dashboard.local',
    'title_connection_test': 'SecOps Dashboard Connection Test',
    'title_ai_review': 'SecOps Dashboard AI Review',
}

#: The routed files and the literals that must no longer appear in them (only product_identity.py holds them).
ROUTED = {
    'services/siem_service.py': ('Sabotix', 'SecOpsDashboard', "secops-center"),
    'services/intel_feed_client.py': ('secops-center', "'intel-feed/1'"),
    'services/vuln_intel_service.py': ('SecOps-Center-Threat-Intel',),
    'services/ai_review_service.py': ('secops-dashboard.local', 'SecOps Dashboard AI Review'),
    'routes/config.py': ('secops-dashboard.local', 'SecOps Dashboard Connection Test'),
}


class ModuleValuesTestCase(unittest.TestCase):

    def test_the_module_holds_exactly_todays_values(self):
        from services import product_identity as pi
        self.assertEqual(pi.CEF_VENDOR, OLD['cef_vendor'])
        self.assertEqual(pi.CEF_PRODUCT, OLD['cef_product'])
        self.assertEqual(pi.SYSLOG_APP_NAME, OLD['syslog_app_name'])
        self.assertEqual(pi.THREAT_INTEL_USER_AGENT, OLD['threat_intel_ua'])
        self.assertEqual(pi.OPENROUTER_REFERER, OLD['referer'])
        self.assertEqual(pi.OPENROUTER_TITLE_CONNECTION_TEST, OLD['title_connection_test'])
        self.assertEqual(pi.OPENROUTER_TITLE_AI_REVIEW, OLD['title_ai_review'])
        self.assertEqual(pi.feed_client_user_agent('1.2.3'), 'secops-center/1.2.3 intel-feed/1')

    def test_the_module_imports_nothing_but_the_standard_library(self):
        """A script, a worker or a test may import it without Flask or a database."""
        with open(os.path.join(ROOT, 'services', 'product_identity.py'), encoding='utf-8') as handle:
            source = handle.read()
        self.assertEqual(re.findall(r'^(?:import|from)\s+\S+', source, re.M), [])

    def test_no_routed_file_keeps_its_own_copy_of_a_literal(self):
        for path, literals in ROUTED.items():
            with open(os.path.join(ROOT, path), encoding='utf-8') as handle:
                source = handle.read()
            for literal in literals:
                # A comment or docstring may still say the name; a quoted string constant may not.
                quoted = re.findall(r"""(['"])[^'"\n]*%s[^'"\n]*\1""" % re.escape(literal), source)
                self.assertEqual(quoted, [], '%s still holds the literal %r' % (path, literal))


class SiemTestCase(unittest.TestCase):

    def _line(self, fmt):
        from services.siem_service import SiemService
        service = SiemService('127.0.0.1', 514, fmt=fmt)
        service._hostname = 'host-1'
        return service._build(('audit', {'action': 'role_change', 'audit_id': 7})).decode('utf-8')

    def test_cef_keeps_vendor_product_and_the_syslog_app_name(self):
        line = self._line('cef')
        self.assertRegex(line, r'^<13>1 \S+ host-1 secops-center - - - CEF:0\|Sabotix\|SecOpsDashboard\|1\.0\|1001\|role_change\|5\|')

    def test_leef_keeps_vendor_product_and_the_syslog_app_name(self):
        line = self._line('leef')
        self.assertRegex(line, r'^<13>1 \S+ host-1 secops-center - - - LEEF:2\.0\|Sabotix\|SecOpsDashboard\|1\.0\|1001\|\t')

    def test_json_carries_no_product_name_in_its_payload(self):
        line = self._line('json')
        self.assertRegex(line, r'^<13>1 \S+ host-1 secops-center - - - \{')
        self.assertNotIn('Sabotix', line.split(' - - - ', 1)[1])


class FeedUserAgentTestCase(unittest.TestCase):

    def test_the_user_agent_is_the_name_the_version_and_the_protocol(self):
        from services.intel_feed_client import FeedHttpClient
        client = FeedHttpClient('http://127.0.0.1:9/', 'sfk_prod-03-test-key', version='0.9.1')
        self.assertEqual(client.user_agent, 'secops-center/0.9.1 intel-feed/1')

    def test_an_unsafe_version_is_made_header_safe_as_before(self):
        from services.intel_feed_client import FeedHttpClient
        client = FeedHttpClient('http://127.0.0.1:9/', 'sfk_prod-03-test-key', version='1.0 beta\r\nX: y')
        self.assertEqual(client.user_agent, 'secops-center/1.0-beta--X--y intel-feed/1')


class OutboundCallSitesTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False
        cls.app.config['CACHE'] = None
        cls.client = cls.app.test_client()
        with cls.app.app_context():
            from models import db, User
            db.create_all()
            admin = User(id='admin_prod03', name='Admin PROD03', email='admin_prod03@test.com')
            admin.role = 'admin'
            db.session.add(admin)
            db.session.commit()
            db.session.remove()

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self._pop)

    def _pop(self):
        from models import db
        db.session.remove()
        self.ctx.pop()

    def test_the_osv_download_sends_the_threat_intel_user_agent(self):
        from models import db
        from services import vuln_intel_service
        with patch('requests.get') as get:
            get.return_value.__enter__.return_value.status_code = 404
            vuln_intel_service.fetch_and_ingest_advisories(db.session, self.app.config['SETTINGS_SERVICE'],
                                                           ecosystems=['PyPI'])
        get.assert_called_once()
        self.assertEqual(get.call_args.kwargs['headers'], {'User-Agent': OLD['threat_intel_ua']})

    def test_the_review_request_sends_the_referer_and_the_review_title(self):
        from services import ai_review_service
        with patch('services.ai_review_service.requests.post', return_value=MagicMock(status_code=500)) as post:
            ai_review_service._request_openrouter('prompt', 'sk-test-prod03', 'vendor/model', quiet=True)
        post.assert_called_once()
        self.assertEqual(post.call_args.kwargs['headers'], {
            'Authorization': 'Bearer sk-test-prod03',
            'Content-Type': 'application/json',
            'HTTP-Referer': OLD['referer'],
            'X-Title': OLD['title_ai_review'],
        })

    def test_the_settings_connection_test_sends_the_referer_and_the_test_title(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'admin_prod03'
            sess['_fresh'] = True
        failed = MagicMock(status_code=500, content=b'')
        failed.json.return_value = {}
        with patch('requests.post', return_value=failed) as post:
            res = self.client.post('/config/test/ai-review',
                                   json={'OPENAI_API_KEY': 'sk-test-prod03', 'AI_REVIEW_MODEL': 'vendor/model'})
        self.assertEqual(res.status_code, 200)
        post.assert_called_once()
        self.assertEqual(post.call_args.kwargs['headers'], {
            'Authorization': 'Bearer sk-test-prod03',
            'Content-Type': 'application/json',
            'HTTP-Referer': OLD['referer'],
            'X-Title': OLD['title_connection_test'],
        })


if __name__ == '__main__':
    unittest.main()
