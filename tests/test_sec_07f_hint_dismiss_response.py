"""SEC-07 (f): the hint dismissal does not echo the request back.

`POST /hints/<key>/dismiss` answered `{'dismissed': <key>}`, the request's own
path segment (fortify-0.7.4 scan 232807, reflected XSS, labelled Critical). The
key is checked against the HINTS list and the answer is JSON, so it was not
exploitable, but the answer need not carry request input at all: it is a fixed
body now. Its one reader, `initHints` in static/js/secops.js, only looks at the
status.
"""
import os
import unittest

from tests import pg_support


class HintDismissResponseTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ['DISABLE_SCHEDULER'] = '1'
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import User, db
        self.db = db
        user = User(id='sec07f', name='Hint Reader', email='sec07f@example.test')
        user.role = 'user'
        db.session.add(user)
        db.session.commit()
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = user.id
            sess['_fresh'] = True

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def test_the_answer_carries_no_request_input(self):
        from services import hints
        key = hints.HINTS[0].key
        res = self.client.post(f'/hints/{key}/dismiss')
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json(), {'dismissed': True})
        self.assertNotIn(key.encode(), res.data)

    def test_an_unknown_key_is_still_a_404(self):
        self.assertEqual(self.client.post('/hints/<script>/dismiss').status_code, 404)


if __name__ == '__main__':
    unittest.main()
