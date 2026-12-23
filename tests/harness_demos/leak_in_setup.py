"""The per-test shape (DISC-01 on the multitenancy merge, 2026-09-29): setUp pushes an app context, runs a query
and raises. unittest skips tearDown when setUp raises, so neither `db.session.remove()` nor `ctx.pop()` runs, and
every test in the class leaves one more context on the stack with a session idle in a transaction."""
import unittest

from sqlalchemy import text

from tests import pg_support


class SetUpRaisesAfterAQuery(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        with cls.app.app_context():
            from models import db
            db.create_all()
            db.session.remove()

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db
        db.session.execute(text('SELECT count(*) FROM dashboard_user')).scalar()
        raise ValueError('demo: setUp failed after opening a transaction')

    def tearDown(self):  # never runs: setUp raised
        self.db.session.remove()
        self.ctx.pop()

    def test_one(self):
        pass

    def test_two(self):
        pass

    def test_three(self):
        pass
