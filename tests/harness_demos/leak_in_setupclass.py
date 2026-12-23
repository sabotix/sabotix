"""The per-class shape: setUpClass does its work in an app context and raises, and tearDownClass is skipped.

`PushedClassContext` pushes the context itself, so it stays on the stack. `WithBlockClassContext` is the
test_set_05_fp_gate form: the `with` block unwinds and Flask-SQLAlchemy removes that session on the way out."""
import unittest

from sqlalchemy import text

from tests import pg_support


class PushedClassContext(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.ctx = cls.app.app_context()
        cls.ctx.push()
        from models import db
        db.create_all()
        db.session.execute(text('SELECT count(*) FROM dashboard_user')).scalar()
        raise ValueError('demo: setUpClass failed after opening a transaction')

    @classmethod
    def tearDownClass(cls):  # never runs: setUpClass raised
        from models import db
        db.session.remove()
        cls.ctx.pop()

    def test_never_runs(self):
        pass


class WithBlockClassContext(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        from app import create_app
        cls.app = create_app()
        with cls.app.app_context():
            from models import db
            db.create_all()
            db.session.execute(text('SELECT count(*) FROM dashboard_user')).scalar()
            raise ValueError('demo: setUpClass failed inside a with block')

    def test_never_runs(self):
        pass
