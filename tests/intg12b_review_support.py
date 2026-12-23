"""Shared pieces of the INTG-12 part B security review tests (`test_review_intg12b_*.py`): the part B UI case, a second
Project the Project owner has no grant on, and a way to cut the finding page's Automatic issues card out of a page."""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import test_intg_12_ui as part_b  # noqa: E402
from tests.intg12_support import naive_utc_now  # noqa: E402

JSON = {'Accept': 'application/json'}
CARD = re.compile(r'<section id="automatic-issues".*?</section>', re.S)


def card_of(page):
    """The finding page's Automatic issues card, or '' when the page draws none."""
    found = CARD.search(page)
    return found.group(0) if found else ''


class ReviewCase(part_b.UiCase):

    def finding_page(self, who, finding_id):
        response = self.get(who, f'/finding/{finding_id}')
        self.assertEqual(response.status_code, 200, who)
        return response.get_data(as_text=True)

    def second_project(self, name='other-project'):
        """(project id, finding id): another Project of the same portfolio that nobody but staff has a grant on, with
        one finding."""
        from datetime import date, timedelta
        from models.native import NativeEnvironment, NativeFinding, NativeProject, NativeScanTool, NativeTest
        other = NativeProject(name=name, prod_type_id=self.portfolio_id)
        self.db.session.add(other)
        self.db.session.flush()
        env = NativeEnvironment(name='env-of-' + name, product_id=other.id)
        self.db.session.add(env)
        self.db.session.flush()
        tool = self.db.session.query(NativeScanTool).first()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test)
        self.db.session.flush()
        finding = NativeFinding(test_id=test.id, title='finding of ' + name, severity='High', date=date.today(),
                                active=True, verified=False, risk_level='needs_action', priority=500,
                                created=naive_utc_now() - timedelta(days=3))
        self.db.session.add(finding)
        self.db.session.commit()
        return other.id, finding.id
