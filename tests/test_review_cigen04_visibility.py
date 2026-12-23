"""CIGEN-04 review (2026-10-10), finding 2: a project in a Product the person cannot see answers differently from a
project that does not exist.

`integration_service._read_location` checks "this name resolves to a project in another Product" before it checks
"may the person see that project". The wizard then says "A project with this name already exists in another Product.
Pick it from that Product, or use another name." and `GET /integration/agent.md` answers 302 to the wizard, where a
free name answers 200 with the file. A person with a grant on one Project only (Product `contoso`) can therefore ask
whether any project name exists in a Product they have no grant on (`shop-web` in Product `shop`), and a former name
(`NativeProjectNameHistory`) answers the same way. The function's own comment says what it should do for a project the
person may not see: "that the project exists is all the wizard says about it", and the existing tests pin that for a
project in the same Product but not for one in another.

The tests compare the hidden name with a free name, so they pass once both read alike (200 for both, or the same
refusal for both).

Needs PostgreSQL (tests/pg_support); one schema for the class.
"""
from tests.test_cigen_04_wizard import AgentCase

OTHER_PRODUCT_ERROR = 'already exists in another Product'


class ProjectNameInAnotherProductTest(AgentCase):
    """`dev` has a grant on contoso-anomaly-engine only. `shop-web` lives in Product `shop`, which `dev` cannot see."""

    def wizard(self, role, **query):
        response = self.get(role, **self.selection(**query))
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_the_agent_file_answers_alike_for_a_hidden_project_and_a_free_name(self):
        hidden = self.agent('dev', **self.selection(project='shop-web'))
        free = self.agent('dev', **self.selection(project='shop-web-zzz'))
        self.assertEqual(
            hidden.status_code, free.status_code,
            f'agent.md says {hidden.status_code} for a project the person cannot see and {free.status_code} for a '
            f'name that does not exist')

    def test_the_wizard_page_does_not_say_a_hidden_project_exists(self):
        page = self.wizard('dev', project='shop-web')
        self.assertFalse(OTHER_PRODUCT_ERROR in page, 'the page tells a person without a grant that the project exists')

    def test_a_former_name_of_a_hidden_project_reads_the_same(self):
        from models.native import NativeProjectNameHistory
        self.db.session.add(NativeProjectNameHistory(product_id=self.web.id, old_name='shop-web-legacy'))
        self.db.session.commit()
        self.addCleanup(self.drop_history)
        page = self.wizard('dev', project='shop-web-legacy')
        self.assertFalse(OTHER_PRODUCT_ERROR in page, 'a former name of a hidden project is told apart from a free name')

    def test_the_person_who_may_see_the_project_still_gets_the_explanation(self):
        # The sentence is useful for a project the person can see (a typo in the Product); keep it there.
        page = self.wizard('admin', project='shop-web')
        self.assertTrue(OTHER_PRODUCT_ERROR in page)

    def drop_history(self):
        from models.native import NativeProjectNameHistory
        self.db.session.rollback()
        self.db.session.query(NativeProjectNameHistory).filter_by(old_name='shop-web-legacy').delete()
        self.db.session.commit()
