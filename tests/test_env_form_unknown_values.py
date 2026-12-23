"""ENV-FORM-VALUES: the Environment form refuses a type or status it does not offer. Nothing is stored and the person
reads one fixed sentence; a missing field takes the default; a row that already holds another value can still be saved
unchanged. The look-alikes ("CI/CD", "In Progress") are refused, never normalised."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests.test_sec_14_repo_address_authority import _PageCase, _environment  # noqa: E402

REFUSED = 'The Environment type or status is not one of the offered values. Nothing was saved.'
LOOK_ALIKES_TYPE = ('CI/CD', 'ci-cd', 'CI_CD', 'Pentest', 'PENTEST', ' ci_cd', 'ci_cd ', 'other', '')
LOOK_ALIKES_STATUS = ('In Progress', 'Active', 'ACTIVE', ' active', 'active ', 'done', '')


def _refused(flashes):
    return any(category == 'danger' and text == REFUSED for category, text in flashes)


class _FormCase(_PageCase):

    def url(self):
        return f'/config/products/{self.project_id}/environments'

    def create(self, name, **fields):
        data = {'action': 'create', 'name': name}
        data.update(fields)
        client = self.client_for(self.people['admin'])
        response = client.post(self.url(), data=data)
        return response, self.flashes(client)

    def rows(self, name):
        from models.native import NativeEnvironment
        self.db.session.expire_all()
        return self.db.session.query(NativeEnvironment).filter_by(product_id=self.project_id, name=name).all()

    def edit(self, **fields):
        """An edit post of the fixture's environment; a field set to None is left out of the post."""
        env = _environment(self.db, self.environment_id)
        data = {'action': 'edit', 'id': env.id, 'name': env.name, 'type': env.type, 'status': env.status,
                'description': env.description or '', 'source_code_management_uri': env.source_code_management_uri or '',
                'ai_review_enabled': ''}
        data.update(fields)
        data = {key: value for key, value in data.items() if value is not None}
        client = self.client_for(self.people['admin'])
        response = client.post(self.url(), data=data)
        return response, self.flashes(client)

    def stored(self):
        env = _environment(self.db, self.environment_id)
        return env.type, env.status, env.description

    def store(self, env_type, status):
        env = _environment(self.db, self.environment_id)
        env.type, env.status = env_type, status
        self.db.session.commit()


class CreateTest(_FormCase):

    def test_an_unknown_type_is_refused_and_nothing_is_stored(self):
        for value in LOOK_ALIKES_TYPE:
            with self.subTest(type=value):
                response, flashes = self.create('fresh', type=value, status='active')
                self.assertEqual(response.status_code, 302)
                self.assertTrue(_refused(flashes), flashes)
                self.assertFalse(any(category == 'success' for category, _text in flashes), flashes)
                self.assertEqual(self.rows('fresh'), [])

    def test_an_unknown_status_is_refused_and_nothing_is_stored(self):
        for value in LOOK_ALIKES_STATUS:
            with self.subTest(status=value):
                response, flashes = self.create('fresh', type='ci_cd', status=value)
                self.assertEqual(response.status_code, 302)
                self.assertTrue(_refused(flashes), flashes)
                self.assertEqual(self.rows('fresh'), [])

    def test_the_measured_post_is_refused(self):
        _response, flashes = self.create('fresh', type='CI/CD', status='In Progress')
        self.assertTrue(_refused(flashes), flashes)
        self.assertEqual(self.rows('fresh'), [])

    def test_every_offered_value_is_accepted(self):
        for env_type in ('ci_cd', 'pentest'):
            for status in ('active', 'completed', 'archived'):
                name = f'env-{env_type}-{status}'
                with self.subTest(type=env_type, status=status):
                    _response, flashes = self.create(name, type=env_type, status=status)
                    self.assertTrue(any(category == 'success' for category, _text in flashes), flashes)
                    rows = self.rows(name)
                    self.assertEqual([(row.type, row.status) for row in rows], [(env_type, status)])

    def test_a_missing_field_takes_the_default(self):
        _response, flashes = self.create('defaults')
        self.assertTrue(any(category == 'success' for category, _text in flashes), flashes)
        self.assertEqual([(row.type, row.status) for row in self.rows('defaults')], [('ci_cd', 'active')])
        self.create('half-type', status='archived')
        self.create('half-status', type='pentest')
        self.assertEqual([(row.type, row.status) for row in self.rows('half-type')], [('ci_cd', 'archived')])
        self.assertEqual([(row.type, row.status) for row in self.rows('half-status')], [('pentest', 'active')])


class EditTest(_FormCase):

    def test_an_unknown_type_or_status_is_refused_and_nothing_changes(self):
        before = self.stored()
        for fields in [{'type': value} for value in LOOK_ALIKES_TYPE] + \
                      [{'status': value} for value in LOOK_ALIKES_STATUS] + \
                      [{'type': 'CI/CD', 'status': 'In Progress'}]:
            with self.subTest(fields=fields):
                response, flashes = self.edit(description='changed', **fields)
                self.assertEqual(response.status_code, 302)
                self.assertTrue(_refused(flashes), flashes)
                self.assertFalse(any(category == 'success' for category, _text in flashes), flashes)
                self.assertEqual(self.stored(), before)

    def test_every_offered_value_is_accepted(self):
        for env_type in ('ci_cd', 'pentest'):
            for status in ('active', 'completed', 'archived'):
                with self.subTest(type=env_type, status=status):
                    _response, flashes = self.edit(type=env_type, status=status, description=f'{env_type}-{status}')
                    self.assertTrue(any(category == 'success' for category, _text in flashes), flashes)
                    self.assertEqual(self.stored(), (env_type, status, f'{env_type}-{status}'))

    def test_a_missing_field_takes_the_default(self):
        self.store('pentest', 'archived')
        _response, flashes = self.edit(type=None, status=None)
        self.assertTrue(any(category == 'success' for category, _text in flashes), flashes)
        self.assertEqual(self.stored()[:2], ('ci_cd', 'active'))


class RowWithAnUnknownValueTest(_FormCase):
    """An old row that holds a value the form does not offer: saved unchanged, never forced to a new unknown value."""

    def setUp(self):
        super().setUp()
        self.store('legacy_type', 'In Progress')

    def test_saving_it_unchanged_is_accepted(self):
        _response, flashes = self.edit(type='legacy_type', status='In Progress', description='kept')
        self.assertTrue(any(category == 'success' for category, _text in flashes), flashes)
        self.assertEqual(self.stored(), ('legacy_type', 'In Progress', 'kept'))

    def test_changing_it_to_another_unknown_value_is_refused(self):
        before = self.stored()
        for fields in ({'type': 'CI/CD'}, {'status': 'Done'}):
            with self.subTest(fields=fields):
                _response, flashes = self.edit(**{'type': 'legacy_type', 'status': 'In Progress', **fields})
                self.assertTrue(_refused(flashes), flashes)
                self.assertEqual(self.stored(), before)

    def test_changing_it_to_an_offered_value_is_accepted(self):
        _response, flashes = self.edit(type='ci_cd', status='active')
        self.assertTrue(any(category == 'success' for category, _text in flashes), flashes)
        self.assertEqual(self.stored()[:2], ('ci_cd', 'active'))

    def test_the_value_of_another_row_does_not_pass(self):
        # Only the row's own current value is accepted: another row's legacy value is just an unknown value here.
        before = self.stored()
        _response, flashes = self.edit(type='legacy_other')
        self.assertTrue(_refused(flashes), flashes)
        self.assertEqual(self.stored(), before)

    def test_the_page_renders_with_it(self):
        response = self.client_for(self.people['admin']).get(self.url())
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'data-type="legacy_type"', response.data)


class OfferedOptionsTest(_FormCase):

    def test_the_form_offers_exactly_the_authoritative_values(self):
        import re
        from services.environment_values import ENVIRONMENT_STATUSES, ENVIRONMENT_TYPES
        html = self.client_for(self.people['admin']).get(self.url()).get_data(as_text=True)
        for select_name, offered in (('type', ENVIRONMENT_TYPES), ('status', ENVIRONMENT_STATUSES)):
            blocks = re.findall(rf'<select[^>]*name="{select_name}"[^>]*>(.*?)</select>', html, re.S)
            self.assertEqual(len(blocks), 2)    # the create form and the edit form
            for block in blocks:
                self.assertEqual(re.findall(r'<option value="([^"]*)"', block), [value for value, _l in offered])


class CheckedValuesTest(unittest.TestCase):

    def test_the_check(self):
        from services.environment_values import checked_type_and_status as check
        self.assertEqual(check({}), ('ci_cd', 'active'))
        self.assertEqual(check({'type': 'pentest', 'status': 'archived'}), ('pentest', 'archived'))
        self.assertIsNone(check({'type': 'CI/CD'}))
        self.assertIsNone(check({'status': 'In Progress'}))
        self.assertIsNone(check({'type': 'x'}, current_type='y'))
        self.assertEqual(check({'type': 'x', 'status': 'z'}, current_type='x', current_status='z'), ('x', 'z'))
        self.assertIsNone(check({'type': 'x', 'status': 'z'}, current_type='x', current_status='other'))

    def test_the_labels_are_the_ones_the_form_always_had(self):
        from services.environment_values import ENVIRONMENT_STATUSES, ENVIRONMENT_TYPES
        self.assertEqual([str(label) for _v, label in ENVIRONMENT_TYPES], ['CI/CD Automation', 'Pentest Assessment'])
        self.assertEqual([str(label) for _v, label in ENVIRONMENT_STATUSES], ['Active', 'Completed', 'Archived'])


if __name__ == '__main__':
    unittest.main()
