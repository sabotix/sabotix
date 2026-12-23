"""INV-08: the open-findings count on the Components pages is a link to the Findings list showing exactly those findings.

Plan: internal plan INV-08. Run with
`vm_pytest.sh --guard-lite <wt> <label> tests/test_inv08_count_links.py -q -n 2`.

- the search page and the project Components page link a non-zero count to `/findings` with the environment and the
  inventory package at its version (`component_ecosystem`, `component_package`, `component_version`); a zero stays plain
  text; the Findings list total equals the number shown, decoys (another environment, another version, closed findings,
  names that differ in case or separator where the key rule says so) left out;
- the three component keys go together: a partial, empty or garbled set is a 400, also for "select all matching";
- the filter is a removable chip and survives a filter change (hidden inputs);
- "select all matching" resolves the same findings as the list.
"""
import html as htmllib
import os
import re
import sys
from urllib.parse import parse_qsl, urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.inventory_match_support import DC, InventoryBase

TOTAL = re.compile(r'<span class="m fw-semibold text-dark">(\d+)</span>\s*findings?\s+matching this view')


class Inv08Base(InventoryBase):

    def client(self):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = 's01_admin'
            sess['_fresh'] = True
        return client

    def seed(self):
        """Inventory: env1 (project one) holds jdk `corretto` at 21.0.13.0.10 (the row under test), 21.0.14.0.1 and
        17.0.1 (no finding at all), npm `foo-bar`, pypi `Flask_Login`; env2 holds `corretto` 21.0.13.0.10 too."""
        self.scan([('jdk', '', 'corretto', '21.0.13.0.10'), ('jdk', '', 'corretto', '21.0.14.0.1'),
                   ('jdk', '', 'corretto', '17.0.1'), ('npm', '', 'foo-bar', '1.0.0'),
                   ('pypi', '', 'Flask_Login', '0.6.3')])
        self.scan([('jdk', '', 'corretto', '21.0.13.0.10')], env=self.env2)
        n = iter(range(1, 100))

        def finding(name, version, env=None, **flags):
            return self.scanner_finding(f'CVE-2024-{next(n):04d}', name, version, env=env, **flags)

        v = '21.0.13.0.10'
        self.corretto = [finding('corretto', v).id, finding('Corretto', v).id, finding(' corretto ', v).id]
        self.decoys = [
            finding('corretto', '21.0.14.0.1').id,                      # another version
            finding('corretto', v, env=self.env2).id,                   # another environment
            finding('corretto', v, active=False).id,                    # closed
            finding('corretto', v, risk_accepted=True).id,              # closed
            finding('corretto-extra', v).id,                            # another package
        ]
        self.foo_bar = [finding('Foo-Bar', '1.0.0').id, finding('foo-bar', '1.0.0').id]
        self.decoys += [finding('foo_bar', '1.0.0').id, finding('foo.bar', '1.0.0').id]   # npm: not the same name
        self.flask_login = [finding('flask-login', '0.6.3').id, finding('Flask.Login', '0.6.3').id,
                            finding('FLASK_LOGIN', '0.6.3').id]                          # PEP 503: all the same
        self.decoys += [finding('flasklogin', '0.6.3').id]

    def rows(self, page):
        """[{environment, version, package, count, href}] of a Components page's rows (`href` None for plain text)."""
        out = []
        for block in page.split('<tr data-component-row')[1:]:
            block = block.split('</tr>')[0]
            cell = re.search(r'data-open-findings="(\d+)"[^>]*>(.*?)</td>', block, re.S)
            link = re.search(r'<a href="([^"]*)"[^>]*data-open-findings-link', cell.group(2))
            out.append({'environment': int(re.search(r'data-environment-id="(\d+)"', block).group(1)),
                        'version': re.search(r'data-version="([^"]*)"', block).group(1),
                        'package': re.search(r'data-package="([^"]*)"', block).group(1),
                        'count': int(cell.group(1)), 'text': re.sub(r'<[^>]+>', '', cell.group(2)).strip(),
                        'href': htmllib.unescape(link.group(1)) if link else None})
        return out

    def get(self, path, **query):
        response = self.client().get(path, query_string=query)
        self.assertEqual(response.status_code, 200, path)
        return response.get_data(as_text=True)

    def follow(self, row):
        """Open the count's link: the Findings list's total, and the ids the same filter resolves in the service."""
        from routes.dashboard import read_finding_filters
        from services.findings_service import FindingsService
        from werkzeug.datastructures import MultiDict
        page = self.get(row['href'].split('?')[0], **dict(parse_qsl(urlsplit(row['href']).query)))
        total = int(TOTAL.search(page).group(1))
        with self.app.test_request_context():
            filters = read_finding_filters(MultiDict(parse_qsl(urlsplit(row['href']).query)), self.admin)
        ids = sorted(f['id'] for f in FindingsService(self.db.session).get_all_findings(limit=None, **filters))
        return page, total, ids


class CountLinkTest(Inv08Base):

    def test_the_search_count_opens_exactly_the_findings_it_counts(self):
        self.seed()
        rows = self.rows(self.get('/components/search', q='corretto', ecosystem='jdk'))
        by_row = {(r['environment'], r['version']): r for r in rows}
        self.assertEqual({k: r['count'] for k, r in by_row.items()},
                         {(self.env1, '21.0.13.0.10'): 3, (self.env1, '21.0.14.0.1'): 1,
                          (self.env1, '17.0.1'): 0, (self.env2, '21.0.13.0.10'): 1})
        for row in rows:
            if not row['count']:
                self.assertIsNone(row['href'])
                self.assertEqual(row['text'], '0')
                continue
            self.assertEqual(row['text'], str(row['count']))
            self.assertIn('/findings?', row['href'])
            self.assertIn(f"environment_id={row['environment']}", row['href'])
            page, total, ids = self.follow(row)
            self.assertEqual(total, row['count'], row)
            self.assertEqual(len(ids), row['count'], row)
        _, _, ids = self.follow(by_row[(self.env1, '21.0.13.0.10')])
        self.assertEqual(ids, sorted(self.corretto))

    def test_the_search_count_of_a_separator_and_a_pypi_name(self):
        self.seed()
        npm = self.rows(self.get('/components/search', q='foo-bar', ecosystem='npm'))
        self.assertEqual([r['count'] for r in npm], [2])
        _, total, ids = self.follow(npm[0])
        self.assertEqual((total, ids), (2, sorted(self.foo_bar)))
        pypi = self.rows(self.get('/components/search', q='flask', ecosystem='pypi'))
        self.assertEqual([r['count'] for r in pypi], [3])
        _, total, ids = self.follow(pypi[0])
        self.assertEqual((total, ids), (3, sorted(self.flask_login)))

    def test_the_project_page_count_opens_exactly_the_findings_it_counts(self):
        self.seed()
        path = f'/project/{self.project1}/components'
        for query in ({}, {'environment_id': self.env1}):
            rows = self.rows(self.get(path, **query))
            self.assertEqual(sorted(r['count'] for r in rows), [0, 1, 2, 3, 3], query)
            for row in rows:
                if not row['count']:
                    self.assertIsNone(row['href'])
                    continue
                self.assertIn(f"environment_id={row['environment']}", row['href'])
                _, total, ids = self.follow(row)
                self.assertEqual((total, len(ids)), (row['count'], row['count']), row)
        top = max(self.rows(self.get(path)), key=lambda r: (r['count'], r['package']))
        self.assertEqual(sorted(self.follow(top)[2]), sorted(self.corretto if top['package'] == 'corretto'
                                                             else self.flask_login))

    def test_the_findings_page_shows_a_removable_chip_and_keeps_the_filter_in_its_form(self):
        self.seed()
        row = next(r for r in self.rows(self.get('/components/search', q='corretto', ecosystem='jdk'))
                   if r['count'] == 3)
        page, _, _ = self.follow(row)
        self.assertIn('Package: corretto 21.0.13.0.10 (jdk)', page)
        form = re.search(r'<form[^>]*id="workbenchFilterForm".*?</form>', page, re.S).group(0)
        for name, value in (('component_ecosystem', 'jdk'), ('component_package', 'corretto'),
                            ('component_version', '21.0.13.0.10')):
            self.assertRegex(form, rf'<input type="hidden" name="{name}" value="{re.escape(value)}">')
        chip = re.search(r'href="([^"]*)"[^>]*>[^<]*(?:<[^>]+>\s*)*</a>', page[page.index('Package: corretto'):])
        removal = [htmllib.unescape(h) for h in re.findall(r'href="(\?[^"]*)"', page[page.index('Package: corretto') - 600:
                                                                                      page.index('Package: corretto') + 900])]
        self.assertTrue(removal, chip)
        self.assertTrue(all('component_' not in h and f"environment_id={self.env1}" in h for h in removal), removal)

    def test_a_version_with_a_plus_survives_the_chip_links_of_other_filters(self):
        self.scan([('npm', '', 'plus-pkg', '1.0.0+build.5')])
        self.scanner_finding('CVE-2024-0900', 'plus-pkg', '1.0.0+build.5')
        row = self.rows(self.get('/components/search', q='plus-pkg'))[0]
        self.assertEqual(row['count'], 1)
        self.assertEqual(self.follow(row)[1], 1)
        page = self.get('/findings', component_ecosystem='npm', component_package='plus-pkg',
                        component_version='1.0.0+build.5', severity='High')
        links = [htmllib.unescape(h) for h in re.findall(r'href="(\?[^"]*)"', page)]
        removal = [h for h in links if 'component_version=1.0.0%2Bbuild.5' in h]
        self.assertTrue(removal, links)


class FilterReadingTest(Inv08Base):

    def test_a_partial_or_garbled_set_is_a_400(self):
        self.seed()
        full = {'component_ecosystem': 'jdk', 'component_package': 'corretto', 'component_version': '21.0.13.0.10'}
        self.assertEqual(self.client().get('/findings', query_string=full).status_code, 200)
        for missing in full:
            partial = {k: v for k, v in full.items() if k != missing}
            self.assertEqual(self.client().get('/findings', query_string=partial).status_code, 400, missing)
            blank = dict(full, **{missing: '  '})
            self.assertEqual(self.client().get('/findings', query_string=blank).status_code, 400, missing)
        for bad in ({'component_package': 'x' * 401}, {'component_version': 'v' * 101}, {'component_ecosystem': 'e' * 65},
                    {'component_package': 'a\x00b'}):
            self.assertEqual(self.client().get('/findings', query_string=dict(full, **bad)).status_code, 400, bad)
        self.assertEqual(self.client().get('/findings', query_string={'component_ecosystem': 'jdk'}).status_code, 400)

    def test_no_component_params_is_no_filter_and_the_ecosystem_is_canonical(self):
        from routes.dashboard import read_finding_filters
        from werkzeug.datastructures import MultiDict
        with self.app.test_request_context():
            self.assertIsNone(read_finding_filters(MultiDict(), self.admin)['component'])
            self.assertIsNone(read_finding_filters(MultiDict({'component_package': ''}), self.admin)['component'])
            filters = read_finding_filters(MultiDict({'component_ecosystem': 'PyPI', 'component_package': 'flask-login',
                                                      'component_version': '0.6.3'}), self.admin)
        self.assertEqual(filters['component'], ('pypi', 'flask-login', '0.6.3'))

    def test_the_filter_matches_the_inventory_count_on_every_row(self):
        """The two spellings of one rule: the count in the row and the list the link opens, on every inventory row."""
        from routes.dashboard import read_finding_filters
        from services.component_inventory_service import environment_components, open_finding_counts
        from services.findings_service import FindingsService
        from werkzeug.datastructures import MultiDict
        self.seed()
        rows = environment_components(self.db.session, self.project1)['rows']
        python = open_finding_counts(self.db.session, rows)
        for index, row in enumerate(rows):
            with self.app.test_request_context():
                filters = read_finding_filters(MultiDict({
                    'environment_id': str(row['environment_id']), 'component_ecosystem': row['ecosystem'],
                    'component_package': row['package'], 'component_version': row['version']}), self.admin)
            listed = FindingsService(self.db.session).count_findings(**filters)
            self.assertEqual((row['open_findings'], python[index]), (listed, listed), row)


class BulkTest(Inv08Base):

    def test_select_all_matching_acts_on_the_set_the_list_shows(self):
        self.seed()
        row = next(r for r in self.rows(self.get('/components/search', q='corretto', ecosystem='jdk'))
                   if r['count'] == 3 and r['environment'] == self.env1)
        response = self.client().post('/projects/bulk', data={
            'action': 'false_p', 'finding_ids': '[]', 'select_all_matching': '1',
            'filter_qs': urlsplit(row['href']).query, 'note': 'inv08', 'return_url': '/findings'})
        self.assertIn(response.status_code, (302, 303))
        from models.native import NativeFinding
        self.db.session.expire_all()
        marked = {f.id for f in self.db.session.query(NativeFinding).filter_by(false_p=True).all()}
        self.assertEqual(marked, set(self.corretto))
        self.assertFalse(marked & set(self.decoys))

    def test_a_partial_component_set_in_select_all_matching_acts_on_nothing(self):
        self.seed()
        response = self.client().post('/projects/bulk', data={
            'action': 'false_p', 'finding_ids': '[]', 'select_all_matching': '1',
            'filter_qs': 'component_ecosystem=jdk&component_package=corretto', 'note': 'inv08',
            'return_url': '/findings'})
        self.assertIn(response.status_code, (302, 303, 400))
        from models.native import NativeFinding
        self.db.session.expire_all()
        self.assertEqual(self.db.session.query(NativeFinding).filter_by(false_p=True).count(), 0)


if __name__ == '__main__':
    import unittest
    unittest.main()
