"""DOCS-INFRA-04: userdocs/tools/shoot.py without a browser: the host guard, the shots.yml schema and the pixel diff.

`--base` accepts only `http://127.0.0.1:<port>`; anything else is refused before a capture function is reached.
`shots.yml` is validated (unknown role, missing or repeated name, unknown field, bad url, bad step...), the shipped file
is valid and agrees with what the honesty lint reads from it, and `--check`'s comparison lists a missing image, a
size change and an image that moved by more than 2 % of its pixels (and only those).
"""
import importlib.util
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

from tests.userdocs import seed

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / 'userdocs' / 'tools'


def load(name, filename):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, TOOLS / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


shoot = load('userdocs_shoot', 'shoot.py')
BAD_BASES = [
    'https://anything', 'https://127.0.0.1:5000', 'http://localhost:5000', 'http://127.0.0.1', 'http://127.0.0.1:0',
    'http://127.0.0.1:5000/findings', 'http://127.0.0.1:5000?x=1', 'http://user@127.0.0.1:5000',
    'http://127.0.0.1.example.com:5000', 'http://127.0.0.1:5000@example.com', 'http://[::1]:5000',
    'http://10.0.0.5:5000', 'http://0.0.0.0:5000', 'http://secops.example.com', 'ftp://127.0.0.1:21', '127.0.0.1:5000',
    '', 'http://127.0.0.1:99999',
]


class HostGuardTestCase(unittest.TestCase):

    def test_only_a_local_port_is_accepted(self):
        self.assertEqual(shoot.check_base('http://127.0.0.1:5199'), 'http://127.0.0.1:5199')
        self.assertEqual(shoot.check_base('http://127.0.0.1:5199/'), 'http://127.0.0.1:5199')

    def test_everything_else_is_refused(self):
        for base in BAD_BASES:
            with self.subTest(base=base):
                with self.assertRaises(shoot.BaseRefused):
                    shoot.check_base(base)

    def test_the_command_refuses_before_any_capture_starts(self):
        for base in BAD_BASES:
            with self.subTest(base=base):
                with mock.patch.object(shoot, 'capture', side_effect=AssertionError('a capture started')) as capture:
                    self.assertEqual(shoot.main(['--base', base]), 2)
                    self.assertEqual(shoot.main(['--base', base, '--check']), 2)
                    capture.assert_not_called()

    def test_without_a_base_nothing_is_taken(self):
        with mock.patch.object(shoot, 'capture', side_effect=AssertionError('a capture started')):
            self.assertEqual(shoot.main([]), 2)

    def test_the_roles_are_the_seeds_roles(self):
        self.assertEqual(shoot.ROLES, seed.ROLES)


def shots(*items, **defaults):
    return {'defaults': defaults, 'shots': list(items)} if defaults else {'shots': list(items)}


class SchemaTestCase(unittest.TestCase):

    def assertRefused(self, data, fragment):
        with self.assertRaises(shoot.ShotsError) as raised:
            shoot.parse_shots(data)
        self.assertIn(fragment, str(raised.exception))

    def test_a_minimal_shot_gets_the_defaults(self):
        (shot,) = shoot.parse_shots(shots({'name': 'a/b', 'url': '/findings'}))
        self.assertEqual((shot['width'], shot['themes'], shot['langs'], shot['role'], shot['highlight'], shot['before']),
                         (1440, ['light', 'dark'], ['en', 'tr'], 'user_maintainer', [], []))

    def test_the_files_defaults_apply_and_a_shot_overrides_them(self):
        a, b = shoot.parse_shots(shots({'name': 'a', 'url': '/x'}, {'name': 'b', 'url': '/x', 'role': 'admin'},
                                       role='po', width=390))
        self.assertEqual((a['role'], a['width'], b['role'], b['width']), ('po', 390, 'admin', 390))

    def test_an_unknown_role_is_refused(self):
        self.assertRefused(shots({'name': 'a', 'url': '/x', 'role': 'root'}), "unknown role 'root'")

    def test_a_signed_out_visitor_is_a_role_of_a_shot_but_not_a_person(self):
        (shot,) = shoot.parse_shots(shots({'name': 'a', 'url': '/auth/login', 'role': 'anon'}))
        self.assertEqual(shot['role'], 'anon')
        self.assertEqual((shoot.ANON, shoot.SHOT_ROLES), ('anon', seed.ROLES + ('anon',)))
        self.assertNotIn(shoot.ANON, seed.ROLES)
        self.assertNotIn(shoot.ANON, seed.USERS)

    def test_a_missing_name_is_refused(self):
        self.assertRefused(shots({'url': '/x'}), 'name is missing')
        self.assertRefused(shots({'name': '  ', 'url': '/x'}), 'name is missing')

    def test_a_repeated_name_is_refused(self):
        self.assertRefused(shots({'name': 'a', 'url': '/x'}, {'name': 'a', 'url': '/y'}), 'used twice')

    def test_a_name_that_would_clash_or_escape_is_refused(self):
        for name in ('a-dark', 'A', '../x', '/x', 'a//b', 'a b', 'a.png'):
            with self.subTest(name=name):
                self.assertRefused(shots({'name': name, 'url': '/x'}), 'name')

    def test_unknown_fields_are_refused(self):
        self.assertRefused(shots({'name': 'a', 'url': '/x', 'colour': 'red'}), "unknown field(s) ['colour']")
        self.assertRefused({'shots': [], 'extra': 1}, 'keys defaults and shots only')
        self.assertRefused({'defaults': {'url': '/x'}, 'shots': []}, 'only')

    def test_a_url_must_stay_inside_the_app(self):
        for url in ('findings', 'https://example.com/x', '//example.com/x', '/a\\b', '/x y', '', None, 5):
            with self.subTest(url=url):
                self.assertRefused(shots({'name': 'a', 'url': url}), 'url must be a path')

    def test_themes_langs_and_width_are_checked(self):
        self.assertRefused(shots({'name': 'a', 'url': '/x', 'themes': ['sepia']}), 'themes')
        self.assertRefused(shots({'name': 'a', 'url': '/x', 'themes': []}), 'themes')
        self.assertRefused(shots({'name': 'a', 'url': '/x', 'langs': ['en', 'en']}), 'langs')
        self.assertRefused(shots({'name': 'a', 'url': '/x', 'langs': ['de']}), 'langs')
        for width in (100, 5000, '1440', True):
            with self.subTest(width=width):
                self.assertRefused(shots({'name': 'a', 'url': '/x', 'width': width}), 'width')

    def test_highlight_and_before_are_checked(self):
        self.assertRefused(shots({'name': 'a', 'url': '/x', 'highlight': ['a'] * 10}), 'highlight')
        self.assertRefused(shots({'name': 'a', 'url': '/x', 'highlight': [3]}), 'highlight')
        self.assertRefused(shots({'name': 'a', 'url': '/x', 'before': [{'press': 'Enter'}]}), 'before step')
        self.assertRefused(shots({'name': 'a', 'url': '/x', 'before': [{'click': 'a', 'hover': 'b'}]}), 'before step')
        self.assertRefused(shots({'name': 'a', 'url': '/x', 'before': [{'fill': 'a'}]}), 'selector')
        (shot,) = shoot.parse_shots(shots({'name': 'a', 'url': '/x', 'before': [
            {'click': '#a'}, {'hover': '#b'}, {'fill': {'selector': '#c', 'value': 'x'}},
            {'select': {'selector': '#d', 'value': 'y'}}, {'wait': '#e'}], 'highlight': ['#a', '#b']}))
        self.assertEqual(len(shot['before']), 5)

    def test_clip_accepts_one_selector_or_a_small_union(self):
        one, union = shoot.parse_shots(shots(
            {'name': 'one', 'url': '/x', 'clip': '#card'},
            {'name': 'union', 'url': '/x', 'clip': ['tr.job', 'tr.note']}))
        self.assertEqual(one['clip'], '#card')
        self.assertEqual(union['clip'], ['tr.job', 'tr.note'])
        for clip in ([], ['a'] * 5, ['a', ''], 3):
            with self.subTest(clip=clip):
                self.assertRefused(shots({'name': 'a', 'url': '/x', 'clip': clip}), 'clip is a CSS selector')

    def test_the_shipped_file_is_valid_and_has_the_three_samples_in_four_variants(self):
        loaded = shoot.load_shots()
        names = {shot['name'] for shot in loaded}
        self.assertTrue({'findings/workbench-filters', 'findings/finding-page', 'administration/settings-mail'} <= names)
        work = shoot.planned(loaded)
        self.assertEqual(len(work), 4 * len(loaded))
        self.assertTrue(all(shot['role'] in shoot.SHOT_ROLES for shot in loaded))

    def test_the_lint_reads_the_same_names(self):
        lint = load('userdocs_docs_lint', 'docs_lint.py')
        self.assertEqual(lint.shot_names(ROOT / 'userdocs' / 'shots.yml'),
                         {shot['name'] for shot in shoot.load_shots()})

    def test_file_problems_are_reported_not_raised_as_yaml_errors(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'shots.yml'
            self.assertEqual(shoot.main(['--validate', '--shots', str(path)]), 2)        # missing
            path.write_text('shots: [unclosed', encoding='utf-8')
            self.assertEqual(shoot.main(['--validate', '--shots', str(path)]), 2)        # not YAML
            path.write_text(yaml.safe_dump(shots({'name': 'a', 'url': '/x'})), encoding='utf-8')
            self.assertEqual(shoot.main(['--validate', '--shots', str(path)]), 0)

    def test_only_must_name_a_shot_and_the_filters_narrow_the_plan(self):
        loaded = shoot.parse_shots(shots({'name': 'a', 'url': '/x'}, {'name': 'b', 'url': '/y'}))
        self.assertEqual(len(shoot.planned(loaded, only=['a'])), 4)
        self.assertEqual(len(shoot.planned(loaded, langs=['tr'], themes=['dark'])), 2)
        with self.assertRaises(shoot.ShotsError):
            shoot.planned(loaded, only=['nope'])

    def test_image_names(self):
        self.assertEqual(shoot.image_path('/o', 'tr', 'a/b', 'light'), Path('/o/tr/img/a/b.png'))
        self.assertEqual(shoot.image_path('/o', 'en', 'a/b', 'dark'), Path('/o/en/img/a/b-dark.png'))


class SignInTestCase(unittest.TestCase):
    """shoot.py never takes a screenshot as the wrong person."""

    @staticmethod
    def context(status, headers):
        answer = mock.Mock(status=status, headers=headers)
        return mock.Mock(**{'request.get.return_value': answer})

    def test_an_app_that_does_not_say_who_signed_in_is_refused(self):
        for status, headers in ((302, {}), (302, {'x-docs-shots-role': 'admin'}), (404, {'x-docs-shots-role': 'po'})):
            with self.subTest(status=status, headers=headers):
                with self.assertRaises(shoot.CaptureError) as raised:
                    shoot._sign_in(self.context(status, headers), 'http://127.0.0.1:1', 'po', 'en')
                self.assertIn('capture harness', str(raised.exception))

    def test_a_harness_answer_with_the_asked_for_role_is_accepted_up_to_the_language_step(self):
        context = self.context(302, {'x-docs-shots-role': 'po'})
        page = context.new_page.return_value
        page.locator.return_value.get_attribute.return_value = 'token'
        context.request.post.return_value.ok = True
        shoot._sign_in(context, 'http://127.0.0.1:1', 'po', 'tr')
        context.request.post.assert_called_once()
        self.assertEqual(context.request.post.call_args.kwargs['form']['locale'], 'tr')


class SignedOutTestCase(unittest.TestCase):
    """A signed-out shot never signs in, and never accepts a page drawn in another language than the one asked for."""

    SHOT = {'name': 'x', 'url': '/auth/login', 'role': 'anon', 'wait_for': None, 'before': [], 'highlight': [],
            'clip': None}

    @staticmethod
    def page(headers, status=200, url='http://127.0.0.1:1/auth/login'):
        page = mock.Mock(url=url)
        page.goto.return_value = mock.Mock(status=status, headers=headers)
        page.screenshot.return_value = b''
        return page

    def test_the_locale_header_is_the_one_the_harness_honours(self):
        self.assertEqual(shoot.LOCALE_HEADER, seed.LOCALE_HEADER)

    def test_a_page_the_harness_did_not_draw_in_the_asked_language_is_refused(self):
        for headers in ({}, {'x-docs-shots-locale': 'en'}):
            with self.subTest(headers=headers):
                with self.assertRaises(shoot.CaptureError) as raised:
                    shoot._take(self.page(headers), 'http://127.0.0.1:1', self.SHOT, '/nowhere.png', 'webkit', 'tr')
                self.assertIn('wrong language', str(raised.exception))

    def test_a_signed_in_shot_does_not_look_for_the_header(self):
        shot = {**self.SHOT, 'role': 'po'}
        page = self.page({})
        with mock.patch.object(shoot, '_write_png') as write:
            shoot._take(page, 'http://127.0.0.1:1', shot, '/nowhere.png', 'webkit', 'tr')
        write.assert_called_once()

    def test_the_capture_never_signs_a_visitor_in(self):
        work = shoot.planned(shoot.parse_shots(shots({'name': 'a', 'url': '/auth/login', 'role': 'anon'})),
                             langs=['tr'], themes=['light'])
        playwright = mock.MagicMock()
        context = playwright.__enter__.return_value.webkit.launch.return_value.new_context.return_value
        with mock.patch.dict(sys.modules, {'playwright.sync_api': mock.Mock(sync_playwright=lambda: playwright),
                                           'playwright': mock.Mock()}), \
                mock.patch.object(shoot, '_sign_in') as sign_in, mock.patch.object(shoot, '_take'):
            shoot.capture('http://127.0.0.1:1', work, '/nowhere', 'webkit', quiet=True)
        sign_in.assert_not_called()
        context.set_extra_http_headers.assert_called_once_with({shoot.LOCALE_HEADER: 'tr'})


class CompareTestCase(unittest.TestCase):

    def setUp(self):
        from PIL import Image
        self.Image = Image
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.old, self.new = Path(self.folder.name, 'old'), Path(self.folder.name, 'new')
        self.work = [({'name': 'a'}, 'en', 'light')]

    def put(self, root, colour=(250, 250, 250), size=(200, 100), patch=None):
        image = self.Image.new('RGB', size, colour)
        if patch:
            image.paste((0, 0, 0), patch)
        path = shoot.image_path(root, 'en', 'a', 'light')
        path.parent.mkdir(parents=True)
        image.save(path)

    def test_the_same_image_has_not_aged(self):
        self.put(self.old)
        self.put(self.new)
        self.assertEqual(shoot.compare(self.work, self.new, self.old), [])

    def test_a_small_change_is_tolerated_and_a_large_one_is_listed(self):
        self.put(self.old)
        self.put(self.new, patch=(0, 0, 20, 10))                  # 200 of 20000 pixels: 1 %
        self.assertEqual(shoot.compare(self.work, self.new, self.old), [])
        shutil.rmtree(self.new / 'en')
        self.put(self.new, patch=(0, 0, 40, 20))                  # 800 of 20000 pixels: 4 %
        (line,) = shoot.compare(self.work, self.new, self.old)
        self.assertIn('4.0% of the pixels differ', line)

    def test_a_missing_image_and_a_size_change_are_listed(self):
        self.put(self.new)
        self.assertIn('missing', shoot.compare(self.work, self.new, self.old)[0])
        self.put(self.old, size=(300, 100))
        self.assertIn('size changed', shoot.compare(self.work, self.new, self.old)[0])

    def test_a_faint_difference_in_every_pixel_is_not_a_change(self):
        self.put(self.old, colour=(250, 250, 250))
        self.put(self.new, colour=(246, 250, 250))                # rendering noise: under the per-channel limit
        self.assertEqual(shoot.compare(self.work, self.new, self.old), [])

    def test_a_written_shot_is_256_colours_and_names_its_browser(self):
        from io import BytesIO

        source = BytesIO()
        self.Image.new('RGB', (20, 20), (20, 40, 60)).save(source, format='PNG')
        destination = Path(self.folder.name, 'shot.png')
        with mock.patch.object(shoot.shutil, 'which', return_value=None):
            shoot._write_png(destination, source.getvalue(), 'webkit')
        with self.Image.open(destination) as written:
            self.assertEqual(written.mode, 'P')
            self.assertLessEqual(len(written.getcolors(maxcolors=256)), 256)
            self.assertEqual(written.info['shoot-browser'], 'webkit')


if __name__ == '__main__':
    unittest.main()
