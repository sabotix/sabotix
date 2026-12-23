"""Static assets are cache-busted by their own content, not by the release version.

`get_app_version()` reads the first `## [X.Y.Z]` heading out of CHANGELOG.md,
and day-to-day work lands under `## [Unreleased]`, which that pattern does not
match. So the version stayed pinned to the last released heading across every
deploy in between -- it sat at 0.6.2 while CSS and JS shipped repeatedly -- and
returning browsers kept being handed `?v=0.6.2`, a URL they already had cached.
The new file was never fetched, so shipped fixes did not reach the screen.

These tests pin the property that actually matters: editing a static file must
change its URL, and editing the changelog must not.
"""
import os
import tempfile
import unittest

from utils.helpers import get_app_version, get_asset_version


class AssetVersionTest(unittest.TestCase):

    def setUp(self):
        self.root = tempfile.mkdtemp()

    def _write(self, name, body):
        path = os.path.join(self.root, name)
        with open(path, 'w') as handle:
            handle.write(body)
        return path

    def test_version_follows_content_not_the_release_number(self):
        self._write('a.css', 'body { color: red }')
        first = get_asset_version('a.css', root=self.root)

        self._write('a.css', 'body { color: blue }')
        second = get_asset_version('a.css', root=self.root)

        self.assertNotEqual(first, second,
                            "editing the file must change its cache-busting version")
        self.assertNotEqual(first, get_app_version())
        self.assertNotEqual(second, get_app_version())

    def test_identical_content_gives_an_identical_version(self):
        """Both pods run the same image. If the same bytes hashed differently
        per process, a user moving between replicas would be bounced between
        two URLs for one file."""
        self._write('a.css', 'body { color: red }')
        self._write('b.css', 'body { color: red }')
        self.assertEqual(get_asset_version('a.css', root=self.root),
                         get_asset_version('b.css', root=self.root))

    def test_unchanged_file_keeps_its_version_across_calls(self):
        self._write('a.css', 'body { color: red }')
        self.assertEqual(get_asset_version('a.css', root=self.root),
                         get_asset_version('a.css', root=self.root))

    def test_missing_asset_falls_back_instead_of_raising(self):
        """A missing asset is its own bug; it must not take the page down."""
        self.assertEqual(get_asset_version('nope.css', root=self.root),
                         get_app_version())

    def test_real_assets_resolve_to_a_content_hash(self):
        for asset in ('css/tokens.css', 'css/components.css',
                      'js/secops.js', 'icons/lucide.svg'):
            version = get_asset_version(asset)
            self.assertRegex(version, r'^[0-9a-f]{10}$', asset)
            self.assertNotEqual(version, get_app_version(), asset)


class AssetUrlTemplateGlobalTest(unittest.TestCase):

    def setUp(self):
        from tests import pg_support
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()

    def tearDown(self):
        from models import db
        db.session.remove()
        self.ctx.pop()

    def _render(self, source):
        return self.app.jinja_env.from_string(source).render()

    def test_asset_url_carries_the_content_hash(self):
        rendered = self._render("{{ asset_url('css/tokens.css') }}")
        self.assertIn('/static/css/tokens.css?v=', rendered)
        self.assertRegex(rendered, r'\?v=[0-9a-f]{10}$')
        self.assertNotIn(get_app_version(), rendered)

    def test_sprite_url_uses_the_same_mechanism(self):
        """sprite_url() calls asset_url(), which is defined after it in
        create_app(). Python resolves that at call time, but the ordering is
        easy to break, so it is asserted rather than assumed."""
        rendered = self._render("{{ sprite_url() }}")
        self.assertIn('/static/icons/lucide.svg?v=', rendered)
        self.assertRegex(rendered, r'\?v=[0-9a-f]{10}$')

    def test_distinct_assets_get_distinct_versions(self):
        """One global stamp would bust every file whenever any file changed."""
        css = self._render("{{ asset_url('css/tokens.css') }}")
        js = self._render("{{ asset_url('js/secops.js') }}")
        self.assertNotEqual(css.split('?v=')[1], js.split('?v=')[1])

    def test_no_template_still_busts_with_the_release_version(self):
        """The whole point: not one stylesheet or script may go out as
        ?v=<app_version> again."""
        import glob
        offenders = []
        for path in glob.glob('templates/**/*.html', recursive=True):
            with open(path) as handle:
                body = handle.read()
            if "'?v=' ~ app_version" in body or '"?v=" ~ app_version' in body:
                offenders.append(path)
        self.assertEqual(offenders, [])


if __name__ == '__main__':
    unittest.main()
