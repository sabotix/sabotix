"""LOGIN-01: the Keycloak login theme builds into one JAR that carries the app's tokens, fonts and nothing external.

Runs scripts/build_keycloak_theme.sh into a temporary directory; touches no database and no Keycloak. What it looks
like in a real Keycloak is the screenshot evidence (internal review evidence LOGIN-01), not this file.
"""
import json
import re
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / 'scripts' / 'build_keycloak_theme.sh'
SOURCE = ROOT / 'keycloak-theme'
LOGIN = 'theme/secops/login/'


def build(out):
    subprocess.run(['bash', str(SCRIPT), str(out)], check=True, capture_output=True, text=True, timeout=120)
    return out / 'secops-keycloak-theme.jar'


def token_pairs(block):
    body = re.sub(r'/\*.*?\*/', '', block, flags=re.S)
    pairs = {}
    for decl in body.split(';'):
        name, _, value = decl.partition(':')
        if name.strip().startswith('--'):
            pairs[name.strip()] = ' '.join(value.split())
    return pairs


def block(css, selector):
    match = re.search(re.escape(selector) + r'\s*\{([^{}]*)\}', css)
    assert match, f'{selector} block missing'
    return match.group(1)


class KeycloakThemeBuildTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.out = Path(cls._tmp.name)
        cls.jar = build(cls.out / 'first')
        with zipfile.ZipFile(cls.jar) as zf:
            cls.names = set(zf.namelist())
            cls.text = {n: zf.read(n).decode('utf-8') for n in zf.namelist()
                        if n.endswith(('.json', '.properties', '.ftl', '.css', '.svg'))}
        cls.login_css = cls.text[LOGIN + 'resources/css/login.css']

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_the_jar_declares_the_secops_login_theme(self):
        declared = json.loads(self.text['META-INF/keycloak-themes.json'])
        self.assertEqual(declared, {'themes': [{'name': 'secops', 'types': ['login']}]})
        props = dict(line.split('=', 1) for line in self.text[LOGIN + 'theme.properties'].splitlines()
                     if line and not line.startswith('#') and '=' in line)
        self.assertEqual(props['parent'], 'keycloak.v2')
        self.assertEqual(props['locales'], 'en,tr')
        self.assertEqual(props['darkMode'], 'true')
        # A browser keeps a theme file for a month under the same address, so the address carries a hash of the content.
        self.assertRegex(props['assetVersion'], r'^[0-9a-f]{12}$')
        self.assertEqual(props['styles'].split(), ['css/styles.css', f"css/login.css?v={props['assetVersion']}"])

    def test_the_logo_is_the_websites_own_file(self):
        logo = (ROOT / 'site/landing/assets/logo.svg').read_bytes()
        self.assertEqual(self.text[LOGIN + 'resources/img/logo.svg'].encode('utf-8'), logo)
        template = self.text[LOGIN + 'template.ftl']
        self.assertEqual(template.count('/img/logo.svg?v=${properties.assetVersion!}'), 2)  # the header and the favicon
        self.assertFalse('<svg' in template, 'a second, hand-made copy of the logo')
        # The header shows the mark alone because the logo's tile has the colour of the bar.
        self.assertIn(token_pairs((SOURCE / 'src/brand.tokens.css').read_text(encoding='utf-8').split('{', 1)[1])['--brand'],
                      logo.decode('utf-8'))

    def test_the_brand_colour_is_the_websites(self):
        landing = token_pairs(block((ROOT / 'site/landing/assets/landing.css').read_text(encoding='utf-8'), ':root'))
        brand = token_pairs(block((SOURCE / 'src/brand.tokens.css').read_text(encoding='utf-8'), ':root'))
        self.assertEqual(brand['--brand'], landing['--brand'])
        self.assertIn('--brand: ' + landing['--brand'] + ';', self.login_css)

    def test_the_default_realm_name_is_not_shown_and_the_product_name_is(self):
        props = self.text[LOGIN + 'theme.properties'].splitlines()
        product = json.loads((ROOT / 'third_party/manifest.json').read_text(encoding='utf-8'))['product']['name']
        self.assertIn(f'productName={product}', props)
        for realm in ('deploy/compose/keycloak/dashboard-realm.json', 'charts/dashboard-deps/files/dashboard-realm.json'):
            display = json.loads((ROOT / realm).read_text(encoding='utf-8'))['displayName']
            self.assertIn(f'defaultInstanceName={display}', props, realm)

    def test_only_the_frame_is_overridden(self):
        """keycloak.v2's pages stay keycloak.v2's: the only template here is template.ftl (plan, design 1)."""
        templates = sorted(n for n in self.names if n.endswith('.ftl'))
        self.assertEqual(templates, [LOGIN + 'template.ftl'])

    def test_login_css_carries_every_token_with_its_value(self):
        tokens = (ROOT / 'static/css/tokens.css').read_text(encoding='utf-8')
        light, dark = token_pairs(block(tokens, ':root')), token_pairs(block(tokens, '[data-bs-theme="dark"]'))
        self.assertGreater(len(light), 50)
        self.assertGreater(len(dark), 20)
        css = self.login_css
        self.assertEqual(token_pairs(block(css, ':root')), light)
        media = re.search(r'@media \(prefers-color-scheme: dark\)\s*\{\s*:root\s*\{([^{}]*)\}', css)
        self.assertIsNotNone(media)
        self.assertEqual(token_pairs(media.group(1)), dark)
        self.assertEqual(token_pairs(block(css, '.pf-v5-theme-dark')), dark)

    def test_nothing_is_loaded_from_outside(self):
        """Air-gapped installs: no CDN, no Google Fonts, no absolute URL in the CSS or the templates."""
        for name, text in self.text.items():
            if name.endswith(('.css', '.ftl')):
                with self.subTest(name=name):
                    self.assertNotRegex(text, r'https?://')
                    self.assertNotIn('//fonts.', text)
        for url in re.findall(r'url\(([^)]*)\)', self.login_css):
            with self.subTest(url=url):
                self.assertTrue(url.startswith('../fonts/'), url)
                self.assertIn(LOGIN + 'resources/fonts/' + url[len('../fonts/'):], self.names)

    def test_the_fonts_and_their_licences_are_in_the_jar(self):
        plex = ROOT / 'static/vendor/ibm-plex'
        for font in plex.glob('files/*.woff2'):
            self.assertIn(LOGIN + 'resources/fonts/' + font.name, self.names)
        for licence in plex.glob('LICENSE-*'):
            self.assertIn(LOGIN + 'resources/fonts/' + licence.name, self.names)

    def test_hand_written_css_uses_tokens_only(self):
        source = (SOURCE / 'src' / 'login.base.css').read_text(encoding='utf-8')
        code = re.sub(r'/\*.*?\*/', '', source, flags=re.S)
        self.assertEqual(re.findall(r'#[0-9a-fA-F]{3,8}\b', code), [])
        self.assertEqual(re.findall(r'\brgba?\(', code), [])

    def test_no_product_name_and_no_admin_html_in_the_frame(self):
        template = re.sub(r'<#--.*?-->', '', self.text[LOGIN + 'template.ftl'], flags=re.S)
        self.assertFalse('Sabotix' in template, 'a product name in the frame')
        self.assertFalse('displayNameHtml' in template, 'admin-written HTML drawn in the frame')
        self.assertTrue('realm.displayName' in template)
        self.assertFalse('login-select-toggle' in template, 'a language drop-down')  # decision 3

    def test_password_is_parola_in_turkish(self):
        tr = self.text[LOGIN + 'messages/messages_tr.properties']
        values = [line.split('=', 1)[1] for line in tr.splitlines() if line and not line.startswith('#') and '=' in line]
        self.assertFalse([v for v in values if re.search(r'[Şş]ifre', v)])
        self.assertIn('password=Parola', tr.splitlines())
        # MessageFormat: a lone apostrophe would swallow text, so every one is doubled.
        self.assertFalse([v for v in values if re.search(r"(?<!')'(?!')", v)])

    def test_two_builds_give_the_same_jar(self):
        again = build(self.out / 'second')
        self.assertEqual(self.jar.read_bytes(), again.read_bytes())

    def test_the_modified_keycloak_template_says_so_and_the_jar_carries_the_apache_text(self):
        """Apache-2.0 section 4: a modified file carries a change notice, and the recipient gets the licence."""
        head = self.text[LOGIN + 'template.ftl'].split('-->', 1)[0]
        for phrase in ('MODIFIED COPY', 'Keycloak 26.5.3', 'Apache License, Version 2.0'):
            self.assertIn(phrase, head)
        # OSS-01 S20: the file is derived from keycloak.v2, says it was changed, and stays whole under Apache-2.0.
        flat = ' '.join(head.split())
        for phrase in ('derived from the Keycloak keycloak.v2 login theme', 'Changed for this project in 2026',
                       'This file, with its changes, stays under the Apache License, Version 2.0',
                       'third_party/licenses/Apache-2.0.txt'):
            self.assertIn(phrase, flat)
        self.assertIn('META-INF/LICENSE-Apache-2.0-keycloak.txt', self.names)
        licence = zipfile.ZipFile(self.jar).read('META-INF/LICENSE-Apache-2.0-keycloak.txt').decode('utf-8')
        self.assertIn('Apache License', licence)
        self.assertIn('Version 2.0, January 2004', licence)

    def test_the_build_output_is_not_committed(self):
        ignored = (ROOT / '.gitignore').read_text(encoding='utf-8').splitlines()
        self.assertIn('build/', ignored)
        self.assertFalse((SOURCE / 'theme/secops/login/resources/css/login.css').exists())


if __name__ == '__main__':
    unittest.main()
