"""SITE-01 static check of the Helm charts under charts/.

No helm, no cluster, no database: the test VM has no helm, so the files are read as text and YAML. What needs helm (lint,
rendering, the values schemas, the refusals) is scripts/chart_check.sh.
"""
import json
import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
CHARTS = ROOT / 'charts'
APP = CHARTS / 'dashboard'
DEPS = CHARTS / 'dashboard-deps'
COMPOSE_DIR = ROOT / 'deploy' / 'compose'
FILES = sorted(p for p in CHARTS.rglob('*') if p.is_file())
CODE_DIRS = ('routes', 'services', 'utils', 'models')


def _yaml(path):
    return yaml.safe_load(path.read_text(encoding='utf-8'))


def _code():
    text = (ROOT / 'app.py').read_text(encoding='utf-8') + (ROOT / '.docker' / 'entrypoint.sh').read_text(encoding='utf-8')
    for name in CODE_DIRS:
        for path in (ROOT / name).rglob('*.py'):
            text += path.read_text(encoding='utf-8')
    return text


def test_ci_does_not_take_a_chart_for_its_own():
    # The production pipeline looks for a Chart.yaml at most two levels deep, and for helm/ or chart/ at the root.
    assert not list(ROOT.glob('Chart.yaml')) and not list(ROOT.glob('*/Chart.yaml'))
    assert not (ROOT / 'helm').exists() and not (ROOT / 'chart').exists()


@pytest.mark.parametrize('copy, source', [
    ('dashboard-realm.json', 'keycloak/dashboard-realm.json'),
    ('10-databases.sh', 'postgres/10-databases.sh'),
])
def test_the_files_shared_with_compose_are_the_same_bytes(copy, source):
    assert (DEPS / 'files' / copy).read_bytes() == (COMPOSE_DIR / source).read_bytes(), \
        f'cp deploy/compose/{source} charts/dashboard-deps/files/{copy}'


def test_postgresql_and_valkey_run_the_images_the_compose_installation_runs():
    services = _yaml(COMPOSE_DIR / 'compose.yml')['services']
    values = _yaml(DEPS / 'values.yaml')
    assert values['postgresql']['image'] == services['postgres']['image']
    assert values['valkey']['image'] == services['valkey']['image']


def test_every_third_party_image_is_pinned_by_tag_and_digest():
    values = _yaml(DEPS / 'values.yaml')
    images = [values['postgresql']['image'], values['valkey']['image'], values['tunnel']['image'], values['tunnel']['gatewayImage']]
    for image in images:
        assert re.fullmatch(r'[a-z0-9./-]+:[0-9][\w.-]*@sha256:[0-9a-f]{64}', image), image


def test_the_application_version_is_the_product_version():
    version = re.search(r'^version = "([^"]+)"', (ROOT / 'pyproject.toml').read_text(encoding='utf-8'), re.M).group(1)
    assert _yaml(APP / 'Chart.yaml')['appVersion'] == version


def test_every_environment_name_the_application_gets_is_one_the_code_reads():
    text = (APP / 'templates' / 'configmap.yaml').read_text(encoding='utf-8')
    names = set(re.findall(r'^  ([A-Z][A-Z0-9_]+):', text, re.M)) - {'SSL_CERT_FILE'}  # read by Python's ssl module
    names |= {'DISABLE_SCHEDULER', 'DATABASE_URL', 'FLASK_SECRET_KEY', 'SETTINGS_ENCRYPTION_KEY', 'VALKEY_URL', 'KEYCLOAK_CLIENT_SECRET'}
    assert {'APP_MODE', 'PROXY_FIX_X_FOR', 'MANUAL_SCAN_DISPATCH_MODE'} <= names
    code = _code()
    assert not [name for name in sorted(names) if name not in code]


def test_the_application_gets_no_right_on_the_cluster():
    text = ''.join(p.read_text(encoding='utf-8') for p in (APP / 'templates').iterdir())
    assert not re.search(r'kind: (Cluster)?Role', text)
    assert 'automountServiceAccountToken: true' not in text


def test_no_chart_writes_a_secret_and_no_values_file_holds_one():
    for path in FILES:
        text = path.read_text(encoding='utf-8')
        assert not re.search(r'^kind: Secret$', text, re.M), path
        assert 'BEGIN PRIVATE KEY' not in text and 'BEGIN EC PRIVATE KEY' not in text, path
    for path in [APP / 'values.yaml', DEPS / 'values.yaml', *CHARTS.glob('*/ci/*.yaml')]:
        def walk(node, trail=()):
            if isinstance(node, dict):
                for key, value in node.items():
                    walk(value, (*trail, key))
            elif isinstance(node, str) and re.search(r'password|token|key', str(trail[-1]), re.I):
                assert trail == ('extraCA', 'key'), (path.name, trail)
        walk(_yaml(path))


def test_the_tunnel_is_off_by_default_and_reads_its_token_from_a_secret():
    assert _yaml(DEPS / 'values.yaml')['tunnel']['enabled'] is False
    text = (DEPS / 'templates' / 'tunnel.yaml').read_text(encoding='utf-8')
    assert 'TUNNEL_TOKEN_FILE' in text and '--token' not in text
    schema = json.loads((DEPS / 'values.schema.json').read_text(encoding='utf-8'))
    assert schema['properties']['tunnel']['additionalProperties'] is False


def test_the_gateway_publishes_only_the_sign_in_paths_of_keycloak():
    text = (DEPS / 'files' / 'gateway.conf.tpl').read_text(encoding='utf-8')
    public = text.split('server_name {{ $keycloakHost }};')[1]
    paths = re.findall(r'location (?:= )?(.+?) \{ proxy_pass \$keycloak; \}', public)
    assert paths == [
        '/realms/{{ $realm }}/protocol/openid-connect/', '/realms/{{ $realm }}/login-actions/',
        '/realms/{{ $realm }}/broker/', '/realms/{{ $realm }}/.well-known/openid-configuration', '/resources/']
    assert 'location / { return 404; }' in public
    assert 'if ($ambiguous_path) { return 400; }' in public


def test_the_realm_gives_the_dashboard_the_scope_keycloaks_admin_interface_asks_for():
    realm = json.loads((DEPS / 'files' / 'dashboard-realm.json').read_text(encoding='utf-8'))
    assert [c['clientId'] for c in realm['clients'] if 'kc-admin-api' in c['defaultClientScopes']] == ['dashboard']
    assert 'kc-admin-api' not in (DEPS / 'templates' / 'keycloak.yaml').read_text(encoding='utf-8'), 'one source: the realm file'


def test_keycloak_is_the_products_own_image_and_starts_as_it_was_built():
    values = _yaml(DEPS / 'values.yaml')['keycloak']
    assert values['image'] == '' and values['optimized'] is True and 'themeImage' not in values
    template = (DEPS / 'templates' / 'keycloak.yaml').read_text(encoding='utf-8')
    assert 'required "keycloak.image is required' in template and 'args: [start, --optimized, --import-realm]' in template
    assert '/opt/keycloak/providers' not in template, 'a mount there would hide the theme of the image'
    # `--optimized` ignores another value of an option that was fixed when the image was built.
    dockerfile = (ROOT / '.docker' / 'keycloak.Dockerfile').read_text(encoding='utf-8')
    for name, value in (('KC_DB', 'postgres'), ('KC_HEALTH_ENABLED', 'true')):
        assert re.search(rf'\b{name}={value}\b', dockerfile)
        assert re.search(rf'name: {name}, value: "?{value}"?}}', template)


def test_the_dashboard_trusts_the_one_address_the_gateway_writes():
    text = (DEPS / 'files' / 'gateway.conf.tpl').read_text(encoding='utf-8')
    assert 'proxy_set_header X-Forwarded-For $http_cf_connecting_ip;' in text
    assert 'proxy_add_x_forwarded_for' not in text
    assert _yaml(APP / 'values.yaml')['config']['proxyHops'] == {'for': 1, 'proto': 1}


def test_the_object_names_carry_no_brand():
    for path in FILES:
        if path.name == 'dashboard-realm.json':
            continue  # its loginTheme names the theme the image carries
        text = path.read_text(encoding='utf-8').replace('SEC' + 'OPS_LICENCE_REQUIRED', '')  # a name the code reads
        assert not re.search('sec' + 'ops|sabo' + 'tix', text, re.I), path
