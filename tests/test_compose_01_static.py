"""COMPOSE-01 static check (plan section 9.2, layer 1): the Docker Compose installation under deploy/compose/.

No Docker, no network, no database: the files are read and the rules the plan fixes are checked, so a change that breaks one
fails here before anyone runs Compose. Layers 2 (Compose's own `config -q`, `docker manifest inspect`) and 3 (the acceptance
run) need Docker and are not this file.

Part K1 covers: the files parse, every image is pinned, every environment name given to the application is a name the code
reads, nothing is published beyond 127.0.0.1, no Docker socket, no privileged container, no secret value in a file, no
default password, the secrets volume is shared by directory, the database role is not a superuser, `init` is POSIX sh.
Part K5 adds the scan runner: runner.box.yml and runner.box.env on top of RUNNER-01's runner.compose.yml (read as one, the way
compose.yml's `include` reads them), the network rule (the runner reaches `web` and nothing else), the Run Scan settings and
the runner's image build (last section).
Part K6 adds the `dast` profile: RUNNER-01's DAST services start only with it, the DAST runner registers the way
`runner-init` does (runner.box.yml) and stays on the `runner` network, away from PostgreSQL, Valkey and Keycloak.
Part K2 adds Keycloak: the realm-file rules (`registrationAllowed` off, no `*` in redirect addresses, every secret field a
placeholder that Keycloak's environment fills), the one-address rule of plan section 4.1, the keycloak service, and the
theme JAR that the image carries instead of the theme sources (section at the end).
"""
import io
import json
import os
import re
import subprocess
import tarfile
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
DEPLOY = ROOT / 'deploy' / 'compose'

COMPOSE = DEPLOY / 'compose.yml'
BUILD = DEPLOY / 'build.compose.yml'
ENV_EXAMPLE = DEPLOY / 'env.example'
INIT_SH = DEPLOY / 'init' / 'init.sh'
DATABASES_SH = DEPLOY / 'postgres' / '10-databases.sh'
RUNNER_COMPOSE = DEPLOY / 'runner.compose.yml'  # RUNNER-01's file; K5 puts it in the installation (compose.yml `include`)
RUNNER_BOX = DEPLOY / 'runner.box.yml'  # what the installation changes in it
RUNNER_BOX_ENV = DEPLOY / 'runner.box.env'  # the two image variables RUNNER-01's file requires
REALM = DEPLOY / 'keycloak' / 'dashboard-realm.json'
DOCKERFILE = ROOT / '.docker' / 'Dockerfile'
KEYCLOAK_DOCKERFILE = ROOT / '.docker' / 'keycloak.Dockerfile'
ADMIN_SCOPE_SH = DEPLOY / 'keycloak' / 'admin-scope.sh'  # inside the Keycloak image; `keycloak-upgrade` runs it

#: The files of this part (RUNNER-01's runner.compose.yml is its own and is checked only for the rules every file keeps).
K1_FILES = (COMPOSE, BUILD, ENV_EXAMPLE, INIT_SH, DATABASES_SH, RUNNER_BOX, RUNNER_BOX_ENV, ADMIN_SCOPE_SH)
K1_YAML = (COMPOSE, BUILD, RUNNER_BOX)

#: Services that run the application and therefore take names the code reads. The plan called the runner's one-shot
#: `runner-bootstrap`; RUNNER-01 delivered it as `runner-init` (runner.compose.yml) and the installation uses that one.
APP_SERVICES = ('web', 'scheduler', 'runner-init', 'runner-dast-init')

#: Our own images have no digest before the first release (their default is the version of the file, never `latest`).
FIRST_PARTY_IMAGE_VARIABLES = ('INSTALL_DASHBOARD_IMAGE', 'INSTALL_RUNNER_IMAGE', 'INSTALL_KEYCLOAK_IMAGE')

#: Environment names the code does not read because another program does. A prefix is allowed only with a reason.
FOREIGN_PREFIXES = {
    'KC_': 'Keycloak reads its own configuration from KC_* (K2)',
    'POSTGRES_': 'the official postgres image reads POSTGRES_*',
    'INSTALL_': 'Compose variables of this installation, read by Compose and not by the code',
}

CODE_DIRS = ('models', 'routes', 'services', 'utils')
CODE_FILES = ('app.py', '.docker/entrypoint.sh')
SECRET_NAME = re.compile(r'(PASSWORD|SECRET|TOKEN|PRIVATE_KEY|API_KEY|_KEY$)')
SHA256 = re.compile(r'@sha256:[0-9a-f]{64}$')
INSTALL_IMAGE_VARIABLE = re.compile(r'^\$\{(INSTALL_[A-Z0-9_]+_IMAGE)(?::-([^}]*))?\}$')
#: The two image variables of RUNNER-01's file (required, no default), which runner.box.env sets from the INSTALL_ ones.
RUNNER_FILE_IMAGE_VARIABLE = re.compile(r'^\$\{(DASHBOARD_IMAGE|RUNNER_IMAGE):\?[^}]+\}$')


def load(path):
    return yaml.safe_load(path.read_text(encoding='utf-8'))


def services(path=COMPOSE):
    return load(path)['services']


def environment_of(service):
    """The service's `environment:` as a dict, whether written as a mapping or as a list of NAME=value."""
    env = service.get('environment') or {}
    if isinstance(env, dict):
        return {str(k): ('' if v is None else str(v)) for k, v in env.items()}
    out = {}
    for item in env:
        name, _, value = str(item).partition('=')
        out[name] = value
    return out


def merged(base, over):
    """Merge `over` onto `base` the way Compose merges two files of one `include` entry (enough of it for these files):
    a mapping is merged key by key, a list of volumes, networks or capabilities is extended, anything else is replaced."""
    if isinstance(base, dict) and isinstance(over, dict):
        out = dict(base)
        for key, value in over.items():
            out[key] = merged(base[key], value) if key in base else value
        return out
    if isinstance(base, list) and isinstance(over, list):
        return base + [item for item in over if item not in base]
    return over


def runner_services():
    """runner.compose.yml with runner.box.yml on top: the runner's services as the installation runs them."""
    base = load(RUNNER_COMPOSE)['services']
    over = load(RUNNER_BOX)['services']
    out = dict(base)
    for name, service in over.items():
        merged_service = dict(base.get(name, {}))
        for key, value in service.items():
            if key in ('entrypoint', 'command'):
                merged_service[key] = value
            elif key in merged_service:
                merged_service[key] = merged(merged_service[key], value)
            else:
                merged_service[key] = value
        out[name] = merged_service
    return out


def box_services():
    """Every service of the installation, the runner's included (compose.yml and what its `include` brings)."""
    out = dict(services())
    clash = set(out) & set(runner_services())
    assert not clash, f'a service defined in both compose.yml and the included files: {sorted(clash)}'
    out.update(runner_services())
    return out


def box_networks():
    return set(load(RUNNER_COMPOSE).get('networks') or {}) | set(load(COMPOSE).get('networks') or {})


def _code_text():
    parts = []
    for name in CODE_FILES:
        parts.append((ROOT / name).read_text(encoding='utf-8', errors='replace'))
    for directory in CODE_DIRS:
        for path in sorted((ROOT / directory).rglob('*.py')):
            parts.append(path.read_text(encoding='utf-8', errors='replace'))
    return '\n'.join(parts)


_CODE_TEXT = None


def names_the_code_reads(name):
    """True when `name` appears as a quoted string, or as `${NAME`/`$NAME` in the entrypoint, in the code the image runs."""
    global _CODE_TEXT
    if _CODE_TEXT is None:
        _CODE_TEXT = _code_text()
    return (f"'{name}'" in _CODE_TEXT or f'"{name}"' in _CODE_TEXT or f'${{{name}' in _CODE_TEXT
            or f'${name}' in _CODE_TEXT)


def init_app_env_names():
    """The names init.sh writes into app/env: the `NAME=` lines between the `app/env begin` and `app/env end` comments."""
    text = INIT_SH.read_text(encoding='utf-8')
    block = text.split('# app/env begin', 1)[1].split('# app/env end', 1)[0]
    return re.findall(r'^([A-Z][A-Z0-9_]*)=', block, re.M)


def _all_text():
    return {path: path.read_text(encoding='utf-8') for path in K1_FILES}


# --- the files exist and parse ------------------------------------------------------------------------------------------

def test_the_files_of_this_part_exist():
    for path in K1_FILES + (REALM,):
        assert path.is_file(), path


@pytest.mark.parametrize('path', K1_YAML, ids=lambda p: p.name)
def test_the_yaml_files_parse(path):
    assert isinstance(load(path), dict)


@pytest.mark.parametrize('path', (INIT_SH, DATABASES_SH, ADMIN_SCOPE_SH), ids=lambda p: p.name)
def test_the_shell_scripts_are_posix_sh_and_stop_on_error(path):
    text = path.read_text(encoding='utf-8')
    assert text.startswith('#!/bin/sh\n'), 'a POSIX sh script, not bash (the images run it with dash)'
    assert re.search(r'^set -eu$', text, re.M)
    assert 'bash' not in re.sub(r'#.*', '', text), 'bash-only syntax must not creep in; the script is sh'
    result = subprocess.run(['sh', '-n', str(path)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_the_compose_project_name_is_fixed_and_carries_no_brand():
    assert load(COMPOSE)['name'] == 'appsec-dashboard'


def test_the_new_files_carry_no_brand():
    for path, text in _all_text().items():
        assert 'sec' + 'ops' not in text.lower(), f'{path.name}: new names are `dashboard` and `INSTALL_*` (PROD-03)'


# --- images -------------------------------------------------------------------------------------------------------------

def _images():
    for path in K1_YAML:
        for name, service in (load(path).get('services') or {}).items():
            if 'image' in service:
                yield path.name, name, service['image']


def test_every_image_is_pinned_by_digest_or_is_an_install_image_variable_with_a_pinned_default():
    seen = list(_images())
    assert seen, 'no image found: the check would pass on nothing'
    box_env = dict(line.split('=', 1) for line in RUNNER_BOX_ENV.read_text(encoding='utf-8').splitlines()
                   if line and not line.startswith('#'))
    for file_name, service, image in seen:
        runner_file = RUNNER_FILE_IMAGE_VARIABLE.match(image)
        if runner_file:
            # A service of the box written in RUNNER-01's terms (K6): its variable is one of the installation's own.
            given = INSTALL_IMAGE_VARIABLE.match(box_env[runner_file.group(1)])
            assert given and given.group(1) in FIRST_PARTY_IMAGE_VARIABLES, f'{file_name} {service}: {image!r}'
            continue
        match = INSTALL_IMAGE_VARIABLE.match(image)
        if match:
            variable, default = match.groups()
            if variable in FIRST_PARTY_IMAGE_VARIABLES:
                assert default and ':' in default and not default.endswith(':latest'), \
                    f'{file_name} {service}: our image defaults to the version of the file, never latest'
            else:
                assert default and SHA256.search(default), f'{file_name} {service}: default {default!r} has no digest'
        else:
            assert SHA256.search(image), f'{file_name} {service}: {image!r} is neither a digest nor INSTALL_*_IMAGE'


def test_a_third_party_tag_is_not_floating():
    for file_name, service, image in _images():
        if INSTALL_IMAGE_VARIABLE.match(image) or RUNNER_FILE_IMAGE_VARIABLE.match(image):
            continue
        tag = image.split('@', 1)[0].rsplit(':', 1)[-1]
        assert ':' in image.split('@', 1)[0] and tag not in ('latest', ''), f'{service}: {image!r}'


# --- environment names the code reads -----------------------------------------------------------------------------------

def test_every_environment_name_given_to_the_application_is_one_the_code_reads():
    checked = 0
    for name, service in box_services().items():
        if name not in APP_SERVICES:
            continue
        for variable in environment_of(service):
            checked += 1
            assert names_the_code_reads(variable), f'{name}: {variable} is not read anywhere in the code'
    assert checked >= 3, 'the check looked at too few names to mean anything'


def test_every_name_init_writes_into_the_application_environment_is_one_the_code_reads():
    names = init_app_env_names()
    assert {'DATABASE_URL', 'FLASK_SECRET_KEY', 'VALKEY_URL'} <= set(names)
    for variable in names:
        assert names_the_code_reads(variable), f'init.sh writes {variable}, which no code reads'


def test_the_names_that_skip_the_code_check_have_a_reason_and_none_is_an_application_name():
    # The prefix list is the whole allow list: a name the application service takes must not hide behind it.
    for name, service in box_services().items():
        if name not in APP_SERVICES:
            continue
        for variable in environment_of(service):
            assert not variable.startswith(tuple(FOREIGN_PREFIXES)), \
                f'{name}: {variable} looks like another program\'s name; the application takes only names its code reads'


def test_the_application_services_get_their_secrets_from_the_file_init_wrote():
    for name in ('web', 'scheduler'):
        entrypoint = ' '.join(services()[name]['entrypoint'])
        assert '/run/dashboard-secrets/env' in entrypoint and '/app/entrypoint.sh' in entrypoint
    web = environment_of(services()['web'])
    assert web.get('DISABLE_SCHEDULER') == '1', 'the scheduler is its own service; web must not start one'


# --- what must not be there ---------------------------------------------------------------------------------------------

def test_no_flask_debug_anywhere():
    for path, text in _all_text().items():
        assert 'FLASK_DEBUG' not in text, path.name


def test_no_docker_socket_and_no_privileged_container():
    for path in K1_YAML + ((RUNNER_COMPOSE,) if RUNNER_COMPOSE.is_file() else ()):
        text = path.read_text(encoding='utf-8')
        assert 'docker.sock' not in text, path.name
        for name, service in (load(path).get('services') or {}).items():
            assert not service.get('privileged'), f'{path.name} {name}'
            assert service.get('pid') != 'host' and service.get('network_mode') != 'host', f'{path.name} {name}'
            for volume in service.get('volumes') or []:
                source = volume.get('source') if isinstance(volume, dict) else str(volume).split(':', 1)[0]
                assert not str(source).startswith('/'), f'{path.name} {name}: a host path is mounted ({source})'


def test_every_published_port_is_on_127_0_0_1():
    published = 0
    for name, service in services().items():
        for port in service.get('ports') or []:
            published += 1
            if isinstance(port, dict):
                assert port.get('host_ip') == '127.0.0.1', f'{name}: {port}'
            else:
                assert str(port).startswith('127.0.0.1:'), f'{name}: {port}'
    assert published >= 1


def test_only_the_dashboard_and_keycloak_are_published():
    published = {name for name, service in services().items() if service.get('ports')}
    assert published == {'web', 'keycloak'}, 'PostgreSQL, Valkey and the scheduler health port are never published'


def test_no_secret_value_in_the_compose_files():
    for path in K1_YAML:
        data = load(path)
        for name, service in (data.get('services') or {}).items():
            for variable, value in environment_of(service).items():
                if SECRET_NAME.search(variable) and not variable.endswith('_FILE'):
                    assert value == '', f'{path.name} {name}: {variable} carries a value; secrets reach services by file'
        text = path.read_text(encoding='utf-8')
        assert not re.search(r'://[^/\s:@$]+:[^@\s$]+@', text), f'{path.name}: a URL with a password in it'
        assert 'secrets' not in data and not any('secrets' in service for service in (data.get('services') or {}).values()), \
            'Compose `secrets:` is not used: it cannot generate values (plan 3.2)'


def test_there_is_no_default_password_in_the_scripts():
    for path in (INIT_SH, DATABASES_SH):
        text = re.sub(r'#.*', '', path.read_text(encoding='utf-8'))
        assert not re.search(r"(?i)password\s*=\s*['\"]?[A-Za-z0-9]{4,}['\"]?\s*$", text, re.M), path.name
        assert not re.search(r"(?i)\bPASSWORD\s+'", text), f'{path.name}: a literal password in SQL'


# --- hardening of the long-lived services -------------------------------------------------------------------------------

def test_the_long_lived_services_restart_and_cannot_gain_privileges():
    for name, service in services().items():
        assert 'no-new-privileges:true' in (service.get('security_opt') or []), name
        if name in ('init', 'keycloak-upgrade'):  # they run once and end
            assert service.get('restart') == 'no'
        else:
            assert service.get('restart') == 'unless-stopped', name


def test_web_and_scheduler_are_read_only_with_no_capabilities_and_a_tmp():
    for name in ('web', 'scheduler'):
        service = services()[name]
        assert service.get('read_only') is True, name
        assert service.get('cap_drop') == ['ALL'] and not service.get('cap_add'), name
        assert any(str(t).startswith('/tmp') for t in service.get('tmpfs') or []), name


def test_init_has_no_network_and_only_the_capabilities_it_needs():
    init = services()['init']
    assert init.get('network_mode') == 'none'
    assert init.get('cap_drop') == ['ALL']
    assert set(init.get('cap_add') or []) <= {'CHOWN', 'DAC_OVERRIDE', 'FOWNER'}
    assert init.get('read_only') is True


def test_postgres_has_the_connection_limit_the_plan_computed():
    command = services()['postgres']['command']
    assert 'max_connections=200' in command


def test_only_init_mounts_the_whole_secrets_volume_and_every_other_service_a_directory_of_it_read_only():
    expected = {'web': 'app', 'scheduler': 'app', 'postgres': 'postgres', 'valkey': 'valkey', 'keycloak': 'keycloak',
                'keycloak-upgrade': 'keycloak'}
    for name, service in services().items():
        mounts = [v for v in service.get('volumes') or [] if isinstance(v, dict) and v.get('source') == 'secrets']
        mounts += [v for v in service.get('volumes') or [] if isinstance(v, str) and v.split(':', 1)[0] == 'secrets']
        if name == 'init':
            assert len(mounts) == 1
            continue
        if name in expected:
            assert len(mounts) == 1, name
            mount = mounts[0]
            assert isinstance(mount, dict), f'{name}: write the mount in long form'
            assert mount.get('read_only') is True, name
            assert (mount.get('volume') or {}).get('subpath') == expected[name], name
        else:
            assert not mounts, f'{name} mounts the secrets volume'


def test_every_depends_on_names_a_service_that_exists_and_a_valid_condition():
    all_services = services()
    for name, service in all_services.items():
        depends = service.get('depends_on') or {}
        assert isinstance(depends, dict), f'{name}: use the long form with a condition'
        for target, spec in depends.items():
            assert target in all_services, f'{name} depends on {target}, which is not a service'
            assert spec['condition'] in ('service_healthy', 'service_completed_successfully', 'service_started')
            if spec['condition'] == 'service_healthy':
                assert 'healthcheck' in all_services[target], f'{name} waits for {target}, which has no health check'


def test_the_start_order_is_init_then_databases_then_web_then_scheduler():
    s = services()
    assert s['web']['depends_on']['init']['condition'] == 'service_completed_successfully'
    assert s['web']['depends_on']['postgres']['condition'] == 'service_healthy'
    assert s['web']['depends_on']['valkey']['condition'] == 'service_healthy'
    assert s['scheduler']['depends_on']['web']['condition'] == 'service_healthy'
    assert 'depends_on' not in s['init']


def test_every_service_that_is_on_a_network_is_on_a_defined_one():
    # `backend` and `runner` are defined by runner.compose.yml (compose.yml `include`); a name defined in both is refused.
    assert not set(load(COMPOSE).get('networks') or {}) & set(load(RUNNER_COMPOSE).get('networks') or {})
    for name, service in box_services().items():
        for network in service.get('networks') or []:
            assert network in box_networks(), f'{name}: network {network}'


# --- postgres set-up ----------------------------------------------------------------------------------------------------

def test_the_database_roles_are_not_superusers_and_the_script_makes_two_of_each():
    text = DATABASES_SH.read_text(encoding='utf-8')
    roles = re.findall(r'^CREATE ROLE (\w+) (.*);$', text, re.M)
    assert [r[0] for r in roles] == ['dashboard', 'keycloak']
    for _, attributes in roles:
        for flag in ('NOSUPERUSER', 'NOCREATEDB', 'NOCREATEROLE', 'NOREPLICATION', 'NOBYPASSRLS'):
            assert flag in attributes
    assert not re.search(r'(?<!NO)SUPERUSER', text)
    assert re.findall(r'^CREATE DATABASE (\w+) OWNER (\w+);$', text, re.M) == [('dashboard', 'dashboard'), ('keycloak', 'keycloak')]


def test_the_application_connects_with_the_dashboard_role_not_the_superuser():
    block = INIT_SH.read_text(encoding='utf-8').split('# app/env begin', 1)[1].split('# app/env end', 1)[0]
    match = re.search(r"^DATABASE_URL='postgresql://([a-z]+):", block, re.M)
    assert match and match.group(1) == 'dashboard'


def test_the_postgres_script_reaches_the_image_through_the_pg_init_volume():
    s = services()
    assert any(str(v).startswith('pg-init:/docker-entrypoint-initdb.d') for v in s['postgres']['volumes'])
    assert any(str(v).startswith('pg-init:') for v in s['init']['volumes'])
    assert 'pg-init' in load(COMPOSE)['volumes']
    assert '10-databases.sh' in INIT_SH.read_text(encoding='utf-8')


# --- env.example --------------------------------------------------------------------------------------------------------

def _example_names():
    names = set()
    for line in ENV_EXAMPLE.read_text(encoding='utf-8').splitlines():
        match = re.match(r'^#?\s*(INSTALL_[A-Z0-9_]+)=', line)
        if match:
            names.add(match.group(1))
    return names


def test_every_name_in_env_example_is_used_in_the_compose_file_and_every_install_variable_is_in_the_example():
    compose_text = '\n'.join(path.read_text(encoding='utf-8') for path in (COMPOSE, RUNNER_BOX, RUNNER_BOX_ENV))
    used = set(re.findall(r'\$\{(INSTALL_[A-Z0-9_]+)', compose_text))
    names = _example_names()
    assert names, 'env.example lists no variable'
    assert names <= used, f'in env.example but not in compose.yml: {sorted(names - used)}'
    assert used <= names, f'in compose.yml but not in env.example: {sorted(used - names)}'


def test_env_example_holds_no_secret():
    for line in ENV_EXAMPLE.read_text(encoding='utf-8').splitlines():
        if re.match(r'^#?\s*[A-Z][A-Z0-9_]+=', line):
            name = line.lstrip('# ').split('=', 1)[0]
            assert not SECRET_NAME.search(name), name


# --- the image and the repository ---------------------------------------------------------------------------------------

def test_the_dockerignore_lets_the_compose_support_files_into_the_image():
    assert '!deploy/compose/' in (ROOT / '.dockerignore').read_text(encoding='utf-8').splitlines()


def test_gitattributes_keeps_the_compose_files_on_lf():
    assert 'deploy/compose/** text eol=lf' in (ROOT / '.gitattributes').read_text(encoding='utf-8').splitlines()


def test_the_files_have_no_carriage_return():
    for path in K1_FILES + (REALM,):
        assert b'\r' not in path.read_bytes(), path.name


def test_the_build_overlay_builds_the_image_once_and_the_other_services_run_it_by_name():
    """Exactly one service builds. Three services that build the same tag at the same time fail on a cold cache with
    `image "...": already exists` (amd64 acceptance run, 2026-12-20); Compose does not pull an image that another
    service of the project builds, so the others need no build section."""
    build = services(BUILD)
    base = services()
    assert {name for name, service in build.items() if 'build' in service} == {'web', 'keycloak', 'runner'}
    assert build['web']['build']['dockerfile'] == '.docker/Dockerfile'
    assert (DEPLOY / build['web']['build']['context']).resolve() == ROOT
    assert build['keycloak']['build']['dockerfile'] == '.docker/keycloak.Dockerfile'
    assert (DEPLOY / build['keycloak']['build']['context']).resolve() == ROOT
    image = base['web']['image']
    assert {name for name, service in base.items() if service.get('image') == image} == {'init', 'web', 'scheduler'}
    # The runner image is the other tag, and `runner` is its one builder: `scanner-data-updater` and `runner-tools`
    # (profiles feed and dast) run it by name.
    # RUNNER-ARM64-01: the runner image builds for the machine's own platform (linux/amd64 or linux/arm64), so the
    # build section names no platform; its Dockerfile stops on any other architecture.
    assert 'platforms' not in build['runner']['build'], 'the runner image is built for the machine\'s own platform'
    assert (DEPLOY / build['runner']['build']['context']).resolve() == ROOT / 'scan-runner'


def test_the_build_overlay_never_asks_a_registry_for_an_image_it_builds():
    """OSS-01 R-01 (G13): a first start printed `failed to resolve reference "localhost/..."` once for each service that
    runs a built image by name, before the build. Every such service says `pull_policy: never` in the build overlay
    and nothing else; those that build say nothing about pulling, and no other image is touched."""
    build = services(BUILD)
    first_party = {name for name, service in box_services().items()
                   if re.search(r'\$\{(INSTALL_)?(DASHBOARD|RUNNER|KEYCLOAK)_IMAGE\b', str(service.get('image', '')))}
    builders = {name for name, service in build.items() if 'build' in service}
    assert builders <= first_party
    assert set(build) == first_party, 'a service that runs a built image is missing here, or a foreign one is named'
    for name in sorted(first_party - builders):
        assert build[name] == {'pull_policy': 'never'}, name
    for name in sorted(builders):
        assert 'pull_policy' not in build[name], name


def test_the_build_overlay_tells_the_runner_image_its_release():
    """OSS-01 R-01 (G14): the runner reports `SCAN_RUNNER_VERSION`, which its Dockerfile takes from the build argument
    `IMAGE_RELEASE` ("unknown" without it, and the Runners page showed that). The overlay passes the product version,
    as a text: a release cut that changes pyproject.toml must change it here."""
    import tomllib
    version = tomllib.loads((ROOT / 'pyproject.toml').read_text(encoding='utf-8'))['project']['version']
    for name in ('runner', 'keycloak'):
        args = services(BUILD)[name]['build']['args']
        assert args == {'IMAGE_RELEASE': version}, f'build.compose.yml passes {args} to {name} but pyproject.toml says {version}'
    runner_dockerfile = (ROOT / 'scan-runner' / 'Dockerfile').read_text(encoding='utf-8')
    assert re.search(r'^ARG IMAGE_RELEASE=unknown$', runner_dockerfile, re.M)
    assert 'ENV SCAN_RUNNER_VERSION=${IMAGE_RELEASE}' in runner_dockerfile
    assert 'internal registry' not in BUILD.read_text(encoding='utf-8')


# --- K2: Keycloak ---------------------------------------------------------------------------------------------------------

PLACEHOLDER = re.compile(r'\$\{([A-Z][A-Z0-9_]*)\}')
#: The realm's placeholders that carry a secret value: they reach Keycloak only through the file init writes.
REALM_SECRETS = ('DASHBOARD_CLIENT_SECRET', 'FIRST_ADMIN_PASSWORD')


def realm():
    return json.loads(REALM.read_text(encoding='utf-8'))


def realm_client():
    clients = [c for c in realm()['clients'] if c['clientId'] == 'dashboard']
    assert len(clients) == 1
    return clients[0]


def realm_user(username):
    users = [u for u in realm()['users'] if u['username'] == username]
    assert len(users) == 1, username
    return users[0]


def init_keycloak_env_names():
    """The names init.sh writes into keycloak/env (between the `keycloak/env begin` and `end` comments)."""
    text = INIT_SH.read_text(encoding='utf-8')
    block = text.split('# keycloak/env begin', 1)[1].split('# keycloak/env end', 1)[0]
    return re.findall(r'^([A-Z][A-Z0-9_]*)=', block, re.M)


def test_the_realm_is_the_one_the_application_is_configured_for():
    web = environment_of(services()['web'])
    assert realm()['realm'] == web['KEYCLOAK_REALM'] == 'dashboard'
    assert realm_client()['clientId'] == web['KEYCLOAK_CLIENT_ID']
    assert realm()['enabled'] is True


def test_self_registration_and_password_reset_are_off_and_brute_force_protection_is_on():
    data = realm()
    assert data['registrationAllowed'] is False
    assert data['resetPasswordAllowed'] is False, 'there is no mail server in this installation'
    assert data['bruteForceProtected'] is True
    assert data['sslRequired'] == 'external'


def test_no_wildcard_in_a_redirect_or_web_origin_address_and_every_one_is_under_the_dashboard_address():
    client = realm_client()
    addresses = list(client['redirectUris']) + list(client['webOrigins'])
    addresses += client['attributes']['post.logout.redirect.uris'].split('##')
    addresses += [client['rootUrl'], client['baseUrl']]
    assert addresses
    for address in addresses:
        assert '*' not in address, address
        assert address.startswith('${INSTALL_DASHBOARD_URL}'), address
    assert client['redirectUris'] == ['${INSTALL_DASHBOARD_URL}/auth/callback']
    assert client['attributes']['post.logout.redirect.uris'] == '${INSTALL_DASHBOARD_URL}/auth/login'
    assert client['webOrigins'] == ['${INSTALL_DASHBOARD_URL}']


def test_every_secret_field_of_the_realm_is_a_placeholder():
    client = realm_client()
    assert client['secret'] == '${DASHBOARD_CLIENT_SECRET}'
    credentials = [c for u in realm()['users'] for c in u.get('credentials', [])]
    assert credentials
    for credential in credentials:
        assert PLACEHOLDER.fullmatch(credential['value']), 'a credential in the realm file is a placeholder, never a value'
    # Any other field that names a secret: nothing but a placeholder.
    def walk(node, key=''):
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, k)
        elif isinstance(node, list):
            for v in node:
                walk(v, key)
        elif isinstance(node, str) and re.search(r'(?i)secret|password', key):
            assert PLACEHOLDER.fullmatch(node), f'{key}: {node!r}'
    walk(realm())


def test_every_placeholder_of_the_realm_is_in_keycloaks_environment_and_the_secret_ones_come_from_the_file():
    used = set(PLACEHOLDER.findall(REALM.read_text(encoding='utf-8')))
    assert set(REALM_SECRETS) <= used
    from_file = set(init_keycloak_env_names())
    from_compose = set(environment_of(services()['keycloak']))
    assert used <= from_file | from_compose, f'not given to Keycloak: {sorted(used - from_file - from_compose)}'
    for name in REALM_SECRETS:
        assert name in from_file and name not in from_compose, name
    # An unfilled placeholder would be imported as its own text, a known value: the entrypoint refuses an empty one.
    entrypoint = ' '.join(services()['keycloak']['entrypoint'])
    for name in REALM_SECRETS + ('KC_DB_PASSWORD', 'KC_BOOTSTRAP_ADMIN_PASSWORD'):
        assert f'{name}:?' in entrypoint, name


def test_keycloak_reads_only_its_own_names_and_the_realms_placeholders_from_the_file():
    used = set(PLACEHOLDER.findall(REALM.read_text(encoding='utf-8')))
    for name in init_keycloak_env_names():
        assert name.startswith('KC_') or name in used, name


def test_the_client_secret_is_one_value_for_keycloak_and_the_application():
    text = INIT_SH.read_text(encoding='utf-8')
    app_block = text.split('# app/env begin', 1)[1].split('# app/env end', 1)[0]
    kc_block = text.split('# keycloak/env begin', 1)[1].split('# keycloak/env end', 1)[0]
    app_value = re.search(r"^KEYCLOAK_CLIENT_SECRET='(\$\w+)'$", app_block, re.M)
    kc_value = re.search(r"^DASHBOARD_CLIENT_SECRET='(\$\w+)'$", kc_block, re.M)
    assert app_value and kc_value and app_value.group(1) == kc_value.group(1)
    assert re.search(r'^\s*' + re.escape(app_value.group(1)[1:]) + r'=\$\(val keycloak-client-secret\)$', text, re.M)


def test_the_first_administrator_has_a_temporary_password_and_no_other_required_action():
    admin = realm_user('admin')
    assert admin['enabled'] is True and admin['emailVerified'] is True
    assert admin['email'] == '${INSTALL_ADMIN_EMAIL}'
    assert admin['groups'] == ['/admin']
    assert admin['requiredActions'] == ['UPDATE_PASSWORD']
    assert [c['temporary'] for c in admin['credentials']] == [True]
    # Without a first and last name Keycloak's user profile asks for them at the first sign-in (another required step).
    assert admin['firstName'] and admin['lastName']
    # The account console needs the realm's default roles (view-profile, manage-account); an imported user has none.
    assert admin['realmRoles'] == ['default-roles-dashboard']


def test_init_show_keeps_the_line_the_acceptance_run_reads():
    text = INIT_SH.read_text(encoding='utf-8')
    assert 'echo "First administrator (user name: admin), temporary password: $(val first-admin-password)"' in text


def test_the_service_account_may_manage_users():
    client = realm_client()
    assert client['serviceAccountsEnabled'] is True and client['publicClient'] is False
    assert client['standardFlowEnabled'] is True
    assert client['directAccessGrantsEnabled'] is False and client['implicitFlowEnabled'] is False
    account = realm_user('service-account-dashboard')
    assert account['serviceAccountClientId'] == 'dashboard'
    assert account['clientRoles'] == {'realm-management': ['manage-users']}


def test_the_groups_are_the_role_groups_and_the_token_carries_them():
    from utils.role_mapping import ROLE_GROUPS, role_from_groups
    groups = {g['name'] for g in realm()['groups']}
    assert groups == {'admin', 'sec-admin', 'product-owner', 'manager'}
    roles = {role_from_groups([f'/{name}'], 'manager') for name in groups}
    assert roles == {role for role, _ in ROLE_GROUPS}
    mappers = [m for m in realm_client()['protocolMappers'] if m['protocolMapper'] == 'oidc-group-membership-mapper']
    assert len(mappers) == 1
    config = mappers[0]['config']
    assert config['claim.name'] == 'groups'
    assert config['id.token.claim'] == config['userinfo.token.claim'] == 'true'


def test_the_login_theme_is_the_one_the_image_carries_and_the_only_brand_in_the_realm():
    assert realm()['loginTheme'] == 'secops'
    themes = json.loads((ROOT / 'keycloak-theme' / 'META-INF' / 'keycloak-themes.json').read_text(encoding='utf-8'))
    assert any(t['name'] == 'secops' and 'login' in t['types'] for t in themes['themes'])
    assert set(realm()['supportedLocales']) == {'en', 'tr'}
    text = REALM.read_text(encoding='utf-8').replace('"loginTheme": "secops"', '')
    assert 'sec' + 'ops' not in text.lower(), 'the theme id is the one unavoidable brand; nothing else in the realm'


def test_keycloak_has_one_address_for_the_browser_and_the_application():
    """Plan 4.1: the address the application calls is the one the browser is sent to, and the issuer is that address."""
    kc = services()['keycloak']
    kc_env = environment_of(kc)
    web = environment_of(services()['web'])
    assert kc_env['KC_HOSTNAME'] == web['KEYCLOAK_URL'] == environment_of(services()['scheduler'])['KEYCLOAK_URL']
    assert 'keycloak.localhost' in web['KEYCLOAK_URL']
    assert kc['networks']['backend']['aliases'] == ['keycloak.localhost']
    # Keycloak listens inside on the port it is published on, so the port matches on both sides too.
    assert kc_env['KC_HTTP_PORT'] == '${INSTALL_KEYCLOAK_PORT:-8081}'
    assert kc['ports'] == ['127.0.0.1:${INSTALL_KEYCLOAK_PORT:-8081}:${INSTALL_KEYCLOAK_PORT:-8081}']
    assert web['KEYCLOAK_URL'] == '${INSTALL_KEYCLOAK_URL:-http://keycloak.localhost:${INSTALL_KEYCLOAK_PORT:-8081}}'
    # The dashboard address of the realm is the one the application builds its callback from.
    assert kc_env['INSTALL_DASHBOARD_URL'] == web['DASHBOARD_URL']


def test_the_keycloak_service_imports_the_realm_and_is_waited_for():
    s = services()
    kc = s['keycloak']
    assert kc['command'] == ['start', '--optimized', '--import-realm'], 'the image is already built, with the theme'
    env = environment_of(kc)
    assert env['KC_DB'] == 'postgres' and env['KC_DB_USERNAME'] == 'keycloak' and env['KC_DB_URL_DATABASE'] == 'keycloak'
    assert env['KC_DB_POOL_MAX_SIZE'] == '15', 'plan 2.7: the connection budget counts 15 for Keycloak'
    assert env['KC_HEALTH_ENABLED'] == 'true' and env['KC_HTTP_ENABLED'] == 'true'
    assert '/run/dashboard-secrets/env' in ' '.join(kc['entrypoint']) and 'kc.sh' in ' '.join(kc['entrypoint'])
    volumes = [str(v) for v in kc['volumes'] if isinstance(v, str)]
    assert 'keycloak-import:/opt/keycloak/data/import:ro' in volumes
    assert not [v for v in volumes if '/opt/keycloak/providers' in v], 'a mount there would hide the theme of the image'
    assert 'keycloak-import:/run/keycloak-import' in s['init']['volumes']
    assert 'keycloak-import' in load(COMPOSE)['volumes']
    assert kc['depends_on']['init']['condition'] == 'service_completed_successfully'
    assert kc['depends_on']['postgres']['condition'] == 'service_healthy'
    assert s['web']['depends_on']['keycloak']['condition'] == 'service_healthy'
    assert kc.get('cap_drop') == ['ALL']
    init = INIT_SH.read_text(encoding='utf-8')
    assert '$KC_IMPORT/dashboard-realm.json' in init


def test_the_keycloak_image_is_pinned_carries_the_theme_and_is_built_with_the_options_compose_gives():
    text = KEYCLOAK_DOCKERFILE.read_text(encoding='utf-8')
    bases = re.findall(r'^FROM (?:--platform=\S+ )?(\S+)', text, re.M)
    assert bases[-1] == 'keycloak' and len(bases) == 3
    for base in bases[:-1]:
        assert re.search(r':[0-9][\w.-]*@sha256:[0-9a-f]{64}$', base), base
    assert tuple(int(n) for n in re.search(r'keycloak:(\d+)\.(\d+)\.(\d+)@', bases[0]).groups()) >= (26, 8, 2)
    final = text.rsplit('\nFROM ', 1)[1]
    theme, build = final.index('secops-keycloak-theme.jar /opt/keycloak/providers/'), final.index('RUN /opt/keycloak/bin/kc.sh build')
    assert theme < final.index('ENV KC_DB=') < build, 'the server is built after the theme and the options are in place'
    # `--optimized` ignores another value of a build option, so the image and the Compose file must say the same.
    env = environment_of(services()['keycloak'])
    built = dict(re.findall(r'\b(KC_[A-Z_]+)=(\S+)', final))
    assert built == {'KC_DB': env['KC_DB'], 'KC_HEALTH_ENABLED': env['KC_HEALTH_ENABLED']}
    assert re.search(r'touch -d @\d+ /theme/secops-keycloak-theme\.jar', text), 'a whole second, see the comment there'
    assert not re.search(r'(PASSWORD|SECRET|KC_HOSTNAME|realm\.json|dnf|apt-get)', text)


def test_the_context_of_the_keycloak_image_holds_only_what_its_dockerfile_reads():
    lines = [line for line in (ROOT / '.docker' / 'keycloak.Dockerfile.dockerignore').read_text(encoding='utf-8').splitlines()
             if line and not line.startswith('#')]
    assert lines[0] == '*'
    allowed = [line[1:] for line in lines if line.startswith('!')]
    assert 'keycloak-theme/' in allowed and 'deploy/compose/keycloak/admin-scope.sh' in allowed
    missing = [name for name in allowed if not (ROOT / name).exists()]
    assert set(missing) <= {'LICENSE', 'NOTICE'}, 'only the published tree has the two at its root'


# --- the client scope Keycloak's admin interface asks for (26.8.2 and later) ----------------------------------------------

def test_the_realm_gives_the_client_the_admin_scope_and_the_usual_ones():
    """A client that names its scopes gets only those, so the ones Keycloak gives by itself are listed too."""
    assert realm_client()['defaultClientScopes'] == [
        'web-origins', 'acr', 'profile', 'roles', 'basic', 'email', 'kc-admin-api']


def test_an_older_installation_gets_the_scope_before_the_scheduler_starts():
    s = services()
    upgrade = s['keycloak-upgrade']
    assert upgrade['image'] == s['keycloak']['image'] and upgrade['restart'] == 'no'
    assert upgrade['depends_on'] == {'keycloak': {'condition': 'service_healthy'}}
    assert s['scheduler']['depends_on']['keycloak-upgrade'] == {'condition': 'service_completed_successfully'}
    assert upgrade['read_only'] is True and upgrade['cap_drop'] == ['ALL'] and 'ports' not in upgrade
    env = environment_of(upgrade)
    assert env['KEYCLOAK_SERVER'].endswith(environment_of(s['keycloak'])['KC_HTTP_PORT'])
    assert env['KC_BOOTSTRAP_ADMIN_USERNAME'] == environment_of(s['keycloak'])['KC_BOOTSTRAP_ADMIN_USERNAME']
    assert upgrade['entrypoint'][-1].endswith('exec /opt/keycloak/bin/dashboard-admin-scope.sh')
    assert 'admin-scope.sh /opt/keycloak/bin/dashboard-admin-scope.sh' in KEYCLOAK_DOCKERFILE.read_text(encoding='utf-8')
    assert os.access(ADMIN_SCOPE_SH, os.X_OK), 'the image keeps the mode of the file'


FAKE_KCADM = """#!/bin/sh
echo "$*" >> "$LOG"
case "$*" in
  *"config credentials"*"--realm master"*) [ "$KC_CLI_PASSWORD" = "$ADMIN" ] ;;
  *"config credentials"*"--client dashboard"*) [ "$KC_CLI_CLIENT_SECRET" = client-value ] ;;
  "get users/count"*) [ -e "$STATE" ] ;;
  "get clients "*) echo client-id ;;
  "get client-scopes "*) printf 'x,profile\\nscope-id,kc-admin-api\\n' ;;
  "update clients/client-id/default-client-scopes/scope-id -r dashboard"*) : > "$STATE" ;;
  *) exit 9 ;;
esac
"""


def run_admin_scope(tmp_path, has_scope, admin='admin-value'):
    """admin-scope.sh against a stand-in for kcadm.sh. Returns (result, the calls it made, whether the scope is there)."""
    kcadm = tmp_path / 'kcadm.sh'
    kcadm.write_text(FAKE_KCADM, encoding='utf-8')
    os.chmod(kcadm, 0o755)
    text = ADMIN_SCOPE_SH.read_text(encoding='utf-8')
    assert text.count('/opt/keycloak/bin/kcadm.sh') == 1
    script, state, log = tmp_path / 'admin-scope.sh', tmp_path / 'scope', tmp_path / 'log'
    script.write_text(text.replace('/opt/keycloak/bin/kcadm.sh', str(kcadm)), encoding='utf-8')
    if has_scope:
        state.touch()
    env = dict(os.environ, LOG=str(log), STATE=str(state), ADMIN=admin, KEYCLOAK_SERVER='http://keycloak:8081',
               DASHBOARD_CLIENT_SECRET='client-value', KC_BOOTSTRAP_ADMIN_USERNAME='temp-admin',
               KC_BOOTSTRAP_ADMIN_PASSWORD='admin-value')
    result = subprocess.run(['sh', str(script)], capture_output=True, text=True, env=env, timeout=60, stdin=subprocess.DEVNULL)
    return result, log.read_text(encoding='utf-8'), state.exists()


def test_the_scope_script_leaves_an_installation_that_has_the_scope_alone(tmp_path):
    result, calls, _ = run_admin_scope(tmp_path, has_scope=True)
    assert result.returncode == 0 and 'nothing to do' in result.stdout
    assert 'master' not in calls and 'update' not in calls, 'the administrator is not used when nothing is missing'


def test_the_scope_script_adds_the_scope_and_puts_no_secret_on_a_command_line(tmp_path):
    result, calls, there = run_admin_scope(tmp_path, has_scope=False)
    assert result.returncode == 0 and there, result.stderr
    assert 'now has the client scope kc-admin-api' in result.stdout
    assert 'client-value' not in calls and 'admin-value' not in calls


def test_the_scope_script_says_what_to_do_when_it_cannot_sign_in_as_the_administrator(tmp_path):
    result, calls, there = run_admin_scope(tmp_path, has_scope=False, admin='changed by a person')
    assert result.returncode == 0 and not there and 'update' not in calls, 'the start of the installation goes on'
    assert 'Add client scope' in result.stderr and 'kc-admin-api' in result.stderr


def test_the_image_carries_the_theme_jar_and_not_the_theme_sources():
    text = DOCKERFILE.read_text(encoding='utf-8')
    final = text.split('# Final Stage', 1)[1]
    tree = text.split('as tree', 1)[1].split('# Final Stage', 1)[0]
    theme = text.split('as keycloak-theme', 1)[1].split('as tree', 1)[0]
    assert 'scripts/build_keycloak_theme.sh' in theme
    assert 'RUN rm -rf keycloak-theme scripts/build_keycloak_theme.sh' in tree
    assert 'COPY . .' not in final, 'the final stage takes the tree from the tree stage, never the build context'
    assert 'COPY --from=tree /tree/ ./' in final
    assert 'COPY --from=keycloak-theme /theme/out/secops-keycloak-theme.jar ./deploy/compose/keycloak/login-theme.jar' in final
    ignore = (ROOT / '.dockerignore').read_text(encoding='utf-8').splitlines()
    assert '!keycloak-theme/' in ignore and '!scripts/build_keycloak_theme.sh' in ignore


# --- part K4: `init import-secrets` and the page that documents the installation -----------------------------------------

GUIDE_PAGES = tuple(ROOT / 'userdocs' / 'content' / lang / 'install' / 'try-with-docker-compose.md' for lang in ('en', 'tr'))
MAINTAIN_PAGES = tuple(page.with_name('maintain-docker-compose.md') for page in GUIDE_PAGES)


def import_secrets_body():
    """The text of the `import_secrets()` function of init.sh (up to the next top-level function or the `case`)."""
    text = INIT_SH.read_text(encoding='utf-8')
    body = text.split('\nimport_secrets() {', 1)[1]
    return body.split('\ncase "${1:-run}" in', 1)[0]


def test_init_has_an_import_secrets_command_in_the_case_and_in_its_usage_text():
    text = INIT_SH.read_text(encoding='utf-8')
    assert re.search(r'^  import-secrets\) import_secrets ;;$', text, re.M)
    assert 'usage: init.sh [run | show | export-secrets | import-secrets]' in text
    header = text.split('set -eu', 1)[0]
    assert '#   init.sh import-secrets' in header, 'the command is described in the header comment of the script'


def test_import_secrets_never_overwrites_and_refuses_before_it_reads_anything():
    body = import_secrets_body()
    refuse = body.index('already has raw secret values')
    assert refuse < body.index('head -c'), 'the refusal for an installation that has raw values comes before the input is read'
    assert 'refused:' in body
    # The only place a file reaches the volume is the staging directory that is then renamed in one step.
    assert '$S/raw.new' in body and 'mv "$S/raw.new" "$S/raw"' in body
    assert 'put "$S/raw.new/$name"' in body and 'put "$S/raw/' not in body, 'nothing is written straight into raw/'


def test_import_secrets_accepts_only_the_names_export_secrets_writes():
    body = import_secrets_body()
    assert 'for name in $RAW_NAMES' in body, 'the allowed names are the ones init generates, from one list'
    assert re.search(r"grep -q -v -e '\^-\$' -e '\^d\$'", body), 'only regular files and the directory: no link, device or fifo'
    assert 'find "$tmp/x" -mindepth 1 ! -path' in body, 'after unpacking: nothing outside raw/'
    assert '! -type f' in body, 'after unpacking: only regular files'
    assert '--no-same-owner' in body
    assert 'uniq -d' in body, 'a name twice in the tar is refused'


def test_import_secrets_checks_the_value_format_and_unpacks_only_in_a_temporary_directory():
    body = import_secrets_body()
    assert '*[!0-9a-f]*' in body and '-eq 64' in body, 'every value is 64 lower-case hexadecimal characters, as init makes them'
    assert 'mktemp -d /tmp/' in body and "trap 'rm -rf \"$tmp\"' EXIT" in body
    assert '1048576' in body, 'the input is bounded (the /tmp of the init service is 16 MiB)'
    assert '[ -t 0 ]' in body, 'a terminal on standard input is refused with the usage line instead of waiting'


def test_the_init_service_can_run_import_secrets_with_what_it_has():
    init = services()['init']
    assert init.get('network_mode') == 'none'
    assert any(str(v).startswith('secrets:') for v in init['volumes']), 'init writes the secrets volume'
    assert '/tmp:size=16m' in ' '.join(init['tmpfs']), 'the temporary directory is a small memory-backed one'
    assert set(init.get('cap_add') or []) == {'CHOWN', 'DAC_OVERRIDE', 'FOWNER'}, 'no capability is added for the import'


@pytest.mark.parametrize('page', MAINTAIN_PAGES, ids=lambda p: p.parent.parent.name)
def test_the_guide_page_gives_the_restore_recipe_in_order(page):
    text = page.read_text(encoding='utf-8')
    commands = [
        'docker compose exec -T postgres pg_dumpall -U postgres | gzip > dashboard-backup.sql.gz',
        'docker compose run --rm -T init export-secrets > dashboard-secrets.tar',
        'docker compose run --rm -T init import-secrets < dashboard-secrets.tar',
        'docker compose up -d --wait postgres',
        "DROP DATABASE dashboard' -c 'DROP DATABASE keycloak' -c 'DROP ROLE dashboard' -c 'DROP ROLE keycloak'",
        'gunzip -c dashboard-backup.sql.gz | docker compose exec -T postgres psql -U postgres -d postgres -X -q > /dev/null',
        'docker compose --profile "*" down -v',
    ]
    positions = [text.index(command) for command in commands[:-1]]
    assert positions == sorted(positions), 'backup, then the secrets, then PostgreSQL alone, then the drops, then the load'
    assert text.rindex('docker compose up -d --wait\n') > positions[-1], 'everything starts after the dump is loaded'
    assert commands[-1] in text


@pytest.mark.parametrize('page', GUIDE_PAGES, ids=lambda p: p.parent.parent.name)
def test_the_guide_page_keeps_the_rules_of_the_trial_page(page):
    text = page.read_text(encoding='utf-8')
    front = text.split('---', 2)[1]
    assert re.search(r'^type: how-to$', front, re.M)
    listed = (ROOT / 'userdocs' / 'tools' / 'operator_pages.txt').read_text(encoding='utf-8').splitlines()
    assert {'page install/try-with-docker-compose', 'page install/maintain-docker-compose'} <= set(listed), \
        'the page names localhost and docker commands: only a page listed there may be opened to the public site'
    first = text.index('\n## ')
    second = text.index('\n## ', first + 4)
    assert '!!! warning' in text[first:second], 'the warning is in the first section, before anything else'
    assert 'http://localhost:8080' in text and '127.0.0.1 keycloak.localhost' in text
    assert 'TODO' not in text and 'FIXME' not in text
    for forbidden in ('registry.',):  # the real company, host and registry names are checked in the _private sibling
        assert forbidden not in text.lower(), forbidden


def test_the_guide_page_is_in_both_navigations_and_both_languages_agree_on_the_commands():
    for lang in ('en', 'tr'):
        nav = (ROOT / 'userdocs' / f'mkdocs.{lang}.yml').read_text(encoding='utf-8')
        assert 'install/try-with-docker-compose.md' in nav
        assert 'install/maintain-docker-compose.md' in nav
    found = []
    for page, maintain in zip(GUIDE_PAGES, MAINTAIN_PAGES):
        text = page.read_text(encoding='utf-8') + maintain.read_text(encoding='utf-8')
        lines = []
        for block in re.findall(r'```\n(.*?)```', text, re.S):
            lines += [line.strip() for line in block.splitlines()]
        found.append(sorted(line for line in lines if line.startswith(('docker ', 'cp ', 'gunzip ', 'chmod '))))
    assert found[0] and found[0] == found[1], 'the English and Turkish pages give the same commands'

# --- K5: the scan runner in the installation ------------------------------------------------------------------------------

#: What reaches the runner's builder: a build section per image tag, never two.
def _builders_by_tag():
    """image tag -> the services of the installation, with the build overlay, that have a build section for it."""
    builders = {}
    all_services = box_services()
    for name, service in services(BUILD).items():
        if 'build' in service:
            image = all_services[name]['image']
            builders.setdefault(image, []).append(name)
    return builders


def test_compose_includes_the_runner_files_and_does_not_define_what_they_define():
    include = load(COMPOSE)['include']
    assert len(include) == 1
    entry = include[0]
    assert entry['path'] == ['runner.compose.yml', 'runner.box.yml'], 'RUNNER-01 file first, the installation on top'
    assert entry['env_file'] == 'runner.box.env'
    runner = load(RUNNER_COMPOSE)
    assert set(runner['networks']) == {'backend', 'runner'}
    assert not set(load(COMPOSE).get('networks') or {}), 'Compose refuses a network defined in both files'
    assert not set(load(COMPOSE).get('volumes') or {}) & set(runner.get('volumes') or {})
    assert not set(services()) & set(runner_services())


def test_the_runner_files_are_the_ones_compose_names_and_runner_compose_is_not_edited_for_the_box():
    box = load(RUNNER_BOX)
    assert set(box) == {'services'}, 'the box file adjusts services only: networks and volumes are RUNNER-01\'s'
    assert set(box['services']) == {'runner-init', 'runner', 'runner-dast-init', 'runner-dast-token-dir'}
    # Of the runner the box changes one environment name and nothing else (RUNNER-01's service is as it is).
    assert set(box['services']['runner']) == {'environment'}
    assert set(box['services']['runner']['environment']) == {'SCAN_RUNNER_DATA_SCANNERS'}


def test_the_runner_image_variables_are_the_installation_s_with_a_pinned_default():
    text = RUNNER_BOX_ENV.read_text(encoding='utf-8')
    lines = [line for line in text.splitlines() if line and not line.startswith('#')]
    values = dict(line.split('=', 1) for line in lines)
    assert set(values) == {'RUNNER_IMAGE', 'DASHBOARD_IMAGE'}
    runner = INSTALL_IMAGE_VARIABLE.match(values['RUNNER_IMAGE'])
    dashboard = INSTALL_IMAGE_VARIABLE.match(values['DASHBOARD_IMAGE'])
    assert runner and runner.group(1) == 'INSTALL_RUNNER_IMAGE'
    assert dashboard and dashboard.group(1) == 'INSTALL_DASHBOARD_IMAGE'
    for default in (runner.group(2), dashboard.group(2)):
        assert default and ':' in default and not default.endswith(':latest') and default.startswith('localhost/')
    # The dashboard default is the one compose.yml gives, and both tags are the one version.
    compose_default = INSTALL_IMAGE_VARIABLE.match(services()['web']['image']).group(2)
    assert dashboard.group(2) == compose_default
    assert runner.group(2).rsplit(':', 1)[1] == compose_default.rsplit(':', 1)[1]
    for secret in ('PASSWORD', 'TOKEN', 'SECRET'):
        assert secret not in text


def test_the_runner_init_service_reads_the_secret_file_as_the_application_user_and_holds_nothing_secret_in_environment():
    init = runner_services()['runner-init']
    assert init['user'] == '10001:10001', 'the application user, who owns the application directory and runner-secrets'
    entrypoint = ' '.join(init['entrypoint'])
    assert '. /run/dashboard-secrets/env' in entrypoint and 'scan-runner create' in entrypoint
    assert '--token-file /run/runner-secrets/token' in entrypoint
    for variable in environment_of(init):
        assert not SECRET_NAME.search(variable), variable
    mounts = [v for v in init['volumes'] if isinstance(v, dict) and v.get('source') == 'secrets']
    assert len(mounts) == 1 and mounts[0]['read_only'] is True and mounts[0]['volume']['subpath'] == 'app'
    assert init['restart'] == 'no' and init.get('read_only') is True and init['cap_drop'] == ['ALL']
    assert 'no-new-privileges:true' in init['security_opt']
    # The application's own start reads Keycloak's metadata and the runner tables exist once web has migrated.
    for target, condition in (('init', 'service_completed_successfully'), ('postgres', 'service_healthy'),
                              ('valkey', 'service_healthy'), ('keycloak', 'service_healthy'), ('web', 'service_healthy')):
        assert init['depends_on'][target]['condition'] == condition, target


def test_runner_init_has_the_same_non_secret_settings_as_web_for_the_names_it_repeats():
    """A YAML anchor does not reach into another file, so runner.box.yml repeats these; they must not drift."""
    web = environment_of(services()['web'])
    init = environment_of(runner_services()['runner-init'])
    for name in ('APP_MODE', 'KEYCLOAK_REALM', 'KEYCLOAK_CLIENT_ID'):
        assert init[name] == web[name], name
    for name in ('DASHBOARD_URL', 'KEYCLOAK_URL'):
        assert init[name] == web[name], f'{name}: runner.box.yml writes the address the way compose.yml does'


def test_the_runner_is_on_the_runner_network_only_and_so_cannot_reach_the_databases_or_keycloak():
    """The rule of plan 2.6, as the files fix it: a service name resolves, and its port answers, only across a shared
    network. The runner is on `runner` alone; `runner` holds the runner services and `web`; the three services it must not
    reach are on `backend` alone."""
    all_services = box_services()

    def networks_of(name):
        networks = all_services[name].get('networks') or ['default']
        return set(networks.keys() if isinstance(networks, dict) else networks)

    assert networks_of('runner') == {'runner'}
    members = {name for name in all_services if 'runner' in networks_of(name)}
    always = {name for name in members if not all_services[name].get('profiles')}
    assert always == {'runner', 'web'}, f'on the runner network without a profile: {sorted(always)}'
    # With a profile the runner's own other services join (the DAST runner, the scanner data updater); never a database
    # or Keycloak.
    assert members - always == {'runner-dast', 'scanner-data-updater'}, f'on the runner network: {sorted(members)}'
    for name in ('postgres', 'valkey', 'keycloak'):
        assert networks_of(name) == {'backend'}, name
        assert not networks_of(name) & networks_of('runner'), name
    assert networks_of('runner-init') == {'backend'}, 'the one-shot job needs PostgreSQL and is not the runner'
    assert networks_of('scheduler') == {'backend'}
    # No other way across: no shared network namespace, no host network, no link, no port of the runner is published.
    runner = all_services['runner']
    for key in ('network_mode', 'links', 'external_links', 'ports', 'expose', 'extra_hosts'):
        assert not runner.get(key), key
    for name in all_services:
        assert not str(all_services[name].get('network_mode', '')).startswith('service:'), name


def test_only_the_runner_mounts_runner_secrets_and_it_mounts_it_read_only():
    mounts = {}
    for name, service in {**box_services(), 'init': services()['init']}.items():
        for volume in service.get('volumes') or []:
            source = volume.get('source') if isinstance(volume, dict) else str(volume).split(':', 1)[0]
            if source == 'runner-secrets':
                mounts[name] = volume
    assert set(mounts) == {'init', 'runner-init', 'runner'}
    assert 'ro' in str(mounts['runner']).split(':')[-1], 'the runner reads the token file and never writes it'
    assert mounts['init'] == 'runner-secrets:/run/runner-secrets'


def test_init_hands_the_runner_secrets_directory_to_the_application_user_only():
    text = INIT_SH.read_text(encoding='utf-8')
    assert 'RUNNER_SECRETS=/run/runner-secrets' in text
    assert re.search(r'^\s*dir "\$RUNNER_SECRETS" "\$UID_APP" 0700$', text, re.M)
    assert 'runner-secrets:/run/runner-secrets' in services()['init']['volumes']


def test_web_and_scheduler_hand_scans_to_the_runner_and_set_only_what_the_environment_can_set():
    """Only MANUAL_SCAN_DISPATCH_MODE can come from the environment: MANUAL_SCAN_ENABLED and MANUAL_SCAN_SCANNERS have rows
    that migration 108 seeds, and a database row beats the environment (SettingsService.get), so a value for them in a
    Compose file would be a line that does nothing. This test fails if one is added without the row going away. They are
    set by `runner-init` (next test)."""
    seeded = re.search(r"\('MANUAL_SCAN_ENABLED', 'false'", (ROOT / 'services' / 'migration_service.py').read_text(encoding='utf-8'))
    assert seeded, 'migration 108 no longer seeds MANUAL_SCAN_ENABLED: the environment may set it now, revisit compose.yml'
    code = (ROOT / 'services' / 'manual_scan_service.py').read_text(encoding='utf-8')
    assert re.search(r"^DISPATCH_MODE_RUNNER\s*=\s*'runner'$", code, re.M), 'the dispatch mode value is one the code accepts'
    for name in ('web', 'scheduler'):
        env = environment_of(services()[name])
        assert env.get('MANUAL_SCAN_DISPATCH_MODE') == 'runner', name
        assert names_the_code_reads('MANUAL_SCAN_DISPATCH_MODE')
        assert 'MANUAL_SCAN_ENABLED' not in env and 'MANUAL_SCAN_SCANNERS' not in env, name


def test_runner_init_switches_scanning_on_once_with_scanners_the_in_process_cache_runner_can_run():
    """`--enable-scans` is the box's, not RUNNER-01's: plain runner.compose.yml (a runner for another installation) does not
    pass it. The list is a subset of what an in-process runner announces in `cache` mode, with none that needs a download
    the box does not do or a pod the box has no way to start."""
    assert '--enable-scans' not in RUNNER_COMPOSE.read_text(encoding='utf-8')
    arguments = runner_services()['runner-init']['entrypoint']
    assert arguments.count('--enable-scans') == 1
    names = arguments[arguments.index('--enable-scans') + 1].split(',')
    assert names == ['Trivy', 'Semgrep', 'Gitleaks']
    executor = (ROOT / 'scan-runner' / 'runner_agent' / 'executors' / 'in_process.py').read_text(encoding='utf-8')
    for name in names:
        assert f"'{name}': (" in executor, f'{name} is not a scanner the in-process runner announces'
    unrunnable_in_cache = re.search(r"protocol\.SCANNER_DATA_CACHE: \{(.*?)\}", executor, re.S).group(1)
    assert not any(f"'{name}'" in unrunnable_in_cache for name in names)
    # Every name is one the application accepts after the option's own check, which reads the same table.
    code = (ROOT / 'services' / 'manual_scan_service.py').read_text(encoding='utf-8')
    for name in names:
        assert f"'{name}': (" in code.split('REPORT_KINDS_BY_SCANNER = {', 1)[1].split('}', 1)[0]


def test_the_runner_downloads_the_data_of_the_scanners_the_box_switches_on_and_the_two_are_one_value():
    """`--enable-scans` (runner-init) and `SCAN_RUNNER_DATA_SCANNERS` (runner) are the same list, written once: an alias of
    one YAML anchor. Plain runner.compose.yml passes the variable through with an empty default (every scanner's data)."""
    arguments = runner_services()['runner-init']['entrypoint']
    enabled = arguments[arguments.index('--enable-scans') + 1]
    kept = environment_of(runner_services()['runner'])['SCAN_RUNNER_DATA_SCANNERS']
    assert kept == enabled == 'Trivy,Semgrep,Gitleaks'
    text = RUNNER_BOX.read_text(encoding='utf-8')
    assert len(re.findall(r'Trivy,Semgrep,Gitleaks', text)) == 1, 'the list is written once; the second place is an alias'
    assert re.search(r'^\s*- &(\w+) Trivy,Semgrep,Gitleaks$', text, re.M)
    assert re.search(r'^\s*SCAN_RUNNER_DATA_SCANNERS: \*\w+$', text, re.M)
    assert environment_of(load(RUNNER_COMPOSE)['services']['runner'])['SCAN_RUNNER_DATA_SCANNERS'] == '${RUNNER_DATA_SCANNERS:-}'
    # The name is one the runner reads.
    assert "ENV_DATA_SCANNERS = 'SCAN_RUNNER_DATA_SCANNERS'" in (
        ROOT / 'scan-runner' / 'runner_agent' / 'config.py').read_text(encoding='utf-8')
    # runner-dast keeps no scanner data of its own: it does not get the option.
    assert 'SCAN_RUNNER_DATA_SCANNERS' not in environment_of(runner_services()['runner-dast'])


def test_the_runner_keeps_its_system_id_on_the_data_volume_and_runner_dast_keeps_the_default():
    services_ = runner_services()
    assert environment_of(services_['runner'])['SCAN_RUNNER_SYSTEM_ID_FILE'] == '/var/lib/scan-runner/data/.runner_system_id'
    data_dir = environment_of(services_['runner'])['SCAN_RUNNER_DATA_DIR']
    assert environment_of(services_['runner'])['SCAN_RUNNER_SYSTEM_ID_FILE'].startswith(data_dir + '/')
    assert any(str(v).startswith('runner-data:' + data_dir) for v in services_['runner']['volumes']), 'a writable volume'
    assert 'SCAN_RUNNER_SYSTEM_ID_FILE' not in environment_of(services_['runner-dast'])


def test_the_runner_service_is_the_one_runner_01_made_and_stays_unprivileged_and_without_the_application_s_files():
    runner = runner_services()['runner']
    assert runner['read_only'] is True and runner['cap_drop'] == ['ALL']
    assert set(runner['cap_add']) == {'SETUID', 'SETGID', 'KILL', 'CHOWN', 'DAC_OVERRIDE'}
    assert 'no-new-privileges:true' in runner['security_opt']
    assert runner['restart'] == 'unless-stopped'
    env = environment_of(runner)
    assert env['SCAN_RUNNER_URL'].startswith('${RUNNER_DASHBOARD_URL:-http://web:5000')
    assert env['SCAN_RUNNER_TOKEN_FILE'] == '/run/runner-secrets/token'
    assert not any(SECRET_NAME.search(name) and not name.endswith('_FILE') for name in env)
    for volume in runner['volumes']:
        source = volume.get('source') if isinstance(volume, dict) else volume.split(':', 1)[0]
        assert source in ('runner-secrets', 'runner-data'), f'the runner mounts {source}: it may not see the application\'s files'
    assert runner['depends_on']['runner-init']['condition'] == 'service_completed_successfully'


def test_the_runner_files_keep_the_rules_every_file_keeps():
    for path in (RUNNER_COMPOSE, RUNNER_BOX, RUNNER_BOX_ENV):
        text = path.read_text(encoding='utf-8')
        assert 'FLASK_DEBUG' not in text and 'docker.sock' not in text, path.name
        assert b'\r' not in path.read_bytes(), path.name
    for name, service in {**runner_services()}.items():
        assert not service.get('privileged'), name
        for port in service.get('ports') or []:
            assert str(port).startswith('127.0.0.1:'), f'{name}: {port}'
        for variable, value in environment_of(service).items():
            if SECRET_NAME.search(variable) and not variable.endswith('_FILE'):
                assert value == '', f'{name}: {variable} carries a value'
    assert not any(s.get('ports') for s in runner_services().values()), 'the runner side publishes nothing'


def test_one_service_builds_each_image_tag_and_the_runner_tag_has_its_own_builder():
    builders = _builders_by_tag()
    assert all(len(names) == 1 for names in builders.values()), builders
    assert sorted(sum(builders.values(), [])) == ['keycloak', 'runner', 'web']
    runner_image = runner_services()['runner']['image']
    assert builders.get(runner_image) == ['runner']


def test_env_example_names_the_runner_image_and_the_runner_name():
    text = ENV_EXAMPLE.read_text(encoding='utf-8')
    assert re.search(r'^# INSTALL_RUNNER_IMAGE=localhost/scan-runner:[0-9.]+$', text, re.M)
    assert re.search(r'^# RUNNER_NAME=compose-runner$', text, re.M)
    assert '${RUNNER_NAME:-compose-runner}' in RUNNER_BOX.read_text(encoding='utf-8')


def test_every_first_party_image_default_follows_the_product_version():
    """A release cut changes the version in pyproject.toml; the tag the installation starts with must change with it
    (OSS-01 R-04), in compose.yml, env.example and runner.box.env alike. A tag that is a digest or a number of its own
    fails here too."""
    import tomllib
    version = tomllib.loads((ROOT / 'pyproject.toml').read_text(encoding='utf-8'))['project']['version']
    assert re.fullmatch(r'\d+\.\d+\.\d+', version), version
    pattern = re.compile(r'localhost/(dashboard|scan-runner|keycloak):([^\s}"\']+)')
    seen = {}
    for path in (COMPOSE, ENV_EXAMPLE, RUNNER_BOX_ENV):
        found = pattern.findall(path.read_text(encoding='utf-8'))
        assert found, f'{path.name} names no first-party image default'
        seen[path.name] = found
        for image, tag in found:
            assert tag == version, f'{path.name}: localhost/{image}:{tag} but pyproject.toml says {version}'
    assert {image for found in seen.values() for image, _ in found} == {'dashboard', 'scan-runner', 'keycloak'}


def test_keycloak_does_not_send_usage_figures_on_its_first_start():
    """Liquibase (inside Keycloak) connects to its maker's hosts while it creates the tables unless this is set (seen on
    the acceptance VM, 2026-12-21); the installation's first start makes no connection to another host."""
    assert services()['keycloak']['environment']['LIQUIBASE_ANALYTICS_ENABLED'] == 'false'


# --- K6: the `dast` profile ---------------------------------------------------------------------------------------------

DAST_SERVICES = {'runner-tools', 'runner-dast-home', 'runner-dast-init', 'runner-dast', 'runner-dast-token-dir'}
#: The volumes only the `dast` profile uses (runner.compose.yml defines them).
DAST_VOLUMES = {'runner-tools', 'zap-home-seed', 'runner-dast-secrets'}


def _volume_sources(service):
    return {volume.get('source') if isinstance(volume, dict) else str(volume).split(':', 1)[0]
            for volume in service.get('volumes') or []}


def test_the_dast_services_start_only_with_the_dast_profile_and_nothing_else_needs_them():
    """Without `--profile dast` no ZAP image is pulled and no DAST volume is made: Compose starts (and pulls for, and
    creates volumes for) only services without a profile and those they depend on, so none of those may name a DAST
    service, the ZAP image or a DAST volume."""
    all_services = box_services()
    profiled = {name: set(service.get('profiles') or ()) for name, service in all_services.items()
                if service.get('profiles')}
    assert {name for name, profiles in profiled.items() if 'dast' in profiles} == DAST_SERVICES
    assert all(profiles == {'dast'} for name, profiles in profiled.items() if name in DAST_SERVICES)
    zap_image = load(RUNNER_COMPOSE)['x-zap-image']
    for name, service in all_services.items():
        if name in profiled:
            continue
        assert not set(service.get('depends_on') or {}) & set(profiled), f'{name} depends on a profile service'
        assert service.get('image') != zap_image, name
        assert not _volume_sources(service) & DAST_VOLUMES, f'{name} mounts a volume of the dast profile'
    assert not _volume_sources(services()['init']) & DAST_VOLUMES, 'init runs without the profile too'
    assert {name for name in all_services if all_services[name].get('image') == zap_image} == {
        'runner-dast-home', 'runner-dast'}


def test_the_dast_runner_is_on_the_runner_network_only_and_cannot_reach_postgres_valkey_or_keycloak():
    all_services = box_services()

    def networks_of(name):
        networks = all_services[name].get('networks') or ([] if all_services[name].get('network_mode') else ['default'])
        return set(networks.keys() if isinstance(networks, dict) else networks)

    assert networks_of('runner-dast') == {'runner'}
    for name in ('postgres', 'valkey', 'keycloak'):
        assert not networks_of(name) & networks_of('runner-dast'), name
    dast = all_services['runner-dast']
    for key in ('network_mode', 'links', 'external_links', 'ports', 'expose', 'extra_hosts'):
        assert not dast.get(key), key
    # The one-shot services: the copies and the volume hand-over have no network; the registration needs PostgreSQL.
    for name in ('runner-tools', 'runner-dast-home', 'runner-dast-token-dir'):
        assert all_services[name].get('network_mode') == 'none' and not all_services[name].get('networks'), name
    assert networks_of('runner-dast-init') == {'backend'}


def test_the_dast_runner_replaces_the_zap_images_own_health_check():
    """The ZAP image's HEALTHCHECK asks ZAP's API port, which nothing listens on in `runner-dast`: with it, `--profile
    dast up --wait` ended with "container ... is unhealthy", and with `disable: true` Compose 2.40.3's `--wait` refused
    the container ("has no healthcheck configured"; K6 acceptance, 2026-12-21). The replacement asks for the agent's
    process only, with the image's Python and no other tool, and answers within seconds of the start."""
    check = box_services()['runner-dast']['healthcheck']
    assert check['test'][:4] == ['CMD', '/usr/bin/python3', '-I', '-c']
    code = check['test'][4]
    compile(code, 'healthcheck', 'exec')
    assert '/opt/scan-runner/runner.py' in code and '/proc' in code and 'urllib' not in code and 'socket' not in code
    assert check['start_interval'] == '2s' and 'disable' not in check
    assert box_services()['runner-dast']['entrypoint'][-1] == '/opt/scan-runner/runner.py'


def test_no_dast_service_has_the_docker_socket_a_host_path_or_privileges():
    for name in DAST_SERVICES:
        service = box_services()[name]
        assert not service.get('privileged') and service.get('pid') != 'host', name
        assert service.get('cap_drop') == ['ALL'], name
        assert 'no-new-privileges:true' in service.get('security_opt'), name
        assert service.get('read_only') is True, name
        for volume in service.get('volumes') or []:
            text = str(volume)
            assert 'docker.sock' not in text, name
            source = volume.get('source') if isinstance(volume, dict) else text.split(':', 1)[0]
            assert not str(source).startswith('/'), f'{name}: a host path is mounted ({source})'


def test_runner_dast_init_registers_the_dast_runner_the_way_runner_init_registers_the_runner():
    services_ = runner_services()
    init, plain = services_['runner-dast-init'], services_['runner-init']
    assert init['user'] == '10001:10001'
    arguments = init['entrypoint']
    assert arguments[:3] == plain['entrypoint'][:3], 'the same shell reads the application\'s secret file'
    command = ' '.join(arguments[arguments.index('flask'):])
    assert command == ('flask --app app scan-runner create --name ${RUNNER_DAST_NAME:-compose-dast-runner} --tag dast '
                       '--no-run-untagged --add-scans ZAP --token-file /run/runner-secrets/token')
    assert '--enable-scans' not in arguments, 'the DAST runner adds ZAP; it never replaces the list'
    assert environment_of(init) == environment_of(plain)
    for variable in environment_of(init):
        assert not SECRET_NAME.search(variable), variable
    secret_mounts = [v for v in init['volumes'] if isinstance(v, dict) and v.get('source') == 'secrets']
    assert secret_mounts == [m for m in plain['volumes'] if isinstance(m, dict) and m.get('source') == 'secrets']
    assert 'runner-dast-secrets:/run/runner-secrets' in init['volumes']
    assert init['restart'] == 'no' and init['read_only'] is True and init['cap_drop'] == ['ALL']
    # After `runner-init`, so ZAP is appended to the list `runner-init` wrote on a first start with the profile.
    assert init['depends_on'] == {
        'runner-dast-token-dir': {'condition': 'service_completed_successfully'},
        'runner-init': {'condition': 'service_completed_successfully'},
        'web': {'condition': 'service_healthy'}}
    # ZAP is a scanner the application knows (the option's check reads this table).
    code = (ROOT / 'services' / 'manual_scan_service.py').read_text(encoding='utf-8')
    assert "'ZAP': (" in code.split('REPORT_KINDS_BY_SCANNER = {', 1)[1].split('}', 1)[0]


def test_the_dast_token_volume_is_handed_to_the_application_user_by_a_service_of_the_profile():
    service = runner_services()['runner-dast-token-dir']
    assert service['profiles'] == ['dast'] and service['user'] == '0' and service['restart'] == 'no'
    assert set(service['cap_add']) == {'CHOWN', 'FOWNER'}
    assert service['volumes'] == ['runner-dast-secrets:/run/runner-secrets']
    script = service['entrypoint'][-1]
    assert service['entrypoint'][:2] == ['/bin/sh', '-c']
    assert 'chown 10001:10001 /run/runner-secrets' in script and 'chmod 0700 /run/runner-secrets' in script
    assert service['image'] == runner_services()['runner-init']['image']


def test_only_the_dast_services_mount_the_dast_runner_token_volume_and_the_runner_reads_it_read_only():
    mounts = {name: [v for v in service.get('volumes') or [] if str(v).startswith('runner-dast-secrets:')]
              for name, service in box_services().items()}
    mounts = {name: found for name, found in mounts.items() if found}
    assert set(mounts) == {'runner-dast-token-dir', 'runner-dast-init', 'runner-dast'}
    assert mounts['runner-dast'] == ['runner-dast-secrets:/run/runner-secrets:ro']
    assert not any(str(v).startswith('runner-secrets:') for v in box_services()['runner-dast'].get('volumes') or []), \
        'the DAST runner never sees the repository runner\'s token'


def test_the_dast_runner_refuses_private_addresses_unless_its_own_switch_opens_them():
    """The guard's two variables reach the DAST runner with "public addresses only" as the default, and no file of the
    installation sets either: opening a private address is the operator's own choice for one installation (K6)."""
    env = environment_of(box_services()['runner-dast'])
    assert env['SCAN_RUNNER_ALLOWED_TARGET_CIDRS'] == '${RUNNER_DAST_ALLOWED_TARGET_CIDRS:-}'
    assert env['SCAN_RUNNER_ALLOW_PRIVATE_TARGETS'] == '${RUNNER_DAST_ALLOW_PRIVATE_TARGETS:-false}'
    for path in (COMPOSE, RUNNER_BOX, RUNNER_BOX_ENV, ENV_EXAMPLE):
        assert not re.search(r'^\s*#?\s*RUNNER_DAST_(ALLOWED_TARGET_CIDRS|ALLOW_PRIVATE_TARGETS)\s*[:=]',
                             path.read_text(encoding='utf-8'), re.M), path.name


# --- SEC-24 part A3: the settings encryption key, the ninth raw value ------------------------------------------------------

REQUIRED_RAW = ('postgres-superuser-password', 'dashboard-db-password', 'keycloak-db-password', 'flask-secret-key',
                'keycloak-client-secret', 'valkey-password', 'first-admin-password', 'keycloak-admin-password')
KEY_RAW = 'settings-encryption-key'


def test_the_settings_encryption_key_is_an_optional_raw_name_and_the_required_eight_are_unchanged():
    text = INIT_SH.read_text(encoding='utf-8')
    required = re.search(r'^RAW_NAMES="([^"]*)"$', text, re.M).group(1).split()
    optional = re.search(r'^OPTIONAL_RAW_NAMES="([^"]*)"$', text, re.M).group(1).split()
    assert tuple(required) == REQUIRED_RAW, 'a tar of an installation older than the key still has to be accepted'
    assert optional == [KEY_RAW]
    generate = text.split('\ngenerate() {', 1)[1].split('\nshow() {', 1)[0]
    assert 'for name in $RAW_NAMES $OPTIONAL_RAW_NAMES; do\n    raw "$name"' in generate, 'run makes a missing ninth value'


def test_the_key_reaches_the_application_through_app_env_only_and_no_other_file():
    text = INIT_SH.read_text(encoding='utf-8')
    assert 'SETTINGS_ENCRYPTION_KEY' in init_app_env_names()
    assert "SETTINGS_ENCRYPTION_KEY='$settings_key'" in text
    kc = text.split('# keycloak/env begin', 1)[1].split('# keycloak/env end', 1)[0]
    assert 'settings_key' not in kc and 'SETTINGS_ENCRYPTION_KEY' not in kc
    for path in (COMPOSE, BUILD, ENV_EXAMPLE, RUNNER_COMPOSE, RUNNER_BOX, RUNNER_BOX_ENV):
        assert 'SETTINGS_ENCRYPTION_KEY' not in path.read_text(encoding='utf-8'), \
            f'{path.name}: the key reaches a service through the file init wrote, never through the Compose files'


def sandbox_init(tmp_path):
    """A copy of init.sh whose paths are under `tmp_path`, with `chown` and `chmod` that do nothing (the script runs as
    root in its container; the test does not), and the support files `run` copies. Returns (script, secrets, env)."""
    root = tmp_path / 'box'
    for directory in ('support/init', 'support/keycloak', 'support/postgres', 'run', 'bin'):
        (root / directory).mkdir(parents=True)
    text = INIT_SH.read_text(encoding='utf-8')
    for variable in ('S', 'PGINIT', 'KC_IMPORT', 'RUNNER_SECRETS'):
        text, count = re.subn(rf'^{variable}=/run/', f'{variable}={root}/run/', text, flags=re.M)
        assert count == 1, variable
    script = root / 'support' / 'init' / 'init.sh'
    script.write_text(text, encoding='utf-8')
    (root / 'support' / 'keycloak' / 'dashboard-realm.json').write_text('{}', encoding='utf-8')
    (root / 'support' / 'postgres' / '10-databases.sh').write_text('#!/bin/sh\n', encoding='utf-8')
    for fake in ('chown', 'chmod'):
        path = root / 'bin' / fake
        path.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
        os.chmod(path, 0o755)
    env = dict(os.environ, PATH=f"{root / 'bin'}:{os.environ['PATH']}")
    return script, root / 'run' / 'dashboard-secrets', env


def run_init(script, env, *args, stdin=None):
    feed = {'input': stdin} if stdin is not None else {'stdin': subprocess.DEVNULL}
    return subprocess.run(['sh', str(script), *args], capture_output=True, env=env, timeout=60, **feed)


def raw_tar(names):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w') as archive:
        directory = tarfile.TarInfo('raw')
        directory.type = tarfile.DIRTYPE
        directory.mode = 0o700
        archive.addfile(directory)
        for index, name in enumerate(names):
            data = f'{index:x}'.rjust(64, 'a').encode()
            info = tarfile.TarInfo(f'raw/{name}')
            info.size = len(data)
            info.mode = 0o400
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def test_the_first_run_makes_the_ninth_value_and_a_second_run_keeps_it(tmp_path):
    script, secrets, env = sandbox_init(tmp_path)
    first = run_init(script, env, 'run')
    assert first.returncode == 0, first.stderr
    key = (secrets / 'raw' / KEY_RAW).read_text(encoding='utf-8')
    assert re.fullmatch(r'[0-9a-f]{64}', key)
    assert sorted(p.name for p in (secrets / 'raw').iterdir()) == sorted(REQUIRED_RAW + (KEY_RAW,))
    app_env = (secrets / 'app' / 'env').read_text(encoding='utf-8')
    assert f"SETTINGS_ENCRYPTION_KEY='{key}'" in app_env.splitlines()
    for other in ('keycloak/env', 'postgres/superuser-password', 'valkey/valkey.conf'):
        assert key not in (secrets / other).read_text(encoding='utf-8'), other
    assert run_init(script, env, 'run').returncode == 0
    assert (secrets / 'raw' / KEY_RAW).read_text(encoding='utf-8') == key, 'a later start never changes it'


def test_an_installation_with_eight_values_gets_the_ninth_and_keeps_the_eight(tmp_path):
    script, secrets, env = sandbox_init(tmp_path)
    assert run_init(script, env, 'run').returncode == 0
    before = {name: (secrets / 'raw' / name).read_text(encoding='utf-8') for name in REQUIRED_RAW}
    (secrets / 'raw' / KEY_RAW).unlink()                      # what an installation older than the key looks like
    assert run_init(script, env, 'run').returncode == 0
    assert re.fullmatch(r'[0-9a-f]{64}', (secrets / 'raw' / KEY_RAW).read_text(encoding='utf-8'))
    assert {name: (secrets / 'raw' / name).read_text(encoding='utf-8') for name in REQUIRED_RAW} == before


def test_export_secrets_carries_the_key(tmp_path):
    script, secrets, env = sandbox_init(tmp_path)
    assert run_init(script, env, 'run').returncode == 0
    exported = run_init(script, env, 'export-secrets')
    assert exported.returncode == 0, exported.stderr
    with tarfile.open(fileobj=io.BytesIO(exported.stdout)) as archive:
        assert f'raw/{KEY_RAW}' in archive.getnames()


@pytest.mark.parametrize('names, accepted', [
    (REQUIRED_RAW, True),
    (REQUIRED_RAW + (KEY_RAW,), True),
    (REQUIRED_RAW + (KEY_RAW, 'extra-name'), False),
    (REQUIRED_RAW + ('extra-name',), False),
    (REQUIRED_RAW[:-1] + (KEY_RAW,), False),
])
def test_import_secrets_takes_eight_or_nine_files_and_refuses_any_other_name(tmp_path, names, accepted):
    script, secrets, env = sandbox_init(tmp_path)
    result = run_init(script, env, 'import-secrets', stdin=raw_tar(names))
    if accepted:
        assert result.returncode == 0, result.stderr
        assert sorted(p.name for p in (secrets / 'raw').iterdir()) == sorted(names)
        # The first start after an import of eight makes the ninth and keeps the imported values.
        before = (secrets / 'raw' / 'flask-secret-key').read_text(encoding='utf-8')
        assert run_init(script, env, 'run').returncode == 0
        assert (secrets / 'raw' / 'flask-secret-key').read_text(encoding='utf-8') == before
        assert (secrets / 'raw' / KEY_RAW).is_file()
    else:
        assert result.returncode != 0
        assert b'refused:' in result.stderr
        assert not (secrets / 'raw').exists() or not any((secrets / 'raw').iterdir()), 'nothing was changed'
