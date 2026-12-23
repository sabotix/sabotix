"""PROD-02-F2: the third-party notices that ship inside the images.

scripts/third_party_notices.py writes THIRD_PARTY_NOTICES.txt and WRITTEN_OFFER.txt for the application image (at image
build time, from what is installed) and for the scan runner image (checked in under scan-runner/notices/, because that
image builds from scan-runner/ alone). These tests pin that the notices list every installed main-group package, that
the licence texts the plan named exist, that the checked-in runner notices are not stale, and that the Dockerfiles
and .dockerignore actually produce and ship the files.

Engineering checks, not legal advice.
"""
import importlib.util
import json
import re
import sqlite3
import struct
import tomllib
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location('third_party_notices', ROOT / 'scripts' / 'third_party_notices.py')
gen = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gen)


@pytest.fixture(scope='module')
def app_notices():
    return gen.render_app(ROOT)


@pytest.fixture(scope='module')
def runner_notices():
    return gen.render_runner(ROOT)


def _installed_main_group():
    installed = gen.installed_distributions()
    return [(p, installed[p['key']]) for p in gen.main_group(gen.read_lock(ROOT)) if p['key'] in installed]


def test_the_app_notices_list_every_installed_main_group_package(app_notices):
    notices, _offer, _problems = app_notices
    pairs = _installed_main_group()
    assert len(pairs) >= 80, 'the main group should be (nearly) all installed'
    missing = [f"{p['name']} {dist.version}" for p, dist in pairs if f"\n{dist.metadata['Name']} {dist.version}\n" not in notices]
    assert not missing, f'not in THIRD_PARTY_NOTICES: {missing}'


def test_every_main_group_package_that_applies_here_is_installed_and_has_a_licence_text(app_notices):
    _notices, _offer, problems = app_notices
    assert problems == []


def test_the_notices_are_deterministic():
    first = gen.render_app(ROOT)
    second = gen.render_app(ROOT)
    assert first[0] == second[0] and first[1] == second[1]
    assert '\r' not in first[0] and str(ROOT) not in first[0]


def test_the_texts_the_plan_named_exist_and_are_in_the_notices(app_notices):
    notices, _offer, _problems = app_notices
    dejavu = (ROOT / 'static' / 'fonts' / 'LICENSE-dejavu.txt').read_text()
    assert 'Bitstream Vera Fonts Copyright' in dejavu and 'DejaVu changes are in public domain' in dejavu
    lucide = (ROOT / 'static' / 'icons' / 'LICENSE-lucide.txt').read_text()
    assert 'Copyright (c)' in lucide and 'Lucide' in lucide and 'ISC License' in lucide
    ftl = (ROOT / 'third_party' / 'licenses' / 'FTL.txt').read_text()
    assert 'The FreeType Project LICENSE' in ftl
    assert 'Bitstream Vera Fonts Copyright' in notices
    assert 'Lucide Icons and Contributors' in notices
    assert 'Portions of this software are copyright (c) The FreeType Project' in notices
    assert 'The FreeType Project LICENSE' in notices
    for name in ('LGPL-2.1.txt', 'LGPL-3.0.txt', 'GPL-2.0.txt', 'GPL-3.0.txt', 'MPL-2.0.txt', 'Apache-2.0.txt'):
        assert (ROOT / 'third_party' / 'licenses' / name).stat().st_size > 5000, name


def test_the_licence_texts_are_the_real_texts():
    texts = ROOT / 'third_party' / 'licenses'
    assert 'GNU LESSER GENERAL PUBLIC LICENSE' in (texts / 'LGPL-2.1.txt').read_text()
    assert 'Version 2.1, February 1999' in (texts / 'LGPL-2.1.txt').read_text()
    assert 'Version 3, 29 June 2007' in (texts / 'LGPL-3.0.txt').read_text()
    assert 'Version 3, 29 June 2007' in (texts / 'GPL-3.0.txt').read_text()
    assert 'Version 2, June 1991' in (texts / 'GPL-2.0.txt').read_text()
    assert 'Mozilla Public License Version 2.0' in (texts / 'MPL-2.0.txt').read_text()
    assert 'Exhibit B' in (texts / 'MPL-2.0.txt').read_text()
    assert 'Apache License' in (texts / 'Apache-2.0.txt').read_text()


def test_the_written_offer_names_the_exact_source_of_every_lgpl_item(app_notices):
    notices, offer, _problems = app_notices
    manifest = gen.load_manifest(ROOT)
    locked = {p['key']: p for p in gen.main_group(gen.read_lock(ROOT))}
    ids = {item['package'] for item in manifest['copyleft_items']}
    assert {'psycopg2-binary', 'python-bidi', 'svglib', 'pycairo'} <= ids
    for item in manifest['copyleft_items']:
        package = locked[gen.normalize(item['package'])]
        filename, sha256 = package['source']
        assert f"{item['package']} {package['version']}" in offer
        assert filename in offer and sha256 in offer and len(sha256) == 64
        assert item['upstream'] in offer
        for text in item['texts']:
            assert (ROOT / 'third_party' / 'licenses' / text).is_file()
    assert 'three years' in offer and 'OS_PACKAGES.txt' in offer
    assert '1. Written offer for source code' in notices and 'three years' in notices
    assert 'C-1  psycopg2-binary' in notices


def test_every_vendored_asset_font_and_icon_is_accounted_for(app_notices):
    assert gen.manifest_coverage_problems(ROOT, gen.load_manifest(ROOT)) == []
    notices = app_notices[0]
    for name in ('Bootstrap 5.3.0', 'Chart.js 4.5.1', 'IBM Plex Sans and IBM Plex Mono', 'DejaVu Sans and DejaVu Sans Mono'):
        assert name in notices


def test_the_checked_in_runner_notices_are_not_stale(runner_notices):
    notices, offer, problems = runner_notices
    assert problems == []
    out = ROOT / 'scan-runner' / 'notices'
    assert (out / 'THIRD_PARTY_NOTICES.txt').read_text(encoding='utf-8') == notices, \
        'run: python scripts/third_party_notices.py runner'
    assert (out / 'WRITTEN_OFFER.txt').read_text(encoding='utf-8') == offer, \
        'run: python scripts/third_party_notices.py runner'


def test_the_runner_notices_name_every_scanner_with_its_dockerfile_version(runner_notices):
    notices = runner_notices[0]
    args = gen.dockerfile_args(ROOT)
    for name, arg in (('Trivy', 'TRIVY_VERSION'), ('OSV-Scanner', 'OSV_SCANNER_VERSION'), ('Syft', 'SYFT_VERSION'),
                      ('OWASP Dependency-Check', 'DEPENDENCY_CHECK_VERSION'), ('Semgrep', 'SEMGREP_VERSION'),
                      ('Grype', 'GRYPE_VERSION')):
        assert f'{name} {args[arg]}' in notices, name
    assert 'Semgrep' in runner_notices[1] and 'LGPL-2.1-or-later' in notices
    assert 'Semgrep Rules License' in notices  # the Registry rules are named as not part of the image
    assert 'MIT License' in notices  # the bundled rule sets' LICENSE files
    base = re.search(r'^FROM (\S+)', (ROOT / 'scan-runner' / 'Dockerfile').read_text(), re.M).group(1)
    assert base in notices


def test_every_semgrep_dependency_of_the_hash_lock_is_listed(runner_notices):
    notices = runner_notices[0]
    lock = (ROOT / 'scan-runner' / 'semgrep-requirements.txt').read_text()
    pins = re.findall(r'^([A-Za-z0-9][A-Za-z0-9._-]*)==(\S+)', lock, re.M)
    assert len(pins) > 50
    for name, version in pins:
        assert re.search(rf'  {re.escape(name)}\s+{re.escape(version)}\s', notices), (name, version)


def test_the_application_dockerfile_writes_the_notices_into_the_image():
    text = (ROOT / '.docker' / 'Dockerfile').read_text()
    final = text.split('# Final Stage', 1)[1]
    assert 'python scripts/third_party_notices.py app --strict' in final
    assert '--output-dir /app' in final and '--include-other-installed' in final
    assert 'OS_PACKAGES.txt' in final
    assert final.index('COPY --from=tree /tree/ ./') < final.index('third_party_notices.py'), 'the generator needs the copied tree'
    # COMPOSE-01 K2: the Keycloak theme JAR is in place before the notices are written, so they name the template it carries.
    assert final.index('COPY --from=keycloak-theme') < final.index('third_party_notices.py')
    assert final.index('COPY --from=builder /usr/local/lib/python3.13/site-packages') < final.index('third_party_notices.py')


def test_the_dockerignore_lets_the_generator_and_the_licence_texts_into_the_build():
    lines = (ROOT / '.dockerignore').read_text().splitlines()
    assert '!scripts/third_party_notices.py' in lines
    assert '!third_party/' in lines
    assert '!static/' in lines


def test_the_runner_dockerfile_ships_the_checked_in_notices():
    text = (ROOT / 'scan-runner' / 'Dockerfile').read_text()
    # OSS-01 R-01: the whole notices/ directory, which in the published tree also holds the product's LICENSE and NOTICE
    assert 'COPY notices/ /opt/scan-runner/' in text.splitlines()
    assert 'OS_PACKAGES.txt' in text and 'semgrep-python-licences.txt' in text
    for name in ('THIRD_PARTY_NOTICES.txt', 'WRITTEN_OFFER.txt'):
        assert (ROOT / 'scan-runner' / 'notices' / name).is_file()


def test_the_manifest_apt_list_matches_the_runner_dockerfile():
    text = (ROOT / 'scan-runner' / 'Dockerfile').read_text()
    for name in gen.load_manifest(ROOT)['runner']['apt_packages']:
        assert name in text


def test_the_check_mode_passes_on_the_checked_in_files(capsys):
    assert gen.main(['runner', '--check']) == 0


def test_the_pyproject_version_is_what_the_notices_say(app_notices):
    version = tomllib.loads((ROOT / 'pyproject.toml').read_text())['project']['version']
    assert f'Sabotix {version}: third-party notices' in app_notices[0]


# ---------------------------------------------------------------------------------------------------------------
# PROD-02-F2 follow-ups: the licence texts that were missing, their sources, and the versions of bundled libraries

LICENCES = ROOT / 'third_party' / 'licenses'


def _text(name):
    return (LICENCES / name).read_text(encoding='utf-8')


def test_every_licence_text_is_registered_with_a_name_a_source_and_an_origin():
    manifest = gen.load_manifest(ROOT)
    registered = manifest['licence_texts']
    assert {p.name for p in LICENCES.glob('*.txt')} == set(registered)
    for name, info in registered.items():
        assert info['name'] and info['origin'], name
        assert info['source'].startswith('https://'), name
    assert gen.licence_text_problems(ROOT, manifest) == []


def test_a_licence_file_nobody_registered_is_reported(tmp_path):
    (tmp_path / 'third_party' / 'licenses').mkdir(parents=True)
    (tmp_path / 'third_party' / 'licenses' / 'stray.txt').write_text('text')
    problems = gen.licence_text_problems(tmp_path, gen.load_manifest(ROOT))
    assert any('stray.txt is not in "licence_texts"' in p for p in problems)
    assert any('does not exist' in p for p in problems), 'registered files missing from the tree are reported too'


def test_a_text_a_manifest_entry_names_but_nobody_registered_is_reported(monkeypatch):
    manifest = gen.load_manifest(ROOT)
    manifest['runner']['dependency_check_jars'][0]['texts'] = ['Unknown-1.0.txt']
    problems = gen.licence_text_problems(ROOT, manifest)
    assert any('Unknown-1.0.txt is named by a manifest entry but is not in "licence_texts"' in p for p in problems)


def test_the_eclipse_common_and_cddl_texts_are_the_real_texts():
    assert 'Eclipse Public License - v 1.0' in _text('EPL-1.0.txt')
    assert 'THE ACCOMPANYING PROGRAM IS PROVIDED UNDER THE TERMS OF THIS ECLIPSE PUBLIC' in _text('EPL-1.0.txt')
    assert 'This Agreement is governed by the laws of the State of New York' in _text('EPL-1.0.txt')
    epl2 = _text('EPL-2.0.txt')
    assert 'Eclipse Public License - v 2.0' in epl2 and 'Exhibit A - Form of Secondary Licenses Notice' in epl2
    cpl = _text('CPL-1.0.txt')
    assert 'Common Public License - v 1.0' in cpl and 'UNDER THE TERMS OF THIS COMMON PUBLIC' in cpl
    assert 'Eclipse Foundation' in cpl, 'the steward note of the official page is kept'
    cddl = _text('CDDL-1.1.txt')
    assert cddl.startswith('COMMON DEVELOPMENT AND DISTRIBUTION LICENSE (CDDL) Version 1.1')
    assert 'NOTICE PURSUANT TO SECTION 9 OF THE COMMON DEVELOPMENT AND DISTRIBUTION' in cddl
    assert 'GNU General Public License (GPL) Version 2' not in cddl, 'only the CDDL part of the GlassFish LICENSE is kept'
    for name in ('EPL-1.0.txt', 'EPL-2.0.txt', 'CPL-1.0.txt', 'CDDL-1.1.txt'):
        assert 9000 < len(_text(name)) < 20000, name


def test_the_gcc_exception_and_the_wheel_library_licences_are_the_real_texts():
    assert 'GCC RUNTIME LIBRARY EXCEPTION' in _text('GCC-exception-3.1.txt')
    assert 'Version 3.1, 31 March 2009' in _text('GCC-exception-3.1.txt')
    assert 'PostgreSQL Database Management System' in _text('PostgreSQL.txt')
    assert 'Permission to use, copy, modify, and distribute this software' in _text('PostgreSQL.txt')
    openldap = _text('OpenLDAP-2.8.txt')
    assert 'The OpenLDAP Public License' in openldap and 'Version 2.8, 17 August 2003' in openldap
    assert 'Carnegie Mellon University' in _text('Cyrus-SASL.txt')
    for name in ('krb5-1.15.1-NOTICE.txt', 'krb5-1.21.1-NOTICE.txt'):
        assert 'Massachusetts Institute of Technology' in _text(name), name
    assert 'public domain software' in _text('libselinux-LICENSE.txt')
    assert 'Daniel Stenberg' in _text('curl-COPYING.txt')
    assert 'Tatsuhiro Tsujikawa' in _text('nghttp2-COPYING.txt')
    assert 'Meta Platforms' in _text('zstd-BSD-LICENSE.txt')
    assert 'Hewlett-Packard' in _text('libunwind-COPYING.txt')
    assert 'PCRE2 LICENCE' in _text('pcre2-LICENCE.txt')
    assert 'Max Brunsfeld' in _text('tree-sitter-LICENSE.txt')


def test_the_runner_notices_carry_the_eclipse_common_and_cddl_texts_with_their_sources(runner_notices):
    notices = runner_notices[0]
    section_7 = notices.split('7. Standard licence texts', 2)[-1]
    for name in ('EPL-1.0', 'EPL-2.0', 'CPL-1.0', 'CDDL-1.1', 'GCC-exception-3.1'):
        assert f'\n{name}\n' in section_7, name
    source = gen.load_manifest(ROOT)['licence_texts']
    for name in ('EPL-1.0.txt', 'EPL-2.0.txt', 'CPL-1.0.txt', 'CDDL-1.1.txt'):
        assert f"Source: {source[name]['source']}" in section_7, name
    assert 'Eclipse Public License - v 2.0' in section_7 and 'Common Public License - v 1.0' in section_7
    assert 'COMMON DEVELOPMENT AND DISTRIBUTION LICENSE (CDDL) Version 1.1' in section_7


def test_every_jar_licence_that_needs_a_text_names_it():
    jars = gen.load_manifest(ROOT)['runner']['dependency_check_jars']
    wanted = {'EPL-1.0': 'EPL-1.0.txt', 'EPL-2.0': 'EPL-2.0.txt', 'CDDL-1.1': 'CDDL-1.1.txt', 'Common Public License 1.0': 'CPL-1.0.txt',
              'LGPL-2.1': 'LGPL-2.1.txt', 'MPL-2.0': 'MPL-2.0.txt'}
    checked = 0
    for jar in jars:
        for needle, text in wanted.items():
            if needle in jar['licence']:
                assert text in jar.get('texts', []), (jar['jar'], needle)
                checked += 1
        for text in jar.get('texts', []):
            assert (LICENCES / text).is_file() and jar.get('evidence'), jar['jar']
    assert checked >= 9


def test_the_packages_that_ship_no_licence_file_get_the_upstream_text_with_the_copyright(app_notices):
    notices, _offer, _problems = app_notices
    manifest = gen.load_manifest(ROOT)
    expected = {'webencodings': ('webencodings-LICENSE.txt', 'Copyright (c) 2012 by Simon Sapin'),
                'ordered-set': ('ordered-set-MIT-LICENSE.txt', 'Elia Robyn Lake'),
                'rlpycairo': ('rlPyCairo-LICENSE.txt', 'ReportLab Inc.')}
    for key, (text, copyright_line) in expected.items():
        entry = manifest['supplemental_packages'][key]
        assert entry['texts'] == [text] and copyright_line in entry['licence'], key
        assert copyright_line in _text(text), key
        assert 'unverified' not in entry['note'], key
        assert f'[{text}]' in notices and f"Source: {manifest['licence_texts'][text]['source']}" in notices, key
    assert 'Redistribution and use in source and binary forms' in _text('webencodings-LICENSE.txt')
    assert 'Permission is hereby granted, free of charge' in _text('ordered-set-MIT-LICENSE.txt')


def _psycopg2_entry():
    return gen.native_entry(gen.load_manifest(ROOT), 'psycopg2-binary')


def test_the_written_offer_names_every_library_inside_the_psycopg2_wheel_with_version_and_source(app_notices):
    notices, offer, problems = app_notices
    assert problems == []
    entry = _psycopg2_entry()
    components = entry['components']
    files = [name for c in components for name in c['files']]
    assert len(files) == len(set(files)) == entry['wheel']['file_count'] == 14
    versions = {c['name']: c['version'] for c in components}
    assert versions['libpq (PostgreSQL)'] == '17.6' and versions['OpenSSL (libssl, libcrypto)'] == '3.5.4'
    assert versions['OpenLDAP (libldap, liblber)'] == '2.6.9' and versions['Cyrus SASL (libsasl2)'] == '2.1.28'
    assert versions['MIT Kerberos (libgssapi_krb5, libkrb5, libk5crypto, libkrb5support)'] == '1.15.1'
    assert versions['libkeyutils (keyutils)'] == '1.5.8' and versions['PCRE (libpcre)'] == '8.32'
    for component in components:
        assert f"{component['name']} {component['version']}" in offer, component['name']
        assert component['source'].split(' ')[0] in offer, component['name']
        for name in component['texts']:
            assert (LICENCES / name).is_file()
    assert f"Libraries inside the wheel ({entry['wheel']['file']})" in offer
    # section 5 and section 7 carry the evidence and the texts
    assert 'Evidence: Built from source by the wheel build of psycopg2 2.9.11' in notices
    for name in ('PostgreSQL', 'OpenLDAP-2.8', 'Cyrus-SASL', 'krb5-1.15.1-NOTICE', 'libselinux-LICENSE'):
        assert f'\n{name}\n' in notices.split('7. Standard licence texts', 2)[-1], name


def test_the_psycopg2_library_list_is_what_the_installed_wheel_carries():
    installed = gen.installed_distributions().get('psycopg2-binary')
    assert installed is not None
    wheel_tags = (installed.locate_file(f'psycopg2_binary-{installed.version}.dist-info') / 'WHEEL').read_text()
    if 'manylinux_2_17_x86_64' not in wheel_tags or 'cp313' not in wheel_tags:
        pytest.skip(f'the library list was read from the cp313 manylinux x86_64 wheel, this one is: {wheel_tags.splitlines()[-1]}')
    libs_dir = installed.locate_file('psycopg2_binary.libs')
    on_disk = sorted(p.name for p in libs_dir.iterdir())
    listed = sorted(name for c in _psycopg2_entry()['components'] for name in c['files'])
    assert on_disk == listed
    # the versions the manifest states are strings inside those files
    needles = {'libcrypto': b'OpenSSL 3.5.4 30 Sep 2025', 'libkrb5-': b'krb5-1.15.1-final', 'libkeyutils': b'keyutils-1.5.8',
               'libpcre': b'8.32 2012-11-30', 'libsasl2': b'2.1.28', 'libldap': b'expected 2.1.28'}
    for prefix, needle in needles.items():
        path = next(libs_dir / n for n in on_disk if n.startswith(prefix))
        assert needle in path.read_bytes(), (prefix, needle)
    assert _psycopg2_entry()['wheel']['for_version'] == installed.version


def test_the_go_module_versions_are_in_the_runner_notices_and_follow_the_dockerfile(runner_notices):
    notices, offer, problems = runner_notices
    assert problems == []
    go = gen.load_manifest(ROOT)['runner']['go_mpl_modules']
    assert len(go['modules']) == 12
    args = gen.dockerfile_args(ROOT)
    for program, (arg, version) in go['read_for'].items():
        assert args[arg] == version, program
    for item in go['modules']:
        assert item['versions'] and all(v.startswith('v') for v in item['versions'].values()), item['module']
        for program, version in item['versions'].items():
            assert re.search(rf"{re.escape(item['module'])}\s+.*{program} {re.escape(version)}", notices), item
            assert re.search(rf"{re.escape(item['module'])}\s+.*{program} {re.escape(version)}", offer), item
    modules = {i['module']: i['versions'] for i in go['modules']}
    assert modules['github.com/hashicorp/hcl/v2'] == {'Trivy': 'v2.25.0', 'Syft': 'v2.24.0', 'Grype': 'v2.25.0'}
    assert modules['github.com/cyphar/filepath-securejoin'] == {
        'Trivy': 'v0.7.0', 'OSV-Scanner': 'v0.7.0', 'Syft': 'v0.6.1', 'Grype': 'v0.7.0'}
    assert set(modules['github.com/hashicorp/go-uuid']) == {'Trivy'}
    # Trivy 0.77.0 no longer links go-retryablehttp; modernc.org/sqlite v1.62.0 ships LICENSE-3RD-PARTY.md naming MPL-2.0
    assert 'github.com/hashicorp/go-retryablehttp' not in modules
    assert modules['modernc.org/sqlite'] == {'Trivy': 'v1.62.0', 'Grype': 'v1.61.1'}
    assert 'https://proxy.golang.org/<module>/@v/<version>.zip' in offer


def test_a_scanner_version_bump_makes_the_read_tables_stale_instead_of_silently_wrong(monkeypatch):
    real = gen.dockerfile_args(ROOT)
    monkeypatch.setattr(gen, 'dockerfile_args', lambda root: {**real, 'TRIVY_VERSION': '9.9.9', 'SEMGREP_VERSION': '9.9.9'})
    problems = gen.render_runner(ROOT)[2]
    assert any('Go module versions were read for Trivy 0.77.0, the Dockerfile has 9.9.9' in p for p in problems)
    assert any('Semgrep wheel libraries were read for Semgrep 1.177.0, the Dockerfile has 9.9.9' in p for p in problems)


def test_the_semgrep_wheel_libraries_are_listed_with_versions(runner_notices):
    notices, offer, _problems = runner_notices
    libs = gen.load_manifest(ROOT)['runner']['semgrep_wheel_libraries']
    files = [name for c in libs['components'] for name in c['files']]
    assert len(files) == len(set(files)) == libs['file_count'] == 26
    args = gen.dockerfile_args(ROOT)
    assert args[libs['wheel_sha256_arg']] in notices and args[libs['wheel_sha256_arg']] in offer
    by_name = {c['name']: c for c in libs['components']}
    expected = {'OpenSSL (libssl, libcrypto)': '3.5.5', 'curl (libcurl)': '7.76.1', 'GMP (libgmp)': '6.2.0', 'elfutils (libdw, libelf)': '0.194',
                'libev': '4.33', 'libkeyutils (keyutils)': '1.6.3', 'GCC runtime (libgcc_s, libstdc++)': '11.5.0',
                'libunwind': '1.8.0', 'libselinux': '3.6', 'PCRE2 (libpcre2-8)': '10.40', 'Zstandard (libzstd)': '1.5.5'}
    for name, version in expected.items():
        assert by_name[name]['version'] == version, name
    for component in libs['components']:
        assert f"{component['name']} {component['version']}" in notices, component['name']
        assert f"{component['name']} {component['version']}" in offer, component['name']
        assert component['source'].startswith('http') and component['evidence'], component['name']
        for text in component['texts']:
            assert (LICENCES / text).is_file(), text
    # a library under a copyleft licence has its text in section 7
    for name in ('GMP (libgmp)', 'elfutils (libdw, libelf)', 'GCC runtime (libgcc_s, libstdc++)'):
        assert by_name[name]['texts'], name
    assert 'GCC-exception-3.1' in by_name['GCC runtime (libgcc_s, libstdc++)']['texts'][1]
    assert 'unverified: the wheel carries no texts' not in notices


def test_the_open_points_are_stated_in_the_notices_instead_of_hidden():
    notices = (ROOT / 'scan-runner' / 'notices' / 'THIRD_PARTY_NOTICES.txt').read_text(encoding='utf-8')
    assert 'BSD-2-Clause licence text of libev was not available' not in notices, 'closed: the libev text is in section 7'
    manifest = gen.load_manifest(ROOT)
    pcre = next(c for c in _psycopg2_entry()['components'] if c['name'].startswith('PCRE'))
    assert pcre['texts'] == ['pcre-8.32-LICENCE.txt'] and 'note' not in pcre
    assert _text('pcre-8.32-LICENCE.txt').startswith('PCRE LICENCE')
    # libcom_err and libselinux: the version the wheel carries is not in the file, and the manifest says so
    by_name = {c['name']: c for c in _psycopg2_entry()['components']}
    assert by_name['libcom_err (e2fsprogs)']['version'] == 'not shown in the file'
    assert by_name['libselinux']['version'] == 'not shown in the file'
    # the check on the locally built application image is recorded: it found the same bytes as the wheel, no new version
    for name in ('libcom_err (e2fsprogs)', 'libselinux'):
        assert 'byte-identical to the wheel' in by_name[name]['evidence'], name
    assert 'does not prove it' in by_name['libcom_err (e2fsprogs)']['note']
    assert manifest['runner']['semgrep_wheel_libraries']['components'][-1]['version'].startswith('0.22')


def test_the_libev_libcom_err_and_pcre_texts_are_the_real_texts_and_are_in_the_notices(runner_notices, app_notices):
    libev = _text('libev-LICENSE.txt')
    assert libev.startswith('Copyright (c) 2007-2020 Marc Alexander Lehmann')
    assert 'Redistributions in binary form must reproduce the above copyright' in libev
    assert 'Alternatively, the contents of this file may be used under the terms of' in libev
    com_err = _text('e2fsprogs-libcom_err-NOTICE.txt')
    assert 'MIT Student Information Processing Board' in com_err
    assert 'make no representations about the suitability of' in com_err
    assert 'Kungliga Tekniska' in com_err
    notices = runner_notices[0]
    section_7 = notices.split('7. Standard licence texts', 2)[-1]
    registered = gen.load_manifest(ROOT)['licence_texts']
    assert 'Kungliga Tekniska' in section_7
    # the psycopg2 wheel (and so libpcre) belongs to the application image: its notices carry PCRE and the same libcom_err text
    app_section_7 = app_notices[0].split('7. Standard licence texts', 2)[-1]
    assert 'PCRE LICENCE' in app_section_7 and 'Kungliga Tekniska' in app_section_7
    assert '\npcre-8.32-LICENCE\n' in app_section_7
    assert f"Source: {registered['pcre-8.32-LICENCE.txt']['source']}" in app_section_7
    for name in ('libev-LICENSE', 'e2fsprogs-libcom_err-NOTICE'):
        assert f'\n{name}\n' in section_7, name
        assert f"Source: {registered[name + '.txt']['source']}" in section_7, name
    libs = {c['name']: c for c in gen.load_manifest(ROOT)['runner']['semgrep_wheel_libraries']['components']}
    assert libs['libev']['texts'] == ['libev-LICENSE.txt', 'GPL-2.0.txt']
    assert libs['libcom_err (e2fsprogs)']['texts'] == ['e2fsprogs-libcom_err-NOTICE.txt']


# ---------------------------------------------------------------------------------------------------------------
# PROD-02-F2-5: the build sandbox image's notice, and the application image's site-packages

SANDBOX_NOTICES = ROOT / 'scan-build-sandbox' / 'notices'


@pytest.fixture(scope='module')
def sandbox_notices():
    return gen.render_sandbox(ROOT)


def test_the_sandbox_notice_has_no_open_problem(sandbox_notices):
    assert sandbox_notices[2] == []


def test_the_checked_in_sandbox_notice_is_not_stale(sandbox_notices):
    notices, offer, _problems = sandbox_notices
    assert (SANDBOX_NOTICES / 'THIRD_PARTY_NOTICES.txt').read_text(encoding='utf-8') == notices
    assert (SANDBOX_NOTICES / 'WRITTEN_OFFER.txt').read_text(encoding='utf-8') == offer
    assert gen.main(['sandbox', '--check']) == 0


def test_the_sandbox_notice_names_the_eclipse_licensed_junit_jars_with_their_texts(sandbox_notices):
    notices = sandbox_notices[0]
    section_4 = notices.split('\n4. Java archives under EPL, CDDL, LGPL or GPL\n', 1)[1].split('\n5. Java archives whose', 1)[0]
    assert re.search(r'junit 4\.13\.2\n +/opt/gradle/lib/junit-4\.13\.2\.jar\n +Licence: EPL-1\.0', section_4)
    for name in ('junit-platform-commons', 'junit-platform-engine', 'junit-platform-launcher'):
        assert f'{name} 1.8.2' in section_4, name
    assert 'Licence: EPL-2.0' in section_4
    section_9 = notices.split('\n9. Standard licence texts\n', 1)[1]
    for name in ('EPL-1.0', 'EPL-2.0', 'GPL-2.0', 'LGPL-2.1', 'LGPL-3.0', 'CDDL-1.1', 'Apache-2.0'):
        assert f'\n{name}\n' in section_9, name
    assert section_9.count('Eclipse Public License - v 1.0') >= 1 and 'Eclipse Public License - v 2.0' in section_9


SANDBOX_SECTION_5 = '\n5. Java archives whose metadata names a licence\n'
SANDBOX_SECTION_6 = "\n6. Licences from the distribution's own licence file\n"
SANDBOX_SECTION_7 = '\n7. Java archives WITHOUT licence information\n'
SANDBOX_SECTION_8 = '\n8. Operating system packages\n'


def _sandbox_inventory():
    import json
    return json.loads((ROOT / 'third_party' / 'sandbox_jars.json').read_text(encoding='utf-8'))


def _sandbox_sections(notices):
    section_5 = notices.split(SANDBOX_SECTION_5, 1)[1].split(SANDBOX_SECTION_6, 1)[0]
    section_6 = notices.split(SANDBOX_SECTION_6, 1)[1].split(SANDBOX_SECTION_7, 1)[0]
    section_7 = notices.split(SANDBOX_SECTION_7, 1)[1].split(SANDBOX_SECTION_8, 1)[0]
    return section_5, section_6, section_7


def test_the_sandbox_jars_are_split_by_who_states_the_licence_and_the_split_adds_up(sandbox_notices):
    inventory = _sandbox_inventory()
    jars = inventory['jars']
    rules = {rule['id']: rule for rule in inventory['distribution_rules']}
    without = [row for row in jars if row['licence'] is None]
    by_distribution = [row for row in without if rules[row['distribution_rule']]['licence']]
    uncovered = [row for row in without if not rules[row['distribution_rule']]['licence']]
    # 373 archives: 131 name a licence themselves (bsh among them, from its Maven Central POM), 242 are covered by a
    # distribution licence file, none is covered by nothing
    assert len(jars) == 373 and len(without) == 242
    assert (len(jars) - len(without), len(by_distribution), len(uncovered)) == (131, 242, 0)
    assert uncovered == []
    section_5, section_6, section_7 = _sandbox_sections(sandbox_notices[0])
    assert f'{len(jars) - len(without)} entries.' in section_5
    assert f'{len(by_distribution)} entries.' in section_6 and 'No entries.' in section_7
    for row in by_distribution:
        assert f"  {row['name']} {row['version']}  {row['jar']}\n" in section_6, row
        assert f"  {row['name']} {row['version']}  {row['jar']}\n" not in section_5 + section_7, row
    for row in uncovered:
        assert f"  {row['name']} {row['version']}  {row['jar']}\n" in section_7, row
        assert f"  {row['name']} {row['version']}  {row['jar']}\n" not in section_5 + section_6, row
    assert not any(f"  {row['name']} {row['version']}  {row['jar']}\n" in section_5 for row in without)


def test_every_sandbox_jar_without_a_licence_of_its_own_gets_its_distribution_rule_from_the_script(sandbox_notices):
    """The inventory is what scripts/sandbox_jars_from_syft.py makes of it: a hand edit of a row would not survive."""
    import copy
    spec = importlib.util.spec_from_file_location('sandbox_jars_from_syft', ROOT / 'scripts' / 'sandbox_jars_from_syft.py')
    syft = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(syft)
    inventory = _sandbox_inventory()
    rows = copy.deepcopy(inventory['jars'])
    syft.apply_distribution_rules(rows)
    assert rows == inventory['jars']
    assert inventory['distribution_rules'] == syft.distribution_block()['distribution_rules']
    assert inventory['distribution_files'] == syft.DISTRIBUTION_FILES
    # a row with a licence of its own never carries a distribution rule
    assert not any(row.get('distribution_rule') for row in inventory['jars'] if row['licence'] is not None)


def test_bsh_is_apache_2_with_bsd_asm_from_its_central_pom_and_not_from_the_gradle_blanket(sandbox_notices):
    """bsh 2.0b6 (BeanShell) has no licence in the jar; Maven Central's POM for org.apache-extras.beanshell:bsh:2.0b6 and the
    source distribution next to it say Apache-2.0, and the repackaged ASM classes are 3-clause BSD (read 2026-10-16)."""
    import copy
    spec = importlib.util.spec_from_file_location('sandbox_jars_from_syft', ROOT / 'scripts' / 'sandbox_jars_from_syft.py')
    syft = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(syft)
    inventory = _sandbox_inventory()
    [row] = [row for row in inventory['jars'] if row['name'] == 'bsh']
    assert row['version'] == '2.0b6' and row['jar'] == '/opt/gradle/lib/plugins/bsh-2.0b6.jar'
    assert row['licence'].startswith('Apache-2.0 ; BSD-3-Clause')
    assert not row.get('distribution_rule') and 'gradle-not-named-bsh' not in {r['id'] for r in inventory['distribution_rules']}
    assert 'org.apache-extras.beanshell:bsh:2.0b6' in row['licence_source'] and 'fb418f9b33a0b951e9a2978b4b6ee93b2707e72f' in row['licence_source']
    # what Syft read (nothing) plus the script's table gives the checked-in row
    bare = copy.deepcopy(inventory['jars'])
    for entry in bare:
        if entry['name'] == 'bsh':
            entry['licence'] = None
            entry.pop('licence_source')
    syft.apply_archive_licences(bare)
    assert bare == inventory['jars']
    section_5, _, section_7 = _sandbox_sections(sandbox_notices[0])
    assert f"  bsh 2.0b6  {row['jar']}\n" in section_5 and 'bsh' not in section_7


def test_a_sandbox_distribution_licence_names_the_path_prefix_and_the_file_that_states_it(sandbox_notices):
    inventory = _sandbox_inventory()
    rules = {rule['id']: rule for rule in inventory['distribution_rules']}
    section_6 = _sandbox_sections(sandbox_notices[0])[1]
    for row in inventory['jars']:
        if row.get('distribution_rule'):
            rule = rules[row['distribution_rule']]
            assert row['jar'].startswith(rule['prefix']), row
            assert set(rule['files']) <= set(inventory['distribution_files']), rule['id']
            assert all(path.startswith(('/opt/gradle/', '/opt/maven/', '/opt/java/openjdk/')) for path in rule['files'])
            if rule['licence']:
                assert f"Covered by: {rule['id']} (path prefix {rule['prefix']})" in ' '.join(section_6.split()), row
    # the blanket rule is Gradle's own statement, applies to /opt/gradle/lib only, and never to a named exception
    apache = rules['gradle-apache-2.0']
    assert apache['prefix'] == '/opt/gradle/lib/' and apache['licence'] == 'Apache-2.0' and apache['names'] is None
    assert [row['name'] for row in inventory['jars'] if row.get('distribution_rule') == 'gradle-apache-2.0'
            and row['name'] in ('slf4j-api', 'jul-to-slf4j', 'trove4j', 'bsh')] == []
    assert {row['name'] for row in inventory['jars'] if row.get('distribution_rule') == 'gradle-license-mit'} == {'slf4j-api', 'jul-to-slf4j'}
    assert {row['name'] for row in inventory['jars'] if row.get('distribution_rule') == 'gradle-license-lgpl-trove4j'} == {'trove4j'}
    # no licence is guessed: every Maven archive covered is named by its exact path
    maven = [row for row in inventory['jars'] if row.get('distribution_rule', '').startswith('maven-')]
    assert len(maven) == 5 and all(rules[row['distribution_rule']]['prefix'] == row['jar'] for row in maven)


def test_a_sandbox_jar_licence_taken_from_a_distribution_file_that_is_copyleft_is_also_in_section_4(sandbox_notices):
    """trove4j is LGPL-2.1 by the Gradle LICENSE: it is listed with the other copyleft archives, with the LGPL text."""
    notices = sandbox_notices[0]
    section_4 = notices.split('\n4. Java archives under EPL, CDDL, LGPL or GPL\n', 1)[1].split(SANDBOX_SECTION_5, 1)[0]
    assert 'trove4j 1.0.20200330\n    /opt/gradle/lib/trove4j-1.0.20200330.jar' in section_4
    assert 'LGPL-2.1' in section_4
    assert 'trove4j 1.0.20200330  /opt/gradle/lib/trove4j-1.0.20200330.jar' in _sandbox_sections(notices)[1]
    offer = sandbox_notices[1]
    assert 'trove4j 1.0.20200330\n    Licence:  LGPL-2.1' in offer
    # the JDK's own jar is GPL-2.0 with the Classpath Exception by the JDK NOTICE: it belongs to the JDK component (section 2)
    inventory = _sandbox_inventory()
    assert [row['name'] for row in inventory['jars'] if row.get('distribution_rule') == 'jdk-notice'] == ['jrt-fs']


def test_a_sandbox_jar_licence_read_by_hand_names_the_file_of_the_archive_that_says_so(sandbox_notices):
    import json
    notices = sandbox_notices[0]
    jars = json.loads((ROOT / 'third_party' / 'sandbox_jars.json').read_text(encoding='utf-8'))['jars']
    by_hand = [row for row in jars if row.get('licence_source')]
    assert {row['name'] for row in by_hand} == {'xml-apis', 'org.eclipse.jgit', 'org.eclipse.jgit.ssh.apache', 'hawtjni-runtime',
                                                  'gradle-wrapper-main', 'google-api-services-storage-v1-rev20220705', 'bsh'}
    section_5 = _sandbox_sections(notices)[0]
    assert section_5.count('Found in: ') == len(by_hand)
    for row in by_hand:
        # bsh is the one entry whose evidence is not in the archive (its published POM, see its own test)
        prefixes = ('NOT in the archive',) if row['name'] == 'bsh' else ('archive:', 'embedded pom only: archive:')
        assert row['licence'] and row['licence_source'].startswith(prefixes), row
    # none of them is copyleft: a copyleft licence belongs in section 4 with its text
    assert not any(word in row['licence'] for row in by_hand for word in ('GPL', 'EPL', 'CDDL', 'MPL'))


def test_the_sandbox_notice_points_to_the_jdk_legal_notes_and_the_distribution_licence_files(sandbox_notices):
    notices = sandbox_notices[0]
    assert '/opt/java/openjdk/legal/java.base/LICENSE' in notices
    assert notices.count('/opt/java/openjdk/legal/') >= 36
    for path in ('/opt/gradle/LICENSE', '/opt/gradle/NOTICE', '/opt/maven/LICENSE', '/opt/maven/NOTICE'):
        assert path in notices


def test_the_sandbox_dockerfile_ships_the_checked_in_notices_and_the_package_list():
    text = (ROOT / 'scan-build-sandbox' / 'Dockerfile').read_text()
    assert 'COPY notices/ /opt/scan-sandbox/' in text.splitlines()
    assert '> /opt/scan-sandbox/OS_PACKAGES.txt' in text
    # after the download step, so a notice change does not repeat the downloads
    assert text.index('COPY notices/') > text.index('rm -rf /tmp/.gradle')


def test_the_application_dockerfile_drops_stale_dist_info_and_setuptools_before_the_notices_are_written():
    text = (ROOT / '.docker' / 'Dockerfile').read_text()
    final = text.split('# Final Stage', 1)[1]
    step = final[final.index('COPY .docker/prune_site_packages.py'):final.index('python scripts/third_party_notices.py app')]
    assert 'dedupe "$site" --reference /mnt/builder-site-packages' in step
    assert 'from=builder,source=/usr/local/lib/python3.13/site-packages' in step
    assert 'pip uninstall --yes setuptools wheel' in step
    assert 'absent "$site" setuptools wheel' in step
    assert final.index('COPY --from=builder /usr/local/lib/python3.13/site-packages') < final.index('prune_site_packages.py')


def test_the_dockerignore_lets_the_prune_script_into_the_build():
    assert '!.docker/prune_site_packages.py' in (ROOT / '.dockerignore').read_text().splitlines()


def test_nothing_the_application_ships_imports_setuptools_pkg_resources_or_distutils():
    """The image drops setuptools and wheel; the code that runs in it must not need them (plan PROD-02-F2-5)."""
    pattern = re.compile(r'^\s*(?:import|from)\s+(?:pkg_resources|setuptools|distutils|_distutils_hack)\b', re.M)
    offenders = []
    for directory in ('models', 'routes', 'services', 'utils'):
        for path in (ROOT / directory).rglob('*.py'):
            if pattern.search(path.read_text(encoding='utf-8', errors='replace')):
                offenders.append(str(path.relative_to(ROOT)))
    if (ROOT / 'app.py').is_file() and pattern.search((ROOT / 'app.py').read_text(encoding='utf-8')):
        offenders.append('app.py')
    assert offenders == []


# --- PROD-02-F2-5: the licence of every Go module linked into the scanners -------------------------------------------

_proxy_spec = importlib.util.spec_from_file_location('runner_go_modules_from_proxy',
                                                     ROOT / 'scripts' / 'runner_go_modules_from_proxy.py')
proxy = importlib.util.module_from_spec(_proxy_spec)
_proxy_spec.loader.exec_module(proxy)


def test_the_proxy_path_escapes_upper_case_letters_as_the_protocol_says():
    assert proxy.escape('github.com/BurntSushi/toml') == 'github.com/!burnt!sushi/toml'
    assert proxy.escape('v1.2.3+incompatible') == 'v1.2.3+incompatible'
    assert proxy.escape('v0.0.0-20200701162849-18adb9c92b9b') == 'v0.0.0-20200701162849-18adb9c92b9b'


@pytest.mark.parametrize('text, expected', [
    ('Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated '
     'documentation files (the "Software"), to deal in the Software without restriction, including without limitation the '
     'rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software.\n\n'
     'The above copyright notice and this permission notice shall be included in all copies or substantial portions of '
     'the Software.', ['MIT']),
    ('Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby '
     'granted, provided that the above copyright notice and this permission notice appear in all copies.', ['ISC']),
    ('Redistribution and use in source and binary forms, with or without modification, are permitted provided that the '
     'following conditions are met:\n1. Redistributions of source code must retain the above copyright notice.\n'
     '2. Redistributions in binary form must reproduce the above copyright notice.\n'
     '3. Neither the name of X nor the names of its contributors may be used to endorse or promote products derived '
     'from this software without specific prior written permission.', ['BSD-3-Clause']),
    ('Redistribution and use in source and binary forms, with or without modification, are permitted provided that the '
     'following conditions are met:\n1. Redistributions of source code must retain the above copyright notice.\n'
     '2. Redistributions in binary form must reproduce the above copyright notice.', ['BSD-2-Clause']),
    ('Mozilla Public License Version 2.0\n==================================\n', ['MPL-2.0']),
    ('Copyright (c) Somebody. All rights reserved. Use of this code needs the author\'s written consent.', []),
])
def test_the_licence_matcher_names_a_licence_only_by_its_fixed_phrases_and_never_guesses(text, expected):
    assert proxy.identify(text) == expected


def test_the_matcher_is_not_fooled_by_the_gpl_text_that_mentions_the_lgpl():
    gpl = 'GNU GENERAL PUBLIC LICENSE Version 3, 29 June 2007 ... use the GNU Lesser General Public License instead.'
    assert proxy.identify(gpl) == ['GPL-3.0']


def test_the_go_inventory_gives_every_module_a_licence_or_the_reason_it_has_none():
    inventory = gen.load_go_modules(ROOT)
    modules = inventory['modules']
    assert len({(m['module'], m['version']) for m in modules}) == len(modules)
    assert modules == sorted(modules, key=lambda m: (m['module'], m['version']))
    assert set(inventory['read_for']) == {'OSV-Scanner', 'Syft', 'Trivy', 'Grype'}
    for row in modules:
        assert row['programs'] and set(row['programs']) <= set(inventory['read_for']), row['module']
        if row['licence'] == 'unknown':
            assert row.get('reason'), row['module']
        else:
            assert 'unknown' not in gen.licence_ids(row['licence']), row['module']
            assert any(file['spdx'] for file in row['files']), row['module']
        for file in row['files']:
            assert ('text' in file) != ('standard' in file) or 'note' in file, (row['module'], file['name'])


def test_every_licence_text_the_go_inventory_names_is_in_the_runner_notices(runner_notices):
    notices = runner_notices[0]
    inventory = gen.load_go_modules(ROOT)
    for row in inventory['modules']:
        for file in row['files']:
            if 'text' in file:
                assert gen.read_text(ROOT / gen.GO_TEXT_DIR / f"{file['text']}.txt").strip()[:200] in notices, row['module']
        assert f"  {row['module']} {row['version']}: {row['licence']} (" in notices, row['module']
    assert '8. Licence texts of the Go modules' in notices


def test_the_mpl_modules_of_the_manifest_are_the_ones_the_source_sweep_found_under_mpl(runner_notices):
    # go_module_problems checks both directions; runner_notices carries its result
    assert runner_notices[2] == []
    inventory = gen.load_go_modules(ROOT)
    mpl = {(m['module'], m['version']) for m in inventory['modules'] if 'MPL-2.0' in gen.licence_ids(m['licence'])}
    listed = {(i['module'], v) for i in gen.load_manifest(ROOT)['runner']['go_mpl_modules']['modules'] for v in i['versions'].values()}
    assert mpl == listed


def test_a_scanner_bump_makes_the_go_inventory_stale_instead_of_silently_wrong(monkeypatch):
    real = gen.dockerfile_args(ROOT)
    monkeypatch.setattr(gen, 'dockerfile_args', lambda root: {**real, 'SYFT_VERSION': '9.9.9'})
    problems = gen.render_runner(ROOT)[2]
    assert any('runner_go_modules.json was read for Syft 1.52.0, the Dockerfile has 9.9.9' in p for p in problems)


# ---------------------------------------------------------------------------------------------------------------
# The notice rule: BSD, MIT, ISC, EDL and W3C components are reproduced with their copyright notice and licence text

@pytest.mark.parametrize('licence, required', [
    ('BSD-3-Clause', True), ('BSD-2-Clause', True), ('New BSD License', True), ('Revised BSD ; ISC', True), ('MIT', True),
    ('MIT-0', True), ('MIT-style (the krb5 NOTICE file)', True), ('The MIT License', True), ('ISC', True),
    ('BSD-3-Clause (Eclipse Distribution License v1.0) ; MIT (the SHA-1 UbcCheck code)', True),
    ('Apache-2.0 ; W3C Software Notice and License and W3C Document License (the DOM bindings)', True),
    ('Apache-2.0 | BSD-3-Clause | MIT', True), ('http://opensource.org/licenses/mit', True),
    ('http://www.opensource.org/licenses/bsd-license.php', True), ('http://www.antlr.org/license.html', True),
    ('https://jsoup.org/license', True),
    ('Apache-2.0', False), ('The Apache Software License, Version 2.0', False), ('EPL-2.0', False), ('LGPL-2.1', False),
    ('MPL-2.0 or EPL-1.0 (dual)', False), ('public domain', False), ('PSF-2.0', False), ('', False), (None, False),
])
def test_the_notice_rule_recognises_the_licences_that_must_be_reproduced(licence, required):
    assert gen.notice_text_required(licence) is required


def test_every_sandbox_archive_under_a_notice_licence_has_its_text_in_section_9(sandbox_notices):
    import json
    notices, _offer, problems = sandbox_notices
    assert problems == []
    inventory = json.loads((ROOT / 'third_party' / 'sandbox_jars.json').read_text(encoding='utf-8'))
    rules = {rule['id']: rule for rule in inventory['distribution_rules']}
    mapped = {}
    for entry in gen.load_manifest(ROOT)['sandbox']['jar_texts']:
        for name, version in entry['archives']:
            mapped.setdefault((name, version), set()).update(entry['texts'])
    section_9 = notices.split('\n9. Standard licence texts\n', 1)[1]
    checked = set()
    for row in inventory['jars']:
        licence = row['licence'] or rules.get(row.get('distribution_rule'), {}).get('licence') or ''
        if not gen.notice_text_required(licence):
            continue
        texts = mapped.get((row['name'], row['version']))
        assert texts, (row['name'], row['version'], licence)
        for text in texts:
            body = (LICENCES / text).read_text(encoding='utf-8').strip()
            assert len(body) >= gen.MIN_LICENCE_TEXT_CHARS, text
            assert f'\n{text.removesuffix(".txt")}\n' in section_9 and body in section_9, text
        checked.add((row['name'], row['version']))
    # the archives the task named, and the ones that were found with it
    for pair in (('bsh', '2.0b6'), ('org.eclipse.jgit', '5.13.5.202508271544-r'), ('org.eclipse.jgit.ssh.apache', '5.13.5.202508271544-r'),
                 ('asm', '9.8'), ('asm', '9.9.1'), ('hamcrest-core', '1.3'), ('jsch', '0.2.16'), ('kryo', '2.24.0'), ('slf4j-api', '1.7.36')):
        assert pair in checked, pair


def test_the_bsd_texts_keep_the_copyright_lines_of_their_source():
    expected = {
        'bsh-asm-1.3.6-LICENSE.txt': 'Copyright (c) 2000-2011 INRIA, France Telecom',
        'asm-LICENSE.txt': 'Copyright (c) 2000-2011 INRIA, France Telecom',
        'jgit-about.txt': 'Copyright (c) 2007, Eclipse Foundation, Inc. and its licensors.',
        'hamcrest-core-1.3-LICENSE.txt': 'Copyright (c) 2000-2006, www.hamcrest.org',
        'kryo-LICENSE.txt': 'Copyright (c) 2008, Nathan Sweet',
        'jsch-LICENSE.txt': 'Copyright (c) 2002-2015 Atsuhiko Yamanaka, JCraft,Inc.',
        'antlr4-LICENSE.txt': 'Copyright (c) 2012-2017 The ANTLR Project',
        'jmustache-LICENSE.txt': 'Copyright (c) 2010, Michael Bayne',
        'xml-apis-dom-software-LICENSE.txt': 'Copyright © 2004 World Wide Web Consortium',
    }
    for name, line in expected.items():
        assert line in (LICENCES / name).read_text(encoding='utf-8'), name
    assert 'Marc Stevens' in (LICENCES / 'jgit-about.txt').read_text(encoding='utf-8'), 'the UbcCheck MIT licence of JGit'
    for path in LICENCES.glob('*.txt'):
        assert '�' not in path.read_text(encoding='utf-8'), f'{path.name} has a character that was not decoded'


def _without_archive(manifest, name, version):
    import copy
    manifest = copy.deepcopy(manifest)
    manifest['sandbox']['jar_texts'] = [e for e in manifest['sandbox']['jar_texts'] if [name, version] not in e['archives']]
    return manifest


def test_a_sandbox_archive_under_a_notice_licence_without_its_text_fails_the_check(monkeypatch):
    manifest = _without_archive(gen.load_manifest(ROOT), 'bsh', '2.0b6')
    monkeypatch.setattr(gen, 'load_manifest', lambda root: manifest)
    notices, _offer, problems = gen.render_sandbox(ROOT)
    assert [p for p in problems if p.startswith('bsh 2.0b6 (/opt/gradle/lib/plugins/bsh-2.0b6.jar) is under a licence that must be reproduced')]
    assert len(problems) == 1, problems


def test_main_returns_1_for_a_sandbox_archive_without_its_text(monkeypatch, capsys):
    manifest = _without_archive(gen.load_manifest(ROOT), 'jsch', '0.2.16')
    monkeypatch.setattr(gen, 'load_manifest', lambda root: manifest)
    assert gen.main(['sandbox', '--check']) == 1
    assert 'jsch 0.2.16' in capsys.readouterr().err


def test_a_licence_family_archive_that_a_distribution_rule_covers_needs_its_text_too(monkeypatch):
    manifest = _without_archive(gen.load_manifest(ROOT), 'slf4j-api', '1.7.36')
    monkeypatch.setattr(gen, 'load_manifest', lambda root: manifest)
    problems = gen.render_sandbox(ROOT)[2]
    assert sum('slf4j-api 1.7.36' in p and 'must be reproduced' in p for p in problems) == 2, 'the Gradle and the Maven copy'


def test_a_jar_text_entry_for_an_archive_the_image_does_not_have_or_with_a_stub_text_is_reported(monkeypatch, tmp_path):
    import copy
    manifest = copy.deepcopy(gen.load_manifest(ROOT))
    manifest['sandbox']['jar_texts'].append({'archives': [['no-such-jar', '1.0']], 'texts': ['asm-LICENSE.txt'], 'evidence': 'test'})
    monkeypatch.setattr(gen, 'load_manifest', lambda root: manifest)
    problems = gen.render_sandbox(ROOT)[2]
    assert any('no-such-jar 1.0 is in "jar_texts" but not in' in p for p in problems)
    tree = tmp_path / 'third_party' / 'licenses'
    tree.mkdir(parents=True)
    (tree / 'stub.txt').write_text('MIT')
    assert any('too short to be a licence text' in p for p in gen._text_stub_problems(tmp_path, 'x', ['stub.txt']))


def test_the_runner_notice_carries_the_texts_of_the_bsd_and_mit_jars_of_dependency_check(runner_notices):
    notices = runner_notices[0]
    jars = {j['jar']: j for j in gen.load_manifest(ROOT)['runner']['dependency_check_jars']}
    for jar, text in (('jsoup 1.22.2', 'jsoup-LICENSE.txt'), ('packageurl-java 1.5.0', 'packageurl-java-LICENSE.txt'),
                      ('semver4j 5.8.0', 'semver4j-LICENSE.txt'), ('toml4j 0.7.2', 'toml4j-LICENSE.txt'),
                      ('jmustache 1.16', 'jmustache-LICENSE.txt'), ('minlog 1.3.1', 'kryo-LICENSE.txt')):
        assert jars[jar]['texts'] == [text] and jars[jar]['evidence'], jar
    section_7 = notices.split('\n7. Standard licence texts\n', 1)[1].split('\n8. Licence texts of the Go modules\n', 1)[0]
    for text in ('jsoup-LICENSE.txt', 'slf4j-LICENSE.txt', 'packageurl-java-LICENSE.txt', 'semver4j-LICENSE.txt', 'toml4j-LICENSE.txt',
                 'jmustache-LICENSE.txt', 'kryo-LICENSE.txt'):
        assert (LICENCES / text).read_text(encoding='utf-8').strip() in section_7, text


def test_a_runner_component_under_a_notice_licence_without_its_text_fails_the_check():
    import copy
    manifest = gen.load_manifest(ROOT)
    inventory = gen.load_go_modules(ROOT)
    assert gen.runner_text_problems(ROOT, manifest['runner'], inventory) == []

    runner = copy.deepcopy(manifest['runner'])
    next(j for j in runner['dependency_check_jars'] if j['jar'] == 'toml4j 0.7.2').pop('texts')
    assert any(p.startswith('Dependency-Check jar toml4j 0.7.2 is under MIT') for p in gen.runner_text_problems(ROOT, runner, inventory))

    runner = copy.deepcopy(manifest['runner'])
    next(c for c in runner['semgrep_wheel_libraries']['components'] if c['name'].startswith('bzip2')).pop('no_notice_required')
    assert any(p.startswith('bzip2 (libbz2) is under') for p in gen.runner_text_problems(ROOT, runner, inventory))

    runner = copy.deepcopy(manifest['runner'])
    runner['semgrep_python_texts_in_dist_info']['packages'].remove('httpx')
    assert any(p.startswith('Python package httpx 0.28.1 of Semgrep is under BSD-3-Clause')
               for p in gen.runner_text_problems(ROOT, runner, inventory))
    runner['semgrep_python_texts_in_dist_info']['packages'].append('no-such-package')
    assert any('names no-such-package, which is not in semgrep_python' in p for p in gen.runner_text_problems(ROOT, runner, inventory))

    inventory = copy.deepcopy(inventory)
    row = next(r for r in inventory['modules'] if r['licence'] == 'MIT')
    row['files'] = [{'name': 'LICENSE', 'spdx': ['Apache-2.0'], 'standard': 'Apache-2.0.txt'}]
    assert any(f"Go module {row['module']} {row['version']} is under MIT" in p
               for p in gen.runner_text_problems(ROOT, manifest['runner'], inventory))


def test_main_returns_1_for_a_runner_jar_without_its_text(monkeypatch, capsys):
    import copy
    manifest = copy.deepcopy(gen.load_manifest(ROOT))
    next(j for j in manifest['runner']['dependency_check_jars'] if j['jar'] == 'jmustache 1.16')['texts'] = []
    monkeypatch.setattr(gen, 'load_manifest', lambda root: manifest)
    assert gen.main(['runner', '--check']) == 1
    assert 'Dependency-Check jar jmustache 1.16 is under BSD-3-Clause' in capsys.readouterr().err


def test_bundled_third_party_files_have_a_notice_and_their_licence_text(app_notices):
    """OSS-01 6b: the CWE catalogue (CWE Terms of Use) and the modified Keycloak template (Apache-2.0)."""
    notices, _offer, _problems = app_notices
    manifest = gen.load_manifest(ROOT)
    by_path = {entry['path']: entry for entry in manifest['bundled_files']}
    assert set(by_path) == {'services/data/cwe_catalog.json', 'keycloak-theme/theme/secops/login/template.ftl'}
    assert gen.bundled_file_problems(ROOT, manifest) == []
    # The application image carries the theme JAR and not the theme sources (COMPOSE-01 K2), and its build runs this
    # script with --strict: the entry names the JAR (`shipped_as`), so the notice is written in the image too, and a build
    # that lost the JAR fails instead of shipping the template without its notice.
    keycloak = by_path['keycloak-theme/theme/secops/login/template.ftl']
    assert keycloak['shipped_as'] == 'deploy/compose/keycloak/login-theme.jar'
    assert not keycloak.get('optional')
    assert not by_path['services/data/cwe_catalog.json'].get('optional')
    for entry in by_path.values():
        assert f"Where:     {entry['path']}" in notices
    section_7 = notices.split('7. Standard licence texts', 2)[-1]
    cwe = (ROOT / 'third_party' / 'licenses' / 'CWE-Terms-of-Use.txt').read_text(encoding='utf-8')
    assert 'Copyright \u00a9 2006\u20132026, The MITRE Corporation' in cwe
    assert 'reproduce MITRE\u2019s copyright designation and this license in any such copy' in cwe
    assert cwe.rstrip('\n') in section_7 and 'Source: https://cwe.mitre.org/about/termsofuse.html' in section_7
    assert '\nApache-2.0\n' in section_7


def test_a_bundled_file_missing_from_the_tree_is_reported(tmp_path):
    problems = gen.bundled_file_problems(tmp_path, gen.load_manifest(ROOT))
    assert any('services/data/cwe_catalog.json' in p and 'not in the tree' in p for p in problems)


def test_the_keycloak_template_is_found_in_the_image_through_the_theme_jar(tmp_path):
    """COMPOSE-01 K2: the image has deploy/compose/keycloak/login-theme.jar and no keycloak-theme/; the notice follows."""
    manifest = gen.load_manifest(ROOT)
    entry = next(e for e in manifest['bundled_files'] if e['path'] == 'keycloak-theme/theme/secops/login/template.ftl')
    problems = gen.bundled_file_problems(tmp_path, manifest)
    assert any(entry['path'] in p and 'not in the tree' in p for p in problems), 'neither the source nor the JAR'
    jar = tmp_path / entry['shipped_as']
    jar.parent.mkdir(parents=True)
    jar.write_bytes(b'PK')
    assert gen.bundled_file_location(tmp_path, entry) == entry['shipped_as']
    assert not any(entry['path'] in p for p in gen.bundled_file_problems(tmp_path, manifest))
    assert gen.bundled_file_location(ROOT, entry) == entry['path'], 'the repository names the source file'


# ---------------------------------------------------------------------------------------------------------------
# OSS-01 R-03: the product is AGPL-3.0-only, and the notices say so instead of speaking of a licence agreement

# The US spelling is not listed: third-party licence texts the notices reproduce use it ("license agreement").
_CLOSED_PRODUCT_PHRASES = ('licence agreement', 'support contract', 'the vendor at the address')
_PRODUCT_LICENCE = 'GNU Affero General Public License, version 3 only'


def _flat(text):
    return re.sub(r'\s+', ' ', text).lower()


def test_pyproject_names_the_product_licence():
    project = tomllib.loads((ROOT / 'pyproject.toml').read_text(encoding='utf-8'))['project']
    assert project['license'] == 'AGPL-3.0-only'


def test_the_generator_has_no_closed_product_wording():
    flat = _flat((ROOT / 'scripts' / 'third_party_notices.py').read_text(encoding='utf-8'))
    for phrase in _CLOSED_PRODUCT_PHRASES:
        assert phrase not in flat, phrase


@pytest.mark.parametrize('folder', ['scan-runner', 'scan-build-sandbox'])
@pytest.mark.parametrize('name', ['THIRD_PARTY_NOTICES.txt', 'WRITTEN_OFFER.txt'])
def test_the_checked_in_notices_have_no_closed_product_wording(folder, name):
    flat = _flat((ROOT / folder / 'notices' / name).read_text(encoding='utf-8'))
    for phrase in _CLOSED_PRODUCT_PHRASES:
        assert phrase not in flat, (folder, name, phrase)


def test_the_app_notices_have_no_closed_product_wording(app_notices):
    notices, offer, _problems = app_notices
    for text in (notices, offer):
        flat = _flat(text)
        for phrase in _CLOSED_PRODUCT_PHRASES:
            assert phrase not in flat, phrase


def test_every_notices_file_states_the_licence_of_the_product(app_notices, runner_notices):
    sandbox = gen.render_sandbox(ROOT)
    for notices, offer, _problems in (app_notices, runner_notices, sandbox):
        flat = _flat(notices)
        assert _flat(_PRODUCT_LICENCE) in flat and 'agpl-3.0-only' in flat
        assert 'the file license and its copyright notice is the file notice' in flat
        assert _flat(_PRODUCT_LICENCE) in _flat(offer)


def test_the_written_offer_keeps_its_obligations_and_names_where_to_ask(app_notices, runner_notices):
    _notices, app_offer, _problems = app_notices
    for offer in (app_offer, runner_notices[1], gen.render_sandbox(ROOT)[1]):
        flat = _flat(offer)
        assert 'the offer is valid for three years from the day you received this image, for anyone who holds a copy of it' in flat
        assert 'you can replace' in flat or 'so you can replace' in flat
    # OSS-01 S16: the offer names a real contact inside the image, not a pointer to a file outside it.
    manifest = gen.load_manifest(ROOT)
    for offer in (app_offer, runner_notices[1], gen.render_sandbox(ROOT)[1]):
        assert _flat(gen.resolve_contact(manifest)) in _flat(offer)
        assert _flat(gen.DEFAULT_CONTACT) not in _flat(offer)
        assert 'file notice of its source repository' not in _flat(offer)


def test_a_contact_passed_to_the_app_build_replaces_the_default():
    offer = gen.render_app(ROOT, contact='the project maintainer at contact@example.invalid')[1]
    flat = _flat(offer)
    assert 'ask the project maintainer at contact@example.invalid.' in flat
    assert _flat(gen.DEFAULT_CONTACT) not in flat


# ---------------------------------------------------------------------------------------------------------------
# OSS-01 S16, S14, S19: a real contact in every written offer, the licence text "next to this file", the CWE terms

def test_the_manifest_carries_the_public_contact_address_and_the_offer_uses_it():
    contact = gen.load_manifest(ROOT)['product']['contact']
    assert re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+', contact), 'one e-mail address'
    sentence = gen.resolve_contact(gen.load_manifest(ROOT))
    assert contact in sentence and 'naming the product, the version and the component' in sentence
    assert gen.resolve_contact({}) == gen.DEFAULT_CONTACT, 'a manifest without an address keeps the pointer'
    assert gen.resolve_contact({'product': {'contact': ''}}, '   ') == gen.DEFAULT_CONTACT


def test_a_contact_passed_to_the_runner_and_sandbox_builds_replaces_the_default():
    given = 'the project maintainer at contact@example.invalid'
    for offer in (gen.render_runner(ROOT, contact=given)[1], gen.render_sandbox(ROOT, contact=given)[1]):
        flat = _flat(offer)
        assert 'ask the project maintainer at contact@example.invalid.' in flat
        assert _flat(gen.resolve_contact(gen.load_manifest(ROOT))) not in flat


def test_main_passes_the_contact_to_the_runner_and_sandbox_output(tmp_path):
    for image in ('runner', 'sandbox'):
        out = tmp_path / image
        assert gen.main([image, '--contact', 'the project maintainer at contact@example.invalid', '--output-dir', str(out)]) == 0
        assert 'contact@example.invalid' in (out / 'WRITTEN_OFFER.txt').read_text(encoding='utf-8')


def test_the_product_licence_note_says_the_licence_text_is_next_to_the_notices_file(app_notices, runner_notices):
    """The Dockerfiles copy LICENSE and NOTICE beside THIRD_PARTY_NOTICES.txt (/app, /opt/scan-runner, /opt/scan-sandbox)."""
    assert 'both next to this file and in the root of its source repository' in _flat(gen.PRODUCT_LICENCE_NOTE)
    for notices, _offer, _problems in (app_notices, runner_notices, gen.render_sandbox(ROOT)):
        assert 'both next to this file and in the root of its source repository' in _flat(notices)


def test_the_app_notices_carry_the_cwe_terms_and_the_mitre_copyright_line(app_notices):
    """S19: MITRE asks that its copyright designation and the terms are reproduced in any copy of CWE content."""
    notices, _offer, _problems = app_notices
    entry = next(e for e in gen.load_manifest(ROOT)['bundled_files'] if e['path'] == 'services/data/cwe_catalog.json')
    assert 'Copyright (c) 2006-2026, The MITRE Corporation' in entry['copyright']
    assert 'Copyright: Copyright (c) 2006-2026, The MITRE Corporation.' in notices
    terms = (ROOT / 'third_party' / 'licenses' / 'CWE-Terms-of-Use.txt').read_text(encoding='utf-8')
    assert terms.rstrip('\n') in notices, 'the full terms, not a link'
    assert 'Copyright \u00a9 2006\u20132026, The MITRE Corporation' in notices
    catalogue = json.loads((ROOT / 'services' / 'data' / 'cwe_catalog.json').read_text(encoding='utf-8'))
    assert 'Copyright (c) 2006-2026, The MITRE Corporation' in catalogue['attribution']
    assert 'CWE Terms of Use' in catalogue['attribution']


# ---------------------------------------------------------------------------------------------------------------
# the product's Keycloak image (.docker/keycloak.Dockerfile): read from the server image while it is built

def _rpm_header(**tags):
    """A package header as the RPM database keeps it: counts, 16-byte index entries, NUL-terminated strings."""
    index, data = b'', b''
    numbers = {name: tag for tag, name in gen.RPM_TAGS.items()}
    for name, value in tags.items():
        index += struct.pack('>IIII', numbers[name], 6, len(data), 1)
        data += value.encode() + b'\0'
    return struct.pack('>II', len(tags), len(data)) + index + data


def _server_image(root):
    home = root / 'opt' / 'keycloak'
    (home / 'lib' / 'lib' / 'main').mkdir(parents=True)
    (home / 'lib' / 'quarkus').mkdir()
    (home / 'version.txt').write_text('Keycloak - Version 26.8.4\n', encoding='utf-8')
    for name, files in {
        'lib/lib/main/org.example.stated-1.0.jar': {'META-INF/MANIFEST.MF': 'Bundle-License: LGPL-2.1-or-later;link="https\r\n ://example.org"\r\n',
                                                    'META-INF/LICENSE.txt': 'text'},
        'lib/lib/main/org.example.maven-2.0.jar': {
            'META-INF/maven/org.example/maven/pom.xml': '<licenses><license><name>Apache-2.0</name></license></licenses>'},
        'lib/lib/main/org.example.silent-3.0.jar': {'a/License.class': ''},
        'lib/quarkus/generated-bytecode.jar': {'x': ''},
    }.items():
        with zipfile.ZipFile(home / name, 'w') as jar:
            for entry, text in files.items():
                jar.writestr(entry, text)
    (root / 'var' / 'lib' / 'rpm').mkdir(parents=True)
    database = sqlite3.connect(root / 'var' / 'lib' / 'rpm' / 'rpmdb.sqlite')
    database.execute('CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB)')
    for header in (_rpm_header(name='bash', version='5.1.8', release='9.el9', licence='GPLv3+', arch='x86_64', source='bash-5.1.8-9.el9.src.rpm'),
                   _rpm_header(name='gpg-pubkey', version='1', release='2')):
        database.execute('INSERT INTO Packages (blob) VALUES (?)', (header,))
    database.commit()
    database.close()
    return root


def test_the_keycloak_notices_list_what_is_in_the_server_image(tmp_path):
    out = tmp_path / 'out'
    assert gen.main(['keycloak', '--image-root', str(_server_image(tmp_path / 'image')), '--output-dir', str(out)]) == 0
    archives = (out / 'JAVA_ARCHIVES.txt').read_text(encoding='utf-8').splitlines()[1:]
    assert archives == [
        'lib/lib/main/org.example.maven-2.0.jar\tApache-2.0\t-',
        'lib/lib/main/org.example.silent-3.0.jar\tnot stated in the archive\t-',
        'lib/lib/main/org.example.stated-1.0.jar\tLGPL-2.1-or-later;link="https://example.org"\tMETA-INF/LICENSE.txt']
    assert (out / 'OS_PACKAGES.txt').read_text(encoding='utf-8').splitlines()[1:] == [
        'bash\t5.1.8-9.el9\tx86_64\tGPLv3+\tbash-5.1.8-9.el9.src.rpm']
    notices = (out / 'THIRD_PARTY_NOTICES.txt').read_text(encoding='utf-8')
    for text in ('This image is Keycloak 26.8.4', 'keycloak.v2 template.ftl', '[LICENSE-ibm-plex-sans]',
                 'Apache License', _PRODUCT_LICENCE):
        assert text in notices, text
    offer = _flat((out / 'WRITTEN_OFFER.txt').read_text(encoding='utf-8'))
    assert 'java archives of keycloak: 3,' in offer and 'operating system packages and the java runtime: 1,' in offer
    assert not [p for p in _CLOSED_PRODUCT_PHRASES if p in offer + _flat(notices)]


def test_an_empty_list_stops_the_keycloak_image_build(tmp_path, capsys):
    image = _server_image(tmp_path / 'image')
    for jar in (image / 'opt' / 'keycloak' / 'lib' / 'lib' / 'main').glob('*.jar'):
        jar.unlink()
    assert gen.main(['keycloak', '--image-root', str(image), '--output-dir', str(tmp_path / 'out')]) == 1
    assert 'no Java archives found' in capsys.readouterr().err


def test_the_keycloak_dockerfile_writes_the_notices_into_the_image():
    text = (ROOT / '.docker' / 'keycloak.Dockerfile').read_text(encoding='utf-8')
    assert 'third_party_notices.py keycloak --image-root /image' in text
    assert 'COPY --from=parts /licenses/ /licenses/' in text
