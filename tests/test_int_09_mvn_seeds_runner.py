"""INT-09-MVN-SEEDS step 1: an incomplete feed-mode Trivy scan names the parent POMs and BOMs the Maven repository lacks.

Trivy's warning carries no coordinate, so the runner reads the checked-out repository's own `pom.xml` files (bounded,
no symlink, no DTD) and compares each first-level `<parent>` and `scope=import type=pom` entry, with the properties of the
POM and of its in-repository ancestors replaced, with the local Maven repository (`$HOME/.m2/repository`). Checked here:

- which coordinates are listed (parent, imported BOM, through own and ancestor properties; the repository's own POMs are
  not missing; one that is present in the Maven repository is not missing; one that is not a plain coordinate is dropped);
- when the keys exist at all (Trivy filesystem scan, a warning, a repository directory, something missing);
- the bounds (200 files, 20 labels, no symlink, no DTD, an unreadable file ends the walk, the exit code is the scan's);
- the upload form (JSON text of the list, a number for the total, under 16 KiB) and the constants the Job manifest shares.
"""
import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.test_int_09_mvn_incomplete import WARNING, _fake_binary, _runner, _upload  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
BOOT_PARENT = 'org.springframework.boot:spring-boot-starter-parent:3.3.4'
QUARKUS_BOM = 'io.quarkus.platform:quarkus-bom:3.15.1'


def pom(parent=None, props=None, imports=(), group='com.acme', artifact='app', version='1.0', extra=''):
    """A pom.xml; `parent` and each import are `group:artifact:version` text (a `${...}` is allowed in any part)."""
    lines = ['<?xml version="1.0" encoding="UTF-8"?>', '<project xmlns="http://maven.apache.org/POM/4.0.0">']
    if parent:
        g, a, v = parent.split(':')
        lines.append(f'<parent><groupId>{g}</groupId><artifactId>{a}</artifactId><version>{v}</version></parent>')
    if group:
        lines.append(f'<groupId>{group}</groupId>')
    lines.append(f'<artifactId>{artifact}</artifactId>')
    if version:
        lines.append(f'<version>{version}</version>')
    if props:
        lines.append('<properties>' + ''.join(f'<{k}>{v}</{k}>' for k, v in props.items()) + '</properties>')
    if imports:
        lines.append('<dependencyManagement><dependencies>')
        for text in imports:
            g, a, v = text.split(':')
            lines.append(f'<dependency><groupId>{g}</groupId><artifactId>{a}</artifactId><version>{v}</version>'
                         '<type>pom</type><scope>import</scope></dependency>')
        lines.append('</dependencies></dependencyManagement>')
    lines.append(extra)
    lines.append('</project>')
    return '\n'.join(lines)


class Env:
    """A checked-out repository (`src`), a HOME with a Maven repository, and the runner pointed at both."""

    def __init__(self, tmp_path, monkeypatch, repository=True):
        self.tmp_path = tmp_path
        self.src = tmp_path / 'src'
        self.src.mkdir()
        self.home = tmp_path / 'home'
        self.repository = self.home / '.m2' / 'repository'
        if repository:
            self.repository.mkdir(parents=True)
        else:
            self.home.mkdir()
        monkeypatch.setenv('HOME', str(self.home))
        self.monkeypatch = monkeypatch
        self.runner = _runner()
        monkeypatch.setattr(self.runner, 'SOURCE_PATH', str(self.src))

    def write(self, relative, text):
        path = self.src / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')
        return path

    def hold(self, coordinate):
        """Put `group:artifact:version` into the Maven repository at its Maven path."""
        group, artifact, version = coordinate.split(':')
        path = self.repository.joinpath(*group.split('.'), artifact, version, f'{artifact}-{version}.pom')
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('<project/>', encoding='utf-8')

    def scan(self, scanner='Trivy', warning=True, argv=None):
        script = '#!/bin/sh\n' + (f'echo "{WARNING}" >&2\n' if warning else 'echo "INFO fine" >&2\n') + 'exit 0\n'
        _fake_binary(self.tmp_path, 'trivy', script, self.monkeypatch)
        reports = self.tmp_path / 'reports'
        files = {'report': reports / 'report.json', 'exit': reports / 'report.exit-code', 'meta': reports / 'task.json'}
        rc = self.runner.run_scanner(
            ['--scanner', scanner, '--report-kind', 'report', '--report', str(files['report']),
             '--exit-file', str(files['exit']), '--meta-file', str(files['meta']), '--attempt', '1', '--',
             *(argv or ['fs', '--format', 'json', '--output', str(files['report']), str(self.src)])])
        return rc, json.loads(files['meta'].read_text(encoding='utf-8'))

    def missing(self):
        """`maven_missing_parents` called directly: (labels, total)."""
        sdu = self.runner._load_scanner_data_update()
        return self.runner.maven_missing_parents([str(self.src)], str(self.repository), sdu)


@pytest.fixture
def env(tmp_path, monkeypatch):
    return Env(tmp_path, monkeypatch)


# -- what is listed ---------------------------------------------------------------------------------------------------

def test_a_parent_and_an_imported_bom_through_an_own_property_are_listed_sorted(env):
    env.write('pom.xml', pom(parent=BOOT_PARENT, props={'quarkus.platform.version': '3.15.1'},
                             imports=['io.quarkus.platform:quarkus-bom:${quarkus.platform.version}']))
    rc, meta = env.scan()
    assert rc == 0
    assert meta['maven_missing_parents'] == [QUARKUS_BOM, BOOT_PARENT]
    assert meta['maven_missing_parents_total'] == 2
    assert meta['maven_versions_unresolved'] == 1           # the existing count is untouched


def test_a_parent_the_repository_holds_is_not_listed(env):
    env.write('pom.xml', pom(parent=BOOT_PARENT, props={'quarkus.platform.version': '3.15.1'},
                             imports=['io.quarkus.platform:quarkus-bom:${quarkus.platform.version}']))
    env.hold(BOOT_PARENT)
    _rc, meta = env.scan()
    assert meta['maven_missing_parents'] == [QUARKUS_BOM]
    assert meta['maven_missing_parents_total'] == 1


def test_a_multi_module_root_is_not_missing_but_its_own_parent_is(env):
    env.write('pom.xml', pom(parent=BOOT_PARENT, artifact='root', version='2.0'))
    env.write('a/pom.xml', pom(parent='com.acme:root:2.0', artifact='a', group=None, version=None))
    env.write('b/pom.xml', pom(parent='com.acme:root:2.0', artifact='b', group=None, version=None))
    labels, total = env.missing()
    assert labels == [BOOT_PARENT] and total == 1


def test_an_import_version_that_is_a_property_of_the_in_repository_root_resolves(env):
    env.write('pom.xml', pom(artifact='root', version='2.0', props={'bom.version': '7.1'}))
    env.write('service/pom.xml', pom(parent='com.acme:root:2.0', artifact='service', group=None, version=None,
                                     imports=['org.example:example-bom:${bom.version}']))
    labels, total = env.missing()
    assert labels == ['org.example:example-bom:7.1'] and total == 1


def test_a_property_two_ancestors_up_resolves_and_a_child_overrides_its_ancestor(env):
    env.write('pom.xml', pom(artifact='root', version='2.0', props={'bom.version': '1', 'other.version': '9'}))
    env.write('mid/pom.xml', pom(parent='com.acme:root:2.0', artifact='mid', group=None, version=None))
    env.write('mid/leaf/pom.xml', pom(parent='com.acme:mid:2.0', artifact='leaf', group=None, version=None,
                                      props={'bom.version': '5'},
                                      imports=['org.example:a-bom:${bom.version}', 'org.example:b-bom:${other.version}']))
    labels, _total = env.missing()
    assert labels == ['org.example:a-bom:5', 'org.example:b-bom:9']


def test_a_version_defined_by_the_pom_itself_and_project_version_resolve(env):
    env.write('pom.xml', pom(artifact='root', version='${revision}', props={'revision': '4.2'},
                             imports=['com.acme:own-bom:${project.version}']))
    env.write('child/pom.xml', pom(parent='com.acme:root:${revision}', artifact='child', group=None, version=None,
                                   props={'revision': '4.2'}))
    labels, total = env.missing()
    # The root's own coordinate (com.acme:root:4.2) is the child's parent: not missing; the BOM takes the root's version.
    assert labels == ['com.acme:own-bom:4.2'] and total == 1


def test_a_bom_that_is_one_of_the_repositories_own_poms_is_not_listed(env):
    env.write('pom.xml', pom(artifact='root', imports=['com.acme:bom:1.0']))
    env.write('bom/pom.xml', pom(artifact='bom', version='1.0'))
    assert env.missing() == ([], 0)


def test_only_import_scope_pom_type_entries_count(env):
    entries = ('<dependencyManagement><dependencies>'
               '<dependency><groupId>org.x</groupId><artifactId>plain</artifactId><version>1</version></dependency>'
               '<dependency><groupId>org.x</groupId><artifactId>jar-import</artifactId><version>1</version>'
               '<scope>import</scope></dependency>'
               '<dependency><groupId>org.x</groupId><artifactId>pom-compile</artifactId><version>1</version>'
               '<type>pom</type></dependency>'
               '</dependencies></dependencyManagement>')
    env.write('pom.xml', pom(extra=entries))
    assert env.missing() == ([], 0)


@pytest.mark.parametrize('parent', [
    'org.example:lib:${no.such.property}',
    'org.example:lib:[1.0,2.0)',
    'org.example:lib:1..2',
    'org.example:li/b:1.0',
    'org..example:lib:1.0',
])
def test_a_coordinate_that_is_not_plain_is_dropped_and_only_logged(env, parent, capsys):
    env.write('pom.xml', pom(parent=parent))
    rc, meta = env.scan()
    assert rc == 0
    assert 'maven_missing_parents' not in meta and 'maven_missing_parents_total' not in meta
    assert 'not plain coordinates' in capsys.readouterr().err


def test_a_dropped_coordinate_does_not_hide_a_valid_one(env):
    env.write('pom.xml', pom(parent='org.example:lib:${nope}', imports=['org.example:bom:1.0']))
    labels, total = env.missing()
    assert labels == ['org.example:bom:1.0'] and total == 1


def test_the_same_coordinate_in_two_poms_is_listed_once(env):
    env.write('a/pom.xml', pom(parent=BOOT_PARENT, artifact='a'))
    env.write('b/pom.xml', pom(parent=BOOT_PARENT, artifact='b'))
    assert env.missing() == ([BOOT_PARENT], 1)


# -- when the keys exist ----------------------------------------------------------------------------------------------

def test_no_warning_means_no_keys(env):
    env.write('pom.xml', pom(parent=BOOT_PARENT))
    _rc, meta = env.scan(warning=False)
    assert 'maven_missing_parents' not in meta and 'maven_missing_parents_total' not in meta


def test_trivy_image_gets_no_keys(env):
    env.write('pom.xml', pom(parent=BOOT_PARENT))
    _rc, meta = env.scan(scanner='Trivy Image', argv=['image', 'registry.example/app:1'])
    assert meta['maven_versions_unresolved'] == 1
    assert 'maven_missing_parents' not in meta


def test_no_repository_directory_means_no_keys(tmp_path, monkeypatch):
    env = Env(tmp_path, monkeypatch, repository=False)
    env.write('pom.xml', pom(parent=BOOT_PARENT))
    _rc, meta = env.scan()
    assert meta['maven_versions_unresolved'] == 1
    assert 'maven_missing_parents' not in meta and 'maven_missing_parents_total' not in meta


def test_every_parent_present_means_no_keys(env):
    env.write('pom.xml', pom(parent=BOOT_PARENT, imports=[QUARKUS_BOM]))
    env.hold(BOOT_PARENT)
    env.hold(QUARKUS_BOM)
    _rc, meta = env.scan()
    assert 'maven_missing_parents' not in meta and 'maven_missing_parents_total' not in meta


def test_without_a_target_in_the_argv_the_working_directory_is_read(env, monkeypatch):
    env.write('pom.xml', pom(parent=BOOT_PARENT))
    monkeypatch.chdir(env.src)
    _rc, meta = env.scan(argv=['fs', '--format', 'json', '--output', str(env.tmp_path / 'reports' / 'report.json')])
    assert meta['maven_missing_parents'] == [BOOT_PARENT]


def test_only_arguments_inside_the_source_path_are_targets(env):
    runner = env.runner
    src = str(env.src)
    argv = ['fs', '--output', '/workspace/reports/r.json', '--cache-dir', '/tmp/cache', '--skip-dirs', '/workspace/reports',
            src + '/a', src, src + 'x/b']
    assert runner.maven_scan_targets(argv) == [src + '/a', src]
    assert runner.maven_scan_targets(['fs', '/elsewhere']) == ['.']


def test_a_scope_path_limits_the_walk_to_that_directory(env):
    env.write('in/pom.xml', pom(parent='org.in:parent:1'))
    env.write('out/pom.xml', pom(parent='org.out:parent:1'))
    _rc, meta = env.scan(argv=['fs', str(env.src / 'in')])
    assert meta['maven_missing_parents'] == ['org.in:parent:1']


# -- bounds -----------------------------------------------------------------------------------------------------------

def test_at_most_200_poms_are_read_and_at_most_20_labels_travel(env, monkeypatch):
    for index in range(250):
        # The first 21 files name 21 different parents; 21..199 repeat one; 200..249 would add 50 more if they were read.
        version = f'1.{index}' if index < 21 else ('1.0' if index < 200 else f'9.{index}')
        env.write(f'm{index:03d}/pom.xml', pom(parent=f'org.example:lib:{version}', artifact=f'm{index}'))
    real_open, opened = os.open, []

    def counting_open(path, *args, **kwargs):
        if str(path).endswith('pom.xml'):
            opened.append(str(path))
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(os, 'open', counting_open)
    rc, meta = env.scan()
    assert rc == 0
    assert len(opened) == 200
    assert len(meta['maven_missing_parents']) == 20
    assert meta['maven_missing_parents'] == sorted(f'org.example:lib:1.{i}' for i in range(21))[:20]
    assert meta['maven_missing_parents_total'] == 21
    assert not any(label.startswith('org.example:lib:9.') for label in meta['maven_missing_parents'])


def test_a_symlinked_pom_and_a_symlinked_directory_are_not_followed(env):
    outside = env.tmp_path / 'outside'
    outside.mkdir()
    (outside / 'pom.xml').write_text(pom(parent='org.outside:dir-parent:1'), encoding='utf-8')
    (outside / 'file.xml').write_text(pom(parent='org.outside:file-parent:1'), encoding='utf-8')
    (env.src / 'linked-dir').symlink_to(outside, target_is_directory=True)
    (env.src / 'linked-file').mkdir()
    (env.src / 'linked-file' / 'pom.xml').symlink_to(outside / 'file.xml')
    env.write('real/pom.xml', pom(parent='org.real:parent:1'))
    assert env.missing() == (['org.real:parent:1'], 1)


def test_a_scope_target_that_is_a_symlink_to_a_directory_outside_the_source_tree_is_not_walked(env, monkeypatch, capsys):
    outside = env.tmp_path / 'outside'
    outside.mkdir()
    (outside / 'pom.xml').write_text(pom(parent='org.outside:parent:1'), encoding='utf-8')
    (env.src / 'link').symlink_to(outside, target_is_directory=True)
    walked = []
    real_walk = os.walk

    def recording_walk(top, *args, **kwargs):
        walked.append(str(top))
        return real_walk(top, *args, **kwargs)

    monkeypatch.setattr(os, 'walk', recording_walk)
    sdu = env.runner._load_scanner_data_update()
    assert env.runner._read_poms([str(env.src / 'link')], sdu) == []
    assert walked == []
    # a target path that is not itself a link but resolves outside the tree (a link further up) is refused as well
    (env.src / 'real').mkdir()
    (env.src / 'real' / 'inner').symlink_to(outside, target_is_directory=True)
    assert env.runner._read_poms([str(env.src / 'real' / 'inner')], sdu) == []
    assert walked == []
    err = capsys.readouterr().err
    assert 'skipped' in err
    assert str(outside) not in err and 'org.outside' not in err
    # a normal target still works
    env.write('ok/pom.xml', pom(parent='org.ok:parent:1'))
    assert len(env.runner._read_poms([str(env.src / 'ok')], sdu)) == 1
    assert walked == [str(env.src / 'ok')]


def test_hidden_build_and_dependency_directories_are_not_entered(env):
    for name in ('.git', '.hidden', 'node_modules', 'target', 'build'):
        env.write(f'{name}/pom.xml', pom(parent=f'org.skipped:{name.strip(".")}:1'))
    env.write('src/pom.xml', pom(parent='org.real:parent:1'))
    assert env.missing() == (['org.real:parent:1'], 1)


def test_the_walk_stops_12_levels_below_the_target(env):
    deep = '/'.join(f'd{i}' for i in range(12))            # d0 .. d11: a directory 12 levels down
    too_deep = deep + '/d12'
    env.write(f'{deep}/pom.xml', pom(parent='org.deep:twelve:1'))
    env.write(f'{too_deep}/pom.xml', pom(parent='org.deep:thirteen:1'))
    assert env.missing() == (['org.deep:twelve:1'], 1)


def test_a_pom_with_a_doctype_is_skipped_and_the_rest_is_read(env):
    bomb = ('<?xml version="1.0"?><!DOCTYPE project [<!ENTITY a "aaaa">]><project><parent><groupId>org.x</groupId>'
            '<artifactId>bomb</artifactId><version>&a;</version></parent></project>')
    env.write('a/pom.xml', bomb)
    env.write('b/pom.xml', pom(parent='org.real:parent:1'))
    assert env.missing() == (['org.real:parent:1'], 1)


def test_a_document_that_is_not_a_pom_is_skipped(env):
    env.write('a/pom.xml', '<html><body>nope</body></html>')
    env.write('b/pom.xml', 'not xml at all')
    env.write('c/pom.xml', pom(parent='org.real:parent:1'))
    assert env.missing() == (['org.real:parent:1'], 1)


@pytest.mark.skipif(os.geteuid() == 0, reason='root reads a file with mode 000')
def test_an_unreadable_file_ends_the_walk_without_an_exception_and_the_exit_code_stays(env):
    env.write('a/pom.xml', pom(parent='org.first:parent:1'))
    locked = env.write('b/pom.xml', pom(parent='org.locked:parent:1'))
    env.write('c/pom.xml', pom(parent='org.after:parent:1'))
    locked.chmod(0)
    try:
        rc, meta = env.scan()
    finally:
        locked.chmod(0o644)
    assert rc == 0 and meta['exit_code'] == 0
    assert meta['maven_missing_parents'] == ['org.first:parent:1']        # what the walk had before it stopped


def test_a_failure_while_collecting_never_changes_the_scan(env, monkeypatch):
    env.write('pom.xml', pom(parent=BOOT_PARENT))

    def boom(*_args):
        raise RuntimeError('boom')

    monkeypatch.setattr(env.runner, 'maven_missing_parents', boom)
    rc, meta = env.scan()
    assert rc == 0 and meta['exit_code'] == 0
    assert meta['maven_versions_unresolved'] == 1
    assert 'maven_missing_parents' not in meta


def test_a_failing_scan_keeps_its_exit_code(env):
    env.write('pom.xml', pom(parent=BOOT_PARENT))
    _fake_binary(env.tmp_path, 'trivy', f'#!/bin/sh\necho "{WARNING}" >&2\nexit 5\n', env.monkeypatch)
    reports = env.tmp_path / 'reports'
    rc = env.runner.run_scanner(['--scanner', 'Trivy', '--report-kind', 'report', '--report', str(reports / 'r.json'),
                                 '--exit-file', str(reports / 'r.exit'), '--meta-file', str(reports / 'm.json'),
                                 '--attempt', '1', '--', 'fs', str(env.src)])
    meta = json.loads((reports / 'm.json').read_text(encoding='utf-8'))
    assert rc == 0 and meta['exit_code'] == 5 and (reports / 'r.exit').read_text() == '5'


# -- upload-report ----------------------------------------------------------------------------------------------------

def _field(body, name):
    marker = f'name="{name}"\r\n\r\n'
    start = body.index(marker) + len(marker)
    return body[start:body.index('\r\n', start)]


def test_upload_report_sends_the_list_as_json_text_and_the_total_as_a_number(tmp_path, monkeypatch):
    body = _upload(_runner(), tmp_path, monkeypatch,
                   {'exit_code': 0, 'scanner_version': '0.74.0', 'maven_versions_unresolved': 4,
                    'maven_missing_parents': [QUARKUS_BOM, BOOT_PARENT], 'maven_missing_parents_total': 7})
    assert json.loads(_field(body, 'maven_missing_parents')) == [QUARKUS_BOM, BOOT_PARENT]
    assert _field(body, 'maven_missing_parents_total') == '7'
    assert 'name="maven_versions_unresolved"\r\n\r\n4\r\n' in body


def test_upload_report_sends_neither_field_without_the_meta_keys(tmp_path, monkeypatch):
    body = _upload(_runner(), tmp_path, monkeypatch,
                   {'exit_code': 0, 'scanner_version': '0.74.0', 'maven_versions_unresolved': 4})
    assert 'maven_missing_parents' not in body


def test_upload_report_sends_nothing_for_an_empty_or_malformed_list(tmp_path, monkeypatch):
    for value in ([], 'org:a:1', [7, None], {'a': 1}):
        body = _upload(_runner(), tmp_path, monkeypatch,
                       {'exit_code': 0, 'scanner_version': '0.74.0', 'maven_missing_parents': value,
                        'maven_missing_parents_total': 3})
        assert 'maven_missing_parents' not in body


def test_upload_report_counts_at_least_what_it_sends(tmp_path, monkeypatch):
    body = _upload(_runner(), tmp_path, monkeypatch,
                   {'exit_code': 0, 'scanner_version': '0.74.0', 'maven_missing_parents': ['a:b:1', 'a:c:1'],
                    'maven_missing_parents_total': 'many'})
    assert _field(body, 'maven_missing_parents_total') == '2'


def test_the_form_stays_under_16_kib_with_20_maximal_labels(tmp_path, monkeypatch):
    sdu = _runner()._load_scanner_data_update()
    labels = [f'{"g" * 200}:{"a" * 190}{index:010d}:{"1" * 90}{index:010d}' for index in range(20)]
    assert all(len(label) <= 503 and sdu.maven_coordinate(*label.split(':')) for label in labels)
    body = _upload(_runner(), tmp_path, monkeypatch,
                   {'exit_code': 0, 'scanner_version': '0.74.0', 'maven_missing_parents': labels,
                    'maven_missing_parents_total': 20})
    value = _field(body, 'maven_missing_parents')
    assert json.loads(value) == labels
    assert len(value.encode()) < 16 * 1024


def test_a_label_over_503_characters_is_not_sent(tmp_path, monkeypatch):
    body = _upload(_runner(), tmp_path, monkeypatch,
                   {'exit_code': 0, 'scanner_version': '0.74.0',
                    'maven_missing_parents': ['a' * 504, 'org.example:lib:1'], 'maven_missing_parents_total': 2})
    assert json.loads(_field(body, 'maven_missing_parents')) == ['org.example:lib:1']


def test_a_run_through_run_scanner_and_upload_report_carries_the_labels_end_to_end(env):
    env.write('pom.xml', pom(parent=BOOT_PARENT, imports=[QUARKUS_BOM]))
    _rc, meta = env.scan()
    mp = env.monkeypatch
    body = _upload(env.runner, env.tmp_path, mp, meta)
    assert json.loads(_field(body, 'maven_missing_parents')) == [QUARKUS_BOM, BOOT_PARENT]
    assert _field(body, 'maven_missing_parents_total') == '2'


# -- the constants the Job manifest shares ----------------------------------------------------------------------------

def test_the_runner_agrees_with_the_job_manifest_builder():
    import services.k8s_scan_job_service as k8s
    runner = _runner()
    assert runner.SOURCE_PATH == k8s.SOURCE_PATH
    assert runner.maven_repository_root({'HOME': '/tmp'}) == k8s.TRIVY_MAVEN_REPOSITORY_PATH
    assert runner.MAVEN_MISSING_PARENTS_MAX == 20 and runner.MAVEN_POM_FILES_MAX == 200
    assert runner.MAVEN_LABEL_MAX_CHARS == 503
