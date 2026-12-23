"""CPE-02 part 5 — reading a release into its entry table: jars, POMs, Gradle modules, wheels, npm tarballs.

Plan: internal plan CPE-02, §2 (3) and Parça 5. Pure functions, no database, no network:
every artifact is built here, in memory. `tests/fixtures/cpe_02/elasticsearch-rest-client.json` holds entry tables
recorded from the published rest-client releases (no artifact bytes) for the part 6 tests; one test here checks
that the reader still gives what the fixture recorded.
"""
import base64
import hashlib
import io
import json
import os
import sys
import tarfile
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services import cpe_artifact_service as cas  # noqa: E402

FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures', 'cpe_02', 'elasticsearch-rest-client.json')
MANIFEST = ('Manifest-Version: 1.0\r\nImplementation-Version: {v}\r\nChange: {change}\r\nBuild-Date: {date}\r\n'
            'Implementation-Title: org.example#lib;{v}\r\nX-Long: ' + 'a' * 62 + '\r\n aaaa\r\n\r\n')


def jar(version, *, classes=None, extra=None, change='c0ffee', date='2026-01-01', mode=0o644):
    """A jar as the build would write it: classes, a manifest, a version.properties."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w') as archive:
        def put(name, data):
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (0o100000 | mode) << 16
            archive.writestr(info, data)
        put('META-INF/MANIFEST.MF', MANIFEST.format(v=version, change=change, date=date))
        for name, body in (classes or {'org/example/Lib.class': b'\xca\xfe\xba\xbe lib'}).items():
            put(name, body)
        put('org/example/version.properties', f'lib={version}\n'.encode())
        for name, body in (extra or {}).items():
            put(name, body)
    return buffer.getvalue()


def pom(version, *, deps=(('org.apache.httpcomponents', 'httpclient', '4.5.14'),), parent=False, extra='',
        scm='https://github.com/example/lib'):
    dependencies = ''.join(f'<dependency><groupId>{g}</groupId><artifactId>{a}</artifactId><version>{v}</version>'
                           f'<scope>compile</scope></dependency>' for g, a, v in deps)
    return (f'<?xml version="1.0"?><project xmlns="http://maven.apache.org/POM/4.0.0">'
            f'{"<parent><groupId>org.example</groupId><artifactId>p</artifactId><version>1</version></parent>" if parent else ""}'
            f'<groupId>org.example</groupId><artifactId>lib</artifactId><version>{version}</version>'
            f'<url>https://www.example.com/</url><scm><url>{scm}</url></scm>'
            f'<dependencies>{dependencies}</dependencies>{extra}</project>').encode()


def module(deps=(('org.apache.httpcomponents', 'httpclient', '4.5.14'),), constraints=False):
    variant = {'name': 'apiElements', 'dependencies': [
        {'group': g, 'module': a, 'version': {'requires': v}} for g, a, v in deps]}
    if constraints:
        variant['dependencyConstraints'] = [{'group': 'x', 'module': 'y', 'version': {'requires': '1'}}]
    return json.dumps({'formatVersion': '1.1', 'variants': [variant, {'name': 'sourcesElements'}]}).encode()


def wheel(name, version, *, files=None, requires=('urllib3 (>=1.26)',), urls=('Source, https://github.com/minio/minio-py',),
          tag='py3-none-any'):
    buffer = io.BytesIO()
    info_dir = f'{name}-{version}.dist-info'
    files = files or {f'{name}/__init__.py': b'__all__ = []\n', f'{name}/api.py': b'def get(): pass\n'}
    metadata = (f'Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n'
                + ''.join(f'Requires-Dist: {r}\n' for r in requires)
                + ''.join(f'Project-URL: {u}\n' for u in urls) + '\nlong description\n').encode()
    record_rows = []
    with zipfile.ZipFile(buffer, 'w') as archive:
        for path, data in {**files, f'{info_dir}/METADATA': metadata,
                           f'{info_dir}/WHEEL': f'Wheel-Version: 1.0\nTag: {tag}\n'.encode()}.items():
            archive.writestr(path, data)
            digest = hashlib.sha256(data).digest()
            record_rows.append(f"{path},sha256={base64.urlsafe_b64encode(digest).rstrip(b'=').decode()},{len(data)}")
        archive.writestr(f'{info_dir}/RECORD', '\n'.join(record_rows + [f'{info_dir}/RECORD,,']) + '\n')
    return buffer.getvalue()


class VersionTokenTestCase(unittest.TestCase):

    def test_only_the_version_as_a_token_is_replaced(self):
        data = b'lib=1.0\nother=1.0.5\nv1.0\npath=lib-1.0.jar\nx=11.0\n'
        replaced = cas.replace_version(data, '1.0')
        self.assertEqual(replaced, b'lib=\x00VERSION\x00\nother=1.0.5\nv1.0\npath=lib-\x00VERSION\x00.jar\nx=11.0\n')

    def test_two_releases_compare_equal_when_only_their_version_moved(self):
        self.assertEqual(cas.versioned_digest(b'lib=8.19.21\n', '8.19.21'),
                         cas.versioned_digest(b'lib=8.19.22\n', '8.19.22'))
        self.assertNotEqual(cas.versioned_digest(b'lib=8.19.21\nbuilt=Tue\n', '8.19.21'),
                            cas.versioned_digest(b'lib=8.19.22\nbuilt=Wed\n', '8.19.22'))


class JarTestCase(unittest.TestCase):

    def test_the_entry_table(self):
        fields = cas.digest_maven(jar('1.0', mode=0o755), '1.0', pom=pom('1.0'))
        entries = {e['p']: e for e in fields['entries']}
        cls = entries['org/example/Lib.class']
        self.assertEqual(cls['k'], 'code')
        self.assertTrue(cls['h'].startswith('crc:'))
        self.assertNotIn('v', cls, 'a class is compared by CRC32, size and mode; its content is not read')
        self.assertEqual(cls['m'], 0o755)
        self.assertEqual(entries['META-INF/MANIFEST.MF']['k'], 'manifest')
        self.assertEqual(entries['org/example/version.properties']['k'], 'other')
        self.assertEqual(len(entries['org/example/version.properties']['v']), 64)
        self.assertEqual(fields['artifact_sha1'], hashlib.sha1(jar('1.0', mode=0o755)).hexdigest())
        self.assertEqual(fields['manifest']['Implementation-Version'], '1.0')
        self.assertEqual(fields['manifest']['X-Long'], 'a' * 66, 'continuation lines are joined')
        self.assertEqual(fields['source_repos'], [{'repo': 'github.com/example/lib', 'basis': 'pom_scm'}])
        self.assertEqual(fields['payload']['clean'], True)
        self.assertEqual(cas.unpack_entries(cas.pack_entries(fields['entries'])), fields['entries'])

    def test_the_pom_rules_fail_closed(self):
        cases = {
            'parent': pom('1.0', parent=True),
            'property': pom('1.0', deps=(('g', 'a', '${dep.version}'),)),
            'versionless': pom('1.0', deps=(('g', 'a', ''),)),
            'dependency_management': pom('1.0', extra='<dependencyManagement><dependencies/></dependencyManagement>'),
            'profile_dependencies': pom('1.0', extra='<profiles><profile><dependencies/></profile></profiles>'),
            'pom_unreadable': b'<project><unclosed>',
        }
        for reason, body in cases.items():
            with self.subTest(reason):
                info = cas.read_pom(body)
                self.assertFalse(info['observable'])
                self.assertEqual(info['reason'], reason)
        self.assertEqual(cas.digest_maven(jar('1.0'), '1.0', pom=None, pom_status='not_found')['deps_reason'],
                         'pom_missing')
        explicit = cas.read_pom(pom('1.0'))
        self.assertEqual((explicit['observable'], explicit['reason']), (True, None))
        self.assertEqual(explicit['deps'], ['org.apache.httpcomponents:httpclient:4.5.14:compile:::'])

    def test_the_repository_from_the_pom(self):
        asf = cas.read_pom(pom('0.9.3', scm='scm:git:https://git-wip-us.apache.org/repos/asf/thrift.git'))
        self.assertEqual(asf['repos'], [{'repo': 'github.com/apache/thrift', 'basis': 'pom_scm'}])
        no_scm = cas.read_pom(b'<project><url>https://github.com/example/home</url></project>')
        self.assertEqual(no_scm['repos'], [{'repo': 'github.com/example/home', 'basis': 'pom_url'}])
        nothing = cas.read_pom(b'<project><url>https://www.example.com/</url></project>')
        self.assertEqual(nothing['repos'], [])

    def test_the_gradle_module_must_agree_with_the_pom(self):
        agreeing = cas.digest_maven(jar('1.0'), '1.0', pom=pom('1.0'), module=module(), module_status='ok')
        self.assertEqual((agreeing['deps_observable'], agreeing['dependencies']['module']),
                         (True, ['org.apache.httpcomponents:httpclient:4.5.14']))
        cases = {
            'module_conflict': module(deps=(('org.apache.httpcomponents', 'httpclient', '4.5.13'),)),
            'module_constraints': module(constraints=True),
            'module_unreadable': b'{not json',
        }
        for reason, body in cases.items():
            with self.subTest(reason):
                fields = cas.digest_maven(jar('1.0'), '1.0', pom=pom('1.0'), module=body, module_status='ok')
                self.assertEqual((fields['deps_observable'], fields['deps_reason']), (False, reason))
        failed = cas.digest_maven(jar('1.0'), '1.0', pom=pom('1.0'), module=None, module_status='error')
        self.assertEqual(failed['deps_reason'], 'module_unreadable', 'a .module that could not be read is not absent')

    def test_payload(self):
        cases = {
            'native': {'lib/linux-x86_64/libnetty.so': b'\x7fELF'},
            'archive': {'lib/inner.jar': b'PK'},
            'script': {'static/app.js': b'x'},
            'webjar': {'META-INF/resources/webjars/jquery/3.7.1/x.css': b'x'},
        }
        for kind, extra in cases.items():
            with self.subTest(kind):
                payload = cas.digest_maven(jar('1.0', extra=extra), '1.0', pom=pom('1.0'))['payload']
                self.assertFalse(payload['clean'])
        self.assertTrue(cas.payload_of('npm', ['index.js', 'lib/x.mjs'])['clean'], 'scripts are an npm package\'s code')
        self.assertFalse(cas.payload_of('npm', ['build/Release/addon.node'])['clean'])


class WheelTestCase(unittest.TestCase):

    def test_a_pure_wheel(self):
        data = wheel('minio', '7.2.20')
        fields = cas.digest_wheel(data, 'minio-7.2.20-py3-none-any.whl', '7.2.20')
        entries = {e['p']: e for e in fields['entries']}
        self.assertTrue(entries['minio/api.py']['h'].startswith('sha256:'), "the RECORD's sha256")
        self.assertEqual(entries['minio/api.py']['k'], 'code')
        self.assertEqual(entries['minio-7.2.20.dist-info/RECORD']['k'], 'record')
        self.assertEqual(fields['dependencies'], {'requires_dist': ['urllib3 (>=1.26)']})
        self.assertEqual(fields['source_repos'], [{'repo': 'github.com/minio/minio-py', 'basis': 'wheel_metadata'}])
        self.assertTrue(fields['payload']['clean'])
        self.assertEqual(fields['artifact_sha256'], hashlib.sha256(data).hexdigest())

    def test_a_wheel_with_an_extension_is_not_clean(self):
        fields = cas.digest_wheel(wheel('grpcio', '1.0', files={'grpc/_cython/cygrpc.cpython-312-x86_64-linux-gnu.so':
                                                                b'\x7fELF'}),
                                  'grpcio-1.0-cp312-cp312-manylinux_2_17_x86_64.whl', '1.0')
        self.assertEqual(fields['payload']['wheel_pure'], False)
        self.assertFalse(fields['payload']['clean'])

    def test_wheel_tags(self):
        self.assertIs(cas.wheel_is_pure('minio-7.2.20-py3-none-any.whl'), True)
        self.assertIs(cas.wheel_is_pure('x-1.0-py2.py3-none-any.whl'), True)
        self.assertIs(cas.wheel_is_pure('x-1.0-cp312-cp312-win_amd64.whl'), False)
        self.assertIsNone(cas.wheel_is_pure('not-a-wheel.zip'))


class NpmTestCase(unittest.TestCase):

    def test_a_tarball(self):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode='w:gz') as archive:
            for path, data in (('package/index.js', b'module.exports = 1;\n'), ('package/package.json', b'{"version": "1.2.3"}')):
                info = tarfile.TarInfo(path)
                info.size, info.mode = len(data), 0o644
                archive.addfile(info, io.BytesIO(data))
        fields = cas.digest_npm(buffer.getvalue(), '1.2.3', {'repository': {'url': 'git+https://github.com/x/y.git'},
                                                             'dependencies': {'a': '^1.0.0'}})
        self.assertEqual([e['p'] for e in fields['entries']], ['index.js', 'package.json'])
        self.assertEqual(fields['source_repos'], [{'repo': 'github.com/x/y', 'basis': 'npm_repository'}])
        self.assertEqual(fields['dependencies'], {'npm': ['a@^1.0.0']})


class RecordedFixtureTestCase(unittest.TestCase):

    def test_the_recorded_tables_are_what_the_reader_writes(self):
        with open(FIXTURE) as fh:
            fixture = json.load(fh)
        release = fixture['releases']['8.19.22']
        self.assertEqual(len([e for e in release['entries'] if e['k'] == 'code']), 48)
        self.assertEqual(release['deps_observable'], True)
        self.assertEqual(len(release['deps']['pom']), 6)
        self.assertEqual(release['repos'], [{'repo': 'github.com/elastic/elasticsearch', 'basis': 'pom_scm'}])
        self.assertIn('8.19.22', fixture['versions'])
        for entry in release['entries']:
            self.assertEqual(set(entry) - {'v'}, {'p', 'k', 'h', 's', 'm'})


if __name__ == '__main__':
    unittest.main()
