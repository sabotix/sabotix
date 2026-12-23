"""MS-07N 07N-2: the scope rule, detection, NuGet profiles and feeds, the run form's feed check and the scan page's account.

Plan: internal plan MS-07N, sections 3, 5 and 6.

- `assert_dispatchable_scope`: a .NET scope is dispatchable with Build SCA on and Trivy selected, never otherwise
  (SANDBOX_CONSUMERS); Maven and Gradle keep their Dependency-Check rule; `go.work` stays refused.
- Detection knows `*.deps.json` and central package lists (`direct_only`), and skips `bin/` and `obj/`.
- A `nuget` profile the sandbox may use: https with TLS verification, `none` or `basic` complete.
- Feeds match by host and path; the root NuGet.Config is read safely (no DTD, no entity, bounded) and each host gets a
  chip; nothing is requested from a feed.
- `build_resolution_summary` reads the .NET keys, keeps 1000 modules, and a feed no profile covered makes it incomplete;
  every reason has a fixed sentence and `unknown_feed` names a plain host only.

Pure: no database and no application context.
"""
import json

import pytest

import services.manual_scan_service as ms
import services.manual_scan_scm_service as scm
from services import scan_diagnostics_service as diagnostics
from tests.test_air_04_semgrep_local_rules import _Service

AZURE = {'id': 12, 'name': 'Corp NuGet', 'base_url': 'https://pkgs.dev.azure.com/corp/_packaging/main/nuget/v3/index.json',
         'auth_type': 'basic', 'username': 'pat', 'secret_setting_key': 'PACKAGE_REGISTRY_12_SECRET', 'verify_tls': True}
OTHER_ORG = dict(AZURE, id=13, name='Partner NuGet',
                 base_url='https://pkgs.dev.azure.com/partner/_packaging/libs/nuget/v3/index.json')
OPEN = {'id': 15, 'name': 'Open NuGet', 'base_url': 'https://nuget.example.org/v3/index.json', 'auth_type': 'none',
        'username': None, 'secret_setting_key': None, 'verify_tls': True}

ROOT_CONFIG = """<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" protocolVersion="3" />
    <add key="corp" value="https://pkgs.dev.azure.com/corp/_packaging/main/nuget/v3/index.json" />
    <add key="stray" value="https://feed.unknown.example/v3/index.json" />
    <add key="local" value="./packages" />
    <add key="old" value="https://old.example/v3/index.json" />
  </packageSources>
  <disabledPackageSources>
    <add key="old" value="true" />
  </disabledPackageSources>
</configuration>
"""


# -- the scope rule ------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize('paths', [['App/App.csproj'], ['Dataskope.sln'], ['lib/Lib.fsproj'], ['vb/App.vbproj']])
def test_a_dotnet_scope_is_dispatchable_with_build_sca_and_trivy_only(paths):
    snapshot = scm.detect_manifests(paths)
    assert scm.assert_dispatchable_scope(snapshot, ['Trivy'], build_sca_enabled=True) is True
    assert scm.assert_dispatchable_scope(snapshot, ['Semgrep', 'Trivy'], build_sca_enabled=True) is True
    for scanners, on in ((['Trivy'], False), (['Dependency-Check'], True), (None, True)):
        with pytest.raises(ms.ScopeError):
            scm.assert_dispatchable_scope(snapshot, scanners, build_sca_enabled=on)
    # MS-SCOPE-01: Semgrep reads source files, never a manifest: a .NET-only scope does not refuse it.
    assert scm.assert_dispatchable_scope(snapshot, ['Semgrep'], build_sca_enabled=True) is True


def test_maven_keeps_its_dependency_check_rule_and_go_work_stays_refused():
    maven = scm.detect_manifests(['pom.xml'])
    assert scm.assert_dispatchable_scope(maven, ['Dependency-Check'], build_sca_enabled=True) is True
    with pytest.raises(ms.ScopeError):
        scm.assert_dispatchable_scope(maven, ['Trivy'], build_sca_enabled=True)
    go_work = scm.detect_manifests(['go.work'])
    for scanners in (['Trivy'], ['Dependency-Check'], ['Trivy', 'Dependency-Check']):
        with pytest.raises(ms.ScopeError):
            scm.assert_dispatchable_scope(go_work, scanners, build_sca_enabled=True)


def test_the_consumers_and_the_sandbox_decision():
    assert scm.SANDBOX_ECOSYSTEMS == ('maven', 'gradle', 'nuget')
    assert scm.SANDBOX_CONSUMERS == {'maven': ('Dependency-Check',), 'gradle': ('Dependency-Check',),
                                     'nuget': ('Trivy',)}
    dotnet = scm.detect_manifests(['App/App.csproj', 'pom.xml'])
    assert scm.nuget_sandbox_runs(dotnet, ['Trivy'], True) is True
    assert scm.nuget_sandbox_runs(dotnet, ['Trivy'], False) is False
    assert scm.nuget_sandbox_runs(dotnet, ['Dependency-Check'], True) is False
    assert scm.nuget_sandbox_runs(scm.detect_manifests(['pom.xml']), ['Trivy'], True) is False
    assert [m['path'] for m in scm.sandbox_resolvable(dotnet, ['Trivy'])] == ['App/App.csproj']
    assert [m['path'] for m in scm.sandbox_resolvable(dotnet, ['Dependency-Check'])] == ['pom.xml']


def test_a_dotnet_only_scope_names_build_sca_and_trivy_in_its_warning():
    warning = scm.detect_manifests(['App/App.csproj'])['warning']
    assert '.NET project files (App/App.csproj)' in warning and 'Trivy is selected' in warning
    maven = scm.detect_manifests(['pom.xml'])['warning']
    assert 'Build-based scanning is a separate profile' in maven


# -- detection -----------------------------------------------------------------------------------------------------------

def test_deps_json_and_central_package_lists_are_detected():
    snapshot = scm.detect_manifests([
        'src/Alert/ExternalLibs/net8.0/Karmasis.CEP.deps.json', 'Directory.Packages.props', 'build/Packages.props',
        'src/App/bin/Debug/net8.0/App.deps.json', 'src/App/obj/project.assets.json', 'bin/Tool.deps.json',
        'obj/Other.deps.json', 'src/App/App.csproj'])
    by_path = {m['path']: m for m in snapshot['manifests']}
    assert set(by_path) == {'src/Alert/ExternalLibs/net8.0/Karmasis.CEP.deps.json', 'Directory.Packages.props',
                            'src/App/App.csproj'}           # build/ is an ignored root directory already
    assert by_path['src/Alert/ExternalLibs/net8.0/Karmasis.CEP.deps.json'] == {
        'path': 'src/Alert/ExternalLibs/net8.0/Karmasis.CEP.deps.json', 'ecosystem': 'nuget', 'profile': 'trivy-fs'}
    assert by_path['Directory.Packages.props']['direct_only'] is True
    assert 'direct_only' not in by_path['src/App/App.csproj']


def test_a_scope_of_central_package_lists_only_is_scanned_with_a_direct_only_warning():
    snapshot = scm.detect_manifests(['Directory.Packages.props', 'App/App.csproj'])
    assert 'direct dependencies only' in snapshot['warning']
    assert scm.assert_dispatchable_scope(snapshot, ['Trivy'], build_sca_enabled=False) is True
    mixed = scm.detect_manifests(['Directory.Packages.props', 'web/package-lock.json'])
    assert mixed['warning'] is None


# -- profiles ------------------------------------------------------------------------------------------------------------

def test_a_nuget_profile_the_sandbox_may_use():
    assert ms.nuget_registry_refusal(AZURE) is None
    assert ms.nuget_registry_refusal(OPEN) is None
    assert ms.nuget_registry_refusal(None) is None
    for broken in (dict(AZURE, auth_type='bearer'), dict(AZURE, auth_type='header'), dict(AZURE, username=''),
                   dict(AZURE, secret_setting_key=None), dict(AZURE, id=None), dict(AZURE, id=True),
                   dict(AZURE, verify_tls=False), dict(AZURE, base_url='http://pkgs.example/v3/index.json'),
                   dict(AZURE, base_url='https://user:pw@pkgs.example/v3/index.json'),
                   dict(AZURE, base_url='https://pkgs.example/v3/index.json?token=x')):
        refusal = ms.nuget_registry_refusal(broken)
        assert isinstance(refusal, ms.ManualScanConflict), broken
        assert 'Corp NuGet' in str(refusal)


class _Nuget(ms.ManualScanSettings):
    profiles = ()

    @property
    def nuget_registries(self):
        return [dict(p) for p in self.profiles]


def _settings(profiles, feed=False):
    values = {'INTEL_FEED_ENABLED': 'true', 'INTEL_FEED_URL': 'https://feed.example.com/v1/',
              'INTEL_FEED_LICENCE_KEY': 'sfk_throwaway-golden-key'} if feed else {}
    settings = _Nuget(service=_Service(values))
    settings.profiles = profiles
    return settings


def test_the_frozen_feeds_follow_k4():
    bearer = dict(OPEN, id=16, name='Catalog only', auth_type='bearer')
    off = ms.nuget_feed_snapshot(_settings((AZURE, bearer, OPEN)))
    assert [p['id'] for p in off['build_nuget_registries']] == [12, 15]       # the unusable one is left out
    assert off['build_nuget_public'] is True
    assert set(off['build_nuget_registries'][0]) == set(ms.BUILD_NUGET_FIELDS)
    on = ms.nuget_feed_snapshot(_settings((AZURE, OPEN), feed=True))
    assert [p['id'] for p in on['build_nuget_registries']] == [12] and on['build_nuget_public'] is False
    with pytest.raises(ms.ManualScanConflict, match='NuGet registry profile of your own'):
        ms.assert_nuget_sandbox_allowed(_settings((), feed=True), dict(
            ms.nuget_feed_snapshot(_settings((), feed=True)), feed_mode=True,
            build_image='registry.example/s@sha256:' + 'c' * 64))
    ms.assert_nuget_sandbox_allowed(_settings(()), {})        # no frozen feeds: nothing to check


# -- feeds and the run form's check --------------------------------------------------------------------------------------

def test_a_source_matches_its_profile_by_host_and_path():
    assert ms.nuget_feed_key('https://PKGS.dev.azure.com:443/Corp/_packaging/Main/nuget/v3/index.json/') == (
        'pkgs.dev.azure.com', '/corp/_packaging/main/nuget/v3')
    assert ms.nuget_feed_key('./packages') is None and ms.nuget_feed_key('ftp://x/y') is None
    profiles = [AZURE, OTHER_ORG]
    assert ms.nuget_profile_for_source(AZURE['base_url'], profiles) is AZURE
    assert ms.nuget_profile_for_source(OTHER_ORG['base_url'], profiles) is OTHER_ORG
    assert ms.nuget_profile_for_source('https://pkgs.dev.azure.com/third/_packaging/x/nuget/v3/index.json',
                                       profiles) is None
    assert ms.nuget_profile_for_source('https://pkgs.dev.azure.com.evil.example/corp/_packaging/main/nuget/v3/'
                                       'index.json', profiles) is None


def test_the_root_nuget_config_is_read_as_nuget_reads_one_file():
    assert ms.nuget_config_sources(ROOT_CONFIG) == [
        ('nuget.org', 'https://api.nuget.org/v3/index.json'),
        ('corp', 'https://pkgs.dev.azure.com/corp/_packaging/main/nuget/v3/index.json'),
        ('stray', 'https://feed.unknown.example/v3/index.json'), ('local', './packages')]
    dtd = '<?xml version="1.0"?><!DOCTYPE c [<!ENTITY x "y">]><configuration/>'
    assert ms.nuget_config_sources(dtd) is None
    assert ms.nuget_config_sources('not xml') is None
    assert ms.nuget_config_sources('<other/>') is None
    assert ms.nuget_config_sources('<configuration>' + ' ' * ms.NUGET_CONFIG_MAX_BYTES + '</configuration>') is None


def test_the_feed_check_names_each_host_with_its_profile():
    feeds = ms.nuget_feed_preflight(ROOT_CONFIG, [AZURE, OPEN], public=True)
    assert feeds == [{'host': 'api.nuget.org', 'status': 'public', 'profile': ''},
                     {'host': 'pkgs.dev.azure.com', 'status': 'profile', 'profile': 'Corp NuGet'},
                     {'host': 'feed.unknown.example', 'status': 'unknown', 'profile': ''}]
    mirror = ms.nuget_feed_preflight(ROOT_CONFIG, [AZURE], public=False)
    assert {f['status'] for f in mirror} == {'mirror'} and {f['profile'] for f in mirror} == {'Corp NuGet'}
    assert ms.nuget_feed_preflight('broken', [AZURE]) is None


class _Client:
    def __init__(self, text):
        self.text, self.asked = text, []

    def get_file_content(self, project_path, file_path, ref='HEAD'):
        self.asked.append((project_path, file_path, ref))
        return self.text


def test_the_run_form_reads_only_the_root_nuget_config_through_the_scm_client():
    client = _Client(ROOT_CONFIG)
    feeds = scm.nuget_feed_check(client, 'g/p', 'a' * 40, ['src/NuGet.Config', 'nuget.config', 'App.sln'],
                                 _settings((AZURE,)))
    assert client.asked == [('g/p', 'nuget.config', 'a' * 40)]
    assert [f['status'] for f in feeds] == ['public', 'profile', 'unknown']
    assert scm.nuget_feed_check(_Client(ROOT_CONFIG), 'g/p', 'a' * 40, ['src/NuGet.Config'], _settings(())) is None
    assert scm.nuget_feed_check(_Client(None), 'g/p', 'a' * 40, ['NuGet.Config'], _settings(())) is None
    assert scm.nuget_feed_check(object(), 'g/p', 'a' * 40, ['NuGet.Config'], _settings(())) is None


# -- the scan page's account ---------------------------------------------------------------------------------------------

def _resolve(**overrides):
    document = {
        'schema': 1,
        'sdk': {'used': '10.0.100', 'pinned': '9.0.100', 'pin_honoured': False},
        'nuget_sources': [{'host': 'api.nuget.org', 'profile_id': 'public', 'status': 'mapped'},
                          {'host': 'pkgs.dev.azure.com', 'profile_id': 12, 'status': 'mapped'}],
        'restore_roots': [{'path': 'Dataskope.sln', 'projects': 103, 'exit_code': 0}],
        'removed_response_files': ['Directory.Build.rsp'],
        'modules': [
            {'path': 'src/Api', 'tool': 'dotnet', 'status': 'resolved', 'artifacts': 212, 'duration_s': 41.2,
             'reason': None, 'foreign_hosts': [], 'target_frameworks': ['net10.0'],
             'restore_hooks': [{'file': 'src/Api/Api.csproj', 'target': 'Stamp', 'kind': 'target'},
                               {'file': 'src/Api/Api.csproj', 'target': '$(Hook)', 'kind': 'unknown'}]},
            {'path': 'src/Worker', 'tool': 'dotnet', 'status': 'failed', 'artifacts': 0, 'duration_s': 3.0,
             'reason': 'source_unreachable: NU1301 Unable to load the service index for source https://x', 'foreign_hosts': []},
        ]}
    document.update(overrides)
    return json.dumps(document)


def test_the_summary_reads_the_dotnet_keys():
    summary = diagnostics.build_resolution_summary(_resolve())
    assert summary['readable'] and (summary['total'], summary['resolved'], summary['failed']) == (2, 1, 1)
    assert summary['complete'] is False
    api, worker = summary['modules']
    assert api['target_frameworks'] == ['net10.0'] and api['restore_hooks_total'] == 2
    assert [h['kind'] for h in api['restore_hooks']] == ['target', 'unknown']
    assert worker['reason_code'] == 'source_unreachable' and worker['reason_host'] == ''
    assert summary['sdk'] == {'used': '10.0.100', 'pinned': '9.0.100', 'pin_honoured': False}
    assert summary['nuget_sources'] == [{'host': 'api.nuget.org', 'profile': 'public', 'status': 'mapped'},
                                        {'host': 'pkgs.dev.azure.com', 'profile': '12', 'status': 'mapped'}]
    assert summary['restore_roots'] == [{'path': 'Dataskope.sln', 'projects': 103, 'exit_code': 0}]
    assert summary['removed_response_files'] == 1 and summary['nuget_unknown'] == 0


def test_a_feed_no_profile_covered_makes_a_resolved_build_incomplete():
    modules = [{'path': 'src/Api', 'tool': 'dotnet', 'status': 'resolved', 'artifacts': 3}]
    clean = diagnostics.build_resolution_summary(_resolve(modules=modules))
    assert clean['complete'] is True
    unknown = diagnostics.build_resolution_summary(_resolve(modules=modules, nuget_sources=[
        {'host': 'feed.unknown.example', 'profile_id': None, 'status': 'unknown'}]))
    assert unknown['complete'] is False and unknown['nuget_unknown'] == 1


def test_a_maven_account_reads_exactly_as_before():
    maven = json.dumps({'schema': 1, 'modules': [{'path': '.', 'tool': 'maven', 'status': 'resolved'}]})
    summary = diagnostics.build_resolution_summary(maven)
    assert set(summary) == {'readable', 'refused', 'reason', 'modules', 'total', 'resolved', 'failed', 'unchecked',
                            'complete', 'tool_versions', 'registry_profile', 'mirror_host', 'stub_notes'}
    assert set(summary['modules'][0]) == {'path', 'tool', 'status', 'artifacts', 'duration_s', 'reason',
                                          'foreign_hosts'}


def test_the_reader_keeps_a_thousand_modules():
    assert diagnostics.BUILD_RESOLUTION_MAX_MODULES == 1000
    assert 'dotnet' in diagnostics.BUILD_MODULE_TOOLS
    many = [{'path': f'src/P{i}', 'tool': 'dotnet', 'status': 'resolved'} for i in range(1100)]
    summary = diagnostics.build_resolution_summary(json.dumps({'modules': many}))
    assert summary['total'] == 1100 and len(summary['modules']) == 1000


def test_every_reason_has_a_fixed_sentence_and_unknown_feed_names_a_plain_host_only():
    for code in diagnostics.BUILD_REASON_SENTENCES:
        message = diagnostics.build_reason_message(code)
        assert message is not None and 'NU1301 Unable' not in str(message)
    named = diagnostics.build_reason_message('unknown_feed', 'feed.unknown.example')
    assert 'feed.unknown.example' in str(named)
    for hostile in ('<script>x</script>', 'evil.example/path?q=1', 'javascript:alert(1)'):
        assert hostile not in str(diagnostics.build_reason_message('unknown_feed', hostile))
    assert diagnostics.build_reason_message('no_such_code') is None
    refused = diagnostics.build_resolution_summary(json.dumps(
        {'schema': 1, 'status': 'refused', 'reason': 'unknown_feed: feed.unknown.example', 'modules': [],
         'nuget_sources': [{'host': 'feed.unknown.example', 'profile_id': None, 'status': 'unknown'}]}))
    assert refused['refused'] and refused['refusal_code'] == 'unknown_feed'
    assert refused['refusal_host'] == 'feed.unknown.example'


def test_the_registry_ca_reasons_of_the_sandbox_have_sentences_and_no_tool_text():
    # REG-CA-01 part 4: the sandbox's `ca_file_missing` / `ca_file_invalid` refusals read as fixed sentences.
    for code in ('ca_file_missing', 'ca_file_invalid'):
        assert code in diagnostics.BUILD_REASON_SENTENCES
        assert 'Corporate CA (PEM)' in str(diagnostics.build_reason_message(code))
    refused = diagnostics.build_resolution_summary(json.dumps(
        {'schema': 1, 'status': 'refused', 'reason': 'ca_file_invalid: no certificate in the file', 'modules': []}))
    # a Maven or Gradle account has no `refusal_code` key; the code is the start of its reason
    assert refused['refused'] and 'refusal_code' not in refused
    code = diagnostics.reason_code(refused['reason'])
    assert code == 'ca_file_invalid'
    assert 'no certificate in the file' not in str(diagnostics.build_reason_message(code))


def test_trivy_exit_79_has_its_sentence():
    assert 'Trivy was not started (exit code 79)' in diagnostics.TRIVY_EXIT_CODES[79]
    assert diagnostics.UNRESOLVABLE_REASON.startswith('unsupported_ecosystem')
    summary = diagnostics.build_resolution_summary(_resolve())
    merged = diagnostics.with_unresolvable_manifests(summary, {'build_required': [
        {'path': 'App.sln', 'ecosystem': 'nuget'}, {'path': 'go.work', 'ecosystem': 'go'}]})
    assert [m['path'] for m in merged['modules'] if m['status'] == 'refused'] == ['go.work']
