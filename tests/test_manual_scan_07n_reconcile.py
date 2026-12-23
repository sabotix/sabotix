"""MS-07N reconcile: what the application reads of the sandbox's and the runner's actual output.

Exit 78, a build-resolution summary per task (each scanner counts only its own modules), the `unknown_feed` detail forms
(a host, a local path, an unreadable NuGet.Config, no source left), a local folder source, a per-project refusal and a
module path that is a project file.
"""
import json

import pytest

from services import scan_diagnostics_service as diagnostics

MAVEN = {'path': '.', 'tool': 'maven', 'status': 'resolved', 'artifacts': 9}


def _document(modules, **extra):
    document = {'schema': 1, 'modules': modules}
    document.update(extra)
    return json.dumps(document)


def _dotnet(path, status='resolved', reason=None):
    return {'path': path, 'tool': 'dotnet', 'status': status, 'artifacts': 3 if status == 'resolved' else 0,
            'reason': reason}


def test_trivy_exit_78_has_its_sentence_next_to_79():
    sentence = diagnostics.TRIVY_EXIT_CODES[78]
    assert 'exit code 78' in sentence and '.NET lock files' in sentence and 'incomplete' in sentence
    assert diagnostics.TRIVY_EXIT_CODES[78] != diagnostics.TRIVY_EXIT_CODES[79]
    assert diagnostics.SCANNER_EXIT_CODES['Trivy'][78] == sentence


def test_each_task_counts_only_the_modules_of_its_scanner():
    text = _document([MAVEN, {'path': 'lib', 'tool': 'gradle', 'status': 'failed'},
                      _dotnet('src/A/A.csproj'), _dotnet('src/B/B.csproj', 'failed', 'source_unreachable: NU1301')])
    everything = diagnostics.build_resolution_summary(text)
    assert (everything['total'], everything['resolved'], everything['failed']) == (4, 2, 2)
    dependency_check = diagnostics.build_resolution_summary(text, 'Dependency-Check')
    assert [m['tool'] for m in dependency_check['modules']] == ['maven', 'gradle']
    assert (dependency_check['total'], dependency_check['resolved'], dependency_check['failed']) == (2, 1, 1)
    assert 'nuget_sources' not in dependency_check and 'sdk' not in dependency_check
    trivy = diagnostics.build_resolution_summary(text, 'Trivy')
    assert [m['path'] for m in trivy['modules']] == ['src/A/A.csproj', 'src/B/B.csproj']
    assert (trivy['total'], trivy['resolved'], trivy['failed']) == (2, 1, 1)
    assert 'nuget_sources' in trivy


def test_a_task_is_not_made_incomplete_by_the_other_scanners_modules():
    # Maven resolved, the .NET project failed: Dependency-Check's build is complete, Trivy's is not.
    text = _document([MAVEN, _dotnet('App.csproj', 'failed', 'package_not_found: NU1101')])
    assert diagnostics.build_resolution_summary(text, 'Dependency-Check')['complete'] is True
    assert diagnostics.build_resolution_summary(text, 'Trivy')['complete'] is False
    # The other way round: a failed Maven module leaves the .NET side complete.
    text = _document([dict(MAVEN, status='failed'), _dotnet('App.csproj')])
    assert diagnostics.build_resolution_summary(text, 'Trivy')['complete'] is True
    assert diagnostics.build_resolution_summary(text, 'Dependency-Check')['complete'] is False


def test_unknown_sources_and_stub_notes_belong_to_their_own_scanner():
    sources = [{'host': 'feed.example', 'profile_id': None, 'status': 'unknown'}]
    notes = [{'code': 'stub_probe_failed', 'coordinate': 'com.acme:lib:1.0', 'path': 'lib'}]
    text = _document([MAVEN, _dotnet('App.csproj')], nuget_sources=sources, stub_notes=notes)
    dependency_check = diagnostics.build_resolution_summary(text, 'Dependency-Check')
    assert dependency_check['unchecked'] == 1 and dependency_check['stub_notes']
    assert dependency_check['complete'] is False
    trivy = diagnostics.build_resolution_summary(text, 'Trivy')
    assert trivy['unchecked'] == 0 and trivy['stub_notes'] == [] and trivy['nuget_unknown'] == 1
    assert trivy['complete'] is False
    maven_only = _document([MAVEN], nuget_sources=sources)
    assert diagnostics.build_resolution_summary(maven_only, 'Dependency-Check')['complete'] is True


def test_a_trivy_task_with_no_dotnet_module_is_not_complete_for_the_callback():
    text = _document([MAVEN])
    trivy = diagnostics.build_resolution_summary(text, 'Trivy')
    assert trivy['total'] == 0 and trivy['modules'] == []
    # `_nuget_build_incomplete` reads `not summary.get('total')` as incomplete.


def test_the_scanner_mapping_is_the_one_the_scope_check_uses():
    import services.manual_scan_scm_service as scm
    for tool, ecosystem in diagnostics.BUILD_TOOL_ECOSYSTEMS.items():
        assert tool in diagnostics.BUILD_MODULE_TOOLS and ecosystem in scm.SANDBOX_CONSUMERS
    assert diagnostics.BUILD_TOOL_ECOSYSTEMS['dotnet'] == 'nuget'


@pytest.mark.parametrize('detail, kind, value', [
    ('feed.unknown.example', 'host', 'feed.unknown.example'),
    ('local path ../packages', 'local_path', '../packages'),
    ('local path /opt/feeds', 'local_path', '/opt/feeds'),
    ('the NuGet.Config in src/Api could not be read', 'config_unreadable', 'src/Api'),
    ('the NuGet configuration leaves no package source', 'no_source', ''),
    ('a source that is not a URL', 'other', ''),
    ('<script>alert(1)</script>', 'other', ''),
    ('', 'other', ''),
])
def test_the_unknown_feed_detail_forms(detail, kind, value):
    assert diagnostics.unknown_feed_detail(f'unknown_feed: {detail}') == (kind, value)


def test_a_path_with_a_control_character_or_too_long_is_dropped_but_the_form_is_kept():
    assert diagnostics.unknown_feed_detail('unknown_feed: local path a\nb') == ('local_path', '')
    assert diagnostics.unknown_feed_detail('unknown_feed: local path a\x1b[31mb') == ('local_path', '')
    assert diagnostics.unknown_feed_detail('unknown_feed: local path a‮b') == ('local_path', '')
    assert diagnostics.unknown_feed_detail('unknown_feed: the NuGet.Config in ' + 'd' * 201 + ' could not be read') == (
        'config_unreadable', '')
    assert diagnostics.unknown_feed_detail('unknown_feed: local path ' + 'd' * 200)[1] == 'd' * 200
    assert diagnostics.unknown_feed_detail('unknown_feed: local path ' + 'd' * 5000) == ('other', '')


def test_every_unknown_feed_form_has_its_fixed_sentence_and_never_the_raw_text():
    local = str(diagnostics.build_reason_message('unknown_feed', kind='local_path', path='../packages'))
    assert '../packages' in local and 'local folder' in local
    assert 'local folder' in str(diagnostics.build_reason_message('unknown_feed', kind='local_path'))
    assert '../packages' not in str(diagnostics.build_reason_message('unknown_feed', kind='local_path'))
    config = str(diagnostics.build_reason_message('unknown_feed', kind='config_unreadable', path='src/Api'))
    assert 'src/Api' in config and 'could not be read' in config
    assert 'could not be read' in str(diagnostics.build_reason_message('unknown_feed', kind='config_unreadable'))
    assert 'no package source' in str(diagnostics.build_reason_message('unknown_feed', kind='no_source'))
    generic = str(diagnostics.build_reason_message('unknown_feed'))
    assert generic == str(diagnostics.build_reason_message('unknown_feed', kind='other'))
    # The message re-checks the path, so a caller that skipped the summary cannot show a hostile one.
    hostile = str(diagnostics.build_reason_message('unknown_feed', kind='local_path', path='a\nb'))
    assert 'a\nb' not in hostile and 'local folder' in hostile


def test_the_summary_carries_the_detail_form_of_a_module_and_of_a_refused_workspace():
    text = _document([_dotnet('a/A.csproj', 'refused', 'unknown_feed: local path ../feeds'),
                      _dotnet('b/B.csproj', 'refused', 'unknown_feed: the NuGet.Config in b could not be read'),
                      _dotnet('c/C.csproj', 'refused', 'unknown_feed: feed.unknown.example')])
    a, b, c = diagnostics.build_resolution_summary(text, 'Trivy')['modules']
    assert (a['reason_kind'], a['reason_path'], a['reason_host']) == ('local_path', '../feeds', '')
    assert (b['reason_kind'], b['reason_path']) == ('config_unreadable', 'b')
    assert (c['reason_kind'], c['reason_host'], c['reason_path']) == ('host', 'feed.unknown.example', '')
    refused = diagnostics.build_resolution_summary(json.dumps(
        {'schema': 1, 'status': 'refused', 'reason': 'unknown_feed: the NuGet configuration leaves no package source',
         'modules': []}))
    assert refused['refusal_kind'] == 'no_source' and refused['refusal_host'] == '' and refused['refusal_path'] == ''


def test_a_local_folder_source_is_not_unknown_public_or_a_profile():
    sources = [{'host': None, 'profile_id': None, 'status': 'mapped', 'path': 'packages/local'},
               {'host': 'feed.unknown.example', 'profile_id': None, 'status': 'unknown'},
               {'host': 'api.nuget.org', 'profile_id': 'public', 'status': 'mapped'},
               {'host': 'pkgs.example', 'profile_id': 12, 'status': 'mapped'},
               {'host': None, 'profile_id': None, 'status': 'mapped', 'path': 'bad\npath'}]
    summary = diagnostics.build_resolution_summary(_document([_dotnet('App.csproj')], nuget_sources=sources), 'Trivy')
    local, unknown, public, profile, hostile = summary['nuget_sources']
    assert local == {'host': '', 'profile': '', 'status': 'mapped', 'local': True, 'path': 'packages/local'}
    assert hostile['local'] is True and hostile['path'] == ''
    assert 'local' not in unknown and 'local' not in public and 'local' not in profile
    assert summary['nuget_unknown'] == 1


def test_a_local_folder_alone_leaves_the_build_complete():
    sources = [{'host': None, 'profile_id': None, 'status': 'mapped', 'path': 'packages/local'}]
    summary = diagnostics.build_resolution_summary(_document([_dotnet('App.csproj')], nuget_sources=sources), 'Trivy')
    assert summary['nuget_unknown'] == 0 and summary['complete'] is True


def test_a_local_folder_is_listed_as_local_folder_on_the_scan_page():
    import pathlib
    template = pathlib.Path(__file__).resolve().parent.parent / 'templates/manual_scans/detail.html'
    text = template.read_text(encoding='utf-8')
    assert "{% if source.local %}{{ _('local folder') }}" in text


def test_a_per_project_refusal_marks_only_those_dotnet_modules_incomplete():
    refusal = 'unknown_feed: feed.unknown.example'
    text = _document([MAVEN, {'path': 'lib', 'tool': 'gradle', 'status': 'resolved'},
                      _dotnet('src/A/A.csproj'), _dotnet('src/B/B.csproj', 'refused', refusal),
                      _dotnet('src/C/C.csproj', 'refused', refusal)],
                     nuget_sources=[{'host': 'feed.unknown.example', 'profile_id': None, 'status': 'unknown'}])
    trivy = diagnostics.build_resolution_summary(text, 'Trivy')
    assert trivy['refused'] is False and trivy['readable'] is True
    assert (trivy['total'], trivy['resolved'], trivy['failed']) == (3, 1, 2)
    assert [m['status'] for m in trivy['modules']] == ['resolved', 'refused', 'refused']
    assert trivy['complete'] is False
    dependency_check = diagnostics.build_resolution_summary(text, 'Dependency-Check')
    assert (dependency_check['total'], dependency_check['resolved'], dependency_check['failed']) == (2, 2, 0)
    assert dependency_check['complete'] is True and dependency_check['refused'] is False


def test_project_file_paths_are_counted_once_each_even_in_one_directory():
    text = _document([_dotnet('src/A/A.csproj'), _dotnet('src/A/B.csproj'), _dotnet('src/A/C.fsproj', 'failed',
                                                                                    'lock_file_missing: none')])
    summary = diagnostics.build_resolution_summary(text, 'Trivy')
    assert [m['path'] for m in summary['modules']] == ['src/A/A.csproj', 'src/A/B.csproj', 'src/A/C.fsproj']
    assert (summary['total'], summary['resolved'], summary['failed']) == (3, 2, 1)
    merged = diagnostics.with_unresolvable_manifests(summary, {'build_required': [
        {'path': 'src/A/A.csproj', 'ecosystem': 'nuget'}, {'path': 'src/A/B.csproj', 'ecosystem': 'nuget'}]})
    assert merged['total'] == 3 and len(merged['modules']) == 3
