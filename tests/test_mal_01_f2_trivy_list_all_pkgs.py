"""MAL-01-F2: Trivy runs of a manual scan list every package they examined (`--list-all-pkgs`).

Plan: internal plan MAL-01. Without the flag a Trivy report has no `Packages`, and the parser
keeps no component inventory (`n_scan_component`). The Job's Trivy filesystem and Trivy Image arguments carry the flag; the
runner copies them as they are, and a merged multi-path report keeps each Result's `Packages`. No database, no network.
Written to be run with `vm_pytest.sh --guard-lite <wt> <label> tests/test_mal_01_f2_trivy_list_all_pkgs.py -q -n 2`.
"""
import importlib.util
import io
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import k8s_scan_job_service as k8s  # noqa: E402
from services.parsers.trivy import TrivyParser  # noqa: E402

DIGEST_REF = 'registry.example/team/api@sha256:' + 'd' * 64


def _runner(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scan-runner' / 'runner.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _parse(report):
    parser = TrivyParser()
    parser.parse(io.BytesIO(json.dumps(report).encode()), 'trivy.json')
    return parser.listed_components()


def _fs_report(*results):
    return {'SchemaVersion': 2, 'ArtifactName': '.', 'ArtifactType': 'filesystem', 'Results': list(results)}


NPM = {'Target': 'package-lock.json', 'Class': 'lang-pkgs', 'Type': 'npm', 'Packages': [
    {'Name': '@scope/evil', 'Version': '1.0.0', 'Identifier': {'PURL': 'pkg:npm/%40scope/evil@1.0.0'}},
    {'Name': 'left-pad', 'Version': '1.3.0'}],
    'Vulnerabilities': [{'VulnerabilityID': 'CVE-2024-0001', 'PkgName': 'left-pad', 'InstalledVersion': '1.3.0',
                         'Severity': 'HIGH', 'Title': 'x'}]}
PIP = {'Target': 'requirements.txt', 'Class': 'lang-pkgs', 'Type': 'pip', 'Packages': [
    {'Name': 'requests', 'Version': '2.31.0'}]}


def test_both_trivy_argument_lists_carry_the_flag():
    fs = k8s._trivy_argv('/workspace/.reports/trivy.json', [])
    assert fs.count('--list-all-pkgs') == 1
    assert fs[-1] == '/workspace/src'
    image = k8s._trivy_image_argv('/workspace/.reports/trivy-image.json', [DIGEST_REF])
    assert image.count('--list-all-pkgs') == 1
    assert image[-1] == DIGEST_REF


def test_every_language_target_with_packages_is_a_complete_inventory():
    assert set(_parse(_fs_report(NPM, PIP))) == {
        ('npm', '@scope', 'evil', '1.0.0'), ('npm', '', 'left-pad', '1.3.0'), ('pypi', '', 'requests', '2.31.0')}


def test_one_language_target_without_packages_still_drops_the_list():
    # What a run without the flag looks like: the guard that makes the flag necessary.
    assert _parse(_fs_report(NPM, {'Target': 'requirements.txt', 'Class': 'lang-pkgs', 'Type': 'pip'})) is None


def test_an_image_report_lists_its_language_and_its_os_packages():
    # INV-06: the OS packages are listed too, under the distribution's key, with the distribution itself once.
    os_target = {'Target': 'debian 12', 'Class': 'os-pkgs', 'Type': 'debian', 'Packages': [
        {'ID': 'libc6@2.36-9', 'Name': 'libc6', 'Version': '2.36-9'}]}
    jar = {'Target': 'Java', 'Class': 'lang-pkgs', 'Type': 'jar', 'Packages': [
        {'Name': 'org.apache.logging.log4j:log4j-core', 'Version': '2.14.1',
         'Identifier': {'PURL': 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1'}}]}
    report = dict(_fs_report(os_target, jar), ArtifactType='container_image', ArtifactName=DIGEST_REF,
                  Metadata={'OS': {'Family': 'debian', 'Name': '12.4'}})
    assert set(_parse(report)) == {('debian:12', '', 'libc6', '2.36-9'), ('os', '', 'debian', '12'),
                                   ('maven', 'org.apache.logging.log4j', 'log4j-core', '2.14.1')}


def test_an_image_with_only_os_packages_keeps_its_os_inventory():
    os_target = {'Target': 'alpine 3.20', 'Class': 'os-pkgs', 'Type': 'alpine', 'Packages': [
        {'Name': 'musl', 'Version': '1.2.5-r0'}]}
    # No release anywhere (no Metadata, no `(family release)` in the target): the key is the family alone and there
    # is no `os` row.
    assert _parse(dict(_fs_report(os_target), ArtifactType='container_image')) == (('alpine', '', 'musl', '1.2.5-r0'),)


def test_an_os_result_without_packages_lists_nothing_and_no_os_row():
    # A run without `--list-all-pkgs`: the distribution alone would claim to be an inventory.
    os_target = {'Target': 'alpine 3.20', 'Class': 'os-pkgs', 'Type': 'alpine'}
    assert _parse(dict(_fs_report(os_target), ArtifactType='container_image',
                       Metadata={'OS': {'Family': 'alpine', 'Name': '3.20.3'}})) is None


def test_a_merged_multi_path_report_keeps_each_results_packages(tmp_path):
    runner = _runner('scan_runner_mal_01_f2')
    first, second, merged = tmp_path / '0.json', tmp_path / '1.json', tmp_path / 'merged.json'
    first.write_text(json.dumps(_fs_report(dict(NPM))))
    second.write_text(json.dumps(_fs_report(dict(PIP))))
    runner.merge_trivy_target_reports([(str(first), '/workspace/src/web'), (str(second), '/workspace/src/api')],
                                      str(merged))
    report = json.loads(merged.read_text())
    assert [r['Target'] for r in report['Results']] == ['web/package-lock.json', 'api/requirements.txt']
    assert len(_parse(report)) == 3


def test_the_runner_passes_the_flag_through_a_per_path_pass():
    runner = _runner('scan_runner_mal_01_f2b')
    argv = k8s._trivy_argv('/workspace/.reports/trivy.json', ['web', 'api'])
    one = runner._with_output_and_target(argv, '/tmp/0.json', '/workspace/src/web')
    assert '--list-all-pkgs' in one and one[-1] == '/workspace/src/web'
    assert one.count('/workspace/src/api') == 0
