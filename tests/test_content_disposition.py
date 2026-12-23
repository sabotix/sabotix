"""A download named after a project or a runner file never breaks the Content-Disposition header.

A `"` in the name used to end the quoted file name early, and a character outside latin-1 (Turkish ş, ğ, ı, İ)
made the header unencodable (a 500 under gunicorn). `utils.content_disposition` builds every such header.
"""
import json
import re
from datetime import date
from unittest.mock import MagicMock, patch
from urllib.parse import unquote

import pytest

from app import create_app
from models import db
from models.manual_scan import ManualScanJob, ManualScanReport, ManualScanTask
from models.native import (
    NativeEnvironment, NativeEngagement, NativeFinding, NativeProduct, NativeProject, NativeScanTool, NativeTest,
)
import services.manual_scan_service as ms
from tests import pg_support
from tests.manual_scan_test_utils import ManualScanTestBase
from utils.content_disposition import clean_filename, content_disposition


def _parts(header):
    """The ASCII fallback and the decoded UTF-8 form of a header value (None when it has none)."""
    fallback = re.search(r'filename="([^"]*)"', header).group(1)
    extended = re.search(r"filename\*=UTF-8''([^;]*)", header)
    return fallback, (unquote(extended.group(1), encoding='utf-8') if extended else None)


class TestHelper:
    def test_an_ascii_name_is_unchanged(self):
        assert content_disposition('RPT-2026-0001.pdf') == 'attachment; filename="RPT-2026-0001.pdf"'
        assert content_disposition('a.csv', 'inline') == 'inline; filename="a.csv"'

    def test_turkish_letters_get_both_forms(self):
        header = content_disposition('Ödeme Şirketi ığüçİ.json')
        header.encode('latin-1')
        fallback, extended = _parts(header)
        assert fallback == 'Odeme Sirketi igucI.json'
        assert extended == 'Ödeme Şirketi ığüçİ.json'

    def test_quotes_and_backslashes_never_reach_the_ascii_form(self):
        header = content_disposition('Ödeme "Test" \\x;y.json')
        fallback, extended = _parts(header)
        assert not set('"\\/;') & set(fallback)
        assert fallback == 'xy.json'
        assert extended == 'x;y.json'
        assert header.count('"') == 2

    def test_a_path_is_reduced_to_a_plain_name(self):
        assert content_disposition('../../etc/passwd') == 'attachment; filename="passwd"'
        assert content_disposition('..\\..\\win\\boot.ini') == 'attachment; filename="boot.ini"'
        assert content_disposition('/abs/report.json') == 'attachment; filename="report.json"'
        assert content_disposition('..') == 'attachment; filename="download"'

    def test_control_characters_cannot_split_the_header(self):
        header = content_disposition('a\r\nSet-Cookie: x=1\x00.txt')
        assert '\r' not in header and '\n' not in header and '\x00' not in header

    def test_a_name_with_no_ascii_letter_still_has_a_fallback(self):
        fallback, extended = _parts(content_disposition('日本語.json'))
        assert fallback == 'download.json'
        assert extended == '日本語.json'

    def test_the_length_is_capped_and_the_extension_kept(self):
        name = clean_filename('ş' * 500 + '.json')
        assert len(name) <= 150 and name.endswith('.json')
        assert len(content_disposition('a' * 500 + '.xml')) < 250

    def test_empty_and_none_fall_back_to_the_default(self):
        assert content_disposition(None) == 'attachment; filename="download"'
        assert content_disposition('', default='report-3.json') == 'attachment; filename="report-3.json"'


@pytest.fixture
def client():
    pg_support.reset_schema()
    app = create_app()
    app.config['TESTING'] = True
    app.config['WTF_CSRF_ENABLED'] = False
    with app.test_client() as client:
        with app.app_context():
            db.create_all()
            yield client


def _login(role='admin'):
    user = MagicMock()
    user.id = 'cd-user'
    user.email = 'cd-admin@example.com'
    user.is_authenticated = True
    user.role = role
    user.name = 'CD Admin'
    return patch('flask_login.utils._get_user', return_value=user)


def _seed_project(name):
    ptype = NativeProduct(name='Web Apps')
    db.session.add(ptype)
    db.session.flush()
    product = NativeProject(name=name, prod_type_id=ptype.id)
    db.session.add(product)
    db.session.flush()
    project = NativeEngagement(product_id=product.id, name='repo',
                               source_code_management_uri='https://gitlab.example.com/repo')
    db.session.add(project)
    db.session.flush()
    env = NativeEnvironment(project_id=project.id, product_id=product.id, name='prod', type='ci_cd',
                            source_code_management_uri='https://gitlab.example.com/repo')
    db.session.add(env)
    tool = NativeScanTool(name='Trivy')
    db.session.add(tool)
    db.session.flush()
    test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, branch_tag='main', commit_hash='abc1234',
                      scan_date=date.today())
    db.session.add(test)
    db.session.flush()
    db.session.add(NativeFinding(test_id=test.id, title='Issue', severity='High', active=True, false_p=False,
                                 duplicate=False, out_of_scope=False, risk_accepted=False, date=date.today()))
    db.session.commit()
    return product.id


@pytest.mark.parametrize('project_name', ['Ödeme Şirketi "Test"', 'ığ ı/ğ İş', 'plain-name'])
def test_a_project_export_downloads_whatever_the_project_is_called(client, project_name):
    product_id = _seed_project(project_name)
    with _login('admin'):
        response = client.get(f'/products/{product_id}/findings/export.json')
        suppression = client.get(f'/products/{product_id}/suppression.xml')
        fortify = client.get(f'/products/{product_id}/fortify-filter.txt')
    assert response.status_code == 200
    assert json.loads(response.data)['export_meta']['product_name'] == project_name
    for download in (response, suppression, fortify):
        assert download.status_code == 200
        header = download.headers['Content-Disposition']
        header.encode('latin-1')
        fallback, extended = _parts(header)
        assert header.startswith('attachment; filename="')
        assert not set('"\\/') & set(fallback)
        assert fallback.isascii()
    fallback, extended = _parts(response.headers['Content-Disposition'])
    if project_name == 'plain-name':
        assert extended is None
        assert fallback.startswith('plain-name_findings_')
    else:
        assert extended is not None
        assert extended.endswith('.json')
        assert extended.startswith(re.sub(r'[\s/]+', '_', project_name) + '_findings_')


class TestRunnerFilename(ManualScanTestBase):
    def _download(self, filename):
        job = ManualScanJob(environment_id=self.environment.id, project_id=self.project.id, commit_sha='b' * 40,
                            ref='main', status=ms.SUCCEEDED, attempt=1, requested_by_id=self.maintainer.id)
        db.session.add(job)
        db.session.flush()
        task = ManualScanTask(job_id=job.id, scanner='Syft', expected_report_kinds=['sbom'], status=ms.SUCCEEDED,
                              attempt=1)
        db.session.add(task)
        db.session.flush()
        report = ManualScanReport(job_id=job.id, task_id=task.id, attempt=1, report_kind='sbom', filename=filename,
                                  checksum_sha256='c' * 64, size_bytes=100, artifact_data='{"bomFormat": "CycloneDX"}',
                                  status=ManualScanReport.STATUS_IMPORTED)
        db.session.add(report)
        db.session.commit()
        self.login(self.maintainer.id)
        return self.client.get(f'/manual-scans/reports/{report.id}/download')

    def test_a_path_in_the_runner_filename_is_reduced_to_a_plain_name(self):
        response = self._download('../../etc/passwd')
        assert response.status_code == 200
        assert response.headers['Content-Disposition'] == 'attachment; filename="passwd"'

    def test_a_quote_and_a_turkish_letter_in_the_runner_filename_do_not_break_the_header(self):
        response = self._download('sbom "Şirket".json')
        assert response.status_code == 200
        header = response.headers['Content-Disposition']
        header.encode('latin-1')
        fallback, extended = _parts(header)
        assert fallback == 'sbom Sirket.json'
        assert extended == 'sbom "Şirket".json'

    def test_an_ordinary_name_is_unchanged(self):
        response = self._download('test-sbom.json')
        assert response.headers['Content-Disposition'] == 'attachment; filename="test-sbom.json"'
