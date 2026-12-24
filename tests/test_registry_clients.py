import unittest
from unittest.mock import patch, MagicMock
import requests

from services.registry_clients import (
    RegistryCheckResult,
    _pep503_normalize,
    _compare_dotted,
    _verify_maven_group_version,
    check_pypi,
    check_npm,
    check_maven,
    check_nuget,
    pypi_version_exists,
    npm_version_exists,
    nuget_version_exists,
    find_maven_group,
)



def _http_error(status):
    """What `raise_for_status()` raises: an HTTPError that carries its response (SEC-07 e maps it by status)."""
    response = requests.models.Response()
    response.status_code = status
    return requests.HTTPError(f"{status} Error", response=response)

class TestInternalHelpers(unittest.TestCase):
    def test_pep503_normalize(self):
        self.assertEqual(_pep503_normalize("ReportLab"), "reportlab")
        self.assertEqual(_pep503_normalize("foo_bar.baz-qux"), "foo-bar-baz-qux")
        self.assertEqual(_pep503_normalize("foo---bar"), "foo-bar")

    def test_pep503_normalize_drops_extras(self):
        # PEP 508 extras (`name[extra,extra]`) select optional dependencies; they are not part of the project name
        # PyPI knows (finding 239336: `googleapis-common-protos[grpc]`, the registry URL must name the project).
        self.assertEqual(_pep503_normalize("googleapis-common-protos[grpc]"), "googleapis-common-protos")
        self.assertEqual(_pep503_normalize("Examplepkg[smb,s3,azure-blob]"), "examplepkg")
        self.assertEqual(_pep503_normalize("PyJWT[crypto] "), "pyjwt")

    def test_compare_dotted_numeric(self):
        self.assertEqual(_compare_dotted("1.2.10", "1.2.9"), 1)
        self.assertEqual(_compare_dotted("1.2.9", "1.2.10"), -1)
        self.assertEqual(_compare_dotted("1.2.0", "1.2"), 0)
        self.assertEqual(_compare_dotted("1.2.3", "1.2.3"), 0)

    def test_compare_dotted_mixed_and_prerelease(self):
        # Numeric segment sorts higher than non-numeric
        self.assertEqual(_compare_dotted("2.0.0", "2.0.0-beta"), 1)
        self.assertEqual(_compare_dotted("2.0.0-beta", "2.0.0"), -1)
        self.assertEqual(_compare_dotted("1.0.0-alpha", "1.0.0-beta"), -1)

    def test_compare_dotted_segment_lengths(self):
        self.assertEqual(_compare_dotted("1.0.0.1", "1.0.0"), 1)
        self.assertEqual(_compare_dotted("1.0", "1.0.0"), 0)


class TestPyPICheck(unittest.TestCase):
    @patch("requests.get")
    def test_pypi_newer_version_available(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"info": {"version": "4.5.2"}}
        mock_resp.raise_for_status.return_value = None
        mock_get.return_value = mock_resp

        result = check_pypi("reportlab", "4.5.1")
        self.assertTrue(result.ok)
        self.assertEqual(result.latest_version, "4.5.2")
        mock_get.assert_called_once_with("https://pypi.org/pypi/reportlab/json", timeout=10)

    @patch("requests.get")
    def test_pypi_no_newer_version(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"info": {"version": "4.5.1"}}
        mock_resp.raise_for_status.return_value = None
        mock_get.return_value = mock_resp

        result = check_pypi("ReportLab", "4.5.1")
        self.assertTrue(result.ok)
        self.assertIsNone(result.latest_version)
        mock_get.assert_called_once_with("https://pypi.org/pypi/reportlab/json", timeout=10)

    @patch("requests.get")
    def test_pypi_http_404_error(self, mock_get):
        mock_get.side_effect = _http_error(404)

        result = check_pypi("nonexistent-pkg-xyz", "1.0.0")
        self.assertFalse(result.ok)
        self.assertIsNone(result.latest_version)
        self.assertIn("HTTP 404", result.error)
        self.assertEqual(result.error_code, "not_found")

    @patch("requests.get")
    def test_pypi_timeout(self, mock_get):
        mock_get.side_effect = requests.Timeout("Connection timed out")

        result = check_pypi("reportlab", "4.5.1")
        self.assertFalse(result.ok)
        self.assertIsNone(result.latest_version)
        self.assertIn("did not answer in time", result.error)
        self.assertEqual(result.error_code, "timeout")

    @patch("requests.get")
    def test_pypi_malformed_json(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.json.side_effect = ValueError("Invalid JSON")
        mock_resp.raise_for_status.return_value = None
        mock_get.return_value = mock_resp

        result = check_pypi("reportlab", "4.5.1")
        self.assertFalse(result.ok)
        self.assertIsNone(result.latest_version)
        self.assertIn("could not be read", result.error)
        self.assertEqual(result.error_code, "invalid_metadata")


class TestNpmCheck(unittest.TestCase):
    @patch("requests.get")
    def test_npm_newer_version_available(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"dist-tags": {"latest": "4.17.21"}}
        mock_resp.raise_for_status.return_value = None
        mock_get.return_value = mock_resp

        result = check_npm("lodash", "4.17.20")
        self.assertTrue(result.ok)
        self.assertEqual(result.latest_version, "4.17.21")
        mock_get.assert_called_once_with("https://registry.npmjs.org/lodash", timeout=10)

    @patch("requests.get")
    def test_npm_scoped_package_encoded_url(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"dist-tags": {"latest": "16.2.1"}}
        mock_resp.raise_for_status.return_value = None
        mock_get.return_value = mock_resp

        result = check_npm("@angular/core", "16.2.0")
        self.assertTrue(result.ok)
        self.assertEqual(result.latest_version, "16.2.1")
        mock_get.assert_called_once_with("https://registry.npmjs.org/@angular%2Fcore", timeout=10)

    @patch("requests.get")
    def test_npm_no_newer_version(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"dist-tags": {"latest": "4.18.2"}}
        mock_resp.raise_for_status.return_value = None
        mock_get.return_value = mock_resp

        result = check_npm("express", "4.18.2")
        self.assertTrue(result.ok)
        self.assertIsNone(result.latest_version)

    @patch("requests.get")
    def test_npm_http_error(self, mock_get):
        mock_get.side_effect = _http_error(500)

        result = check_npm("express", "4.18.2")
        self.assertFalse(result.ok)
        self.assertIsNone(result.latest_version)
        self.assertIn("server error (HTTP 500)", result.error)

    @patch("requests.get")
    def test_check_npm_lowercases_package_name(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"dist-tags": {"latest": "3.2.7"}}
        mock_resp.raise_for_status.return_value = None
        mock_get.return_value = mock_resp

        result = check_npm("DOMPurify", "3.2.6")
        self.assertTrue(result.ok)
        self.assertEqual(result.latest_version, "3.2.7")
        mock_get.assert_called_once_with("https://registry.npmjs.org/dompurify", timeout=10)

    def test_check_npm_empty_package_name(self):
        result = check_npm("", "1.0.0")
        self.assertFalse(result.ok)


class TestMavenCheck(unittest.TestCase):
    @patch("requests.get")
    def test_maven_newer_version_available(self, mock_get):
        xml_content = b"""<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <groupId>org.apache.logging.log4j</groupId>
  <artifactId>log4j-core</artifactId>
  <versioning>
    <latest>2.17.1</latest>
    <release>2.17.1</release>
  </versioning>
</metadata>
"""
        mock_resp = MagicMock()
        mock_resp.content = xml_content
        mock_resp.raise_for_status.return_value = None
        mock_get.return_value = mock_resp

        result = check_maven("org.apache.logging.log4j", "log4j-core", "2.17.0")
        self.assertTrue(result.ok)
        self.assertEqual(result.latest_version, "2.17.1")
        mock_get.assert_called_once_with(
            "https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-core/maven-metadata.xml",
            timeout=10
        )

    @patch("requests.get")
    def test_maven_no_newer_version(self, mock_get):
        xml_content = b"""<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <groupId>org.apache.logging.log4j</groupId>
  <artifactId>log4j-core</artifactId>
  <versioning>
    <release>2.17.0</release>
  </versioning>
</metadata>
"""
        mock_resp = MagicMock()
        mock_resp.content = xml_content
        mock_resp.raise_for_status.return_value = None
        mock_get.return_value = mock_resp

        result = check_maven("org.apache.logging.log4j", "log4j-core", "2.17.0")
        self.assertTrue(result.ok)
        self.assertIsNone(result.latest_version)

    @patch("requests.get")
    def test_maven_fallback_to_latest_tag_if_no_release(self, mock_get):
        xml_content = b"""<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <groupId>com.example</groupId>
  <artifactId>my-lib</artifactId>
  <versioning>
    <latest>1.5.0</latest>
  </versioning>
</metadata>
"""
        mock_resp = MagicMock()
        mock_resp.content = xml_content
        mock_resp.raise_for_status.return_value = None
        mock_get.return_value = mock_resp

        result = check_maven("com.example", "my-lib", "1.4.0")
        self.assertTrue(result.ok)
        self.assertEqual(result.latest_version, "1.5.0")

    @patch("requests.get")
    def test_maven_fallback_to_versions_when_release_and_latest_are_absent(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.content = b"""
<metadata><versioning><versions>
  <version>3.1</version><version>3.1.1</version>
</versions></versioning></metadata>
"""
        mock_resp.raise_for_status.return_value = None
        mock_get.return_value = mock_resp

        result = check_maven("commons-httpclient", "commons-httpclient", "3.1")

        self.assertTrue(result.ok)
        self.assertEqual(result.latest_version, "3.1.1")

    @patch("requests.get")
    def test_maven_malformed_xml(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.content = b"Not valid XML <><>"
        mock_resp.raise_for_status.return_value = None
        mock_get.return_value = mock_resp

        result = check_maven("com.example", "my-lib", "1.4.0")
        self.assertFalse(result.ok)
        self.assertIsNone(result.latest_version)
        self.assertIsNotNone(result.error)

    @patch("requests.get")
    def test_maven_http_404(self, mock_get):
        mock_get.side_effect = _http_error(404)

        result = check_maven("com.example", "nonexistent", "1.0.0")
        self.assertFalse(result.ok)
        self.assertIsNone(result.latest_version)
        self.assertIn("HTTP 404", result.error)


class TestVersionExists(unittest.TestCase):
    @patch("requests.get")
    def test_pypi_version_exists_true(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {'info': {'yanked': False}}
        mock_get.return_value = mock_resp

        self.assertTrue(pypi_version_exists("ReportLab", "4.5.1"))
        mock_get.assert_called_once_with("https://pypi.org/pypi/reportlab/4.5.1/json", timeout=10)

    @patch("requests.get")
    def test_pypi_version_exists_false_on_404(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.status_code = 404
        mock_get.return_value = mock_resp

        self.assertFalse(pypi_version_exists("reportlab", "999.0.0"))

    @patch("requests.get")
    def test_pypi_version_exists_unknown_on_network_error(self, mock_get):
        mock_get.side_effect = requests.RequestException("Network failed")
        self.assertIsNone(pypi_version_exists("reportlab", "4.5.1"))

    def test_pypi_version_exists_empty_inputs(self):
        self.assertFalse(pypi_version_exists("", "1.0.0"))
        self.assertFalse(pypi_version_exists("reportlab", ""))

    @patch("requests.get")
    def test_npm_version_exists_true(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {'deprecated': False}
        mock_get.return_value = mock_resp

        self.assertTrue(npm_version_exists("lodash", "4.17.21"))
        mock_get.assert_called_once_with("https://registry.npmjs.org/lodash/4.17.21", timeout=10)

    @patch("requests.get")
    def test_npm_version_exists_scoped_package(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {'deprecated': False}
        mock_get.return_value = mock_resp

        self.assertTrue(npm_version_exists("@angular/core", "16.2.0"))
        mock_get.assert_called_once_with("https://registry.npmjs.org/@angular%2Fcore/16.2.0", timeout=10)

    @patch("requests.get")
    def test_npm_version_exists_lowercases_package_name(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {'deprecated': False}
        mock_get.return_value = mock_resp

        self.assertTrue(npm_version_exists("DOMPurify", "3.2.6"))
        mock_get.assert_called_once_with("https://registry.npmjs.org/dompurify/3.2.6", timeout=10)

    @patch("requests.get")
    def test_npm_version_exists_scoped_package_lowercased(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {'deprecated': False}
        mock_get.return_value = mock_resp

        self.assertTrue(npm_version_exists("@Angular/Core", "16.2.0"))
        mock_get.assert_called_once_with("https://registry.npmjs.org/@angular%2Fcore/16.2.0", timeout=10)

    @patch("requests.get")
    def test_npm_version_exists_false_on_404(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.status_code = 404
        mock_get.return_value = mock_resp

        self.assertFalse(npm_version_exists("express", "999.0.0"))

    @patch("requests.get")
    def test_npm_version_exists_unknown_on_network_error(self, mock_get):
        mock_get.side_effect = requests.RequestException("Connection reset")
        self.assertIsNone(npm_version_exists("express", "4.18.2"))

    def test_npm_version_exists_empty_inputs(self):
        self.assertFalse(npm_version_exists("", "1.0.0"))
        self.assertFalse(npm_version_exists("express", ""))


class TestFindMavenGroup(unittest.TestCase):
    @patch("requests.get")
    def test_find_maven_group_index_gap_resolved_by_repo1(self, mock_get):
        """Regression (spring-core): Solr returns docs with newer versions, but repo1 confirms the exact version."""
        solr_resp = MagicMock()
        solr_resp.status_code = 200
        solr_resp.raise_for_status.return_value = None
        solr_resp.json.return_value = {
            "response": {
                "docs": [
                    {"g": "org.springframework", "a": "spring-core", "v": "6.2.20"},
                    {"g": "org.springframework", "a": "spring-core", "v": "6.2.19"},
                ]
            }
        }

        repo1_resp = MagicMock()
        repo1_resp.status_code = 200

        def _side_effect(url, **kwargs):
            if "solrsearch" in url:
                return solr_resp
            if "repo1.maven.org/maven2/org/springframework/spring-core/6.2.18/" in url:
                return repo1_resp
            mock_404 = MagicMock()
            mock_404.status_code = 404
            return mock_404

        mock_get.side_effect = _side_effect

        group = find_maven_group("spring-core", "6.2.18")
        self.assertEqual(group, "org.springframework")

    @patch("requests.get")
    def test_find_maven_group_single_match(self, mock_get):
        solr_resp = MagicMock()
        solr_resp.status_code = 200
        solr_resp.raise_for_status.return_value = None
        solr_resp.json.return_value = {
            "response": {
                "docs": [
                    {"g": "org.apache.tomcat.embed", "a": "tomcat-embed-core", "v": "10.1.55"},
                ]
            }
        }
        repo1_resp = MagicMock()
        repo1_resp.status_code = 200

        mock_get.side_effect = lambda url, **kw: solr_resp if "solrsearch" in url else repo1_resp

        group = find_maven_group("tomcat-embed-core", "10.1.55")
        self.assertEqual(group, "org.apache.tomcat.embed")

    @patch("requests.get")
    def test_find_maven_group_multiple_candidates_only_one_confirmed(self, mock_get):
        """Two candidate groups in Solr, but only one has the exact version in repo1."""
        solr_resp = MagicMock()
        solr_resp.status_code = 200
        solr_resp.raise_for_status.return_value = None
        solr_resp.json.return_value = {
            "response": {
                "docs": [
                    {"g": "org.apache.tomcat.embed", "a": "tomcat-embed-core", "v": "10.1.55"},
                    {"g": "com.custom.fork", "a": "tomcat-embed-core", "v": "9.0.0"},
                ]
            }
        }

        def _side_effect(url, **kwargs):
            if "solrsearch" in url:
                return solr_resp
            if "org/apache/tomcat/embed" in url:
                m = MagicMock()
                m.status_code = 200
                return m
            m = MagicMock()
            m.status_code = 404
            return m

        mock_get.side_effect = _side_effect

        group = find_maven_group("tomcat-embed-core", "10.1.55")
        self.assertEqual(group, "org.apache.tomcat.embed")

    @patch("requests.get")
    def test_find_maven_group_multiple_distinct_groups_both_confirmed_returns_none(self, mock_get):
        """Ambiguous: two different groups publish same artifact-id and version in repo1."""
        solr_resp = MagicMock()
        solr_resp.status_code = 200
        solr_resp.raise_for_status.return_value = None
        solr_resp.json.return_value = {
            "response": {
                "docs": [
                    {"g": "org.apache.tomcat.embed", "a": "tomcat-embed-core", "v": "10.1.55"},
                    {"g": "com.custom.fork", "a": "tomcat-embed-core", "v": "10.1.55"},
                ]
            }
        }
        repo1_resp = MagicMock()
        repo1_resp.status_code = 200

        mock_get.side_effect = lambda url, **kw: solr_resp if "solrsearch" in url else repo1_resp

        group = find_maven_group("tomcat-embed-core", "10.1.55")
        self.assertIsNone(group)

    @patch("requests.get")
    def test_find_maven_group_no_candidate_confirmed_returns_none(self, mock_get):
        solr_resp = MagicMock()
        solr_resp.status_code = 200
        solr_resp.raise_for_status.return_value = None
        solr_resp.json.return_value = {
            "response": {
                "docs": [
                    {"g": "org.apache.tomcat.embed", "a": "tomcat-embed-core", "v": "10.1.54"},
                ]
            }
        }
        repo1_404 = MagicMock()
        repo1_404.status_code = 404

        mock_get.side_effect = lambda url, **kw: solr_resp if "solrsearch" in url else repo1_404

        group = find_maven_group("tomcat-embed-core", "10.1.55")
        self.assertIsNone(group)

    @patch("requests.get")
    def test_find_maven_group_solr_empty_no_repo_calls(self, mock_get):
        solr_resp = MagicMock()
        solr_resp.status_code = 200
        solr_resp.raise_for_status.return_value = None
        solr_resp.json.return_value = {"response": {"docs": []}}
        mock_get.return_value = solr_resp

        group = find_maven_group("nonexistent-artifact", "1.0.0")
        self.assertIsNone(group)
        self.assertEqual(mock_get.call_count, 1)

    @patch("requests.get")
    def test_find_maven_group_network_error_returns_none(self, mock_get):
        mock_get.side_effect = requests.RequestException("Solr timeout")
        group = find_maven_group("tomcat-embed-core", "10.1.55")
        self.assertIsNone(group)

    def test_find_maven_group_empty_inputs(self):
        self.assertIsNone(find_maven_group("", "1.0.0"))
        self.assertIsNone(find_maven_group("tomcat", ""))

    @patch("requests.get")
    def test_verify_maven_group_version_helper(self, mock_get):
        resp_200 = MagicMock()
        resp_200.status_code = 200
        mock_get.return_value = resp_200

        self.assertTrue(_verify_maven_group_version("org.springframework", "spring-core", "6.2.18"))
        mock_get.assert_called_once_with(
            "https://repo1.maven.org/maven2/org/springframework/spring-core/6.2.18/spring-core-6.2.18.pom",
            timeout=10
        )

        resp_404 = MagicMock()
        resp_404.status_code = 404
        mock_get.return_value = resp_404
        self.assertFalse(_verify_maven_group_version("org.springframework", "spring-core", "99.99.99"))

        mock_get.side_effect = requests.RequestException("Connection error")
        self.assertIsNone(_verify_maven_group_version("org.springframework", "spring-core", "6.2.18"))

        self.assertFalse(_verify_maven_group_version("", "spring-core", "6.2.18"))
        self.assertFalse(_verify_maven_group_version("org.springframework", "", "6.2.18"))
        self.assertFalse(_verify_maven_group_version("org.springframework", "spring-core", ""))


class TestNuGetCheck(unittest.TestCase):
    @patch("requests.get")
    def test_nuget_newer_version_available(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"versions": ["12.0.1", "12.0.2", "13.0.1", "13.0.3"]}
        mock_resp.raise_for_status.return_value = None
        mock_get.return_value = mock_resp

        result = check_nuget("Newtonsoft.Json", "12.0.3")
        self.assertTrue(result.ok)
        self.assertEqual(result.latest_version, "13.0.3")
        mock_get.assert_called_once_with(
            "https://api.nuget.org/v3-flatcontainer/newtonsoft.json/index.json",
            timeout=10
        )

    @patch("requests.get")
    def test_nuget_no_newer_version(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"versions": ["13.0.1", "13.0.2", "13.0.3"]}
        mock_resp.raise_for_status.return_value = None
        mock_get.return_value = mock_resp

        result = check_nuget("Newtonsoft.Json", "13.0.3")
        self.assertTrue(result.ok)
        self.assertIsNone(result.latest_version)

    @patch("requests.get")
    def test_nuget_http_404_error(self, mock_get):
        mock_get.side_effect = _http_error(404)
        result = check_nuget("nonexistent-pkg-nuget", "1.0.0")
        self.assertFalse(result.ok)
        self.assertIsNone(result.latest_version)
        self.assertIn("HTTP 404", result.error)

    def test_nuget_empty_package_name(self):
        result = check_nuget("", "1.0.0")
        self.assertFalse(result.ok)

    @patch("requests.get")
    def test_nuget_version_exists_true(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.side_effect = [{"versions": ["12.0.1", "13.0.1"]}, {'listed': True}]
        mock_get.return_value = mock_resp

        self.assertTrue(nuget_version_exists("Newtonsoft.Json", "13.0.1"))
        mock_get.assert_any_call(
            "https://api.nuget.org/v3-flatcontainer/newtonsoft.json/index.json",
            timeout=10
        )
        mock_get.assert_any_call(
            'https://api.nuget.org/v3/registration5-semver1/newtonsoft.json/13.0.1.json', timeout=10)

    @patch("requests.get")
    def test_nuget_version_exists_false_when_not_in_versions(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {"versions": ["12.0.1", "13.0.1"]}
        mock_get.return_value = mock_resp

        self.assertFalse(nuget_version_exists("Newtonsoft.Json", "99.0.0"))

    @patch("requests.get")
    def test_nuget_version_exists_false_on_404_unknown_on_error(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.status_code = 404
        mock_get.return_value = mock_resp

        self.assertFalse(nuget_version_exists("nonexistent", "1.0.0"))

        mock_get.side_effect = requests.RequestException("Network timeout")
        self.assertIsNone(nuget_version_exists("Newtonsoft.Json", "13.0.1"))

    def test_nuget_version_exists_empty_inputs(self):
        self.assertFalse(nuget_version_exists("", "1.0.0"))
        self.assertFalse(nuget_version_exists("Newtonsoft.Json", ""))


class TestRequestVerify(unittest.TestCase):
    """REG-CA-01 part 1: `verify` is a bool, or the path of a profile's CA bundle file."""

    def test_a_bool_stays_a_bool_and_a_path_is_passed_as_it_is(self):
        from services.registry_clients import _request_kwargs
        self.assertIs(_request_kwargs()['verify'], True)
        self.assertIs(_request_kwargs(verify_tls=False)['verify'], False)
        self.assertEqual(_request_kwargs(verify_tls='/tmp/secops-integration-ca-x/abc.pem')['verify'],
                         '/tmp/secops-integration-ca-x/abc.pem')
        self.assertIs(_request_kwargs(verify_tls='')['verify'], False)

    @patch('services.registry_clients.requests.get')
    def test_a_check_hands_the_ca_file_to_requests(self, mock_get):
        from services.registry_clients import check_pypi_simple
        mock_get.return_value = MagicMock(status_code=200, text='<a href="../../files/konggro-0.2.14.tar.gz">x</a>')
        result = check_pypi_simple('https://nexus.corp.example/simple/', 'konggro', '0.2.11',
                                   verify_tls='/tmp/secops-integration-ca-x/abc.pem')
        self.assertTrue(result.ok)
        self.assertEqual(mock_get.call_args.kwargs['verify'], '/tmp/secops-integration-ca-x/abc.pem')


if __name__ == "__main__":
    unittest.main()
