"""
CVP-05: the OSV / GitHub Advisory and CISA KEV ingests keep what they used to
drop, as `advisory:<id>` and `kev` rows of `n_cve_source_record`.

Pins the range text built from OSV events (and that it is never written to
`n_advisory_intel.vulnerable_version_range`, which the ADV verdict and the
No-Fix Auto-RA read), OSV records shaped like real ones (a GHSA with aliases,
a `related`-only one, a `last_affected` range), re-ingest idempotence, KEV
fields, a delisted CVE losing its row, an empty catalog deleting nothing, the
feed/scan-report split of advisory keys, and the page showing the result.
"""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support

GHSA = {
    "id": "GHSA-7488-6r32-c95q", "modified": "2026-09-03T12:30:00Z", "published": "2026-07-08T00:00:00Z",
    "aliases": ["CVE-2026-59822", "PYSEC-2026-3479"],
    "summary": "LiteLLM: MCP Authentication Bypass via OAuth2 Passthrough Fallback",
    "details": "LiteLLM's MCP endpoint allowed an unauthenticated attacker to reach MCP tooling.",
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"},
                 {"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N"}],
    "affected": [{"package": {"ecosystem": "PyPI", "name": "litellm"},
                  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.84.0"}]}]}],
    "references": [{"type": "ADVISORY", "url": "https://github.com/BerriAI/litellm/security/advisories/GHSA-7488-6r32-c95q"},
                   {"type": "FIX", "url": "https://github.com/BerriAI/litellm/commit/73869f0"},
                   {"type": "WEB", "url": "javascript:alert(1)"}],
    "database_specific": {"cwe_ids": ["CWE-287", "CWE-306"], "severity": "HIGH"},
}
RELATED_ONLY = {   # the netty shape: the CVE only under `related`, empty aliases
    "id": "GHSA-xpw8-rcwv-8f8p", "aliases": [], "related": ["CVE-2023-44487"],
    "summary": "io.netty:netty-codec-http2 vulnerable to HTTP/2 Rapid Reset Attack",
    "details": "A client might overload the server by issuing frequent RST frames.",
    "affected": [{"package": {"ecosystem": "Maven", "name": "io.netty:netty-codec-http2"},
                  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "4.1.100.Final"}]}]}],
}
LAST_AFFECTED = {
    "id": "PYSEC-2026-1", "aliases": ["CVE-2026-20001"], "summary": "",
    "details": "Affected from 1.2.0 up to and including 1.4.0.",
    "affected": [{"package": {"ecosystem": "PyPI", "name": "somelib"},
                  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.2.0"}, {"last_affected": "1.4.0"}]},
                             {"type": "GIT", "repo": "https://x.test/r", "events": [{"introduced": "abc"}]}]}],
}
CVE_ONLY = {"id": "CVE-2026-20002", "summary": "an OSV record whose id is a CVE",
            "affected": [{"package": {"ecosystem": "PyPI", "name": "other"}}]}


def kev_catalog(*entries):
    return json.dumps({"vulnerabilities": list(entries)}).encode()


KEV_59822 = {"cveID": "CVE-2026-59822", "vendorProject": "BerriAI", "product": "LiteLLM",
             "vulnerabilityName": "BerriAI LiteLLM Improper Authentication Vulnerability",
             "dateAdded": "2026-09-02", "dueDate": "2026-09-16", "knownRansomwareCampaignUse": "Unknown",
             "shortDescription": "BerriAI LiteLLM contains an improper authentication vulnerability.",
             "requiredAction": "Apply mitigations per vendor instructions.", "notes": "https://x.test/n",
             "cwes": ["CWE-287"]}
KEV_OTHER = {"cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j2",
             "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
             "dateAdded": "2021-12-10", "dueDate": "2021-12-24", "knownRansomwareCampaignUse": "Known",
             "shortDescription": "Log4Shell.", "requiredAction": "Apply updates.", "notes": "", "cwes": ["CWE-20"]}


class RangeTextTest(unittest.TestCase):

    def test_osv_events_become_a_readable_range(self):
        from services.vuln_intel_service import _osv_range_text
        ev = lambda *e: [{"type": "ECOSYSTEM", "events": list(e)}]     # noqa: E731
        self.assertEqual(_osv_range_text(ev({"introduced": "0"}, {"fixed": "1.84.0"})), "< 1.84.0")
        self.assertEqual(_osv_range_text(ev({"introduced": "1.2.0"}, {"fixed": "1.4.1"})), ">= 1.2.0, < 1.4.1")
        self.assertEqual(_osv_range_text(ev({"introduced": "1.2.0"}, {"last_affected": "1.4.0"})),
                         ">= 1.2.0, <= 1.4.0")
        self.assertEqual(_osv_range_text(ev({"introduced": "2.0"})), ">= 2.0")
        self.assertEqual(_osv_range_text(ev({"introduced": "0"})), "all versions")
        self.assertEqual(_osv_range_text(ev({"introduced": "0"}, {"fixed": "1.0"}, {"introduced": "2.0"},
                                            {"fixed": "2.3"})), "< 1.0 || >= 2.0, < 2.3")
        self.assertEqual(_osv_range_text([{"type": "GIT", "events": [{"introduced": "abc"}]}]), "")


class FeedIngestTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.client = cls.app.test_client()
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import db, User
            admin = User(id="admin_cvp05", name="Admin CVP05", email="admin_cvp05@test.com")
            admin.role = "admin"
            db.session.add(admin)
            db.session.commit()
            cls.admin_id = admin.id
            from services.vuln_intel_service import ingest_advisory_file
            ingest_advisory_file(json.dumps([GHSA, RELATED_ONLY, LAST_AFFECTED, CVE_ONLY]).encode(), db.session)
            db.session.remove()

    def setUp(self):
        from models import db
        self.db = db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.app.config['CACHE'].clear()

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def _rows(self, **filters):
        from models.native import NativeCveSourceRecord as R
        return {(r.cve, r.source): r for r in self.db.session.query(R).filter_by(**filters).all()}

    def test_a_ghsa_writes_one_row_per_cve_with_every_field(self):
        r = self._rows()[("CVE-2026-59822", "advisory:GHSA-7488-6r32-c95q")]
        self.assertEqual(r.title, GHSA["summary"])
        self.assertEqual(r.description, GHSA["details"])
        self.assertEqual((r.published_at.isoformat(), r.modified_at.isoformat()),
                         ("2026-07-08T00:00:00", "2026-09-03T12:30:00"))
        self.assertEqual(r.cwe_ids, ["CWE-287", "CWE-306"])
        self.assertEqual([(c["version"], c["provider"]) for c in r.cvss], [("3.1", "ghsa"), ("4.0", "ghsa")])
        self.assertEqual([x["type"] for x in r.reference_links], ["ADVISORY", "FIX"])   # javascript: dropped
        self.assertEqual(r.extra["feed"], "github_advisory")
        self.assertEqual(r.extra["affected"], [{"ecosystem": "PyPI", "package": "litellm", "range": "< 1.84.0"}])

    def test_a_related_only_advisory_and_a_last_affected_range(self):
        rows = self._rows()
        self.assertIn(("CVE-2023-44487", "advisory:GHSA-xpw8-rcwv-8f8p"), rows)
        r = rows[("CVE-2026-20001", "advisory:PYSEC-2026-1")]
        self.assertIsNone(r.title)                        # an empty summary is not a title
        self.assertEqual(r.extra["affected"][0]["range"], ">= 1.2.0, <= 1.4.0")
        self.assertFalse(any(cve == "CVE-2026-20002" for cve, _ in rows))   # an id that is a CVE writes no row

    def test_the_range_reaches_the_column_only_in_the_form_decisions_read(self):
        """ADV verdict and No-Fix Auto-RA read vulnerable_version_range in GitHub's single-interval form.

        Until ADV-10 this ingest left the column empty; it now writes one row per interval in that form. The
        display text of the CVE record (`_osv_range_text`, intervals joined with ' || ') never reaches it.
        """
        from models.native import NativeAdvisoryIntel as A
        from services.advisory_verdict_service import _RANGE_PART_RE
        ranges = {a.vulnerable_version_range for a in self.db.session.query(A).all()} - {None}
        self.assertTrue(ranges)
        for rng in ranges:
            self.assertNotIn("||", rng)
            for part in rng.split(","):
                self.assertRegex(part, _RANGE_PART_RE)

    def test_reingesting_the_same_file_changes_no_row_count(self):
        from sqlalchemy import text
        from services.vuln_intel_service import ingest_advisory_file
        count = lambda: self.db.session.execute(text("SELECT count(*) FROM n_cve_source_record")).scalar()  # noqa: E731
        before = count()
        ingest_advisory_file(json.dumps([GHSA, RELATED_ONLY, LAST_AFFECTED]).encode(), self.db.session)
        self.assertEqual(count(), before)

    def test_kev_rows_are_written_and_a_delisted_cve_loses_its_row(self):
        from services.vuln_intel_service import ingest_kev_file
        from models.native import NativeVulnIntel
        ingest_kev_file(kev_catalog(KEV_59822, KEV_OTHER), self.db.session)
        r = self._rows(source="kev")[("CVE-2026-59822", "kev")]
        self.assertEqual(r.title, KEV_59822["vulnerabilityName"])
        self.assertEqual(r.description, KEV_59822["shortDescription"])
        self.assertEqual(r.cwe_ids, ["CWE-287"])
        self.assertEqual(r.extra, {"required_action": "Apply mitigations per vendor instructions.",
                                   "notes": "https://x.test/n", "vendor_project": "BerriAI", "product": "LiteLLM"})
        # Delisted in the next release: the flag and the row go together.
        ingest_kev_file(kev_catalog(KEV_OTHER), self.db.session)
        self.db.session.expire_all()
        self.assertEqual(set(self._rows(source="kev")), {("CVE-2021-44228", "kev")})
        self.assertFalse(self.db.session.get(NativeVulnIntel, "CVE-2026-59822").kev_listed)
        with self.client.session_transaction() as sess:
            sess["_user_id"] = self.admin_id
            sess["_fresh"] = True
        html = self.client.get("/cve/CVE-2026-59822").data.decode("utf-8")
        self.assertNotIn("data-kev-band", html)
        self.assertNotIn("Improper Authentication Vulnerability", html)
        # An empty catalog deletes nothing (a truncated download must not wipe KEV rows).
        ingest_kev_file(kev_catalog(), self.db.session)
        self.assertEqual(set(self._rows(source="kev")), {("CVE-2021-44228", "kev")})

    def test_the_page_shows_the_feed_data(self):
        from services.vuln_intel_service import ingest_kev_file
        ingest_kev_file(kev_catalog(KEV_59822, KEV_OTHER), self.db.session)
        with self.client.session_transaction() as sess:
            sess["_user_id"] = self.admin_id
            sess["_fresh"] = True
        html = self.client.get("/cve/CVE-2026-59822").data.decode("utf-8")
        self.assertIn("data-kev-band", html)
        self.assertIn("BerriAI LiteLLM Improper Authentication Vulnerability", html)   # KEV title outranks GHSA
        self.assertIn("Apply mitigations per vendor instructions.", html)
        self.assertIn("&lt; 1.84.0", html)                                             # Affected column
        self.assertIn("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", html)
        self.assertIn("Jul 8, 2026", html)                                             # |ldate('yMMMd'), en
        self.assertIn("CWE-306", html)


class RejectedKevCatalogTest(unittest.TestCase):
    """!228 + CVP-05: a KEV catalog the ingest rejects changes no `kev` source record and no KEV flag.

    `_write_kev_source_records` runs only after the ingest has accepted the file
    and committed the flags; each rejection returns before it. Checked with the
    call moved in front of the rejection checks (2026-09-28): the truncated
    catalog then deleted 28 `kev` rows and this test failed.
    """

    CVES = [f"CVE-2020-{10000 + i}" for i in range(30)]

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import db
            from services.vuln_intel_service import ingest_kev_file
            entries = [dict(KEV_OTHER, cveID=cve, vulnerabilityName=f"Name {cve}") for cve in cls.CVES]
            result = ingest_kev_file(kev_catalog(*entries), db.session)
            assert 'rejected' not in result, result
            db.session.remove()

    def setUp(self):
        from models import db
        self.db = db
        self.ctx = self.app.app_context()
        self.ctx.push()

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def _snapshot(self):
        from models.native import NativeCveSourceRecord as R, NativeVulnIntel as V
        self.db.session.expire_all()
        records = {(r.cve, r.source): (r.title, r.description, r.cwe_ids, r.extra, r.updated_at)
                   for r in self.db.session.query(R).filter(R.source == 'kev').all()}
        flags = {v.cve: (v.kev_listed, v.kev_date_added, v.kev_due_date, v.kev_ransomware_use)
                 for v in self.db.session.query(V).all()}
        return records, flags

    def test_a_rejected_catalog_changes_no_kev_record_and_no_flag(self):
        from services.vuln_intel_service import ingest_kev_file
        before = self._snapshot()
        self.assertEqual(len(before[0]), 30)
        truncated = kev_catalog(*[dict(KEV_OTHER, cveID=cve) for cve in self.CVES[:2]])
        for label, payload in (("empty", kev_catalog()), ("not JSON", b"<html>maintenance</html>"),
                               ("truncated", truncated)):
            with self.subTest(label):
                result = ingest_kev_file(payload, self.db.session)
                self.assertIn('rejected', result)
                self.assertEqual(self._snapshot(), before)


class SourceKeyTest(unittest.TestCase):

    def test_feed_and_scan_report_advisories_are_separate_keys(self):
        from services.cve_record_service import is_feed_source, is_writable_source, source_label
        self.assertTrue(is_feed_source("advisory:GHSA-aaaa-bbbb-cccc"))
        self.assertTrue(is_feed_source("kev"))
        for scan in ("osv_scanner:GHSA-aaaa-bbbb-cccc", "trivy", "dependency_check"):
            self.assertFalse(is_feed_source(scan), scan)
            self.assertTrue(is_writable_source(scan), scan)
        self.assertFalse(is_writable_source("osv_scanner:"))
        self.assertEqual(source_label("osv_scanner:GHSA-aaaa-bbbb-cccc"), "GHSA-aaaa-bbbb-cccc (scan report)")
        self.assertEqual(source_label("advisory:GHSA-aaaa-bbbb-cccc"), "GHSA-aaaa-bbbb-cccc")


if __name__ == "__main__":
    unittest.main()
