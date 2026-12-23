"""CVP-12-F1: an OSV advisory's `details` text and `aliases` reach its page (`/cve/<advisory id>`).

`n_advisory_intel` keeps neither, so the page of an advisory that names no CVE (most MAL, GO and RUSTSEC records) showed
only a summary, the packages and one link. The advisory sync now keeps both in `n_advisory_detail` (migration 244, one
row per advisory id; the details only for an advisory with no CVE, because one with CVEs has them in
`n_cve_source_record`).

Pinned here: the record parser (`_osv_detail_row`), its bounds (details cut at a boundary, aliases counted and
trimmed), the ingest (written, replaced, deleted when the record loses them or is withdrawn), the page (details through
the sanitising `markdown` filter, alias links by `normalize_page_id`, no network), the page's SELECT count (the same
with and without a row, one more than before this change for every id), and migration 244 (a re-run issues no
statement beyond the catalog read).

Written to run on the test VM only.
"""
import json
import os
import re
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support  # noqa: E402
from tests import sql_counter  # noqa: E402

MAL_DETAILED = "MAL-2026-7001"       # no CVE, details and aliases stored
GO_ALIASED = "GO-2024-0042"          # no CVE, aliases of every kind, details with hostile Markdown
GO_STALE = "GO-2024-0050"            # CVE-less rows an earlier sync wrote; its record has since gained a CVE alias
PYSEC_TWO = "PYSEC-2024-77"          # two CVEs: details live in the source record, the aliases in the detail table
MAL_BARE = "MAL-2026-7002"           # no detail row at all (not re-read by the sync yet)
CVE_A, CVE_B, CVE_EXTRA = "CVE-2024-11111", "CVE-2024-22222", "CVE-2024-99999"
GHSA = "GHSA-xpw8-rcwv-8f8p"


def osv_record(advisory_id, *, details=None, aliases=None, related=None, withdrawn=None, package="evil-pkg"):
    rec = {"id": advisory_id, "summary": f"Summary of {advisory_id}",
           "affected": [{"package": {"name": package, "ecosystem": "npm"}, "versions": ["1.0.0"]}]}
    for key, value in (("details", details), ("aliases", aliases), ("related", related), ("withdrawn", withdrawn)):
        if value is not None:
            rec[key] = value
    return rec


class DetailRowParserTest(unittest.TestCase):
    """The pure parser and its bounds; no database."""

    def setUp(self):
        from services import vuln_intel_service
        self.v = vuln_intel_service

    def test_details_and_aliases_are_kept_for_an_advisory_that_names_no_cve(self):
        row = self.v._osv_detail_row(osv_record(
            MAL_DETAILED, details="  Malicious code in evil-pkg.\n\n- steals tokens  ",
            aliases=[GHSA, MAL_DETAILED, GHSA, " PYSEC-2022-1 ", "", 7, None]))
        self.assertEqual(row["advisory_id"], MAL_DETAILED)
        self.assertEqual(row["details"], "Malicious code in evil-pkg.\n\n- steals tokens")
        # Trimmed, the advisory's own id and the duplicate dropped, non-strings dropped, the record's order kept.
        self.assertEqual(row["aliases"], [GHSA, "PYSEC-2022-1"])

    def test_an_advisory_that_names_a_cve_keeps_aliases_but_not_details(self):
        # The details of such an advisory are in n_cve_source_record already; a second copy has no reader.
        for key in ("aliases", "related"):
            rec = osv_record(PYSEC_TWO, details="Stored in the source record.", aliases=[GHSA])
            rec[key] = (rec.get(key) or []) + [CVE_A]
            row = self.v._osv_detail_row(rec)
            self.assertIsNone(row["details"], key)
            self.assertIn(GHSA, row["aliases"], key)

    def test_related_ids_are_not_aliases(self):
        row = self.v._osv_detail_row(osv_record(MAL_DETAILED, aliases=[GHSA], related=["PYSEC-2022-1"]))
        self.assertEqual(row["aliases"], [GHSA])

    def test_a_record_with_nothing_to_keep_gives_an_empty_row_the_writer_deletes(self):
        row = self.v._osv_detail_row(osv_record(MAL_BARE))
        self.assertEqual(row, {"advisory_id": MAL_BARE, "details": None, "aliases": None})

    def test_records_that_are_no_advisory_give_no_row(self):
        for rec in (None, [], "x", {}, {"id": 5}, {"id": "  "}, {"id": "CVE-2024-1"},
                    osv_record(MAL_DETAILED, details="gone", withdrawn="2026-01-01T00:00:00Z")):
            self.assertIsNone(self.v._osv_detail_row(rec), rec)

    def test_details_are_cut_at_a_paragraph_boundary_and_say_so(self):
        limit = self.v.OSV_DETAILS_MAX_CHARS
        paragraph = "word " * 100 + "\n\n"
        text = paragraph * (limit // len(paragraph) + 5)
        cut = self.v._bounded_details(text)
        self.assertLessEqual(len(cut), limit + 3)
        self.assertTrue(cut.endswith("\n\n…"))
        body = cut[:-3]
        self.assertTrue(text.startswith(body))
        self.assertTrue(text[len(body):].startswith(" \n\n"))              # cut where a blank line stood
        self.assertGreater(len(body), limit // 2)

    def test_a_text_with_no_boundary_is_cut_hard_and_one_within_the_bound_is_untouched(self):
        limit = self.v.OSV_DETAILS_MAX_CHARS
        cut = self.v._bounded_details("x" * (limit * 3))
        self.assertEqual(cut, "x" * limit + "\n\n…")
        exact = "y" * limit
        self.assertEqual(self.v._bounded_details(exact), exact)
        self.assertEqual(self.v._bounded_details("   "), "")
        self.assertEqual(self.v._bounded_details(None), "")
        self.assertEqual(self.v._bounded_details(["not text"]), "")

    def test_a_nul_character_never_reaches_the_database(self):
        # PostgreSQL text cannot hold NUL: one hostile record would fail the whole batch.
        self.assertEqual(self.v._bounded_details("ab\x00cd"), "abcd")
        row = self.v._osv_detail_row(osv_record(MAL_DETAILED, aliases=["GHSA\x00-x"]))
        self.assertEqual(row["aliases"], ["GHSA-x"])

    def test_aliases_are_bounded_in_count_and_length(self):
        many = [f"ALIAS-{n}" for n in range(self.v.OSV_ALIASES_MAX + 25)]
        long_one = "L" * (self.v.OSV_ALIAS_MAX_CHARS + 1)
        row = self.v._osv_detail_row(osv_record(MAL_DETAILED, aliases=[long_one] + many))
        self.assertEqual(len(row["aliases"]), self.v.OSV_ALIASES_MAX)
        self.assertNotIn(long_one, row["aliases"])
        self.assertEqual(row["aliases"][0], "ALIAS-0")
        self.assertIsNone(self.v._osv_detail_row(osv_record(MAL_DETAILED, aliases="GHSA-not-a-list"))["aliases"])


class AdvisoryDetailPageTest(unittest.TestCase):
    """The ingest into `n_advisory_detail`, the page that reads it, and migration 244. Needs PostgreSQL."""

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
            from models import User, db
            from services.vuln_intel_service import ingest_advisory_file
            admin = User(id="admin_cvp12f1", name="Admin CVP12F1", email="admin_cvp12f1@test.com")
            admin.role = "admin"
            db.session.add(admin)
            db.session.commit()
            cls.admin_id = admin.id
            hostile = ("## What it does\n\nSends `~/.npmrc` to a server.\n\n<script>alert('cvp12f1')</script>\n\n"
                       "[click](javascript:alert('cvp12f1b')) and [advisory](https://example.test/adv)\n\n"
                       "<img src=x onerror=alert('cvp12f1c')>")
            records = [
                osv_record(MAL_DETAILED, details="Malicious code in **evil-pkg** (npm).\n\n- steals tokens",
                           aliases=[GHSA]),
                osv_record(GO_ALIASED, details=hostile, aliases=[GHSA, "PYSEC-2022-1", "SNYK-JS-EVIL-1"],
                           package="example.com/go-lib"),
                osv_record(PYSEC_TWO, details="Stored in the source record.", aliases=[CVE_A, CVE_B, GHSA],
                           package="requests"),
                osv_record(MAL_BARE),
            ]
            ingest_advisory_file(json.dumps(records).encode(), db.session)
            # The window between two syncs: the advisory's rows still carry no CVE, its detail row already names one.
            from models.native import NativeAdvisoryDetail, NativeAdvisoryIntel
            db.session.add(NativeAdvisoryIntel(advisory_id=GO_STALE, cve="", ecosystem="go", package_name="example.com/x",
                                               source="osv", summary="Stale CVE-less rows"))
            db.session.add(NativeAdvisoryDetail(advisory_id=GO_STALE, details=None, aliases=[CVE_EXTRA, "cve-nonsense"]))
            db.session.commit()
            db.session.remove()

    def setUp(self):
        from models import db
        self.db = db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.app.config["CACHE"].clear()
        with self.client.session_transaction() as sess:
            sess["_user_id"] = self.admin_id
            sess["_fresh"] = True

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _get(self, advisory_id):
        resp = self.client.get(f"/cve/{advisory_id}")
        return resp, resp.data.decode("utf-8")

    def _detail(self, advisory_id):
        from models.native import NativeAdvisoryDetail
        return self.db.session.get(NativeAdvisoryDetail, advisory_id)

    # --- the ingest ----------------------------------------------------------------------------------------

    def test_the_ingest_stores_details_and_aliases_one_row_per_advisory(self):
        row = self._detail(MAL_DETAILED)
        self.assertEqual(row.details, "Malicious code in **evil-pkg** (npm).\n\n- steals tokens")
        self.assertEqual(row.aliases, [GHSA])
        self.assertEqual(self._detail(GO_ALIASED).aliases, [GHSA, "PYSEC-2022-1", "SNYK-JS-EVIL-1"])
        pysec = self._detail(PYSEC_TWO)
        self.assertIsNone(pysec.details)                        # the details belong to the source record
        self.assertEqual(pysec.aliases, [CVE_A, CVE_B, GHSA])
        self.assertIsNone(self._detail(MAL_BARE))               # nothing to keep, no row

    def test_a_later_ingest_replaces_the_row_and_deletes_it_when_the_record_loses_both(self):
        from services.vuln_intel_service import ingest_advisory_file
        advisory = "MAL-2026-7010"
        ingest_advisory_file(json.dumps([osv_record(advisory, details="first", aliases=[GHSA])]).encode(),
                             self.db.session)
        self.assertEqual(self._detail(advisory).details, "first")
        ingest_advisory_file(json.dumps([osv_record(advisory, details="second", aliases=["PYSEC-2022-1"])]).encode(),
                             self.db.session)
        self.db.session.expire_all()
        row = self._detail(advisory)
        self.assertEqual((row.details, row.aliases), ("second", ["PYSEC-2022-1"]))
        ingest_advisory_file(json.dumps([osv_record(advisory)]).encode(), self.db.session)
        self.db.session.expire_all()
        self.assertIsNone(self._detail(advisory))

    def test_a_withdrawn_advisory_takes_its_row_with_it(self):
        from services.vuln_intel_service import ingest_advisory_file
        advisory = "MAL-2026-7011"
        ingest_advisory_file(json.dumps([osv_record(advisory, details="to be withdrawn")]).encode(),
                             self.db.session)
        self.assertIsNotNone(self._detail(advisory))
        ingest_advisory_file(json.dumps([osv_record(advisory, withdrawn="2026-10-01T00:00:00Z")]).encode(),
                             self.db.session)
        self.db.session.expire_all()
        self.assertIsNone(self._detail(advisory))

    def test_a_hostile_record_does_not_cost_the_rest_of_the_batch(self):
        from services.vuln_intel_service import ingest_advisory_file
        records = [osv_record("MAL-2026-7020", details="nul \x00 inside", aliases=["a\x00b"]),
                   osv_record("MAL-2026-7021", details="fine")]
        ingest_advisory_file(json.dumps(records).encode(), self.db.session)
        self.assertEqual(self._detail("MAL-2026-7020").details, "nul  inside")
        self.assertEqual(self._detail("MAL-2026-7021").details, "fine")

    # --- the page ------------------------------------------------------------------------------------------

    def test_the_page_shows_the_details_as_sanitised_markdown(self):
        resp, html = self._get(MAL_DETAILED)
        self.assertEqual(resp.status_code, 200)
        self.assertIn('data-section="details"', html)
        self.assertIn("<strong>evil-pkg</strong>", html)
        self.assertIn("<li>steals tokens</li>", html)

    def test_hostile_markdown_in_the_details_is_neutralised(self):
        resp, html = self._get(GO_ALIASED)
        self.assertEqual(resp.status_code, 200)
        self.assertIn("<code>~/.npmrc</code>", html)
        self.assertNotIn("<script>alert('cvp12f1')", html)
        self.assertIn("&lt;script&gt;", html)                      # shown as text, not run
        images = re.findall(r"<img[^>]*>", html)                    # the product's own logo, and none from the advisory
        self.assertTrue(all("brand/mark" in tag for tag in images), images)
        self.assertNotIn("javascript:", html)
        self.assertIn('href="https://example.test/adv"', html)

    def test_aliases_link_by_the_one_page_id_rule_and_other_ids_are_text(self):
        _, html = self._get(GO_ALIASED)
        self.assertIn("data-advisory-aliases", html)
        self.assertIn(f'<a href="/cve/{GHSA}"', html)                     # a GHSA alias: its own page
        self.assertIn('<a href="/cve/PYSEC-2022-1"', html)                # an OSV id: its own page
        self.assertIn("SNYK-JS-EVIL-1", html)                             # anything else: plain text
        self.assertNotIn('href="/cve/SNYK-JS-EVIL-1"', html)
        self.assertIn('data-alias-text>SNYK-JS-EVIL-1<', html)

    def test_a_cve_alias_links_to_the_cve_page_and_a_malformed_one_is_text(self):
        resp, html = self._get(GO_STALE)
        self.assertEqual(resp.status_code, 200)
        self.assertIn(f'<a href="/cve/{CVE_EXTRA}"', html)
        self.assertIn('data-alias-text>cve-nonsense<', html)
        self.assertNotIn('href="/cve/cve-nonsense"', html)

    def test_an_advisory_with_cves_lists_each_cve_once_and_adds_the_other_aliases(self):
        # PYSEC_TWO's CVE rows come from the ingest; its two CVE aliases are the ones already listed.
        _, html = self._get(PYSEC_TWO)
        self.assertEqual(html.count(f'href="/cve/{CVE_A}"'), 1)
        self.assertEqual(html.count(f'href="/cve/{CVE_B}"'), 1)
        self.assertIn(f'<a href="/cve/{GHSA}"', html)

    def test_an_advisory_without_a_stored_row_renders_as_before(self):
        resp, html = self._get(MAL_BARE)
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn("data-advisory-aliases", html)
        self.assertNotIn('data-section="details"', html)

    def test_the_page_makes_no_network_call(self):
        import socket

        def refuse(*a, **k):
            raise AssertionError("outbound network call while rendering the advisory page")
        with patch("requests.sessions.Session.request", side_effect=refuse), \
                patch("urllib.request.urlopen", side_effect=refuse), \
                patch.object(socket, "create_connection", side_effect=refuse):
            for advisory in (MAL_DETAILED, GO_ALIASED, GO_STALE, PYSEC_TWO, MAL_BARE):
                self.assertEqual(self._get(advisory)[0].status_code, 200, advisory)

    def test_a_failed_detail_read_costs_the_detail_only(self):
        with patch("services.cve_page_service._load_advisory_detail", side_effect=RuntimeError("boom")):
            resp, html = self._get(MAL_DETAILED)
        self.assertEqual(resp.status_code, 200)
        self.assertIn(f'data-advisory-page="{MAL_DETAILED}"', html)
        self.assertIn("evil-pkg", html)
        self.assertNotIn('data-section="details"', html)

    # --- the statement budget ------------------------------------------------------------------------------

    def _selects(self, advisory_id):
        self.client.get(f"/cve/{advisory_id}")      # warm app-level caches
        with sql_counter.statements(self.db.engine, kinds=("select",)) as seen:
            self.client.get(f"/cve/{advisory_id}")
        return list(seen)

    def test_the_select_count_is_the_same_with_and_without_stored_details(self):
        # One detail read for every id, a row or not; an advisory that names CVEs still reads its source record on top.
        with_row = len(self._selects(MAL_DETAILED))
        self.assertEqual(len(self._selects(GO_ALIASED)), with_row)
        self.assertEqual(len(self._selects(MAL_BARE)), with_row)
        self.assertEqual(len(self._selects(PYSEC_TWO)), with_row + 1)
        reads = [s for s in self._selects(MAL_DETAILED) if "n_advisory_detail" in s]
        self.assertEqual(len(reads), 1)

    # --- migration 244 ---------------------------------------------------------------------------------------

    def test_the_table_exists_with_the_advisory_id_as_its_key(self):
        from sqlalchemy import text
        columns = {r[0]: r[1] for r in self.db.session.execute(text(
            "SELECT column_name, is_nullable FROM information_schema.columns "
            "WHERE table_schema = current_schema() AND table_name = 'n_advisory_detail'"))}
        self.assertEqual(set(columns), {"advisory_id", "details", "aliases", "updated_at"})
        self.assertEqual(columns["details"], "YES")
        self.assertEqual(columns["aliases"], "YES")                  # additive: nothing the old code must supply
        pk = self.db.session.execute(text(
            "SELECT a.attname FROM pg_index i JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey) "
            "WHERE i.indrelid = 'n_advisory_detail'::regclass AND i.indisprimary")).scalars().all()
        self.assertEqual(pk, ["advisory_id"])

    def test_the_migration_is_registered_once_under_its_number_and_is_a_noop_on_a_rerun(self):
        from services import migration_service
        names = [name for name, _ in migration_service._migration_list()]
        self.assertEqual([n for n in names if n.startswith("244_")], ["244_create_advisory_detail"])
        before = len(self._detail_rows())
        with sql_counter.statements(self.db.engine) as seen:
            migration_service._migrate_244_create_advisory_detail(self.app)
            migration_service._migrate_244_create_advisory_detail(self.app)
        writes = [s for s in seen if not s.lstrip().lower().startswith(("select", "begin", "rollback", "commit"))]
        self.assertEqual(writes, [])                  # no DDL, no SET LOCAL lock_timeout: the catalog read was enough
        self.assertEqual(len(self._detail_rows()), before)         # nothing dropped, nothing backfilled

    def _detail_rows(self):
        from models.native import NativeAdvisoryDetail
        return self.db.session.query(NativeAdvisoryDetail.advisory_id).all()


if __name__ == "__main__":
    unittest.main()
