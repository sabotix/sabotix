"""FEED-ENRICH-01 part 5 test fixtures: the ADV-28 project (tests/adv28_support.py) plus advisory rows and enrichment
rows. Not a test module.

Scenarios (each a finding the readers can move, and what moves it):
- `terser`: Dependency-Check's `html-minifier-terser` 7.2.0 for CVE-2022-37620, whose advisory names `html-minifier`
  (production 243381, class B). NVD's CPE bridge names the finding's own package.
- `litellm`: `litellm-enterprise` for CVE-2024-6825, whose advisory names `litellm` `<= 1.60.0` with no fixed version;
  the same test and project hold `litellm` 1.62.0 without the CVE. A derived fix 1.65.4 widens the range over it.
- `jline`: `org.jline:jline` for a CVE whose advisory names `jline:jline` (a Maven relocation).
- `spring`: Dependency-Check's `spring-core` whose scanned file is `spring-webmvc-6.1.5.jar`, for an advisory naming
  `spring-webmvc` `<= 6.1.0`; a derived fix 6.1.6 puts the file's version in range.
- `tomcat`: Dependency-Check's `spring-boot-starter-web` 3.5.9 for an advisory naming `tomcat-embed-core` (another
  groupId: a machine-verified mismatch, ADV-09 `absent`). A `starter_of` row says the starter brings it in (through
  `spring-boot-starter-tomcat`).
- `xerces`: `apache-xerces:xercesImpl` 2.12.1 scanned as `xercesImpl-2.12.1.jar`, for an advisory naming
  `xerces:xercesImpl` `< 2.12.2` (another groupId: a mismatch). The file is the scanner's own artifact, so ADV-28 part 1
  sees no other identity; an `artifact_file_name` row says `xercesImpl-2.12.1.jar` is `xerces:xercesImpl` 2.12.1.
"""
from tests.adv28_support import Adv28Case

TERSER_CVE = 'CVE-2022-37620'
LITELLM_CVE = 'CVE-2024-6825'
JLINE_CVE = 'CVE-2023-50572'
SPRING_CVE = 'CVE-2026-41844'
TOMCAT_CVE = 'CVE-2026-41010'
XERCES_CVE = 'CVE-2026-50001'
XERCES = 'xerces:xercesImpl'
BOOT = 'org.springframework.boot'
STARTER_WEB = f'{BOOT}:spring-boot-starter-web'
STARTER_TOMCAT = f'{BOOT}:spring-boot-starter-tomcat'
TOMCAT_CORE = 'org.apache.tomcat.embed:tomcat-embed-core'
TOMCAT_STARTER_ROW = {'ecosystem': 'maven', 'package': STARTER_WEB, 'relation': 'starter_of', 'depth': 2,
                      'via': [STARTER_TOMCAT]}
XERCES_FILE_ROW = {'ecosystem': 'maven', 'package': XERCES, 'file_stem': 'xercesImpl',
                   'file_name': 'xercesImpl-2.12.1.jar', 'version': '2.12.1'}


def starter_row(cve, value=None, *, module=TOMCAT_CORE, kind='starter_of', **fields):
    """A `starter_of` / `depends_on` row as the producer writes it: the advisory's module is the row's package, the
    starter or bundle is the value's."""
    row = rule(cve, kind, dict(value or TOMCAT_STARTER_ROW, relation=kind), ecosystem='maven', package=module,
               source='maven_pom', source_url='https://repo1.maven.org/maven2/x.pom')
    row.update(fields)
    return row


def file_name_row(cve, value=None, **fields):
    """An `artifact_file_name` row as `build_content_index_feed.file_name_rows` writes it."""
    value = value or XERCES_FILE_ROW
    row = rule(cve, 'artifact_file_name', value, ecosystem='maven', package=value['package'], source='content_index',
               source_url='https://repo1.maven.org/maven2/xerces/xercesImpl/', confidence='medium')
    row.update(fields)
    return row


def rule(cve, kind, value, **fields):
    row = {'advisory_id': None, 'cve': cve, 'ecosystem': None, 'package': None, 'kind': kind, 'value': value,
           'source': 'nvd_cpe', 'source_url': f'https://nvd.nist.gov/vuln/detail/{cve}', 'evidence': {},
           'derived_by': 'rule', 'model': None, 'derived_at': '2026-10-14', 'confidence': 'high', 'reviewed': None}
    row.update(fields)
    return row


def llm(cve, kind, value, *, reviewed=True, **fields):
    row = {'advisory_id': None, 'cve': cve, 'ecosystem': None, 'package': None, 'kind': kind, 'value': value,
           'source': 'llm', 'source_url': 'https://example.org/advisory', 'evidence': {'quote': 'q' * 30},
           'derived_by': 'llm', 'model': 'claude-opus-5-5', 'derived_at': '2026-10-22T03:00:00Z',
           'confidence': 'high',
           'reviewed': {'by': 'reviewer@example.com', 'at': '2026-10-24T10:00:00Z', 'method': 'sample'}
           if reviewed else None}
    row.update(fields)
    return row


class EnrichmentCase(Adv28Case):
    PREFIX = 'fe01'

    def setUp(self):
        super().setUp()
        self._clear_enrichment()

    def tearDown(self):
        self.db.session.rollback()
        self._clear_enrichment()
        super().tearDown()

    def _clear_enrichment(self):
        from models.native import NativeAdvisoryEnrichment
        self.db.session.query(NativeAdvisoryEnrichment).delete()
        self.db.session.commit()

    # -- rows -------------------------------------------------------------------------------------------------------

    def intel(self, cve, ecosystem, package, version_range, fixed=None, advisory_id=None):
        """One advisory row; the same row again (a second finding of one scenario) is not added twice."""
        from models.native import NativeAdvisoryIntel
        fields = dict(advisory_id=advisory_id or f'GHSA-{cve[-4:]}-test-0001', cve=cve, ecosystem=ecosystem,
                      package_name=package, vulnerable_version_range=version_range)
        row = self.db.session.query(NativeAdvisoryIntel).filter_by(**fields).first()
        if row is None:
            row = NativeAdvisoryIntel(first_patched_version=fixed, source='osv', **fields)
            self.db.session.add(row)
        self.db.session.commit()
        return row

    def enrich(self, *rows):
        """Through the one writer, as an import would."""
        from services.advisory_enrichment_service import apply_rows
        counts = apply_rows(self.db.session, list(rows), origin='import:fe01-test')
        self.db.session.commit()
        return counts

    def enrich_unreviewed(self, cve, kind, value, **fields):
        """A model's row nobody reviewed, put straight into the table (the writer would refuse it): the readers must
        not read it either."""
        from services.advisory_enrichment_service import records_of
        from models.native import NativeAdvisoryEnrichment
        [record] = records_of(llm(cve, kind, value, reviewed=True, **fields))
        record.update(reviewed=False, reviewed_by=None, reviewed_at=None, provenance=None)
        self.db.session.add(NativeAdvisoryEnrichment(origin='import:bypass', run_id='0' * 32, **record))
        self.db.session.commit()

    # -- scenarios --------------------------------------------------------------------------------------------------

    def terser(self, version='7.2.0', tags=None):
        finding = self.finding('html-minifier-terser', version, cve=TERSER_CVE, ecosystem='npm', tags=tags)
        self.intel(TERSER_CVE, 'npm', 'html-minifier', '<= 4.0.0')
        verdict = self.verdict(finding, [('html-minifier', '<= 4.0.0')], ecosystem='npm')
        return finding, verdict

    def litellm(self):
        finding = self.finding('litellm-enterprise', '0.1.0', cve=LITELLM_CVE, ecosystem='pypi')
        self.finding('litellm', '1.62.0', cve='CVE-2099-0001', ecosystem='pypi')
        self.intel(LITELLM_CVE, 'PyPI', 'litellm', '<= 1.60.0')
        verdict = self.verdict(finding, [('litellm', '<= 1.60.0')], ecosystem='pypi')
        return finding, verdict

    def jline(self):
        finding = self.finding('jline', '3.21.0', group='org.jline', cve=JLINE_CVE)
        self.intel(JLINE_CVE, 'Maven', 'jline:jline', '< 2.14.6')
        verdict = self.verdict(finding, [('jline:jline', '< 2.14.6')])
        return finding, verdict

    def spring(self):
        finding = self.finding('spring-core', '6.1.5', jar='spring-webmvc-6.1.5.jar', cve=SPRING_CVE)
        self.intel(SPRING_CVE, 'Maven', 'org.springframework:spring-webmvc', '<= 6.1.0')
        verdict = self.verdict(finding, [('org.springframework:spring-webmvc', '<= 6.1.0')])
        return finding, verdict

    def tomcat(self, name='spring-boot-starter-web', group=BOOT, packages=None):
        finding = self.finding(name, '3.5.9', group=group, cve=TOMCAT_CVE)
        packages = packages or [(TOMCAT_CORE, '< 10.1.40')]
        for package, version_range in packages:
            self.intel(TOMCAT_CVE, 'Maven', package, version_range)
        verdict = self.verdict(finding, packages)
        return finding, verdict

    def xerces(self, version='2.12.1'):
        finding = self.finding('xercesImpl', version, group='apache-xerces', cve=XERCES_CVE)
        self.intel(XERCES_CVE, 'Maven', XERCES, '< 2.12.2')
        verdict = self.verdict(finding, [(XERCES, '< 2.12.2')])
        return finding, verdict

    # -- what the readers answer ------------------------------------------------------------------------------------

    def judged(self, finding):
        from services.advisory_verdict_service import evaluate_single_finding
        self.db.session.expire_all()
        return evaluate_single_finding(finding, self.db.session)

    def confirmation(self, finding):
        from services.cpe_package_confirmation import package_confirmation
        return package_confirmation(self.db.session, finding)

    def untracked(self, finding, verdict):
        from services.advisory_content_service import untracked_advisory_risk
        return untracked_advisory_risk(self.db.session, finding, verdict)
