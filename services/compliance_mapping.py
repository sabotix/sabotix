"""RPT-07: the compliance mapping of the customer scan report, as data and pure functions.

A finding is related to the requirements of PCI DSS v4.0.1 and the controls of ISO/IEC 27001:2022 (Annex A) so a
customer's auditor can ask "how many findings touch 6.3.1". This is an *informative* mapping, not a compliance
statement: the report says so wherever the mapping is printed.

The table is static code on purpose (user decision K4): nobody edits it from a screen, and a change goes through code
review. It is the report's own editorial table. No published mapping from OWASP Top 10 to PCI DSS or ISO/IEC 27001
exists (OWASP publishes none; the ones found are vendor tables), so each row says what the requirement or control
covers and the source below says where that was read. Adding or removing a requirement, control or row is a data
change: `MAPPING_VERSION` goes up, which also moves the report's data snapshot hash.

Rules (plan `internal plan RPT-07`, section 4):
    * PCI: the requirements the scanner's own tag names (`PCI-4.0.1:<req>`, Fortify), then the requirements of the
      finding's first OWASP Top 10 2025 category (`OWASP_2025_TO_PCI`), then the CVE rule (6.3.1; 6.3.3 while the
      finding is open). A requirement reached by several sources is counted once, under the strongest source
      (tag, then category, then CVE rule).
    * ISO: the controls of the category, plus A.8.8 for a finding with a CVE (a known vulnerability) or A.8.28 for
      one without (a weakness in code).
    * A finding is counted under every requirement and control it relates to (K2), so totals can exceed the number of
      findings.
    * The report itself is the evidence for `EVIDENCE` (an internal scan, risk ranking, security testing); that is not
      a count of findings.
    * Turkish regulation (BDDK, SPK, DDO) has no finding mapping here: no source maps a weakness class to a provision
      (plan section 3.4). The template prints citations only, on request.
    * No text of PCI DSS or ISO/IEC 27001/27002 is copied: numbers, the public titles and our own short names only.
    * SOC 2 CC7.1, NIST SP 800-53 RA-5 and SI-2 and KVKK (Law No. 6698, Article 12) are evidence rows only (AUD-01,
      K10 a): the report says it can be used as evidence for them and maps no finding to them.
"""
import re

from utils.errors import N_

#: Printed in the report and part of the snapshot: a change of any table below raises it.
MAPPING_VERSION = '2026-11'
PCI_DSS_EDITION = 'v4.0.1'
ISO_27001_EDITION = 'ISO/IEC 27001:2022'

#: Where the table was read, with the date it was read (printed in docs/scan-reports.md and the evidence folder).
SOURCES_ACCESSED = '2026-10-08'
SOURCES = (
    ('PCI DSS v4.0.1, 6.2.4 (attack classes a-f)', 'https://ce.prod.cloudaware.com/frameworks/pci-dss-v4.0.1/06/02/04/'),
    ('PCI DSS v4.0.1, 6.3.1', 'https://ce.prod.cloudaware.com/frameworks/pci-dss-v4.0.1/06/03/01/'),
    ('PCI DSS v4.0.1, 6.3.2', 'https://ce.prod.cloudaware.com/frameworks/pci-dss-v4.0.1/06/03/02/'),
    ('PCI DSS v4.0.1, 11.3.1', 'https://ce.prod.cloudaware.com/frameworks/pci-dss-v4.0.1/11/03/01/'),
    ('OWASP Top 10:2025 (categories)', 'https://top10.owasp.org/2025'),
    ('MITRE CWE-1450, Weaknesses in OWASP Top Ten (2025)', 'https://cwe.mitre.org/data/definitions/1450.html'),
    ('ISO/IEC 27002:2022 control list', 'https://www.opensecurityarchitecture.org/frameworks/iso-27002-2022'),
    ('ISO/IEC 27002:2022 8.28 secure coding', 'https://www.upguard.com/compliance/iso-27001/8-28.md'),
    ('ISO/IEC 27002:2022 8.29 security testing', 'https://isms.online/iso-27002/control-8-29-security-testing-in-development-and-acceptance'),
    # AUD-01 part 1 (accessed `SOURCES_EXTENDED_ACCESSED`): the evidence-only rows below.
    ('SOC 2 Trust Services Criteria (2017, points of focus revised 2022), CC7.1',
     'https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022'),
    ('SOC 2 CC7.1 (secondary)', 'https://linfordco.com/?p=3919'),
    ('NIST SP 800-53 Rev. 5, RA-5 and SI-2', 'https://csrc.nist.gov/Pubs/sp/800/53/r5/upd1/Final'),
    ('KVKK Personal Data Security Guide (January 2018), a copy; Law No. 6698 Article 12',
     'https://www.turmob.org.tr/arsiv/mbs/resmigazete/-veri_guvenligi_rehberi.pdf'),
)
#: The date the four AUD-01 entries (the SOC 2, NIST and KVKK rows) were taken from the plan's source list.
SOURCES_EXTENDED_ACCESSED = '2026-10-23'

# -- PCI DSS v4.0.1 -------------------------------------------------------------------------------------------------

#: Our own short names (never PCI SSC's wording). Every code the tables below use is here.
PCI_REQUIREMENTS = {
    '2.2': N_('System components are configured and managed securely'),
    '3.5.1': N_('Stored account data is rendered unreadable'),
    '4.2.1': N_('Strong cryptography protects data in transit'),
    '6.2.1': N_('Bespoke and custom software is developed securely'),
    '6.2.4': N_('Software engineering techniques against common software attacks'),
    '6.3.1': N_('Security vulnerabilities are identified and risk-ranked'),
    '6.3.2': N_('Inventory of bespoke and custom software and third-party components'),
    '6.3.3': N_('Security patches are installed'),
    '6.4': N_('Public-facing web applications are protected against attacks'),
    '7.2': N_('Access to system components and data is defined and assigned'),
    '8.3': N_('Strong authentication for users and administrators'),
    '10.2': N_('Audit logs are implemented and record events'),
    '11.3.1': N_('Internal vulnerability scans'),
}

#: The attack classes of requirement 6.2.4 (a)-(f), in our words.
PCI_624_CLASSES = {
    'a': N_('Injection'),
    'b': N_('Data and data structures'),
    'c': N_('Cryptography usage'),
    'd': N_('Business logic'),
    'e': N_('Access control bypass'),
    'f': N_('High-risk vulnerabilities (6.3.1)'),
}

#: OWASP Top 10 2025 category -> (6.2.4 class or None, primary requirements, related requirements).
OWASP_2025_TO_PCI = {
    'A01': ('e', ['6.2.4'], ['7.2']),
    'A02': (None, ['2.2'], ['6.4']),
    'A03': ('f', ['6.3.1', '6.3.2', '6.3.3'], []),
    'A04': ('c', ['6.2.4'], ['3.5.1', '4.2.1']),
    'A05': ('a', ['6.2.4'], []),
    'A06': ('d', ['6.2.4'], ['6.2.1']),
    'A07': ('e', ['6.2.4'], ['8.3']),
    'A08': ('b', ['6.2.4'], ['6.3.2']),
    'A09': (None, ['10.2'], []),
    'A10': ('b', ['6.2.4'], []),
}

#: Requirements the report is evidence for rather than a count of findings: no row of findings, only the evidence line.
PCI_EVIDENCE_ONLY = ('11.3.1',)

# -- ISO/IEC 27001:2022 Annex A -------------------------------------------------------------------------------------

#: The public control titles.
ISO_CONTROLS = {
    'A.5.15': N_('Access control'),
    'A.5.17': N_('Authentication information'),
    'A.5.21': N_('Managing information security in the ICT supply chain'),
    'A.8.3': N_('Information access restriction'),
    'A.8.5': N_('Secure authentication'),
    'A.8.8': N_('Management of technical vulnerabilities'),
    'A.8.9': N_('Configuration management'),
    'A.8.15': N_('Logging'),
    'A.8.16': N_('Monitoring activities'),
    'A.8.19': N_('Installation of software on operational systems'),
    'A.8.24': N_('Use of cryptography'),
    'A.8.25': N_('Secure development life cycle'),
    'A.8.26': N_('Application security requirements'),
    'A.8.27': N_('Secure system architecture and engineering principles'),
    'A.8.28': N_('Secure coding'),
    'A.8.29': N_('Security testing in development and acceptance'),
}

OWASP_2025_TO_ISO = {
    'A01': ['A.5.15', 'A.8.3'],
    'A02': ['A.8.9'],
    'A03': ['A.5.21', 'A.8.19'],
    'A04': ['A.8.24'],
    'A05': ['A.8.28'],
    'A06': ['A.8.25', 'A.8.26', 'A.8.27'],
    'A07': ['A.8.5', 'A.5.17'],
    'A08': ['A.8.19', 'A.8.28'],
    'A09': ['A.8.15', 'A.8.16'],
    'A10': ['A.8.28'],
}

#: The controls the report is evidence for (not a count of findings).
ISO_EVIDENCE_ONLY = ('A.8.29',)

# -- other frameworks: evidence rows only (AUD-01, owner decision K10 a) --------------------------------------------

#: SOC 2 (AICPA 2017 Trust Services Criteria): our own short name; the criterion's text is not copied. The points of
#: focus could not be read (the AICPA download needs an account), so the name states the criterion's subject only.
SOC2_CRITERIA = {
    'CC7.1': N_('Vulnerabilities are monitored for continuously'),
}

#: NIST SP 800-53 Rev. 5: the public control names. No finding is mapped to them: the report is the evidence.
NIST_CONTROLS = {
    'RA-5': N_('Vulnerability monitoring and scanning'),
    'SI-2': N_('Flaw remediation'),
}

#: KVKK (Law No. 6698): Article 12, technical and administrative measures for data security. Only the Law's article is
#: cited. The Personal Data Security Guide's sentence on vulnerability scanning and penetration tests was not read in
#: the Guide itself (AUD-01 plan 3.1), so no Guide section is named.
KVKK_PROVISIONS = {
    '12': N_('Technical and administrative measures for data security'),
}

#: The name printed before a code in the evidence list. The KVKK label ends in "Article" so the code reads "... Article 12".
EVIDENCE_SCHEME_LABELS = {
    'pci': N_('PCI DSS'),
    'iso': N_('ISO/IEC 27001'),
    'soc2': N_('SOC 2'),
    'nist': N_('NIST SP 800-53'),
    'kvkk': N_('KVKK (Law No. 6698), Article'),
}

#: The code table of each scheme (the name of a code is looked up here).
EVIDENCE_NAMES = {'pci': PCI_REQUIREMENTS, 'iso': ISO_CONTROLS, 'soc2': SOC2_CRITERIA, 'nist': NIST_CONTROLS,
                  'kvkk': KVKK_PROVISIONS}

#: What this document can serve as evidence for, in the order the appendix prints it. The report is the evidence;
#: no finding is counted under the SOC 2, NIST or KVKK rows.
EVIDENCE = (('pci', '11.3.1'), ('pci', '6.3.1'), ('iso', 'A.8.29'), ('iso', 'A.8.8'),
            ('soc2', 'CC7.1'), ('nist', 'RA-5'), ('nist', 'SI-2'), ('kvkk', '12'))

# -- the rule for one finding ---------------------------------------------------------------------------------------

BASIS_TAG, BASIS_CATEGORY, BASIS_CVE, BASIS_RULE = 'tag', 'category', 'cve', 'rule'
#: Strongest first: a requirement reached by two sources is recorded under the first of them.
_PCI_BASIS_ORDER = (BASIS_TAG, BASIS_CATEGORY, BASIS_CVE)
_ISO_BASIS_ORDER = (BASIS_CATEGORY, BASIS_RULE)

#: The Fortify parser writes one `PCI-4.0.1:<requirement>` tag per requirement the rule names.
_PCI_TAG = re.compile(r'^PCI-4\.0\.1:(\d{1,2}(?:\.\d{1,3}){0,3})$')
#: `cls` 'f' also holds for these (6.2.4(f): exploitation of high-risk vulnerabilities as ranked by 6.3.1).
_HIGH_RISK = ('Critical', 'High')


def requirement_key(req):
    """Sort key of a requirement or control number: `2.2` < `6.2.4` < `10.2`; `A.8.8` < `A.8.15`."""
    return tuple(int(part) if part.isdigit() else 0 for part in re.split(r'[.]', req.replace('A.', '')))


def scanner_requirements(tags):
    """The PCI DSS v4.0.1 requirement numbers a scanner's tags name, in order of appearance, without repeats."""
    found = []
    for tag in tags or []:
        m = _PCI_TAG.match(tag) if isinstance(tag, str) else None
        if m and m.group(1) not in found:
            found.append(m.group(1))
    return found


def map_finding(*, owasp, tags, cve, state, severity, kev):
    """The mapping of one finding: `{'pci': [{'req', 'cls', 'basis'}], 'pci_classes': [...], 'iso': [{'ctrl',
    'basis'}]}`, requirements in number order. `owasp` is the finding's OWASP Top 10 2025 codes (the first one is the
    category it counts under), `cve` its effective CVE or None, `state` its report state, `kev` whether the CVE is in
    the KEV catalogue. `cls` is the 6.2.4 attack class and appears on the 6.2.4 entry only; `pci_classes` are all the
    classes (a-f) the finding falls in. A finding whose PCI list is empty is "not mapped" in the PCI table."""
    pci, iso = {}, {}

    def put_pci(req, basis, cls=None):
        old = pci.get(req)
        if old is None or _PCI_BASIS_ORDER.index(basis) < _PCI_BASIS_ORDER.index(old['basis']):
            pci[req] = {'req': req, 'cls': cls if cls is not None else (old or {}).get('cls'), 'basis': basis}
        elif cls is not None and old.get('cls') is None:
            old['cls'] = cls

    def put_iso(ctrl, basis):
        old = iso.get(ctrl)
        if old is None or _ISO_BASIS_ORDER.index(basis) < _ISO_BASIS_ORDER.index(old['basis']):
            iso[ctrl] = {'ctrl': ctrl, 'basis': basis}

    classes = []
    for req in scanner_requirements(tags):
        put_pci(req, BASIS_TAG)
    code = owasp[0] if owasp else None
    if code in OWASP_2025_TO_PCI:
        cls, primary, related = OWASP_2025_TO_PCI[code]
        for req in list(primary) + list(related):
            put_pci(req, BASIS_CATEGORY, cls if (cls and cls != 'f' and req == '6.2.4') else None)
        if cls:
            classes.append(cls)
    if cve:
        put_pci('6.3.1', BASIS_CVE)
        if state == 'open':
            put_pci('6.3.3', BASIS_CVE)
        if state == 'open' and (kev or severity in _HIGH_RISK) and 'f' not in classes:
            classes.append('f')
    if code in OWASP_2025_TO_ISO:
        for ctrl in OWASP_2025_TO_ISO[code]:
            put_iso(ctrl, BASIS_CATEGORY)
    put_iso('A.8.8' if cve else 'A.8.28', BASIS_RULE)
    return {'pci': [pci[r] for r in sorted(pci, key=requirement_key)],
            'pci_classes': sorted(classes),
            'iso': [iso[c] for c in sorted(iso, key=requirement_key)]}


def pci_rows_known():
    """The PCI requirements that get a row of findings even when none is counted: those the category table and the
    CVE rule can reach, in number order (the evidence-only ones are left out)."""
    reachable = {'6.3.1', '6.3.3'}
    for _cls, primary, related in OWASP_2025_TO_PCI.values():
        reachable.update(primary)
        reachable.update(related)
    return sorted(reachable - set(PCI_EVIDENCE_ONLY), key=requirement_key)


def iso_rows_known():
    """The ISO controls that get a row of findings (every control but the evidence-only ones), in number order."""
    return sorted(set(ISO_CONTROLS) - set(ISO_EVIDENCE_ONLY), key=requirement_key)
