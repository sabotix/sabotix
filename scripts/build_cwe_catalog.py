"""
CVP-06: build services/data/cwe_catalog.json from MITRE's CWE XML.

    curl -O https://cwe.mitre.org/data/xml/cwec_latest.xml.zip && unzip cwec_latest.xml.zip
    poetry run python scripts/build_cwe_catalog.py cwec_v4.20.xml

The app reads the bundled JSON and never goes to the network for CWE names
(CVP-00 decision 8: the catalogue ships with the release). Re-run this script
for a new CWE release and commit the result; the source version and date are
written into the file.

Each entry carries MITRE's official `name` and a `short` name for places where
the official one is a sentence ("Improper Neutralization of Special Elements
used in an SQL Command ('SQL Injection')"). `short` is the curated name below
when there is one, else the quoted alias in the official name, else the name.
"""
import json
import re
import sys

from defusedxml import ElementTree as ET

#: Short names the UI has used since FDI-09 (formerly CWE_NAMES in
#: services/threat_assessment_service.py). Kept verbatim so existing headlines
#: ("SQL injection in first-party code") do not change.
SHORT_NAMES = {
    16: 'Configuration', 20: 'Improper input validation', 22: 'Path traversal',
    77: 'Command injection', 78: 'OS command injection', 79: 'Cross-site scripting',
    89: 'SQL injection', 94: 'Code injection', 119: 'Buffer overflow',
    125: 'Out-of-bounds read', 190: 'Integer overflow', 200: 'Exposure of sensitive information',
    269: 'Improper privilege management', 287: 'Improper authentication',
    295: 'Improper certificate validation', 306: 'Missing authentication for a critical function',
    319: 'Cleartext transmission of sensitive information', 327: 'Broken or risky cryptographic algorithm',
    330: 'Insufficiently random values', 352: 'Cross-site request forgery',
    400: 'Uncontrolled resource consumption', 416: 'Use after free',
    434: 'Unrestricted file upload', 476: 'NULL pointer dereference',
    502: 'Deserialization of untrusted data', 601: 'Open redirect',
    611: 'XML external entity reference', 614: 'Sensitive cookie without Secure attribute',
    693: 'Protection mechanism failure', 770: 'Allocation of resources without limits',
    787: 'Out-of-bounds write', 798: 'Hard-coded credentials', 862: 'Missing authorization',
    863: 'Incorrect authorization', 917: 'Expression language injection',
    918: 'Server-side request forgery', 1021: 'Clickjacking',
    1321: 'Prototype pollution', 1333: 'Inefficient regular expression (ReDoS)',
}

ATTRIBUTION = ("CWE content: Copyright (c) 2006-2026, The MITRE Corporation. CWE and the CWE logo are trademarks "
               "of The MITRE Corporation. Used under the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html).")

_ALIAS_RE = re.compile(r"\('([^']+)'\)")
_MAX_DESCRIPTION = 280


def _local(tag):
    return tag.split('}', 1)[1] if '}' in tag else tag


def _first_sentence(text):
    text = ' '.join((text or '').split())
    match = re.match(r'(.+?[.!?])(\s|$)', text)
    sentence = match.group(1) if match else text
    return sentence if len(sentence) <= _MAX_DESCRIPTION else sentence[:_MAX_DESCRIPTION - 1].rstrip() + '…'


def build(xml_path):
    root = ET.parse(xml_path).getroot()
    entries = {}
    for elem in root.iter():
        kind = _local(elem.tag)
        if kind not in ('Weakness', 'Category'):
            continue
        number = int(elem.get('ID'))
        name = elem.get('Name', '').strip()
        description = ''
        for child in elem:
            if _local(child.tag) in ('Description', 'Summary'):
                description = ''.join(child.itertext())
                break
        alias = _ALIAS_RE.search(name)
        entries[str(number)] = {
            'name': name,
            'short': SHORT_NAMES.get(number) or (alias.group(1) if alias else name),
            'kind': kind.lower(),
            'abstraction': elem.get('Abstraction', ''),
            'status': elem.get('Status', ''),
            'description': _first_sentence(description),
        }
    return {
        'source': 'MITRE CWE',
        'version': root.get('Version', ''),
        'date': root.get('Date', ''),
        'attribution': ATTRIBUTION,
        'generated_by': 'scripts/build_cwe_catalog.py',
        'cwes': dict(sorted(entries.items(), key=lambda kv: int(kv[0]))),
    }


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    catalog = build(sys.argv[1])
    missing = sorted(n for n in SHORT_NAMES if str(n) not in catalog['cwes'])
    if missing:
        sys.exit(f"curated short names for CWEs missing from this release: {missing}")
    out = 'services/data/cwe_catalog.json'
    with open(out, 'w', encoding='utf-8') as fh:
        json.dump(catalog, fh, ensure_ascii=False, separators=(',', ':'), sort_keys=False)
        fh.write('\n')
    print(f"{out}: CWE {catalog['version']} ({catalog['date']}), {len(catalog['cwes'])} entries")
