#!/usr/bin/env python3
"""Write third_party/sandbox_jars.json from a Syft JSON scan of the build sandbox image (PROD-02-F2-5).

    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock anchore/syft:v1.52.0 docker:<image> -q -o syft-json > sandbox.syft.json
    python scripts/sandbox_jars_from_syft.py sandbox.syft.json IMAGE_ID

Keeps every ``java-archive`` artifact (name, version, the path of its first location, the licence text Syft read). An
artifact with no licence gets ``null``; one whose only licence is an unclassified licence file (Syft writes a ``sha256:``
digest for it) gets a fixed sentence. An artifact Syft left without a licence, whose own files do name one, gets it from
ARCHIVE_LICENCES below, with ``licence_source`` saying which file of the archive says so (read by hand from the archives
of the image, PROD-02-F2-5 licence sweep); for bsh the archive has none and the source is its POM on Maven Central. Then ``python scripts/third_party_notices.py sandbox`` rewrites the notice.

An artifact that still has no licence is matched against DISTRIBUTION_RULES below: the licence the Gradle, Maven or JDK
distribution states in its own LICENSE or NOTICE file for the files under a path prefix (``distribution_rule`` on the row).
The rule table and the SHA-256 of the distribution files it quotes are written into the inventory too, because the
notice generator reads nothing else. ``--distribution-only`` applies the rules again to the checked-in inventory, for when
a rule or an ARCHIVE_LICENCES entry changes and the image (and so the Syft scan) is not at hand.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INVENTORY = ROOT / 'third_party' / 'sandbox_jars.json'
#: Closes the inventory's "about" text; --distribution-only keeps everything before it.
ABOUT_TAIL = (' "distribution_rule" names the rule of "distribution_rules" (a path prefix) under which the Gradle, Maven or JDK '
              'distribution states its own licence for an archive that has none of its own (the distribution\'s LICENSE and NOTICE '
              'files, hashed in "distribution_files"); a row with licence null and no distribution_rule is not covered by anything.')
UNCLASSIFIED = '(licence file in the jar, not classified by Syft)'
#: Syft's text for these is a list it could not split cleanly; the archive's own words, shortened by hand.
OVERRIDES = {('jsch', '0.2.16'): 'Revised BSD ; ISC'}
#: Archives Syft read no licence from, whose own files name one (2026-10-16 sweep of the 249 archives without licence
#: information: META-INF/LICENSE*, NOTICE*, MANIFEST.MF, META-INF/maven/**/pom.xml, about.html, and archives nested in them).
#: (name, version) -> (licence, where the archive says so). Nothing here is read from an archive's name or from memory.
ARCHIVE_LICENCES = {
    ('xml-apis', '1.4.01'): (
        'Apache-2.0 ; W3C Software Notice and License and W3C Document License (the DOM bindings) ; SAX 2.0 released into the public domain',
        'archive:license/LICENSE (Apache License 2.0), license/NOTICE, license/LICENSE.dom-software.txt, '
        'license/LICENSE.dom-documentation.txt, license/LICENSE.sax.txt'),
    ('org.eclipse.jgit', '5.13.5.202508271544-r'): (
        'BSD-3-Clause (Eclipse Distribution License v1.0) ; MIT (the SHA-1 UbcCheck code)',
        'archive:about.html (Eclipse Distribution License - v 1.0 and SHA-1 UbcCheck - MIT), '
        'META-INF/maven/org.eclipse.jgit/org.eclipse.jgit/pom.xml header (SPDX-License-Identifier: BSD-3-Clause)'),
    ('org.eclipse.jgit.ssh.apache', '5.13.5.202508271544-r'): (
        'BSD-3-Clause (Eclipse Distribution License v1.0) ; MIT (the SHA-1 UbcCheck code)',
        'archive:about.html (Eclipse Distribution License - v 1.0 and SHA-1 UbcCheck - MIT), '
        'META-INF/maven/org.eclipse.jgit/org.eclipse.jgit.ssh.apache/pom.xml header (SPDX-License-Identifier: BSD-3-Clause)'),
    ('hawtjni-runtime', '1.17'): (
        'Apache-2.0',
        'archive:META-INF/MANIFEST.MF (Bundle-License: http://www.apache.org/licenses/LICENSE-2.0.txt), '
        'META-INF/maven/org.fusesource.hawtjni/hawtjni-runtime/pom.xml header (Licensed under the Apache License, Version 2.0)'),
    ('gradle-wrapper-main', '8.14.6'): (
        'Apache-2.0',
        'archive:gradle-wrapper.jar!/META-INF/LICENSE (Apache License 2.0; the jar nested in this archive, the outer archive has '
        'no licence file of its own). Syft lists the nested jar separately as gradle-wrapper UNKNOWN, with this licence'),
    ('google-api-services-storage-v1-rev20220705', '1.32.1'): (
        'The Apache Software License, Version 2.0',
        'embedded pom only: archive:META-INF/maven/com.google.apis/google-api-services-storage/pom.xml (<licenses>); '
        'the archive has no licence file. Syft lists the same archive a second time as google-api-services-storage '
        'v1-rev20220705-1.32.1, with this licence'),
    ('bsh', '2.0b6'): (
        'Apache-2.0 ; BSD-3-Clause (the ASM 1.3.6 classes repackaged under bsh/org/objectweb/asm/, Copyright (c) 2000-2011 '
        'INRIA, France Telecom)',
        'NOT in the archive (its META-INF holds only MANIFEST.MF and services/javax.script.ScriptEngineFactory, no licence or '
        'notice file). Read on 2026-10-16 from Maven Central, org.apache-extras.beanshell:bsh:2.0b6, whose bsh-2.0b6.jar is '
        'byte-identical to this file (SHA-1 fb418f9b33a0b951e9a2978b4b6ee93b2707e72f, the digest Central publishes, and the '
        'jar inside gradle-8.14.6-bin.zip, which matches the Dockerfile SHA-256): the POM, <licenses>: "Apache License, '
        'Version 2.0" (http://www.apache.org/licenses/LICENSE-2.0.txt). The source distribution bsh-2.0b6-src.zip from the '
        'same Central directory agrees: LICENSE is the Apache License 2.0, NOTICE reads "Licensed under the Apache License, '
        'Version 2.0.", README.md reads "BeanShell is licensed under the Apache License, version 2.0" (2.0b4 and earlier were '
        'LGPL and SPL, which this version is not); asm/LICENSE and the header of each bsh/org/objectweb/asm source file are '
        'the 3-clause BSD licence of ASM (INRIA, France Telecom), as the source distribution\'s LICENSE-TODO.txt says'),
}


#: The SHA-256 of the distribution files the rules below quote, at the path they have in the image. They are files of the
#: archives the Dockerfile downloads (each archive checked against the Dockerfile's digest on 2026-10-16: gradle-8.14.6-bin.zip,
#: apache-maven-3.9.16-bin.tar.gz, OpenJDK17U-jdk_x64_linux_hotspot_17.0.20.1_1.tar.gz; unpacked on the test VM, where
#: every one of the 243 archives without a licence was found at its image path).
DISTRIBUTION_FILES = {
    '/opt/gradle/LICENSE': '9536d88ea948603d18e232a13f5958d67807cd80828036b082bff171d2cf0703',
    '/opt/gradle/NOTICE': 'c2de5fd9adc7ccc4e1382a0e1f38ec6e14f8ca6e28d3c20289fe80353b019aa1',
    '/opt/maven/LICENSE': 'f414d4d8d468fb5bfd42bb8157c8bdca72255264e13060fb4ce2669b960fe12b',
    '/opt/maven/NOTICE': '9739dd84556b9458e60c049a24f4c78f3146b0d57cddaf5b4fbfb2f71da259eb',
    '/opt/maven/lib/aopalliance.license': 'f6960be1b71d602352d7d9de76a564f54f3dab550b23fa5674049f842116ca55',
    '/opt/maven/lib/plexus-cipher.license': 'cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30',
    '/opt/maven/lib/plexus-component-annotations.license': 'cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30',
    '/opt/maven/lib/plexus-sec-dispatcher.license': 'cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30',
    '/opt/maven/lib/slf4j-api.license': '6fbe2eaf44b193b8a40eed9208f52848572224ad8d7672dd09418aa174847e73',
    '/opt/java/openjdk/NOTICE': 'c02756bcd9fa8191bf0fda4451bc018414dd44ee35bf09922c24377a475e4b5a',
}

_GRADLE_FILES = ['/opt/gradle/LICENSE', '/opt/gradle/NOTICE']
#: The licence a distribution's own licence file states for the archives under a path prefix (read in full on 2026-10-16
#: from the files above). The first matching rule wins, so a rule for named archives sits before the rule for the whole
#: prefix. A rule whose ``licence`` is None is a refusal: the archive is not covered, and ``statement`` says why.
#: ``names`` are the artifactIds a file lists by name; no licence is taken from an archive's name beyond that.
DISTRIBUTION_RULES = [
    {'id': 'gradle-license-mit', 'prefix': '/opt/gradle/lib/', 'names': ['slf4j-api', 'jul-to-slf4j'],
     'licence': 'MIT',
     'files': ['/opt/gradle/LICENSE'],
     'statement': 'The section "Licenses for included components" of /opt/gradle/LICENSE lists org.slf4j:slf4j-api and '
                  'org.slf4j:jul-to-slf4j (with jcl-over-slf4j and log4j-over-slf4j) under the heading "MIT", with the MIT text '
                  '"Copyright (c) 2004-2017 QOS.ch".'},
    {'id': 'gradle-license-lgpl-trove4j', 'prefix': '/opt/gradle/lib/', 'names': ['trove4j'],
     'licence': 'LGPL-2.1 ; two classes (HashFunctions and PrimeFinder) under the CERN permission notice',
     'files': ['/opt/gradle/LICENSE'],
     'statement': 'The section "Licenses for included components" of /opt/gradle/LICENSE lists org.jetbrains.intellij.deps:trove4j '
                  'under the heading "LGPL 2.1" ("License for the GNU Trove library included by the Kotlin embeddable '
                  'compiler"), says two classes (HashFunctions and PrimeFinder) carry the CERN notice, and gives the source of '
                  'the modified library: https://github.com/JetBrains/intellij-deps-trove4j.'},
    {'id': 'gradle-apache-2.0', 'prefix': '/opt/gradle/lib/', 'names': None,
     'licence': 'Apache-2.0',
     'files': _GRADLE_FILES,
     'statement': '/opt/gradle/LICENSE is the Apache License 2.0 followed by "Licenses for included components", which names '
                  'the components that are not Apache-2.0 (EPL-1.0, 3-Clause BSD, MIT, CDDL, LGPL 2.1, Eclipse Distribution '
                  'License 1.0, BSD-style, EPL-2.0, MPL-2.0). /opt/gradle/NOTICE: "If any software distributed with Gradle does '
                  'not have an Apache 2 License, its license is explicitly listed in the LICENSE file." This archive is under '
                  '/opt/gradle/lib/ and is named by no earlier rule and by no exception in that list.'},
    {'id': 'maven-aopalliance', 'prefix': '/opt/maven/lib/aopalliance-1.0.jar', 'names': None,
     'licence': 'Public Domain',
     'files': ['/opt/maven/LICENSE', '/opt/maven/lib/aopalliance.license'],
     'statement': '/opt/maven/LICENSE: "lib/aopalliance-1.0.jar: aopalliance:aopalliance:jar:1.0 ... License: Public Domain '
                  '(unrecognized) ... (lib/aopalliance.license)"; the file lib/aopalliance.license reads "Public Domain".'},
    {'id': 'maven-plexus-cipher', 'prefix': '/opt/maven/lib/plexus-cipher-2.0.jar', 'names': None,
     'licence': 'Apache-2.0',
     'files': ['/opt/maven/LICENSE', '/opt/maven/lib/plexus-cipher.license'],
     'statement': '/opt/maven/LICENSE: "lib/plexus-cipher-2.0.jar: org.codehaus.plexus:plexus-cipher:jar:2.0 ... License: Apache '
                  'License, Version 2.0 (Apache-2.0)"; lib/plexus-cipher.license is the Apache License 2.0 text.'},
    {'id': 'maven-plexus-component-annotations', 'prefix': '/opt/maven/lib/plexus-component-annotations-2.2.0.jar', 'names': None,
     'licence': 'Apache-2.0',
     'files': ['/opt/maven/LICENSE', '/opt/maven/lib/plexus-component-annotations.license'],
     'statement': '/opt/maven/LICENSE: "lib/plexus-component-annotations-2.2.0.jar: org.codehaus.plexus:plexus-component-'
                  'annotations:jar:2.2.0 ... License: Apache License, Version 2.0 (Apache-2.0)"; '
                  'lib/plexus-component-annotations.license is the Apache License 2.0 text.'},
    {'id': 'maven-plexus-sec-dispatcher', 'prefix': '/opt/maven/lib/plexus-sec-dispatcher-2.0.jar', 'names': None,
     'licence': 'Apache-2.0',
     'files': ['/opt/maven/LICENSE', '/opt/maven/lib/plexus-sec-dispatcher.license'],
     'statement': '/opt/maven/LICENSE: "lib/plexus-sec-dispatcher-2.0.jar: org.codehaus.plexus:plexus-sec-dispatcher:jar:2.0 '
                  '... License: Apache License, Version 2.0 (Apache-2.0)"; lib/plexus-sec-dispatcher.license is the Apache '
                  'License 2.0 text.'},
    {'id': 'maven-slf4j-api', 'prefix': '/opt/maven/lib/slf4j-api-1.7.36.jar', 'names': None,
     'licence': 'MIT',
     'files': ['/opt/maven/LICENSE', '/opt/maven/lib/slf4j-api.license'],
     'statement': '/opt/maven/LICENSE: "lib/slf4j-api-1.7.36.jar: org.slf4j:slf4j-api:jar:1.7.36 ... License: MIT License (MIT)"; '
                  'lib/slf4j-api.license is the MIT text ("Copyright (c) 2004-2022 QOS.ch Sarl (Switzerland)").'},
    {'id': 'jdk-notice', 'prefix': '/opt/java/openjdk/', 'names': None,
     'licence': 'GPL-2.0 with the Classpath Exception',
     'files': ['/opt/java/openjdk/NOTICE'],
     'statement': '/opt/java/openjdk/NOTICE, "Declared Project Licenses": "made available under the terms of the GNU General '
                  'Public License, version 2, with the Classpath Exception" (SPDX-License-Identifier: GPL-2.0 WITH '
                  'Classpath-exception-2.0). This archive (lib/jrt-fs.jar) is a file of the JDK itself.'},
]


def distribution_rule(row: dict) -> dict | None:
    """The first rule whose prefix and names fit the archive at row['jar']."""
    for rule in DISTRIBUTION_RULES:
        if row['jar'].startswith(rule['prefix']) and (rule['names'] is None or row['name'] in rule['names']):
            return rule
    return None


def apply_archive_licences(rows: list[dict]) -> None:
    """Give a row Syft left without a licence the one ARCHIVE_LICENCES records for it (a row that has one is never touched)."""
    for row in rows:
        key = (row['name'], row['version'])
        if row['licence'] is None and key in ARCHIVE_LICENCES:
            row['licence'], row['licence_source'] = ARCHIVE_LICENCES[key]


def apply_distribution_rules(rows: list[dict]) -> None:
    """Set ``distribution_rule`` on every row that has no licence of its own (and drop a stale one)."""
    for row in rows:
        row.pop('distribution_rule', None)
        if row['licence'] is None:
            rule = distribution_rule(row)
            if rule is not None:
                row['distribution_rule'] = rule['id']


def distribution_block() -> dict:
    return {'distribution_files': dict(DISTRIBUTION_FILES), 'distribution_rules': [dict(rule) for rule in DISTRIBUTION_RULES]}


def clean(value: str) -> str | None:
    value = value.strip()
    if value.startswith('sha256:'):
        return None
    quoted = re.findall(r'"([^"]+)"(?:;link="[^"]*")?(?:;description="[^"]*")?', value)
    if quoted and ';link=' in value and not value.startswith('http'):
        return ' ; '.join(quoted)
    return re.sub(r';link=\S+', '', value)


def main(argv: list[str]) -> int:
    if argv == ['--distribution-only']:
        out = json.loads(INVENTORY.read_text(encoding='utf-8'))
        apply_archive_licences(out['jars'])
        apply_distribution_rules(out['jars'])
        out.update(distribution_block())
        out['about'] = out['about'].split(ABOUT_TAIL)[0] + ABOUT_TAIL
        INVENTORY.write_text(json.dumps(out, indent=1, ensure_ascii=False) + '\n', encoding='utf-8')
        return 0
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    scan = json.loads(Path(argv[0]).read_text(encoding='utf-8'))
    rows = []
    for artifact in scan['artifacts']:
        if artifact['type'] != 'java-archive':
            continue
        values = []
        for licence in artifact['licenses']:
            text = clean(licence.get('value') or licence.get('spdxExpression') or '')
            if text and text not in values:
                values.append(text)
        if values:
            licence = ' | '.join(values)
        else:
            licence = UNCLASSIFIED if artifact['licenses'] else None
        key = (artifact['name'], artifact['version'])
        row = {'jar': artifact['locations'][0]['path'], 'name': key[0], 'version': key[1], 'licence': OVERRIDES.get(key, licence)}
        rows.append(row)
    apply_archive_licences(rows)
    rows.sort(key=lambda row: (row['jar'], row['name']))
    apply_distribution_rules(rows)
    out = {'about': ('Java archives of the build sandbox image as Syft %s found them (anchore/syft:v%s, image ID %s, PROD-02-F2-5). '
                     '"licence" is the text Syft read from the archive (POM licences, manifest, a licence file); null means the '
                     'archive carries no licence metadata Syft could read. "licence_source" is set where Syft read none and the '
                     'archive itself names one in its own files, or, for bsh, its published POM and source distribution do (read by hand, see ARCHIVE_LICENCES in scripts/sandbox_jars_from_syft.py). Data for scripts/third_party_notices.py sandbox; '
                     're-read it with scripts/sandbox_jars_from_syft.py when a tool version in scan-build-sandbox/Dockerfile changes.')
                    % (scan['descriptor']['version'], scan['descriptor']['version'], argv[1]) + ABOUT_TAIL,
           'syft_version': scan['descriptor']['version'], 'image_id': argv[1], 'jars': rows, **distribution_block()}
    INVENTORY.write_text(json.dumps(out, indent=1, ensure_ascii=False) + '\n', encoding='utf-8')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
