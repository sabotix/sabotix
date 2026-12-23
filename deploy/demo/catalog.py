"""The real vulnerabilities and clean packages the demo's reports name, and the invented code findings beside them.

Everything in VULNERABILITIES is public fact, checked on 2026-12-23:
- package, affected version, fixed version and CVE <-> GHSA/Debian advisory: OSV (`source` is that record;
  `POST https://api.osv.dev/v1/query` with the package and version returns it).
- severity: the advisory's own (GitHub for the language packages, NVD's primary rating for the Debian ones).
- cvss and cwes: the NVD record of the CVE (`https://nvd.nist.gov/vuln/detail/<cve>`).
- epss: FIRST's score of 2026-12-22 (`https://api.first.org/data/v1/epss`).
- kev: the date CISA added it to the Known Exploited Vulnerabilities catalogue, as that catalogue said on 2026-12-23.
The descriptions are ours and short. A new entry is added the same way, never from memory.
"""


def _vuln(ecosystem, package, version, fixed, cve, advisory, severity, cvss, cwes, epss, title, description, kev=None):
    return {'ecosystem': ecosystem, 'package': package, 'version': version, 'fixed': fixed, 'cve': cve,
            'ghsa': advisory if advisory.startswith('GHSA-') else '', 'severity': severity, 'cvss': cvss,
            'cwes': cwes, 'epss': epss, 'kev': kev, 'title': title, 'description': description,
            'source': f'https://osv.dev/vulnerability/{advisory}'}


VULNERABILITIES = {
    # -- npm ----------------------------------------------------------------------------------------------------
    'react2shell': _vuln(
        'npm', 'react-server-dom-webpack', '19.0.0', '19.0.1', 'CVE-2025-55182', 'GHSA-fv66-9v8q-g76r', 'Critical',
        10.0, ('CWE-502',), 0.99731, 'React2Shell: remote code execution in React Server Components',
        'A crafted request to a Server Function endpoint is deserialised unsafely and runs code on the server.',
        kev='2025-12-05'),
    'next-middleware': _vuln(
        'npm', 'next', '15.1.0', '15.2.3', 'CVE-2025-29927', 'GHSA-f82v-jwr5-mffw', 'Critical', 9.1,
        ('CWE-285', 'CWE-863'), 0.99705, 'Authorization bypass in Next.js middleware',
        'A request header makes Next.js skip its middleware, and with it the authorization done there.',
        kev='2026-12-16'),
    'lodash-template': _vuln(
        'npm', 'lodash', '4.17.20', '4.17.21', 'CVE-2021-23337', 'GHSA-35jh-r3h4-6jhm', 'High', 7.2, ('CWE-94',),
        0.20608, 'Command injection through lodash template', 'The template function runs code from its options.'),
    'lodash-redos': _vuln(
        'npm', 'lodash', '4.17.20', '4.17.21', 'CVE-2020-28500', 'GHSA-29mw-wpgm-hmr9', 'Medium', 5.3, (),
        0.07424, 'Regular expression denial of service in lodash', 'trim and toNumber take very long on some input.'),
    'minimist-pollution': _vuln(
        'npm', 'minimist', '1.2.5', '1.2.6', 'CVE-2021-44906', 'GHSA-xvch-5gv4-984h', 'Critical', 9.8, ('CWE-1321',),
        0.04581, 'Prototype pollution in minimist', 'Arguments can add properties to every object.'),
    'axios-ssrf': _vuln(
        'npm', 'axios', '1.6.8', '1.7.4', 'CVE-2024-39338', 'GHSA-8hc4-vh64-cxmj', 'High', 7.5, ('CWE-918',),
        0.01207, 'Server-side request forgery in axios', 'A path-relative address is sent to another host.'),
    'express-redirect': _vuln(
        'npm', 'express', '4.18.2', '4.19.2', 'CVE-2024-29041', 'GHSA-rv95-896h-c2vc', 'Medium', 6.1,
        ('CWE-1286', 'CWE-601'), 0.00786, 'Open redirect in express',
        'A malformed address passes an allow list and redirects elsewhere.'),
    'jwt-algorithm': _vuln(
        'npm', 'jsonwebtoken', '8.5.1', '9.0.0', 'CVE-2022-23540', 'GHSA-qwph-4952-7xr6', 'Medium', 6.4,
        ('CWE-287', 'CWE-347'), 0.00702, 'Signature check bypass in jsonwebtoken',
        'An insecure default algorithm lets an unsigned token pass.'),
    'semver-redos': _vuln(
        'npm', 'semver', '7.3.8', '7.5.2', 'CVE-2022-25883', 'GHSA-c2qf-rxjj-qqgw', 'High', 5.3, ('CWE-1333',),
        0.02761, 'Regular expression denial of service in semver', 'A crafted range takes very long to parse.'),
    'ws-headers': _vuln(
        'npm', 'ws', '8.16.0', '8.17.1', 'CVE-2024-37890', 'GHSA-3h5v-q93c-6h6q', 'High', 7.5, ('CWE-476',),
        0.01357, 'Denial of service in ws', 'A request with very many headers stops the server.'),
    'follow-redirects-url': _vuln(
        'npm', 'follow-redirects', '1.15.3', '1.15.4', 'CVE-2023-26159', 'GHSA-jchw-25xp-jwwc', 'Medium', 6.1,
        ('CWE-20', 'CWE-601'), 0.00797, 'Improper URL handling in follow-redirects',
        'A host name can be read differently and redirect to another site.'),
    'path-to-regexp-redos': _vuln(
        'npm', 'path-to-regexp', '0.1.7', '0.1.10', 'CVE-2024-45296', 'GHSA-9wv6-86v2-598j', 'High', 7.5,
        ('CWE-1333',), 0.00932, 'Backtracking regular expression in path-to-regexp',
        'Some route patterns make matching block the process.'),
    'cross-spawn-redos': _vuln(
        'npm', 'cross-spawn', '7.0.3', '7.0.5', 'CVE-2024-21538', 'GHSA-3xgq-45jj-v275', 'High', 7.5, ('CWE-1333',),
        0.00868, 'Regular expression denial of service in cross-spawn', 'A long argument takes very long to escape.'),
    # -- maven --------------------------------------------------------------------------------------------------
    'log4shell': _vuln(
        'maven', 'org.apache.logging.log4j:log4j-core', '2.14.1', '2.15.0', 'CVE-2021-44228', 'GHSA-jfh8-c2jp-5v3q',
        'Critical', 10.0, ('CWE-20', 'CWE-400', 'CWE-502', 'CWE-917'), 0.99999,
        'Log4Shell: remote code execution through a log line',
        'A logged string with a JNDI lookup makes the server load and run code.', kev='2021-12-10'),
    'log4j-incomplete': _vuln(
        'maven', 'org.apache.logging.log4j:log4j-core', '2.14.1', '2.16.0', 'CVE-2021-45046', 'GHSA-7rjr-3q55-vv33',
        'Critical', 9.0, ('CWE-917',), 0.99978, 'Incomplete fix for Log4Shell',
        'The first fix still allows lookups in some configurations.', kev='2023-05-01'),
    'spring4shell': _vuln(
        'maven', 'org.springframework:spring-beans', '5.3.17', '5.3.18', 'CVE-2022-22965', 'GHSA-36p3-wjmg-h94x',
        'Critical', 9.8, ('CWE-94',), 0.99638, 'Spring4Shell: remote code execution through data binding',
        'Data binding reaches class loader properties on JDK 9 and later.', kev='2022-04-04'),
    'text4shell': _vuln(
        'maven', 'org.apache.commons:commons-text', '1.9', '1.10.0', 'CVE-2022-42889', 'GHSA-599f-7c49-w659',
        'Critical', 9.8, ('CWE-94',), 0.99931, 'Code execution in Apache Commons Text',
        'String interpolation runs script and lookup prefixes from untrusted text.'),
    'jackson-nesting': _vuln(
        'maven', 'com.fasterxml.jackson.core:jackson-databind', '2.13.2.2', '2.13.4.2', 'CVE-2022-42003',
        'GHSA-jjjh-jjxp-wpff', 'High', 7.5, ('CWE-502',), 0.03846, 'Resource exhaustion in jackson-databind',
        'Deeply nested arrays use up the stack.'),
    'jackson-arrays': _vuln(
        'maven', 'com.fasterxml.jackson.core:jackson-databind', '2.13.2.2', '2.13.4', 'CVE-2022-42004',
        'GHSA-rgv9-q543-rqg4', 'High', 7.5, ('CWE-502',), 0.03846, 'Deep array nesting in jackson-databind',
        'A crafted document exhausts resources while it is read.'),
    'snakeyaml-deserialise': _vuln(
        'maven', 'org.yaml:snakeyaml', '1.33', '2.0', 'CVE-2022-1471', 'GHSA-mjmj-j48q-9wg2', 'High', 8.3,
        ('CWE-20', 'CWE-502'), 0.99498, 'Unsafe deserialisation in SnakeYAML',
        'The default constructor creates any class a document names.'),
    'commons-io-dos': _vuln(
        'maven', 'commons-io:commons-io', '2.11.0', '2.14.0', 'CVE-2024-47554', 'GHSA-78wr-2p64-hpwj', 'High', 4.3,
        ('CWE-400',), 0.01315, 'Denial of service in Apache Commons IO', 'Some XML input makes a reader loop.'),
    'protobuf-dos': _vuln(
        'maven', 'com.google.protobuf:protobuf-java', '3.25.1', '3.25.5', 'CVE-2024-7254', 'GHSA-735f-pc8j-v9w8',
        'High', 7.5, ('CWE-400', 'CWE-674', 'CWE-787'), 0.02772, 'Stack exhaustion in protobuf-java',
        'Nested unknown fields overflow the stack.'),
    # -- pypi ---------------------------------------------------------------------------------------------------
    'requests-verify': _vuln(
        'pypi', 'requests', '2.31.0', '2.32.0', 'CVE-2024-35195', 'GHSA-9wx4-h78v-vm56', 'Medium', 5.6,
        ('CWE-670',), 0.0034, 'Certificate check stays off in a requests session',
        'After one request with verify=False later requests of the session are not verified either.'),
    'jinja-attribute': _vuln(
        'pypi', 'jinja2', '3.1.3', '3.1.4', 'CVE-2024-34064', 'GHSA-h75v-3vvj-5mfj', 'Medium', 5.4, ('CWE-79',),
        0.00979, 'HTML attribute injection in Jinja', 'The xmlattr filter accepts keys that add attributes.'),
    'urllib3-redirect': _vuln(
        'pypi', 'urllib3', '2.0.6', '2.0.7', 'CVE-2023-45803', 'GHSA-g4mx-q9vg-27p4', 'Medium', 4.2, ('CWE-200',),
        0.00593, 'Request body kept after a redirect in urllib3', 'A 303 redirect forwards the body it should drop.'),
    'pyyaml-load': _vuln(
        'pypi', 'pyyaml', '5.3.1', '5.4', 'CVE-2020-14343', 'GHSA-8q59-q68h-6hv4', 'Critical', 9.8, ('CWE-20',),
        0.0624, 'Code execution through PyYAML full_load', 'Loading an untrusted document can run code.'),
    'cryptography-pkcs12': _vuln(
        'pypi', 'cryptography', '42.0.0', '42.0.4', 'CVE-2024-26130', 'GHSA-6vqw-3v5j-54x4', 'High', 7.5,
        ('CWE-476',), 0.00831, 'Crash in cryptography PKCS12 serialisation',
        'A mismatched key and certificate stop the process.'),
    'werkzeug-debugger': _vuln(
        'pypi', 'werkzeug', '2.3.7', '3.0.3', 'CVE-2024-34069', 'GHSA-2g68-c3qc-8985', 'High', 7.5, ('CWE-352',),
        0.03397, 'Code execution through the Werkzeug debugger',
        'A page the developer visits can reach the debugger and run code.'),
    'gunicorn-smuggling': _vuln(
        'pypi', 'gunicorn', '21.2.0', '22.0.0', 'CVE-2024-1135', 'GHSA-w3h3-4rj7-4ph4', 'High', 7.5, ('CWE-444',),
        0.02996, 'Request smuggling in Gunicorn', 'A malformed Transfer-Encoding header is accepted.'),
    'certifi-root': _vuln(
        'pypi', 'certifi', '2023.5.7', '2023.7.22', 'CVE-2023-37920', 'GHSA-xqr8-7jwr-rhp7', 'High', 7.5,
        ('CWE-345',), 0.00568, 'Removed root certificate still trusted by certifi',
        'Certificates of a withdrawn authority are still accepted.'),
    'pillow-eval': _vuln(
        'pypi', 'pillow', '10.0.0', '10.2.0', 'CVE-2023-50447', 'GHSA-3f63-hfp8-52jq', 'Critical', 8.1,
        ('CWE-94', 'CWE-95'), 0.01689, 'Code execution in Pillow', 'ImageMath.eval runs code from its environment.'),
    # -- Debian 12 (source package names) -------------------------------------------------------------------------
    'openssl-dh': _vuln(
        'deb', 'openssl', '3.0.11-1~deb12u2', '3.0.13-1~deb12u1', 'CVE-2023-5678', 'DEBIAN-CVE-2023-5678', 'Medium',
        5.3, ('CWE-606', 'CWE-754'), 0.05091, 'Slow Diffie-Hellman key checks in OpenSSL',
        'Very long parameters make key generation and checks take very long.'),
    'expat-overflow': _vuln(
        'deb', 'expat', '2.5.0-1', '2.5.0-1+deb12u1', 'CVE-2024-45491', 'DEBIAN-CVE-2024-45491', 'Critical', 9.8,
        ('CWE-190',), 0.0113, 'Integer overflow in Expat', 'A large document overflows a size calculation.'),
    'glibc-iconv': _vuln(
        'deb', 'glibc', '2.36-9+deb12u4', '2.36-9+deb12u6', 'CVE-2024-2961', 'DEBIAN-CVE-2024-2961', 'High', 7.3,
        ('CWE-787',), 0.8833, 'Out-of-bounds write in glibc iconv',
        'Converting to a Chinese character set can write past the buffer.'),
    'zlib-minizip': _vuln(
        'deb', 'zlib', '1:1.2.13.dfsg-1', '', 'CVE-2023-45853', 'DEBIAN-CVE-2023-45853', 'Critical', 9.8,
        ('CWE-190',), 0.03448, 'Integer overflow in zlib minizip',
        'A long file name overflows a buffer while an archive is written. Debian publishes no fixed package.'),
    'curl-cookie': _vuln(
        'deb', 'curl', '7.88.1-10+deb12u4', '7.88.1-10+deb12u5', 'CVE-2023-46218', 'DEBIAN-CVE-2023-46218', 'Medium',
        6.5, ('CWE-178',), 0.01994, 'Cookie domain bypass in curl', 'A cookie can be set for an unrelated domain.'),
}

#: Wrong matches, the kind a scanner makes when it goes by a product's name: the vulnerability is real and the package is
#: real, but the advisory names another package (OSV, 2026-12-23: neither advisory lists the one here).
VULNERABILITIES['log4shell-wrong-jar'] = dict(
    VULNERABILITIES['log4shell'], package='org.slf4j:log4j-over-slf4j', version='1.7.36')
VULNERABILITIES['snakeyaml-wrong-jar'] = dict(
    VULNERABILITIES['snakeyaml-deserialise'], package='org.snakeyaml:snakeyaml-engine', version='2.6')

#: Packages the reports list beside the vulnerable ones, for the component inventory. No finding names them.
CLEAN_PACKAGES = {
    'npm': (('react', '19.0.0'), ('uuid', '9.0.1'), ('zod', '3.23.8'), ('pino', '9.5.0')),
    'maven': (('org.slf4j:slf4j-api', '2.0.16'), ('com.google.guava:guava', '33.3.1-jre')),
    'pypi': (('flask', '3.0.3'), ('sqlalchemy', '2.0.36'), ('click', '8.1.7')),
    'deb': (('base-files', '12.4+deb12u5'), ('ca-certificates', '20230311')),
}


def _rule(language, rule, name, level, cwe, path, line, code, message):
    return {'language': language, 'rule': rule, 'name': name, 'level': level, 'cwe': cwe, 'file': path, 'line': line,
            'code': code, 'message': message}


#: Code findings, in files of the invented repositories. `language` is the project's ecosystem.
CODE_RULES = {
    'sql-format': _rule(
        'maven', 'java.lang.security.audit.formatted-sql-string.formatted-sql-string', 'Formatted SQL string', 'error',
        '89', 'src/main/java/com/example/parcel/SearchRepository.java', 58,
        'String sql = "SELECT * FROM parcel WHERE sender = \'" + sender + "\'";',
        'The query is built from a request value. Use a prepared statement.'),
    'sql-format-test': _rule(
        'maven', 'java.lang.security.audit.formatted-sql-string.formatted-sql-string', 'Formatted SQL string', 'error',
        '89', 'src/test/java/com/example/parcel/SearchFixtures.java', 21,
        'String sql = "SELECT * FROM parcel WHERE id = " + fixtureId;',
        'The query is built from a value. Use a prepared statement.'),
    'weak-hash': _rule(
        'maven', 'java.lang.security.audit.crypto.use-of-md5.use-of-md5', 'Use of MD5', 'warning', '328',
        'src/main/java/com/example/stock/Checksum.java', 17, 'MessageDigest.getInstance("MD5")',
        'MD5 is broken. Use SHA-256.'),
    'xml-external-entity': _rule(
        'maven', 'java.lang.security.audit.xxe.documentbuilderfactory-disallow-doctype-decl-missing'
        '.documentbuilderfactory-disallow-doctype-decl-missing', 'XML parser allows DOCTYPE', 'warning', '611',
        'src/main/java/com/example/stock/ImportReader.java', 33, 'DocumentBuilderFactory.newInstance()',
        'Turn off DOCTYPE declarations.'),
    'response-write': _rule(
        'npm', 'javascript.express.security.audit.xss.direct-response-write.direct-response-write',
        'Direct response write', 'warning', '79', 'src/routes/label.js', 44, 'res.send("<h1>" + req.query.title)',
        'A request value is written into the page without escaping.'),
    'path-join': _rule(
        'npm', 'javascript.lang.security.audit.path-traversal.path-join-resolve-traversal.path-join-resolve-traversal',
        'Path traversal through path.join', 'warning', '22', 'src/files/download.js', 19,
        'path.join(base, req.params.name)', 'A request value becomes part of a file path.'),
    'open-redirect': _rule(
        'npm', 'javascript.express.security.audit.express-open-redirect.express-open-redirect', 'Open redirect',
        'warning', '601', 'src/routes/login.js', 71, 'res.redirect(req.query.next)',
        'The redirect target comes from the request.'),
    'subprocess-shell': _rule(
        'pypi', 'python.lang.security.audit.subprocess-shell-true.subprocess-shell-true', 'Subprocess with a shell',
        'error', '78', 'sorter/belt.py', 88, 'subprocess.run(f"move {lane}", shell=True)',
        'A value reaches a shell. Pass the arguments as a list.'),
    'yaml-load': _rule(
        'pypi', 'python.lang.security.deserialization.avoid-pyyaml-load.avoid-pyyaml-load', 'Unsafe YAML load',
        'warning', '502', 'sorter/config.py', 14, 'yaml.load(handle)', 'Use yaml.safe_load.'),
    'debug-enabled': _rule(
        'pypi', 'python.flask.security.audit.debug-enabled.debug-enabled', 'Flask debug mode', 'warning', '489',
        'sorter/web.py', 102, 'app.run(debug=True)', 'Debug mode gives whoever reaches it a console.'),
}
