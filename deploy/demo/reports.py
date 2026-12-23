"""Scanner report files in the shapes the dashboard's parsers read, written from the demo's plan.

Standard library only. Every function takes the items present on one upload day and returns the text of one report.
"""
import hashlib
import json
import uuid
from xml.sax.saxutils import escape, quoteattr

from deploy.demo import catalog, company


def _dumps(data):
    return json.dumps(data, indent=1, sort_keys=True) + '\n'


def _stamp(day):
    return f'{day.isoformat()}T02:00:00Z'


def _vulns(items):
    return [catalog.VULNERABILITIES[i] for i in items if i in catalog.VULNERABILITIES]


def _purl(vuln_or_eco, name=None, version=None):
    if name is None:
        v = vuln_or_eco
        ecosystem, name, version = v['ecosystem'], v['package'], v['version']
    else:
        ecosystem = vuln_or_eco
    if ecosystem == 'maven':
        group, artifact = name.split(':', 1)
        return f'pkg:maven/{group}/{artifact}@{version}'
    if ecosystem == 'deb':
        return f'pkg:deb/debian/{name}@{version}?distro=debian-12'
    return f'pkg:{ecosystem}/{name}@{version}'


#: ecosystem -> (Trivy result type, the file it reads)
_TRIVY_TARGET = {'maven': ('pom', 'pom.xml'), 'npm': ('npm', 'package-lock.json'),
                 'pypi': ('pip', 'requirements.txt')}


def _trivy_vulnerability(v):
    return {
        'VulnerabilityID': v['cve'], 'PkgName': v['package'], 'PkgID': f"{v['package']}@{v['version']}",
        'InstalledVersion': v['version'], 'FixedVersion': v['fixed'], 'Severity': v['severity'].upper(),
        'Status': 'fixed' if v['fixed'] else 'affected', 'Title': v['title'], 'Description': v['description'],
        'PrimaryURL': f"https://avd.aquasec.com/nvd/{v['cve'].lower()}",
        'CVSS': {'nvd': {'V3Score': v['cvss']}}, 'CweIDs': list(v['cwes']),
    }


def trivy(project, ecosystem, items, day, *, image=None):
    vulns = _vulns(items)
    results = []
    if image:
        os_vulns = [v for v in vulns if v['ecosystem'] == 'deb']
        packages = {(v['package'], v['version']) for v in os_vulns} | set(catalog.CLEAN_PACKAGES['deb'])
        results.append({
            'Target': f'{image} (debian 12.4)', 'Class': 'os-pkgs', 'Type': 'debian',
            'Packages': [{'ID': f'{n}@{ver}', 'Name': n, 'Version': ver} for n, ver in sorted(packages)],
            'Vulnerabilities': [_trivy_vulnerability(v) for v in os_vulns],
        })
    kind, target = _TRIVY_TARGET[ecosystem]
    lang = [v for v in vulns if v['ecosystem'] == ecosystem]
    licences = [company.LICENCES[i] for i in items if i in company.LICENCES]
    packages = ({(v['package'], v['version']) for v in lang} | {(n, ver) for n, ver, _l, _c in licences}
                | set(catalog.CLEAN_PACKAGES[ecosystem]))
    listed = [{'ID': f'{n}@{ver}', 'Name': n, 'Version': ver} for n, ver in sorted(packages)]
    results.append({'Target': target, 'Class': 'lang-pkgs', 'Type': kind, 'Packages': listed,
                    'Vulnerabilities': [_trivy_vulnerability(v) for v in lang]})
    if ecosystem == 'pypi':
        results.append({'Target': target, 'Class': 'license', 'Packages': listed, 'Licenses': [
            {'Severity': 'HIGH', 'Category': category, 'PkgName': name, 'PkgID': f'{name}@{version}',
             'FilePath': '', 'Name': licence, 'Confidence': 1,
             'Link': f'https://pypi.org/project/{name}/{version}/'}
            for name, version, licence, category in licences]})
    report = {'SchemaVersion': 2, 'CreatedAt': _stamp(day), 'ArtifactName': image or project,
              'ArtifactType': 'container_image' if image else 'filesystem', 'Results': results}
    if image:
        report['Metadata'] = {'OS': {'Family': 'debian', 'Name': '12.4'}}
    return _dumps(report)


_GRYPE_TYPE = {'deb': 'deb', 'maven': 'java-archive', 'npm': 'npm', 'pypi': 'python'}


def grype(project, items, day, *, image):
    matches = []
    for v in _vulns(items):
        name = v['package'].split(':', 1)[-1]
        path = '/var/lib/dpkg/status' if v['ecosystem'] == 'deb' else f"/app/lib/{name}-{v['version']}.jar"
        matches.append({
            'vulnerability': {
                'id': v['ghsa'] or v['cve'], 'severity': v['severity'],
                'namespace': 'debian:distro:debian:12' if v['ecosystem'] == 'deb' else 'github:language:java',
                'dataSource': v['source'], 'description': v['description'], 'urls': [v['source']],
                'fix': {'versions': [v['fixed']] if v['fixed'] else [],
                        'state': 'fixed' if v['fixed'] else 'wont-fix'},
                'cvss': [{'version': '3.1', 'type': 'Primary', 'metrics': {'baseScore': v['cvss']}}],
            },
            'relatedVulnerabilities': [{'id': v['cve'], 'description': v['description']}],
            'artifact': {'name': name, 'version': v['version'], 'type': _GRYPE_TYPE[v['ecosystem']],
                         'purl': _purl(v), 'locations': [{'path': path}]},
        })
    return _dumps({
        'matches': matches,
        'distro': {'name': 'debian', 'version': '12'},
        'source': {'type': 'image', 'target': {'userInput': image}},
        'descriptor': {'name': 'grype', 'version': '0.104.0', 'timestamp': _stamp(day)},
    })


def dependency_check(project, items, day):
    dependencies = {}
    for v in _vulns(items):
        artifact = v['package'].split(':', 1)[1]
        file_name = f"{artifact}-{v['version']}.jar"
        dependency = dependencies.setdefault(file_name, {
            'fileName': file_name, 'filePath': f'target/dependency/{file_name}',
            'packages': [{'id': _purl(v)}], 'vulnerabilities': []})
        dependency['vulnerabilities'].append({
            'name': v['cve'], 'source': 'NVD', 'severity': v['severity'].upper(), 'description': v['description'],
            'cvssv3': {'baseScore': v['cvss']}, 'cwes': list(v['cwes'])})
    for package, version in catalog.CLEAN_PACKAGES['maven']:
        file_name = f"{package.split(':', 1)[1]}-{version}.jar"
        dependencies.setdefault(file_name, {'fileName': file_name, 'filePath': f'target/dependency/{file_name}',
                                            'packages': [{'id': _purl('maven', package, version)}]})
    return _dumps({
        'reportSchema': '1.1', 'scanInfo': {'engineVersion': '12.1.0'},
        'projectInfo': {'name': project, 'reportDate': _stamp(day)},
        'dependencies': [dependencies[key] for key in sorted(dependencies)],
    })


def semgrep(items):
    rules, results = {}, []
    for item in items:
        rule = catalog.CODE_RULES[item]
        rules[rule['rule']] = {
            'id': rule['rule'], 'name': rule['rule'], 'shortDescription': {'text': rule['name']},
            'defaultConfiguration': {'level': rule['level']},
            'properties': {'tags': [f"CWE-{rule['cwe']}", 'security']},
        }
        results.append({
            'ruleId': rule['rule'], 'level': rule['level'], 'message': {'text': rule['message']},
            'locations': [{'physicalLocation': {
                'artifactLocation': {'uri': rule['file']},
                'region': {'startLine': rule['line'], 'snippet': {'text': rule['code']}}}}],
            'fingerprints': {'matchBasedId/v1': hashlib.sha256(item.encode()).hexdigest()},
        })
    return _dumps({
        '$schema': 'https://json.schemastore.org/sarif-2.1.0.json', 'version': '2.1.0',
        'runs': [{'tool': {'driver': {'name': 'Semgrep', 'semanticVersion': '1.140.0',
                                      'rules': [rules[key] for key in sorted(rules)]}},
                  'results': results,
                  'invocations': [{'executionSuccessful': True}]}],
    })


def gitleaks(items, day):
    findings = []
    for item in items:
        rule, description, path, line = company.SECRETS[item]
        commit = hashlib.sha1(item.encode()).hexdigest()
        findings.append({
            'RuleID': rule, 'Description': description, 'File': path, 'StartLine': line, 'EndLine': line,
            # What `gitleaks --redact` writes: the demo holds no value, real or made up.
            'Secret': 'REDACTED', 'Match': 'REDACTED', 'Commit': commit, 'Date': _stamp(day),
        })
    return _dumps(findings)


_ZAP_RISK = {1: 'Low (Medium)', 2: 'Medium (High)', 3: 'High (Medium)'}


def zap(project, items, day):
    host = f'{project}.wobblewick.example.com'
    alerts = []
    for item in items:
        plugin, name, risk, cwe, path, method, param = company.ALERTS[item]
        uri = f'https://{host}{path}'
        alerts.append(
            f'<alertitem><pluginid>{plugin}</pluginid><alertRef>{plugin}</alertRef><alert>{escape(name)}</alert>'
            f'<name>{escape(name)}</name><riskcode>{risk}</riskcode><confidence>2</confidence>'
            f'<riskdesc>{_ZAP_RISK[risk]}</riskdesc><desc>{escape(name)} on the sample application.</desc>'
            f'<solution>Set the header or check the input on the server.</solution>'
            f'<reference>https://www.zaproxy.org/docs/alerts/{plugin}/</reference><cweid>{cwe}</cweid>'
            f'<instances><instance><uri>{escape(uri)}</uri><method>{method}</method>'
            f'<param>{escape(param)}</param></instance></instances></alertitem>')
    return (f'<?xml version="1.0"?>\n<OWASPZAPReport version="2.17.0" generated={quoteattr(_stamp(day))}>\n'
            f'<site name={quoteattr("https://" + host)} host={quoteattr(host)} port="443" ssl="true">\n'
            f'<alerts>\n' + '\n'.join(alerts) + '\n</alerts>\n</site>\n</OWASPZAPReport>\n')


def cyclonedx(project, ecosystem, items, day):
    vulns = _vulns(items)
    components = {}
    for v in vulns:
        components[_purl(v)] = (v['package'], v['version'])
    for name, version in catalog.CLEAN_PACKAGES[ecosystem]:
        components[_purl(ecosystem, name, version)] = (name, version)
    return _dumps({
        'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'version': 1,
        'serialNumber': 'urn:uuid:' + str(uuid.uuid5(uuid.NAMESPACE_URL, f'{project}/{day.isoformat()}')),
        'metadata': {'timestamp': _stamp(day), 'component': {'type': 'application', 'name': project},
                     'tools': [{'name': 'syft', 'version': '1.38.0'}]},
        'components': [{'type': 'library', 'bom-ref': ref, 'name': name, 'version': version, 'purl': ref}
                       for ref, (name, version) in sorted(components.items())],
        'vulnerabilities': [{
            'id': v['cve'], 'description': v['description'],
            'recommendation': f"Upgrade {v['package']} to {v['fixed']}." if v['fixed'] else '',
            'ratings': [{'severity': v['severity'].lower(), 'score': v['cvss'], 'method': 'CVSSv31'}],
            'cwes': [int(c.split('-')[1]) for c in v['cwes']],
            'affects': [{'ref': _purl(v)}],
        } for v in vulns],
    })
