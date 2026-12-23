"""INV-06: the operating-system and runtime rows a scan report adds to the component inventory.

Pure functions, no database and no network: the Trivy and CycloneDX parsers and `scan_component_service.rows_from`
share them. Three kinds of row come out of a report, besides the language packages MAL-01 always kept:

* an **OS package**: ecosystem `advisory_ecosystems.os_ecosystem(family, release)` (`amazon:2023`, `debian:12`),
  name as the package manager writes it, version `[epoch:]version[-release]`, the same text a finding of that package
  carries as `component_version` (so the Components page can pair a row with its open findings);
* a **JDK installation**: ecosystem `jdk`, key = the vendor (`corretto`, `temurin`, `semeru`, `oracle`, `zulu`,
  `openjdk`), version in JEP 223 form (`21.0.12.1`). Derived from an OS package's name (`jdk_entry`) and read from
  Syft's JVM component (`jdk_entry_from_jvm`); `rows_from` collapses the two;
* the **distribution itself**: ecosystem `os`, key = the family (`amazon`), version = the release the ecosystem key
  names (`2023`) (`os_entry`).

Checked on real output (2026-10-23, Trivy 0.68.2 and Syft 1.55.0, `amazoncorretto:21-al2023-headless` and
`eclipse-temurin:21-jre`): Trivy writes an OS package's version as `Epoch`, `Version` and `Release`, and its
vulnerabilities' `InstalledVersion` is `[epoch:]version[-release]` of the three; Syft's CycloneDX `version` of an OS
package is that same text. Syft's JVM component writes no `syft:metadata:*` property (no implementor): the vendor is
read from the `repository_url` qualifier of its Package URL, then from its namespace. IBM Semeru's component is
`pkg:generic/ibm/java_sdk` (Syft 1.55.0, 2026-11-19; INV-09).
"""
import re
from urllib.parse import unquote

from services.advisory_ecosystems import JDK, OS

# -- OS packages ----------------------------------------------------------------------------------------------------


def os_package_version(epoch, version, release):
    """`[epoch:]version[-release]`, the text Trivy gives a vulnerability's `InstalledVersion`. An epoch of 0 or none is
    not written. '' without a version."""
    version = version.strip() if isinstance(version, str) else ''
    if not version:
        return ''
    release = release.strip() if isinstance(release, str) else ''
    text = f'{version}-{release}' if release else version
    if isinstance(epoch, bool) or not isinstance(epoch, (int, str)):
        return text
    try:
        number = int(epoch)
    except ValueError:
        return text
    return f'{number}:{text}' if number > 0 else text


_EPOCH_RE = re.compile(r'[?&]epoch=(\d+)')


def os_package_version_from_purl(purl):
    """The version of an OS package's Package URL in `os_package_version`'s form: the `@version` (percent-decoded) with
    the `epoch=` qualifier in front (`pkg:rpm/amazon/x@21.0.12%2B13-1.amzn2023.1?epoch=1` -> `1:21.0.12+13-1.amzn2023.1`).
    '' when there is none."""
    if not isinstance(purl, str) or '@' not in purl:
        return ''
    body, _, qualifiers = purl.partition('?')
    version = unquote(body.rsplit('@', 1)[1].split('#', 1)[0]).strip()
    if not version:
        return ''
    match = _EPOCH_RE.search('?' + qualifiers) if qualifiers else None
    return os_package_version(int(match.group(1)) if match else 0, version, '')


_RELEASE_NUMBERS_RE = re.compile(r'^v?(\d+)(?:\.(\d+))?')
#: Families whose release is `major.minor` (the others are named by their major alone: `debian:12`, `amazon:2023`).
_MAJOR_MINOR_FAMILIES = frozenset({'alpine', 'ubuntu', 'opensuse-leap'})


def os_entry(family, release):
    """The inventory entry of the distribution itself: `('os', '', <family>, <release label>)`, or None when the family or
    the release is unknown. The family is Trivy's name (`amzn` -> `amazon`); the label is the release as the
    ecosystem key (`os_ecosystem`) reads it: `12.4` -> `12`, `3.19.1` -> `3.19` (alpine), `22.04` (ubuntu), so Trivy's
    `2023.12.20261021 (Amazon Linux)` and Syft's `2023` are one row."""
    from services.os_identity import normalize_family, normalize_release
    family = normalize_family(family)
    release = normalize_release(release)
    if not family or not release:
        return None
    numbers = _RELEASE_NUMBERS_RE.match(release)
    if not numbers:
        return None
    label = numbers.group(1)
    if family in _MAJOR_MINOR_FAMILIES and numbers.group(2) is not None:
        label = f'{label}.{numbers.group(2)}'
    return OS, '', family, label


# -- JDK installations ----------------------------------------------------------------------------------------------

#: The vendor keys a `jdk` row can carry (every vendor below and in the JVM readers). An internal advisory's `jdk` row
#: names one of these (INV-06 part 3): any other name would match no inventory row.
JDK_VENDORS = ('corretto', 'temurin', 'semeru', 'oracle', 'zulu', 'openjdk')

_SUBPACKAGE = r'(?:-headless|-devel|-jmods|-javadoc(?:-zip)?|-src|-demo|-static-libs|-slowdebug|-fastdebug)?'
#: OS package name -> vendor (every pattern matches the whole name; names are lower-cased first). Corretto 8's rpm is
#: `java-1.8.0-amazon-corretto`, hence `[\d.]+`.
_JDK_PACKAGE_PATTERNS = (
    ('corretto', re.compile(r'^java-[\d.]+-amazon-corretto' + _SUBPACKAGE + r'$')),
    ('temurin', re.compile(r'^temurin-\d+-(?:jdk|jre)$')),
    ('semeru', re.compile(r'^ibm-semeru-(?:open|certified)-\d+-(?:jdk|jre)$')),
    ('oracle', re.compile(r'^jdk-\d+$')),
    ('zulu', re.compile(r'^zulu\d+-(?:jdk|jre)$')),
    ('openjdk', re.compile(r'^java-[\d.]+-openjdk' + _SUBPACKAGE + r'$')),
    ('openjdk', re.compile(r'^openjdk-\d+-(?:jdk|jre)(?:-headless)?$')),
)

_EVR_EPOCH_RE = re.compile(r'^\d+:')
_BUILD_RE = re.compile(r'[+~].*$')
_LEADING_NUMBERS_RE = re.compile(r'^\d+(?:\.\d+)*')
_JAVA8_UPDATE_RE = re.compile(r'^(\d+)u(\d+)')
_JAVA8_OLD_RE = re.compile(r'^1\.(\d+)\.(\d+)[_.](\d+)')


def jdk_version(text):
    """A JDK version in JEP 223 form `major.minor.security[.patch]`, or None when `text` does not start with one.

    `21.0.4+7` -> `21.0.4` (the build is dropped), `21.0.12.1+1-LTS` -> `21.0.12.1`, `17` -> `17.0.0`, `1.8.0_504` and
    `8u504` -> `8.0.504`, rpm Corretto 8's `1.8.0_432.b06` -> `8.0.432`, Adoptium's `21.0.4.0.0+7` -> `21.0.4`
    (trailing zero fields past the third are not part of the form).
    """
    if not isinstance(text, str):
        return None
    text = _BUILD_RE.sub('', text.strip())
    match = _JAVA8_UPDATE_RE.match(text)
    if match:
        return f'{match.group(1)}.0.{match.group(2)}'
    match = _JAVA8_OLD_RE.match(text)
    if match:
        return f'{match.group(1)}.{match.group(2)}.{match.group(3)}'
    match = _LEADING_NUMBERS_RE.match(text)
    if not match:
        return None
    fields = match.group(0).split('.')
    while len(fields) > 3 and fields[-1] == '0':
        fields.pop()
    while len(fields) < 3:
        fields.append('0')
    return '.'.join(fields)


def _upstream_version(evr):
    """The part of `[epoch:]version[-release]` between the epoch and the last hyphen."""
    text = _EVR_EPOCH_RE.sub('', (evr or '').strip())
    return text.rsplit('-', 1)[0] if '-' in text else text


def jdk_entry(package_name, package_version):
    """The `('jdk', '', <vendor>, <version>)` entry an OS package of a known JDK name stands for, or None.

    `java-21-amazon-corretto-headless` at `1:21.0.12+13-1.amzn2023.1` -> `corretto` `21.0.12`. The sub-packages of one
    JDK (headless, devel, ...) give the same entry, so `rows_from` keeps one row.
    """
    name = (package_name or '').strip().lower()
    for vendor, pattern in _JDK_PACKAGE_PATTERNS:
        if pattern.match(name):
            version = jdk_version(_upstream_version(package_version))
            return (JDK, '', vendor, version) if version else None
    return None


#: What a JVM component's Package URL says about its vendor, from most to least specific. `repository_url` is the
#: source repository Syft read out of the JVM's `release` file (`SOURCE_REPO`); Syft's own namespace is only
#: azul / sun / ibm / oracle, and Corretto and Temurin both come out as `oracle/openjdk`.
_REPOSITORY_VENDORS = (
    ('adoptium', 'temurin'), ('temurin', 'temurin'), ('corretto', 'corretto'), ('ibmruntimes', 'semeru'),
    ('openj9', 'semeru'), ('azul', 'zulu'), ('zulu', 'zulu'),
)
_NAMESPACE_VENDORS = {'azul': 'zulu', 'zulu': 'zulu', 'ibm': 'semeru', 'sun': 'oracle',
                      # The namespaces our own SBOM export writes (INV-06 part 4, `pkg:generic/<vendor>/jdk`); Syft
                      # never writes them, so reading a Syft BOM is unchanged.
                      'corretto': 'corretto', 'temurin': 'temurin', 'semeru': 'semeru'}
#: The product part of a JVM component's Package URL. `java_sdk` is what Syft writes for IBM Semeru (INV-09:
#: `pkg:generic/ibm/java_sdk@21.0.13.0.3%2B1-LTS?repository_url=...ibmruntimes/openj9-openjdk-jdk21.git`).
_JVM_PRODUCTS = frozenset({'jdk', 'jre', 'openjdk', 'zulu', 'java_sdk'})
_REPOSITORY_RE = re.compile(r'[?&]repository_url=([^&#]+)')


def is_jvm_product(name):
    """Is `name` (any case) the product part of a JVM component: `jdk`, `jre`, `openjdk`, `zulu` or `java_sdk`? A Grype
    binary finding of a JVM names its package so (INV-09 K3)."""
    return isinstance(name, str) and name.strip().lower() in _JVM_PRODUCTS


def namespace_vendor(namespace):
    """The `jdk` vendor a Package URL namespace names (`ibm` -> `semeru`, `azul` -> `zulu`, `sun` -> `oracle`, the
    vendors' own names), or None. Syft's `oracle` is not one: it writes Corretto and Temurin under `oracle/openjdk`."""
    return _NAMESPACE_VENDORS.get(namespace.strip().lower()) if isinstance(namespace, str) else None


def is_jvm_purl(purl):
    """Is this the Package URL of Syft's JVM catalogue (`pkg:generic/<vendor>/<jdk|jre|openjdk|zulu|java_sdk>@<version>`)?
    `java_sdk` is IBM Semeru's product name (INV-09 K1); the product is read in any case."""
    if not isinstance(purl, str) or not purl.startswith('pkg:generic/'):
        return False
    parts = purl[len('pkg:generic/'):].split('?', 1)[0].split('@', 1)[0].split('/')
    return len(parts) == 2 and parts[1].lower() in _JVM_PRODUCTS


def vendor_from_hint(text):
    """The `jdk` vendor a free text names (a source repository address, an install path such as
    `/usr/lib/jvm/java-21-amazon-corretto/release`), read with `_REPOSITORY_VENDORS`, or '' when it names none
    (`/opt/java/openjdk/release` is Temurin's and Semeru's alike). Case does not matter."""
    lowered = text.lower() if isinstance(text, str) else ''
    for word, name in _REPOSITORY_VENDORS:
        if word in lowered:
            return name
    return ''


def jdk_entry_from_jvm(purl, install_path=''):
    """The `('jdk', '', <vendor>, <version>)` entry of Syft's JVM component, or None when it is not one.

    Vendor, in order: the `repository_url` qualifier (`github.com/adoptium/jdk21u.git` -> `temurin`), the install path
    Syft recorded (`/usr/lib/jvm/java-21-amazon-corretto/release`), the Package URL's namespace (azul, ibm, sun,
    oracle with the `jdk` / `jre` product), else `openjdk` (the distribution's own build, or a vendor not told apart).
    INV-09 K1: Semeru's `pkg:generic/ibm/java_sdk@21.0.13.0.3%2B1-LTS?repository_url=...ibmruntimes/openj9-openjdk-jdk21.git`
    is `semeru` `21.0.13.0.3` (the repository first, the `ibm` namespace when the qualifier is missing).
    """
    if not is_jvm_purl(purl):
        return None
    body, _, qualifiers = purl.partition('?')
    namespace_and_product, _, version = body[len('pkg:generic/'):].rpartition('@')
    namespace, _, product = namespace_and_product.partition('/')
    namespace, product = namespace.lower(), product.lower()
    version = jdk_version(unquote(version))
    if not version:
        return None
    match = _REPOSITORY_RE.search('?' + qualifiers) if qualifiers else None
    vendor = (vendor_from_hint(unquote(match.group(1)) if match else '')
              or vendor_from_hint(install_path or ''))
    if not vendor:
        vendor = _NAMESPACE_VENDORS.get(namespace)
    if not vendor:
        vendor = 'oracle' if namespace == 'oracle' and product in ('jdk', 'jre') else 'openjdk'
    return JDK, '', vendor, version
