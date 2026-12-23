"""Review of the feed-opening branch (856f7f2): INT-09 K7, what counts as the installation's own Maven registry.

While the intel feed is on, build-required SCA is allowed only with an enabled Maven registry profile that is not public
Maven Central or the Gradle plugin portal. The rule is a list of four public domains (`PUBLIC_BUILD_REGISTRY_DOMAINS`),
so every other public Maven repository passes as "the installation's own": a profile pointing at one of them satisfies
the gate and the readiness row, and the build resolves from a third party the feed promised to avoid.
"""
import pytest

import services.manual_scan_service as ms


@pytest.mark.parametrize('url', [
    'https://maven.google.com/',                       # Google's Android Maven repository
    'https://dl.google.com/dl/android/maven2/',
    'https://jitpack.io/',                             # public build service
    'https://repo.spring.io/release/',                 # Spring's public repository
    'https://repo.jenkins-ci.org/public/',
    'https://oss.sonatype.org/content/repositories/releases/',
    'https://s01.oss.sonatype.org/content/repositories/releases/',
])
def test_a_well_known_public_maven_repository_is_not_the_installations_own_registry(url):
    assert ms.is_public_build_registry(url) is True
