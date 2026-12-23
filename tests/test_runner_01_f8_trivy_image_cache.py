"""RUNNER-01 part 4.4a finding F8: Trivy Image keeps its layer cache in memory when the scanner database volume is mounted.

Measured on the part 4.4a acceptance cluster (job 29): with `MANUAL_SCAN_SCANNER_DB_VOLUME` set, the volume's two
read-only `subPath` mounts at `/tmp/trivy-cache/db` and `/java-db` make the kubelet create `/tmp/trivy-cache` owned by
root (mode 2755 with the fsGroup), and `trivy image` (default cache backend `fs`) ended `mkdir /tmp/trivy-cache/fanal:
permission denied`. `trivy fs` defaults to `memory` and was never affected. The fix is one argument pair on the Trivy
Image step, only when the volume is mounted; the filesystem Trivy step and every Job without the volume stay byte for
byte (the golden fixture holds that for every other case). No database and no application.
"""
import pytest

import services.k8s_scan_job_service as k8s
import services.scan_definition_service as sds
from tests import manual_scan_golden_manifests as golden

REPORT = '/workspace/.reports/task-1.json'
OFFLINE = {'scanner_db_volume': 'pvc/scanner-db'}
MEMORY = ['--cache-backend', 'memory']


def _image_argv(snapshot, settings=None):
    return k8s._trivy_image_argv(REPORT, [golden.IMAGE_TARGET], settings=settings, job=golden._job(snapshot))


def _pairs(argv, flag):
    return [argv[index + 1] for index, token in enumerate(argv) if token == flag]


@pytest.mark.parametrize('snapshot', [dict(OFFLINE, feed_mode=False), dict(OFFLINE, feed_mode=True)])
def test_an_image_scan_with_the_volume_keeps_its_cache_in_memory_once_after_the_cache_dir(snapshot):
    argv = _image_argv(snapshot)
    assert _pairs(argv, '--cache-backend') == ['memory'], argv
    assert argv.index('--cache-backend') > argv.index('--cache-dir')
    assert _pairs(argv, '--cache-dir') == [k8s.TRIVY_CACHE_DIR]          # the databases are still read from there
    assert argv[-1] == golden.IMAGE_TARGET                                # the target stays last


@pytest.mark.parametrize('snapshot', [{'feed_mode': False}, {'feed_mode': True},
                                      {'feed_mode': False, 'trivy_db_repository': 'mirror.example/trivy-db'}])
def test_an_image_scan_without_the_volume_is_what_it_was(snapshot):
    assert '--cache-backend' not in _image_argv(snapshot)


def test_the_condition_is_the_mounts_own_not_the_live_setting():
    # A job that froze no volume mounts nothing below the cache directory, so the directory is the scan's own and the
    # default backend works: no flag, whatever the live setting says.
    class _Settings:
        scanner_db_volume = 'pvc/scanner-db'
        feed_mode = False
        trivy_db_repository = ''
    assert k8s._scanner_db_plan_volume(golden._job({})) is None
    assert '--cache-backend' not in _image_argv({}, settings=_Settings())


@pytest.mark.parametrize('snapshot', [dict(OFFLINE, feed_mode=False), dict(OFFLINE, feed_mode=True), {}])
def test_the_filesystem_scan_never_gets_the_flag(snapshot):
    assert '--cache-backend' not in k8s._trivy_argv(REPORT, [], job=golden._job(snapshot))


def test_every_golden_image_container_that_mounts_below_its_cache_dir_keeps_its_cache_in_memory():
    # The invariant behind F8, over every golden case: a `trivy image` step with a volume mounted below its own
    # `--cache-dir` must not use the `fs` backend; every other Trivy step carries no `--cache-backend` at all.
    seen = 0
    for name, case in golden.cases().items():
        manifest = golden.render(name, case)
        pod = manifest['spec']['template']['spec']
        for container in list(pod.get('initContainers') or []) + list(pod.get('containers') or []):
            args = container.get('args') or []
            if '--' not in args:
                continue
            argv = args[args.index('--') + 1:]
            if not argv or argv[0] not in ('image', 'fs'):
                continue
            cache_dir = _pairs(argv, '--cache-dir')
            below = [m for m in container.get('volumeMounts') or []
                     if cache_dir and m['mountPath'].startswith(cache_dir[0] + '/')]
            if argv[0] == 'image' and below:
                seen += 1
                assert _pairs(argv, '--cache-backend') == ['memory'], name
            else:
                assert '--cache-backend' not in argv, (name, container['name'])
    assert seen == 4        # trivy-image and mixed-with-image, each with the volume, feed off and on


def test_the_fixture_carries_the_pair_in_the_four_image_cases_with_the_volume_only():
    import json
    fixture = json.loads(golden.GOLDEN_PATH.read_text(encoding='utf-8'))
    with_pair = sorted(name for name, manifest in fixture.items() if '"--cache-backend", "memory"' in json.dumps(manifest))
    assert with_pair == ['mixed-with-image/feed-off-volume', 'mixed-with-image/feed-on-volume',
                         'trivy-image/feed-off-volume', 'trivy-image/feed-on-volume']


def test_a_definition_can_neither_add_nor_change_the_backend():
    assert '--cache-backend' in sds.PROTECTED_FLAGS['Trivy Image']
    assert '--cache-backend' in sds.PROTECTED_FLAGS['Trivy']
    assert tuple(k8s.TRIVY_IMAGE_VOLUME_CACHE_FLAGS) == tuple(MEMORY)
