"""INT-03 part 3: the intel feed's download client (services/intel_feed_client.py) against a local feed service.

Every request goes to `tests/intel_feed_http_support.FeedServer` on 127.0.0.1; nothing reaches another host. The
limits are shrunk and `sleep` is recorded, so retries and deadlines take milliseconds.

Checked here (plan, sections 5 and 12; K6, K12-K15, K22):
- every answer: 200; 401 and 402 stop the client (the breaker), 402's JSON verdict keeps known codes and a date
  only, and a 402 without JSON is no licence state; 403 is refused, never a licence state, and not retried; 404 and
  410; a 3xx is never followed, its body is not read and nothing goes to the second address; another 4xx is not
  retried; 408, 429 and 5xx are tried three times, 5 s and 20 s (±20 %) apart;
- Retry-After: waited for up to 120 s (seconds or an HTTP date); a longer one gives the request up at once;
- a blob resumes with Range (206), and from a server that ignores Range (200: the bytes read are skipped); three
  resumes at most; an answer with another range is refused;
- the deadlines of a small file, a blob and the run, and a read timeout;
- the size limits: a declared Content-Length over the limit is refused before any byte is read, and so is a chunked
  body that grows past it;
- the headers: the bearer key, User-Agent with the version, X-Customer-Id, Accept-Encoding: identity, Cache-Control:
  no-cache on latest/ and the licence only;
- a .netrc is never read; the proxy and the CA bundle come from the environment (a proxy and an HTTPS server on
  loopback, too); TLS is always verified;
- the address: https, http only to this machine; no login, query or fragment; the key's form;
- the key is in no log record and in no error;
- HttpBlobSource: 404 is BlobMissing, anything else BlobUnavailable; through apply_feed and PostgreSQL, a published
  snapshot is applied from the server with only the selected ecosystems' blobs asked for, a 402 part way stops every
  later request, and an attribution file the service cannot deliver records nothing;
- the module reaches out in one function, which Connected features lists.
"""
import hashlib
import logging
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from unittest import mock

import pytest
import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import intel_feed_client as client_module
from services import intel_feed_service as feed
from services.intel_feed_client import (LATEST, LICENCE_PATH, FeedHttpClient, FeedHttpError, HttpBlobSource,
                                        blob_path, snapshot_prefix)
from tests.intel_feed_http_support import KEY, FeedServer, free_port, make_certificates

_ENVIRONMENT = ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY', 'http_proxy', 'https_proxy', 'all_proxy',
                'no_proxy', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE', 'NETRC')
_LOOPBACK = '127.0.0.1,localhost,::1'


def _quiet_environment():
    """No proxy, CA bundle or netrc from the shell running the tests; loopback never goes through a system proxy."""
    environment = {name: value for name, value in os.environ.items() if name not in _ENVIRONMENT}
    environment['NO_PROXY'] = _LOOPBACK
    return environment


@pytest.fixture(autouse=True)
def quiet_environment(monkeypatch):
    for name in _ENVIRONMENT:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv('NO_PROXY', _LOOPBACK)


@pytest.fixture(autouse=True)
def short_limits(monkeypatch):
    """Seconds instead of minutes; a test that needs a deadline to pass shrinks it further."""
    for name, value in (('CONNECT_TIMEOUT', 2), ('READ_TIMEOUT', 2), ('SMALL_FILE_DEADLINE', 5),
                        ('BLOB_DEADLINE_BASE', 5)):
        monkeypatch.setattr(client_module, name, value)


@pytest.fixture
def server():
    with FeedServer() as feed_server:
        yield feed_server


@pytest.fixture
def make_client(server):
    """Clients for `server` (or another address) that record their waits instead of sleeping."""
    clients, sleeps = [], []

    def make(url=None, key=KEY, **kwargs):
        kwargs.setdefault('sleep', sleeps.append)
        kwargs.setdefault('jitter', lambda: 1.0)
        kwargs.setdefault('version', '0.9.1')
        client = FeedHttpClient(server.url if url is None else url, key, **kwargs)
        clients.append(client)
        return client
    make.sleeps = sleeps
    yield make
    for client in clients:
        client.close()


def put_blob(server, data):
    digest = hashlib.sha256(data).hexdigest()
    server.put(blob_path(digest), data)
    return digest


def read_all(stream, amount=4096):
    out = bytearray()
    with stream:
        while True:
            chunk = stream.read(amount)
            if not chunk:
                return bytes(out)
            out += chunk


# ---------------------------------------------------------------------------
# Answers (K6)
# ---------------------------------------------------------------------------

class TestAnswers:

    def test_a_file_comes_back_with_the_headers_the_service_logs(self, server, make_client):
        server.put('latest/manifest.json', b'{"sequence": 7}')
        client = make_client(customer_id='acme')
        assert client.fetch_file('latest/manifest.json', limit=100) == b'{"sequence": 7}'
        [seen] = server.seen
        assert seen.path == 'latest/manifest.json'
        assert seen.headers['authorization'] == f'Bearer {KEY}'
        assert seen.headers['user-agent'] == 'secops-center/0.9.1 intel-feed/1'
        assert seen.headers['x-customer-id'] == 'acme'
        assert seen.headers['accept-encoding'] == 'identity'
        assert seen.headers['cache-control'] == 'no-cache'
        assert (client.bytes_downloaded, client.last_status, client.stopped_by) == (15, 200, None)

    def test_only_latest_and_the_licence_ask_past_a_cache(self, server, make_client):
        data = b'blob bytes'
        digest = put_blob(server, data)
        server.put('snapshots/3/manifest.json', b'{}')
        server.put(LICENCE_PATH, b'{}')
        client = make_client()
        client.fetch_file('snapshots/3/manifest.json', limit=10)
        client.fetch_file(LICENCE_PATH, limit=10)
        assert read_all(HttpBlobSource(client).open(digest, len(data))) == data
        caching = {seen.path: seen.headers.get('cache-control') for seen in server.seen}
        assert caching == {'snapshots/3/manifest.json': None, 'licence': 'no-cache', blob_path(digest): None}
        assert all('x-customer-id' not in seen.headers for seen in server.seen)      # no licence, no customer id
        assert {seen.headers['accept-encoding'] for seen in server.seen} == {'identity'}

    def test_the_user_agent_carries_the_application_version(self, server, make_client):
        from utils.helpers import get_app_version
        client = make_client(version=None)
        assert client.user_agent == f'secops-center/{get_app_version()} intel-feed/1'

    def test_a_manifest_and_its_signature(self, server, make_client):
        server.put('latest/manifest.json', b'{"m": 1}')
        server.put('latest/manifest.json.minisig', b'untrusted comment: x\n')
        server.put('snapshots/12/manifest.json', b'{"m": 12}')
        server.put('snapshots/12/manifest.json.minisig', b'sig 12')
        client = make_client()
        assert client.fetch_manifest(LATEST) == (b'{"m": 1}', b'untrusted comment: x\n')
        assert client.fetch_manifest(snapshot_prefix(12)) == (b'{"m": 12}', b'sig 12')
        with pytest.raises(ValueError):
            snapshot_prefix(0)
        with pytest.raises(ValueError):
            blob_path('ABC')

    def test_401_is_the_key_and_stops_every_later_request(self, server, make_client):
        server.put('latest/manifest.json', b'{}')
        data = b'x' * 10
        digest = put_blob(server, data)
        client = make_client(key='sfk_not-the-servers-key')
        with pytest.raises(FeedHttpError) as caught:
            client.fetch_file('latest/manifest.json', limit=100)
        assert (caught.value.reason, caught.value.status, caught.value.skipped) == ('key', 401, False)
        assert str(caught.value) == ('latest/manifest.json was not downloaded: the feed service did not accept the '
                                     'licence key (HTTP 401).')
        assert client.stopped_by is caught.value
        with pytest.raises(FeedHttpError) as again:
            client.fetch_file('latest/manifest.json.minisig', limit=100)
        assert (again.value.reason, again.value.skipped, again.value.params['path']) == (
            'key', True, 'latest/manifest.json.minisig')
        with pytest.raises(feed.BlobUnavailable) as blob:
            HttpBlobSource(client).open(digest, len(data))
        assert blob.value.reason == 'key'
        assert len(server.seen) == 1 and make_client.sleeps == []

    def test_402_with_json_is_the_licence_and_keeps_only_known_codes_and_a_date(self, server, make_client):
        server.licence_inactive(verdict={'status': 'inactive', 'reason': 'unpaid', 'since': '2026-09-01',
                                         'message': 'Call Jane on +90 555 000 00 00'})
        client = make_client()
        with pytest.raises(FeedHttpError) as caught:
            client.fetch_file('latest/manifest.json', limit=100)
        error = caught.value
        assert (error.reason, error.status, error.verdict) == ('licence', 402, {'reason': 'unpaid',
                                                                                'since': '2026-09-01'})
        assert 'Jane' not in str(error) and 'Jane' not in repr(error.i18n)
        assert client.stopped_by is error
        with pytest.raises(FeedHttpError) as again:
            client.fetch_file(LICENCE_PATH, limit=100)
        assert (again.value.reason, again.value.verdict, again.value.skipped) == ('licence', error.verdict, True)
        assert len(server.seen) == 1

    @pytest.mark.parametrize('body, verdict', [
        ({'status': 'inactive', 'reason': 'not-a-code', 'since': '2026-02-30'}, {'reason': None, 'since': None}),
        ({'reason': 'revoked'}, {'reason': 'revoked', 'since': None}),
        ({}, {'reason': None, 'since': None}),
    ])
    def test_the_verdict_keeps_nothing_it_does_not_know(self, server, make_client, body, verdict):
        server.licence_inactive(verdict=body)
        with pytest.raises(FeedHttpError) as caught:
            make_client().fetch_file('latest/manifest.json', limit=100)
        assert (caught.value.reason, caught.value.verdict) == ('licence', verdict)

    @pytest.mark.parametrize('body', [b'Payment Required', b'["inactive"]',
                                      b'{"reason": "unpaid"' + b' ' * 5000 + b'}'])      # a JSON object over 4 KiB
    def test_402_without_a_json_object_is_no_licence_state_but_still_stops(self, server, make_client, body):
        server.answer(None, 402, times=None, body=body)
        client = make_client()
        with pytest.raises(FeedHttpError) as caught:
            client.fetch_file('latest/manifest.json', limit=100)
        assert (caught.value.reason, caught.value.status, caught.value.verdict) == ('http', 402, None)
        with pytest.raises(FeedHttpError):
            client.fetch_file(LICENCE_PATH, limit=100)
        assert len(server.seen) == 1

    def test_403_is_refused_never_the_licence_and_not_retried(self, server, make_client):
        server.answer('latest/manifest.json', 403, body=b'{"reason": "unpaid"}')
        server.put('latest/manifest.json.minisig', b'sig')
        client = make_client()
        with pytest.raises(FeedHttpError) as caught:
            client.fetch_file('latest/manifest.json', limit=100)
        assert (caught.value.reason, caught.value.status, caught.value.verdict) == ('refused', 403, None)
        assert client.stopped_by is None and make_client.sleeps == []
        assert client.fetch_file('latest/manifest.json.minisig', limit=100) == b'sig'       # the next one goes out

    @pytest.mark.parametrize('status', [404, 410])
    def test_not_found(self, server, make_client, status):
        server.answer('snapshots/4/manifest.json', status)
        with pytest.raises(FeedHttpError) as caught:
            make_client().fetch_file('snapshots/4/manifest.json', limit=100)
        assert (caught.value.reason, caught.value.status) == ('not_found', status)
        assert len(server.seen) == 1

    @pytest.mark.parametrize('status', [301, 302, 303, 307, 308])
    def test_a_redirect_is_refused_unread_and_the_second_address_gets_nothing(self, server, make_client, status):
        with FeedServer() as elsewhere:
            elsewhere.put('latest/manifest.json', b'{}')
            server.redirect('latest/manifest.json', elsewhere.url + 'latest/manifest.json', status=status,
                            body=b'<html>' + b'x' * 200_000)
            client = make_client()
            with pytest.raises(FeedHttpError) as caught:
                client.fetch_file('latest/manifest.json', limit=100)
            assert (caught.value.reason, caught.value.status) == ('http', status)
            assert 'redirect' in str(caught.value)
            assert elsewhere.seen == []
        assert len(server.seen) == 1 and client.bytes_downloaded == 0 and make_client.sleeps == []

    @pytest.mark.parametrize('status', [400, 405, 418, 451])
    def test_another_4xx_is_not_retried(self, server, make_client, status):
        server.answer('latest/manifest.json', status, times=None)
        with pytest.raises(FeedHttpError) as caught:
            make_client().fetch_file('latest/manifest.json', limit=100)
        assert (caught.value.reason, caught.value.status) == ('http', status)
        assert len(server.seen) == 1 and make_client.sleeps == []

    @pytest.mark.parametrize('status', [408, 429, 500, 502, 503, 504, 522])
    def test_408_429_and_5xx_are_tried_three_times(self, server, make_client, status):
        server.put('latest/manifest.json', b'{}')
        server.answer('latest/manifest.json', status, times=2)
        client = make_client()
        assert client.fetch_file('latest/manifest.json', limit=100) == b'{}'
        assert len(server.seen) == 3 and make_client.sleeps == [5.0, 20.0]

        server.answer('latest/manifest.json', status, times=3)
        with pytest.raises(FeedHttpError) as caught:
            client.fetch_file('latest/manifest.json', limit=100)
        assert (caught.value.reason, caught.value.status, caught.value.params['problem']) == (
            'network', status, f'HTTP {status}')
        assert len(server.seen) == 6

    def test_the_backoff_varies_by_a_fifth(self, server, make_client):
        server.answer('latest/manifest.json', 503, times=3)
        with pytest.raises(FeedHttpError):
            make_client(jitter=None).fetch_file('latest/manifest.json', limit=100)
        first, second = make_client.sleeps
        assert 4.0 <= first <= 6.0 and 16.0 <= second <= 24.0

    def test_a_connection_that_fails_is_tried_three_times_and_named_by_its_class(self, make_client):
        client = make_client(url=f'http://127.0.0.1:{free_port()}/feed/v1/')
        with pytest.raises(FeedHttpError) as caught:
            client.fetch_file('latest/manifest.json', limit=100)
        error = caught.value
        assert (error.reason, error.status, error.params['problem']) == ('network', None, 'ConnectionError')
        assert str(error) == (f"latest/manifest.json could not be downloaded (ConnectionError, reference "
                              f"{error.params['reference']}).")
        assert make_client.sleeps == [5.0, 20.0]


class TestRetryAfter:

    @pytest.mark.parametrize('status', [429, 503])
    def test_a_retry_after_is_waited_for(self, server, make_client, status):
        server.put('latest/manifest.json', b'{}')
        server.answer('latest/manifest.json', status, headers={'Retry-After': '7'})
        assert make_client().fetch_file('latest/manifest.json', limit=100) == b'{}'
        assert make_client.sleeps == [7]

    def test_up_to_two_minutes(self, server, make_client):
        server.put('latest/manifest.json', b'{}')
        server.answer('latest/manifest.json', 503, headers={'Retry-After': '120'})
        make_client().fetch_file('latest/manifest.json', limit=100)
        assert make_client.sleeps == [120]

    def test_a_longer_one_gives_the_request_up_at_once(self, server, make_client):
        server.put('latest/manifest.json', b'{}')
        server.answer('latest/manifest.json', 503, headers={'Retry-After': '121'})
        with pytest.raises(FeedHttpError) as caught:
            make_client().fetch_file('latest/manifest.json', limit=100)
        assert (caught.value.reason, caught.value.status) == ('network', 503)
        assert len(server.seen) == 1 and make_client.sleeps == []

    def test_an_http_date(self, server, make_client):
        server.put('latest/manifest.json', b'{}')
        past = format_datetime(datetime.now(timezone.utc) - timedelta(minutes=5), usegmt=True)
        later = format_datetime(datetime.now(timezone.utc) + timedelta(hours=1), usegmt=True)
        server.answer('latest/manifest.json', 503, headers={'Retry-After': past})
        client = make_client()
        client.fetch_file('latest/manifest.json', limit=100)
        assert make_client.sleeps == [5.0]                  # a time already past: the backoff alone
        server.answer('latest/manifest.json', 503, headers={'Retry-After': later})
        with pytest.raises(FeedHttpError):
            client.fetch_file('latest/manifest.json', limit=100)
        assert make_client.sleeps == [5.0]                  # an hour away: given up without waiting

    def test_a_wait_that_would_pass_the_run_deadline_is_not_made(self, server, make_client):
        now = [0.0]
        server.put('latest/manifest.json', b'{}')
        client = make_client(clock=lambda: now[0])
        now[0] = client_module.RUN_DEADLINE - 10              # ten seconds left: a 20 s wait would pass the end
        server.answer('latest/manifest.json', 503, headers={'Retry-After': '30'})
        with pytest.raises(FeedHttpError) as caught:
            client.fetch_file('latest/manifest.json', limit=100)
        assert (caught.value.reason, make_client.sleeps, len(server.seen)) == ('network', [], 1)


# ---------------------------------------------------------------------------
# Blobs: resuming, sizes, deadlines (K13, K15)
# ---------------------------------------------------------------------------

class TestBlobs:

    def test_a_blob_resumes_where_it_broke_off(self, server, make_client):
        data = os.urandom(50_000)
        digest = put_blob(server, data)
        server.rule(blob_path(digest), drop_after=12_345)
        client = make_client()
        assert read_all(HttpBlobSource(client).open(digest, len(data))) == data
        assert [seen.headers.get('range') for seen in server.seen] == [None, 'bytes=12345-']
        assert client.bytes_downloaded == len(data)

    def test_a_server_that_ignores_range_starts_again_and_the_bytes_read_are_skipped(self, server, make_client):
        data = os.urandom(50_000)
        digest = put_blob(server, data)
        server.rule(blob_path(digest), drop_after=20_000)
        server.rule(blob_path(digest), ignore_range=True)
        client = make_client()
        assert read_all(HttpBlobSource(client).open(digest, len(data)), amount=7_000) == data
        assert [seen.headers.get('range') for seen in server.seen] == [None, 'bytes=20000-']
        assert client.bytes_downloaded == len(data) + 20_000

    def test_a_blob_whose_body_broke_off_after_the_last_byte_is_complete_and_asks_for_no_range(self, server, make_client):
        # The end of the chunked body is lost, every byte the manifest names arrived: nothing is left to resume (a
        # `Range: bytes=<size>-` is answered 416 or with the whole blob), so the digest check follows at once.
        data = os.urandom(50_000)
        digest = put_blob(server, data)
        server.rule(blob_path(digest), chunked=True, drop_terminator=True)
        client = make_client()
        assert read_all(HttpBlobSource(client).open(digest, len(data))) == data
        assert [seen.headers.get('range') for seen in server.seen] == [None]
        assert client.bytes_downloaded == len(data)

    def test_through_fetch_blob_a_complete_blob_cut_after_its_last_byte_passes_the_digest_check(self, server, make_client):
        data = os.urandom(20_000)
        digest = put_blob(server, data)
        server.rule(blob_path(digest), chunked=True, drop_terminator=True)
        feed_file = feed.FeedFile(path='kev/kev.json', sha256=digest, size=len(data), media_type='')
        with feed._fetch_blob(HttpBlobSource(make_client()), feed_file) as blob:
            assert blob.read() == data
        assert len(server.seen) == 1

    def test_a_blob_cut_after_its_last_byte_but_with_the_wrong_digest_is_still_refused(self, server, make_client):
        data = os.urandom(20_000)
        wrong = hashlib.sha256(b'not this blob').hexdigest()
        server.put(blob_path(wrong), data)
        server.rule(blob_path(wrong), chunked=True, drop_terminator=True)
        feed_file = feed.FeedFile(path='kev/kev.json', sha256=wrong, size=len(data), media_type='')
        with pytest.raises(feed._SectionFailed):
            feed._fetch_blob(HttpBlobSource(make_client()), feed_file)

    def test_three_resumes_at_most(self, server, make_client):
        data = os.urandom(10_000)
        digest = put_blob(server, data)
        server.rule(blob_path(digest), drop_after=1_000, times=4)
        stream = HttpBlobSource(make_client()).open(digest, len(data))
        with pytest.raises(OSError) as caught:
            read_all(stream)
        assert caught.value.unavailable.reason == 'network'
        assert [seen.headers.get('range') for seen in server.seen] == [
            None, 'bytes=1000-', 'bytes=2000-', 'bytes=3000-']

    def test_through_fetch_blob_a_broken_download_names_the_file_by_its_logical_path(self, server, make_client):
        data = os.urandom(10_000)
        digest = put_blob(server, data)
        server.rule(blob_path(digest), drop_after=1_000, times=4)
        feed_file = feed.FeedFile(path='osv/npm/all.zip', sha256=digest, size=len(data), media_type='')
        with pytest.raises(feed.BlobUnavailable) as caught:
            feed._fetch_blob(HttpBlobSource(make_client()), feed_file)
        assert caught.value.reason == 'network'
        assert caught.value.params['path'] == 'osv/npm/all.zip'
        assert str(caught.value).startswith('osv/npm/all.zip could not be downloaded (ProtocolError, reference ')
        with feed._fetch_blob(HttpBlobSource(make_client()), feed_file) as blob:     # the rule is used up
            assert blob.read() == data

    def test_an_answer_with_another_range_is_refused(self, server, make_client):
        data = os.urandom(10_000)
        digest = put_blob(server, data)
        server.rule(blob_path(digest), drop_after=4_000)
        server.answer(blob_path(digest), 206, body=data, headers={'Content-Range': f'bytes 0-9999/{len(data)}'})
        stream = HttpBlobSource(make_client()).open(digest, len(data))
        with pytest.raises(OSError) as caught:
            read_all(stream)
        assert (caught.value.unavailable.reason, caught.value.unavailable.params['status']) == ('http', 206)

    def test_404_and_410_are_blob_missing_and_the_rest_unavailable(self, server, make_client):
        client = make_client()
        missing = hashlib.sha256(b'missing').hexdigest()
        with pytest.raises(feed.BlobMissing):
            HttpBlobSource(client).open(missing, 7)
        gone = hashlib.sha256(b'gone').hexdigest()
        server.answer(blob_path(gone), 410)
        with pytest.raises(feed.BlobMissing):
            HttpBlobSource(client).open(gone, 4)
        refused = hashlib.sha256(b'refused').hexdigest()
        server.answer(blob_path(refused), 403)
        with pytest.raises(feed.BlobUnavailable) as caught:
            HttpBlobSource(client).open(refused, 7)
        assert (caught.value.reason, caught.value.params['status']) == ('refused', 403)

    def test_a_declared_length_over_the_manifest_size_is_refused_unread(self, server, make_client):
        data = os.urandom(1_000)
        digest = put_blob(server, data)
        server.rule(blob_path(digest), content_length=10_000_000)
        client = make_client()
        with pytest.raises(feed.BlobUnavailable) as caught:
            HttpBlobSource(client).open(digest, len(data))
        assert (caught.value.reason, client.bytes_downloaded, len(server.seen)) == ('too_large', 0, 1)

    def test_a_blob_has_its_deadline(self, server, make_client, monkeypatch):
        monkeypatch.setattr(client_module, 'BLOB_DEADLINE_BASE', 0.3)
        monkeypatch.setattr(client_module, 'BLOB_MIN_RATE', 10 ** 12)
        data = os.urandom(2_000)
        digest = put_blob(server, data)
        server.rule(blob_path(digest), drip=(100, 0.2))
        stream = HttpBlobSource(make_client()).open(digest, len(data))
        with pytest.raises(OSError) as caught:
            read_all(stream)
        assert caught.value.unavailable.reason == 'deadline'

    def test_the_deadline_grows_with_the_size(self, server, make_client):
        now = [0.0]
        data = b'y' * 100
        digest = put_blob(server, data)
        stream = HttpBlobSource(make_client(clock=lambda: now[0])).open(digest, 10 * 256 * 1024)
        now[0] = client_module.BLOB_DEADLINE_BASE + 9.9     # inside 120 s + 10 s for 2.5 MiB (the test's base)
        assert stream.read(10) == b'y' * 10
        now[0] = client_module.BLOB_DEADLINE_BASE + 10.1
        with pytest.raises(OSError) as caught:
            stream.read(10)
        assert caught.value.unavailable.reason == 'deadline'
        stream.close()


class TestSmallFiles:

    def test_a_declared_length_over_the_limit_is_refused_before_any_byte(self, server, make_client):
        server.put(LICENCE_PATH, b'{"licence": 1}')
        server.rule(LICENCE_PATH, content_length=client_module.MAX_LICENCE_BYTES + 1)
        client = make_client()
        with pytest.raises(FeedHttpError) as caught:
            client.fetch_file(LICENCE_PATH, limit=client_module.MAX_LICENCE_BYTES)
        assert (caught.value.reason, client.bytes_downloaded, len(server.seen)) == ('too_large', 0, 1)

    def test_a_body_without_a_length_stops_one_byte_past_the_limit(self, server, make_client):
        server.put('latest/manifest.json', b'z' * 50_000)
        server.rule('latest/manifest.json', chunked=True)
        client = make_client()
        with pytest.raises(FeedHttpError) as caught:
            client.fetch_file('latest/manifest.json', limit=10_000)
        assert caught.value.reason == 'too_large'
        assert 10_001 <= client.bytes_downloaded < 50_000

    def test_a_small_file_has_its_deadline(self, server, make_client, monkeypatch):
        monkeypatch.setattr(client_module, 'SMALL_FILE_DEADLINE', 0.3)
        server.put('latest/manifest.json', b'm' * 3_000)
        server.rule('latest/manifest.json', drip=(100, 0.2), times=None)
        with pytest.raises(FeedHttpError) as caught:
            make_client().fetch_file('latest/manifest.json', limit=10_000)
        assert caught.value.reason == 'deadline'
        assert len(server.seen) == 3 and make_client.sleeps == [5.0, 20.0]

    def test_an_answer_that_does_not_come_is_a_read_timeout(self, server, make_client, monkeypatch):
        monkeypatch.setattr(client_module, 'READ_TIMEOUT', 0.3)
        server.put('latest/manifest.json', b'{}')
        server.rule('latest/manifest.json', delay=1.5, times=None)
        with pytest.raises(FeedHttpError) as caught:
            make_client().fetch_file('latest/manifest.json', limit=100)
        assert (caught.value.reason, caught.value.params['problem']) == ('network', 'ReadTimeout')

    def test_a_body_that_breaks_off_is_fetched_again(self, server, make_client):
        server.put('latest/manifest.json', b'{"whole": true}')
        server.rule('latest/manifest.json', drop_after=5)
        assert make_client().fetch_file('latest/manifest.json', limit=100) == b'{"whole": true}'
        assert [seen.headers.get('range') for seen in server.seen] == [None, None]

    def test_no_new_request_once_the_run_is_out_of_time(self, server, make_client):
        now = [0.0]
        server.put('latest/manifest.json', b'{}')
        data = b'late blob'
        digest = put_blob(server, data)
        client = make_client(clock=lambda: now[0])
        now[0] = client_module.RUN_DEADLINE - 1                 # the blob starts a second before the run's end
        stream = HttpBlobSource(client).open(digest, len(data))
        now[0] = client_module.RUN_DEADLINE
        with pytest.raises(FeedHttpError) as caught:
            client.fetch_file('latest/manifest.json', limit=100)
        assert caught.value.reason == 'deadline'
        with pytest.raises(feed.BlobUnavailable) as blob:
            HttpBlobSource(client).open(digest, len(data))
        assert blob.value.reason == 'deadline'
        assert read_all(stream) == data             # a blob already under way may finish
        assert len(server.seen) == 1


# ---------------------------------------------------------------------------
# Address, key, environment (K12)
# ---------------------------------------------------------------------------

class TestAddressAndKey:

    @pytest.mark.parametrize('url', ['http://feed.example.com/v1/', 'http://127.0.0.2:8080/', 'ftp://feed.example/',
                                     'HTTP://feed.example/'])
    def test_http_only_to_this_machine(self, url):
        with pytest.raises(FeedHttpError) as caught:
            FeedHttpClient(url, KEY)
        assert caught.value.reason == 'insecure_url'

    @pytest.mark.parametrize('url', ['', None, '   ', 'feed.example/v1', 'https://', 'https://user:pw@feed.example/',
                                     'https://token@feed.example/', 'https://feed.example/?customer=acme',
                                     'https://feed.example/#top', 'https://feed.example:port/'])
    def test_an_address_that_is_not_one_is_not_configured(self, url):
        with pytest.raises(FeedHttpError) as caught:
            FeedHttpClient(url, KEY)
        assert caught.value.reason == 'not_configured'
        assert 'pw' not in str(caught.value) and 'acme' not in str(caught.value)

    @pytest.mark.parametrize('url, base', [
        ('https://feed.example/v1', 'https://feed.example/v1/'),
        ('https://feed.example:8443/', 'https://feed.example:8443/'),
        ('http://127.0.0.1:8080/feed', 'http://127.0.0.1:8080/feed/'),
        ('http://localhost:8080/', 'http://localhost:8080/'),
        ('http://[::1]:8080/', 'http://[::1]:8080/'),
    ])
    def test_an_accepted_address(self, url, base):
        client = FeedHttpClient(url, KEY, version='1')
        try:
            assert client.base_url == base
        finally:
            client.close()

    @pytest.mark.parametrize('key', ['', None, 'has space', 'line\nbreak', 'x' * 513, 'ünicode', 'a=b', 12345,
                                     'trailing-newline\n'])
    def test_a_key_that_is_not_a_bearer_token(self, key):
        with pytest.raises(FeedHttpError) as caught:
            FeedHttpClient('https://feed.example/', key)
        assert (caught.value.reason, caught.value.params) == ('not_configured', {})      # the text holds no value

    @pytest.mark.parametrize('customer_id', ['acme\r\nX-Other: 1', 'acme\n'])
    def test_a_customer_id_is_a_licence_customer_id(self, customer_id):
        # `$` also matches before a final newline; the checks use fullmatch, so 'acme\n' is refused here, not by
        # requests at send time.
        with pytest.raises(ValueError):
            FeedHttpClient('https://feed.example/', KEY, customer_id=customer_id)

    def test_a_netrc_is_never_read(self, server, make_client, tmp_path, monkeypatch):
        netrc = tmp_path / 'netrc'
        netrc.write_text('machine 127.0.0.1 login netrc-user password netrc-secret\n'
                         'default login any-user password any-secret\n')
        netrc.chmod(0o600)
        monkeypatch.setenv('NETRC', str(netrc))
        # The file is one requests would use: a session without an auth of its own reads it.
        assert requests.utils.get_netrc_auth(server.url) == ('netrc-user', 'netrc-secret')
        server.put('latest/manifest.json', b'{}')
        make_client().fetch_file('latest/manifest.json', limit=100)
        [seen] = server.seen
        assert seen.headers['authorization'] == f'Bearer {KEY}'

    def test_the_proxy_and_the_ca_bundle_come_from_the_environment(self, make_client, monkeypatch):
        monkeypatch.delenv('NO_PROXY')
        monkeypatch.setenv('HTTPS_PROXY', 'http://proxy.corp.example:3128')
        monkeypatch.setenv('REQUESTS_CA_BUNDLE', '/etc/ssl/corp-ca.pem')
        client = make_client(url='https://feed.example/v1/')
        settings = client._session.merge_environment_settings(client.base_url + 'latest/manifest.json', {}, None,
                                                              True, None)
        assert settings['proxies'].get('https') == 'http://proxy.corp.example:3128'
        assert settings['verify'] == '/etc/ssl/corp-ca.pem'
        monkeypatch.setenv('NO_PROXY', 'feed.example')
        settings = client._session.merge_environment_settings(client.base_url + 'latest/manifest.json', {}, None,
                                                              True, None)
        assert 'https' not in settings['proxies']

    def test_a_request_goes_through_the_proxy_the_environment_names(self, server, make_client, monkeypatch):
        with FeedServer(key=None) as proxy:
            proxy.put('latest/manifest.json', b'{"via": "proxy"}')
            monkeypatch.delenv('NO_PROXY')
            monkeypatch.setenv('HTTP_PROXY', f'http://127.0.0.1:{proxy.port}')
            assert make_client().fetch_file('latest/manifest.json', limit=100) == b'{"via": "proxy"}'
            [seen] = proxy.seen
            assert seen.proxied and seen.target == server.url + 'latest/manifest.json'
        assert server.seen == []

    def test_tls_is_verified_and_the_ca_bundle_comes_from_the_environment(self, make_client, tmp_path, monkeypatch):
        ca_file, certificate, key = make_certificates(tmp_path)
        with FeedServer(tls=(certificate, key)) as tls_server:
            tls_server.put('latest/manifest.json', b'{"tls": true}')
            with pytest.raises(FeedHttpError) as caught:
                make_client(url=tls_server.url).fetch_file('latest/manifest.json', limit=100)
            assert (caught.value.reason, caught.value.params['problem']) == ('network', 'SSLError')
            assert tls_server.seen == []                    # the handshake failed: no request was read
            monkeypatch.setenv('REQUESTS_CA_BUNDLE', ca_file)
            assert make_client(url=tls_server.url).fetch_file('latest/manifest.json', limit=100) == b'{"tls": true}'
            [seen] = tls_server.seen
            assert seen.headers['authorization'] == f'Bearer {KEY}'


# ---------------------------------------------------------------------------
# The key in no log
# ---------------------------------------------------------------------------

def test_the_key_is_in_no_log_record_and_no_error(server, make_client, caplog, tmp_path, monkeypatch):
    secret = 'sfk_Never-In-A-Log.0123456789abcdef~+/='
    caplog.set_level(logging.DEBUG)
    errors = []

    def attempt(action):
        try:
            action()
        except (FeedHttpError, feed.BlobUnavailable, OSError) as exc:
            errors.append(exc)

    data = os.urandom(3_000)
    digest = put_blob(server, data)
    server.put('latest/manifest.json', b'{}')
    server.put('latest/manifest.json.minisig', b'sig')
    server.answer('latest/manifest.json', 503, times=3, headers={'Retry-After': '1'})
    server.rule(blob_path(digest), drop_after=100, times=4)
    server.redirect('snapshots/1/manifest.json', 'http://127.0.0.1:1/elsewhere')
    wrong = make_client(key=secret)                             # the server expects another key: 401
    attempt(lambda: wrong.fetch_file('latest/manifest.json.minisig', limit=100))
    server.key = secret
    right = make_client(key=secret)
    attempt(lambda: right.fetch_file('latest/manifest.json', limit=100))
    attempt(lambda: read_all(HttpBlobSource(right).open(digest, len(data))))
    attempt(lambda: right.fetch_file('snapshots/1/manifest.json', limit=100))
    attempt(lambda: make_client(url=f'http://127.0.0.1:{free_port()}/v/', key=secret)
            .fetch_file('latest/manifest.json', limit=100))
    server.licence_inactive()
    attempt(lambda: right.fetch_file(LICENCE_PATH, limit=100))
    attempt(lambda: right.fetch_file(LICENCE_PATH, limit=100))
    # Last, since every later request would go to it: a proxy whose address carries a login, and nothing listening.
    monkeypatch.delenv('NO_PROXY')
    monkeypatch.setenv('HTTP_PROXY', f'http://proxy-user:proxy-pass@127.0.0.1:{free_port()}')
    attempt(lambda: make_client(key=secret).fetch_file('latest/manifest.json.minisig', limit=100))

    assert len(errors) == 8 and {getattr(error, 'reason', None) for error in errors} >= {'key', 'licence', 'http'}
    assert errors[-1].params['problem'] == 'ProxyError'
    assert len(caplog.records) > 10
    formatter = logging.Formatter()
    for record in caplog.records:
        text = record.getMessage() + repr(record.args) + (
            formatter.formatException(record.exc_info) if record.exc_info else '')
        assert secret not in text, record.getMessage()
        assert 'proxy-pass' not in text, record.getMessage()
    for error in errors:
        detail = str(error) + repr(error) + repr(getattr(error, 'params', '')) + repr(
            getattr(getattr(error, 'unavailable', None), 'params', ''))
        assert secret not in detail and 'proxy-pass' not in detail
    assert secret not in repr(vars(right)) and secret not in repr(right._session.auth)


# ---------------------------------------------------------------------------
# Connected features (K22)
# ---------------------------------------------------------------------------

def test_the_module_reaches_out_in_one_function_and_connected_features_lists_it():
    from services.outbound_registry import BY_KEY
    from tests.test_air_01_outbound_drift import outbound_call_sites
    sites = {site: kinds for site, kinds in outbound_call_sites().items()
             if site.startswith('services/intel_feed_client.py')}
    assert sites == {'services/intel_feed_client.py:FeedHttpClient._new_session': {'requests.Session'}}
    assert BY_KEY['intel_feed'].callers == tuple(sites)


def test_the_connected_features_row():
    """INT-03 part 2 registered the switch: the path is a threat intelligence path that INTEL_FEED_ENABLED turns on
    (plan, section 10), so the switch's field carries the network note (tests/test_air_01_network_notes.py). Not
    configured while the address or the key is empty; then the switch decides."""
    from services import setting_registry
    from services.outbound_registry import BY_KEY, NOT_CONFIGURED, OFF, ON
    path = BY_KEY['intel_feed']
    assert (path.group, path.enables) == ('threat_intel', ('INTEL_FEED_ENABLED',))
    assert path.switches == ('INTEL_FEED_ENABLED', 'INTEL_FEED_URL', 'INTEL_FEED_LICENCE_KEY')
    assert set(path.switches) <= set(setting_registry.SETTINGS)
    assert path.settings_link == ('config.config_vuln_intel', {})
    assert path.state({}) == NOT_CONFIGURED
    assert path.state({'INTEL_FEED_ENABLED': 'true', 'INTEL_FEED_URL': 'https://feed.example/v1/'}) == NOT_CONFIGURED
    assert path.state({'INTEL_FEED_ENABLED': 'true', 'INTEL_FEED_LICENCE_KEY': KEY}) == NOT_CONFIGURED
    configured = {'INTEL_FEED_URL': 'https://ci-bot:pw@feed.example:8443/v1/', 'INTEL_FEED_LICENCE_KEY': KEY}
    assert path.state(configured) == OFF                # the switch is off by default
    assert path.state(dict(configured, INTEL_FEED_ENABLED='false')) == OFF
    assert path.state(dict(configured, INTEL_FEED_ENABLED='true')) == ON
    assert path.destination(configured) == 'feed.example:8443'
    assert path.destination({'INTEL_FEED_URL': 'https://feed.example/v1/'}) == 'feed.example'
    assert path.destination({'INTEL_FEED_URL': 'not a url:99999'}) == ''
    assert path.destination({}) == ''


# ---------------------------------------------------------------------------
# With apply_feed and PostgreSQL
# ---------------------------------------------------------------------------

from tests import test_int_02_feed_apply as int02  # noqa: E402 -- after sys.path; its _FeedCase has no tests


class DownloadApplyTestCase(int02._FeedCase):
    """The download path end to end: HttpBlobSource into apply_feed, as INT-03 part 4's run will use it."""

    def setUp(self):
        super().setUp()
        environment = mock.patch.dict(os.environ, _quiet_environment(), clear=True)
        environment.start()
        self.addCleanup(environment.stop)
        self.server = FeedServer()
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.client = FeedHttpClient(self.server.url, KEY, version='0.9.1', sleep=lambda seconds: None,
                                     jitter=lambda: 1.0)
        self.addCleanup(self.client.close)

    def _download(self, builder, *, ecosystems=('Maven',)):
        self.server.publish(builder, self.signer)
        manifest = feed.verify_manifest(*self.client.fetch_manifest(LATEST), keys=(self.signer.key,))
        return feed.apply_feed(manifest, HttpBlobSource(self.client), self.db.session, source='download',
                               ecosystems=list(ecosystems))

    def test_a_published_snapshot_is_applied_and_only_the_selected_ecosystems_are_asked_for(self):
        from models.native import NativeIntelFeedApply
        builder = int02._snapshot()
        result = self._download(builder)
        self.assertEqual(result.status, 'success')
        self.assertEqual(result.sections['osv/npm']['reason'], 'not_selected')
        self.assertEqual(result.sections['osv/Maven']['status'], 'applied')
        blobs = [path for path in self.server.paths() if path.startswith('blobs/')]
        self.assertNotIn(self.server.blob_of(builder, 'osv/npm/all.zip'), blobs)
        self.assertEqual(len(blobs), len(set(blobs)))                       # no blob asked for twice
        self.assertEqual(set(blobs), {self.server.blob_of(builder, path) for path in (
            'attribution.json', 'kev/known_exploited_vulnerabilities.json', 'osv/Maven/all.zip',
            'ghsa/github-reviewed.zip', 'content-index/content-index.zip', 'epss/epss_scores.csv.gz')})
        run = self.query(NativeIntelFeedApply).one()
        self.assertEqual((run.source, run.status), ('download', 'success'))

    def test_a_402_part_way_stops_every_later_request(self):
        builder = int02._snapshot()
        maven = self.server.blob_of(builder, 'osv/Maven/all.zip')
        self.server.licence_inactive(path=maven)
        result = self._download(builder)
        self.assertEqual(result.status, 'partial')
        self.assertEqual(result.sections['kev']['status'], 'applied')
        failed = {name: entry for name, entry in result.sections.items() if entry['status'] == 'failed'}
        self.assertEqual(set(failed), {'osv/Maven', 'ghsa', 'content-index', 'epss'})
        self.assertEqual(failed['osv/Maven']['error'], 'osv/Maven/all.zip was not downloaded: the feed service says '
                                                       'the licence is not active.')
        self.assertEqual(failed['epss']['error_i18n']['params']['path'], 'epss/epss_scores.csv.gz')
        self.assertEqual(self.server.paths()[-1], maven)                    # nothing asked for after the 402
        self.assertEqual((self.client.stopped_by.reason, self.client.stopped_by.verdict),
                         ('licence', {'reason': 'unpaid', 'since': '2026-09-01'}))
        self.assertEqual(self.audits('intel_feed_rejected'), [])

    def test_an_attribution_file_the_service_cannot_deliver_records_nothing(self):
        from models.native import NativeIntelFeedApply
        builder = int02._snapshot()
        builder.manifest()                                  # adds attribution.json to the builder's files
        self.server.answer(self.server.blob_of(builder, 'attribution.json'), 503, times=None)
        with self.assertRaises(feed.BlobUnavailable) as caught:
            self._download(builder)
        self.assertEqual((caught.exception.reason, caught.exception.params['path']), ('network', 'attribution.json'))
        self.assertEqual(self.query(NativeIntelFeedApply).count(), 0)
        self.assertEqual(self.audits('intel_feed_rejected'), [])


if __name__ == '__main__':
    unittest.main()
