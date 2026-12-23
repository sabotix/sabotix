"""SEC-12: the 401 brute-force guard counts in the shared limiter storage.

Production runs 4 gunicorn workers x 2 pods. A per-process window let each
worker allow its own 10 failures, so the real limit was 80 per IP per minute.
"""
import importlib.util
import logging
import os
import threading
import uuid
from types import SimpleNamespace

import pytest
from flask import Flask
from limits.storage import MemoryStorage, RedisStorage

import services.rate_limiter as rate_limiter


def _load_worker_copy():
    """A second, independently loaded copy of the module: its own globals, like another gunicorn process."""
    spec = importlib.util.spec_from_file_location(f'rate_limiter_worker_{uuid.uuid4().hex}', rate_limiter.__file__)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _ip():
    return f'198.51.100.{uuid.uuid4().int % 250 + 1}-{uuid.uuid4().hex[:8]}'


def test_two_workers_share_one_counter(monkeypatch):
    worker_a = rate_limiter
    worker_b = _load_worker_copy()
    shared = SimpleNamespace(storage=MemoryStorage())  # stands in for Valkey
    monkeypatch.setattr(worker_a, 'limiter', shared)
    monkeypatch.setattr(worker_b, 'limiter', shared)
    ip = _ip()

    for i in range(6):
        assert worker_a.record_and_check_auth_failure(ip)[0], f'attempt {i + 1} via worker A'
    for i in range(4):
        assert worker_b.record_and_check_auth_failure(ip)[0], f'attempt {i + 7} via worker B'

    allowed, msg = worker_b.record_and_check_auth_failure(ip)
    assert not allowed
    assert 'Too many failed authentication attempts' in msg
    assert not worker_a.record_and_check_auth_failure(ip)[0]


def test_limit_is_the_named_constant(monkeypatch):
    monkeypatch.setattr(rate_limiter, 'limiter', SimpleNamespace(storage=MemoryStorage()))
    monkeypatch.setattr(rate_limiter, 'AUTH_FAILURE_LIMIT_PER_MINUTE', 3, raising=False)
    ip = _ip()

    assert [rate_limiter.record_and_check_auth_failure(ip)[0] for _ in range(3)] == [True, True, True]
    allowed, msg = rate_limiter.record_and_check_auth_failure(ip)
    assert not allowed
    assert 'Maximum 3 failures' in msg


class _DownStorage(MemoryStorage):
    """Valkey during an outage: every operation raises."""

    def acquire_entry(self, *args, **kwargs):
        raise ConnectionError('Connection refused')

    def get_moving_window(self, *args, **kwargs):
        raise ConnectionError('Connection refused')


def test_storage_outage_degrades_to_the_process_local_window(monkeypatch, caplog):
    monkeypatch.setattr(rate_limiter, 'limiter', SimpleNamespace(storage=_DownStorage()))
    monkeypatch.setattr(rate_limiter, '_last_fallback_warning', None, raising=False)
    ip = _ip()

    with caplog.at_level(logging.WARNING, logger=rate_limiter.logger.name):
        results = [rate_limiter.record_and_check_auth_failure(ip)[0] for _ in range(11)]

    assert results == [True] * 10 + [False]
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1, 'one warning per worker per minute, not one per failed request'


def _boot_worker(monkeypatch, valkey_url):
    """A worker's rate limiter as app start-up builds it: its own module copy, `init_rate_limiter` on its own app."""
    for name in ('VALKEY_URL', 'CACHE_REDIS_URL', 'REDIS_URL'):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv('VALKEY_URL', valkey_url)
    worker = _load_worker_copy()
    worker.init_rate_limiter(Flask(worker.__name__))
    return worker


def test_start_up_puts_the_counter_in_valkey(monkeypatch):
    # Port 1: nothing listens there, and building the storage must not need a connection.
    worker = _boot_worker(monkeypatch, 'redis://127.0.0.1:1')

    assert isinstance(worker.limiter.storage, RedisStorage)


@pytest.mark.skipif(not os.environ.get('TEST_REDIS_URL'), reason='TEST_REDIS_URL not set')
def test_two_booted_workers_share_one_counter_on_real_redis(monkeypatch):
    url = os.environ['TEST_REDIS_URL']
    worker_a = _boot_worker(monkeypatch, url)
    worker_b = _boot_worker(monkeypatch, url)
    assert worker_a.limiter.storage is not worker_b.limiter.storage
    ip = _ip()

    for i in range(10):
        assert (worker_a if i % 2 else worker_b).record_and_check_auth_failure(ip)[0], f'attempt {i + 1}'

    assert not worker_a.record_and_check_auth_failure(ip)[0]
    assert not worker_b.record_and_check_auth_failure(ip)[0]


@pytest.mark.skipif(not os.environ.get('TEST_REDIS_URL'), reason='TEST_REDIS_URL not set')
def test_two_workers_share_one_counter_on_real_redis(monkeypatch):
    url = os.environ['TEST_REDIS_URL']
    worker_a = rate_limiter
    worker_b = _load_worker_copy()
    # Separate clients and connection pools, as two processes would have.
    monkeypatch.setattr(worker_a, 'limiter', SimpleNamespace(storage=RedisStorage(url)))
    monkeypatch.setattr(worker_b, 'limiter', SimpleNamespace(storage=RedisStorage(url)))
    ip = _ip()

    results = []
    lock = threading.Lock()
    start = threading.Barrier(20)

    def attempt(worker):
        start.wait()
        allowed, _ = worker.record_and_check_auth_failure(ip)
        with lock:
            results.append(allowed)

    threads = [threading.Thread(target=attempt, args=(w,)) for w in [worker_a, worker_b] * 10]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)

    assert len(results) == 20
    assert results.count(True) == 10, 'atomic across clients: exactly the limit gets through'
