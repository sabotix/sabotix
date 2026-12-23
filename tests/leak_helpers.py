"""Test helpers (SEC-10): an exception carrying a fake secret must reach the log, never a person.

Each SEC-10 test raises an exception whose text contains `FAKE_SECRET`, then checks every place that text used to
reach (a page, a JSON answer, a stored field, an audit detail) with `assert_hidden`, and that the log kept the
exception under the reference that was shown.

`captured_logs` is a plain handler on the root logger rather than `assertLogs`: `assertLogs` fails on exit when nothing
was logged, before the test gets to check what the person saw, so a red run would hide the leak itself.
"""
import logging
import re
from contextlib import contextmanager

FAKE_SECRET = 'glpat-FAKE-sec10-0929'
# `reference <id>` in SEC-10's own texts, `correlation ID: <id>` from utils.errors' flash and JSON helpers (SEC-01).
REFERENCE = re.compile(r'(?:reference|correlation ID:) ([0-9a-f]{12})')


@contextmanager
def captured_logs(level=logging.WARNING):
    lines = []
    handler = logging.Handler(level=level)
    formatter = logging.Formatter('%(levelname)s:%(name)s:%(message)s')

    def emit(record):
        text = formatter.format(record)
        if record.exc_info:
            text += '\n' + formatter.formatException(record.exc_info)
        lines.append(text)

    handler.emit = emit
    root = logging.getLogger()
    # A handler sees nothing below the root logger's own level, and another test may have left the root at
    # WARNING: lower it for this block so `level` is what is captured, then put it back.
    previous = root.level
    root.setLevel(min(level, previous) if previous else level)
    root.addHandler(handler)
    try:
        yield lines
    finally:
        root.removeHandler(handler)
        root.setLevel(previous)


def assert_hidden(testcase, shown, logs, *, contains=None):
    """`shown` carries no secret and a reference; the log has that reference next to the secret.

    Returns the reference, so a test can check the same one appears in another place.
    """
    testcase.assertIsNotNone(shown, 'nothing was shown at all')
    testcase.assertNotIn(FAKE_SECRET, shown)
    if contains:
        testcase.assertIn(contains, shown)
    match = REFERENCE.search(shown)
    testcase.assertIsNotNone(match, f'no reference in: {shown[:300]}')
    reference = match.group(1)
    testcase.assertTrue(any(reference in line and FAKE_SECRET in line for line in logs),
                        f'the log does not keep the exception under reference {reference}')
    return reference
