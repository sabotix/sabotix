"""A statement counter for tests that assert on how much SQL a piece of code issues.

Why this exists: a ``before_cursor_execute`` listener sits on the *engine*, and the engine is shared by every thread
of the process. The app starts background threads (post-commit work, the audit writer, scheduler helpers), and one of
them can land a statement inside a test's measuring window. A test that asserts an exact SELECT ceiling then fails
now and then, on whichever machine was slow that run (the CWE page tests were the first to show it).

``statements(engine)`` listens only for the *current thread's* statements, which is what every one of those
assertions means. Use it instead of ``event.listen(engine, 'before_cursor_execute', ...)``; the guard in
``tests/test_sql_counter.py`` fails on a raw listener anywhere else in ``tests/``.

    with sql_counter.statements(db.engine, kinds=('select', 'with')) as seen:
        client.get('/page')
    self.assertLessEqual(len(seen), 4, seen)

``seen`` is a list of statement texts. ``seen.records`` is the same list as ``(statement, parameters)`` pairs.
With ``after=True`` the hook runs after each statement and ``seen.rowcounts`` holds the matching ``cursor.rowcount``.
"""
import threading
from contextlib import contextmanager

from sqlalchemy import event


class Statements(list):
    """The statements one thread issued while the ``with`` block ran (texts), plus ``.records`` with parameters."""

    def __init__(self):
        super().__init__()
        self.records = []
        self.rowcounts = []


@contextmanager
def statements(engine, kinds=None, where=None, expand_executemany=False, include_parameters=False, after=False,
               thread_id=None):
    """Collect the SQL the current thread sends through ``engine`` (or ``Engine``, for every engine).

    kinds: statement prefixes to keep, compared case-insensitively after stripping, e.g. ``('select', 'with')``;
           ``None`` keeps every statement.
    where: optional ``f(statement, parameters) -> bool`` for a further filter (a table name, a verb, ...).
    expand_executemany: count an executemany of N parameter sets as N statements (what the database really runs).
    include_parameters: make each entry ``'<statement> <parameters!r>'``, for a test that looks for a value as well.
    after: run after the statement (``after_cursor_execute``) so that ``seen.rowcounts`` can be filled.
    thread_id: thread to follow; defaults to the thread entering the block.
    """
    mine = threading.get_ident() if thread_id is None else thread_id
    prefixes = tuple(k.lower() for k in kinds) if kinds else None
    seen = Statements()

    def on_execute(conn, cursor, statement, parameters, context, executemany):
        if threading.get_ident() != mine:
            return
        if prefixes is not None and not statement.lstrip().lower().startswith(prefixes):
            return
        if where is not None and not where(statement, parameters):
            return
        repeat = len(parameters) if expand_executemany and executemany and isinstance(parameters, (list, tuple)) else 1
        for _ in range(repeat):
            seen.append(f'{statement} {parameters!r}' if include_parameters else statement)
            seen.records.append((statement, parameters))
            seen.rowcounts.append(cursor.rowcount if after else None)

    hook = 'after_cursor_execute' if after else 'before_cursor_execute'
    event.listen(engine, hook, on_execute)
    try:
        yield seen
    finally:
        event.remove(engine, hook, on_execute)
