"""A scanner's severity words, mapped to ours through an explicit table.

Every built-in parser states its scanner's vocabulary once, at module level:

    _SEVERITY = SeverityWords('KICSParser', {
        'critical': 'Critical', 'high': 'High', 'medium': 'Medium',
        'low': 'Low', 'info': 'Info', 'trace': 'Info',
    })

and reads each finding's word through one tally per import:

    tally = _SEVERITY.tally()
    for item in report:
        severity = tally.read(item.get('severity'))
    tally.flush(filename)

A word the table does not know reads as Info, and is counted. `flush` logs the
counts for that import as one WARNING. Info is not a guess at the scanner's
meaning; it is the value that cannot raise an alarm on its own. What changes is
that a new word is no longer silent: npm's `moderate` was read as Info this way,
unseen, until BUG-06 (d). Words that really mean "informational" (`none`,
`negligible`, `trace`, `log`) belong in the table as Info, so the warning only
ever names words nobody decided on.

Some scanners state a default for a finding that carries no word (SARIF's
`warning`, a Trivy secret's High). Their parsers treat an unrecognised word as a
missing one: `lookup` each candidate, `miss` the word nothing recognised, then
apply the stated default (PARSE-05). The word is still counted and logged.

`severity_from_cvss` is the one CVSS score table, for scanners that rate by score.

The log line alone was not enough: nobody reads it (PARSE-06). While an import
parses, `collect_unrecognised()` gathers every tally's unrecognised words, and
the import stores them on its `n_test_import` row. A tally feeds it as it reads,
not when it flushes, so a parser that writes its own log line instead of calling
`flush` (Dependency-Check, BUG-06) is counted the same way.
"""
import logging
import math
from collections import Counter
from contextlib import contextmanager
from contextvars import ContextVar

logger = logging.getLogger(__name__)

#: The five severities a finding may carry, most severe first.
SEVERITIES = ('Critical', 'High', 'Medium', 'Low', 'Info')


def _word(value) -> str:
    return '' if value is None else str(value).strip().lower()


class UnrecognisedWords:
    """What one import's parse read without a mapping (PARSE-06).

    `counted` is False when no tally was made: the parser does not read severity
    words at all (pip-audit, Gitleaks), so "none unrecognised" would be a claim
    it never checked. The import stores NULL for that, 0 for "counted, none".
    """

    def __init__(self):
        self.counted = False
        self.words = Counter()

    @property
    def total(self) -> int:
        return sum(self.words.values())

    def top(self, limit=10, width=40) -> dict:
        """The `limit` most frequent words, each on one line and at most `width` characters."""
        out = Counter()
        for word, count in self.words.most_common():
            clean = ' '.join(''.join(ch if ch.isprintable() else ' ' for ch in word).split())[:width]
            out[clean] += count
        return dict(out.most_common(limit))


_COLLECTOR: ContextVar = ContextVar('severity_unrecognised_collector', default=None)


@contextmanager
def collect_unrecognised():
    """Gather the unrecognised words of every tally made inside this block."""
    collector = UnrecognisedWords()
    token = _COLLECTOR.set(collector)
    try:
        yield collector
    finally:
        _COLLECTOR.reset(token)


@contextmanager
def not_collected():
    """Suspend collection: a validation pass must not count the words the parse will count again."""
    token = _COLLECTOR.set(None)
    try:
        yield
    finally:
        _COLLECTOR.reset(token)


class SeverityWords:
    """One scanner's severity vocabulary. Build it once; it does not change."""

    def __init__(self, scanner: str, table: dict):
        normalised = {}
        for word, severity in table.items():
            if severity not in SEVERITIES:
                raise ValueError(
                    f"{scanner}: severity table maps {word!r} to {severity!r}, "
                    f"which is not one of {', '.join(SEVERITIES)}")
            normalised[_word(word)] = severity
        self.scanner = scanner
        self._table = normalised

    def lookup(self, word):
        """The severity `word` means, or None when the table does not know it.

        Does not count: for a parser that tries one field and falls back to
        another before settling on a word.
        """
        return self._table.get(_word(word))

    def tally(self) -> 'SeverityTally':
        """A fresh counter for one import."""
        return SeverityTally(self)


class SeverityTally:
    """Reads words for one import and counts the ones its table does not know."""

    def __init__(self, words: SeverityWords):
        self._words = words
        self.unrecognised = Counter()
        self._defaulted = False
        self._collector = _COLLECTOR.get()
        if self._collector is not None:
            self._collector.counted = True

    def _count(self, word) -> None:
        key = _word(word)
        self.unrecognised[key] += 1
        if self._collector is not None:
            self._collector.words[key] += 1

    def read(self, word) -> str:
        """The severity for `word`; Info, counted, when the table does not know it.

        A missing or blank word is counted as the empty word.
        """
        severity = self._words.lookup(word)
        if severity is None:
            self._count(word)
            return 'Info'
        return severity

    def miss(self, word) -> None:
        """Count `word` as unrecognised without deciding its severity.

        For a parser that reads an unrecognised word as a missing one and falls
        back to its own stated default. A blank word is counted as the empty word.
        """
        self._count(word)
        self._defaulted = True

    def flush(self, filename) -> int:
        """Log this import's unrecognised words as one WARNING, then reset.

        Returns how many findings were read that way (0 logs nothing).
        """
        total = sum(self.unrecognised.values())
        if total:
            counts = ', '.join(
                f"{repr(word) if word else '(empty)'}: {count}"
                for word, count in sorted(self.unrecognised.items()))
            read_as = ("as if the finding had no severity word (the parser's stated default)"
                       if self._defaulted else "as Info")
            logger.warning(
                "%s: severity words in %r that no mapping recognises were read %s (%s).",
                self._words.scanner, filename, read_as, counts)
        self.unrecognised.clear()
        self._defaulted = False
        return total


def severity_from_cvss(score):
    """The CVSS v3.x/v4 qualitative rating of `score`, or None without a usable score.

    FIRST's scale: 0.0 is None (our Info), 0.1-3.9 Low, 4.0-6.9 Medium,
    7.0-8.9 High, 9.0-10.0 Critical. A missing, non-numeric or out-of-range
    score is None rather than Info: "no score" and "scored 0.0" are different
    facts, and the parser decides what a missing score means.
    """
    if score is None or isinstance(score, bool):
        return None
    try:
        value = float(str(score).strip())
    except (TypeError, ValueError):
        return None
    if math.isnan(value) or value < 0.0 or value > 10.0:
        return None
    if value >= 9.0:
        return 'Critical'
    if value >= 7.0:
        return 'High'
    if value >= 4.0:
        return 'Medium'
    if value > 0.0:
        return 'Low'
    return 'Info'
