"""Which stored on/off settings read differently since SET-05 (reported, never changed).

SET-05 replaced eight ad-hoc readings of on/off settings with one parser
(`settings_service.parse_bool`) and gave APP_MODE a single reader. A value the
application's own pages write reads the same under both; a value typed into a
free-text field or written by hand may not -- `SIEM_ENABLED='true'` was off
(only '1' counted) and is now on.

This check runs once when the scheduler starts. It applies each key's old rule
and the new one to the value the application reads today (database, then
environment) and records every key whose answer differs: in the log and as a
failed `settings_meaning_check` run in Job Health. It names keys and the
old/new meaning only; it never writes a value anywhere and never changes one.
"""
import logging

from services.job_health_service import JobHealthMessage
from services.settings_service import parse_bool

logger = logging.getLogger(__name__)

JOB_NAME = 'settings_meaning_check'


def _v(raw, default_str):
    """What `settings.get(key, default_str)` returned under the old code."""
    return default_str if raw is None else raw


def _not_false(default_str):          # R1: anything but '0'/'false'/'False' is on
    return lambda raw: _v(raw, default_str) not in ('0', 'false', 'False')


def _equals_one(default_str):         # R3: only '1'
    return lambda raw: _v(raw, default_str) == '1'


def _truthy_words(default_str, strip=True):   # R4: '1'/'true'/'yes'/'on', case-insensitive
    def rule(raw):
        value = default_str if raw is None or raw == '' else raw   # ManualScanSettings._get
        text = str(value).strip() if strip else str(value)
        return text.lower() in ('1', 'true', 'yes', 'on')
    return rule


def _lower_true(default_str, strip=False):    # R5: only 'true', case-insensitive
    def rule(raw):
        text = str(_v(raw, default_str))
        return (text.strip() if strip else text).lower() == 'true'
    return rule


def _exactly_true(raw):                       # R6: only 'true', case-sensitive
    return raw == 'true'


def _not_word_false(raw):                     # R7: anything but 'false' is on
    return True if raw is None else str(raw).strip().lower() != 'false'


def _one_or_true(default_str):                # R8: strip+lower, '1'/'true'
    return lambda raw: str(_v(raw, default_str)).strip().lower() in ('1', 'true')


# (key, label, old rule, new default). A key read by two readers under different
# old rules appears twice, labelled by reader.
CHECKS = [
    ('AI_FP_AUTO_APPLY_ENABLED', None, _not_false('0'), False),
    ('AI_REVIEW_REQUIRE_SCANNED_COMMIT', None, _not_false('1'), True),
    ('CUSTOM_OPENAI_ENABLED', None, _not_false('0'), False),
    ('OPENROUTER_ENABLED', None, _not_false('1'), True),
    ('AI_REVIEW_ENABLED', None, _equals_one('0'), False),
    ('SIEM_ENABLED', None, _equals_one('0'), False),
    ('AI_REVIEW_LOG_PROMPTS', None, _truthy_words('false'), False),
    ('MANUAL_SCAN_ENABLED', 'scan service', _truthy_words('false'), False),
    ('MANUAL_SCAN_ENABLED', 'run-scan permission', _exactly_true, False),
    ('MANUAL_SCAN_BUILD_SCA_ENABLED', None, _truthy_words('false'), False),
    ('MANUAL_SCAN_IMAGE_SCAN_ENABLED', None, _truthy_words('false'), False),
    ('ENABLE_DEV_REPORTS', None, _lower_true('false'), False),
    ('MAIL_USE_TLS', None, _lower_true('true'), True),
    ('NO_FIX_AUTO_RA_ENABLED', None, _lower_true('false'), False),
    ('NO_FIX_LEGACY_REVALIDATION_ENABLED', None, _lower_true('false'), False),
    ('NO_FIX_TRUST_LOCAL_ADVISORY_RANGES', None, _lower_true('false', strip=True), False),
    ('SCAN_STREAM_AUTO_ADOPT_ENABLED', None, _lower_true('true'), True),
    ('SCAN_STREAM_AUTO_CLOSE_ENABLED', None, _lower_true('true'), True),
    ('VULN_INTEL_AUTO_FETCH_ENABLED', None, _lower_true('false'), False),
    ('VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED', None, _lower_true('false'), False),
    ('IMPORT_REQUIRE_RUN_ORDERING_FOR_CLOSE', None, _not_word_false, True),
    ('IMPORT_V3_ARRIVAL_ORDERING', None, _not_word_false, True),
    ('GRADING_ENABLED', None, _one_or_true('True'), True),
]


def _word(on):
    return 'on' if on else 'off'


def find_changed_meanings(settings):
    """[(label, old, new)] for every check whose old and new reading differ."""
    changed = []
    for key, reader, old_rule, default in CHECKS:
        raw = settings.get(key)
        old, new = old_rule(raw), parse_bool(raw, default)
        if old != new:
            changed.append((f'{key} ({reader})' if reader else key, _word(old), _word(new)))

    # OPENROUTER_PROVIDER_ALLOW_FALLBACKS: empty means "not sent" under both.
    raw = settings.get('OPENROUTER_PROVIDER_ALLOW_FALLBACKS')
    if raw:
        old, new = raw not in ('0', 'false', 'False'), parse_bool(raw, True)
        if old != new:
            changed.append(('OPENROUTER_PROVIDER_ALLOW_FALLBACKS', _word(old), _word(new)))

    # APP_MODE: email and AI review compared the value with 'production' exactly.
    from services.app_mode import current_mode
    raw = settings.get('APP_MODE')
    old_prod = raw == 'production'
    new_prod = current_mode(settings) == 'production'
    if old_prod != new_prod:
        changed.append(('APP_MODE (email, AI review)',
                        'production' if old_prod else 'development',
                        'production' if new_prod else 'development'))
    return changed


class SettingsMeaningChanged(JobHealthMessage):
    """Raised inside job_run so the run is recorded as failed with the key list as its error.

    A `JobHealthMessage`: its text (key names and the direction of the change, never values) is what the panel shows.
    """


def run_settings_meaning_check(settings):
    """Log and record in Job Health the settings that read differently. Returns the list."""
    from services.job_health_service import job_run
    changed = []
    try:
        with job_run(JOB_NAME) as outcome:
            changed = find_changed_meanings(settings)
            outcome.report(processed=len(CHECKS) + 2)
            for label, old, new in changed:
                logger.warning("[SETTINGS] %s reads %s under the rule before SET-05 and %s now; "
                               "the stored value was not changed.", label, old, new)
            if changed:
                raise SettingsMeaningChanged(
                    f"{len(changed)} setting(s) read differently since SET-05 (stored values unchanged): "
                    + '; '.join(f'{label} {old}→{new}' for label, old, new in changed))
    except SettingsMeaningChanged:
        pass
    return changed
