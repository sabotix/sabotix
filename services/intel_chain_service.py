"""The nightly threat intel chain (OPS-02, user decision S1; organizer decisions R3 and R4).

One scheduled job, `intel_chain_job` (services/schedule.py: 05:15 Turkey time), runs these steps one after the other,
each starting when the one before it ends:

0. `intel_feed_fetch` (INT-03 part 5): the signed intel feed package from the feed service, and the licence renewal,
   while INTEL_FEED_ENABLED is on. First of all, so the steps below read the package's KEV, EPSS and advisories the
   same morning (OPS-02 R16 and its section 2, "every source before the day's first sweep"; the INT-03 plan's note
   on K16). Its apply runs the two advisory sweeps itself, as an upload's does.
1. `vuln_intel_fetch`: EPSS and CISA KEV, and the recompute of the findings whose CVE changed. First of the direct
   downloads, so every later step reads the exploited list of this morning, not of yesterday.
2. `advisory_intel_fetch`: the OSV/GitHub advisory download, then the advisory verdict sweep, ADV-14's derived
   findings (`advisory_derived_sweep`, conditional) and the ADV-13 content sweep over the new data. On a day the download does not run (its switch is off), the two sweeps run alone, over
   the stored advisory data that uploads and the intel feed still change (R4). The old separate fallback at 08:30
   also ran on the days the download did, and could start in the middle of a slow download, with half its data.
3. `cross_ecosystem_auto_fp` (ADV-29): a Dependency-Check finding whose CVE's advisories name packages of other
   ecosystems only, closed as a false positive while its switch is on (off by default), and reopened when the candidate
   is gone, the CVE enters KEV or the named package's risk would be left untracked
   (services/cross_ecosystem_fp_service.py). Right after the advisory steps, whose sweeps write the verdict rows it reads.
3b. `kernel_header_auto_fp` (ADV-25): kernel CVEs on `linux-libc-dev` in container images, closed as false positives
   while its switch is on, and reopened when the CVE enters KEV (services/kernel_header_fp_service.py).
3c. `malicious_package_sweep` (MAL-01): the packages the scan reports list, compared with the OSV malicious-package
   records the advisory step stored; a Critical finding and an incident notification per project for each match
   while MALICIOUS_PACKAGE_FINDINGS_ENABLED is on (off by default), and the lifecycle of the findings already open
   (services/malicious_package_service.py). After the advisory step, whose records it reads, and after the two
   rules that read that step's sweeps; no automatic rule closes what it opens, so its place among them is free.
3d. `inventory_match_sweep` (SBOM-01, Inventory Watch): the same component lists, compared with every OSV and GitHub
   advisory that names a CVE; a finding in the environment's derived stream for each affected package version its own
   scan does not report while INVENTORY_MATCH_FINDINGS_ENABLED is on (off by default), and the lifecycle of the
   findings already open (scanner verification, package gone, advisory withdrawn or narrowed, unconfirmed runs)
   (services/inventory_match_service.py). Right after the malicious package check, which reads the same lists.
4. `cpe_nvd_sync` (CPE-02 part 4): NVD's CVE records for the CVEs the CPE check looks at, while
   CPE_NVD_FETCH_ENABLED is on (off by default). After the advisory sweeps, because its scope is the day's
   `no_local_advisory` verdicts; it steps aside while the intel feed carries an `nvd-cve` section (part 13).
5. `cpe_check_sweep` (CPE-02 part 7): the CPE check over the day's `no_local_advisory` Dependency-Check findings,
   while CPE_CHECK_ENABLED is on (off by default), right after the NVD records it reads. Observe only: it writes
   `cpe_*` results and the releases it reads, and changes no finding.
5b. `pip_extras_auto_fp` (CPE-EXTRAS-02): a Dependency-Check PyPI finding whose CVE came only from a CPE made up from a
   pip extras name (the CPE check's `pip_extras_match`), closed as a false positive while its switch is on (off by
   default), and reopened when that no longer holds, the CVE enters KEV or the switch is turned off
   (services/pip_extras_fp_service.py). Right after the CPE check, whose results it reads.
6. `no_fix_auto_ra`: the No-Fix sweep, with this morning's registry, advisory and KEV evidence.
7. `auto_risk_acceptance`: the automatic risk acceptance rules; their KEV and urgent block reads the fresh data.
8. `nvd_cve_content_sync` (CVP-11 C): NVD's description, CVSS, CWE, dates and references for the CVE pages, while
   NVD_CVE_CONTENT_SYNC_ENABLED is on (off by default). Last: a first-fill night can spend its whole time budget, and no
   step reads what it writes. It steps aside while the intel feed carries an `nvd-cve` section, as step 4 does.

While the intel feed is on (K9 = 1: the switch, the address and the key; `intel_feed_client.feed_enabled`), steps 1
and 2 step aside: the feed carries the same EPSS, KEV and advisories from one address. Each of the two still takes its
daily claim and records a Job Health run that skipped, so the panel shows it alive rather than overdue and the log
says why; step 2 still runs the day's advisory sweeps alone (R4), which step 0's apply may already have taken. The
feed failing does not bring the direct downloads back: an admin turns the feed off for that. The Fetch now buttons for
EPSS, KEV and the OSV archives are closed in the same way (user, 2026-10-09: an install on the feed contacts no other
data source): the refusal is decided once, in the three `fetch_and_ingest_*` functions, and the uploads stay open. A
settings backend that cannot be read counts as "the feed may be on" (INT-09 review F2): the step asks before it takes
its daily claim, skips its download and logs why, so the claim is not spent and the 06:15 pass can try again; a failed
read must never look like "feed off". Job Health shows the missing run as overdue.

Before this the four ran as separate cron jobs in the wrong order: No-Fix at 08:00 and the content sweep at ~08:17
read a KEV list 24 hours old, and KEV arrived at 08:30.

Each step keeps its own switch, its own daily claim and its own `job_run` record, as the separate jobs had. Each runs in
an app context of its own, so the next one starts with an empty session: the EPSS step alone loads every
NativeVulnIntel row. A step that fails is logged and the next one still runs, on whatever data there is, as the
separate jobs did. The dates are UTC dates (`utc_today`): at 05:15 Turkey time that is the Turkish date too.
"""
import gc
import logging
import threading

logger = logging.getLogger(__name__)


def run_intel_feed_fetch(app):
    """Step 0 (INT-03 part 5): the intel feed's daily download, while INTEL_FEED_ENABLED is on. The switch, the daily
    claim, `job_run('intel_feed_fetch')` and the run are `intel_feed_client.run_scheduled_fetch`'s."""
    from services.intel_feed_client import run_scheduled_fetch
    run_scheduled_fetch(app)


FEED_ON = 'feed'
FEED_UNREADABLE = 'unreadable'


def _feed_takes_over(settings):
    """K9 = 1: whether a direct download steps aside. ``FEED_ON`` when the intel feed is on, ``FEED_UNREADABLE`` when
    the settings backend could not say (strict read, INT-09 review F2: the same fail-closed rule as the request gate),
    None when the feed is off and the download may run. Truthy means "do not download"."""
    from services.intel_feed_client import feed_enabled
    from services.settings_service import SettingUnreadable
    try:
        return FEED_ON if feed_enabled(settings, strict=True) else None
    except SettingUnreadable:
        return FEED_UNREADABLE


# -- when a step has nothing to do ---------------------------------------------------------------------------------
# The first three steps return before their daily claim, and so before their `job_run`, while their switch is off (No-Fix
# also while no acceptance it made is still tracked), so they record no run on those days. Each step decides that here,
# and Job Health asks here (`step_is_switched_off`, OPS-05 follow-up): it must not call a run missing that the step was
# never going to make, and a second copy of the switch would drift from the step's own.

def vuln_intel_fetch_enabled(settings):
    """Step 1's switch, VULN_INTEL_AUTO_FETCH_ENABLED: off until an admin turns it on."""
    from services.setting_registry import default_of
    from services.settings_service import parse_bool
    fetch_default = default_of('VULN_INTEL_AUTO_FETCH_ENABLED')
    return (parse_bool(settings.get('VULN_INTEL_AUTO_FETCH_ENABLED'), fetch_default,
                       key='VULN_INTEL_AUTO_FETCH_ENABLED') if settings else fetch_default)


def advisory_download_enabled(settings):
    """Step 2's download switch, VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED: off until an admin turns it on. With it off
    the step still runs the two advisory sweeps, which record runs of their own, but no `advisory_intel_fetch` run."""
    from services.setting_registry import default_of
    from services.settings_service import parse_bool
    fetch_default = default_of('VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED')
    return (parse_bool(settings.get('VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED'), fetch_default,
                       key='VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED') if settings else fetch_default)


def no_fix_enabled(settings):
    """Step 6's switch, NO_FIX_AUTO_RA_ENABLED: off until an admin turns it on. It lets the sweep make new acceptances;
    the ones it made are rechecked with it off too (`has_active_no_fix_acceptance`)."""
    from services.setting_registry import default_of
    from services.settings_service import parse_bool
    auto_ra_default = default_of('NO_FIX_AUTO_RA_ENABLED')
    return (parse_bool(settings.get('NO_FIX_AUTO_RA_ENABLED'), auto_ra_default, key='NO_FIX_AUTO_RA_ENABLED')
            if settings else auto_ra_default)


def has_active_no_fix_acceptance(session):
    """Whether a risk acceptance No-Fix made is still tracked (active, or being checked): the sweep rechecks those, and
    reopens them when a fix is published, even with its switch off."""
    from models.native import NativeNoFixAutoRA
    return session.query(NativeNoFixAutoRA.id).filter(
        NativeNoFixAutoRA.status.in_(('active', 'checking')),
        NativeNoFixAutoRA.risk_acceptance_id.isnot(None),
    ).first() is not None


def cpe_nvd_sync_enabled(settings):
    """Step 4's switch, CPE_NVD_FETCH_ENABLED: off until an admin turns it on (CPE-02 K5 = a)."""
    from services.nvd_cve_service import nvd_fetch_enabled
    return nvd_fetch_enabled(settings)


def nvd_content_sync_enabled(settings):
    """Step 8's switch, NVD_CVE_CONTENT_SYNC_ENABLED: off until an admin turns it on (CVP-11)."""
    from services.nvd_content_service import content_sync_enabled
    return content_sync_enabled(settings)


def cpe_check_sweep_needed(settings, session):
    """Step 5's condition: CPE_CHECK_ENABLED is on (off by default), or a finding the CPE check closed is still
    tracked (part 12; none in Stage 1)."""
    from services.cpe_check_service import cpe_pass_needed
    return cpe_pass_needed(settings, session)


def step_is_switched_off(name, settings, session):
    """Whether the step `name` does nothing today because its switch is off: it returns before its claim and records no
    run, so Job Health has no run to wait for. The conditions the steps return on, read through the functions the steps
    use. False for a step with no switch and for one whose switch is on; No-Fix counts as off only while it has no
    tracked acceptance to recheck."""
    if name == 'vuln_intel_fetch':
        return not vuln_intel_fetch_enabled(settings)
    if name == 'advisory_intel_fetch':
        return not advisory_download_enabled(settings)
    if name == 'no_fix_auto_ra':
        return not no_fix_enabled(settings) and not has_active_no_fix_acceptance(session)
    if name == 'cpe_nvd_sync':
        return not cpe_nvd_sync_enabled(settings)
    if name == 'cpe_check_sweep':
        return not cpe_check_sweep_needed(settings, session)
    if name == 'nvd_cve_content_sync':
        return not nvd_content_sync_enabled(settings)
    return False


def run_vuln_intel_fetch(app):
    """Step 1: EPSS and KEV, while VULN_INTEL_AUTO_FETCH_ENABLED is on and the intel feed is not (K9)."""
    from models import db
    from services.job_claim_service import utc_today
    from services.job_health_service import job_run
    from services.vuln_intel_service import _claim_vuln_intel_daily_slot, fetch_and_ingest_epss, fetch_and_ingest_kev

    settings = app.config.get('SETTINGS_SERVICE')
    if not vuln_intel_fetch_enabled(settings):
        return
    # The feed question comes before the claim (INT-09 review F2): a day it cannot be answered spends no claim, so the
    # 06:15 pass tries again, and nothing is downloaded meanwhile.
    takes_over = _feed_takes_over(settings)
    if takes_over == FEED_UNREADABLE:
        logger.error("Vulnerability Intelligence fetch skipped: the intel feed setting could not be read, so no direct "
                     "download was started.")
        return
    if not _claim_vuln_intel_daily_slot(db.session, utc_today()):
        logger.info("Vulnerability Intelligence fetch: another worker already claimed today's run, skipping.")
        return
    if takes_over:
        # The claim is taken, so a second scheduler records no second skip; the run says the step is alive.
        with job_run('vuln_intel_fetch') as outcome:
            logger.info("Vulnerability Intelligence fetch skipped: the intel feed is on and carries EPSS and KEV.")
            outcome.report(skipped=1)
        return
    with job_run('vuln_intel_fetch') as outcome:
        logger.info("Running Vulnerability Intelligence fetch job...")
        # Both feeds are caught and logged here, so nothing escapes to job_run: the counts are what makes a run in
        # which both failed a failed run.
        for name, fetch in (('EPSS', fetch_and_ingest_epss), ('KEV', fetch_and_ingest_kev)):
            try:
                fetch(db.session, settings)
                outcome.report(succeeded=1)
            except Exception as e:
                logger.error("Scheduler: %s fetch failed: %s", name, e)
                db.session.rollback()
                outcome.report(failed=1)


def _run_advisory_sweeps(app):
    """The advisory verdict sweep, then ADV-14's derived findings (`advisory_derived_sweep`: their lifecycle, and new
    ones while its switch is on), then the ADV-13 content sweep, which reads both. Each has its own daily claim, so
    whichever caller reaches it first runs it, once."""
    try:
        from services.advisory_verdict_service import run_advisory_verdict_sweep
        run_advisory_verdict_sweep(app)
    except Exception as e:
        logger.error("Scheduler: Advisory verdict sweep failed: %s", e)
    try:
        from services.derived_finding_service import run_derived_sweep
        run_derived_sweep(app)
    except Exception as e:
        logger.error("Scheduler: Advisory derived findings sweep failed: %s", e)
        try:
            from models import db
            db.session.rollback()
        except Exception:
            pass
    try:
        from services.advisory_content_service import run_advisory_content_sweep
        run_advisory_content_sweep(app)
    except Exception as e:
        logger.error("Scheduler: Advisory content sweep failed: %s", e)


def run_advisory_intel_fetch(app):
    """Step 2: the OSV/GitHub advisory download and, after it, the two advisory sweeps; the sweeps alone on a day the
    download does not run (R4)."""
    from models import db
    from services.job_claim_service import utc_today
    from services.job_health_service import job_run
    from services.vuln_intel_service import (
        ADVISORY_INTEL_JOB_NAME, _claim_vuln_intel_daily_slot, fetch_and_ingest_advisories)

    settings = app.config.get('SETTINGS_SERVICE')
    if not advisory_download_enabled(settings):
        # No download today: the day's sweeps run over the stored advisory data.
        _run_advisory_sweeps(app)
        return
    # The feed question comes before the claim (INT-09 review F2): a day it cannot be answered spends no claim and runs
    # no sweep, so the 06:15 pass does the whole step, download (or the feed's sweeps) and sweeps, in order.
    takes_over = _feed_takes_over(settings)
    if takes_over == FEED_UNREADABLE:
        logger.error("Advisory Intelligence fetch skipped: the intel feed setting could not be read, so no direct "
                     "download was started.")
        return
    if not _claim_vuln_intel_daily_slot(db.session, utc_today(), job_name=ADVISORY_INTEL_JOB_NAME):
        # Another scheduler took today's download; the sweeps run after it, there.
        logger.info("Advisory Intelligence fetch: another worker already claimed today's run, skipping.")
        return
    if takes_over:
        # K9: the feed carries the advisories. The day's sweeps still run here, alone (R4), over the data step 0
        # applied this morning; a sweep that step's apply already ran finds its claim taken and skips.
        with job_run('advisory_intel_fetch') as outcome:
            logger.info("Advisory Intelligence fetch skipped: the intel feed is on and carries the advisories.")
            outcome.report(skipped=1)
            _run_advisory_sweeps(app)
        return
    with job_run('advisory_intel_fetch') as outcome:
        logger.info("Running OSV & GitHub Advisory Intelligence fetch job...")
        try:
            res = fetch_and_ingest_advisories(db.session, settings)
            failed = res.get('failed') or {}
            if failed:
                # INT-02-F5: an ecosystem that failed is a partial (or failed) run naming it, so the panel shows that
                # for instance npm has not been updated. Some arrived: the sweeps run over that data. None did: below.
                outcome.report(succeeded=len(res.get('ecosystems') or {}), failed=len(failed),
                               processed=res.get('processed', 0))
                outcome.note('failed ecosystems: ' + ', '.join(
                    f'{eco} ({why})' for eco, why in sorted(failed.items())))
                logger.warning("Scheduler: Advisory fetch: ecosystems failed: %s", ', '.join(sorted(failed)))
                if not res.get('ecosystems'):
                    # Every ecosystem that has an archive failed (F-08 a): no new data, so, as when the whole
                    # download failed, the sweeps wait for tomorrow's data.
                    return
            else:
                outcome.report(succeeded=res.get('processed', 0))
        except Exception as e:
            # The day's download ran and failed: the sweeps wait for tomorrow's data (R4), as they did when the
            # download failed before.
            logger.error("Scheduler: Advisory fetch failed: %s", e)
            db.session.rollback()
            outcome.report(failed=1)
            return
        _run_advisory_sweeps(app)


def run_malicious_package_sweep(app):
    """Step 3c (MAL-01): the malicious package check over the advisory records the step before stored. It opens
    findings only while MALICIOUS_PACKAGE_FINDINGS_ENABLED is on; the lifecycle of the findings it opened runs whatever
    the switch says. The switch, the daily claim and `job_run('malicious_package_sweep')` are
    `malicious_package_service.run_sweep`'s."""
    from services.malicious_package_service import run_sweep
    run_sweep(app)


def run_inventory_match_sweep(app):
    """Step 3d (SBOM-01, Inventory Watch): the kept component lists over tonight's advisory rows. It opens findings
    only while INVENTORY_MATCH_FINDINGS_ENABLED is on; the lifecycle of the findings it opened runs whatever the switch
    says. The switch, the daily claim and `job_run('inventory_match_sweep')` are `inventory_match_service.run_sweep`'s."""
    from services.inventory_match_service import run_sweep
    run_sweep(app)


def run_cross_ecosystem_auto_fp(app):
    """Step 3 (ADV-29): the cross-ecosystem advisory rule's nightly pass, after the advisory steps (their verdict and
    content sweeps wrote tonight's rows) and with this morning's KEV. It closes only while
    ADV_CROSS_ECOSYSTEM_AUTO_FP_ENABLED is on; it reopens what it closed (the candidate is gone, KEV, an untracked risk,
    the switch turned off) whenever something it closed is still closed, and does nothing otherwise. Its claim and
    `job_run('cross_ecosystem_auto_fp')` are `cross_ecosystem_fp_service.run_cross_ecosystem_sweep`'s."""
    from services.cross_ecosystem_fp_service import run_cross_ecosystem_sweep
    run_cross_ecosystem_sweep(app)


def run_kernel_header_auto_fp(app):
    """Step 3 (ADV-25): the kernel header rule's nightly pass, after the advisory steps and with this morning's KEV.
    It closes only while OS_KERNEL_HEADER_AUTO_FP_ENABLED is on; it reopens what it closed (KEV, a kernel package in
    the same scan, the switch turned off) whenever something it closed is still closed, and does nothing otherwise.
    Its claim and `job_run('kernel_header_auto_fp')` are `kernel_header_fp_service.run_kernel_header_sweep`'s."""
    from services.kernel_header_fp_service import run_kernel_header_sweep
    run_kernel_header_sweep(app)


def run_cpe_nvd_sync(app):
    """Step 4 (CPE-02 part 4): the NVD records of the CVEs in the CPE check's scope. The switch, the daily claim,
    `job_run('cpe_nvd_sync')` and the run are `nvd_cve_service.run_cpe_nvd_sync`'s."""
    from services.nvd_cve_service import run_cpe_nvd_sync as run
    run(app)


def run_cpe_check_sweep(app):
    """Step 5 (CPE-02 part 7): the CPE check, observe only. The condition, the daily claim (`claim_date`),
    `job_run('cpe_check_sweep')` around the whole run and the run are `cpe_check_service.run_cpe_check_sweep`'s."""
    from services.cpe_check_service import run_cpe_check_sweep as run
    run(app)


def run_pip_extras_auto_fp(app):
    """Step 5b (CPE-EXTRAS-02): the pip extras CPE rule's nightly pass, right after the CPE check wrote tonight's
    results, with this morning's KEV. It closes only while CPE_EXTRAS_AUTO_FP_ENABLED is on; it reopens what it closed
    (the condition no longer holds, a package-level signal, KEV, an untracked risk, the switch turned off) whenever
    something it closed is still closed, and does nothing otherwise. Its claim and `job_run('pip_extras_auto_fp')` are
    `pip_extras_fp_service.run_pip_extras_sweep`'s."""
    from services.pip_extras_fp_service import run_pip_extras_sweep
    run_pip_extras_sweep(app)


def run_no_fix_auto_ra(app):
    """Step 6: the No-Fix sweep, while NO_FIX_AUTO_RA_ENABLED is on or an acceptance it made is still active (those
    are rechecked, and reopen when a fix is published, even with the switch off)."""
    from models import db
    from services.job_claim_service import claim_date, utc_today
    from services.job_health_service import job_run
    from services.setting_registry import default_of
    from services.settings_service import parse_bool

    settings = app.config.get('SETTINGS_SERVICE')
    enabled = no_fix_enabled(settings)
    if not enabled and not has_active_no_fix_acceptance(db.session):
        return
    from services.no_fix_auto_ra_service import JOB_NAME, report_job_summary, run_no_fix_daily_job
    if not claim_date(db.session, JOB_NAME, utc_today()):
        logger.info("No-Fix Auto-RA daily job: another worker already claimed today's run, skipping.")
        return
    with job_run('no_fix_auto_ra') as outcome:
        # F14/F18: the run's counts (checked, selected and not checked, revoked for KEV or urgent) reach Job Health.
        report_job_summary(outcome, run_no_fix_daily_job(app, allow_new_acceptances=enabled))

        # Bounded revalidation of the legacy NULL-outcome rows. Evidence-only: it records what each check
        # establishes and hands the ones it cannot settle to a person. It creates, revokes and reopens nothing --
        # bulk repair of live acceptances stays a separately authorized operation, so this stays off until somebody
        # turns it on, and even then only walks a bounded slice per day.
        legacy_default = default_of('NO_FIX_LEGACY_REVALIDATION_ENABLED')
        revalidate = (parse_bool(settings.get('NO_FIX_LEGACY_REVALIDATION_ENABLED'), legacy_default,
                                 key='NO_FIX_LEGACY_REVALIDATION_ENABLED') if settings else legacy_default)
        if revalidate:
            from services.no_fix_auto_ra_service import revalidate_legacy_rows
            summary = revalidate_legacy_rows(db.session, app.config.get('DOJO_SERVICE'))
            logger.info("No-Fix legacy revalidation: examined %s, settled %s, escalated %s.",
                        summary['examined'], summary['settled'], summary['escalated'])


def run_auto_risk_acceptance(app):
    """Step 7: the automatic risk acceptance rules. They never accept a KEV-listed or urgent finding, and after
    step 1 that list is this morning's."""
    from models import db
    from services.job_claim_service import utc_today
    from services.job_health_service import job_run
    from services.risk_approval_service import _claim_auto_risk_daily_slot, run_auto_risk_acceptance_rules

    if not _claim_auto_risk_daily_slot(db.session, utc_today()):
        logger.info("Auto Risk Acceptance daily slot already claimed for today; skipping.")
        return
    with job_run('auto_risk_acceptance'):
        logger.info("Running Auto Risk Acceptance job...")
        stats = run_auto_risk_acceptance_rules(db.session, dojo_service=app.config.get('DOJO_SERVICE'))
        logger.info("Auto Risk Acceptance job complete. Evaluated %s rules, matched %s, accepted %s findings.",
                    stats.get('rules_evaluated', 0), stats.get('rules_matched', 0), stats.get('findings_accepted', 0))


def run_nvd_cve_content_sync(app):
    """Step 8 (CVP-11 C): NVD's description, CVSS, CWE, dates and references for the CVE pages. Last, because it can
    take its whole time budget on a first-fill night and no step reads what it writes. The switch, the daily claim,
    `job_run('nvd_cve_content_sync')` and the run are `nvd_content_service.run_nvd_content_sync`'s."""
    from services.nvd_content_service import run_nvd_content_sync as run
    run(app)


def _steps():
    """(job_run name, function) in the order the chain runs them. Built when called, so a test can replace a step."""
    return (('intel_feed_fetch', run_intel_feed_fetch),
            ('vuln_intel_fetch', run_vuln_intel_fetch),
            ('advisory_intel_fetch', run_advisory_intel_fetch),
            ('cross_ecosystem_auto_fp', run_cross_ecosystem_auto_fp),
            ('kernel_header_auto_fp', run_kernel_header_auto_fp),
            ('malicious_package_sweep', run_malicious_package_sweep),
            ('inventory_match_sweep', run_inventory_match_sweep),
            ('cpe_nvd_sync', run_cpe_nvd_sync),
            ('cpe_check_sweep', run_cpe_check_sweep),
            ('pip_extras_auto_fp', run_pip_extras_auto_fp),
            ('no_fix_auto_ra', run_no_fix_auto_ra),
            ('auto_risk_acceptance', run_auto_risk_acceptance),
            ('nvd_cve_content_sync', run_nvd_cve_content_sync))


#: The chain's steps, in order, by the job_run name each records.
INTEL_CHAIN_STEPS = tuple(name for name, _step in _steps())


#: INTEL-ON-01: the steps the first download runs, when an administrator turns the downloads on: the chain's two
#: direct downloads. They are the chain's own steps, with their switches, daily claims and `job_run` records.
FIRST_FETCH_STEPS = ('vuln_intel_fetch', 'advisory_intel_fetch')


def run_intel_chain(app):
    """Run the steps in order, each after the one before it has ended, each in an app context of its own."""
    _run_steps(app, _steps())


def run_first_fetch(app):
    """INTEL-ON-01: EPSS and KEV, then the advisories, now instead of at the next chain. No claim or rule of its own: a
    day one of the two steps already claimed is not downloaded again, by this or by the chain."""
    _run_steps(app, [(name, step) for name, step in _steps() if name in FIRST_FETCH_STEPS])


def start_first_fetch(app):
    """`run_first_fetch` on a thread of its own, so the request that turned the downloads on returns at once."""
    thread = threading.Thread(target=run_first_fetch, args=(app,), daemon=True, name='intel_first_fetch')
    thread.start()
    return thread


def _run_steps(app, steps):
    """The chain's loop: each step in an app context of its own, a failed one logged and the next still run."""
    from models import db
    from services import licence_gate
    for name, step in steps:
        with app.app_context():
            try:
                # PROD-05 (K18 b): an installation without a valid licence runs only the first step, which asks the
                # feed service for a renewed licence; the rest wait for a licence. Without SECOPS_LICENCE_REQUIRED
                # this is always true (the flag is read first).
                if not licence_gate.chain_step_allowed(name):
                    logger.info("Scheduler: intel chain step %s skipped: the installation has no valid licence", name)
                    continue
                step(app)
            except Exception as e:
                logger.error("Scheduler: intel chain step %s failed: %s", name, e)
                db.session.rollback()
        # The context's session is gone with it; hand its rows back before the next step loads its own.
        gc.collect()
