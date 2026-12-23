/* Sabotix landing page: the data of "If you were a vulnerability", in English.
 *
 * Everything a reader sees, and every fact of the story (numbers, times, thresholds, names), lives in this
 * file. story.js is the engine; it holds no user-facing text. To add another language, add a file that
 * sets window.STORY_DATA with the same shape and load it instead of this one.
 *
 * Shape of window.STORY_DATA:
 *   UI        every label the engine shows
 *   order     the track ids, in the order of the buttons
 *   tracks    one object per track: nav, card, token, title, sub, fields, traits(choices), stations[]
 *   endings   the endings: verdict, summary, next[]
 *   samples   the other rows of the simulated Findings screen
 *   gauge     the scale and ticks of the score bar
 *   level(score, kev)   the risk level of a score
 *   newState()          the state a walk starts from
 *
 * A station is { id, short, title, clock, when[], gate?, fork?, run(st, T, C) }.
 *   fork = { key, q, options(T, st) }: an empty list means the question does not apply to this walk.
 *   run returns { kind: pass | change | end, text, details[], toast?, stamp?, gate? }.
 *   T = traits of the walk so far, C = the choices, st = { rec, changed, log, flags }.
 * Fields named text, details and q may contain <b> and <code>; every other string is shown as plain text.
 */
(function () {
  'use strict';

  var UI = {
    lang: 'en',
    months: ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'],
    monthsShort: ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'],

    region: 'Interactive story: what happens to one vulnerability',
    identityGroup: 'Identity',
    auto: 'Play by itself',
    autoTitle: 'Picks the answers, waits while you read, and goes on to the ending',
    restart: '\u21BA Restart',
    restartTitle: 'Start over (R)',
    fs: '\u26F6 Full screen',
    fsExit: '\u26F6 Exit full screen',
    fsTitle: 'Full screen (F)',
    stripLabel: 'Stations of the journey',
    tokenYou: 'you',
    sceneLabel: 'Scene',
    appLabel: 'Sabotix Findings screen, simulation',

    sceneOf: 'Scene {n} / {m}',
    back: '\u2190 Back',
    next: 'Continue \u2192',
    seeEnd: 'See the ending \u2192',
    pick: 'pick an option \u00B7 1\u2013{n}',
    hintNav: '\u2192 continue \u00B7 \u2190 back',
    real: 'real',
    outcome: { pass: 'You pass', change: 'It changes you', end: 'Your road ends here' },
    sev: { Critical: 'Critical', High: 'High', Medium: 'Medium', Low: 'Low' },

    introEyebrow: 'Simulation',
    introQ: 'Who are you?',
    introText: 'Pick who you are. Then watch what happens to you.',
    start: '\u25B6 start',
    note: '\u201CReal\u201D marks the true state of that CVE. The other options are scenarios, and the rows and scores are samples.',
    introLive: 'Pick an identity to start. Six tracks: React, a container image, Maven, npm, Python and your own code.',

    endEyebrow: 'The end',
    journey: 'Your journey',
    nextHeading: 'What happens next',
    again: 'Start over, same identity',
    endLive: 'The end. {v} {s}',
    sceneLive: 'Scene {n} of {m}: {title}.',
    pendingLive: 'Pick an option.',
    outcomeLive: '{label}.',

    appName: 'Sabotix',
    crumb: 'Findings',
    search: 'Search projects, packages, developers, #finding\u2026',
    sample: 'simulation \u00B7 sample data',
    appHead: 'Findings',
    countOne: 'Matching this view: <b>{n}</b> finding',
    countMany: 'Matching this view: <b>{n}</b> findings',
    presets: 'Presets',
    presetsLabel: 'Filter presets',
    chips: ['All open', 'SLA breached', 'KEV / High EPSS', 'Needs triage', 'Assigned to me'],
    chipOn: 0,
    counters: { urg: 'Urgent', act: 'Needs action', sla: 'SLA breached', kev: 'KEV exposed', none: 'No score' },
    countersLabel: 'Counters',
    table: 'Findings, sample data',
    th: ['Severity', 'Finding', 'Threat', 'Score', 'SLA', 'Status'],
    youTag: 'YOU',
    aiBadge: 'AI',
    kevBadge: 'KEV',
    epssBadge: 'EPSS {n}%',
    codeThreat: 'code \u00B7 no KEV/EPSS',
    noScore: '\u2014',
    sevPending: '\u2026',
    slaLeft: '{n}d left \u00B7 {short}',
    breachToday: 'Breached \u00B7 today',
    slaNone: '\u2014',

    detailHead: 'Finding detail',
    detailHeadYou: 'Finding detail \u00B7 you',
    detailEmpty: 'Pick an identity; your row will land in this list.',
    logHead: 'Event log',
    logEmpty: 'no entries yet',
    emptyField: '\u2014',
    breachTag: 'BREACHED',
    slaDays: '{n} days',
    gaugeOf: '/ 1000',
    ceilTitle: 'ceiling of a code finding',
    notYet: 'Not here yet',
    importing: 'Importing',
    logLabel: 'Event log, newest last'
  };

  /* ---------------------------------------------------------------- facts of the story */
  var BASE = new Date(2026, 9, 18);
  var SLA_DAYS = { Critical: 7, High: 30, Medium: 90, Low: 180 };
  var SEV_PTS = { Critical: 100, High: 60, Medium: 30, Low: 10 };
  var CTX = { high: 100, mid: 40 };
  var ADV_MATCH = 'Match';
  var ADV_MISMATCH = 'Mismatch';

  function addDays(n) { var d = new Date(BASE); d.setDate(d.getDate() + n); return d; }
  function fmtDate(d) { return d.getDate() + ' ' + UI.months[d.getMonth()] + ' ' + d.getFullYear(); }
  function shortDate(d) { return d.getDate() + ' ' + UI.monthsShort[d.getMonth()]; }
  function level(score, kev) {
    if (kev) { return { id: 'urgent', label: 'Urgent (KEV)', word: 'urgent (KEV)' }; }
    if (score >= 700) { return { id: 'urgent', label: 'Urgent', word: 'urgent' }; }
    if (score >= 450) { return { id: 'needs', label: 'Needs action', word: 'needs action' }; }
    if (score >= 200) { return { id: 'medium', label: 'Medium', word: 'medium' }; }
    return { id: 'low', label: 'Low', word: 'low' };
  }
  function calcScore(sev, expl, ctx) { return Math.min(1000, Math.round((25 * SEV_PTS[sev] + 20 * expl + 55 * ctx) / 10)); }
  function set(st, k, v) { st.rec[k] = v; st.changed.push(k); }
  function log(st, clock, msg) { st.log.push({ clock: clock, msg: msg }); }
  function isActive(st) { return !!(st.rec.status && st.rec.status.kind === 'active'); }
  function status(kind, label, pre) { return { kind: kind, label: label, pre: !!pre }; }
  function slaOf(sev) { return { days: SLA_DAYS[sev], date: fmtDate(addDays(SLA_DAYS[sev])), short: shortDate(addDays(SLA_DAYS[sev])) }; }
  function sevOpts(list, real) {
    return list.map(function (s) {
      return { v: s, label: UI.sev[s], hint: 'SLA ' + SLA_DAYS[s] + ' days \u00B7 severity points ' + SEV_PTS[s], real: real === s };
    });
  }
  function exploit(epss, kev) { return Math.min(100, Math.round(epss * 100) + (kev ? 50 : 0)); }

  /* ---------------------------------------------------------------- scenes shared by every track */
  function notifyRun(st, T) {
    if (st.flags.seen) {
      return { kind: 'pass', text: 'You are not new, and you did not close. The scan notification <b>does not name you</b>.', details: ['e-mail: new and closed findings'] };
    }
    if (T.sev === 'Critical' || T.sev === 'High') {
      log(st, 'T+15 s', 'scan e-mail \u00B7 ' + T.sev);
      return { kind: 'pass', toast: ['E-mail', 'Scan result: 1 new ' + T.sev + ' finding'],
        text: 'The 15-second collection window is over. New Critical and High findings go into the project\u2019s e-mail: <b>your name is on the list</b>. If the channels are on, a message with the count also goes to Slack or Teams.',
        details: ['threshold: Critical/High (the project can change it)', 'a linked issue is synced if there is one'] };
    }
    return { kind: 'pass', text: 'Being ' + T.sev + ', you are <b>below</b> the default e-mail threshold. If the project changes the threshold, you get on the list.',
      details: ['threshold: Critical/High (the project can change it)'] };
  }

  function ticketRun(st) {
    if (!isActive(st)) {
      return { kind: 'pass', text: 'If you had an issue, it would be synced within 20 minutes because your status changed.',
        details: ['fixed / false positive / acceptance with no expiry \u2192 the issue closes', 'with a time-limited risk acceptance the issue stays open'] };
    }
    return { kind: 'pass', text: 'Someone can <b>open an issue</b> for you in GitLab, GitHub, Jira or Azure DevOps from your finding page. If the rules are on, an issue opens by itself for matching findings. If you are fixed, become a false positive or are accepted with no expiry, the issue closes within 20 minutes.',
      details: ['rules: off by default; a finding must be past the rule\u2019s minimum age (default 1 day) \u00B7 runs at :14/:34/:54', 'delivery: every minute'] };
  }

  function slaRun(st, T) {
    if (!isActive(st)) { return { kind: 'pass', text: 'You are not open, so your SLA clock is not running.', details: [] }; }
    var s = slaOf(T.sev); s.breach = true;
    set(st, 'sla', s); log(st, 'Day ' + SLA_DAYS[T.sev], 'SLA breached \u00B7 09:00 digest'); st.flags.end = 'open_breach';
    return { kind: 'end', toast: ['09:00', 'SLA breach digest: 1 finding'], stamp: { t: 'SLA breached', tone: 'crit' },
      text: 'Your SLA date has passed. In the 09:00 breach digest, your name is in the project\u2019s e-mail and, if they are on, its channels. <b>You are still open.</b>',
      details: ['one digest per project per day', 'SLA results are frozen for the metrics at 03:35'] };
  }

  function rescanFork(hintPartial) {
    return { key: 'rescan', q: 'The next day a new report arrives in the same stream. And you?', options: function (T, st) {
      if (!isActive(st)) { return []; }
      return [ { v: 'gone', label: 'I am gone', hint: 'a full report, the newest run' },
               { v: 'still', label: 'I am still there', hint: 'matches by the same uid' },
               { v: 'partial', label: 'The scan was cut short', hint: hintPartial } ];
    } };
  }

  function rescanRun(st, T, C) {
    if (!isActive(st)) { return { kind: 'pass', text: 'You carry a closed decision, so a scan neither closes nor opens you.', details: [] }; }
    if (C.rescan === 'gone') {
      set(st, 'status', status('closed', 'Fixed')); log(st, 'Day 4', 'mitigated = now \u00B7 observation = closed'); st.flags.end = 'fixed';
      return { kind: 'end', toast: ['Scan', '1 finding closed as fixed'], stamp: { t: 'Fixed', tone: 'ok' },
        text: 'The report is complete and is the newest run of this stream. When it could not find you, \u201Cclose old findings\u201D <b>closed you as fixed</b>. If you come back, you are reopened.',
        details: ['condition: reimport \u00B7 close_old_findings \u00B7 complete report \u00B7 run order proven', 'active = false \u00B7 mitigated = now'] };
    }
    if (C.rescan === 'partial') {
      log(st, 'Day 4', 'report incomplete \u2192 no closing');
      return { kind: 'pass', text: 'The report is incomplete: the scan did not finish. An incomplete run <b>can close no finding</b>. You stay open.', details: ['may_close_old = false'] };
    }
    log(st, 'Day 4', 'observation = seen_unchanged');
    return { kind: 'pass', text: 'You are here again: you match by the same uid and <b>stay open</b>.', details: ['observation = seen_unchanged'] };
  }

  function humanFork(fixLabel) {
    return { key: 'human', q: 'Someone from the team opened your finding page. What did they do?', options: function (T, st) {
      if (!isActive(st)) { return []; }
      return [ { v: 'none', label: 'Nobody touched it', hint: 'the SLA clock is running' },
               { v: 'fp', label: 'Marked you a false positive', hint: 'the decision goes to AI review' },
               { v: 'ra', label: 'Asked for a risk acceptance', hint: 'a second approver is needed' },
               { v: 'fix', label: typeof fixLabel === 'function' ? fixLabel(T) : fixLabel, hint: 'the next scan will verify it' } ];
    } };
  }

  function raRun(st, extra) {
    set(st, 'status', status('ra', 'Risk accepted \u00B7 human')); log(st, 'Day 3', 'risk acceptance request \u2192 approved'); st.flags.end = 'ra_human';
    return { kind: 'end', toast: ['Approval', 'Risk acceptance approved'], stamp: { t: 'Risk accepted', tone: 'warn' },
      text: 'A risk acceptance request was opened. The AI pre-check only advised; the person who opened the request cannot approve it, not even an admin: a maintainer approved it. After the approval, AI reviewed the decision once more. <b>You are risk accepted.</b>' + (extra || ''),
      details: ['approvers: maintainer, owner, admin or sec_admin; a project can require a sec_admin', 'an end date is optional; empty means no expiry', 'a re-evaluation case opens 14 days before the end', 'when the term ends, you are reopened at 03:05'] };
  }

  /* ---------------------------------------------------------------- dependency examples */
  var EX = {
    pypi: { id: 'pypi', cve: 'CVE-2018-18074', pkg: 'requests', ver: '2.19.0', fix: '2.20.0', eco: 'PyPI',
      what: 'the Authorization header leaks on a redirect', src: 'requirements.txt \u00B7 requests==2.19.0 (direct)',
      scanners: [['trivy', 'Trivy', 'requirements.txt and lock files'], ['dc', 'Dependency-Check', 'purl and CPE matching']],
      trivyUid: 'requirements.txt|CVE-2018-18074|requests', dcUid: 'requirements.txt|CVE-2018-18074', real: { fix: 'yes' }, fixNote: '' },
    maven: { id: 'maven', cve: 'CVE-2022-22965', pkg: 'spring-beans', ver: '5.3.17', fix: '5.3.18', eco: 'Maven',
      what: 'Spring4Shell \u00B7 remote code execution through data binding', src: 'pom.xml \u2192 spring-boot-starter-web 2.6.5 \u2192 spring-beans 5.3.17 (transitive)',
      scanners: [['dc', 'Dependency-Check', 'jar files and CPE'], ['trivy', 'Trivy', 'pom.xml and the jars in the image']],
      trivyUid: 'app.jar|CVE-2022-22965|org.springframework:spring-beans', dcUid: 'BOOT-INF/lib/spring-beans-5.3.17.jar|CVE-2022-22965', real: { sev: 'Critical', threat: 'kev', fix: 'yes' },
      fixNote: 'Spring Boot 2.6.6 ships with Spring Framework 5.3.18: upgrading the starter is enough.' },
    npm: { id: 'npm', cve: 'CVE-2021-23337', pkg: 'lodash', ver: '4.17.20', fix: '4.17.21', eco: 'npm',
      what: 'command injection in the template function', src: 'package-lock.json \u00B7 lodash 4.17.20 (direct)',
      scanners: [['trivy', 'Trivy', 'package-lock.json'], ['dc', 'Dependency-Check', 'node_modules and purl']],
      trivyUid: 'package-lock.json|CVE-2021-23337|lodash', dcUid: 'package-lock.json|CVE-2021-23337', real: { sev: 'High', fix: 'yes' }, fixNote: '' },
    /* KEV since 2025-12-05; GHSA-fv66-9v8q-g76r: fixed in 19.0.1, 19.1.2 and 19.2.1 */
    react: { id: 'react', cve: 'CVE-2025-55182', pkg: 'react-server-dom-webpack', ver: '19.1.0', fix: '19.1.2', eco: 'npm',
      what: 'React2Shell \u00B7 remote code execution in React Server Components', src: 'package-lock.json \u00B7 react-server-dom-webpack 19.1.0',
      scanners: [['grype', 'Grype', 'npm packages of the project'], ['trivy', 'Trivy', 'package-lock.json']],
      grypeUid: 'GHSA-fv66-9v8q-g76r|npm|react-server-dom-webpack@19.1.0|package-lock.json', trivyUid: 'package-lock.json|CVE-2025-55182|react-server-dom-webpack', real: { sev: 'Critical', threat: 'kev', fix: 'yes', epss: 0.99 }, fixNote: '' },
    /* KEV since 2021-12-10; GHSA-jfh8-c2jp-5v3q: 2.13.0 and later fixed in 2.15.0 */
    image: { id: 'image', cve: 'CVE-2021-44228', pkg: 'log4j-core', ver: '2.14.1', fix: '2.15.0', eco: 'container image',
      what: 'Log4Shell \u00B7 remote code execution through a log line', src: 'shop/api:1.4 \u2192 /app/lib/log4j-core-2.14.1.jar',
      scanners: [['grype', 'Grype', 'every package inside the image'], ['trivy', 'Trivy', 'the jars in the image']],
      grypeUid: 'GHSA-jfh8-c2jp-5v3q|java-archive|org.apache.logging.log4j/log4j-core@2.14.1|/app/lib/log4j-core-2.14.1.jar',
      trivyUid: 'app/lib/log4j-core-2.14.1.jar|CVE-2021-44228|org.apache.logging.log4j:log4j-core', real: { sev: 'Critical', threat: 'kev', fix: 'yes', epss: 0.99 },
      fixNote: '2.15.0 closes this CVE; the Log4j CVEs that followed need 2.17.1.' }
  };
  var SCANNER = { dc: ['Dependency-Check', 'Dependency Check Scan'], trivy: ['Trivy', 'Trivy Scan'], grype: ['Grype', 'Anchore Grype'] };

  function makeSCA(E, nav, card) {
    return {
      id: E.id, nav: nav, card: card, token: E.cve, title: E.cve, sub: E.pkg + ' ' + E.ver + ' \u00B7 ' + E.eco,
      fields: [['comp', 'Component'], ['score', 'Risk score'], ['sla', 'SLA'], ['intel', 'Threat'], ['advisory', 'Advisory'], ['ai', 'AI review'], ['case', 'Review case'], ['src', 'Source']],
      traits: function (C) {
        return { scanner: C.scanner, sev: C.sev, kev: C.threat === 'kev',
          epss: C.threat === 'epss' ? 0.35 : (C.threat === 'kev' && E.real.threat === 'kev' ? (E.real.epss || 0.94) : 0.02), ctx: C.ctx, fix: C.fix !== 'no' };
      },
      stations: [
        { id: 'born', short: 'Birth', title: 'You are born from a scan report', clock: 'T+0 s', when: ['API v3 \u00B7 synchronous'],
          fork: { key: 'scanner', q: 'Which scanner found you?', options: function () { return E.scanners.map(function (s) { return { v: s[0], label: s[1], hint: s[2] }; }); } },
          run: function (st, T) {
            set(st, 'comp', E.pkg + ' ' + E.ver); set(st, 'src', E.src); set(st, 'status', status('none', UI.importing));
            var dc = T.scanner === 'dc', name = SCANNER[T.scanner];
            log(st, 'T+0 s', 'report imported \u00B7 ' + name[1]);
            return { kind: 'pass', toast: ['Import', name[0] + ' report processed'],
              text: 'The CI pipeline sent the ' + name[0] + ' report to <code>/api/v3/import-scan/</code>. The parser extracted you ' + (dc ? 'from a purl' : 'from a line') + ': <b>' + E.pkg + ' ' + E.ver + '</b> with ' + E.cve + ', that is, ' + E.what + '.',
              details: ['source: ' + E.src, 'mitigation = ' + (dc ? 'from the \u201Cfixed in\u201D wording of the description (if present)' : 'FixedVersion (if present)'), T.scanner === 'grype' ? 'uid = ' + E.grypeUid : 'uid = ' + (dc ? E.dcUid : E.trivyUid) + (dc ? '' : '  (the version is not part of the uid)')] };
          } },
        { id: 'sev', short: 'Severity', title: 'Your severity is set', clock: 'T+0 s', when: ['at import'],
          fork: { key: 'sev', q: 'What severity did the scanner give you?', options: function () { return sevOpts(['Critical', 'High', 'Medium', 'Low'], E.real.sev); } },
          run: function (st, T) {
            set(st, 'sla', slaOf(T.sev)); log(st, 'T+0 s', 'severity = ' + T.sev + ' \u00B7 SLA ' + SLA_DAYS[T.sev] + ' days');
            return { kind: 'change', text: 'You are <b>' + UI.sev[T.sev] + '</b>. Your SLA clock started: <b>' + SLA_DAYS[T.sev] + ' days</b>, last day ' + fmtDate(addDays(SLA_DAYS[T.sev])) + '.',
              details: ['SLA: Critical 7 \u00B7 High 30 \u00B7 Medium 90 \u00B7 Low 180 days', 'order of precedence: project > portfolio > installation policy'] };
          } },
        { id: 'dedup', short: 'Match', title: 'Does anyone recognise you?', clock: 'T+0 s', when: ['at import'],
          fork: { key: 'seen', q: 'Has Sabotix seen you before?', options: function () { return [
            { v: 'new', label: 'First time here', hint: 'you have no twin in this environment' },
            { v: 'seen', label: 'I was in the last scan too', hint: 'matches by the same uid' },
            { v: 'back', label: 'I was fixed and came back', hint: 'a closed finding shows again' } ]; } },
          run: function (st, T, C) {
            var m = 'match order: (tool, uid) \u2192 (tool, hash v2) \u2192 old hash';
            if (C.seen === 'seen') {
              st.flags.seen = true; set(st, 'status', status('active', 'Active')); log(st, 'T+0 s', 'observation = seen_unchanged');
              return { kind: 'pass', text: 'You match by the same uid. Your description, fix version and tags are refreshed. <b>You do not count as a new finding</b>; your SLA date keeps counting from the day you were first born.', details: [m, 'observation = seen_unchanged'] };
            }
            if (C.seen === 'back') {
              st.flags.back = true; set(st, 'status', status('active', 'Active \u00B7 reopened')); log(st, 'T+0 s', 'observation = reactivated');
              return { kind: 'change', stamp: { t: 'Reopened', tone: 'warn' }, text: 'You were closed, but you showed up again: <b>you are reopened</b>. If you carried a false positive or a risk acceptance, it would not touch you.', details: [m, 'active = true \u00B7 mitigated = null', 'observation = reactivated'] };
            }
            set(st, 'status', status('active', 'Active \u00B7 new')); log(st, 'T+0 s', 'observation = new');
            return { kind: 'change', text: 'You have no twin in this environment: <b>you are born as a new finding</b>. You are now a row on the Findings screen.', details: [m, 'observation = new'] };
          } },
        { id: 'threat', short: 'Threat', title: 'What does the world know about you?', clock: 'T+0 s', when: ['at import \u00B7 refreshed every night'],
          fork: { key: 'threat', q: 'What does threat intel say about you?', options: function () { return [
            { v: 'kev', label: 'I am in KEV', hint: 'CISA: exploited in the wild', real: E.real.threat === 'kev' },
            { v: 'epss', label: 'My EPSS is high', hint: '35% chance of exploitation in 30 days' },
            { v: 'none', label: 'I am quiet', hint: 'EPSS 2%, not in KEV' } ]; } },
          run: function (st, T) {
            var expl = exploit(T.epss, T.kev);
            set(st, 'intel', (T.kev ? 'KEV: yes' : 'KEV: no') + ' \u00B7 EPSS ' + Math.round(T.epss * 100) + '%'); set(st, 'threat', { kev: T.kev, epss: T.epss });
            log(st, 'T+0 s', 'exploit factor = ' + expl + (T.kev ? ' \u00B7 KEV' : ''));
            if (T.kev) {
              return { kind: 'change', stamp: { t: 'KEV', tone: 'crit' }, text: 'You are in the KEV list. Your exploit factor is <b>' + expl + '</b>, and KEV makes a finding <b>urgent</b> whatever its score. From now on no automatic closing rule can touch you.',
                details: ['exploit = EPSS\u00D7100 + 50 (KEV), at most 100', 'KEV blocks automatic false positive and automatic risk acceptance'] };
            }
            if (T.epss > 0.3) {
              return { kind: 'change', text: 'Your EPSS is high: your chance of being exploited in the next 30 days is 35%. Your exploit factor is <b>' + expl + '</b>.',
                details: ['exploit = EPSS\u00D7100, at most 100', 'EPSS and KEV are read live when the score is computed'] };
            }
            return { kind: 'pass', text: 'Nobody seems to be exploiting you: EPSS 2%, and you are not in KEV. Your exploit factor is <b>' + expl + '</b>.', details: ['exploit = EPSS\u00D7100, at most 100'] };
          } },
        { id: 'score', short: 'Score', title: 'Your risk score is computed', clock: 'T+0 s', when: ['at import'],
          fork: { key: 'ctx', q: 'Which project do you live in?', options: function () { return [
            { v: 'high', label: 'Production, internet-facing, confidential data', hint: 'context factors at the top' },
            { v: 'mid', label: 'Internal app, medium criticality', hint: 'sample context' } ]; } },
          run: function (st, T) {
            var expl = exploit(T.epss, T.kev);
            var sc = calcScore(T.sev, expl, CTX[T.ctx]); var lv = level(sc, T.kev); st.flags.urgent = lv.id === 'urgent';
            set(st, 'score', { v: sc, lv: lv }); log(st, 'T+0 s', 'priority = ' + sc + ' \u00B7 risk_level = ' + lv.id);
            return { kind: lv.id === 'urgent' ? 'change' : 'pass', stamp: lv.id === 'urgent' ? { t: 'Urgent', tone: 'crit' } : null,
              text: 'Your score is <b>' + sc + ' / 1000</b>: <b>' + lv.word + '</b>. Your place on the Findings screen changed accordingly.' + (lv.id === 'urgent' ? ' Urgent findings are protected from the automatic rules.' : ''),
              details: ['severity ' + SEV_PTS[T.sev] + '\u00D725 + exploit ' + expl + '\u00D720 + context ' + CTX[T.ctx] + '\u00D755 \u2192 ' + sc,
                'thresholds: urgent \u2265700 \u00B7 needs action \u2265450 \u00B7 medium \u2265200' + (T.kev ? ' \u00B7 KEV is always urgent' : ''),
                'context: seven factors, among them criticality, data class, compliance, environment and internet exposure (sample value)',
                'nine factors with the default weights; a scanner\u2019s CVSS score, when it gives one, replaces the severity points'] };
          } },
        { id: 'notify', short: 'Notice', title: 'Does the team know?', clock: 'T+15 s', when: ['15 s collection window'], run: notifyRun },
        { id: 'ai', short: 'AI', title: 'AI pre-triage', clock: 'T+1 min', when: ['background queue \u00B7 every minute'], gate: 'if AI review is on',
          fork: { key: 'ai', q: 'AI looked at the local advisory evidence. What did it say?', options: function (T, st) {
            if (st.flags.seen || st.flags.back || T.sev === 'Low') { return []; }
            return [ { v: 'valid', label: 'A valid finding', hint: 'the evidence supports the finding' },
                     { v: 'fp', label: 'Possibly a false positive', hint: 'the package or version does not match' },
                     { v: 'unsure', label: 'Not enough evidence', hint: 'it could not decide' } ]; } },
          run: function (st, T, C) {
            if (st.flags.seen || st.flags.back || T.sev === 'Low') {
              return { kind: 'pass', text: 'AI pre-triage runs only for <b>new</b> findings of <b>Medium and above</b>. It is not your turn.', details: ['every minute a catch-up scan for the ones it missed (last 3 days)'] };
            }
            if (C.ai === 'fp') {
              set(st, 'ai', 'Possibly a false positive \u00B7 note'); log(st, 'T+1 min', 'AI: flagged / false_positive');
              return { kind: 'pass', toast: ['AI', 'A review note was added to the finding'], text: 'Verdict: <b>possibly a false positive</b>. It still does not close you; it leaves a note on your finding page.',
                details: ['automatic closing: a separate switch (off by default), confidence \u22650.95, authoritative evidence that the dashboard verified itself', 'and at least 50 reviews of the same kind assessed by an admin or sec_admin, with a precision lower bound of 0.99', 'Critical, KEV and urgent findings are never closed automatically'] };
            }
            if (C.ai === 'unsure') {
              set(st, 'ai', 'Not enough evidence'); set(st, 'case', 'AI review request \u00B7 14 days'); log(st, 'T+1 min', 'AI: needs_review \u2192 review case');
              return { kind: 'change', toast: ['Review', '1 case added to the review queue'], text: 'Verdict: <b>not enough evidence</b>. A case due in 14 days was opened in the review queue; a person will look.', details: ['review case = ai_needs_review \u00B7 due in 14 days'] };
            }
            set(st, 'ai', 'Valid finding \u00B7 note'); log(st, 'T+1 min', 'AI: confirmed / valid_finding');
            return { kind: 'pass', toast: ['AI', 'A review note was added to the finding'], text: 'Verdict: <b>a valid finding</b>. It left a bot note with its evidence; your status did not change.', details: ['verdict = confirmed \u00B7 assessment = valid_finding'] };
          } },
        { id: 'adv', short: 'Advisory', title: 'Facing the advisory', clock: 'T+1 min', when: ['in the background after import', 'again every night at 05:15'],
          fork: { key: 'adv', q: 'What does the advisory say about your package and version?', options: function () { return [
            { v: 'match', label: 'Package and version match', hint: E.pkg + ' ' + E.ver + ' is in the affected range', real: true },
            { v: 'mismatch', label: 'The package does not match', hint: 'the CVE belongs to another package' },
            { v: 'none', label: 'No local advisory', hint: 'no record was found in the archive' } ]; } },
          run: function (st, T, C) {
            if (C.adv === 'none') {
              set(st, 'advisory', 'No local advisory'); log(st, 'T+1 min', 'advisory verdict = no_local_advisory');
              return { kind: 'pass', text: 'There is no record for you in the local advisory archive. <b>You stay undecided</b>; this verdict does not change your status, and a person will look.',
                details: ['verdict = no_local_advisory', 'if another ecosystem has a candidate, a separate rule may apply (off by default)'] };
            }
            if (C.adv === 'mismatch') {
              var pre = (T.scanner === 'dc' ? 'Dependency-Check tied the CVE to the wrong file: ' : 'The scanner tied the CVE to the wrong package: ') + 'the advisory names another package, and the content check found no code of that package inside the file. ';
              if (T.kev || st.flags.urgent) {
                set(st, 'advisory', 'Mismatch \u00B7 closing blocked'); log(st, 'T+1 min', 'content check: absent \u00B7 KEV/urgent \u2192 left alone');
                return { kind: 'change', stamp: { t: 'Protected', tone: 'warn' }, text: pre + 'But <b>' + (T.kev ? 'you are in KEV' : 'you are urgent') + '</b>: automatic closing cannot touch you. The mismatch stays as evidence; a person will decide.',
                  details: ['verdict = mismatch \u00B7 content = absent', 'blocker: KEV / urgent'] };
              }
              set(st, 'advisory', 'Mismatch \u2192 closed'); set(st, 'status', status('closed', 'False positive \u00B7 system'));
              log(st, 'T+1 min', 'false_p = true \u00B7 advisory-content@secops.local'); st.flags.end = 'fp_sys'; st.flags.derived = T.scanner === 'dc';
              if (st.flags.derived) { log(st, 'Night 05:15', 'derived finding: the CVE is opened on the real package'); }
              return { kind: 'end', toast: ['System', 'False positive \u00B7 advisory-content'], stamp: { t: 'False positive', tone: 'ok' }, gate: 'the content check and its automatic closing are two settings, both off by default',
                text: pre + '<b>The system closed you as a false positive.</b>' + (st.flags.derived ? ' With derived findings turned on, if the real package is in an affected version in the same scan, the CVE is reborn there as a <b>derived finding</b>.' : ''),
                details: ['verdict = mismatch \u00B7 content = absent \u00B7 advisory \u2264 7 days', 'actor = advisory-content@secops.local',
                  st.flags.derived ? 'derived finding: in its own stream, the SLA starts on the day it is derived' : 'never applied to a finding a person has touched',
                  'if the content result changes, you reopen by yourself'] };
            }
            set(st, 'advisory', ADV_MATCH); log(st, 'T+1 min', 'advisory verdict = match');
            return { kind: 'pass', text: 'The advisory counts the package ' + E.pkg + ' and version ' + E.ver + ' in the affected range: <b>a match</b>. This verdict does not change your status; it becomes evidence and the basis for later decisions.', details: ['verdict = match', 'n_finding_advisory_verdict written'] };
          } },
        { id: 'fix', short: 'Fix', title: 'Is there a fix?', clock: 'T+1 min', when: ['in the background after import', 'again every night at 05:15'], gate: 'automatic risk acceptance is turned on by a setting',
          fork: { key: 'fix', q: 'Has a fixed version been published for you?', options: function () { return [
            { v: 'yes', label: 'Yes: ' + E.fix, hint: 'an upgrade is enough', real: E.real.fix === 'yes' },
            { v: 'no', label: 'No', hint: 'the advisory gives no patched version' } ]; } },
          run: function (st, T) {
            set(st, 'comp', E.pkg + ' ' + E.ver + ' \u2192 ' + (T.fix ? E.fix : 'no fix'));
            if (T.fix) {
              return { kind: 'pass', text: 'A fixed version exists for you: <b>' + E.fix + '</b>. The rule for findings with no fix does not apply to you; what will close you is an upgrade.' + (E.fixNote ? ' ' + E.fixNote : ''), details: ['condition: mitigation empty or boilerplate text'] };
            }
            if (T.kev || st.flags.urgent) {
              return { kind: 'pass', stamp: { t: 'Protected', tone: 'warn' }, text: 'You have no fix, but <b>' + (T.kev ? 'you are in KEV' : 'you are urgent') + '</b>: automatic risk acceptance cannot take you. A person has to deal with you.', details: ['blocker: KEV / urgent / no score / stale score'] };
            }
            set(st, 'status', status('ra', 'Risk accepted \u00B7 no fix')); st.flags.autoRA = true; st.flags.end = 'ra_auto'; log(st, 'T+1 min', 'risk acceptance \u00B7 origin = no_fix \u00B7 no expiry');
            return { kind: 'change', toast: ['Rule', 'Automatic risk acceptance: no fix'], stamp: { t: 'Risk accepted', tone: 'warn' },
              text: 'An advisory updated in the last 7 days gives no patch for this version, and there is no newer version either: <b>you are accepted with no expiry</b>. If a fix comes out, the acceptance is rejected, you are reopened and the team is told.',
              details: ['outcome = confirmed_no_fix \u00B7 approver: rule \u00B7 no end date', 'rechecked every day', 'while the setting that trusts local ranges is off, the result stays \u201Cunknown\u201D'] };
          } },
        { id: 'night', short: 'Night', title: 'The nightly intel chain', clock: 'Night 05:15', when: ['every night at 05:15 (06:15 catch-up)'],
          fork: { key: 'night', q: 'Overnight, the EPSS and KEV data was refreshed. What happened to you?', options: function (T) {
            var o = [ { v: 'same', label: 'Nothing changed', hint: 'your score stayed the same' } ];
            if (!T.kev) { o.push({ v: 'kev', label: 'I was added to KEV', hint: 'CISA confirmed exploitation' }); }
            if (T.epss < 0.3) { o.push({ v: 'epss', label: 'My EPSS jumped', hint: '2% \u2192 40%' }); }
            return o; } },
          run: function (st, T, C) {
            if (C.night === 'kev' || C.night === 'epss') {
              var kev = T.kev || C.night === 'kev'; var e = C.night === 'epss' ? 0.40 : T.epss;
              var expl = exploit(e, kev); var sc = calcScore(T.sev, expl, CTX[T.ctx]); var lv = level(sc, kev);
              set(st, 'score', { v: sc, lv: lv }); set(st, 'intel', (kev ? 'KEV: yes' : 'KEV: no') + ' \u00B7 EPSS ' + Math.round(e * 100) + '%'); set(st, 'threat', { kev: kev, epss: e }); st.flags.urgent = lv.id === 'urgent';
              log(st, 'Night 05:15', (C.night === 'kev' ? 'added to KEV' : 'EPSS 40%') + ' \u00B7 priority = ' + sc);
              var extra = '', stamp = lv.id === 'urgent' ? { t: 'Urgent', tone: 'crit' } : null;
              if (st.flags.autoRA && lv.id === 'urgent') {
                st.flags.autoRA = false; st.flags.end = null; set(st, 'status', status('active', 'Active \u00B7 acceptance rolled back')); log(st, 'Night 05:15', 'automatic risk acceptance rolled back \u2192 reopened');
                extra = ' <b>Your automatic risk acceptance was rolled back and you were reopened.</b>'; stamp = { t: 'Reopened', tone: 'crit' };
              }
              return { kind: 'change', toast: ['Intel', C.night === 'kev' ? E.cve + ' added to KEV' : 'EPSS 40% for ' + E.cve], stamp: stamp,
                text: (C.night === 'kev' ? 'CISA added you to KEV. ' : 'Your EPSS rose to 40%. ') + 'Your score was recomputed: <b>' + sc + ', ' + lv.word + '</b>.' + extra,
                details: ['findings of the changed CVEs are rescored in batches of 500', 'a risk acceptance made by a human decision stays; an escalation note goes to the audit log'] };
            }
            return { kind: 'pass', text: 'EPSS and KEV were refreshed; nothing changed for you. The advisory verdicts and the content check also <b>ran again</b> overnight.',
              details: ['the chain, among other steps: intel \u2192 advisory verdicts \u2192 content check \u2192 CPE \u2192 no fix \u2192 automatic risk acceptance'] };
          } },
        { id: 'human', short: 'Person', title: 'A person decided', clock: 'Day 3', when: ['finding page \u00B7 triage queue'],
          fork: humanFork(function (T) { return T.fix ? 'Upgraded to ' + E.fix : 'Replaced the package'; }),
          run: function (st, T, C) {
            if (!isActive(st)) { return { kind: 'pass', text: 'Your status is already set (' + st.rec.status.label.toLowerCase() + '). Nobody had to do anything.', details: [] }; }
            if (C.human === 'fp') {
              var pre = 'A developer marked you a false positive. The decision went to AI: to reverse it, AI needs confidence \u22650.95, authoritative or corroborated evidence and a reviewed advisory package match; it never reverses a decision by an admin or a sec_admin. ';
              log(st, 'Day 3', 'false_p = true \u00B7 human');
              if (st.rec.advisory === ADV_MATCH) {
                set(st, 'status', status('active', 'Active \u00B7 AI reopened')); set(st, 'ai', 'Reversed the decision'); log(st, 'Day 3', 'AI: reject_false_positive \u2192 reopened'); st.flags.end = 'reopened_ai';
                return { kind: 'end', toast: ['AI', 'False positive decision reversed'], stamp: { t: 'AI reopened', tone: 'crit' },
                  text: pre + 'The advisory <b>matches</b> your package and version: AI reversed the decision, and you are reopened. An e-mail went to the person who decided, the technical owner and the product owner.',
                  details: ['condition: the decision and the evidence did not change while the review ran'] };
              }
              if (st.rec.advisory && st.rec.advisory.indexOf(ADV_MISMATCH) === 0) {
                set(st, 'status', status('closed', 'False positive \u00B7 human')); set(st, 'ai', 'Upheld the decision'); st.flags.end = 'fp_human';
                return { kind: 'end', stamp: { t: 'False positive', tone: 'ok' }, text: pre + 'The advisory mismatch <b>supports</b> the decision: you stay a false positive.', details: ['AI: uphold_false_positive'] };
              }
              set(st, 'status', status('closed', 'False positive \u00B7 in review')); set(st, 'case', 'AI review request \u00B7 14 days'); st.flags.end = 'fp_review';
              return { kind: 'end', stamp: { t: 'In review', tone: 'warn' }, text: pre + 'There is not enough evidence: the decision <b>is on hold</b>, and a case was opened in the review queue.', details: ['AI: needs_review \u2192 review case'] };
            }
            if (C.human === 'ra') { return raRun(st, ''); }
            if (C.human === 'fix') {
              st.flags.fixed = true; log(st, 'Day 3', T.fix ? E.pkg + ' upgraded to ' + E.fix : 'package replaced');
              return { kind: 'pass', text: 'A developer ' + (T.fix ? 'upgraded ' + E.pkg + ' <b>to ' + E.fix + '</b>' : '<b>replaced the package</b>') + '. The next scan will verify it; Sabotix does not close you on its own.' + (T.fix && E.fixNote ? ' ' + E.fixNote : ''),
                details: [] };
            }
            return { kind: 'pass', text: 'Nobody touched it. <b>Your SLA clock is running.</b>', details: [] };
          } },
        { id: 'ticket', short: 'Issue', title: 'Issue', clock: 'Day 3', when: ['by hand or by rule', 'synced every 20 min'], gate: 'rules are turned on by a setting', run: ticketRun },
        { id: 'rescan', short: 'Scan', title: 'The next scan', clock: 'Day 4', when: ['next import \u00B7 close old findings'], fork: rescanFork('an incomplete run closes nobody'), run: rescanRun },
        { id: 'sla', short: 'SLA', title: 'The SLA clock', clock: function (T) { return 'Day ' + SLA_DAYS[T.sev] + ' \u00B7 09:00'; }, when: ['breach digest every day at 09:00'], run: slaRun }
      ]
    };
  }

  /* ---------------------------------------------------------------- code finding (SAST) */
  var SAST = {
    id: 'sast', nav: { name: 'SAST', sub: 'your own code' },
    card: { tk: 'CWE-89', h: 'SAST \u00B7 your own code', p: 'SQL injection at app/db.py:42. KEV and EPSS do not apply to you.' },
    token: 'CWE-89', title: 'CWE-89: SQL Injection', sub: 'app/db.py:42 \u00B7 SAST',
    fields: [['file', 'File'], ['score', 'Risk score'], ['sla', 'SLA'], ['tags', 'Tags'], ['ident', 'Identity'], ['ai', 'AI review'], ['case', 'Review case']],
    traits: function (C) { return { scanner: C.scanner, sev: C.sev, ctx: C.ctx }; },
    stations: [
      { id: 'born', short: 'Birth', title: 'You are born from a scan report', clock: 'T+0 s', when: ['API v3 \u00B7 synchronous'],
        fork: { key: 'scanner', q: 'Which scanner found you?', options: function () { return [ { v: 'semgrep', label: 'Semgrep', hint: 'SARIF report' }, { v: 'fortify', label: 'Fortify', hint: '.fpr file' } ]; } },
        run: function (st, T) {
          set(st, 'file', 'app/db.py:42'); set(st, 'status', status('none', UI.importing));
          log(st, 'T+0 s', 'report imported \u00B7 ' + (T.scanner === 'fortify' ? 'Fortify Scan (FPR)' : 'Semgrep SARIF'));
          if (T.scanner === 'fortify') {
            return { kind: 'pass', toast: ['Import', 'Fortify report processed'], text: 'The CI pipeline sent Fortify\u2019s <code>.fpr</code> file. The parser extracted you and added <b>the 9 lines around line 42</b> from the source archive to your description as evidence.',
              details: ['title = CWE-89: SQL Injection (app/db.py:42)', 'CWE: \u201CCWE ID 089\u201D \u2192 CWE-89', 'code snippet: \u00B14 lines, the marked line has \u201C>>\u201D'] };
          }
          return { kind: 'pass', toast: ['Import', 'Semgrep report processed'], text: 'The CI pipeline sent Semgrep\u2019s SARIF report. The parser extracted you and added the rule match\u2019s <b>code snippet</b> to your description.',
            details: ['title = CWE-89: SQL Injection (app/db.py:42)', 'path: the /workspace/src/ prefix was removed', 'code snippet = region.snippet.text'] };
        } },
      { id: 'sev', short: 'Severity', title: 'Your severity is set', clock: 'T+0 s', when: ['at import'],
        fork: { key: 'sev', q: 'What severity did the scanner give you?', options: function (T) { return T.scanner === 'fortify' ? sevOpts(['Critical', 'High', 'Medium', 'Low']) : sevOpts(['High', 'Medium', 'Low']); } },
        run: function (st, T) {
          set(st, 'sla', slaOf(T.sev)); log(st, 'T+0 s', 'severity = ' + T.sev + ' \u00B7 SLA ' + SLA_DAYS[T.sev] + ' days');
          var how = T.scanner === 'fortify'
            ? { Critical: 'Fortify priority order: impact \u22652.5 and likelihood \u22652.5', High: 'Fortify: impact \u22652.5 only', Medium: 'Fortify: likelihood \u22652.5 only', Low: 'Fortify: both below 2.5' }[T.sev]
            : { High: 'SARIF level error \u2192 High', Medium: 'SARIF level warning \u2192 Medium', Low: 'SARIF level note \u2192 Low' }[T.sev];
          return { kind: 'change', text: 'You are <b>' + UI.sev[T.sev] + '</b>. Your SLA clock started: <b>' + SLA_DAYS[T.sev] + ' days</b>. The SLA of code findings is the same as that of dependencies.',
            details: [how, T.scanner === 'semgrep' ? 'the SARIF levels map to High, Medium and Low' : 'likelihood = accuracy \u00D7 confidence \u00D7 probability / 25'] };
        } },
      { id: 'ident', short: 'Identity', title: 'Your identity is extracted', clock: 'T+0 s', when: ['at import'],
        run: function (st, T) {
          if (T.scanner === 'fortify') {
            set(st, 'ident', 'uid = InstanceID'); log(st, 'T+0 s', 'uid = Fortify InstanceID');
            return { kind: 'pass', text: 'Fortify\u2019s <b>InstanceID</b> became your uid. Your code identity was also extracted: the rule, the file path, the normalised text of the line and the function you are in.',
              details: ['hash = uid (v2)', 'sast_identity = sha256(family + rule + path + line text + function)'] };
          }
          set(st, 'ident', 'uid = Semgrep fingerprint'); log(st, 'T+0 s', 'uid = Semgrep fingerprint');
          return { kind: 'pass', text: 'Semgrep\u2019s <b>fingerprint</b> became your uid. Your code identity was also extracted: the rule, the file path and the normalised text of the line. The line number is not part of this identity.',
            details: ['uid = correlationGuid, else matchBasedId, else rule|file|line', 'hash = uid + title + CWE + file (v2)', 'sast_identity = sha256(family + rule + path + line text)'] };
        } },
      { id: 'dedup', short: 'Match', title: 'Does anyone recognise you?', clock: 'T+0 s', when: ['at import'],
        fork: { key: 'seen', q: 'Has Sabotix seen you before?', options: function () { return [
          { v: 'new', label: 'First time here', hint: 'you have no twin in this environment' },
          { v: 'seen', label: 'I was in the last scan too', hint: 'matches by the same uid' },
          { v: 'moved', label: 'I was a false positive, and my line moved', hint: 'the code shifted two lines down' } ]; } },
        run: function (st, T, C) {
          if (C.seen === 'moved') {
            set(st, 'file', 'app/db.py:44 (was :42)'); set(st, 'status', status('closed', 'False positive \u00B7 moved')); log(st, 'T+0 s', 'observation = relocated \u00B7 sast_finding_relocated'); st.flags.end = 'fp_moved';
            return { kind: 'end', toast: ['Match', 'The FP decision moved to the new line'], stamp: { t: 'Decision moved', tone: 'ok' },
              text: 'Your code shifted two lines down, but the text of your line is the same. Your code identity matched your twin that was earlier marked a <b>false positive</b>: the decision <b>moved with you to the new line</b>. Nobody answered the same question twice.',
              details: ['condition: the only unmatched line and the only unmatched old finding in the same stream', 'only a false positive moves; for a risk acceptance the move is only suggested', 'SARIF, Semgrep JSON, Fortify, Bandit and Gosec reports produce a code identity', 'if a person says \u201Cnot the same finding\u201D, the move is undone and it never moves again'] };
          }
          if (C.seen === 'seen') {
            st.flags.seen = true; set(st, 'status', status('active', 'Active')); log(st, 'T+0 s', 'observation = seen_unchanged');
            return { kind: 'pass', text: 'You match by the same uid. Your description, line and tags were updated; <b>your title was kept</b>. You do not count as a new finding.',
              details: ['match order: (tool, uid) \u2192 (tool, hash v2) \u2192 old hash \u2192 code identity for a moved line', 'observation = seen_unchanged'] };
          }
          set(st, 'status', status('active', 'Active \u00B7 new')); log(st, 'T+0 s', 'observation = new');
          return { kind: 'change', text: 'You have no twin in this environment: <b>you are born as a new finding</b>. You are now a row on the Findings screen.',
            details: ['match order: (tool, uid) \u2192 (tool, hash v2) \u2192 old hash \u2192 code identity for a moved line', 'observation = new'] };
        } },
      { id: 'map', short: 'Tags', title: 'CWE and OWASP', clock: 'T+0 s', when: ['at import'],
        run: function (st) {
          set(st, 'tags', 'CWE-89 \u00B7 OWASP A05:2025 Injection'); log(st, 'T+0 s', 'tag = OWASP-A05:2025');
          return { kind: 'pass', text: 'CWE-89 gave you the <b>OWASP A05:2025 Injection</b> tag. The <code>/cwe/89</code> page and the Security standards page now count you too.',
            details: ['the 2021 equivalent, A03, is tagged too; the screens show 2025', 'OWASP is not derived for package findings'] };
        } },
      { id: 'score', short: 'Score', title: 'Your risk score is computed', clock: 'T+0 s', when: ['at import'],
        fork: { key: 'ctx', q: 'Which project do you live in?', options: function () { return [
          { v: 'high', label: 'Production, internet-facing, confidential data', hint: 'context factors at the top' },
          { v: 'mid', label: 'Internal app, medium criticality', hint: 'sample context' } ]; } },
        run: function (st, T) {
          var sc = calcScore(T.sev, 0, CTX[T.ctx]); var lv = level(sc, false); st.flags.urgent = lv.id === 'urgent';
          set(st, 'score', { v: sc, lv: lv, ceil: 800 }); set(st, 'threat', { kev: false, epss: null, sast: true }); log(st, 'T+0 s', 'priority = ' + sc + ' \u00B7 risk_level = ' + lv.id);
          var note = T.sev === 'Medium' ? ' A Medium code finding can <b>never be urgent</b> with the default thresholds: its ceiling is 625.' : '';
          return { kind: lv.id === 'urgent' ? 'change' : 'pass', stamp: lv.id === 'urgent' ? { t: 'Urgent', tone: 'crit' } : null,
            text: 'In your own code there is no EPSS and no KEV: <b>your exploit factor is 0</b>, and your score cannot pass 800. Your score is <b>' + sc + ', ' + lv.word + '</b>.' + note,
            details: ['severity ' + SEV_PTS[T.sev] + '\u00D725 + exploit 0\u00D720 + context ' + CTX[T.ctx] + '\u00D755 \u2192 ' + sc, 'thresholds: urgent \u2265700 \u00B7 needs action \u2265450 \u00B7 medium \u2265200', 'a High code finding reaches urgent only in the riskiest context',
            'default weights; a scanner\u2019s CVSS score, when it gives one, replaces the severity points'] };
        } },
      { id: 'sup', short: 'Suppression', title: 'Scanner suppression', clock: 'T+0 s', when: ['at import'],
        fork: { key: 'sup', q: 'Had a developer written <code># nosemgrep</code> on this line?', options: function (T, st) {
          if (T.scanner !== 'semgrep' || st.flags.seen) { return []; }
          return [ { v: 'no', label: 'No', hint: 'there is no suppression on the line' }, { v: 'yes', label: 'Yes, they had', hint: 'Semgrep marks the result as ignored' } ]; } },
        run: function (st, T, C) {
          if (T.scanner !== 'semgrep') { return { kind: 'pass', text: 'Suppressions in a Fortify report are not read. This step <b>does not apply to you</b>.', details: ['suppressions are read from SARIF, Semgrep JSON, Gosec #nosec, Checkov and Snyk Code reports'] }; }
          if (st.flags.seen) { return { kind: 'pass', text: 'There is no suppression; carry on.', details: [] }; }
          if (C.sup === 'yes') {
            set(st, 'status', status('closed', 'False positive \u00B7 suppressed')); log(st, 'T+0 s', 'false_p = true \u00B7 Scanner suppression'); st.flags.end = 'fp_scanner';
            return { kind: 'end', toast: ['Scanner', 'Suppressed line \u2192 false positive'], stamp: { t: 'Suppressed', tone: 'ink' },
              text: 'Semgrep marked you as <b>ignored</b>. Sabotix made you a false positive in the name of \u201CScanner suppression\u201D. If the suppression leaves the line, you are reopened.',
              details: ['a person\u2019s decision is never touched', 'when the suppression is removed, the same mechanism reopens you'] };
          }
          return { kind: 'pass', text: 'There is no suppression on the line. <b>Carry on.</b>', details: [] };
        } },
      { id: 'notify', short: 'Notice', title: 'Does the team know?', clock: 'T+15 s', when: ['15 s collection window'], run: notifyRun },
      { id: 'src', short: 'AI source', title: 'Could AI read your code?', clock: 'T+1 min', when: ['background queue \u00B7 every minute'], gate: 'if AI review is on',
        fork: { key: 'repo', q: 'Is the code repository connected to Sabotix?', options: function (T, st) {
          if (st.flags.seen || T.sev === 'Low') { return []; }
          return [ { v: 'yes', label: 'Connected', hint: 'GitLab, GitHub, Azure DevOps, Bitbucket' }, { v: 'no', label: 'Not connected', hint: 'only the scanner\u2019s code snippet is available' } ]; } },
        run: function (st, T, C) {
          if (st.flags.seen || T.sev === 'Low') { return { kind: 'pass', text: 'AI pre-triage runs only for <b>new</b> findings of <b>Medium and above</b>. It is not your turn.', details: [] }; }
          if (C.repo === 'no') {
            set(st, 'case', 'Source missing \u00B7 14 days'); log(st, 'T+1 min', 'no source \u2192 scanner snippet \u00B7 review case');
            return { kind: 'change', toast: ['Review', 'A \u201Csource missing\u201D case was opened'], text: 'The repository could not be read. AI was given the scanner\u2019s code snippet and a <b>\u201Csource missing\u201D</b> review case was opened (14 days).', details: ['evidence = scan_snippet', 'review case = missing_source'] };
          }
          log(st, 'T+1 min', 'get_file app/db.py @ scanned commit');
          return { kind: 'pass', text: 'The job in the queue picked you up. <code>app/db.py</code> was read <b>from the scanned commit</b>. For an injection finding the window is 300 lines before the line and 100 after it: here, the top of the file to line 142. Secrets were masked.',
            details: ['source: the scanned commit SHA (it cannot change)', 'the window depends on the CWE; a window that starts past line 30 also gets the first 25 lines of the file', 'code window \u2264 40,000 characters \u00B7 prompt \u2264 60,000', 'file limit: 1 MiB (GitLab 2 MiB)'] };
        } },
      { id: 'ai', short: 'AI verdict', title: 'AI pre-triage', clock: 'T+1 min', when: ['background queue'], gate: 'if AI review is on',
        fork: { key: 'ai', q: 'AI read the code and the rule. What did it say?', options: function (T, st) {
          if (st.flags.seen || T.sev === 'Low') { return []; }
          return [ { v: 'valid', label: 'A valid finding', hint: 'the input reaches the query unsanitised' },
                   { v: 'fp', label: 'Possibly a false positive', hint: 'the input is validated earlier' },
                   { v: 'unsure', label: 'Not enough evidence', hint: 'it could not decide' } ]; } },
        run: function (st, T, C) {
          if (st.flags.seen || T.sev === 'Low') { return { kind: 'pass', text: 'This step was skipped too.', details: [] }; }
          if (C.ai === 'fp') {
            set(st, 'ai', 'Possibly a false positive \u00B7 note'); log(st, 'T+1 min', 'AI: flagged / false_positive (shadow decision)');
            return { kind: 'pass', toast: ['AI', 'A review note was added to the finding'], text: 'Verdict: <b>possibly a false positive</b>. But AI <b>never closes a code finding on its own</b>: automatic closing exists only for dependencies, on an advisory package mismatch. It stays as a note.', details: ['the verdict is logged only as a shadow record'] };
          }
          if (C.ai === 'unsure') {
            set(st, 'ai', 'Not enough evidence'); set(st, 'case', 'AI review request \u00B7 14 days'); log(st, 'T+1 min', 'AI: needs_review \u2192 review case');
            return { kind: 'change', toast: ['Review', '1 case added to the review queue'], text: 'Verdict: <b>not enough evidence</b>. A case due in 14 days was opened in the review queue; a person will look.', details: ['review case = ai_needs_review'] };
          }
          set(st, 'ai', 'Valid finding \u00B7 note'); log(st, 'T+1 min', 'AI: confirmed / valid_finding');
          return { kind: 'pass', toast: ['AI', 'A review note was added to the finding'], text: 'Verdict: <b>a valid finding</b>. It noted, with its evidence, that user input reaches the query unsanitised; your status did not change.', details: ['verdict = confirmed \u00B7 assessment = valid_finding'] };
        } },
      { id: 'page', short: 'Your page', title: 'Your finding page', clock: 'Day 1', when: ['when viewed'],
        run: function () {
          return { kind: 'pass', text: 'Your page has the <b>SAST (Code)</b> badge, the target file, the line and the scanned revision. The \u201COpen in\u201D link of your repository host opens exactly line 42 at the scanned commit. The threat block says EPSS and KEV do not apply to your own code, and tells you to <b>fix it at app/db.py:42</b>.',
            details: ['link: GitLab/GitHub #L42 \u00B7 Azure DevOps &amp;line= \u00B7 Bitbucket #lines-', 'the OWASP card appears only on code findings'] };
        } },
      { id: 'human', short: 'Person', title: 'A person decided', clock: 'Day 3', when: ['finding page \u00B7 triage queue'],
        fork: humanFork('Made the query parameterised'),
        run: function (st, T, C) {
          if (!isActive(st)) { return { kind: 'pass', text: 'Your status is already set. Nobody had to do anything.', details: [] }; }
          if (C.human === 'fp') {
            var pre = 'A developer marked you a false positive. The decision went to AI: to reverse it, AI needs confidence \u22650.95, authoritative or corroborated evidence and <b>source read from the scanned commit</b>; it never reverses a decision by an admin or a sec_admin. ';
            log(st, 'Day 3', 'false_p = true \u00B7 human');
            if (C.repo === 'yes' && C.ai === 'valid') {
              set(st, 'status', status('active', 'Active \u00B7 AI reopened')); set(st, 'ai', 'Reversed the decision'); log(st, 'Day 3', 'AI: reject_false_positive \u2192 reopened'); st.flags.end = 'reopened_ai';
              return { kind: 'end', toast: ['AI', 'False positive decision reversed'], stamp: { t: 'AI reopened', tone: 'crit' },
                text: pre + 'AI read line 42 at the scanned commit and saw that the input is not sanitised: <b>it reversed the decision</b>, and you are reopened.', details: ['result e-mail: the person who decided, the technical owner, the product owner'] };
            }
            if (C.ai === 'fp') {
              set(st, 'status', status('closed', 'False positive \u00B7 human')); set(st, 'ai', 'Upheld the decision'); st.flags.end = 'fp_human';
              return { kind: 'end', stamp: { t: 'False positive', tone: 'ok' }, text: pre + 'AI <b>upheld</b> the decision: you stay a false positive.', details: ['AI: uphold_false_positive'] };
            }
            set(st, 'status', status('closed', 'False positive \u00B7 in review')); set(st, 'case', 'AI review request \u00B7 14 days'); st.flags.end = 'fp_review';
            return { kind: 'end', stamp: { t: 'In review', tone: 'warn' }, text: pre + 'These conditions were not met: the decision <b>is on hold</b>, and a case was opened in the review queue.', details: ['AI: needs_review \u2192 review case'] };
          }
          if (C.human === 'ra') { return raRun(st, ' The rule for findings with no fix applies only to dependencies; your acceptance always comes from a person.'); }
          if (C.human === 'fix') {
            st.flags.fixed = true; log(st, 'Day 3', 'query parameterised');
            return { kind: 'pass', text: 'A developer made the query <b>parameterised</b>. The next scan will verify it.', details: [] };
          }
          return { kind: 'pass', text: 'Nobody touched it. <b>Your SLA clock is running.</b>', details: [] };
        } },
      { id: 'ticket', short: 'Issue', title: 'Issue', clock: 'Day 3', when: ['by hand or by rule', 'synced every 20 min'], gate: 'rules are turned on by a setting', run: ticketRun },
      { id: 'rescan', short: 'Scan', title: 'The next scan', clock: 'Day 4', when: ['next import \u00B7 close old findings'], fork: rescanFork('SARIF: executionSuccessful = false'), run: rescanRun },
      { id: 'sla', short: 'SLA', title: 'The SLA clock', clock: function (T) { return 'Day ' + SLA_DAYS[T.sev] + ' \u00B7 09:00'; }, when: ['breach digest every day at 09:00'], run: slaRun }
    ]
  };

  /* ---------------------------------------------------------------- endings */
  var ENDINGS = {
    fixed: { v: 'You are fixed.', s: 'The best end of the journey: a full scan could not find you and closed you.', next: ['If the same finding comes back, it reopens.', 'If an issue is linked, it closes within 20 minutes.'] },
    fp_sys: { v: 'The system closed you.', s: 'The content check proved that the CVE does not belong to this file.', next: ['If the content result changes, you reopen by yourself.', 'If a person reopens you, the person wins.', 'Bulk undo: the Retroactive actions page.'] },
    fp_scanner: { v: 'A developer suppressed you.', s: 'The scanner\u2019s own suppression became a false positive decision; it does not count as a human decision.', next: ['If the suppression leaves the line, you reopen.'] },
    fp_moved: { v: 'Your decision moved with you.', s: 'The code shifted, but your identity stayed the same: the earlier false positive decision came to your new line.', next: ['If a person says \u201Cnot the same finding\u201D, the move is undone.'] },
    fp_human: { v: 'You stay a false positive.', s: 'A person decided, and AI looked at the evidence and upheld it.', next: ['If the decision is withdrawn, you reopen.'] },
    fp_review: { v: 'Your decision is in review.', s: 'The person\u2019s decision stands; AI could not find the evidence to uphold it, so a review case was opened.', next: ['The review case should close within 14 days.'] },
    ra_human: { v: 'You are risk accepted.', s: 'Two separate people decided; AI looked both before and after.', next: ['If there is an end date, you reopen at 03:05.', 'A re-evaluation case opens 14 days before the end.'] },
    reopened_ai: { v: 'AI reopened you.', s: 'A person wanted to close you; AI showed with evidence that this was not safe.', next: ['If an admin or a sec_admin makes the decision, AI does not reverse it.', 'An e-mail with the reasons went to the person who decided.'] },
    ra_auto: { v: 'You are accepted until a fix exists.', s: 'No fixed version exists, so a rule accepted the risk. No person decided.', next: ['When the fix the advisory names is published, the acceptance ends, you reopen and the team is told.', 'If you enter KEV or become urgent, the acceptance is withdrawn.'] },
    open_breach: { v: 'You are still open.', s: 'Your SLA ran out; your name is in the 09:00 digest every morning.', next: ['Until a fix or a decision comes, you stay on the list every day.'] }
  };

  /* ---------------------------------------------------------------- the other rows of the Findings screen (illustrative) */
  var SAMPLES = [
    { id: 'r1', sev: 'Critical', title: 'CVE-2023-44487', sub: 'netty-codec-http2 4.1.94 \u00B7 Maven', kev: true, epss: 0.82, score: 912, sla: '2d left', status: status('active', 'Active') },
    { id: 'r2', sev: 'High', title: 'CWE-79: Cross-site Scripting', sub: 'web/views/profile.html:88 \u00B7 SAST', kev: false, epss: null, score: 538, sla: '21d left', status: status('active', 'In triage') },
    { id: 'r3', sev: 'High', title: 'CVE-2022-25883', sub: 'semver 7.3.7 \u00B7 npm', kev: false, epss: 0.01, score: 470, sla: 'Breached \u00B7 4 days', breach: true, status: status('active', 'Active') },
    { id: 'r4', sev: 'Medium', title: 'AWS access key', sub: 'config/dev.env:3 \u00B7 Secret', kev: false, epss: null, score: 405, sla: '62d left', status: status('active', 'Active') },
    { id: 'r5', sev: 'Low', title: 'CWE-532: Sensitive data in log', sub: 'app/log.py:17 \u00B7 SAST', kev: false, epss: null, score: 138, sla: '150d left', status: status('active', 'Active') }
  ];

  window.STORY_DATA = {
    lang: 'en',
    UI: UI,
    order: ['react', 'image', 'maven', 'npm', 'pypi', 'sast'],
    tracks: {
      pypi: makeSCA(EX.pypi, { name: 'PyPI', sub: 'requests' }, { tk: 'CVE-2018-18074', h: 'PyPI \u00B7 requests 2.19.0', p: 'The Authorization header leaks on a redirect.' }),
      maven: makeSCA(EX.maven, { name: 'Maven', sub: 'Spring Boot' }, { tk: 'CVE-2022-22965', h: 'Maven \u00B7 Spring Boot', p: 'Spring4Shell: spring-beans 5.3.17, which comes in through spring-boot-starter-web.' }),
      npm: makeSCA(EX.npm, { name: 'npm', sub: 'lodash' }, { tk: 'CVE-2021-23337', h: 'npm \u00B7 lodash 4.17.20', p: 'Command injection in the template function.' }),
      react: makeSCA(EX.react, { name: 'React', sub: 'React2Shell' }, { tk: 'CVE-2025-55182', h: 'npm \u00B7 React 19.1.0', p: 'React2Shell: one request runs code on your server.' }),
      image: makeSCA(EX.image, { name: 'Image', sub: 'Log4Shell' }, { tk: 'CVE-2021-44228', h: 'Container \u00B7 Log4j 2.14.1', p: 'Log4Shell, inside an image. Grype found you.' }),
      sast: SAST
    },
    endings: ENDINGS,
    defaultEnding: 'open_breach',
    samples: SAMPLES,
    gauge: { max: 1000, ticks: [200, 450, 700] },
    level: level,
    newState: function () { return { rec: { status: status('none', UI.notYet, true) }, changed: [], log: [], flags: {} }; }
  };
}());
