/**
 * The scan detail page (SCAN-DETAIL-01): live header, stage rail and one runner-log stream.
 *
 * One poller on GET /scans/<id>/live.json. The server decides the cadence (`poll_after_ms`, 0 = this was the last
 * answer); the client backs off on errors, stops on 401/403 or a redirect, pauses while the tab is hidden and asks at
 * once when it comes back. Nothing here reloads the page: the header, the rail and the outcome are redrawn from the
 * answer, the log lines are appended to the stream, and the cards the server renders (finding summary, requested,
 * timeline, scanner cards) are re-read from this same page when the stored rows change
 * (`data-live-section`).
 *
 * Runner text is untrusted: it is only ever written with createTextNode / textContent, never as markup. The one place
 * markup is parsed is the page itself, fetched from our own server for the sections above (every runner text in it is
 * escaped by Jinja there).
 */
(function () {
    'use strict';

    const root = document.querySelector('[data-scan-detail]');
    if (!root || !(window.SecOps && window.SecOps.t)) return;

    const T = (key, params) => window.SecOps.t('scan.live.' + key, params);
    const q = (selector) => root.querySelector(selector);
    const liveUrl = root.dataset.liveUrl || '';
    const pageUrl = root.dataset.pageUrl || '';
    const canLog = root.dataset.canLog === 'true';
    const lang = document.documentElement.lang || 'en';
    const MAX_LINES_PER_STAGE = 5000;
    const BACKOFF_MS = [5000, 10000, 30000];
    const MAX_CHAIN = 3;

    // ---------- elements ----------
    const chip = q('.scan-status-chip');
    const chipText = chip ? chip.lastElementChild : null;
    const refreshBtn = q('[data-scan-refresh]');
    const outcomeEl = q('[data-scan-outcome]');
    const liveEl = q('[data-scan-live]');
    const alertEl = q('[data-scan-alert]');
    const railEl = q('[data-scan-rail]');
    const railMeta = q('[data-scan-rail-meta]');
    const followBtn = q('[data-log-follow]');
    const filtersEl = q('[data-log-filters]');
    const filterSel = q('[data-log-filter-select]');
    const findEl = q('[data-log-search]');
    const matchEl = q('[data-log-match-count]');
    const copyBtn = q('[data-log-copy]');
    const downloadEl = q('[data-log-download]');
    const statusEl = q('[data-log-status]');
    const streamEl = q('[data-log-stream]');
    const pillEl = q('[data-log-pill]');
    const attemptBtns = Array.from(root.querySelectorAll('[data-log-attempt]'));

    // ---------- state ----------
    let initial;
    try { initial = JSON.parse(document.getElementById('scanLiveInitial').textContent); } catch (_) { return; }
    const S = {
        data: initial, version: initial.version, sections: initial.sections, actionsKey: actionsKeyOf(initial),
        got: performance.now(), skew: 0, fetches: 0,
        follow: true, filter: null, unseen: 0, attempt: null, cursor: null, generation: 0,
        groups: new Map(), groupOrder: [], emptyNote: null,
        timer: null, inflight: false, again: false, errors: 0, chain: 0, stopped: false, ended: false,
        pollMs: 0, logMessage: '', flash: '', flashTimer: null, errorMessage: '', jumped: false, settled: false,
        alertKey: null, sectionBusy: false, sectionQueue: new Set(),
    };
    const spriteUrl = (document.body && document.body.dataset.spriteUrl) || '/static/icons/lucide.svg';

    // ---------- small helpers ----------
    function make(tag, cls, text) {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        if (text !== undefined && text !== null) node.textContent = text;
        return node;
    }
    function svgIcon(name, size) {
        const ns = 'http://www.w3.org/2000/svg';
        const svg = document.createElementNS(ns, 'svg');
        svg.setAttribute('class', 'ic');
        svg.setAttribute('width', String(size));
        svg.setAttribute('height', String(size));
        svg.setAttribute('aria-hidden', 'true');
        svg.setAttribute('focusable', 'false');
        const use = document.createElementNS(ns, 'use');
        use.setAttribute('href', spriteUrl + '#' + name);
        svg.appendChild(use);
        return svg;
    }
    const timeFormat = (() => {
        const options = {hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23'};
        const zone = root.dataset.displayTz;
        try { return new Intl.DateTimeFormat(lang, zone ? Object.assign({timeZone: zone}, options) : options); }
        catch (_) { return new Intl.DateTimeFormat(lang, options); }
    })();
    function fmtTime(value) {
        const date = value instanceof Date ? value : new Date(value);
        return isNaN(date) ? '' : timeFormat.format(date);
    }
    function fmtDur(seconds) {
        const total = Math.max(0, Math.round(seconds || 0));
        const h = Math.floor(total / 3600), m = Math.floor((total % 3600) / 60), s = total % 60;
        if (h) return T('duration_h', {h: h, m: m});
        if (m) return T('duration_m', {m: m, s: String(s).padStart(2, '0')});
        return T('duration_s', {s: s});
    }
    function actionsKeyOf(data) {
        const status = data.job.status;
        return String(data.job.is_active) + '|' + String(['failed', 'dead_letter', 'timed_out'].includes(status));
    }
    function stageLabel(key) {
        const stage = (S.data.stages || []).find((s) => s.key === key);
        return stage ? stage.label : key;
    }
    function importsOf(stage) { return (stage.reports || []).filter((r) => r.import_id); }
    function localPath(url) { return typeof url === 'string' && url.startsWith('/') && !url.startsWith('//') ? url : null; }
    // The running stage's clock: the server's duration at the time of the answer plus what has passed since.
    function liveDuration(stage) {
        if (stage.duration_s === null || stage.duration_s === undefined) return null;
        return stage.state === 'running' ? stage.duration_s + (performance.now() - S.got) / 1000 : stage.duration_s;
    }
    function jobElapsed(job) {
        if (!job.started_at) return null;
        const start = Date.parse(job.started_at);
        const end = job.finished_at ? Date.parse(job.finished_at) : Date.now() + S.skew;
        return (end - start) / 1000;
    }
    function stoppedText(stage) {
        const job = S.data.job;
        const when = fmtTime(stage.finished_at || job.finished_at);
        if (job.status === 'timed_out') return T('timed_out_at', {time: when});
        if (job.cancel && job.cancel.by) return T('stopped_by', {time: when, who: job.cancel.by});
        return T('stopped_at', {time: when});
    }
    // The rail's line for a stopped stage: when and by whom, then why (the cancel reason, or what the deadline said).
    function stoppedLine(stage) {
        const job = S.data.job, text = stoppedText(stage);
        const why = job.status === 'cancelled' ? (job.cancel && job.cancel.reason) : stage.reason;
        return why ? T('stopped_reason', {text: text, reason: why}) : text;
    }

    // ---------- header, outcome, alert ----------
    function renderHeader() {
        const job = S.data.job;
        if (chip && chipText) {
            chip.className = 'chip scan-status-chip scan-tone-' + (job.status_tone || 'default');
            chipText.textContent = job.status_label;
        }
        renderAlert();
        renderOutcome();
    }
    function renderAlert() {
        const job = S.data.job;
        let text = job.reason || '';
        let tone = 'alert-danger', icon = 'circle-x', role = 'alert';
        if (job.status === 'cancelled') { tone = 'alert-secondary'; icon = 'ban'; role = 'status'; text = (job.cancel && job.cancel.reason) || ''; }
        else if (job.status === 'partial_success') { tone = 'alert-warning'; icon = 'triangle-alert'; }
        // The stored error of an attempt before the current one: a neutral band, the macro `status_band` (tone info).
        const earlier = text ? '' : (job.earlier_attempt || '');
        const key = job.status + '|' + text + '|' + earlier;
        if (!alertEl || key === S.alertKey) return;
        S.alertKey = key;
        alertEl.replaceChildren();
        if (!text && earlier) {
            const band = make('div', 'status-band status-band-info no-print');
            band.setAttribute('role', 'status');
            band.setAttribute('data-status-band', 'earlier-attempt');
            const bandIcon = make('span', 'status-band-icon');
            bandIcon.append(svgIcon('info', 15));
            band.append(bandIcon, make('div', 'status-band-body', null));
            band.lastChild.append(make('div', 'status-band-message', earlier));
            alertEl.append(band);
            return;
        }
        if (!text) return;
        const box = make('div', 'alert ' + tone + ' border-0 shadow-sm d-flex align-items-start gap-2');
        box.setAttribute('role', role);
        const body = make('div');
        body.append(make('strong', null, job.status_label + '.'), document.createTextNode(' ' + text));
        box.append(svgIcon(icon, 15), body);
        alertEl.append(box);
    }
    function renderOutcome() {
        if (!outcomeEl) return;
        const data = S.data, job = data.job;
        const scanners = data.stages.filter((s) => s.kind === 'scanner');
        const delivered = scanners.filter((s) => importsOf(s).length).map((s) => s.label);
        const failed = scanners.filter((s) => s.state === 'failed').map((s) => s.label);
        const running = data.stages.find((s) => s.state === 'running');
        const parts = [];
        if (delivered.length) {
            parts.push(T('outcome_delivered', {scanners: delivered.join(', ')}));
            parts.push(T('outcome_findings', {n: data.outcome.findings_new}));
        } else if (job.is_active) {
            parts.push(T('outcome_nothing'));
        }
        if (failed.length) parts.push(T('outcome_failed', {scanners: failed.join(', ')}));
        if (job.is_active && running) parts.push(T('outcome_running', {stage: running.label}));
        const stopped = data.stages.find((s) => s.state === 'stopped');
        if (stopped) parts.push(stoppedText(stopped));
        else if (job.status === 'cancelled' || job.status === 'timed_out') parts.push(stoppedText({}));   // stopped before any stage ran
        const elapsed = jobElapsed(job);
        if (elapsed !== null) parts.push(job.is_active ? T('outcome_elapsed', {time: fmtDur(elapsed)}) : T('outcome_took', {time: fmtDur(elapsed)}));
        outcomeEl.replaceChildren(make('strong', null, job.status_label), document.createTextNode(parts.length ? ' · ' + parts.join(' · ') : ''));
    }
    function announce(text) { if (liveEl && text) liveEl.textContent = text; }
    function transitions(prev, next) {
        const said = [];
        const before = new Map(prev.stages.map((s) => [s.key, s.state]));
        for (const stage of next.stages) {
            const was = before.get(stage.key), now = stage.state;
            if (was === now) continue;
            if (now === 'succeeded' && was === 'running') said.push(T('announce_done', {stage: stage.label, time: fmtDur(stage.duration_s)}));
            else if (now === 'failed') said.push(stage.reason ? T('announce_failed', {stage: stage.label, reason: stage.reason}) : T('announce_failed_plain', {stage: stage.label}));
            else if (now === 'stopped') said.push(T('announce_stopped', {stage: stage.label}));
            else if (now === 'running') said.push(T('announce_started', {stage: stage.label}));
        }
        if (prev.job.is_active && !next.job.is_active) {
            const by = next.job.status === 'cancelled' && next.job.cancel && next.job.cancel.by;
            said.push(by ? T('announce_cancelled', {who: by}) : T('announce_ended', {status: next.job.status_label}));
        }
        return said.join(' ');
    }

    // ---------- the rail ----------
    function stageSub(stage) {
        const sub = make('span', 'scan-sub');
        const state = stage.state;
        if (state === 'queued') sub.textContent = T('state_queued');
        else if (state === 'running') sub.textContent = stage.started_at ? T('started_at', {time: fmtTime(stage.started_at)}) : T('state_running');
        else if (state === 'stopped') sub.textContent = stoppedLine(stage);
        else if (state === 'skipped') sub.textContent = stage.reason || T('state_skipped');
        else if (state === 'failed') { sub.classList.add('scan-reason'); sub.textContent = stage.reason || T('state_failed'); }
        else if (importsOf(stage).length) {
            const reports = importsOf(stage);
            const added = reports.reduce((n, r) => n + (r.findings_new || 0), 0);
            const closed = reports.reduce((n, r) => n + (r.findings_closed || 0), 0);
            // SYFT-INV-01: a stored SBOM has no findings to count; the stage says what it is instead.
            const inventory = reports.every((r) => r.scan_status === 'inventory');
            sub.append(document.createTextNode(T('delivered') + ' · '
                + (inventory ? T('inventory_only') : T('new_closed', {new: added, closed: closed})) + ' → '));
            const seen = new Set();
            reports.forEach((r) => {
                if (seen.has(r.import_id)) return;
                seen.add(r.import_id);
                if (seen.size > 1) sub.append(document.createTextNode(', '));
                const href = localPath(r.import_url);
                const label = T('import_link', {id: r.import_id});
                if (href) { const a = make('a', null, label); a.href = href; sub.append(a); } else sub.append(document.createTextNode(label));
            });
        } else {
            sub.textContent = T('state_succeeded') + (stage.exit_code !== null && stage.exit_code !== undefined ? ' · ' + T('exit_code', {code: stage.exit_code}) : '');
        }
        return sub;
    }
    function renderRail() {
        if (!railEl) return;
        const focused = document.activeElement && railEl.contains(document.activeElement) ? document.activeElement.closest('[data-stage-key]') : null;
        const focusKey = focused ? focused.dataset.stageKey : null;
        const focusKind = focused && document.activeElement.hasAttribute('data-only') ? 'only' : 'jump';
        railEl.replaceChildren();
        const running = S.data.stages.find((s) => s.state === 'running');
        for (const stage of S.data.stages) {
            const row = make('div', 'scan-rail-row ' + stage.state);
            row.setAttribute('role', 'listitem');
            row.dataset.stageKey = stage.key;
            if (stage.state === 'running') row.setAttribute('aria-current', 'step');
            const ico = make('span', 'scan-ico');
            ico.setAttribute('aria-hidden', 'true');
            const iconName = {succeeded: 'check', failed: 'x', stopped: 'minus'}[stage.state];
            if (iconName) ico.append(svgIcon(iconName, 11));
            const hasLines = S.groups.has(stage.key);
            const label = T('rail_label', {stage: stage.label, state: stateWord(stage.state)});
            let name;
            if (canLog) {
                name = make('button', 'scan-name scan-jump', stage.label);
                name.type = 'button';
                name.setAttribute('aria-label', label);
                name.addEventListener('click', () => jumpTo(stage.key));
                row.classList.add('scan-jumpable');
                row.addEventListener('click', (event) => { if (event.target === row) jumpTo(stage.key); });
            } else {
                name = make('span', 'scan-name', stage.label);
                row.setAttribute('aria-label', label);
            }
            const dur = make('span', 'scan-dur');
            dur.dataset.durFor = stage.key;
            const seconds = liveDuration(stage);
            dur.textContent = seconds === null ? '' : fmtDur(seconds);
            row.append(ico, name, dur, stageSub(stage));
            // DAST-20-B: the ZAP stage's steps (Reachability, Spider and scan, Report), each "<step>: <state>".
            if (Array.isArray(stage.substages) && stage.substages.length) {
                const steps = make('ol', 'scan-substeps list-unstyled small text-muted mb-0 ms-4');
                steps.dataset.substepsFor = stage.key;
                for (const step of stage.substages) {
                    steps.append(make('li', 'scan-substep ' + step.state,
                        T('rail_label', {stage: step.label, state: stateWord(step.state)})));
                }
                row.append(steps);
            }
            if (canLog && hasLines) {
                const only = make('button', 'chip scan-chip-btn scan-only', T('only_stage'));
                only.type = 'button';
                only.dataset.only = '1';
                only.setAttribute('aria-pressed', String(S.filter === stage.key));
                only.setAttribute('aria-label', T('only_stage_for', {stage: stage.label}));
                only.addEventListener('click', () => setFilter(S.filter === stage.key ? null : stage.key));
                row.append(only);
            }
            railEl.append(row);
        }
        if (railMeta) railMeta.textContent = running && S.data.job.is_active ? T('outcome_running', {stage: running.label}) : '';
        if (focusKey) {
            const target = railEl.querySelector('[data-stage-key="' + focusKey.replace(/"/g, '') + '"]');
            const button = target && target.querySelector(focusKind === 'only' ? '[data-only]' : '.scan-jump');
            if (button) button.focus({preventScroll: true});
        }
        renderFilters();
    }
    function stateWord(state) { return T('state_' + state); }
    function tickDurations() {
        if (!railEl) return;
        for (const node of railEl.querySelectorAll('[data-dur-for]')) {
            const stage = S.data.stages.find((s) => s.key === node.dataset.durFor);
            if (stage && stage.state === 'running') {
                const seconds = liveDuration(stage);
                node.textContent = seconds === null ? '' : fmtDur(seconds);
            }
        }
        if (S.data.job.is_active) renderOutcome();
    }

    // ---------- the stream ----------
    function groupFor(key) {
        let group = S.groups.get(key);
        if (group) return group;
        const el = make('div', 'scan-group');
        el.dataset.stage = key;
        const head = make('div', 'scan-stage-head');
        const title = make('span', 'scan-t');
        const meta = make('span', 'scan-m');
        head.append(title, meta);
        el.append(head);
        group = {key: key, el: el, head: head, title: title, meta: meta, reasonEl: null, note: null, lines: [], lastRaw: null, truncated: false};
        S.groups.set(key, group);
        S.groupOrder.push(key);
        if (S.emptyNote) { S.emptyNote.remove(); S.emptyNote = null; }
        streamEl.append(el);
        paintHead(group);
        renderFilters();
        if (railEl) renderRail();
        return group;
    }
    function paintHead(group) {
        const stage = S.data.stages.find((s) => s.key === group.key);
        group.title.textContent = stage ? stage.label : group.key;
        const bits = [];
        if (stage) {
            group.head.className = 'scan-stage-head ' + stage.state;
            if (stage.started_at) bits.push(T('started_at', {time: fmtTime(stage.started_at)}));
            if (stage.finished_at && stage.duration_s !== null) bits.push(T('finished_in', {time: fmtDur(stage.duration_s)}));
            if (stage.exit_code !== null && stage.exit_code !== undefined) bits.push(T('exit_code', {code: stage.exit_code}));
            if (stage.state === 'stopped') bits.push(stoppedText(stage));
            const reason = stage.state === 'failed' ? stage.reason : null;
            if (reason && !group.reasonEl) { group.reasonEl = make('span', 'scan-r'); group.head.append(group.reasonEl); }
            if (group.reasonEl) group.reasonEl.textContent = reason || '';
        }
        group.meta.textContent = bits.join(' · ');
    }
    function paintHeads() {
        for (const group of S.groups.values()) paintHead(group);
        if (S.follow) scrollToEnd();
    }
    const LINE = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?Z (.*)$/;
    function lineLevel(text) {
        if (/^\W*(ERROR|FATAL|CRITICAL)\b/i.test(text)) return 'err';
        if (/^\W*WARN(ING)?\b/i.test(text)) return 'warn';
        return '';
    }
    function addText(key, text) {
        const group = groupFor(key);
        const raws = text.split('\n');
        if (raws.length && raws[raws.length - 1] === '') raws.pop();
        let added = 0;
        raws.forEach((raw, index) => {
            if (index === 0 && raw === group.lastRaw) return;       // the overlap second: the same line twice
            const match = LINE.exec(raw);
            const node = make('div', 'scan-line ' + lineLevel(match ? match[2] : raw));
            if (match) node.append(make('span', 'scan-ts', fmtTime(match[1] + 'Z')), document.createTextNode(match[2]));
            else node.append(document.createTextNode(raw));
            group.el.append(node);
            group.lines.push({el: node, raw: raw, lower: raw.toLowerCase()});
            group.lastRaw = raw;
            added += 1;
        });
        if (group.lines.length > MAX_LINES_PER_STAGE) {
            for (const gone of group.lines.splice(0, group.lines.length - MAX_LINES_PER_STAGE)) gone.el.remove();
            markTruncated(group);
        }
        if (!S.follow && S.data.job.is_active) S.unseen += added;      // a finished scan has nothing "new"
        return added;
    }
    function markTruncated(group) {
        if (group.note) return;
        group.note = make('div', 'scan-note', T('earlier_in_download'));
        group.head.after(group.note);
    }
    function applyLog(log) {
        if (!log) return;
        S.cursor = log.cursor || S.cursor;
        S.logMessage = log.message || '';
        let added = 0;
        for (const entry of log.entries || []) added += addText(entry.stage, entry.text);
        for (const key of Object.keys(log.truncated || {})) {
            if (log.truncated[key] && S.groups.has(key)) markTruncated(S.groups.get(key));
        }
        if (!S.groups.size && !S.emptyNote && streamEl) {
            S.emptyNote = make('div', 'scan-note', log.available ? T('no_lines') : (log.message || T('no_lines')));
            streamEl.append(S.emptyNote);
        } else if (S.emptyNote && !log.available && log.message) {
            S.emptyNote.textContent = log.message;
        }
        if (added) { applyFilter(); applyFind(); }
        if (S.follow) scrollToEnd();
        renderPill();
    }
    function clearStream() {
        S.groups.clear();
        S.groupOrder = [];
        S.unseen = 0;
        S.cursor = null;
        S.emptyNote = null;
        streamEl.replaceChildren();
        renderFilters();
        if (railEl) renderRail();
    }
    function scrollToEnd() { if (streamEl) streamEl.scrollTop = streamEl.scrollHeight; }
    function atEnd() { return streamEl.scrollHeight - streamEl.scrollTop - streamEl.clientHeight < 24; }

    function applyFilter() {
        for (const group of S.groups.values()) group.el.classList.toggle('scan-hidden', !!S.filter && group.key !== S.filter);
    }
    function applyFind() {
        const needle = findEl ? findEl.value.trim().toLowerCase() : '';
        let hits = 0;
        for (const group of S.groups.values()) {
            const visible = !S.filter || group.key === S.filter;
            for (const line of group.lines) {
                const hit = !!needle && visible && line.lower.includes(needle);
                line.el.classList.toggle('hit', hit);
                if (hit) hits += 1;
            }
        }
        if (matchEl) matchEl.textContent = needle ? (hits ? T('matches', {n: hits}) : T('no_match')) : '';
    }
    function renderFilters() {
        if (!filtersEl || !filterSel) return;
        filtersEl.replaceChildren();
        filterSel.replaceChildren();
        const add = (key, label) => {
            const button = make('button', 'chip scan-chip-btn', label);
            button.type = 'button';
            button.setAttribute('aria-pressed', String(S.filter === key));
            button.addEventListener('click', () => setFilter(key));
            filtersEl.append(button);
            const option = make('option', null, label);
            option.value = key || '';
            filterSel.append(option);
        };
        add(null, T('all_stages'));
        for (const key of S.groupOrder) add(key, stageLabel(key));
        filterSel.value = S.filter || '';
    }
    function setFilter(key) {
        S.filter = key;
        applyFilter();
        applyFind();
        renderFilters();
        if (railEl) renderRail();
        renderStatus();
        renderPill();
        if (S.follow) scrollToEnd();
    }
    function setFollow(on) {
        S.follow = on;
        if (on) {
            const running = S.data.stages.find((s) => s.state === 'running');
            if (S.filter && running && S.filter !== running.key) { S.filter = null; applyFilter(); applyFind(); renderFilters(); if (railEl) renderRail(); }
            scrollToEnd();
            S.unseen = 0;
        }
        if (followBtn) {
            followBtn.setAttribute('aria-pressed', String(on));       // the label stays "Follow": a toggle states its state once
        }
        renderPill();
        renderStatus();
    }
    function jumpTo(key) {
        const group = S.groups.get(key);
        if (!group || !streamEl) return;
        if (S.filter && S.filter !== key) setFilter(null);
        setFollow(false);
        streamEl.scrollTop = Math.max(0, group.el.offsetTop - streamEl.offsetTop);
        streamEl.focus({preventScroll: true});
    }
    function renderPill() {
        if (!pillEl) return;
        const running = S.data.stages.find((s) => s.state === 'running');
        const elsewhere = S.filter && running && running.key !== S.filter && S.data.job.is_active;
        if (S.follow || (!S.unseen && !elsewhere)) { pillEl.hidden = true; return; }
        pillEl.textContent = elsewhere ? T('stage_started_follow', {stage: running.label}) : T('new_lines', {n: S.unseen}) + ' ↓';
        pillEl.hidden = false;
    }
    function renderStatus() {
        if (!statusEl) return;
        if (S.flash) { statusEl.textContent = S.flash; return; }
        if (S.errorMessage) { statusEl.textContent = S.errorMessage; return; }
        const job = S.data.job;
        const bits = [];
        if (S.filter) bits.push(T('showing_only', {stage: stageLabel(S.filter)}));
        if (S.ended || !job.is_active) {
            if (S.logMessage) bits.push(S.logMessage);
            bits.push(T('updates_stopped'));
        } else {
            if (S.follow) { if (S.logMessage) bits.push(S.logMessage); } else bits.push(T('paused') + '.');
            if (S.pollMs) bits.push(T('updates_every', {s: Math.round(S.pollMs / 1000)}));
        }
        statusEl.textContent = bits.join(' ');
    }
    function flash(text) {
        S.flash = text;
        renderStatus();
        clearTimeout(S.flashTimer);
        S.flashTimer = setTimeout(() => { S.flash = ''; renderStatus(); }, 3500);
    }
    function maybeJumpToFailure() {
        if (S.jumped || !canLog) return;
        const failed = S.data.stages.find((s) => s.state === 'failed' && S.groups.has(s.key));
        if (!failed) return;
        S.jumped = true;
        jumpTo(failed.key);
    }
    function settleFinished() {
        // A finished scan opens at the end of its log (or at its failed stage, above) and says nothing is new.
        if (S.settled || !canLog || S.data.job.is_active || !S.groups.size) return;
        S.settled = true;
        if (!S.jumped) scrollToEnd();
        S.unseen = 0;
        renderPill();
    }

    // ---------- sections of the page the server renders ----------
    async function refreshSections(names) {
        names.forEach((name) => S.sectionQueue.add(name));
        if (S.sectionBusy || !pageUrl) return;
        S.sectionBusy = true;
        try {
            while (S.sectionQueue.size) {
                const wanted = Array.from(S.sectionQueue);
                S.sectionQueue.clear();
                const response = await fetch(pageUrl, {headers: {Accept: 'text/html'}, credentials: 'same-origin', cache: 'no-store'});
                if (!response.ok || response.redirected) break;
                const doc = new DOMParser().parseFromString(await response.text(), 'text/html');
                for (const name of wanted) {
                    const selector = '[data-live-section="' + name + '"]';
                    const current = root.querySelector(selector), next = doc.querySelector(selector);
                    if (!current || !next) continue;
                    const kept = rememberFocus(current);
                    current.replaceChildren(...Array.from(next.childNodes, (node) => document.importNode(node, true)));
                    restoreFocus(current, kept);
                    if (name === 'actions') bindConfirms(current);
                }
            }
        } catch (_) {
            // The cards stay as they were; the next change asks again.
        } finally {
            S.sectionBusy = false;
        }
    }
    // A swapped card must not drop the keyboard: remember where focus was inside it (the child-index path, the tag and
    // what a person may have typed) and put it back on the same control in the new copy, else on the card itself.
    function rememberFocus(section) {
        const active = document.activeElement;
        if (!active || active === section || !section.contains(active)) return null;
        const path = [];
        for (let node = active; node !== section; node = node.parentElement) {
            path.unshift(Array.prototype.indexOf.call(node.parentElement.children, node));
        }
        const typed = /^(input|textarea)$/i.test(active.tagName) && active.type !== 'hidden' ? active.value : null;
        return {path: path, tag: active.tagName, typed: typed};
    }
    function restoreFocus(section, kept) {
        if (!kept) return;
        let node = section;
        for (const index of kept.path) { node = node && node.children[index]; }
        if (!node || node.tagName !== kept.tag || typeof node.focus !== 'function') {
            section.setAttribute('tabindex', '-1');
            section.focus({preventScroll: true});
            return;
        }
        if (kept.typed !== null && 'value' in node && !node.value) node.value = kept.typed;
        node.focus({preventScroll: true});
    }
    function bindConfirms(scope) {
        // secops.js hangs this confirm on the buttons present at load; a form drawn later needs its own.
        scope.querySelectorAll('[data-scan-confirm]').forEach((button) => {
            const form = button.closest('form');
            if (!form) return;
            form.addEventListener('submit', (event) => { if (!window.confirm(button.dataset.scanConfirm)) event.preventDefault(); });
        });
    }

    // ---------- the poller ----------
    function clearTimer() { if (S.timer) { clearTimeout(S.timer); S.timer = null; } }
    function schedule(ms) { clearTimer(); S.timer = setTimeout(poll, ms); }
    function timeoutSignal(ms) {
        if (typeof AbortSignal !== 'undefined' && AbortSignal.timeout) return AbortSignal.timeout(ms);
        const controller = new AbortController();
        setTimeout(() => controller.abort(), ms);
        return controller.signal;
    }
    function stopFor(message) {
        S.stopped = true;
        clearTimer();
        S.errorMessage = message;
        renderStatus();
        announce(message);
        if (refreshBtn) refreshBtn.hidden = false;
    }
    async function poll() {
        clearTimer();
        if (S.stopped) return;
        if (S.inflight) { S.again = true; return; }
        if (document.hidden) return;
        S.inflight = true;
        const generation = S.generation;
        if (streamEl) streamEl.setAttribute('aria-busy', 'true');
        try {
            const url = new URL(liveUrl, window.location.origin);
            if (canLog && S.cursor) url.searchParams.set('cursor', S.cursor);
            if (canLog && S.attempt) url.searchParams.set('attempt', String(S.attempt));
            const response = await fetch(url, {headers: {Accept: 'application/json'}, credentials: 'same-origin', cache: 'no-store', signal: timeoutSignal(15000)});
            if (response.status === 401 || response.status === 403 || response.redirected) { stopFor(T('session_required')); return; }
            if (!response.ok) throw new Error('unavailable');
            if (!(response.headers.get('Content-Type') || '').includes('json')) { stopFor(T('session_required')); return; }
            const data = await response.json();
            if (generation !== S.generation) return;
            S.errors = 0;
            S.errorMessage = '';
            handle(data, response);
        } catch (_) {
            if (generation === S.generation) {
                S.errors += 1;
                S.errorMessage = T('update_failed');
                renderStatus();
                schedule(BACKOFF_MS[Math.min(S.errors - 1, BACKOFF_MS.length - 1)]);
            }
        } finally {
            S.inflight = false;
            if (streamEl) streamEl.removeAttribute('aria-busy');
            if (S.again && !S.stopped) { S.again = false; schedule(0); }
        }
    }
    function handle(data, response) {
        const stamp = Date.parse(response.headers.get('Date') || '');
        if (!isNaN(stamp)) S.skew = stamp - Date.now();
        const previous = S.data;
        S.data = data;
        S.got = performance.now();
        S.fetches += 1;
        S.pollMs = data.poll_after_ms || 0;
        const first = S.fetches === 1;
        if (data.version !== S.version || first) {
            if (!first) announce(transitions(previous, data));
            S.version = data.version;
            renderHeader();
            renderRail();
            paintHeads();
        }
        if (data.sections !== S.sections) { S.sections = data.sections; refreshSections(['summary', 'requested', 'timeline', 'tasks']); }
        const key = actionsKeyOf(data);
        if (key !== S.actionsKey) { S.actionsKey = key; refreshSections(['actions']); }
        if (canLog && data.log) applyLog(data.log);
        if (!data.job.is_active) { if (followBtn) followBtn.hidden = true; if (S.follow) { S.follow = false; scrollToEnd(); } }
        maybeJumpToFailure();
        settleFinished();
        renderStatus();
        const more = data.log && data.log.more && S.chain < MAX_CHAIN;
        if (more) { S.chain += 1; schedule(0); return; }
        S.chain = 0;
        if (data.poll_after_ms > 0) { S.ended = false; if (refreshBtn) refreshBtn.hidden = true; schedule(data.poll_after_ms); }
        else { S.ended = true; clearTimer(); if (refreshBtn) refreshBtn.hidden = false; renderStatus(); }
    }

    // ---------- wiring ----------
    if (followBtn) followBtn.addEventListener('click', () => setFollow(!S.follow));
    if (pillEl) pillEl.addEventListener('click', () => setFollow(true));
    if (streamEl) {
        streamEl.addEventListener('scroll', () => { if (S.follow && !atEnd() && S.data.job.is_active) setFollow(false); });
        streamEl.addEventListener('keydown', (event) => {
            if (event.key !== 'End' || event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return;
            event.preventDefault();
            if (S.data.job.is_active) setFollow(true);
            scrollToEnd();
        });
    }
    if (findEl) {
        findEl.addEventListener('input', applyFind);
        findEl.addEventListener('keydown', (event) => {
            if (event.key !== 'Escape') return;
            event.preventDefault();
            findEl.value = '';
            applyFind();
            if (streamEl) streamEl.focus({preventScroll: true});
        });
    }
    if (filterSel) filterSel.addEventListener('change', () => setFilter(filterSel.value || null));
    document.addEventListener('keydown', (event) => {
        if (event.key !== '/' || !findEl || event.defaultPrevented || event.isComposing || event.ctrlKey || event.metaKey || event.altKey) return;
        const target = event.target;
        if (target && (/^(input|select|textarea)$/i.test(target.tagName) || target.isContentEditable)) return;
        if (document.querySelector('.modal.show')) return;
        event.preventDefault();
        findEl.focus();
    });
    if (copyBtn) copyBtn.addEventListener('click', async () => {
        const lines = [];
        for (const key of S.groupOrder) {
            if (S.filter && key !== S.filter) continue;
            for (const line of S.groups.get(key).lines) lines.push(line.raw);
        }
        try {
            await navigator.clipboard.writeText(lines.join('\n'));
            flash(T('copied', {n: lines.length}));
        } catch (_) {
            flash(T('copy_failed'));
        }
    });
    attemptBtns.forEach((button) => button.addEventListener('click', () => {
        S.attempt = parseInt(button.dataset.logAttempt, 10);
        attemptBtns.forEach((other) => other.setAttribute('aria-pressed', String(other === button)));
        if (downloadEl) {
            const target = new URL(downloadEl.href, window.location.origin);
            target.searchParams.set('attempt', String(S.attempt));
            downloadEl.href = target.pathname + target.search;
        }
        S.generation += 1;
        clearStream();
        if (statusEl) statusEl.textContent = T('loading');
        S.stopped = false;
        if (S.inflight) S.again = true; else poll();
    }));
    if (refreshBtn) refreshBtn.addEventListener('click', () => {
        S.stopped = false;
        S.errorMessage = '';
        S.chain = 0;
        refreshBtn.hidden = true;
        poll();
    });
    document.addEventListener('visibilitychange', () => {
        if (document.hidden) { clearTimer(); return; }
        if (!S.stopped && !S.ended && liveUrl) poll();
    });

    // ---------- start ----------
    renderHeader();
    renderRail();
    if (canLog) {
        renderFilters();
        setFollow(true);
        if (!S.data.job.is_active) { S.follow = false; if (followBtn) followBtn.hidden = true; }
    }
    window.setInterval(() => { if (!document.hidden) tickDurations(); }, 1000);
    if (liveUrl) poll();
    else { S.ended = true; renderStatus(); }
})();
