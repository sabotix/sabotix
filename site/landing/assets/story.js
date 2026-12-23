/* Sabotix landing page: the engine of "If you were a vulnerability".
 *
 * The reader picks an identity and walks the stations of its life. At most stations a fork asks something
 * about "you"; the choice changes what happens. A simulated Findings screen beside the scene shows the
 * result. This file holds the state, the build of a walk, the rendering and the flow. It holds no
 * user-facing text: everything comes from window.STORY_DATA (assets/story-data.<lang>.js).
 *
 * Without this script the page keeps the static fallback that is inside #story-mount.
 * No storage, no cookies, no network requests, no inline handlers.
 */
(function () {
  'use strict';

  /* The page marks itself as scripted; the stylesheet shows or hides parts by this class. */
  var root = document.documentElement;
  root.classList.remove('no-js');
  root.classList.add('js');

  var D = window.STORY_DATA;
  var mount = document.getElementById('story-mount');
  if (!D || !mount) { return; }

  var UI = D.UI;
  var reduceQ = window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)') : null;
  function reduced() { return reduceQ ? reduceQ.matches : true; }

  /* ---------------------------------------------------------------- small helpers */
  function esc(s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }
  function fmt(s, o) { return String(s).replace(/\{(\w+)\}/g, function (m, k) { return o && k in o ? o[k] : m; }); }
  function plain(html) { var t = document.createElement('div'); t.innerHTML = html; return t.textContent.replace(/\s+/g, ' ').trim(); }
  function clone(o) { var c = {}; for (var k in o) { if (Object.prototype.hasOwnProperty.call(o, k)) { c[k] = o[k]; } } return c; }
  function toArray(l) { return Array.prototype.slice.call(l); }

  /* ---------------------------------------------------------------- state */
  var S = { track: null, choices: {}, idx: -1, built: null, auto: false, timer: null, raf: null,
    lastScene: '', lastRec: '', lastCtr: null, toastKey: '', liveKey: null, bring: false };

  function tr() { return D.tracks[S.track]; }
  function traits() { return S.track ? tr().traits(S.choices) : {}; }
  function clockOf(s) { return typeof s.clock === 'function' ? s.clock(traits()) : s.clock; }

  /* Walk the stations of the track with the choices made so far. Stops at the first fork that is not answered. */
  function build() {
    var t = tr(), C = S.choices, Tr = t.traits(C);
    var st = D.newState();
    var beats = [], ended = false;
    for (var i = 0; i < t.stations.length; i++) {
      var s = t.stations[i];
      if (ended) { beats.push({ s: s, skip: true }); continue; }
      var fork = null;
      if (s.fork) {
        var opts = s.fork.options(Tr, st);
        if (opts && opts.length) {
          fork = { key: s.fork.key, q: s.fork.q, opts: opts };
          var ok = (s.fork.key in C) && opts.some(function (o) { return o.v === C[s.fork.key]; });
          if (!ok) { beats.push({ s: s, fork: fork, pending: true, rec: clone(st.rec), log: st.log.slice() }); return { beats: beats, pending: true, st: st }; }
        }
      }
      st.changed = [];
      var r = s.run(st, Tr, C);
      beats.push({ s: s, fork: fork, r: r, rec: clone(st.rec), changed: st.changed.slice(), log: st.log.slice() });
      if (r.kind === 'end') { ended = true; }
    }
    return { beats: beats, pending: false, st: st };
  }
  function nextIdx() { var b = S.built.beats; for (var i = S.idx + 1; i < b.length; i++) { if (!b[i].skip) { return i; } } return S.built.pending ? -2 : b.length; }
  function prevIdx() { var b = S.built.beats; for (var i = Math.min(S.idx, b.length) - 1; i >= 0; i--) { if (!b[i].skip) { return i; } } return -1; }
  function lastReal() { var b = S.built.beats, e = 0; b.forEach(function (x, i) { if (!x.skip) { e = i; } }); return e; }
  function curBeat() { if (!S.track) { return null; } var b = S.built.beats; if (S.idx >= b.length) { return b[lastReal()]; } return S.idx >= 0 ? b[S.idx] : null; }
  function prevIdxOf(i) { var b = S.built.beats; for (var k = i - 1; k >= 0; k--) { if (!b[k].skip) { return k; } } return 0; }

  /* ---------------------------------------------------------------- shell (built once) */
  var fsReq = mount.requestFullscreen || mount.webkitRequestFullscreen;
  var fsOn = !!(fsReq && (document.fullscreenEnabled || document.webkitFullscreenEnabled));

  function shell() {
    var seg = D.order.map(function (k) {
      var n = D.tracks[k].nav;
      return '<button type="button" data-act="track" data-t="' + k + '" data-fk="track:' + k + '" aria-pressed="false">' + esc(n.name) + '<small>' + esc(n.sub) + '</small></button>';
    }).join('');
    var chips = UI.chips.map(function (c, i) { return '<span class="sx-chip' + (i === UI.chipOn ? ' is-on' : '') + '">' + esc(c) + '</span>'; }).join('');
    var ths = UI.th.map(function (h) { return '<th scope="col">' + esc(h) + '</th>'; }).join('');
    mount.className = 'sx';
    mount.setAttribute('role', 'region');
    mount.setAttribute('aria-label', UI.region);
    mount.innerHTML =
      '<div class="sx-top">' +
        '<div class="sx-seg" role="group" aria-label="' + esc(UI.identityGroup) + '">' + seg + '</div>' +
        '<label class="sx-switch" title="' + esc(UI.autoTitle) + '"><input type="checkbox" data-act="auto"><span>' + esc(UI.auto) + '</span></label>' +
        '<span class="sx-spacer"></span>' +
        '<button type="button" class="btn btn-small" data-act="restart" data-fk="restart" title="' + esc(UI.restartTitle) + '">' + esc(UI.restart) + '</button>' +
        (fsOn ? '<button type="button" class="btn btn-small" data-act="fs" data-fk="fs" title="' + esc(UI.fsTitle) + '">' + esc(UI.fs) + '</button>' : '') +
      '</div>' +
      '<div class="sx-stripbox"><div class="sx-strip-scroll"><div class="sx-strip" role="group" aria-label="' + esc(UI.stripLabel) + '">' +
        '<div class="sx-token" aria-hidden="true"><span class="sx-sd"></span><span class="sx-tt"></span></div></div></div></div>' +
      '<div class="sx-stage">' +
        '<section class="sx-scene" tabindex="-1" aria-label="' + esc(UI.sceneLabel) + '"></section>' +
        '<section class="sx-app" aria-label="' + esc(UI.appLabel) + '">' +
          '<div class="sx-appbar"><span class="sx-logo" aria-hidden="true"></span><b>' + esc(UI.appName) + '</b><span class="sx-crumb">' + esc(UI.crumb) + '</span>' +
            '<span class="sx-search">' + esc(UI.search) + '</span><span class="sx-sample">' + esc(UI.sample) + '</span></div>' +
          '<div class="sx-appbody">' +
            '<div class="sx-apphead"><h3>' + esc(UI.appHead) + '</h3><span class="sx-count"></span></div>' +
            '<div class="sx-chips" role="group" aria-label="' + esc(UI.presetsLabel) + '"><span class="sx-lab">' + esc(UI.presets) + '</span>' + chips + '</div>' +
            '<div class="sx-ctr" role="group" aria-label="' + esc(UI.countersLabel) + '"></div>' +
            '<div class="sx-tblwrap sx-kbscroll" tabindex="0" role="region" aria-label="' + esc(UI.table) + '"><table class="sx-tbl"><thead><tr>' + ths + '</tr></thead><tbody></tbody></table></div>' +
            '<div class="sx-detail"></div>' +
          '</div>' +
          '<div class="sx-toastbox" aria-hidden="true"></div>' +
        '</section>' +
      '</div>' +
      '<p class="sr-only sx-live" aria-live="polite" aria-atomic="true"></p>';
  }

  shell();
  function q(sel) { return mount.querySelector(sel); }
  var elScene = q('.sx-scene'), elStrip = q('.sx-strip'), elStripScroll = q('.sx-strip-scroll'), elToken = q('.sx-token'),
      elCtr = q('.sx-ctr'), elRows = q('.sx-tbl tbody'), elDetail = q('.sx-detail'), elCount = q('.sx-count'),
      elToasts = q('.sx-toastbox'), elLive = q('.sx-live'), elAuto = q('[data-act="auto"]');

  /* ---------------------------------------------------------------- render: top bar, strip */
  function renderTop() {
    toArray(mount.querySelectorAll('[data-act="track"]')).forEach(function (b) {
      b.setAttribute('aria-pressed', String(S.track === b.getAttribute('data-t')));
    });
    elAuto.checked = S.auto;
  }

  function renderStrip() {
    toArray(elStrip.querySelectorAll('.sx-node')).forEach(function (n) { n.parentNode.removeChild(n); });
    var t = S.track ? tr() : D.tracks[D.order[0]];
    var beats = S.track ? S.built.beats : [];
    var ending = S.track && S.idx >= beats.length;
    var endAt = -1; beats.forEach(function (b, i) { if (b.r && b.r.kind === 'end') { endAt = i; } });
    t.stations.forEach(function (s, i) {
      var b = beats[i];
      var n = document.createElement('button');
      n.type = 'button'; n.className = 'sx-node';
      n.setAttribute('aria-label', (i + 1) + '. ' + s.title);
      if (b && b.skip) { n.classList.add('skip'); }
      else if (b && (i < S.idx || ending)) { n.classList.add('done'); }
      if (S.track && i === S.idx) { n.classList.add('cur'); n.setAttribute('aria-current', 'step'); }
      if (i === endAt && (ending || S.idx > endAt)) { n.classList.add('endat'); }
      var reachable = b && !b.skip && (i < S.idx || ending || i === S.idx);
      if (reachable) { n.setAttribute('data-act', 'node'); n.setAttribute('data-i', i); n.setAttribute('data-fk', 'node:' + i); n.classList.add('nav'); }
      else { n.disabled = true; }
      n.innerHTML = '<span class="sx-ball"></span><span class="sx-lbl">' + esc(s.short) + '</span>';
      elStrip.appendChild(n);
    });
    q('.sx-tt').textContent = S.track ? t.token : UI.tokenYou;
    var sev = S.track ? traits().sev : null;
    q('.sx-sd').className = 'sx-sd' + (sev ? ' sev-' + String(sev).toLowerCase() : '');
    window.requestAnimationFrame(placeToken);
  }

  function placeToken() {
    var nodes = elStrip.querySelectorAll('.sx-node'); if (!nodes.length) { return; }
    var i = 0; if (S.track) { i = S.idx < 0 ? 0 : (S.idx >= S.built.beats.length ? lastReal() : S.idx); }
    i = Math.min(i, nodes.length - 1);
    var ball = nodes[i].querySelector('.sx-ball'), sr = elStrip.getBoundingClientRect(), br = ball.getBoundingClientRect();
    var left = (br.left - sr.left + br.width / 2) + 'px';
    if (elToken.style.left !== left) {
      elToken.style.left = left; elToken.classList.remove('hop'); void elToken.offsetWidth; elToken.classList.add('hop');
    }
    /* Scrolls the strip's own box, never the page. */
    var nr = nodes[i].getBoundingClientRect(), cr = elStripScroll.getBoundingClientRect();
    if (nr.left < cr.left + 24 || nr.right > cr.right - 24) {
      elStripScroll.scrollTo({ left: elStripScroll.scrollLeft + (nr.left - cr.left) - cr.width / 2 + nr.width / 2, behavior: reduced() ? 'auto' : 'smooth' });
    }
  }

  /* ---------------------------------------------------------------- render: the scene */
  function tags(s, r) {
    var h = (s.when || []).map(function (w) { return '<span class="sx-tg">' + esc(w) + '</span>'; }).join('');
    var g = (r && r.gate) || s.gate; if (g) { h += '<span class="sx-tg gate">' + esc(g) + '</span>'; }
    return h;
  }

  function renderScene() {
    cancelAuto();
    if (!S.track) { renderIntro(); return; }
    var beats = S.built.beats;
    if (S.idx >= beats.length) { renderEnding(); return; }
    var b = beats[S.idx], s = b.s, t = tr();
    var key = S.track + ':' + S.idx; var fresh = key !== S.lastScene; S.lastScene = key;
    var h = '<div class="sx-eyebrow"><span>' + esc(fmt(UI.sceneOf, { n: S.idx + 1, m: t.stations.length })) + '</span><span class="sx-clock">' + esc(clockOf(s)) + '</span></div>' +
      '<h3 class="sx-h">' + esc(s.title) + '</h3><div class="sx-tagrow">' + tags(s, b.r) + '</div>';
    if (b.fork) {
      h += '<p class="sx-q">' + b.fork.q + '</p><div class="sx-opts' + (b.pending ? '' : ' chosen') + '">';
      b.fork.opts.forEach(function (o, k) {
        h += '<button type="button" class="sx-opt" data-act="opt" data-k="' + b.fork.key + '" data-v="' + o.v + '" data-fk="opt:' + b.fork.key + ':' + o.v + '" data-delay="' + (fresh ? k * 0.08 : 0) + '" aria-pressed="' + (S.choices[b.fork.key] === o.v) + '">' +
          '<span class="sx-key" aria-hidden="true">' + (k + 1) + '</span>' + (o.real ? '<span class="sx-real">' + esc(UI.real) + '</span>' : '') +
          '<b>' + esc(o.label) + '</b><span class="sx-hint">' + esc(o.hint) + '</span></button>';
      });
      h += '</div>';
    }
    if (!b.pending) {
      h += '<div class="sx-reveal"><p class="sx-story">' + b.r.text + '</p>';
      if (b.r.details && b.r.details.length) { h += '<ul class="sx-details sx-kbscroll" tabindex="0">' + b.r.details.map(function (d) { return '<li>' + d + '</li>'; }).join('') + '</ul>'; }
      h += '<span class="sx-outcome ' + b.r.kind + '">' + esc(UI.outcome[b.r.kind]) + '</span></div>';
      if (b.r.stamp) { h += '<div class="sx-stamp ' + b.r.stamp.tone + '" aria-hidden="true">' + esc(b.r.stamp.t) + '</div>'; }
    }
    var nx = nextIdx();
    h += '<div class="sx-foot"><button type="button" class="btn btn-small" data-act="back" data-fk="back">' + esc(UI.back) + '</button>' +
      '<button type="button" class="btn btn-small btn-primary sx-go" data-act="next" data-fk="next"' + (b.pending ? ' disabled' : '') + '>' + esc(nx >= beats.length ? UI.seeEnd : UI.next) + '<span class="sx-bar"></span></button>' +
      '<span class="sx-navhint">' + esc(b.pending ? fmt(UI.pick, { n: b.fork.opts.length }) : UI.hintNav) + '</span></div>';
    elScene.innerHTML = h;
    toArray(elScene.querySelectorAll('[data-delay]')).forEach(function (o) { o.style.animationDelay = o.getAttribute('data-delay') + 's'; });
    startAuto(b);
  }

  function renderIntro() {
    var cards = D.order.map(function (k) {
      var c = D.tracks[k].card;
      return '<button type="button" class="sx-idcard" data-act="start" data-t="' + k + '" data-fk="id:' + k + '"><span class="sx-tk">' + esc(c.tk) + '</span><span class="sx-ch">' + esc(c.h) + '</span><span class="sx-cp">' + esc(c.p) + '</span><span class="sx-gotext">' + esc(UI.start) + '</span></button>';
    }).join('');
    elScene.innerHTML = '<div class="sx-eyebrow"><span>' + esc(UI.introEyebrow) + '</span></div>' +
      '<h3 class="sx-introq">' + esc(UI.introQ) + '</h3>' +
      '<p class="sx-story">' + esc(UI.introText) + '</p>' +
      '<div class="sx-ids">' + cards + '</div>' +
      '<p class="sx-note">' + esc(UI.note) + '</p>';
  }

  function renderEnding() {
    var st = S.built.st, e = D.endings[st.flags.end] || D.endings[D.defaultEnding], t = tr();
    var h = '<div class="sx-eyebrow"><span>' + esc(UI.endEyebrow) + '</span><span class="sx-clock">' + esc(t.token) + '</span></div>' +
      '<h3 class="sx-verdict">' + esc(e.v) + '</h3><p class="sx-story">' + esc(e.s) + '</p>' +
      '<div class="sx-glabel">' + esc(UI.journey) + '</div><ol class="sx-recap sx-kbscroll" tabindex="0" aria-label="' + esc(UI.journey) + '">';
    st.log.forEach(function (l) { h += '<li><span>' + esc(l.clock) + '</span>' + esc(l.msg) + '</li>'; });
    h += '</ol><div class="sx-glabel">' + esc(UI.nextHeading) + '</div><ul class="sx-nextlist">';
    e.next.forEach(function (x) { h += '<li>' + esc(x) + '</li>'; });
    h += '</ul><div class="sx-foot"><button type="button" class="btn btn-small" data-act="back" data-fk="back">' + esc(UI.back) + '</button>' +
      '<button type="button" class="btn btn-small btn-primary" data-act="again" data-fk="again">' + esc(UI.again) + '</button>';
    D.order.forEach(function (k) {
      if (k !== S.track) { h += '<button type="button" class="btn btn-small" data-act="start" data-t="' + k + '" data-fk="id:' + k + '">' + esc(D.tracks[k].nav.name) + '</button>'; }
    });
    var ask = document.getElementById('story-ask');  // in the page only while the repository is linked
    elScene.innerHTML = h + '</div>' + (ask ? '<p class="sx-ask">' + ask.innerHTML + '</p>' : '');
    var rc = elScene.querySelector('.sx-recap'); if (rc) { rc.scrollTop = 0; }
  }

  /* ---------------------------------------------------------------- render: the simulated Findings screen */
  function youRow() {
    var b = curBeat(); if (!b) { return null; }
    var rec = b.rec; if (!rec.status || rec.status.pre) { return null; }
    var t = tr(), Tr = traits(), th = rec.threat || {};
    var sla = rec.sla ? (rec.sla.breach ? UI.breachToday : fmt(UI.slaLeft, { n: rec.sla.days, short: rec.sla.short })) : UI.slaNone;
    return { id: 'you', you: true, sev: Tr.sev || null, title: t.title, sub: t.sub, kev: !!th.kev, epss: th.epss == null ? null : th.epss, sast: !!th.sast,
      score: rec.score ? rec.score.v : null, sla: sla, breach: !!(rec.sla && rec.sla.breach), status: rec.status, ai: rec.ai };
  }
  function isUrgent(r) { return r.score != null && D.level(r.score, r.kev).id === 'urgent'; }

  function renderMock() {
    var you = youRow(); var rows = D.samples.slice(); if (you) { rows.push(you); }
    rows.sort(function (a, b) { var x = a.score == null ? -1 : a.score, y = b.score == null ? -1 : b.score; return y - x; });
    var open = rows.filter(function (r) { return r.status.kind === 'active'; });
    var c = {
      urg: open.filter(isUrgent).length,
      act: open.filter(function (r) { return !isUrgent(r) && r.score != null && D.level(r.score, false).id === 'needs'; }).length,
      sla: open.filter(function (r) { return r.breach; }).length,
      kev: open.filter(function (r) { return r.kev; }).length,
      none: open.filter(function (r) { return r.score == null; }).length
    };
    var prev = S.lastCtr || c; S.lastCtr = c;
    elCtr.innerHTML = ['urg', 'act', 'sla', 'kev', 'none'].map(function (k) {
      return '<div class="sx-c-' + k + (prev[k] !== c[k] ? ' bump' : '') + (c[k] && k !== 'act' && k !== 'none' ? ' alert' : '') + '"><span>' + esc(UI.counters[k]) + '</span><b>' + c[k] + '</b></div>';
    }).join('');
    window.setTimeout(function () { toArray(elCtr.querySelectorAll('.bump')).forEach(function (x) { x.classList.remove('bump'); }); }, 80);
    elCount.innerHTML = fmt(open.length === 1 ? UI.countOne : UI.countMany, { n: open.length });

    var before = {};
    toArray(elRows.querySelectorAll('tr')).forEach(function (r0) { before[r0.getAttribute('data-id')] = r0.getBoundingClientRect().top; });
    elRows.innerHTML = rows.map(function (r) {
      var threat;
      if (r.sast) { threat = '<span class="sx-bdg">' + esc(UI.codeThreat) + '</span>'; }
      else {
        threat = (r.kev ? '<span class="sx-bdg kev">' + esc(UI.kevBadge) + '</span>' : '') +
          (r.epss != null ? '<span class="sx-bdg epss">' + esc(fmt(UI.epssBadge, { n: Math.round(r.epss * 100) })) + '</span>' : '<span class="sx-tsub">' + esc(UI.noScore) + '</span>');
      }
      var gone = r.status.kind !== 'active' && r.status.kind !== 'none';
      return '<tr data-id="' + r.id + '" class="' + (r.you ? 'you' : '') + (gone ? ' gone' : '') + '">' +
        '<td>' + (r.sev ? '<span class="sx-sev sev-' + r.sev.toLowerCase() + '">' + esc(UI.sev[r.sev]) + '</span>' : '<span class="sx-tsub">' + esc(UI.sevPending) + '</span>') + '</td>' +
        '<td><div class="sx-ttl">' + (r.you ? '<span class="sx-youtag">' + esc(UI.youTag) + '</span>' : '') + '<span>' + esc(r.title) + '</span>' + (r.you && r.ai ? '<span class="sx-bdg ai">' + esc(UI.aiBadge) + '</span>' : '') + '</div><div class="sx-tsub">' + esc(r.sub) + '</div></td>' +
        '<td>' + threat + '</td>' +
        '<td><div class="sx-sc">' + (r.score == null ? esc(UI.noScore) : r.score) + '<i data-w="' + (r.score == null ? 0 : r.score / 10) + '"></i></div></td>' +
        '<td><span class="sx-slat' + (r.breach ? ' br' : '') + '">' + esc(r.sla) + '</span></td>' +
        '<td><span class="sx-stc ' + r.status.kind + '">' + esc(r.status.label) + '</span></td></tr>';
    }).join('');
    toArray(elRows.querySelectorAll('[data-w]')).forEach(function (i) { i.style.setProperty('--w', i.getAttribute('data-w') + '%'); });
    var rd = reduced();
    toArray(elRows.querySelectorAll('tr')).forEach(function (row) {
      var id = row.getAttribute('data-id');
      if (!(id in before)) { if (!rd) { row.classList.add('enter'); } return; }
      var dy = before[id] - row.getBoundingClientRect().top;
      if (dy && !rd && row.animate) { row.animate([{ transform: 'translateY(' + dy + 'px)' }, { transform: 'none' }], { duration: 650, easing: 'cubic-bezier(.4,.1,.2,1)' }); }
    });
    renderDetail();
    var b = curBeat();
    if (b && !b.pending && b.r && b.r.toast) {
      var tk = S.track + ':' + S.idx + ':' + JSON.stringify(S.choices);
      if (tk !== S.toastKey) { S.toastKey = tk; elToasts.innerHTML = '<div class="sx-toast"><i>' + esc(b.r.toast[0]) + '</i><span>' + esc(b.r.toast[1]) + '</span></div>'; }
    } else if (!b) { elToasts.innerHTML = ''; }
  }

  function fieldVal(k, v) {
    if (v === undefined || v === null) { return null; }
    if (k === 'score') {
      var g = D.gauge;
      return '<div class="sx-gauge"><div class="sx-gnum">' + v.v + '<small>' + esc(UI.gaugeOf) + ' \u00B7 ' + esc(v.lv.label) + '</small></div><div class="sx-gbar"><i data-w="' + (v.v / g.max * 100) + '"></i>' +
        g.ticks.map(function (x) { return '<span class="sx-tick" data-l="' + (x / g.max * 100) + '"></span>'; }).join('') +
        (v.ceil ? '<span class="sx-ceil" data-l="' + (v.ceil / g.max * 100) + '" title="' + esc(UI.ceilTitle) + '"></span>' : '') + '</div></div>';
    }
    if (k === 'sla') { return esc(v.date) + ' <span class="sx-dim">\u00B7 ' + esc(fmt(UI.slaDays, { n: v.days })) + '</span>' + (v.breach ? ' <span class="sx-stc breach">' + esc(UI.breachTag) + '</span>' : ''); }
    return esc(String(v));
  }

  function renderDetail() {
    if (!S.track) {
      elDetail.innerHTML = '<div class="sx-dhead"><span class="sx-glabel">' + esc(UI.detailHead) + '</span><span class="sx-dtitle">' + esc(UI.detailEmpty) + '</span></div>';
      return;
    }
    var t = tr(), beats = S.built.beats, b = curBeat();
    var rec = b ? b.rec : { status: D.newState().rec.status };
    var key = S.track + ':' + S.idx + ':' + JSON.stringify(S.choices); var fresh = key !== S.lastRec; S.lastRec = key;
    var changed = fresh && b && !b.pending && b.changed ? b.changed : [];
    var sev = traits().sev;
    var h = '<div class="sx-dhead"><span class="sx-glabel">' + esc(UI.detailHeadYou) + '</span><span class="sx-dtitle">' + esc(t.title) + '</span>' +
      (sev ? '<span class="sx-sev sev-' + String(sev).toLowerCase() + '">' + esc(UI.sev[sev]) + '</span>' : '') +
      '<span class="sx-stc ' + rec.status.kind + '">' + esc(rec.status.label) + '</span></div><dl class="sx-dgrid">';
    t.fields.forEach(function (f) {
      var v = fieldVal(f[0], rec[f[0]]);
      h += '<div class="sx-f' + (changed.indexOf(f[0]) >= 0 ? ' flash' : '') + '"><dt>' + esc(f[1]) + '</dt><dd' + (v === null ? ' class="empty"' : '') + '>' + (v === null ? esc(UI.emptyField) : v) + '</dd></div>';
    });
    h += '</dl><div class="sx-log"><span class="sx-glabel">' + esc(UI.logHead) + '</span><ol class="sx-kbscroll" tabindex="0" aria-label="' + esc(UI.logLabel) + '">';
    var lg = b ? b.log : []; var prevLen = lg.length;
    if (fresh && S.idx > 0 && S.idx < beats.length) { var pb = beats[prevIdxOf(S.idx)]; prevLen = pb && pb.log ? pb.log.length : 0; }
    else if (fresh && S.idx === 0) { prevLen = 0; }
    if (!lg.length) { h += '<li><span>\u2014</span>' + esc(UI.logEmpty) + '</li>'; }
    lg.forEach(function (l, i) { h += '<li' + (i >= prevLen ? ' class="new"' : '') + '><span>' + esc(l.clock) + '</span>' + esc(l.msg) + '</li>'; });
    h += '</ol></div>';
    elDetail.innerHTML = h;
    toArray(elDetail.querySelectorAll('[data-w]')).forEach(function (i) { i.style.width = i.getAttribute('data-w') + '%'; });
    toArray(elDetail.querySelectorAll('[data-l]')).forEach(function (i) { i.style.left = i.getAttribute('data-l') + '%'; });
    if (changed.length) { window.setTimeout(function () { toArray(elDetail.querySelectorAll('.sx-f.flash')).forEach(function (x) { x.classList.remove('flash'); }); }, 80); }
    var ol = elDetail.querySelector('.sx-log ol'); if (ol) { ol.scrollTop = ol.scrollHeight; }
  }

  /* ---------------------------------------------------------------- announcements, focus, scrolling */
  function liveText() {
    if (!S.track) { return UI.introLive; }
    var beats = S.built.beats;
    if (S.idx >= beats.length) { var e = D.endings[S.built.st.flags.end] || D.endings[D.defaultEnding]; return fmt(UI.endLive, { v: e.v, s: e.s }); }
    var b = beats[S.idx];
    var t = fmt(UI.sceneLive, { n: S.idx + 1, m: tr().stations.length, title: b.s.title });
    if (b.pending) { return t + ' ' + plain(b.fork.q) + ' ' + UI.pendingLive; }
    return t + (b.fork ? ' ' + plain(b.fork.q) : '') + ' ' + plain(b.r.text) + ' ' + fmt(UI.outcomeLive, { label: UI.outcome[b.r.kind] });
  }
  function announce(first) {
    var key = S.track + ':' + S.idx + ':' + JSON.stringify(S.choices);
    if (key === S.liveKey) { return; }
    S.liveKey = key;
    if (!first) { elLive.textContent = liveText(); }
  }

  function focusKey() {
    var a = document.activeElement;
    if (a && a !== document.body && mount.contains(a)) { return a.getAttribute('data-fk') || '__scene'; }
    return null;
  }
  function restoreFocus(k) {
    if (!k) { return; }
    var el = k === '__scene' ? null : mount.querySelector('[data-fk="' + k + '"]');
    if (!el || el.disabled) { el = elScene; }
    try { el.focus({ preventScroll: true }); } catch (e) { /* not focusable: nothing to restore */ }
  }
  /* After a click inside the story: if the top of the scene is out of sight, bring it back. Never on a key or a timer. */
  function bringScene() {
    var r = elScene.getBoundingClientRect();
    if (r.top < 0 || r.top > window.innerHeight * 0.7) { elScene.scrollIntoView({ block: 'start', behavior: reduced() ? 'auto' : 'smooth' }); }
  }

  function render(first) {
    var fk = focusKey();
    renderTop(); renderStrip(); renderScene(); renderMock();
    announce(first);
    restoreFocus(fk);
    if (S.bring) { S.bring = false; bringScene(); }
  }

  /* ---------------------------------------------------------------- flow */
  function cancelAuto() {
    if (S.timer) { window.clearTimeout(S.timer); S.timer = null; }
    if (S.raf) { window.cancelAnimationFrame(S.raf); S.raf = null; }
  }
  var PICK_MS = 2600;
  function readMs(b) { var len = plain(b.r.text || '').length + (b.r.details || []).join(' ').length * 0.3; return Math.min(9000, 2800 + len * 26); }
  function startAuto(b) {
    if (!S.auto) { return; }
    if (b.pending) {
      /* A question: time to read it, then the true state of the CVE, or the first option when none is marked. */
      var o = b.fork.opts.filter(function (x) { return x.real; })[0] || b.fork.opts[0];
      S.timer = window.setTimeout(function () { choose(b.fork.key, o.v); }, PICK_MS); return;
    }
    if (reduced()) { S.timer = window.setTimeout(forward, readMs(b)); return; }
    var ms = readMs(b), t0 = window.performance.now(), bar = q('.sx-bar');
    var tick = function (now) { var p = Math.min(1, (now - t0) / ms); if (bar) { bar.style.width = (p * 100) + '%'; } if (p < 1) { S.raf = window.requestAnimationFrame(tick); } };
    S.raf = window.requestAnimationFrame(tick); S.timer = window.setTimeout(forward, ms);
  }
  function start(track) { S.track = track; S.choices = {}; S.built = build(); S.idx = 0; S.lastScene = ''; S.lastCtr = null; render(); }
  function choose(k, v) {
    var order = tr().stations.map(function (s) { return s.fork ? s.fork.key : null; }); var at = order.indexOf(k);
    if (S.choices[k] !== v) { S.choices[k] = v; order.forEach(function (x, i) { if (x && i > at) { delete S.choices[x]; } }); }
    S.built = build(); render();
  }
  function forward() {
    if (!S.track) { return; }
    var b = S.built.beats[S.idx]; if (b && b.pending) { return; }
    var nx = nextIdx(); if (nx === -2) { return; }
    S.idx = nx; render();
  }
  function back() {
    if (!S.track) { return; }
    var p = prevIdx();
    if (p < 0) { S.track = null; S.idx = -1; S.lastCtr = null; render(); return; }
    S.idx = p; render();
  }
  function goTo(i) { S.idx = i; render(); }
  function restart() { cancelAuto(); S.track = null; S.idx = -1; S.choices = {}; S.lastCtr = null; render(); }

  function fsActive() { return document.fullscreenElement || document.webkitFullscreenElement; }
  function toggleFs() {
    if (!fsOn) { return; }
    try {
      if (fsActive()) { (document.exitFullscreen || document.webkitExitFullscreen).call(document); }
      else { var p = fsReq.call(mount); if (p && p.catch) { p.catch(function () { /* refused: stay as we are */ }); } }
    } catch (e) { /* not available */ }
  }
  function syncFs() {
    var b = q('[data-act="fs"]'); if (b) { b.textContent = fsActive() ? UI.fsExit : UI.fs; }
  }

  /* ---------------------------------------------------------------- events (all delegated on the mount) */
  /* A click inside the story may bring the scene into view when it re-renders; the flag ends with the event. */
  mount.addEventListener('click', function () { S.bring = true; window.setTimeout(function () { S.bring = false; }, 0); }, true);
  mount.addEventListener('click', function (e) {
    var el = e.target.closest ? e.target.closest('[data-act]') : null;
    if (!el || !mount.contains(el) || el.disabled) { return; }
    var act = el.getAttribute('data-act');
    if (act === 'track' || act === 'start') { start(el.getAttribute('data-t')); }
    else if (act === 'opt') { choose(el.getAttribute('data-k'), el.getAttribute('data-v')); }
    else if (act === 'next') { forward(); }
    else if (act === 'back') { back(); }
    else if (act === 'again') { start(S.track); }
    else if (act === 'node') { goTo(parseInt(el.getAttribute('data-i'), 10)); }
    else if (act === 'restart') { restart(); }
    else if (act === 'fs') { toggleFs(); }
  });
  mount.addEventListener('change', function (e) {
    if (e.target !== elAuto) { return; }
    S.auto = elAuto.checked;
    cancelAuto();
    if (!S.auto) { var bar = q('.sx-bar'); if (bar) { bar.style.width = '0'; } return; }
    if (!S.track) { start(D.order[0]); return; }
    if (S.idx >= S.built.beats.length) { start(S.track); return; }
    startAuto(S.built.beats[S.idx]);
  });

  /* Shortcuts act only while focus is inside the story. Space and Enter are never taken (they work the buttons);
     arrows are left alone in a text field, a switch, and the boxes that scroll by keyboard. */
  mount.addEventListener('keydown', function (e) {
    if (e.defaultPrevented || e.ctrlKey || e.metaKey || e.altKey) { return; }
    var t = e.target;
    if (t && t.closest && t.closest('input, select, textarea, [contenteditable], .sx-kbscroll')) { return; }
    var k = e.key;
    if (k === 'ArrowRight') { e.preventDefault(); forward(); }
    else if (k === 'ArrowLeft') { e.preventDefault(); back(); }
    else if (k === 'r' || k === 'R') { e.preventDefault(); restart(); }
    else if (k === 'f' || k === 'F') { e.preventDefault(); toggleFs(); }
    else if (/^[1-6]$/.test(k)) {
      var n = parseInt(k, 10) - 1;
      if (!S.track) { if (D.order[n]) { e.preventDefault(); start(D.order[n]); } return; }
      var b = S.built.beats[S.idx];
      if (b && b.fork) { var o = b.fork.opts[n]; if (o) { e.preventDefault(); choose(b.fork.key, o.v); } }
    }
  });

  document.addEventListener('fullscreenchange', syncFs);
  document.addEventListener('webkitfullscreenchange', syncFs);
  window.addEventListener('resize', function () { window.requestAnimationFrame(placeToken); });
  if (reduceQ) {
    var onReduce = function () { renderTop(); };
    if (reduceQ.addEventListener) { reduceQ.addEventListener('change', onReduce); } else if (reduceQ.addListener) { reduceQ.addListener(onReduce); }
  }

  render(true);
}());
