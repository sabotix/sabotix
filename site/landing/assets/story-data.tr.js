/* Sabotix landing page: the data of "If you were a vulnerability", in Turkish.
 *
 * The Turkish twin of story-data.en.js: same shape, same keys, ids, option values, logic and numbers. Only
 * the text a reader sees differs; change both files together. story.js is the engine; it holds no
 * user-facing text.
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
    lang: 'tr',
    months: ['Ocak', 'Şubat', 'Mart', 'Nisan', 'Mayıs', 'Haziran', 'Temmuz', 'Ağustos', 'Eylül', 'Ekim', 'Kasım', 'Aralık'],
    monthsShort: ['Oca', 'Şub', 'Mar', 'Nis', 'May', 'Haz', 'Tem', 'Ağu', 'Eyl', 'Eki', 'Kas', 'Ara'],

    region: 'Etkileşimli hikâye: bir zafiyetin başına gelenler',
    identityGroup: 'Kimlik',
    auto: 'Kendi oynasın',
    autoTitle: 'Cevapları seçer, okuman için bekler ve sona kadar ilerler',
    restart: '\u21BA Baştan',
    restartTitle: 'Baştan başla (R)',
    fs: '\u26F6 Tam ekran',
    fsExit: '\u26F6 Tam ekrandan çık',
    fsTitle: 'Tam ekran (F)',
    stripLabel: 'Yolculuğun durakları',
    tokenYou: 'sen',
    sceneLabel: 'Sahne',
    appLabel: 'Sabotix Bulgular ekranı, simülasyon',

    sceneOf: 'Sahne {n} / {m}',
    back: '\u2190 Geri',
    next: 'Devam \u2192',
    seeEnd: 'Sona bak \u2192',
    pick: 'bir seçenek seç \u00B7 1\u2013{n}',
    hintNav: '\u2192 devam \u00B7 \u2190 geri',
    real: 'gerçek',
    outcome: { pass: 'Geçtin', change: 'Seni değiştirdi', end: 'Yolun burada bitiyor' },
    sev: { Critical: 'Kritik', High: 'Yüksek', Medium: 'Orta', Low: 'Düşük' },

    introEyebrow: 'Simülasyon',
    introQ: 'Sen kimsin?',
    introText: 'Kim olduğunu seç. Sonra başına gelenleri izle.',
    start: '\u25B6 başla',
    note: '\u201CGerçek\u201D işareti o CVE\u2019nin gerçek durumunu gösterir. Diğer seçenekler senaryo; satırlar ve puanlar örnek.',
    introLive: 'Başlamak için bir kimlik seç. Altı yol var: React, container imajı, Maven, npm, Python ve kendi kodun.',

    endEyebrow: 'Son',
    journey: 'Yolculuğun',
    nextHeading: 'Sırada ne var',
    again: 'Aynı kimlikle baştan',
    endLive: 'Son. {v} {s}',
    sceneLive: 'Sahne {n} / {m}: {title}.',
    pendingLive: 'Bir seçenek seç.',
    outcomeLive: '{label}.',

    appName: 'Sabotix',
    crumb: 'Bulgular',
    search: 'Proje, paket, geliştirici, #bulgu ara\u2026',
    sample: 'simülasyon \u00B7 örnek veri',
    appHead: 'Bulgular',
    countOne: 'Bu görünüme uyan: <b>{n}</b> bulgu',
    countMany: 'Bu görünüme uyan: <b>{n}</b> bulgu',
    presets: 'Hazır filtreler',
    presetsLabel: 'Hazır filtreler',
    chips: ['Açık olanlar', 'SLA ihlali', 'KEV / yüksek EPSS', 'Triyaj bekliyor', 'Bana atananlar'],
    chipOn: 0,
    counters: { urg: 'Acil', act: 'Aksiyon gerekli', sla: 'SLA ihlali', kev: 'KEV\u2019de', none: 'Puan yok' },
    countersLabel: 'Sayaçlar',
    table: 'Bulgular, örnek veri',
    th: ['Önem', 'Bulgu', 'Tehdit', 'Puan', 'SLA', 'Durum'],
    youTag: 'SEN',
    aiBadge: 'AI',
    kevBadge: 'KEV',
    epssBadge: 'EPSS %{n}',
    codeThreat: 'kod \u00B7 KEV/EPSS yok',
    noScore: '\u2014',
    sevPending: '\u2026',
    slaLeft: '{n} gün kaldı \u00B7 {short}',
    breachToday: 'İhlal \u00B7 bugün',
    slaNone: '\u2014',

    detailHead: 'Bulgu ayrıntıları',
    detailHeadYou: 'Bulgu ayrıntıları \u00B7 sen',
    detailEmpty: 'Bir kimlik seç; satırın bu listeye düşecek.',
    logHead: 'Olay günlüğü',
    logEmpty: 'henüz kayıt yok',
    emptyField: '\u2014',
    breachTag: 'İHLAL',
    slaDays: '{n} gün',
    gaugeOf: '/ 1000',
    ceilTitle: 'kod bulgusunun tavanı',
    notYet: 'Henüz burada değil',
    importing: 'İçe aktarılıyor',
    logLabel: 'Olay günlüğü, en yeni altta'
  };

  /* ---------------------------------------------------------------- facts of the story */
  var BASE = new Date(2026, 9, 18);
  var SLA_DAYS = { Critical: 7, High: 30, Medium: 90, Low: 180 };
  var SEV_PTS = { Critical: 100, High: 60, Medium: 30, Low: 10 };
  var CTX = { high: 100, mid: 40 };
  var ADV_MATCH = 'Eşleşiyor';
  var ADV_MISMATCH = 'Uyuşmazlık';

  function addDays(n) { var d = new Date(BASE); d.setDate(d.getDate() + n); return d; }
  function fmtDate(d) { return d.getDate() + ' ' + UI.months[d.getMonth()] + ' ' + d.getFullYear(); }
  function shortDate(d) { return d.getDate() + ' ' + UI.monthsShort[d.getMonth()]; }
  function level(score, kev) {
    if (kev) { return { id: 'urgent', label: 'Acil (KEV)', word: 'acil (KEV)' }; }
    if (score >= 700) { return { id: 'urgent', label: 'Acil', word: 'acil' }; }
    if (score >= 450) { return { id: 'needs', label: 'Aksiyon gerekli', word: 'aksiyon gerekli' }; }
    if (score >= 200) { return { id: 'medium', label: 'Orta', word: 'orta' }; }
    return { id: 'low', label: 'Düşük', word: 'düşük' };
  }
  function calcScore(sev, expl, ctx) { return Math.min(1000, Math.round((25 * SEV_PTS[sev] + 20 * expl + 55 * ctx) / 10)); }
  function set(st, k, v) { st.rec[k] = v; st.changed.push(k); }
  function log(st, clock, msg) { st.log.push({ clock: clock, msg: msg }); }
  function isActive(st) { return !!(st.rec.status && st.rec.status.kind === 'active'); }
  function status(kind, label, pre) { return { kind: kind, label: label, pre: !!pre }; }
  function slaOf(sev) { return { days: SLA_DAYS[sev], date: fmtDate(addDays(SLA_DAYS[sev])), short: shortDate(addDays(SLA_DAYS[sev])) }; }
  function sevOpts(list, real) {
    return list.map(function (s) {
      return { v: s, label: UI.sev[s], hint: 'SLA ' + SLA_DAYS[s] + ' gün \u00B7 önem puanı ' + SEV_PTS[s], real: real === s };
    });
  }
  function exploit(epss, kev) { return Math.min(100, Math.round(epss * 100) + (kev ? 50 : 0)); }

  /* ---------------------------------------------------------------- scenes shared by every track */
  function notifyRun(st, T) {
    if (st.flags.seen) {
      return { kind: 'pass', text: 'Yeni değilsin, kapanmadın da. Tarama bildirimi <b>adını anmıyor</b>.', details: ['e-posta: yeni ve kapanan bulgular'] };
    }
    if (T.sev === 'Critical' || T.sev === 'High') {
      log(st, 'T+15 sn', 'tarama e-postası \u00B7 ' + UI.sev[T.sev]);
      return { kind: 'pass', toast: ['E-posta', 'Tarama sonucu: 1 yeni ' + UI.sev[T.sev] + ' bulgu'],
        text: '15 saniyelik toplama penceresi doldu. Yeni Kritik ve Yüksek bulgular projenin e-postasına girer: <b>adın listede</b>. Kanallar etkinse Slack ya da Teams\u2019e de sayıyı veren bir mesaj gider.',
        details: ['eşik: Kritik/Yüksek (proje değiştirebilir)', 'bağlı bir issue varsa eşitlenir'] };
    }
    return { kind: 'pass', text: 'Önem derecen ' + UI.sev[T.sev] + ': varsayılan e-posta eşiğinin <b>altındasın</b>. Proje eşiği değiştirirse listeye girersin.',
      details: ['eşik: Kritik/Yüksek (proje değiştirebilir)'] };
  }

  function ticketRun(st) {
    if (!isActive(st)) {
      return { kind: 'pass', text: 'Bir issue\u2019n olsaydı, durumun değiştiği için 20 dakika içinde eşitlenirdi.',
        details: ['giderildi / yanlış pozitif / süresiz kabul \u2192 issue kapanır', 'süreli risk kabulünde issue açık kalır'] };
    }
    return { kind: 'pass', text: 'Biri bulgu sayfandan senin için GitLab, GitHub, Jira ya da Azure DevOps üzerinde <b>issue açabilir</b>. Kurallar etkinse eşleşen bulgulara issue kendiliğinden açılır. Giderilirsen, yanlış pozitif olursan ya da süresiz kabul edilirsen issue 20 dakika içinde kapanır.',
      details: ['kurallar: varsayılan olarak kapalı; bulgu, kuralın asgari yaşını geçmiş olmalı (varsayılan 1 gün) \u00B7 çalışma dakikaları :14/:34/:54', 'teslim: her dakika'] };
  }

  function slaRun(st, T) {
    if (!isActive(st)) { return { kind: 'pass', text: 'Açık değilsin, SLA saatin işlemiyor.', details: [] }; }
    var s = slaOf(T.sev); s.breach = true;
    set(st, 'sla', s); log(st, SLA_DAYS[T.sev] + '. gün', 'SLA ihlali \u00B7 09:00 özeti'); st.flags.end = 'open_breach';
    return { kind: 'end', toast: ['09:00', 'SLA ihlali özeti: 1 bulgu'], stamp: { t: 'SLA ihlali', tone: 'crit' },
      text: 'SLA tarihin geçti. 09:00 ihlal özetinde adın projenin e-postasında; kanallar etkinse onlarda da. <b>Hâlâ açıksın.</b>',
      details: ['proje başına günde tek özet', 'SLA sonuçları metrikler için 03:35\u2019te dondurulur'] };
  }

  function rescanFork(hintPartial) {
    return { key: 'rescan', q: 'Ertesi gün aynı akışa yeni bir rapor geliyor. Ya sen?', options: function (T, st) {
      if (!isActive(st)) { return []; }
      return [ { v: 'gone', label: 'Artık yokum', hint: 'eksiksiz rapor, en yeni çalıştırma' },
               { v: 'still', label: 'Hâlâ oradayım', hint: 'aynı uid ile eşleşir' },
               { v: 'partial', label: 'Tarama yarıda kesildi', hint: hintPartial } ];
    } };
  }

  function rescanRun(st, T, C) {
    if (!isActive(st)) { return { kind: 'pass', text: 'Üzerinde bir kapatma kararı var; tarama seni ne kapatır ne açar.', details: [] }; }
    if (C.rescan === 'gone') {
      set(st, 'status', status('closed', 'Giderildi')); log(st, '4. gün', 'mitigated = now \u00B7 observation = closed'); st.flags.end = 'fixed';
      return { kind: 'end', toast: ['Tarama', '1 bulgu giderildi olarak kapatıldı'], stamp: { t: 'Giderildi', tone: 'ok' },
        text: 'Rapor eksiksiz ve bu akışın en yeni çalıştırması. Seni bulamayınca \u201Ceski bulguları kapat\u201D <b>seni giderildi olarak kapattı</b>. Geri dönersen yeniden açılırsın.',
        details: ['koşul: reimport \u00B7 close_old_findings \u00B7 eksiksiz rapor \u00B7 çalıştırma sırası kanıtlı', 'active = false \u00B7 mitigated = now'] };
    }
    if (C.rescan === 'partial') {
      log(st, '4. gün', 'rapor eksik \u2192 kapatma yok');
      return { kind: 'pass', text: 'Rapor eksik: tarama bitmedi. Yarım kalan bir çalıştırma <b>hiçbir bulguyu kapatamaz</b>. Açık kalıyorsun.', details: ['may_close_old = false'] };
    }
    log(st, '4. gün', 'observation = seen_unchanged');
    return { kind: 'pass', text: 'Yine buradasın: aynı uid ile eşleşiyorsun ve <b>açık kalıyorsun</b>.', details: ['observation = seen_unchanged'] };
  }

  function humanFork(fixLabel) {
    return { key: 'human', q: 'Ekipten biri bulgu sayfanı açtı. Ne yaptı?', options: function (T, st) {
      if (!isActive(st)) { return []; }
      return [ { v: 'none', label: 'Kimse dokunmadı', hint: 'SLA saati işliyor' },
               { v: 'fp', label: 'Seni yanlış pozitif işaretledi', hint: 'karar AI incelemesine gider' },
               { v: 'ra', label: 'Risk kabulü istedi', hint: 'ikinci bir onaylayan gerekir' },
               { v: 'fix', label: typeof fixLabel === 'function' ? fixLabel(T) : fixLabel, hint: 'sonraki tarama doğrulayacak' } ];
    } };
  }

  function raRun(st, extra) {
    set(st, 'status', status('ra', 'Risk kabul edildi \u00B7 kişi')); log(st, '3. gün', 'risk kabulü talebi \u2192 onaylandı'); st.flags.end = 'ra_human';
    return { kind: 'end', toast: ['Onay', 'Risk kabulü onaylandı'], stamp: { t: 'Risk kabul edildi', tone: 'warn' },
      text: 'Bir risk kabulü talebi açıldı. AI ön kontrolü yalnızca tavsiye verdi; talebi açan kişi, admin bile olsa, onu onaylayamaz: bir maintainer onayladı. Onaydan sonra AI kararı bir kez daha inceledi. <b>Riskin kabul edildi.</b>' + (extra || ''),
      details: ['onaylayabilen: maintainer, owner, admin ya da sec_admin; proje sec_admin şartı koyabilir', 'bitiş tarihi isteğe bağlı; boşsa süresizdir', 'bitişten 14 gün önce yeniden değerlendirme vakası açılır', 'süre dolunca 03:05\u2019te yeniden açılırsın'] };
  }

  /* ---------------------------------------------------------------- dependency examples */
  var EX = {
    pypi: { id: 'pypi', cve: 'CVE-2018-18074', pkg: 'requests', ver: '2.19.0', fix: '2.20.0', eco: 'PyPI',
      what: 'yönlendirmede Authorization başlığı sızıyor', src: 'requirements.txt \u00B7 requests==2.19.0 (doğrudan)',
      scanners: [['trivy', 'Trivy', 'requirements.txt ve lock dosyaları'], ['dc', 'Dependency-Check', 'purl ve CPE eşleştirme']],
      trivyUid: 'requirements.txt|CVE-2018-18074|requests', dcUid: 'requirements.txt|CVE-2018-18074', real: { fix: 'yes' }, fixNote: '' },
    maven: { id: 'maven', cve: 'CVE-2022-22965', pkg: 'spring-beans', ver: '5.3.17', fix: '5.3.18', eco: 'Maven',
      what: 'Spring4Shell \u00B7 veri bağlama üzerinden uzaktan kod çalıştırma', src: 'pom.xml \u2192 spring-boot-starter-web 2.6.5 \u2192 spring-beans 5.3.17 (dolaylı)',
      scanners: [['dc', 'Dependency-Check', 'jar dosyaları ve CPE'], ['trivy', 'Trivy', 'pom.xml ve imajdaki jar dosyaları']],
      trivyUid: 'app.jar|CVE-2022-22965|org.springframework:spring-beans', dcUid: 'BOOT-INF/lib/spring-beans-5.3.17.jar|CVE-2022-22965', real: { sev: 'Critical', threat: 'kev', fix: 'yes' },
      fixNote: 'Spring Boot 2.6.6, Spring Framework 5.3.18 ile geliyor: starter\u2019ı yükseltmek yeterli.' },
    npm: { id: 'npm', cve: 'CVE-2021-23337', pkg: 'lodash', ver: '4.17.20', fix: '4.17.21', eco: 'npm',
      what: 'template fonksiyonunda komut enjeksiyonu', src: 'package-lock.json \u00B7 lodash 4.17.20 (doğrudan)',
      scanners: [['trivy', 'Trivy', 'package-lock.json'], ['dc', 'Dependency-Check', 'node_modules ve purl']],
      trivyUid: 'package-lock.json|CVE-2021-23337|lodash', dcUid: 'package-lock.json|CVE-2021-23337', real: { sev: 'High', fix: 'yes' }, fixNote: '' },
    /* KEV since 2025-12-05; GHSA-fv66-9v8q-g76r: fixed in 19.0.1, 19.1.2 and 19.2.1 */
    react: { id: 'react', cve: 'CVE-2025-55182', pkg: 'react-server-dom-webpack', ver: '19.1.0', fix: '19.1.2', eco: 'npm',
      what: 'React2Shell \u00B7 React Server Components içinde uzaktan kod çalıştırma', src: 'package-lock.json \u00B7 react-server-dom-webpack 19.1.0',
      scanners: [['grype', 'Grype', 'projenin npm paketleri'], ['trivy', 'Trivy', 'package-lock.json']],
      grypeUid: 'GHSA-fv66-9v8q-g76r|npm|react-server-dom-webpack@19.1.0|package-lock.json', trivyUid: 'package-lock.json|CVE-2025-55182|react-server-dom-webpack', real: { sev: 'Critical', threat: 'kev', fix: 'yes', epss: 0.99 }, fixNote: '' },
    /* KEV since 2021-12-10; GHSA-jfh8-c2jp-5v3q: 2.13.0 and later fixed in 2.15.0 */
    image: { id: 'image', cve: 'CVE-2021-44228', pkg: 'log4j-core', ver: '2.14.1', fix: '2.15.0', eco: 'container imajı',
      what: 'Log4Shell \u00B7 tek bir log satırıyla uzaktan kod çalıştırma', src: 'shop/api:1.4 \u2192 /app/lib/log4j-core-2.14.1.jar',
      scanners: [['grype', 'Grype', 'imajın içindeki her paket'], ['trivy', 'Trivy', 'imajdaki jar dosyaları']],
      grypeUid: 'GHSA-jfh8-c2jp-5v3q|java-archive|org.apache.logging.log4j/log4j-core@2.14.1|/app/lib/log4j-core-2.14.1.jar',
      trivyUid: 'app/lib/log4j-core-2.14.1.jar|CVE-2021-44228|org.apache.logging.log4j:log4j-core', real: { sev: 'Critical', threat: 'kev', fix: 'yes', epss: 0.99 },
      fixNote: 'Bu CVE 2.15.0 ile kapanıyor; sonradan gelen Log4j CVE\u2019leri için 2.17.1 gerekiyor.' }
  };
  var SCANNER = { dc: ['Dependency-Check', 'Dependency Check Scan'], trivy: ['Trivy', 'Trivy Scan'], grype: ['Grype', 'Anchore Grype'] };

  function makeSCA(E, nav, card) {
    return {
      id: E.id, nav: nav, card: card, token: E.cve, title: E.cve, sub: E.pkg + ' ' + E.ver + ' \u00B7 ' + E.eco,
      fields: [['comp', 'Bileşen'], ['score', 'Risk puanı'], ['sla', 'SLA'], ['intel', 'Tehdit'], ['advisory', 'Duyuru'], ['ai', 'AI incelemesi'], ['case', 'İnceleme vakası'], ['src', 'Kaynak']],
      traits: function (C) {
        return { scanner: C.scanner, sev: C.sev, kev: C.threat === 'kev',
          epss: C.threat === 'epss' ? 0.35 : (C.threat === 'kev' && E.real.threat === 'kev' ? (E.real.epss || 0.94) : 0.02), ctx: C.ctx, fix: C.fix !== 'no' };
      },
      stations: [
        { id: 'born', short: 'Doğum', title: 'Bir tarama raporundan doğuyorsun', clock: 'T+0 sn', when: ['API v3 \u00B7 eşzamanlı'],
          fork: { key: 'scanner', q: 'Seni hangi tarayıcı buldu?', options: function () { return E.scanners.map(function (s) { return { v: s[0], label: s[1], hint: s[2] }; }); } },
          run: function (st, T) {
            set(st, 'comp', E.pkg + ' ' + E.ver); set(st, 'src', E.src); set(st, 'status', status('none', UI.importing));
            var dc = T.scanner === 'dc', name = SCANNER[T.scanner];
            log(st, 'T+0 sn', 'rapor içe aktarıldı \u00B7 ' + name[1]);
            return { kind: 'pass', toast: ['İçe aktarma', name[0] + ' raporu işlendi'],
              text: 'CI pipeline ' + name[0] + ' raporunu <code>/api/v3/import-scan/</code> adresine gönderdi. Ayrıştırıcı seni ' + (dc ? 'bir purl değerinden' : 'bir satırdan') + ' çıkardı: <b>' + E.pkg + ' ' + E.ver + '</b>, yanında ' + E.cve + '. Yani ' + E.what + '.',
              details: ['kaynak: ' + E.src, 'mitigation = ' + (dc ? 'açıklamadaki \u201Cfixed in\u201D ifadesinden (varsa)' : 'FixedVersion (varsa)'), T.scanner === 'grype' ? 'uid = ' + E.grypeUid : 'uid = ' + (dc ? E.dcUid : E.trivyUid) + (dc ? '' : '  (sürüm uid içinde yer almaz)')] };
          } },
        { id: 'sev', short: 'Önem', title: 'Önem derecen belli oluyor', clock: 'T+0 sn', when: ['içe aktarmada'],
          fork: { key: 'sev', q: 'Tarayıcı sana hangi önem derecesini verdi?', options: function () { return sevOpts(['Critical', 'High', 'Medium', 'Low'], E.real.sev); } },
          run: function (st, T) {
            set(st, 'sla', slaOf(T.sev)); log(st, 'T+0 sn', 'önem derecesi = ' + UI.sev[T.sev] + ' \u00B7 SLA ' + SLA_DAYS[T.sev] + ' gün');
            return { kind: 'change', text: 'Önem derecen <b>' + UI.sev[T.sev] + '</b>. SLA saatin başladı: <b>' + SLA_DAYS[T.sev] + ' gün</b>, son gün ' + fmtDate(addDays(SLA_DAYS[T.sev])) + '.',
              details: ['SLA: Kritik 7 \u00B7 Yüksek 30 \u00B7 Orta 90 \u00B7 Düşük 180 gün', 'öncelik sırası: proje > portföy > kurulum politikası'] };
          } },
        { id: 'dedup', short: 'Eşleşme', title: 'Seni tanıyan var mı?', clock: 'T+0 sn', when: ['içe aktarmada'],
          fork: { key: 'seen', q: 'Sabotix seni daha önce gördü mü?', options: function () { return [
            { v: 'new', label: 'İlk kez buradayım', hint: 'bu ortamda ikizin yok' },
            { v: 'seen', label: 'Son taramada da vardım', hint: 'aynı uid ile eşleşir' },
            { v: 'back', label: 'Giderilmiştim, geri geldim', hint: 'kapalı bir bulgu yine görünüyor' } ]; } },
          run: function (st, T, C) {
            var m = 'eşleşme sırası: (tool, uid) \u2192 (tool, hash v2) \u2192 eski hash';
            if (C.seen === 'seen') {
              st.flags.seen = true; set(st, 'status', status('active', 'Etkin')); log(st, 'T+0 sn', 'observation = seen_unchanged');
              return { kind: 'pass', text: 'Aynı uid ile eşleşiyorsun. Açıklaman, düzeltme sürümün ve etiketlerin yenilendi. <b>Yeni bulgu sayılmıyorsun</b>; SLA süren ilk doğduğun günden işlemeye devam ediyor.', details: [m, 'observation = seen_unchanged'] };
            }
            if (C.seen === 'back') {
              st.flags.back = true; set(st, 'status', status('active', 'Etkin \u00B7 yeniden açıldı')); log(st, 'T+0 sn', 'observation = reactivated');
              return { kind: 'change', stamp: { t: 'Yeniden açıldı', tone: 'warn' }, text: 'Kapanmıştın ama yine göründün: <b>yeniden açıldın</b>. Üzerinde yanlış pozitif ya da risk kabulü olsaydı sana dokunulmazdı.', details: [m, 'active = true \u00B7 mitigated = null', 'observation = reactivated'] };
            }
            set(st, 'status', status('active', 'Etkin \u00B7 yeni')); log(st, 'T+0 sn', 'observation = new');
            return { kind: 'change', text: 'Bu ortamda ikizin yok: <b>yeni bir bulgu olarak doğdun</b>. Artık Bulgular ekranında bir satırsın.', details: [m, 'observation = new'] };
          } },
        { id: 'threat', short: 'Tehdit', title: 'Dünya senin hakkında ne biliyor?', clock: 'T+0 sn', when: ['içe aktarmada \u00B7 her gece yenilenir'],
          fork: { key: 'threat', q: 'Tehdit istihbaratı senin için ne diyor?', options: function () { return [
            { v: 'kev', label: 'KEV listesindeyim', hint: 'CISA: gerçek saldırılarda istismar ediliyor', real: E.real.threat === 'kev' },
            { v: 'epss', label: 'EPSS puanım yüksek', hint: '30 günde istismar olasılığı %35' },
            { v: 'none', label: 'Sessizim', hint: 'EPSS %2, KEV\u2019de yok' } ]; } },
          run: function (st, T) {
            var expl = exploit(T.epss, T.kev);
            set(st, 'intel', (T.kev ? 'KEV: evet' : 'KEV: hayır') + ' \u00B7 EPSS %' + Math.round(T.epss * 100)); set(st, 'threat', { kev: T.kev, epss: T.epss });
            log(st, 'T+0 sn', 'istismar faktörü = ' + expl + (T.kev ? ' \u00B7 KEV' : ''));
            if (T.kev) {
              return { kind: 'change', stamp: { t: 'KEV', tone: 'crit' }, text: 'KEV listesindesin. İstismar faktörün <b>' + expl + '</b>; KEV, puanı ne olursa olsun bulguyu <b>acil</b> yapar. Artık hiçbir otomatik kapatma kuralı sana dokunamaz.',
                details: ['istismar = EPSS\u00D7100 + 50 (KEV), en fazla 100', 'KEV, otomatik yanlış pozitifi ve otomatik risk kabulünü engeller'] };
            }
            if (T.epss > 0.3) {
              return { kind: 'change', text: 'EPSS puanın yüksek: önümüzdeki 30 günde istismar edilme olasılığın %35. İstismar faktörün <b>' + expl + '</b>.',
                details: ['istismar = EPSS\u00D7100, en fazla 100', 'EPSS ve KEV, puan hesaplanırken anlık okunur'] };
            }
            return { kind: 'pass', text: 'Seni istismar eden yok gibi: EPSS %2 ve KEV\u2019de değilsin. İstismar faktörün <b>' + expl + '</b>.', details: ['istismar = EPSS\u00D7100, en fazla 100'] };
          } },
        { id: 'score', short: 'Puan', title: 'Risk puanın hesaplanıyor', clock: 'T+0 sn', when: ['içe aktarmada'],
          fork: { key: 'ctx', q: 'Hangi projede yaşıyorsun?', options: function () { return [
            { v: 'high', label: 'Üretim, internete açık, hassas veri', hint: 'bağlam faktörleri en üstte' },
            { v: 'mid', label: 'İç uygulama, orta kritiklik', hint: 'örnek bağlam' } ]; } },
          run: function (st, T) {
            var expl = exploit(T.epss, T.kev);
            var sc = calcScore(T.sev, expl, CTX[T.ctx]); var lv = level(sc, T.kev); st.flags.urgent = lv.id === 'urgent';
            set(st, 'score', { v: sc, lv: lv }); log(st, 'T+0 sn', 'priority = ' + sc + ' \u00B7 risk_level = ' + lv.id);
            return { kind: lv.id === 'urgent' ? 'change' : 'pass', stamp: lv.id === 'urgent' ? { t: 'Acil', tone: 'crit' } : null,
              text: 'Puanın <b>' + sc + ' / 1000</b>: <b>' + lv.word + '</b>. Bulgular ekranındaki yerin buna göre değişti.' + (lv.id === 'urgent' ? ' Acil bulgular otomatik kurallara karşı korunur.' : ''),
              details: ['önem ' + SEV_PTS[T.sev] + '\u00D725 + istismar ' + expl + '\u00D720 + bağlam ' + CTX[T.ctx] + '\u00D755 \u2192 ' + sc,
                'eşikler: acil \u2265700 \u00B7 aksiyon gerekli \u2265450 \u00B7 orta \u2265200' + (T.kev ? ' \u00B7 KEV her zaman acildir' : ''),
                'bağlam: yedi faktör; aralarında kritiklik, veri sınıfı, uyumluluk, ortam ve internete açıklık var (örnek değer)',
                'varsayılan ağırlıklarla dokuz faktör; tarayıcı CVSS puanı verirse önem puanının yerine o geçer'] };
          } },
        { id: 'notify', short: 'Haber', title: 'Ekibin haberi var mı?', clock: 'T+15 sn', when: ['15 sn toplama penceresi'], run: notifyRun },
        { id: 'ai', short: 'AI', title: 'AI ön triyajı', clock: 'T+1 dk', when: ['arka plan kuyruğu \u00B7 dakikada bir'], gate: 'AI incelemesi açıksa',
          fork: { key: 'ai', q: 'AI yerel güvenlik duyurusu kanıtına baktı. Ne dedi?', options: function (T, st) {
            if (st.flags.seen || st.flags.back || T.sev === 'Low') { return []; }
            return [ { v: 'valid', label: 'Geçerli bir bulgu', hint: 'kanıt bulguyu destekliyor' },
                     { v: 'fp', label: 'Yanlış pozitif olabilir', hint: 'paket ya da sürüm uyuşmuyor' },
                     { v: 'unsure', label: 'Kanıt yetersiz', hint: 'karar veremedi' } ]; } },
          run: function (st, T, C) {
            if (st.flags.seen || st.flags.back || T.sev === 'Low') {
              return { kind: 'pass', text: 'AI ön triyajı yalnızca <b>yeni</b> ve <b>Orta ve üzeri</b> bulgularda çalışır. Sıra sende değil.', details: ['kaçırdıkları için dakikada bir telafi taraması (son 3 gün)'] };
            }
            if (C.ai === 'fp') {
              set(st, 'ai', 'Yanlış pozitif olabilir \u00B7 not'); log(st, 'T+1 dk', 'AI: flagged / false_positive');
              return { kind: 'pass', toast: ['AI', 'Bulguya bir inceleme notu eklendi'], text: 'Karar: <b>yanlış pozitif olabilir</b>. Yine de seni kapatmaz; bulgu sayfana bir not bırakır.',
                details: ['otomatik kapatma: ayrı bir anahtar (varsayılan olarak kapalı), güven \u22650,95, panelin kendisinin doğruladığı yetkili kanıt', 'ayrıca aynı türden en az 50 inceleme admin ya da sec_admin tarafından değerlendirilmiş olmalı; kesinlik alt sınırı 0,99', 'Kritik, KEV ve acil bulgular asla otomatik kapatılmaz'] };
            }
            if (C.ai === 'unsure') {
              set(st, 'ai', 'Kanıt yetersiz'); set(st, 'case', 'AI inceleme isteği \u00B7 14 gün'); log(st, 'T+1 dk', 'AI: needs_review \u2192 inceleme vakası');
              return { kind: 'change', toast: ['İnceleme', 'İnceleme kuyruğuna 1 vaka eklendi'], text: 'Karar: <b>kanıt yetersiz</b>. İnceleme kuyruğunda 14 gün süreli bir vaka açıldı; bir kişi bakacak.', details: ['inceleme vakası = ai_needs_review \u00B7 süre 14 gün'] };
            }
            set(st, 'ai', 'Geçerli bulgu \u00B7 not'); log(st, 'T+1 dk', 'AI: confirmed / valid_finding');
            return { kind: 'pass', toast: ['AI', 'Bulguya bir inceleme notu eklendi'], text: 'Karar: <b>geçerli bir bulgu</b>. Kanıtıyla birlikte bir bot notu bıraktı; durumun değişmedi.', details: ['verdict = confirmed \u00B7 assessment = valid_finding'] };
          } },
        { id: 'adv', short: 'Duyuru', title: 'Güvenlik duyurusuyla yüzleşme', clock: 'T+1 dk', when: ['içe aktarmadan sonra arka planda', 'her gece 05:15\u2019te yeniden'],
          fork: { key: 'adv', q: 'Güvenlik duyurusu paketin ve sürümün için ne diyor?', options: function () { return [
            { v: 'match', label: 'Paket ve sürüm eşleşiyor', hint: E.pkg + ' ' + E.ver + ' etkilenen aralıkta', real: true },
            { v: 'mismatch', label: 'Paket eşleşmiyor', hint: 'CVE başka bir pakete ait' },
            { v: 'none', label: 'Yerel duyuru yok', hint: 'arşivde kayıt bulunamadı' } ]; } },
          run: function (st, T, C) {
            if (C.adv === 'none') {
              set(st, 'advisory', 'Yerel duyuru yok'); log(st, 'T+1 dk', 'advisory verdict = no_local_advisory');
              return { kind: 'pass', text: 'Yerel güvenlik duyurusu arşivinde sana ait kayıt yok. <b>Kararsız kalıyorsun</b>; bu sonuç durumunu değiştirmez, bir kişi bakacak.',
                details: ['verdict = no_local_advisory', 'başka bir ekosistemde aday varsa ayrı bir kural uygulanabilir (varsayılan olarak kapalı)'] };
            }
            if (C.adv === 'mismatch') {
              var pre = (T.scanner === 'dc' ? 'Dependency-Check CVE\u2019yi yanlış dosyaya bağladı: ' : 'Tarayıcı CVE\u2019yi yanlış pakete bağladı: ') + 'güvenlik duyurusu başka bir paketin adını veriyor ve içerik kontrolü dosyada o paketin kodunu bulmadı. ';
              if (T.kev || st.flags.urgent) {
                set(st, 'advisory', ADV_MISMATCH + ' \u00B7 kapatma engellendi'); log(st, 'T+1 dk', 'içerik kontrolü: absent \u00B7 KEV/acil \u2192 dokunulmadı');
                return { kind: 'change', stamp: { t: 'Korumalı', tone: 'warn' }, text: pre + 'Ama <b>' + (T.kev ? 'KEV listesindesin' : 'acilsin') + '</b>: otomatik kapatma sana dokunamaz. Uyuşmazlık kanıt olarak kalır; kararı bir kişi verecek.',
                  details: ['verdict = mismatch \u00B7 content = absent', 'engel: KEV / acil'] };
              }
              set(st, 'advisory', ADV_MISMATCH + ' \u2192 kapatıldı'); set(st, 'status', status('closed', 'Yanlış pozitif \u00B7 sistem'));
              log(st, 'T+1 dk', 'false_p = true \u00B7 advisory-content@secops.local'); st.flags.end = 'fp_sys'; st.flags.derived = T.scanner === 'dc';
              if (st.flags.derived) { log(st, 'Gece 05:15', 'türetilmiş bulgu: CVE gerçek pakette açıldı'); }
              return { kind: 'end', toast: ['Sistem', 'Yanlış pozitif \u00B7 advisory-content'], stamp: { t: 'Yanlış pozitif', tone: 'ok' }, gate: 'içerik kontrolü ve otomatik kapatması iki ayrı ayar; ikisi de varsayılan olarak kapalı',
                text: pre + '<b>Sistem seni yanlış pozitif olarak kapattı.</b>' + (st.flags.derived ? ' Türetilmiş bulgular açıksa ve gerçek paket aynı taramada etkilenen bir sürümdeyse, CVE orada <b>türetilmiş bulgu</b> olarak yeniden doğar.' : ''),
                details: ['verdict = mismatch \u00B7 content = absent \u00B7 duyuru \u2264 7 gün', 'actor = advisory-content@secops.local',
                  st.flags.derived ? 'türetilmiş bulgu: kendi akışında; SLA türetildiği gün başlar' : 'bir kişinin dokunduğu bulguya asla uygulanmaz',
                  'içerik sonucu değişirse kendiliğinden yeniden açılırsın'] };
            }
            set(st, 'advisory', ADV_MATCH); log(st, 'T+1 dk', 'advisory verdict = match');
            return { kind: 'pass', text: 'Güvenlik duyurusu ' + E.pkg + ' paketinin ' + E.ver + ' sürümünü etkilenen aralıkta sayıyor: <b>eşleşiyor</b>. Bu sonuç durumunu değiştirmez; kanıt olur ve sonraki kararlara dayanak olur.', details: ['verdict = match', 'n_finding_advisory_verdict yazıldı'] };
          } },
        { id: 'fix', short: 'Düzeltme', title: 'Düzeltme var mı?', clock: 'T+1 dk', when: ['içe aktarmadan sonra arka planda', 'her gece 05:15\u2019te yeniden'], gate: 'otomatik risk kabulü bir ayarla açılır',
          fork: { key: 'fix', q: 'Senin için düzeltilmiş bir sürüm yayımlandı mı?', options: function () { return [
            { v: 'yes', label: 'Evet: ' + E.fix, hint: 'yükseltmek yeterli', real: E.real.fix === 'yes' },
            { v: 'no', label: 'Hayır', hint: 'güvenlik duyurusu yamalı sürüm vermiyor' } ]; } },
          run: function (st, T) {
            set(st, 'comp', E.pkg + ' ' + E.ver + ' \u2192 ' + (T.fix ? E.fix : 'düzeltme yok'));
            if (T.fix) {
              return { kind: 'pass', text: 'Senin için düzeltilmiş bir sürüm var: <b>' + E.fix + '</b>. Düzeltmesi olmayan bulgu kuralı sana uygulanmaz; seni kapatacak olan yükseltmedir.' + (E.fixNote ? ' ' + E.fixNote : ''), details: ['koşul: mitigation boş ya da kalıp metin'] };
            }
            if (T.kev || st.flags.urgent) {
              return { kind: 'pass', stamp: { t: 'Korumalı', tone: 'warn' }, text: 'Düzeltmen yok ama <b>' + (T.kev ? 'KEV listesindesin' : 'acilsin') + '</b>: otomatik risk kabulü seni alamaz. Bir kişi seninle ilgilenmek zorunda.', details: ['engel: KEV / acil / puan yok / puan eski'] };
            }
            set(st, 'status', status('ra', 'Risk kabul edildi \u00B7 düzeltme yok')); st.flags.autoRA = true; st.flags.end = 'ra_auto'; log(st, 'T+1 dk', 'risk kabulü \u00B7 origin = no_fix \u00B7 süresiz');
            return { kind: 'change', toast: ['Kural', 'Otomatik risk kabulü: düzeltme yok'], stamp: { t: 'Risk kabul edildi', tone: 'warn' },
              text: 'Son 7 günde güncellenen bir güvenlik duyurusu bu sürüme yama vermiyor, daha yeni bir sürüm de yok: <b>süresiz kabul edildin</b>. Düzeltme çıkarsa kabul reddedilir, yeniden açılırsın ve ekibe haber verilir.',
              details: ['outcome = confirmed_no_fix \u00B7 onaylayan: kural \u00B7 bitiş tarihi yok', 'her gün yeniden kontrol edilir', 'yerel aralıklara güvenen ayar kapalıyken sonuç \u201Cbilinmiyor\u201D kalır'] };
          } },
        { id: 'night', short: 'Gece', title: 'Gece istihbarat zinciri', clock: 'Gece 05:15', when: ['her gece 05:15 (telafi 06:15)'],
          fork: { key: 'night', q: 'Gece EPSS ve KEV verisi yenilendi. Sana ne oldu?', options: function (T) {
            var o = [ { v: 'same', label: 'Hiçbir şey değişmedi', hint: 'puanın aynı kaldı' } ];
            if (!T.kev) { o.push({ v: 'kev', label: 'KEV listesine eklendim', hint: 'CISA istismarı doğruladı' }); }
            if (T.epss < 0.3) { o.push({ v: 'epss', label: 'EPSS puanım sıçradı', hint: '%2 \u2192 %40' }); }
            return o; } },
          run: function (st, T, C) {
            if (C.night === 'kev' || C.night === 'epss') {
              var kev = T.kev || C.night === 'kev'; var e = C.night === 'epss' ? 0.40 : T.epss;
              var expl = exploit(e, kev); var sc = calcScore(T.sev, expl, CTX[T.ctx]); var lv = level(sc, kev);
              set(st, 'score', { v: sc, lv: lv }); set(st, 'intel', (kev ? 'KEV: evet' : 'KEV: hayır') + ' \u00B7 EPSS %' + Math.round(e * 100)); set(st, 'threat', { kev: kev, epss: e }); st.flags.urgent = lv.id === 'urgent';
              log(st, 'Gece 05:15', (C.night === 'kev' ? 'KEV listesine eklendi' : 'EPSS %40') + ' \u00B7 priority = ' + sc);
              var extra = '', stamp = lv.id === 'urgent' ? { t: 'Acil', tone: 'crit' } : null;
              if (st.flags.autoRA && lv.id === 'urgent') {
                st.flags.autoRA = false; st.flags.end = null; set(st, 'status', status('active', 'Etkin \u00B7 kabul geri alındı')); log(st, 'Gece 05:15', 'otomatik risk kabulü geri alındı \u2192 yeniden açıldı');
                extra = ' <b>Otomatik risk kabulün geri alındı ve yeniden açıldın.</b>'; stamp = { t: 'Yeniden açıldı', tone: 'crit' };
              }
              return { kind: 'change', toast: ['İstihbarat', C.night === 'kev' ? E.cve + ' KEV listesine eklendi' : E.cve + ' için EPSS %40'], stamp: stamp,
                text: (C.night === 'kev' ? 'CISA seni KEV listesine ekledi. ' : 'EPSS puanın %40 oldu. ') + 'Puanın yeniden hesaplandı: <b>' + sc + ', ' + lv.word + '</b>.' + extra,
                details: ['değişen CVE\u2019lerin bulguları 500\u2019lük gruplar halinde yeniden puanlanır', 'bir kişinin verdiği risk kabulü kalır; denetim günlüğüne eskalasyon notu düşer'] };
            }
            return { kind: 'pass', text: 'EPSS ve KEV yenilendi; senin için bir şey değişmedi. Duyuru kararları ve içerik kontrolü de gece <b>yeniden çalıştı</b>.',
              details: ['zincirin bazı adımları: istihbarat \u2192 duyuru kararları \u2192 içerik kontrolü \u2192 CPE \u2192 düzeltme yok \u2192 otomatik risk kabulü'] };
          } },
        { id: 'human', short: 'Kişi', title: 'Bir kişi karar verdi', clock: '3. gün', when: ['bulgu sayfası \u00B7 triyaj kuyruğu'],
          fork: humanFork(function (T) { return T.fix ? E.fix + ' sürümüne yükseltti' : 'Paketi değiştirdi'; }),
          run: function (st, T, C) {
            if (!isActive(st)) { return { kind: 'pass', text: 'Durumun zaten belli (' + st.rec.status.label.toLocaleLowerCase('tr') + '). Kimsenin bir şey yapması gerekmedi.', details: [] }; }
            if (C.human === 'fp') {
              var pre = 'Bir geliştirici seni yanlış pozitif işaretledi. Karar AI\u2019a gitti: geri çevirmek için güven \u22650,95, yetkili ya da doğrulanmış kanıt ve incelenmiş bir duyuru-paket eşleşmesi gerekir; admin ya da sec_admin kararını asla geri çevirmez. ';
              log(st, '3. gün', 'false_p = true \u00B7 kişi');
              if (st.rec.advisory === ADV_MATCH) {
                set(st, 'status', status('active', 'Etkin \u00B7 AI yeniden açtı')); set(st, 'ai', 'Kararı geri çevirdi'); log(st, '3. gün', 'AI: reject_false_positive \u2192 yeniden açıldı'); st.flags.end = 'reopened_ai';
                return { kind: 'end', toast: ['AI', 'Yanlış pozitif kararı geri çevrildi'], stamp: { t: 'AI yeniden açtı', tone: 'crit' },
                  text: pre + 'Güvenlik duyurusu paketin ve sürümünle <b>eşleşiyor</b>: AI kararı geri çevirdi, yeniden açıldın. Kararı veren kişiye, teknik sahibe ve ürün sahibine e-posta gitti.',
                  details: ['koşul: inceleme sürerken karar ve kanıt değişmedi'] };
              }
              if (st.rec.advisory && st.rec.advisory.indexOf(ADV_MISMATCH) === 0) {
                set(st, 'status', status('closed', 'Yanlış pozitif \u00B7 kişi')); set(st, 'ai', 'Kararı yerinde buldu'); st.flags.end = 'fp_human';
                return { kind: 'end', stamp: { t: 'Yanlış pozitif', tone: 'ok' }, text: pre + 'Duyuru uyuşmazlığı kararı <b>destekliyor</b>: yanlış pozitif olarak kalıyorsun.', details: ['AI: uphold_false_positive'] };
              }
              set(st, 'status', status('closed', 'Yanlış pozitif \u00B7 incelemede')); set(st, 'case', 'AI inceleme isteği \u00B7 14 gün'); st.flags.end = 'fp_review';
              return { kind: 'end', stamp: { t: 'İncelemede', tone: 'warn' }, text: pre + 'Kanıt yetmiyor: karar <b>beklemede</b> ve inceleme kuyruğunda bir vaka açıldı.', details: ['AI: needs_review \u2192 inceleme vakası'] };
            }
            if (C.human === 'ra') { return raRun(st, ''); }
            if (C.human === 'fix') {
              st.flags.fixed = true; log(st, '3. gün', T.fix ? 'sürüm yükseltildi: ' + E.pkg + ' \u2192 ' + E.fix : 'paket değiştirildi');
              return { kind: 'pass', text: 'Bir geliştirici ' + (T.fix ? E.pkg + ' paketini <b>' + E.fix + ' sürümüne yükseltti</b>' : '<b>paketi değiştirdi</b>') + '. Bunu sonraki tarama doğrulayacak; Sabotix seni kendiliğinden kapatmaz.' + (T.fix && E.fixNote ? ' ' + E.fixNote : ''),
                details: [] };
            }
            return { kind: 'pass', text: 'Kimse dokunmadı. <b>SLA saatin işliyor.</b>', details: [] };
          } },
        { id: 'ticket', short: 'Issue', title: 'Issue', clock: '3. gün', when: ['elle ya da kuralla', '20 dakikada bir eşitlenir'], gate: 'kurallar bir ayarla açılır', run: ticketRun },
        { id: 'rescan', short: 'Tarama', title: 'Sonraki tarama', clock: '4. gün', when: ['sonraki içe aktarma \u00B7 eski bulguları kapat'], fork: rescanFork('yarım kalan çalıştırma kimseyi kapatmaz'), run: rescanRun },
        { id: 'sla', short: 'SLA', title: 'SLA saati', clock: function (T) { return SLA_DAYS[T.sev] + '. gün \u00B7 09:00'; }, when: ['her gün 09:00 ihlal özeti'], run: slaRun }
      ]
    };
  }

  /* ---------------------------------------------------------------- code finding (SAST) */
  var SAST = {
    id: 'sast', nav: { name: 'SAST', sub: 'kendi kodun' },
    card: { tk: 'CWE-89', h: 'SAST \u00B7 kendi kodun', p: 'app/db.py:42 satırında SQL injection. KEV ve EPSS sana uygulanmaz.' },
    token: 'CWE-89', title: 'CWE-89: SQL Injection', sub: 'app/db.py:42 \u00B7 SAST',
    fields: [['file', 'Dosya'], ['score', 'Risk puanı'], ['sla', 'SLA'], ['tags', 'Etiketler'], ['ident', 'Kimlik'], ['ai', 'AI incelemesi'], ['case', 'İnceleme vakası']],
    traits: function (C) { return { scanner: C.scanner, sev: C.sev, ctx: C.ctx }; },
    stations: [
      { id: 'born', short: 'Doğum', title: 'Bir tarama raporundan doğuyorsun', clock: 'T+0 sn', when: ['API v3 \u00B7 eşzamanlı'],
        fork: { key: 'scanner', q: 'Seni hangi tarayıcı buldu?', options: function () { return [ { v: 'semgrep', label: 'Semgrep', hint: 'SARIF raporu' }, { v: 'fortify', label: 'Fortify', hint: '.fpr dosyası' } ]; } },
        run: function (st, T) {
          set(st, 'file', 'app/db.py:42'); set(st, 'status', status('none', UI.importing));
          log(st, 'T+0 sn', 'rapor içe aktarıldı \u00B7 ' + (T.scanner === 'fortify' ? 'Fortify Scan (FPR)' : 'Semgrep SARIF'));
          if (T.scanner === 'fortify') {
            return { kind: 'pass', toast: ['İçe aktarma', 'Fortify raporu işlendi'], text: 'CI pipeline Fortify <code>.fpr</code> dosyasını gönderdi. Ayrıştırıcı seni çıkardı ve kaynak arşivinden <b>42. satırın çevresindeki 9 satırı</b> kanıt olarak açıklamana ekledi.',
              details: ['title = CWE-89: SQL Injection (app/db.py:42)', 'CWE: \u201CCWE ID 089\u201D \u2192 CWE-89', 'kod parçası: \u00B14 satır, işaretli satırda \u201C>>\u201D var'] };
          }
          return { kind: 'pass', toast: ['İçe aktarma', 'Semgrep raporu işlendi'], text: 'CI pipeline Semgrep SARIF raporunu gönderdi. Ayrıştırıcı seni çıkardı ve kural eşleşmesinin <b>kod parçasını</b> açıklamana ekledi.',
            details: ['title = CWE-89: SQL Injection (app/db.py:42)', 'yol: /workspace/src/ öneki kaldırıldı', 'kod parçası = region.snippet.text'] };
        } },
      { id: 'sev', short: 'Önem', title: 'Önem derecen belli oluyor', clock: 'T+0 sn', when: ['içe aktarmada'],
        fork: { key: 'sev', q: 'Tarayıcı sana hangi önem derecesini verdi?', options: function (T) { return T.scanner === 'fortify' ? sevOpts(['Critical', 'High', 'Medium', 'Low']) : sevOpts(['High', 'Medium', 'Low']); } },
        run: function (st, T) {
          set(st, 'sla', slaOf(T.sev)); log(st, 'T+0 sn', 'önem derecesi = ' + UI.sev[T.sev] + ' \u00B7 SLA ' + SLA_DAYS[T.sev] + ' gün');
          var how = T.scanner === 'fortify'
            ? { Critical: 'Fortify öncelik sırası: etki \u22652,5 ve olasılık \u22652,5', High: 'Fortify: yalnız etki \u22652,5', Medium: 'Fortify: yalnız olasılık \u22652,5', Low: 'Fortify: ikisi de 2,5 altında' }[T.sev]
            : { High: 'SARIF düzeyi error \u2192 Yüksek', Medium: 'SARIF düzeyi warning \u2192 Orta', Low: 'SARIF düzeyi note \u2192 Düşük' }[T.sev];
          return { kind: 'change', text: 'Önem derecen <b>' + UI.sev[T.sev] + '</b>. SLA saatin başladı: <b>' + SLA_DAYS[T.sev] + ' gün</b>. Kod bulgularının SLA süresi bağımlılıklarınkiyle aynı.',
            details: [how, T.scanner === 'semgrep' ? 'SARIF düzeyleri yalnız Yüksek, Orta ve Düşük verir' : 'olasılık = accuracy \u00D7 confidence \u00D7 probability / 25'] };
        } },
      { id: 'ident', short: 'Kimlik', title: 'Kimliğin çıkarılıyor', clock: 'T+0 sn', when: ['içe aktarmada'],
        run: function (st, T) {
          if (T.scanner === 'fortify') {
            set(st, 'ident', 'uid = InstanceID'); log(st, 'T+0 sn', 'uid = Fortify InstanceID');
            return { kind: 'pass', text: 'Fortify <b>InstanceID</b> değeri senin uid değerin oldu. Kod kimliğin de çıkarıldı: kural, dosya yolu, satırın normalleştirilmiş metni ve içinde olduğun fonksiyon.',
              details: ['hash = uid (v2)', 'sast_identity = sha256(aile + kural + yol + satır metni + fonksiyon)'] };
          }
          set(st, 'ident', 'uid = Semgrep fingerprint'); log(st, 'T+0 sn', 'uid = Semgrep fingerprint');
          return { kind: 'pass', text: 'Semgrep <b>fingerprint</b> değeri senin uid değerin oldu. Kod kimliğin de çıkarıldı: kural, dosya yolu ve satırın normalleştirilmiş metni. Satır numarası bu kimliğe girmez.',
            details: ['uid = correlationGuid, yoksa matchBasedId, o da yoksa rule|file|line', 'hash = uid + title + CWE + file (v2)', 'sast_identity = sha256(aile + kural + yol + satır metni)'] };
        } },
      { id: 'dedup', short: 'Eşleşme', title: 'Seni tanıyan var mı?', clock: 'T+0 sn', when: ['içe aktarmada'],
        fork: { key: 'seen', q: 'Sabotix seni daha önce gördü mü?', options: function () { return [
          { v: 'new', label: 'İlk kez buradayım', hint: 'bu ortamda ikizin yok' },
          { v: 'seen', label: 'Son taramada da vardım', hint: 'aynı uid ile eşleşir' },
          { v: 'moved', label: 'Yanlış pozitiftim, satırım kaydı', hint: 'kod iki satır aşağı indi' } ]; } },
        run: function (st, T, C) {
          if (C.seen === 'moved') {
            set(st, 'file', 'app/db.py:44 (önceki :42)'); set(st, 'status', status('closed', 'Yanlış pozitif \u00B7 taşındı')); log(st, 'T+0 sn', 'observation = relocated \u00B7 sast_finding_relocated'); st.flags.end = 'fp_moved';
            return { kind: 'end', toast: ['Eşleşme', 'Yanlış pozitif kararı yeni satıra taşındı'], stamp: { t: 'Karar taşındı', tone: 'ok' },
              text: 'Kodun iki satır aşağı kaydı ama satırının metni aynı. Kod kimliğin, daha önce <b>yanlış pozitif</b> işaretlenen ikizinle eşleşti: karar <b>seninle birlikte yeni satıra taşındı</b>. Kimse aynı soruyu iki kez yanıtlamadı.',
              details: ['koşul: aynı akışta eşleşmeyen tek satır ve eşleşmeyen tek eski bulgu', 'yalnız yanlış pozitif taşınır; risk kabulünde taşıma sadece önerilir', 'SARIF, Semgrep JSON, Fortify, Bandit ve Gosec raporları kod kimliği üretir', 'bir kişi \u201Caynı bulgu değil\u201D derse taşıma geri alınır ve bir daha taşınmaz'] };
          }
          if (C.seen === 'seen') {
            st.flags.seen = true; set(st, 'status', status('active', 'Etkin')); log(st, 'T+0 sn', 'observation = seen_unchanged');
            return { kind: 'pass', text: 'Aynı uid ile eşleşiyorsun. Açıklaman, satırın ve etiketlerin güncellendi; <b>başlığın korundu</b>. Yeni bulgu sayılmıyorsun.',
              details: ['eşleşme sırası: (tool, uid) \u2192 (tool, hash v2) \u2192 eski hash \u2192 kayan satır için kod kimliği', 'observation = seen_unchanged'] };
          }
          set(st, 'status', status('active', 'Etkin \u00B7 yeni')); log(st, 'T+0 sn', 'observation = new');
          return { kind: 'change', text: 'Bu ortamda ikizin yok: <b>yeni bir bulgu olarak doğdun</b>. Artık Bulgular ekranında bir satırsın.',
            details: ['eşleşme sırası: (tool, uid) \u2192 (tool, hash v2) \u2192 eski hash \u2192 kayan satır için kod kimliği', 'observation = new'] };
        } },
      { id: 'map', short: 'Etiket', title: 'CWE ve OWASP', clock: 'T+0 sn', when: ['içe aktarmada'],
        run: function (st) {
          set(st, 'tags', 'CWE-89 \u00B7 OWASP A05:2025 Injection'); log(st, 'T+0 sn', 'tag = OWASP-A05:2025');
          return { kind: 'pass', text: 'CWE-89 sana <b>OWASP A05:2025 Injection</b> etiketini verdi. <code>/cwe/89</code> sayfası ve Güvenlik standartları sayfası artık seni de sayıyor.',
            details: ['2021 karşılığı A03 de etiketlenir; ekranlar 2025 gösterir', 'paket bulguları için OWASP türetilmez'] };
        } },
      { id: 'score', short: 'Puan', title: 'Risk puanın hesaplanıyor', clock: 'T+0 sn', when: ['içe aktarmada'],
        fork: { key: 'ctx', q: 'Hangi projede yaşıyorsun?', options: function () { return [
          { v: 'high', label: 'Üretim, internete açık, hassas veri', hint: 'bağlam faktörleri en üstte' },
          { v: 'mid', label: 'İç uygulama, orta kritiklik', hint: 'örnek bağlam' } ]; } },
        run: function (st, T) {
          var sc = calcScore(T.sev, 0, CTX[T.ctx]); var lv = level(sc, false); st.flags.urgent = lv.id === 'urgent';
          set(st, 'score', { v: sc, lv: lv, ceil: 800 }); set(st, 'threat', { kev: false, epss: null, sast: true }); log(st, 'T+0 sn', 'priority = ' + sc + ' \u00B7 risk_level = ' + lv.id);
          var note = T.sev === 'Medium' ? ' Orta dereceli bir kod bulgusu varsayılan eşiklerle <b>asla acil olamaz</b>: tavanı 625.' : '';
          return { kind: lv.id === 'urgent' ? 'change' : 'pass', stamp: lv.id === 'urgent' ? { t: 'Acil', tone: 'crit' } : null,
            text: 'Kendi kodunda EPSS de KEV de yok: <b>istismar faktörün 0</b>, puanın 800\u2019ü geçemez. Puanın <b>' + sc + ', ' + lv.word + '</b>.' + note,
            details: ['önem ' + SEV_PTS[T.sev] + '\u00D725 + istismar 0\u00D720 + bağlam ' + CTX[T.ctx] + '\u00D755 \u2192 ' + sc, 'eşikler: acil \u2265700 \u00B7 aksiyon gerekli \u2265450 \u00B7 orta \u2265200', 'Yüksek dereceli bir kod bulgusu yalnız en riskli bağlamda acil olur',
            'varsayılan ağırlıklar; tarayıcı CVSS puanı verirse önem puanının yerine o geçer'] };
        } },
      { id: 'sup', short: 'Bastırma', title: 'Tarayıcı bastırması', clock: 'T+0 sn', when: ['içe aktarmada'],
        fork: { key: 'sup', q: 'Bir geliştirici bu satıra <code># nosemgrep</code> yazmış mıydı?', options: function (T, st) {
          if (T.scanner !== 'semgrep' || st.flags.seen) { return []; }
          return [ { v: 'no', label: 'Hayır', hint: 'satırda bastırma yok' }, { v: 'yes', label: 'Evet, yazmıştı', hint: 'Semgrep sonucu yok sayılmış işaretler' } ]; } },
        run: function (st, T, C) {
          if (T.scanner !== 'semgrep') { return { kind: 'pass', text: 'Fortify raporundaki bastırmalar okunmaz. Bu adım <b>sana uygulanmıyor</b>.', details: ['bastırmalar SARIF, Semgrep JSON, Gosec #nosec, Checkov ve Snyk Code raporlarından okunur'] }; }
          if (st.flags.seen) { return { kind: 'pass', text: 'Bastırma yok; devam.', details: [] }; }
          if (C.sup === 'yes') {
            set(st, 'status', status('closed', 'Yanlış pozitif \u00B7 bastırma')); log(st, 'T+0 sn', 'false_p = true \u00B7 Scanner suppression'); st.flags.end = 'fp_scanner';
            return { kind: 'end', toast: ['Tarayıcı', 'Bastırılmış satır \u2192 yanlış pozitif'], stamp: { t: 'Bastırıldı', tone: 'ink' },
              text: 'Semgrep seni <b>yok sayılmış</b> işaretledi. Sabotix seni \u201CScanner suppression\u201D adına yanlış pozitif yaptı. Bastırma satırdan kalkarsa yeniden açılırsın.',
              details: ['bir kişinin kararına asla dokunulmaz', 'bastırma kaldırılınca aynı mekanizma seni yeniden açar'] };
          }
          return { kind: 'pass', text: 'Satırda bastırma yok. <b>Devam.</b>', details: [] };
        } },
      { id: 'notify', short: 'Haber', title: 'Ekibin haberi var mı?', clock: 'T+15 sn', when: ['15 sn toplama penceresi'], run: notifyRun },
      { id: 'src', short: 'AI kaynak', title: 'AI kodunu okuyabildi mi?', clock: 'T+1 dk', when: ['arka plan kuyruğu \u00B7 dakikada bir'], gate: 'AI incelemesi açıksa',
        fork: { key: 'repo', q: 'Kod deposu Sabotix ile bağlantılı mı?', options: function (T, st) {
          if (st.flags.seen || T.sev === 'Low') { return []; }
          return [ { v: 'yes', label: 'Bağlı', hint: 'GitLab, GitHub, Azure DevOps, Bitbucket' }, { v: 'no', label: 'Bağlı değil', hint: 'elde yalnız tarayıcının kod parçası var' } ]; } },
        run: function (st, T, C) {
          if (st.flags.seen || T.sev === 'Low') { return { kind: 'pass', text: 'AI ön triyajı yalnızca <b>yeni</b> ve <b>Orta ve üzeri</b> bulgularda çalışır. Sıra sende değil.', details: [] }; }
          if (C.repo === 'no') {
            set(st, 'case', 'Kaynak eksik \u00B7 14 gün'); log(st, 'T+1 dk', 'kaynak yok \u2192 tarayıcının kod parçası \u00B7 inceleme vakası');
            return { kind: 'change', toast: ['İnceleme', '\u201CKaynak eksik\u201D vakası açıldı'], text: 'Depo okunamadı. AI\u2019a tarayıcının kod parçası verildi ve <b>\u201Ckaynak eksik\u201D</b> inceleme vakası açıldı (14 gün).', details: ['evidence = scan_snippet', 'inceleme vakası = missing_source'] };
          }
          log(st, 'T+1 dk', 'get_file app/db.py @ taranan commit');
          return { kind: 'pass', text: 'Kuyruktaki iş seni aldı. <code>app/db.py</code> <b>taranan commit\u2019ten</b> okundu. Enjeksiyon bulgusunda pencere, satırdan önceki 300 ve sonraki 100 satırdır: burada dosyanın başından 142. satıra kadar. Parola ve anahtarlar maskelendi.',
            details: ['kaynak: taranan commit SHA (değişemez)', 'pencere CWE\u2019ye göre değişir; 30. satırdan sonra başlayan pencere dosyanın ilk 25 satırını da alır', 'kod penceresi \u2264 40.000 karakter \u00B7 prompt \u2264 60.000', 'dosya sınırı: 1 MiB (GitLab 2 MiB)'] };
        } },
      { id: 'ai', short: 'AI karar', title: 'AI ön triyajı', clock: 'T+1 dk', when: ['arka plan kuyruğu'], gate: 'AI incelemesi açıksa',
        fork: { key: 'ai', q: 'AI kodu ve kuralı okudu. Ne dedi?', options: function (T, st) {
          if (st.flags.seen || T.sev === 'Low') { return []; }
          return [ { v: 'valid', label: 'Geçerli bir bulgu', hint: 'girdi sorguya temizlenmeden ulaşıyor' },
                   { v: 'fp', label: 'Yanlış pozitif olabilir', hint: 'girdi daha önce doğrulanıyor' },
                   { v: 'unsure', label: 'Kanıt yetersiz', hint: 'karar veremedi' } ]; } },
        run: function (st, T, C) {
          if (st.flags.seen || T.sev === 'Low') { return { kind: 'pass', text: 'Bu adım da atlandı.', details: [] }; }
          if (C.ai === 'fp') {
            set(st, 'ai', 'Yanlış pozitif olabilir \u00B7 not'); log(st, 'T+1 dk', 'AI: flagged / false_positive (gölge karar)');
            return { kind: 'pass', toast: ['AI', 'Bulguya bir inceleme notu eklendi'], text: 'Karar: <b>yanlış pozitif olabilir</b>. Ama AI <b>bir kod bulgusunu asla kendi başına kapatmaz</b>: otomatik kapatma yalnız bağımlılıklarda, duyuru-paket uyuşmazlığında var. Not olarak kalır.', details: ['karar yalnız gölge kayıt olarak tutulur'] };
          }
          if (C.ai === 'unsure') {
            set(st, 'ai', 'Kanıt yetersiz'); set(st, 'case', 'AI inceleme isteği \u00B7 14 gün'); log(st, 'T+1 dk', 'AI: needs_review \u2192 inceleme vakası');
            return { kind: 'change', toast: ['İnceleme', 'İnceleme kuyruğuna 1 vaka eklendi'], text: 'Karar: <b>kanıt yetersiz</b>. İnceleme kuyruğunda 14 gün süreli bir vaka açıldı; bir kişi bakacak.', details: ['inceleme vakası = ai_needs_review'] };
          }
          set(st, 'ai', 'Geçerli bulgu \u00B7 not'); log(st, 'T+1 dk', 'AI: confirmed / valid_finding');
          return { kind: 'pass', toast: ['AI', 'Bulguya bir inceleme notu eklendi'], text: 'Karar: <b>geçerli bir bulgu</b>. Kullanıcı girdisinin sorguya temizlenmeden ulaştığını kanıtıyla not etti; durumun değişmedi.', details: ['verdict = confirmed \u00B7 assessment = valid_finding'] };
        } },
      { id: 'page', short: 'Sayfan', title: 'Bulgu sayfan', clock: '1. gün', when: ['görüntülenince'],
        run: function () {
          return { kind: 'pass', text: 'Sayfanda <b>SAST (kod)</b> rozeti, hedef dosya, satır ve taranan revizyon var. Depo sunucuna giden bağlantı, taranan commit\u2019te tam 42. satırı açar. Tehdit bloğu EPSS ve KEV\u2019in kendi koduna uygulanmadığını söyler ve <b>app/db.py:42 konumunda düzeltmeni</b> ister.',
            details: ['bağlantı: GitLab/GitHub #L42 \u00B7 Azure DevOps &amp;line= \u00B7 Bitbucket #lines-', 'OWASP kartı yalnız kod bulgularında görünür'] };
        } },
      { id: 'human', short: 'Kişi', title: 'Bir kişi karar verdi', clock: '3. gün', when: ['bulgu sayfası \u00B7 triyaj kuyruğu'],
        fork: humanFork('Sorguyu parametreli yaptı'),
        run: function (st, T, C) {
          if (!isActive(st)) { return { kind: 'pass', text: 'Durumun zaten belli. Kimsenin bir şey yapması gerekmedi.', details: [] }; }
          if (C.human === 'fp') {
            var pre = 'Bir geliştirici seni yanlış pozitif işaretledi. Karar AI\u2019a gitti: geri çevirmek için güven \u22650,95, yetkili ya da doğrulanmış kanıt ve <b>taranan commit\u2019ten okunmuş kaynak</b> gerekir; admin ya da sec_admin kararını asla geri çevirmez. ';
            log(st, '3. gün', 'false_p = true \u00B7 kişi');
            if (C.repo === 'yes' && C.ai === 'valid') {
              set(st, 'status', status('active', 'Etkin \u00B7 AI yeniden açtı')); set(st, 'ai', 'Kararı geri çevirdi'); log(st, '3. gün', 'AI: reject_false_positive \u2192 yeniden açıldı'); st.flags.end = 'reopened_ai';
              return { kind: 'end', toast: ['AI', 'Yanlış pozitif kararı geri çevrildi'], stamp: { t: 'AI yeniden açtı', tone: 'crit' },
                text: pre + 'AI taranan commit\u2019te 42. satırı okudu ve girdinin temizlenmediğini gördü: <b>kararı geri çevirdi</b>, yeniden açıldın.', details: ['sonuç e-postası: karar veren, teknik sahip, ürün sahibi'] };
            }
            if (C.ai === 'fp') {
              set(st, 'status', status('closed', 'Yanlış pozitif \u00B7 kişi')); set(st, 'ai', 'Kararı yerinde buldu'); st.flags.end = 'fp_human';
              return { kind: 'end', stamp: { t: 'Yanlış pozitif', tone: 'ok' }, text: pre + 'AI kararı <b>yerinde buldu</b>: yanlış pozitif olarak kalıyorsun.', details: ['AI: uphold_false_positive'] };
            }
            set(st, 'status', status('closed', 'Yanlış pozitif \u00B7 incelemede')); set(st, 'case', 'AI inceleme isteği \u00B7 14 gün'); st.flags.end = 'fp_review';
            return { kind: 'end', stamp: { t: 'İncelemede', tone: 'warn' }, text: pre + 'Bu koşullar sağlanmadı: karar <b>beklemede</b> ve inceleme kuyruğunda bir vaka açıldı.', details: ['AI: needs_review \u2192 inceleme vakası'] };
          }
          if (C.human === 'ra') { return raRun(st, ' Düzeltmesi olmayan bulgu kuralı yalnız bağımlılıklara uygulanır; senin kabulün her zaman bir kişiden gelir.'); }
          if (C.human === 'fix') {
            st.flags.fixed = true; log(st, '3. gün', 'sorgu parametreli yapıldı');
            return { kind: 'pass', text: 'Bir geliştirici sorguyu <b>parametreli</b> yaptı. Bunu sonraki tarama doğrulayacak.', details: [] };
          }
          return { kind: 'pass', text: 'Kimse dokunmadı. <b>SLA saatin işliyor.</b>', details: [] };
        } },
      { id: 'ticket', short: 'Issue', title: 'Issue', clock: '3. gün', when: ['elle ya da kuralla', '20 dakikada bir eşitlenir'], gate: 'kurallar bir ayarla açılır', run: ticketRun },
      { id: 'rescan', short: 'Tarama', title: 'Sonraki tarama', clock: '4. gün', when: ['sonraki içe aktarma \u00B7 eski bulguları kapat'], fork: rescanFork('SARIF: executionSuccessful = false'), run: rescanRun },
      { id: 'sla', short: 'SLA', title: 'SLA saati', clock: function (T) { return SLA_DAYS[T.sev] + '. gün \u00B7 09:00'; }, when: ['her gün 09:00 ihlal özeti'], run: slaRun }
    ]
  };

  /* ---------------------------------------------------------------- endings */
  var ENDINGS = {
    fixed: { v: 'Giderildin.', s: 'Yolculuğun en iyi sonu: eksiksiz bir tarama seni bulamadı ve kapattı.', next: ['Aynı bulgu geri gelirse yeniden açılır.', 'Bağlı bir issue varsa 20 dakika içinde kapanır.'] },
    fp_sys: { v: 'Seni sistem kapattı.', s: 'İçerik kontrolü, CVE\u2019nin bu dosyaya ait olmadığını kanıtladı.', next: ['İçerik sonucu değişirse kendiliğinden yeniden açılırsın.', 'Seni bir kişi yeniden açarsa onun dediği olur.', 'Toplu geri alma: Geriye dönük aksiyonlar sayfası.'] },
    fp_scanner: { v: 'Seni bir geliştirici bastırdı.', s: 'Tarayıcının kendi bastırması yanlış pozitif kararına dönüştü; kişi kararı sayılmaz.', next: ['Bastırma satırdan kalkarsa yeniden açılırsın.'] },
    fp_moved: { v: 'Kararın seninle taşındı.', s: 'Kod kaydı ama kimliğin aynı kaldı: önceki yanlış pozitif kararı yeni satırına geldi.', next: ['Bir kişi \u201Caynı bulgu değil\u201D derse taşıma geri alınır.'] },
    fp_human: { v: 'Yanlış pozitif olarak kalıyorsun.', s: 'Kararı bir kişi verdi; AI kanıta baktı ve kararı yerinde buldu.', next: ['Karar geri çekilirse yeniden açılırsın.'] },
    fp_review: { v: 'Kararın incelemede.', s: 'Kişinin kararı duruyor; AI onu destekleyecek kanıt bulamadı, bir inceleme vakası açıldı.', next: ['İnceleme vakası 14 gün içinde kapanmalı.'] },
    ra_human: { v: 'Riskin kabul edildi.', s: 'İki ayrı kişi karar verdi; AI hem önce hem sonra baktı.', next: ['Bitiş tarihi varsa 03:05\u2019te yeniden açılırsın.', 'Bitişten 14 gün önce yeniden değerlendirme vakası açılır.'] },
    reopened_ai: { v: 'Seni AI yeniden açtı.', s: 'Bir kişi seni kapatmak istedi; AI bunun güvenli olmadığını kanıtla gösterdi.', next: ['Kararı admin ya da sec_admin verirse AI geri çevirmez.', 'Gerekçeleri içeren bir e-posta kararı verene gitti.'] },
    ra_auto: { v: 'Düzeltme çıkana kadar kabuldesin.', s: 'Düzeltilmiş sürüm yok, riski bir kural kabul etti. Hiçbir kişi karar vermedi.', next: ['Duyurunun adını verdiği düzeltme yayımlanınca kabul biter, yeniden açılırsın ve ekibe haber verilir.', 'KEV listesine girersen ya da acil olursan kabul geri çekilir.'] },
    open_breach: { v: 'Hâlâ açıksın.', s: 'SLA süren doldu; adın her sabah 09:00 özetinde.', next: ['Düzeltme ya da karar gelene kadar her gün listedesin.'] }
  };

  /* ---------------------------------------------------------------- the other rows of the Findings screen (illustrative) */
  var SAMPLES = [
    { id: 'r1', sev: 'Critical', title: 'CVE-2023-44487', sub: 'netty-codec-http2 4.1.94 \u00B7 Maven', kev: true, epss: 0.82, score: 912, sla: '2 gün kaldı', status: status('active', 'Etkin') },
    { id: 'r2', sev: 'High', title: 'CWE-79: Cross-site Scripting', sub: 'web/views/profile.html:88 \u00B7 SAST', kev: false, epss: null, score: 538, sla: '21 gün kaldı', status: status('active', 'Triyajda') },
    { id: 'r3', sev: 'High', title: 'CVE-2022-25883', sub: 'semver 7.3.7 \u00B7 npm', kev: false, epss: 0.01, score: 470, sla: 'İhlal \u00B7 4 gün', breach: true, status: status('active', 'Etkin') },
    { id: 'r4', sev: 'Medium', title: 'AWS erişim anahtarı', sub: 'config/dev.env:3 \u00B7 Secret', kev: false, epss: null, score: 405, sla: '62 gün kaldı', status: status('active', 'Etkin') },
    { id: 'r5', sev: 'Low', title: 'CWE-532: Log dosyasında hassas veri', sub: 'app/log.py:17 \u00B7 SAST', kev: false, epss: null, score: 138, sla: '150 gün kaldı', status: status('active', 'Etkin') }
  ];

  window.STORY_DATA = {
    lang: 'tr',
    UI: UI,
    order: ['react', 'image', 'maven', 'npm', 'pypi', 'sast'],
    tracks: {
      pypi: makeSCA(EX.pypi, { name: 'PyPI', sub: 'requests' }, { tk: 'CVE-2018-18074', h: 'PyPI \u00B7 requests 2.19.0', p: 'Yönlendirmede Authorization başlığı sızıyor.' }),
      maven: makeSCA(EX.maven, { name: 'Maven', sub: 'Spring Boot' }, { tk: 'CVE-2022-22965', h: 'Maven \u00B7 Spring Boot', p: 'Spring4Shell: spring-boot-starter-web ile gelen spring-beans 5.3.17.' }),
      npm: makeSCA(EX.npm, { name: 'npm', sub: 'lodash' }, { tk: 'CVE-2021-23337', h: 'npm \u00B7 lodash 4.17.20', p: 'template fonksiyonunda komut enjeksiyonu.' }),
      react: makeSCA(EX.react, { name: 'React', sub: 'React2Shell' }, { tk: 'CVE-2025-55182', h: 'npm \u00B7 React 19.1.0', p: 'React2Shell: tek bir istek sunucunda kod çalıştırır.' }),
      image: makeSCA(EX.image, { name: 'İmaj', sub: 'Log4Shell' }, { tk: 'CVE-2021-44228', h: 'Container \u00B7 Log4j 2.14.1', p: 'Bir imajın içinde Log4Shell. Seni Grype buldu.' }),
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
