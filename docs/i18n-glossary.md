# i18n glossary — English → Turkish

**Status:** approved by the user on 2026-09-28 (I18N-02): Vulnerability → Zafiyet,
Dashboard → Genel bakış, Triage → Triyaj, the rest as drafted. Conventions for marking text live in `docs/i18n.md`.

Every Turkish string in `translations/tr/LC_MESSAGES/messages.po` uses these terms. A term that is
missing here is added here first, then used; the change is noted in the task's evidence.

## Style

- Sentences address the user as **"siz"** ("Kaydetmek istediğinizden emin misiniz?").
- Buttons are short imperatives: Kaydet, İptal, Uygula, Onayla, Reddet, Sil.
- Headings and labels use **sentence case**: only the first word is capitalised
  ("Risk kabulleri", not "Risk Kabulleri"). English Title Case is not carried over.
- Turkish upper case follows Turkish rules (i → İ, ı → I). Use `|upper_locale`, never `|upper`.
- Identifiers that are not translated (project and product names, scanner names, CVE/CWE/OWASP codes,
  package names, versions) carry `lang="en"` where they can be upper-cased.

## Kept in English

CVE, CWE, CVSS, EPSS, KEV, MITRE, SLA, SBOM, SAST, DAST, SCA, OWASP, MR, GitLab, Keycloak, Renovate, Trivy,
Semgrep, API, token, Slack, Teams, SIEM, SCM, AI, CI/CD, webhook, and file formats and query languages (JSON, XML,
CSV, JSONPath, XPath). Product, project, scanner, package and person names. Admin-written content (site name, header, footer).

Plural of a kept term takes a Turkish suffix with an apostrophe: "API token'ları", "CVE'ler".

## Core concepts

| English | Turkish | Note |
|---|---|---|
| Finding / Findings | Bulgu / Bulgular | |
| Vulnerability | Zafiyet | |
| Triage | Triyaj | "Önceliklendirme" would clash with Priority |
| Triage queue | Triyaj kuyruğu | |
| My queue | Kuyruğum | |
| Review queue | İnceleme kuyruğu | |
| Severity | Önem derecesi | |
| Unrated | Puanlanmamış | Inventory Watch falls back to Medium; this note says no rating was available. |
| Critical / High / Medium / Low / Info | Kritik / Yüksek / Orta / Düşük / Bilgi | |
| Priority | Öncelik | |
| Prioritization engine | Önceliklendirme motoru | |
| Risk level | Risk seviyesi | |
| Urgent / Needs action | Acil / Aksiyon gerekli | risk_level values |
| Risk acceptance | Risk kabulü | plural: Risk kabulleri |
| Request risk acceptance | Risk kabulü talep et | |
| Approve / Reject | Onayla / Reddet | |
| Approvals | Onaylar | |
| False positive | Yanlış pozitif | |
| Mitigated | Giderildi | |
| Active / Open | Açık | |
| Closed | Kapalı | |
| Duplicate | Mükerrer | |
| Out of scope | Kapsam dışı | |
| Verified / Unverified | Doğrulanmış / Doğrulanmamış | |
| Verification | Doğrulama | |
| Assessment | Değerlendirme | |
| Human assessment | İnsan değerlendirmesi | |
| Evidence | Kanıt | |
| Remediation | Düzeltme | |
| How to remediate | Nasıl düzeltilir | |
| Exploitable | İstismar edilebilir | |
| Threat intel | Tehdit istihbaratı | |
| Vuln intelligence | Zafiyet istihbaratı | |
| Advisory | Güvenlik duyurusu | |
| Ecosystem (package ecosystem: npm, PyPI, Maven…) | Ekosistem | |
| Resolved from GHSA-… (CVE found through the advisory id) | GHSA-… üzerinden bulundu | ADV-12; never "çözümlendi" |
| Package mismatch | Paket uyuşmazlığı | |
| Component | Bileşen | |
| Installed version / Fixed version | Kurulu sürüm / Düzeltilmiş sürüm | |
| License | Lisans | |
| Secret exposure | Gizli bilgi sızıntısı | |
| Rotation required | Anahtar yenileme gerekli | |
| Age | Süre | how long a finding has been open |
| Duration (setting type) | Süre | a length of time such as `5m`; the user guide's setting-type name |
| Breach / Breaches | İhlal / İhlaller | "SLA ihlalleri" |
| SLA overrides | SLA istisnaları | |

## Structure

| English | Turkish | Note |
|---|---|---|
| Product (portfolio) | Ürün | |
| Project | Proje | |
| Environment | Ortam | |
| Scan / Import | Tarama / İçe aktarma | |
| Scan stream | Tarama akışı | |
| Scan history | Tarama geçmişi | |
| Scan coverage | Tarama kapsamı | |
| Run scan | Tarama başlat | |
| Schedules | Zamanlamalar | |
| Team | Ekip | |
| Owner / Maintainer / Developer / Viewer | Sahip / Bakımcı / Geliştirici / Görüntüleyici | project roles |
| admin / sec_admin / po / user | Yönetici / Güvenlik yöneticisi / Ürün sahibi / Kullanıcı | dashboard roles |
| Manager role | Müdür | the read-only dashboard role (KC-03). Not "Yönetici": that is `admin`, and "Yönetici raporu" is the weekly report's name |

## Navigation and pages

| English | Turkish | Note |
|---|---|---|
| Dashboard | Genel bakış | |
| Inventory | Envanter | |
| Analytics | Analitik | |
| Metrics | Metrikler | |
| Security posture | Güvenlik duruşu | |
| Security flow | Güvenlik akışı | |
| Operations | Operasyon | |
| Weekly brief | Haftalık özet | |
| Team leaderboard | Ekip sıralaması | |
| Developer profiles | Geliştirici profilleri | |
| Governance | Yönetişim | |
| Security standards | Güvenlik standartları | |
| Management | Yönetim | |
| Administration | Sistem yönetimi | kept distinct from Management |
| Configuration | Yapılandırma | |
| Settings | Ayarlar | |
| User management / Team management / Project management | Kullanıcı yönetimi / Ekip yönetimi / Proje yönetimi | |
| Project mappings | Proje eşlemeleri | |
| Auto risk rules | Otomatik risk kuralları | |
| Awaiting-fix acceptance | Düzeltme bekleyen kabul | The automatic risk acceptance of a dependency finding while no fix exists (NOFIX-REV-01, owner decision 2026-10-23); plural "Awaiting-fix acceptances" / "Düzeltme bekleyen kabuller" is the page and menu name. Replaces "No-fix auto-RA" / "Düzeltmesiz otomatik risk kabulü" |
| Awaiting fix (badge of such a finding) | Düzeltme bekleniyor | |
| Package registries | Paket depoları | |
| Universal parsers | Genel ayrıştırıcılar | |
| Instance branding | Görünüm ve marka | |
| Job health | İş durumu | |
| Audit log | Denetim kaydı | |
| Authentication | Kimlik doğrulama | |
| Mail | E-posta | |
| Activity center | Etkinlik merkezi | |
| What's new | Yenilikler | |
| Language / Default | Dil / Varsayılan | |

## Common actions and controls

| English | Turkish |
|---|---|
| Save / Cancel / Apply / Confirm | Kaydet / İptal / Uygula / Onayla |
| Create / Edit / Delete | Oluştur / Düzenle / Sil |
| Search | Ara |
| Clear all / More filters / Presets | Tümünü temizle / Daha fazla filtre / Hazır filtreler |
| Select all matching | Eşleşenlerin tümünü seç |
| Bulk action | Toplu işlem |
| Retry / Refresh | Yeniden dene / Yenile |
| Previous / Next / Page | Önceki / Sonraki / Sayfa |
| Loading… | Yükleniyor… |
| Sign in / Logout | Giriş yap / Çıkış yap |
| Note / Reason | Not / Gerekçe |
| Expiration date | Bitiş tarihi |
| Pending / Approved / Rejected / Expired | Beklemede / Onaylandı / Reddedildi / Süresi doldu |
| Not applicable | Uygulanamaz |

## Added during I18N-02 (pilot)

| English | Turkish | Note |
|---|---|---|
| Issue (GitLab) | issue | kept, as GitLab's own term: "GitLab issue'su oluştur" |
| Grade (A–F) | Derece | "Derece A" |
| Overdue / On track | Süresi geçti / Zamanında | SLA state |
| crit / high / med / low | krit / yük / orta / düşük | severity-mix column abbreviations |
| Presets | Hazır filtreler | |
| All open | Açık olanlar | "Tüm açıklar" would read as "all vulnerabilities" |
| Dashboard (product description, login page) | panel | "Kurumsal güvenlik paneli"; the navigation item stays "Genel bakış" |
| Showing A–B of N items | N öğe içinden A–B gösteriliyor | |

## Added during I18N-03 (approved by the user, 2026-09-28, through the organizer)

| English | Turkish | Note |
|---|---|---|
| Bundle (false-positive / risk-acceptance group) | Grup | "Paket" is kept for software packages only ("Paket uyuşmazlığı") |
| Revision (risk acceptance) | Revizyon | |
| Workbench | Çalışma alanı | "Bulgu çalışma alanı" |
| Backlog | Birikmiş iş | |
| Onboarding (a stream's first import) | İlk içe aktarma | |
| Retired (stale-stream closure) | Kullanımdan kaldırılan | |
| Coverage / Gap | Kapsam / Boşluk | |
| Stale | Eskimiş | |
| Precision | Kesinlik | |
| Verdict | Karar | |
| Pre-check | Ön kontrol | |
| Mitigation (finding field) | Önlem | Remediation stays "Düzeltme", Mitigated stays "Giderildi" |
| Override (a person replacing the AI's decision) | Geçersiz kılma | "İnsan tarafından geçersiz kılma oranı" |
| Runner | runner | kept in English |

## Added during I18N-06, priority 1 (approved by the user, 2026-09-28, through the organizer)


| English | Turkish | Note |
|---|---|---|
| Threat Analysis (card title) | Tehdit analizi | |
| Policy (licence card title) | Politika | |
| Exposure (secret card title) | Sızıntı | matches "Gizli bilgi sızıntısı" |
| Weakness / first-party code | Zayıflık / kendi kodunuz | "Kendi kodunuzda zayıflık" |
| Actively exploited / Exploitation likely / Low exploitation pressure | Aktif olarak istismar ediliyor / İstismar olasılığı yüksek / Düşük istismar baskısı | |
| Business criticality / Data classification / Compliance scope / Environment tier | İş kritikliği / Veri sınıflandırması / Uyum kapsamı / Ortam seviyesi | priority factors |
| Handles authentication / External audience / Internet exposure | Kimlik doğrulama işliyor / Dış kullanıcı kitlesi / İnternete açıklık | priority factors |
| Internet-facing | İnternete açık | |
| Listed / Not listed / No record (KEV) | Listede / Listede değil / Kayıt yok | |
| Remediation deadline (CISA) | Düzeltme son tarihi | |
| Ransomware | Fidye yazılımı | |
| Credential | Kimlik bilgisi | "Kimlik bilgisini yenileyin" |
| Fixed (finding state) | Giderildi | message context `finding state`; the metrics filter "Fixed" stays "Düzeltilen" |
| Nd overdue / Nd left / Expiring today | Süresi N gün geçti / N gün kaldı / Bugün doluyor | SLA status; "Süresi geçti" as for Overdue |
| Breached | İhlal edildi | SLA status |
| Upheld / Disputed / (kept) | Yerinde bulundu / İtiraz edildi / (korundu) | AI assessment labels |
| Tainted flow / Sanitizer | Kirli veri akışı / Temizleme | AI reason codes |
| Verified (import) | Doğrulandı (içe aktarma) | same verb form as the existing "Verified" → "Doğrulandı" |

## Added for the OWASP claim badges (approved by the user, 2026-09-28)

| English | Turkish | Note |
|---|---|---|
| Scanner claim | Tarayıcı iddiası | badge when the CWE cannot confirm the OWASP category |
| Category conflict | Kategori çakışması | badge when the official CWE mapping points elsewhere |
| Official OWASP mapping | Resmî OWASP eşlemesi | "mapping" → "eşleme", as in "Proje eşlemeleri" |

## Added during WN-06 (hints)

| English | Turkish | Note |
|---|---|---|
| Hint / Hints | İpucu / İpuçları | |
| Use case / Edge case / Solution | Kullanım örneği / Uç durum / Çözüm | hint kinds |
| Profile | Profil | PROFILE-01, 0.9.0: the personal page (account, sign-in and security, language, report e-mails, hints); it replaced "My preferences" (Tercihlerim) |
| Account console | Hesap konsolu | the Keycloak page for password, two-step verification (iki adımlı doğrulama) and sessions |
| Settings (link on a hint) | Ayarlar | |

## Added during LOGIN-01 (Keycloak login theme)

| English | Turkish | Note |
|---|---|---|
| Password | Parola | user decision, 2026-09-29; never "Şifre". Also "Yeni parola", "Parolayı güncelle", "tek seferlik parola" |
| Username / Username or email | Kullanıcı adı / Kullanıcı adı veya e-posta | |
| Remember me | Beni hatırla | |
| Or sign in with | Ya da şununla giriş yapın | identity-provider buttons |

## Added in 0.7.5 (BUG-02, organizer)

| English | Turkish | Note |
|---|---|---|
| Inherits / inherited (an SLA value from the product or the instance) | Devralınan | "Devralınan: 30", "Devralınan: SLA yok" |

## Added during I18N-08, part 1 (approved by the user, 2026-09-30)

Some of these were already in use in the catalog without a glossary row; they are listed so they stay consistent.

| English | Turkish | Note |
|---|---|---|
| Dry run (advisory content check, parser builder) | Deneme çalıştırması | user decision 2026-10-07 (was "Deneme hesabı") |
| Late (scan stream) | Geç kalan | already in use |
| Orphaned (scan stream) | Sahipsiz | "Sahipsiz akış" |
| Adopt (a scan stream) | Devralmak | user decision, 2026-09-30: "Devral", "Devralma", "akışını devraldı", "devralınsın mı?". Shares its verb with "Devralınan" (inherited values); the sentence tells them apart |
| Upload health | Yükleme sağlığı | |
| Container | Kapsayıcı | already in use; "Kubernetes Job" and "pod" kept in English |
| Sandbox | Korumalı alan | "derleme korumalı alanı" |
| Logs (runner) | Günlükler | "Runner günlükleri" |
| Checksum | Sağlama toplamı | |
| Deduplication | Tekilleştirme | |
| Metadata | Üst veri | |
| Cadence (scan schedule) | Sıklık | |
| Health score / Champions (leaderboard) | Sağlık puanı / Şampiyonlar | |
| Out of development (project lifecycle) | Geliştirme dışı | |
| Public / Internal / Confidential / Secret (data classification) | Herkese açık / Kurum içi / Gizli / Çok gizli | "Secret" has message context `data classification`; as a finding type it stays "Gizli bilgi" |
| Clear (report status: nothing to act on) | Sorun yok | message context `report status`; the "Clear" button stays "Temizle" |
| Needs attention / Needs Attention (a list of items) | Dikkat gerekiyor / Dikkat gerektirenler | replaces "İlgi gerekiyor" (organizer, 2026-09-30) |

## Added during I18N-08, part 2 (config, settings, audit; approved by the user, 2026-09-30)

| English | Turkish | Note |
|---|---|---|
| Sweep (a scheduled pass over findings) | Tur | "Tur başına yeniden kontrol", "Turu şimdi çalıştır"; "Tarama" stays for scans. The four part-1 and earlier strings that said "tarama" for a sweep were changed |
| Catch-up (page) | Telafi | |
| Backoff | Geri çekilme | "Geri çekilme üst sınırı" |
| Lease | Kira | "Dağıtım kirası", "Tekil istek kirası" (single-flight) |
| Cooldown (provider quota) | Bekleme süresi | |
| Double-fire (a job running twice) | Çift tetiklenme | |
| Best-effort (audit event) | En iyi çaba | |
| Fallback (provider, route) | Yedek | |
| Mirror | Yansı | "Trivy veritabanı yansısı" |
| Registry (package) | Depo | as in "Paket depoları"; "registry" kept for container registries |
| Parser | Ayrıştırıcı | as in "Genel ayrıştırıcılar" |
| Grant / Revoke (access) | Yetki ver / Geri al | |
| Operational team | Operasyon ekibi | |
| Pentest | Sızma testi | |
| Actor (audit) | Yapan | owner decision I18N-13 (2026-10-23); was "Aktör" |

## Added during I18N-08, part 3 (CVE page, FP gate panel; approved by the user, 2026-09-30)

| English | Turkish | Note |
|---|---|---|
| Cohort (AI suggestion group) | Kohort | "Grup" is taken by Bundle |
| Shadow mode | Gölge mod | |
| Upstream (links to public records on the CVE page) | Dış kaynaklar | "Kaynak" is Source on the same card |
| Aliases (other ids of a CVE) | Diğer kimlikler | |
| Primary / Secondary (CVSS entry) | Birincil / İkincil | |

## Added during I18N-08, part 4 (I18N-06 messages; approved by the user, 2026-09-30)

| English | Turkish | Note |
|---|---|---|
| Technical contact (e-mail recipient role) | Teknik irtibat | "Ürün yöneticisi ve teknik irtibat" |
| Dispatching (manual scan status) | Dağıtılıyor | |
| Dead letter (manual scan status) | Teslim edilemeyen | |
| Reconcile pass | Uzlaştırma turu | "sweep" is "tur" (part 2) |
| Correlation ID | Bağıntı kimliği | error pages and flashes |
| Reference (an error reference to quote) | Referans | "(referans %(reference)s)" |
| Review case | İnceleme vakası | |
| W12 (week label on charts) | H12 | "H" for hafta |
| Adopt (a scan stream), in messages | Devralmak | user decision, 2026-09-30, as 7d's original Turkish had it; replaced "sahiplenmek" in every message |

## Added during I18N-08, part (c2): settings field labels (approved by the user, 2026-09-30)

| English | Turkish | Note |
|---|---|---|
| Dashboard URL | Panel URL'si | "Dashboard" as the product is "panel" (I18N-02) |
| Mode (application mode) | Mod | "Uygulama modu" |
| Retention | Saklama süresi | "Giden kutusu saklama süresi (saat)" |
| Threshold | Eşik | "A derecesi eşiği", "Güven eşiği" |
| Cap (score cap) | Üst sınır | "Kritik bulguda puan üst sınırı" |
| Floor (a lower bound) | Alt sınır | "Geç kalma alt sınırı (saat)" |
| Penalty | Ceza | as on the leaderboard page |
| Realm (Keycloak) | realm | kept in English, as Keycloak names it |
| Client ID / Client secret | İstemci kimliği / İstemci gizli anahtarı | |
| Organization (Azure DevOps) | Kuruluş | |
| Transition (Jira workflow) | Geçiş | "Jira kapatma geçişi" |
| Banner (header) | Bant | "Üst bant", as in "Duyuru bantları" |


## Added during the train catalogue pass, 2026-09-30 (approved by the user, 2026-09-30)

Rows marked "in use" were already used in the catalog without a glossary row.

| English | Turkish | Note |
|---|---|---|
| Connected features (AIR-01 page) | Dış bağlantılar | the page lists every path that reaches another host |
| Path (an outbound path on that page) | Yol | "%(total)s yoldan %(num)s tanesi açık" |
| Needs network access / Without internet | Ağ erişimi gerekir / İnternet olmadan | AIR-01 network notes |
| Services you configure | Sizin yapılandırdığınız servisler | |
| Manual scan | Manuel tarama | owner decision I18N-13 (2026-10-23): "manuel" as the adjective; was "Elle tarama" |
| Task / Job (manual scan) | Görev / İş | in use; "Kubernetes Job" stays in English |
| Adapter (runner) | Adaptör | in use |
| Host (network) | Ana makine | "sunucu" for a server you run (syslog, mail) |
| Active slot (one active scan per environment) | Etkin tarama yuvası | |
| Attempt | Deneme | in use; "%(n)s. deneme" |
| Stage (one step of a scan: Checkout, a scanner, Upload & import) | Aşama | SCAN-DETAIL-01; "Checkout" stays "Checkout"; "Runner log" is "Runner günlüğü" |
| Callback | Geri çağırma | in use, as in "Runner geri çağırma URL'si" |
| Scan intake | Tarama alımı | in use |
| Read-only (mount) | Salt okunur | |
| Routed / Unrouted (DAST) | Yönlendirildi / Yönlendirilmedi | |
| Kubernetes terms: volume, claim, ConfigMap, namespace, pod | kept in English | like "Kubernetes Job" |
| Token scope names: read, import, gate, scan, scan_logs | kept in English | the API's own names |
| Self-service (an API token a person creates for themselves) | Self-servis | TOK-SELF-01; "Self-service API tokens" is "Self-servis API token'ları"; "My API tokens" is "API token'larım" |
| Semgrep Registry, GitHub Advisory, OpenRouter, Google AI Studio | kept in English | product names |

## Added during ADV-15, step (b) (approved by the user, 2026-09-30)

| English | Turkish | Note |
|---|---|---|
| Content index (what the content check compares) | İçerik dizini | "dizinlenmiş içerik" for the verb, as in step (a)'s help text |
| Content index package (the uploaded zip) | İçerik dizini arşivi | "paket" stays reserved for software packages |

## Added during INT-02, part 4 (intel feed upload and card; approved by the user on 2026-09-30)

| English | Turkish | Note |
|---|---|---|
| Intel feed (the signed threat-intel package and its card) | İstihbarat beslemesi | "besleme" as in "EPSS beslemesi" |
| Feed package (the signed zip an admin uploads) | Besleme arşivi | "paket" stays reserved for software packages, as for "İçerik dizini arşivi"; the feed card's "Package content index" is "Paket içerik dizini" because it lists what software packages contain |
| Snapshot / Delta (kinds of feed package) | snapshot / delta | kept in English; suffixes take an apostrophe: "snapshot'ı", "snapshot'ın deltası" |
| Manifest | manifest | kept in English: "besleme manifesti" |
| Signature / Signing key / Trusted comment (minisign) | İmza / İmza anahtarı / Güvenilir yorum | |
| Attribution (the feed's source credits) | Atıf | "atıf dosyası" |
| Section (of a feed package) | Bölüm | |
| Data as of (the date a source's data is current to) | Veri tarihi | |
| Roll back (apply an older package) | Geri alma | not "Geri al", which is Revoke (access) |

## Added during CIGEN-03, part 1 (approved by the user on 2026-09-30)

| English | Turkish | Note |
|---|---|---|
| CI integration (the wizard's page, Scans › …) | CI entegrasyonu | |
| Runs the scanner / Upload only | Tarayıcıyı çalıştırır / Yalnız yükleme | the two modes a scanner row shows |
| Pipeline | pipeline | kept in English, like CI/CD: "Pipeline kodu", "pipeline'ınız" |
| Pipeline code | Pipeline kodu | the code step's heading |
| Continue the existing stream | Var olan akışı sürdür | |
| Shell script | Kabuk betiği | a script file is a "betik" |
| Recipe (how a scanner runs in CI) | Tarif | as in "Tarif imajları (yansı)"; in use |
| Preflight (the import API's check before a new stream) | ön kontrol (preflight) | the catalog already says "ön kontrol"; the name stays once per text, as it is in the code |
| Step (of a CI job) / Branch / Default branch / Variable | adım / dal / varsayılan dal / değişken | |
| Job, stage, workflow, runner, agent, artifact, checkout, workspace, merge request, pull request, push | kept in English | the CI tools' own words: "job'lar", "stage'i", "push'larda" |
| Masked, protected (GitLab variable flags), repository secret, Secret text credential | kept in English | as the CI tool's screen shows them |
| Analyzer (GitLab) | analizör | |
| Bill of materials (CycloneDX) | malzeme listesi (SBOM) | |
| Stream name (`test_title`) / Service | Akış adı / Servis | the label no longer carries the API name (CIGEN-UX-01); "Scan title" read Tarama başlığı |
| Dependencies and images / Code / Running applications / Secrets / Infrastructure as code / Licenses | Bağımlılıklar ve imajlar / Kod / Çalışan uygulamalar / Gizli bilgiler / Kod olarak altyapı / Lisanslar | scanner categories in the wizard |
| Recommended / Verified in a real CI / Not tried in a real CI yet | Önerilen / Gerçek bir CI'da doğrulandı / Henüz gerçek bir CI'da denenmedi | a CI tool's status label |

## Added during INT-03, part 3 (intel feed download client; approved by the user on 2026-09-30)

| English | Turkish | Note |
|---|---|---|
| Feed service (the service the intel feed is downloaded from) | Besleme hizmeti | in use since INT-02's card note ("besleme hizmetinden") |
| Licence key (the installation's key for the feed service) | Lisans anahtarı | |
| The licence is not active (the feed service's 402) | Lisans etkin değil | "etkin", as the catalog says for active states |
| Customer ID (a licence's customer) | Müşteri kimliği | as "İstemci kimliği" |
| Redirect (an HTTP 3xx answer) | Yeniden yönlendirme | "yönlendirme" alone is DAST routing |
| Range (of bytes, HTTP) | Bayt aralığı | |
| Bearer token | bearer token | kept in English, like "token" |

## Added during INT-03, part 1 (licence core; approved by the user on 2026-09-30)

| English | Turkish | Note |
|---|---|---|
| Licence file (the signed file a customer receives) | Lisans dosyası | |
| Issued / issued at (a licence's `issued_at`) | Düzenlenmiş / düzenlenme | a document is "düzenlenir"; "%(id)s lisansı ... tarihinde düzenlenmiş", "(düzenlenme: …)" |
| Installed licence | Kurulu lisans | as "Kurulu sürüm" |

## Added during INT-03, part 2 (intel feed settings and licence form; awaiting approval)

| English | Turkish | Note |
|---|---|---|
| Set / Not set (whether a write-only setting has a value) | Tanımlı / Tanımlı değil | "Tanımlı (veritabanı)", "Tanımlı (ortam değişkeni)" |
| Write-only (a setting whose value is never shown) | Yalnız yazılır | "Yalnız yazılır: değer hiçbir zaman gösterilmez." |
| Environment (where a setting's value comes from: the pod's environment variables) | ortam değişkeni | as in "Ortam değişkeni" (CI integration); the Environment of a project stays "Ortam", and the source chip "env" stays as it is |
| Install (a licence) | Kurmak | "Lisansı kur", "Lisans kuruldu"; as in "Kurulu lisans" |
| Query / Fragment (the `?…` and `#…` parts of a URL) | sorgu / parça | written with the part they name: "sorgu (?…) ya da parça (#…)" |

## Added during ADV-15, step (e) (pending the user's approval)

| English | Turkish | Note |
|---|---|---|
| Local index (what the content check reads without a download) | Yerel dizin | "dizin" as in "İçerik dizini": "Yerel dizin yok", "bu paket için yerel dizin yok" |
| Public registry (Maven Central, PyPI, npm) | Herkese açık depo | "depo" as in "Paket depoları"; the settings already say "herkese açık depolardan indir" |
| Registry profile | Depo profili | in use on the Package registries page; here it names a source: "Depo profili nexus-maven" |
| Read from (where a file list came from) | Okunduğu yer | "Okunduğu yer: Herkese açık depo (bu yapıt)"; "Kaynak" stays the word for Source elsewhere |
| Could not be read / Not comparable (why a finding stayed undecided) | Okunamadı / Karşılaştırılamıyor | "Okunamadı" was already in use for a Connected features state |
| Scan upload (a source: the lists a scan's own upload carried, step c) | Tarama yüklemesi | "Tarama yüklemesi 812"; the number is the import's |
| Scan and index disagree (why a finding stayed undecided) / Lists that disagree | Tarama ile dizin çelişiyor / Çelişen listeler | "çelişmek" as the plan's "kaynaklar çelişiyorsa"; "Çakışma" stays the word for a category conflict |

## Added during INT-03, part 6 (licence effects: the band, the upload refusal; awaiting approval)

| English | Turkish | Note |
|---|---|---|
| Paused (threat intelligence updates and AI review while the licence is not active) | duraklatıldı | as the catalog says for a provider in quota cooldown ("OpenRouter duraklatıldı") |
| Unpaid / Suspended / Revoked (the feed service's reasons for a licence that is not active) | ödemesi yapılmamış / askıya alınmış / iptal edilmiş | "Besleme hizmetine göre lisans …"; "iptal edilmiş" as for a revoked signing key |

## Added with the Issue Tracking sidebar link (INTG-01 follow-up; pending the user's approval)

| English | Turkish | Note |
|---|---|---|
| Assignee (a column of the Issue Tracking page: the project's technical contact) | Atanan kişi | as in "Bana atananlar" (Assigned to me) |
| Issue tracking (the sidebar entry; the page's own heading is "Issue Tracking") | Issue takibi | one translation for both; "issue" stays as GitLab's own term (see "Issue (GitLab)") |


## Added during INT-03, part 8 (filling a missing feed section; awaiting approval)

| English | Turkish | Note |
|---|---|---|
| Fill (a missing section of the intel feed, from the delta's base snapshot) | Doldurmak | "%(sequence)s numaralı snapshot'tan dolduruldu"; "eksik bölümler ... snapshot'tan doldurulamadı" |


## Added during INT-03, part 7 (intel feed card: licence and download sections; awaiting approval)

| English | Turkish | Note |
|---|---|---|
| Check (one run of the intel feed download) | denetim | "Şimdi denetle" was already in use: "Günlük denetim", "Manuel denetim", "Son denetim", "Sonraki denetim", "Son denetimler" |
| Automatic download (the card's section) | Otomatik indirme | |
| Newest package (the newest feed package on the feed service) | En yeni arşiv | "arşiv" as in "Besleme arşivi" |
| Up to date (a check that found nothing new) | Güncel | |
| Rights (what a licence grants) | Haklar | "%(right)s: bu lisansta yok" for one it leaves out |
| Customer (a licence's) | Müşteri | "Müşteri kimliği" is the customer ID |
| Not active / Cannot be verified / Not valid yet (states of a licence) | Etkin değil / Doğrulanamıyor / Henüz geçerli değil | "etkin" as in "Lisans etkin değil"; "Süresi doldu" (Expired) was in use |
| Proxy | proxy | kept in English, like "pipeline": "şu proxy üzerinden gider: …" |
| Turkey time | Türkiye saati | "Türkiye saatiyle 05:15" (the scheduler's zone) |
| Failing since (checks that keep failing) | … tarihinden beri başarısız | "%(time)s UTC tarihinden beri başarısız (3 denetim)" |

## Added during ADV-23 (OS packages; approved by the organizer for the user's ADV-23 decision, 2026-10-04)

| English | Turkish | Note |
|---|---|---|
| Distribution (Linux) | Dağıtım | "Linux dağıtımı" where it could read otherwise; "Dağıtım kirası" (a deployment lease) is a different sense |
| Distribution fix status | Dağıtımın düzeltme durumu | the vendor's per-CVE status (Trivy `Status`) |
| No advisory source | Güvenlik duyurusu kaynağı yok | the OS-package verdict class |

## Added during ADV-23b (the "Distribution fix status" filter)

| English | Turkish | Note |
|---|---|---|
| Will not fix / Fix deferred | Düzeltilmeyecek / Düzeltme ertelendi | the distribution's own words, same as the finding card |
| End of life (a distribution release) | Destek sonu | the card's sentence says "Bu sürümün desteği bitti" |
| Not affected (distribution says so) | Etkilenmiyor | |
| Affected / no fix yet | Etkileniyor / henüz düzeltme yok | `affected` and `under_investigation` |
| Fixed (distribution fix status) | Düzeltildi | message context `distribution fix status`; the metrics "Fixed" stays "Düzeltilen", the finding state stays "Giderildi" |
| Not stated | Belirtilmemiş | no status stored, or `unknown` |
## Added during ADV-25 (kernel CVEs on linux-libc-dev; awaiting approval)

| Kernel (Linux) / Kernel package | Çekirdek / Çekirdek paketi | "çekirdek CVE'leri", "aynı taramada açık bir çekirdek paketi" |
| Kernel headers | Çekirdeğin başlık dosyaları | linux-libc-dev's content; the package name stays in English |
| Host (the machine a container runs on) | Ana makine | as "Host (network)": "ana makinenin çekirdeği" |
| Nightly run (an intel chain step's daily pass) | Gece çalışması | "sonraki gece çalışmasında yeniden açılır" |
| Switch (a settings on/off key) | Anahtar | "Anahtar açıkken"; "anahtarını açın" |
## Added during KC-01 (user creation and password reset; approved by the user, 2026-10-04)

| Temporary password | Geçici parola | Keycloak's `temporary: true` credential; "Parola", never "Şifre" (LOGIN-01) |
| Reset password | Parolayı sıfırla | "Parola sıfırlandı", "Parola sıfırlanamadı" |
| Add user / Create user | Kullanıcı ekle / Kullanıcı oluştur | the button that opens the form / the form's submit |
| OTP setup required | OTP kurulumu zorunlu | "OTP" kept in English; spelled out as "tek seferlik parola (OTP) uygulaması" |
| Authenticator app | Doğrulama uygulaması | |
| Service account (Keycloak client's) | Servis hesabı | "manage-users", "realm-management" kept as Keycloak names them |
## Added during OWASP-09b (OWASP guide content and attack scenarios; approved by the user, 2026-10-04)

The guide pages' prose (`services/standards_data.py`) is security vocabulary the interface did not use before. Names of
vulnerability classes that Turkish developers search for in English keep the English name in parentheses on first use.

| Attack scenario | Saldırı senaryosu | "Örnek saldırı senaryoları" (the guide page's section) |
| Access control | Erişim denetimi | an access *check* is "erişim kontrolü" |
| Injection | Enjeksiyon | "SQL enjeksiyonu", "Komut enjeksiyonu"; in use since the DAST forms |
| Cross-site scripting | Siteler arası betik çalıştırma (XSS) | |
| Open redirect / Path traversal | yeniden yönlendirme (open redirect) / Dizin aşma (path traversal) | "yeniden yönlendirme" as for an HTTP redirect |
| Dependency confusion / Typosquatting | bağımlılık karışıklığı (dependency confusion) / benzer adlı sahte paketler (typosquatting) | |
| Credential stuffing / Brute force | kimlik bilgisi doldurma (credential stuffing) / kaba kuvvet | |
| Session fixation | Oturum sabitleme | |
| Deserialization | seri durumdan çıkarma | "serileştirme" for serialization |
| Fail-open | fail-open | kept in English; explained once as "hata durumunda izin veren (fail-open)" |
| Hardening | Sıkılaştırma | in use ("Önleme ve sıkılaştırma kontrol listesi") |
| Stack trace | Yığın izi | "yığın izlerini (stack trace)" on first use |
| Exception (programming) | İstisna | "Dahil edilen proje istisnaları" is a different sense (an excluded item) |
| Allowlist | İzin listesi | |
| Threat modeling / Trust boundary | Tehdit modellemesi / Güven sınırı | |
| Supply chain | Tedarik zinciri | |
| Escape (output encoding) | Kaçışlamak | "kaçışlamadan yazdırmak"; "temizleme" stays Sanitizer |
| Salt / Work factor (password hashing) | Tuz / İş faktörü | "tuzlu bir algoritma" |
| Hash | hash | kept in English: "hash'leyin", "hash değerleri" |
| Endpoint | Uç nokta | in use ("Özel uç nokta") |
| Rate limit | İstek sınırı | in use |
| Browser (where it could read as a scanner) | web tarayıcısı | "tarayıcı" alone is also a scanner ("tarayıcı raporu") |
| Payload | yük (payload) | |
| Transaction (database) / Rollback | transaction / geri alma (rollback) | "işlem" is taken by operations and bulk actions |
| Lockfile, artifact, action, include, bucket, Kubernetes secret, decorator | kept in English | as the tools name them: "lockfile'ı", "artifact'ler", "S3 bucket'ları" |
| Production / Staging (environment) | production / staging | in use: "production ortamı" |
## Added during INT-07 (Data sources page; awaiting approval)

| Data sources (the page) | Veri kaynakları | "Kaynak" stays the word for Source |
| Licence name (CC BY 4.0, CC0 1.0, Apache 2.0, CWE Terms of Use) | kept as published | never translated; a description in its place ("Per record, as set by each OSV source") is translated |
| Licence not verified | Lisans doğrulanmadı | |
| Share-alike (CC BY-SA) | Aynı lisansla paylaşım (share-alike) | the English term in brackets once per sentence |
| Publisher (of a data source) | Yayımcı | "yayımlamak", as in "kimin yayımladığı" |
| Id prefix (GHSA-, PYSEC-, MAL-) | Kimlik öneki | |
| Reference data (shipped with the application: CWE, OWASP) | Referans verisi | |
## Added during CIGEN-03, part 4 (`docs/import-api-v3.tr.md`, the Import API document; pending the user's approval)

The document's headings keep their English ids (`## Alanlar {#fields}`), so a link into `/help/api/v3#…` lands on the
same section in both languages. Field names, endpoints, headers, JSON keys, HTTP codes, settings keys, scanner names,
file names and code blocks are not translated. Rows marked "in use" were already in the catalogue.

| English | Turkish | Note |
|---|---|---|
| Idempotency (a retried upload returns the earlier import) | Tekrarlanan yüklemeler (idempotency) | the section heading; the English term once, as for "ön kontrol (preflight)" |
| Replay (`idempotent_replay`) | tekrar | "bir tekrar hiçbir şey oluşturmaz" |
| Visit evidence (`visited_urls`) / Closing with visit evidence | Ziyaret kanıtı / Ziyaret kanıtıyla kapatma | "Kanıt" as in the glossary's Evidence |
| Known limitations | Bilinen sınırlamalar | |
| Routing rule (host + path prefix → Project) / Path prefix | Yönlendirme kuralı / Yol öneki | "yönlendirme" as in "DAST yönlendirmesi"; "Yol" as in Path |
| Stream identity | Akış kimliği | in use ("tarama akışı kimliği") |
| Run (one execution of a scan or a pipeline, noun) | Çalıştırma | owner decision I18N-13 (2026-10-23); was "Koşu"; "çalıştırmak" for the verb |
| Upload from any shell | Herhangi bir kabuktan yükleme | "kabuk" as in "Kabuk betiği" |
| Shell script generated for CI (the service's output) | betik | in use |
| CI generator | CI üreticisi | the plan's term ("üretici") |
| Suppression (a scanner's own ignore of a result) | bastırma | in use ("Bastırılan Semgrep kural kimlikleri") |
| Misconfiguration (Trivy's `misconfig` class) | yanlış yapılandırma | in use |
| Fingerprint (SARIF) | parmak izi | |
| Hotspot (SonarQube security hotspot) | hotspot | kept in English, SonarQube's own term: "güvenlik hotspot'ları" |
| Cluster (Kubernetes) | cluster | kept in English, in use ("cluster içindeki Kubernetes API'si"); ClusterRole, namespace, Pod, ReplicaSet, Job stay as Kubernetes names them |
| Workload (Kubernetes) | iş yükü | in use |
| Digest (an image's or an archive's) | digest | kept in English, in use ("imaj digest ile sabitlendi"); "Özet" stays the word for an e-mail digest |
| Artifact (a package artifact: a jar, a wheel, an npm tarball) | yapıt | in use since ADV-15 ("bu yapıt"); a CI artifact stays "artifact" (OWASP-09b) |
| Alert (ZAP's name for a finding) | uyarı (alert) | |
| Machine-readable (contract) | makine tarafından okunabilir | |
| Multipart form, Automation Framework, kube context, kubeconfig, rollout, tarball | kept in English | the tools' own names |

## Added during CPE-02, part 4 (NVD records and the CPE check's settings; awaiting approval)

| CPE check (whether NVD's CPE match is borne out by the package's code) | CPE denetimi | the plan's own term; "CPE" kept in English like CVE |
| NVD records (what NVD says a CVE applies to) | NVD kayıtları | "NVD CVE kayıtları" on Connected features |
| Observe only (a result that changes nothing) | Yalnız gözlem | "Yalnız gözlem: sonuç gösterilir, hiçbir şey kapatılmaz" |
| The NVD attribution notice | (kept in English) | NVD asks for "This product uses the NVD API but is not endorsed or certified by the NVD." word for word |

## Added during SAST-06 (Fortify instance ID and filter export; awaiting approval)

| English | Turkish | Note |
|---|---|---|
| Instance ID (Fortify's InstanceID of one issue) | instance kimliği | "instance" kept in English: Fortify's own term, what fortify-filter.txt takes; "Fortify instance kimliği", "instance kimliğiyle" |
| Filter / filter file (fortify-filter.txt) | filtre / filtre dosyası | "Fortify filtresi"; the file name stays as written |
| Commented out (a line in an exported file) | yorum satırı olarak | "yorum satırı olarak listelenir" |

## Added during INTG-02 part C (issue targets and tracker read-back; awaiting approval)

| Issue target (where an issue is opened: a GitLab project, a GitHub repository, a Jira key) | Issue hedefi | "issue" stays as GitLab's own term (see "Issue (GitLab)") |
| Bind / bound (a target to a project) | Bağlamak / bağlı | "projeye bağlı hedef", "bir hedef bağlayabilir" |
| Tracker (issue tracker: GitLab, GitHub, Jira, Azure DevOps) | Issue takip sistemi (kısaca takip sistemi) | the product name is used where it is known; after a `%(tracker)s` placeholder the sentence is built so that no case suffix follows it ("Son güncelleme başarısız oldu (%(tracker)s)") |
| By hand (a change a person made on the tracker) | Elle | as in "Elle tarama" |
| Gone (an issue the tracker no longer has) | Kayıp | the badge next to the issue number |
## Added during CPE-02, parts 5–7 (release digests, fix boundaries, the CPE check's sweep; awaiting approval)

| Fix version (the release NVD names as the first one without the vulnerability) | Düzeltme sürümü | as "düzeltilmiş sürüm" for awaiting-fix acceptance; "the fix versions NVD names": "NVD'nin adlandırdığı düzeltme sürümleri" |
| Release (one published version of a package) | Sürüm | the same word as version; "the releases on each side of a fix version": "düzeltme sürümünün iki yanındaki sürümler" |
| Package metadata (POM, PyPI or npm metadata) | Paket üst verisi | "Metadata" is "Üst veri" (above) |

## Added during CPE-02, parts 9 and 11 (the CPE check in AI review, package-level confirmation; awaiting approval)

| Refuted (a CPE match the check disproved) | Çürütüldü | the AI reason code "CPE Match Refuted": "CPE eşleşmesi çürütüldü"; the same verb fits part 8's "Refuted by code" chip |
| Package-level match (a scanner matching by package, not by CPE: OSS Index, Trivy, OSV …) | Paket düzeyinde eşleşme | "A package-level match confirms the CVE for this package": "Paket düzeyinde bir eşleşme CVE'yi bu paket için doğruluyor" |
## Added during the Fortify severity change (awaiting approval)

| English | Turkish | Note |
|---|---|---|
| Fortify Priority Order (Fortify's Critical/High/Medium/Low folders, from impact and likelihood) | Fortify Priority Order | kept in English: Fortify's own name, what a reader finds in Fortify's report and Audit Workbench; in running text "Fortify'ın kendi önceliği" |
| Fortify priority (the field on the finding page) | Fortify önceliği | "Priority" is "Öncelik" (core concepts) |
| Impact (Fortify's rule value) | Etki | the catalog's existing "Impact" |
| Likelihood (accuracy × confidence × probability / 25) | Olabilirlik | not "Olasılık", which Probability takes |
| Probability (Fortify's rule value) | Olasılık | |
| Accuracy (Fortify's rule value) | Doğruluk | |
| Confidence (Fortify's per-issue value) | Güven | the catalog's existing "Confidence" |
| InstanceSeverity (the FVDL field) | InstanceSeverity | kept as written: an FVDL element name; "InstanceSeverity değerinden" |
| Decimal values from Fortify (4.0, 0.6, 2.5) | kept with a point | shown as Fortify prints them, so the hint's "2.5" matches the values next to it |
## Added during CPE-02, parts 8 and 10 (the finding page's CPE card, its feedback, the readiness card; awaiting approval)

| Refuted / Refuted by code / Refuted by reviewed mapping (a CPE check result) | Çürütüldü / Kodla çürütüldü / Gözden geçirilmiş eşlemeyle çürütüldü | the plan's own word |
| Likely a different product (`likely_refuted`) | Muhtemelen başka ürün | the plan's own words |
| Suspect / Confirmed at package level / No evidence either way / Cannot check | Şüpheli / Paket düzeyinde doğrulandı / İki yönde de kanıt yok / Denetlenemiyor | the other results |
| Fix release (a release NVD names as fixing the CVE) | Düzeltme sürümü | as in parts 5–7; "Before → fix": "Önceki → düzeltme" |
| Positive control | Pozitif kontrol | the plan's term |
| Payload (native libraries, embedded archives, bundled scripts in an artifact) | Yük | as in "yük koruması" |
| Source repository | Kaynak deposu | "depo" alone is a registry ("Depo profili"); a shared repository: "ortak depo" |
| Signature (the label unit: ecosystem, package, CPE product) | İmza | the plan's own word; not the minisign signature |
| Basis (why a result holds) | Taban | the plan's own word |
| Label / implicit agreement / disagreement | Etiket / örtük onay / itiraz | "%(num)s implicit": "%(num)s örtük" |
| Gate (the precision gate) / met / not met | Kapı / sağlanıyor / sağlanmıyor | |
| Brake (automation stopped after a person reopens) | Fren | "Fren açık" / "Fren kapalı" |
| Ready / Incomplete / Blind (readiness) | Hazır / Eksik / Kör | "fix_invariant" stays as the code name |
| Wilson lower bound | Wilson alt sınırı | |
| Possibly assigned to the wrong package | Olası yanlış atama | the plan's "olası yanlış atama, false positive değil" |

## Added during INTG-03, part A (organizer, 2026-10-04; pending the user's approval)

| English | Turkish | Note |
|---|---|---|
| Loopback / link-local (address) | loopback / link-local | Kept in English: network terms the reader looks up as they are. |
| Reserved address | ayrılmış adres | IANA-reserved ranges. |
| Query string | sorgu dizesi | The `?…` part of an address. |
| Fragment | parça (#) | The `#…` part of an address; the `#` is shown. |

## Added during CPE-02, part 14 (administrator-approved package-to-CPE mappings; awaiting approval)

| Mapping (an administrator's claim that a package is a CPE product) | Eşleme | "CPE paket eşlemeleri"; "match" stays "eşleşme" (what NVD's CPE match is), so a mapping and a match are never the same word |
| Vendor (the CPE vendor field) | Üretici | "CPE üreticisi"; the product field is "CPE ürünü" |
| Pattern (a package or a group of packages) | Desen | "Paket deseni", "Maven deseni" |
| Approved by (who last approved a mapping) | Onaylayan | the column; every change approves again |
| Evidence URL (where the claim was seen) | Kanıt URL'si | "Evidence" is "Kanıt" (above) |

## Added during INTG-04, part A (GitHub connections; pending the user's approval)

| English | Turkish | Note |
|---|---|---|
| GitHub App | GitHub App | A GitHub product name: not translated. "App'in", "App'i" with the apostrophe. |
| App ID / Client ID / Installation ID | App ID / Client ID / Installation ID | GitHub's own field names, kept so the reader finds them on GitHub. |
| Installation (of a GitHub App) | Kurulum | "Kurulum token'ı" for the installation token. |
| Installation token | Kurulum token'ı | Short-lived (one hour) token GitHub mints for an App installation. |
| Private key | Özel anahtar | "Özel anahtar (PEM)". |
| Fine-grained personal access token | Ayrıntılı kişisel erişim token'ı (fine-grained) | GitHub has no Turkish name; the English term in brackets the first time. |
| Classic (personal access token) | Klasik | "Klasik bir kişisel erişim token'ı". |
| Fingerprint (of a key) | Parmak izi | |
| Data residency | Veri yerleşimi | GHE.com, "Enterprise Cloud, veri yerleşimi". |
| Subdomain | Altalan | In address patterns: `https://<altalan>.ghe.com`. |
| Pull request | pull request | Kept in English, like merge request ("pull request'leri"). |
| Metadata / Contents / Pull requests (App permissions) | Metadata / Contents / Pull requests | GitHub's permission names, kept; the level is translated ("okuma"). |

## Added during INTG-05, part A (the issue tracker target of a project; pending the user's approval)

| English | Turkish | Note |
|---|---|---|
| Issue tracker target (a project's one place for new issues) | Issue tracker hedefi | The section's name in the project settings; "issue tracker" kept as in the menu. |
| Binding (a project bound to a target) | Bağlama | "Bağlamaya dönüştür", "projenin bağlaması". The verb stays "bağlamak" (INTG-02 part C). |
| Bound target | Bağlı hedef | The chip on the Create issue form. |
| Legacy target / legacy project mapping | Eski hedef / eski proje eşlemesi | A target of the interim rule, offered until the project has a binding. |
| Validate / validation (asking the tracker about a target) | Doğrula / doğrulama | Same verb as the connection pages; "doğrulanamadı" when the tracker could not be asked. |
| Convert (a mapping) to a binding | Bağlamaya dönüştür | |
| Project path (GitLab) | Proje yolu | `group/project` stays as written. |
| Project key (Jira) | Proje anahtarı | |
| Reporter / Guest (GitLab roles) | Reporter / Guest | GitLab's own role names, kept ("Reporter'dan düşük", "Guest'ler"). |
## Added during INTG-05, part B (GitHub Issues through a connection; pending the user's approval)

| English | Turkish | Note |
|---|---|---|
| Push access (to a repository) | push yetkisi | "push" kept, as in the CI rows; "push yetkisi yok", "push yapamıyorsa". |
| Extra labels (a binding's labels added to every issue) | Ek etiketler | "Etiket" as for a pull request's label (INTG-04 part D). |
| Archived (a repository) | Arşivlenmiş | "Depo arşivlenmiş". |
| completed / not planned (GitHub's close reasons, `state_reason`) | "completed" / "not planned" | GitHub's own values, kept in English inside quotes, as its screen shows them. |
| Issues permission (of a GitHub App) | Issues izni | GitHub's permission name kept, like Metadata / Contents; the level is translated ("okuma ve yazma"). |
| Assignee (of an issue) | Atanan kişi | As on the Issue Tracking page. |

## Added during INTG-05, part C (Jira Cloud through a connection; pending the user's approval)

| English | Turkish | Note |
|---|---|---|
| Issue type (Jira) | Issue tipi | Plan §3.11. Jira's own type names (Bug, Task, Sub-task) stay as Jira gives them. |
| Security level (Jira) | Güvenlik düzeyi | Plan §3.11; "Güvenlik düzeyleri" in the validation panel. |
| Priority (Jira) / Severity → priority | Öncelik / Önem → öncelik | Jira's priority names (Highest … Lowest) stay as Jira gives them. |
| Transition (a Jira workflow step) | Geçiş | "Done kategorisine giden ilk geçiş". |
| Status category: To Do / In Progress / Done | To Do / In Progress / Done | Jira's own category names, kept ("Done kategorisi"). |
| Sub-task | Alt görev | "alt görev bir üst issue ister". |
| Remote link (Jira) | remote link | Jira's term, kept. |
| API token (Atlassian) | API token'ı | "token" kept, as for the other providers. |
| Required field | Zorunlu alan | |
| E-mail (a Jira connection's account) | E-posta | |

## Added during INTG-05, part D (Azure Boards through a connection; pending the user's approval)

| English | Turkish | Note |
|---|---|---|
| Work item (Azure Boards) | Work item | Azure DevOps' term, kept ("work item'lar", "work item'ı"), like issue and pull request. |
| Work item type | Work item tipi | Azure DevOps' type names (Bug, Issue, Task, User Story) stay as it gives them. |
| Area path / Iteration path | Alan yolu / İterasyon yolu | Plan §3.11; the paths themselves (`Payments\Security`) stay as written. |
| State (of a work item) and its category: Proposed / In Progress / Resolved / Completed / Removed | Durum; kategori adları İngilizce | Azure DevOps' own state and category names (New, Closed, To Do, Done) are kept. |
| Tags (System.Tags) | Etiketler | The binding's extra labels go to Azure Boards as tags; same word as labels. |
| Hyperlink (relation back to the finding) | Hyperlink | Azure DevOps' link type, kept. |
| validateOnly (a create checked, not saved) | validateOnly | Azure DevOps' parameter name, kept in code font; in prose "kaydetmeden denetler". |

## Added during INTG-04, part B (repository discovery; pending the user's approval)

| Repository discovery (the page; was "GitLab discovery") | Depo keşfi | |
| Visibility (of a repository) | Görünürlük | |
| Private / Internal / Public (repository visibility) | Özel / Kurum içi / Herkese açık | "Kurum içi" as for the data classification above. |
| Renamed (a repository renamed on its host) | adı değişmiş | "GitHub üzerinde adı değişmiş" |
| Repository id (the host's own id) | depo kimliği | "depo kimliğiyle eşlendi" |
## Added during INTG-04, part D (code links and dependency updates; pending the user's approval)

| Dependency updates (the page, was "Renovate") | Bağımlılık güncellemeleri | U3 a. "Açık bağımlılık güncellemeleri" for the table. |
| Open in GitHub / Open in GitLab | GitHub'da aç / GitLab'da aç | The provider name with the apostrophe and the locative ("GitHub'da", "GitLab'da"). |
| Scanned revision | taranan revizyon | The commit the scan recorded; "Revizyon" as in the risk acceptance row. |
| Branch, may have moved | branch, değişmiş olabilir | A branch's tip is read now, not when it was scanned. |
| Bot (Renovate, Dependabot) | Bot | Kept; Renovate and Dependabot are product names. |
| Label (of a pull request) | Etiket | GitHub's and GitLab's labels. |

## Added during INTG-07, part A1 (Azure DevOps connections, service layer; pending the user's approval)

| English | Turkish | Note |
|---|---|---|
| Azure DevOps Services / Azure DevOps Server | Azure DevOps Services / Azure DevOps Server | Product names: not translated ("Server'ı", "Services'i" with the apostrophe). |
| Microsoft Entra | Microsoft Entra | Product name: not translated ("Entra'ya"). |
| Service principal | Hizmet sorumlusu | Microsoft's own Turkish. |
| Tenant ID (the directory ID) | Dizin (kiracı) kimliği | |
| Application (client) ID | İstemci kimliği (uygulama kimliği) | "Client ID / Client secret" above. |
| App registration (Entra) | Uygulama kaydı | |
| Certificate (an Entra credential) | Sertifika | |
| Personal access token (Azure DevOps) | Kişisel erişim token'ı | As for GitHub, without "fine-grained". |
| Collection (Azure DevOps Server) | Koleksiyon | "Koleksiyon adresi" for the collection address. |
| API version | API sürümü | |

## Added during INTG-07, part A2 (Azure DevOps connection form; pending the user's approval)

| English | Turkish | Note |
|---|---|---|
| Azure Repos / Azure Boards | Azure Repos / Azure Boards | Product names: not translated ("Azure Repos'a"). |
| Thumbprint (of a certificate) | Parmak izi | As "Fingerprint (of a key)"; "SHA-1 parmak izi". |
| TSTU (Azure DevOps' rate unit) | TSTU | Kept: Microsoft's unit name. |
| Entra admin center | Entra yönetim merkezi | Menu names inside it stay as Microsoft shows them (App registrations, Certificates & secrets). |
## Added during DAST-04, part 1 (routing rule suggestions; pending the user's approval)

| Suggestion / Suggestions (a suggested routing rule; the tab) | Öneri / Öneriler | |
| Suggested rules | Önerilen kurallar | the card's title |
| Confidence: high / medium / low (how sure a target match is) | Güven: yüksek / orta / düşük | "Confidence" as for Fortify above; the words carry the `match confidence` context, since `high`/`low` alone are the severity-mix abbreviations |
| Preselected (the target comes selected in the form) | Önceden seçili | |
| Candidate (a Project the names point to, not preselected) | Aday | |
| Name match (badge: the normalised names are equal) | Ad eşleşmesi | |
| Dismiss / Dismissed / Restore (a suggestion) | Yoksay / Yoksayıldı / Geri al | "Kapatıldı" stays the review queue's Dismissed; a suggestion is set aside, not closed |
| Accept (a suggestion: opens the rule form prefilled) | Kabul et | |
| Host label (the first label of a host name) | Ana makine etiketi | "Host" is "Ana makine" above |
| Path segment | Yol parçası | "Yol" as in Path prefix |
| Evidence (where a suggestion comes from) | Kanıt | in use |
| Source (an Ingress or HTTPRoute list, an OpenAPI document) | Kaynak | "Kaynaklar" in use |
| Not seen in scans yet | Taramada henüz görülmedi | K7's section |

## Added during INTG-08, part A (Bitbucket connection; pending the user's approval)

| English | Turkish | Note |
|---|---|---|
| Bitbucket Cloud / Bitbucket Data Center | Bitbucket Cloud / Bitbucket Data Center | Product names: not translated ("Data Center'ınız", "Cloud'u"). The list chip says "Cloud" / "Data Center" as they are. |
| Workspace (Bitbucket) | workspace | Kept in English, as the CI words are ("workspace'iniz", "workspace'ini"). |
| Access token (Bitbucket Cloud) | Erişim token'ı | "workspace, proje ya da depo erişim token'ı". |
| HTTP access token (Bitbucket Data Center) | HTTP erişim token'ı | |
| App password (Bitbucket) | Uygulama parolası | Only in the "stopped working on 2026-07-28" sentences. |
| Context path (`server.context-path`) | Bağlam yolu | As INTG-06 (Jira Data Center) will use it. |
| Clone (a row on the test card) | Klon | "klon yolu", "klon kimlik bilgisi"; the verb is "klonlamak". |
| OAuth consumer | OAuth consumer | Atlassian's own term, kept ("OAuth consumer'ları"). |
| Scope (of an Atlassian API token) | Kapsam | In use ("Kapsamlar"); the scope names (`read:repository:bitbucket`) are not translated. |
## Added during DAST-04, parts 2–3 (loaded sources and combined evidence)

| Source kinds: Ingress / HTTPRoute / OpenAPI / Swagger (product names) | Ingress / HTTPRoute / OpenAPI / Swagger | not translated; "Kubernetes manifest" → "Kubernetes manifest'i" |
| Load (a file as a source) | Yükle / yükleme | the card's button; "Upload" (origin) → "Yükleme" |
| Loaded (when a source was loaded) | Yüklenme | the card's column |
| Current / Superseded / Removed (a source's status) | Geçerli / yerini yenisi aldı / kaldırıldı | "Superseded %(date)s" → "%(date)s tarihinde yerini yenisi aldı" |
| Already loaded (the same content is current) | Zaten yüklü | |
| Sources agree (badge) | Kaynaklar uyuşuyor | |
| Conflict (badge: the sources name different Projects) | Çelişki | |
| Regex shortened (badge, K10) | Regex kısaltıldı | "regex" stays |
| Exact in source (badge: an Exact path type) | Kaynakta tam eşleşme | |
| Outside <product> (badge: a Project of another Product) | <product> dışında | |
| Not listed (the note under the suggestions) | Listelenmeyenler | |
| Wildcard host | Joker ana makine | as DAST-01 |
| Backend service / backendRefs | Arka uç servisi / backendRefs | the Gateway API field name stays |
| Namespace (Kubernetes) | Ad alanı | |
| Relative server (an OpenAPI `servers[].url` without a host) | Göreli sunucu | |
| Skipped unread | Okunmadan atlandı | the parser's phrase for documents it never opens |
| Metacharacter (regex) | Metakarakter | |

## Added during DAST-04, part 4 (sources read from a Project's repository)

| English | Turkish | Note |
|---|---|---|
| Read (a repository, for sources) | Oku / okuma | the form's button; "Load" stays "Yükle" for a file |
| Repository address (an Environment's SCM URI) | Depo adresi | "Depo" as in use |
| Branch or tag | Branch ya da tag | as manual scans say it |
| Helm template (skipped unread) | Helm şablonu | "Helm" stays; "şablon" for template |
| Template marker (`{{`) | Şablon işareti | only in the skip reason, which shows the marker itself |
| Repository listing (the tree of a commit) | Depo listesi | "cut" → "kesildi" |

## Added during INTG-06, part B (Jira Data Center connection; pending the user's approval)

| English | Turkish | Note |
|---|---|---|
| Jira Cloud / Jira Data Center / Jira Server | Jira Cloud / Jira Data Center / Jira Server | Product names: not translated ("Data Center'ınız"). |
| Personal access token (Jira Data Center) | Kişisel erişim token'ı | As for GitHub and Azure DevOps, without "fine-grained". |
| Context path (Jira's `server.xml`) | Bağlam yolu | The same term as Bitbucket's. |
| Base URL (Jira's own setting) | Base URL | Jira's own setting name, kept ("Jira'nın Base URL'i"). |
| Version policy | Sürüm politikası | The card that says which Data Center versions are refused or warned about. |
| Bot user | Bot kullanıcısı | The Jira user the dashboard acts as. |
| Wiki markup | Wiki işaretlemesi | Jira Data Center's text notation; `{noformat}` stays as it is. |

## Added during RPT-01, part 2 (scan report PDF; the four terms the plan names, pending the user's approval)

| English | Turkish | Note |
|---|---|---|
| Document control | Belge kontrolü | The report's section with number, revision, who made it and when. |
| Rule pack (a scanner's rule set) | Kural paketi | Fortify "rulepack". |
| Scan policy | Tarama politikası | Fortify's `-scan-policy`; the report appendix reads "Categories Excluded by the Scan Policy" → "Tarama politikasıyla kapsam dışı bırakılan kategoriler" (TERM-01: not "hidden"). |
| Classification (label on a document) | Gizlilik etiketi | Free text, default "Gizli" (English "Confidential"). |
| Data snapshot | Veri anlık görüntüsü | The canonical hash of what the report was drawn from. |

## Added during RPT-07 (compliance mapping appendix of the scan report)

| English | Turkish | Note |
|---|---|---|
| Compliance mapping | Uyum eşlemesi | The appendix relating findings to PCI DSS and ISO/IEC 27001. It is informative ("bilgilendirme amaçlı"), never "uyum beyanı" (a statement of compliance). |
| Requirement (PCI DSS) | Gereksinim | PCI DSS numbers its requirements ("Gereksinim 6.2.4"). |
| Control (ISO/IEC 27001 Annex A) | Kontrol | "A.8.28 Güvenli kodlama". Kept apart from "Erişim denetimi" (Access control, a control's own name). |
| Annex A (of ISO/IEC 27001) | Annex A | Kept in English: "Ek A" would collide with the report's own Appendix A. |
| Provision (a clause of a regulation) | Hüküm | Used for the BDDK, SPK and DDO citations. |
| Regulation (BDDK) / Communiqué (SPK) / Guide (DDO) | Yönetmelik / Tebliğ / Rehber | The Turkish titles of the three texts are written out in the regulatory context table. |
| Article (of a regulation) | Madde | "Madde 16", "Madde 24(3)(b)". |
| Attack class (PCI DSS 6.2.4 a-f) | Saldırı sınıfı | |
| Cryptography usage | Kriptografi kullanımı | PCI DSS 6.2.4 (c). |
| Basis (the rule that reached a requirement) | Taban | The existing "Basis" of Appendix A; the plan's "Dayanak" would have given one English word two Turkish ones. |

## Added during RPT-08, part 2 (project and portfolio scan report; the refusals of the collector)

| English | Turkish | Note |
|---|---|---|
| Portfolio (the Product a report covers, in a report's words) | Ürün | **Ürün everywhere (user, 2026-10-09).** The report no longer says "Portföy": the pages, the e-mail and the PDF say "Product" / "Ürün". "Portföy" stays only where the text is not this report (Settings → excluded portfolios, `EXCLUDED_TYPES`). |
| Environment type (CI/CD or pentest) | Ortam türü | |

## Added during RPT-08, part 3 (project and portfolio scan report; the PDF)

| English | Turkish | Note |
|---|---|---|
| Product report / Project report | Ürün raporu / Proje raporu | The report's own names. **Decision (user, 2026-10-09):** "Ürün" everywhere, in the PDF too ("Ürün güvenlik durum raporu"); this replaces part 3's split ("Portföy" in the PDF, "Ürün" on the pages). Code identifiers, routes (`/reports/scan/portfolio/…`) and `kind='portfolio'` keep their names. |
| Riskiest environments | En riskli ortamlar | The ranked table of the executive summary; the ordering rule is printed under it. |
| Highlighted findings | Öne çıkan bulgular | At most 50 open findings, KEV first. Not "önemli bulgular": "highlighted" is the selection rule's result, not a judgement. |
| No scan run (an environment nobody scanned) | Tarama koşusu yok | Listed so that a coverage gap shows; never read as "no risk". |
| Worst risk level | En kötü risk seviyesi | The level of the worst environment. |
| Environments with a scan run | Tarama koşusu olan ortamlar | Cover figure "8 / 9". |
| Most affected environments by category | Kategoriye göre en çok etkilenen ortamlar | OWASP Top 10 2025: up to three environments per category. |
| Accepted / dismissed | Kabul / yanlış pozitif | Risk accepted / false positive columns of the environment table. |
| Pentest (environment type) | Sızma testi | The environment's `pentest` type; `ci_cd` stays "CI/CD". |

## Added during RPT-08, part 4 (project and product scan report; the pages)

| English | Turkish | Note |
|---|---|---|
| Product report (a portfolio report, on the pages, in the e-mail and in the PDF) | Ürün raporu | Pages name `NativeProduct` "Product" / "Ürün", and since 2026-10-09 so does the PDF: the button, form, list chip, verify line, e-mail and the PDF cover say "Ürün raporu". |
| Covered environments, as requested | Kapsanan ortamlar (istek anındaki hâliyle) | The report page's list of what the request froze. |

## Added during RPT-04 (scheduled scan reports)

| English | Turkish | Note |
|---|---|---|
| Report schedule | Rapor zamanlaması | "Rapor zamanlamaları" (the page). "Schedule" alone stays "Zamanlama", as for scans. |
| Left out (a person a scheduled report does not go to) | Dışarıda kalan | With the reason: no e-mail address, notifications off, report e-mails off. |
| Turn on / Turn off (a schedule) | Aç / Kapat | The row buttons; the state chips stay "Açık" / "Kapalı". |
| Run now (a schedule) | Şimdi çalıştır | The row button that queues a report of the schedule at once; as "Turu şimdi çalıştır" for a sweep. |


## Added during RPT-06 part 3 (the comparison report; pending the user's approval)

| English | Turkish | Note |
|---|---|---|
| Comparison report | Karşılaştırma raporu | The PDF that sets two points of one environment side by side. |
| Baseline (the earlier point) | Temel | "Temel durum", "temelde". The report or scan run the comparison starts from. |
| Target (the later point) | Hedef | Same word as the issue target, in a different place: the later point ("hedefte", "hedef tarama"). |
| New / Fixed / Changed status / Ongoing / Not seen, not closed (the five groups) | Yeni / Giderildi / Durumu değişti / Devam eden / Görülmedi, kapanmadı | Headings: "Yeni bulgular", "Giderilen bulgular", "Durumu değişen bulgular", "Devam eden bulgular". "Görülmedi" = the target's scan did not report it; "kapanmadı" = it did not close it either, so it is never "Giderildi". |
| Reopened (a new finding that was fixed before) | Yeniden açılan | The existing word. |
| Rebuilt (the baseline's states, from the dates of decisions and scan runs) | Yeniden kuruldu | Used for the case with no stored snapshot; "hesaplandı" (worked out) for the partial cases. |
| Net change (open findings, target minus baseline) | Net değişim | |
| Not dated (a decision no record dates) | Tarihli değil | Marked with a dagger. |
| Compare (the button) / Comparison (the report kind on the pages) | Karşılaştır / Karşılaştırma | RPT-06 part 4. The form is "Yeni karşılaştırma raporu"; its submit "Karşılaştırmayı kuyruğa al". |
| Now (today's data), the target that is not a stored point | Şimdi (bugünkü veriler) | RPT-06 part 4. |
| Report SR-… of <date> / Scan run #… of <date> (a point) | <tarih> tarihli SR-… raporu / <tarih> tarihli #… tarama koşusu | RPT-06 part 4; the date comes first in Turkish. |

| Report e-mails (the scheduled report's e-mail) | Rapor e-postaları | The kind "Reports" (Raporlar) of E-mail notifications since 0.9.20. |
| E-mail notifications (Profile section) | E-posta bildirimleri | NOTIF-01, 0.9.20. Levels: All "Tümü", Custom "Özel", Off "Kapalı"; "general setting" is "genel ayar", a project's "own setting" is "kendi ayarı". |
| Late scans (the kind of the late-scan warning) | Geç kalan taramalar | NOTIF-01; the project's own switch stays "Eskime uyarıları". |


## Added during RPT-02 part 1 (report formats)

| English | Turkish | Note |
|---|---|---|
| Format (of a report file) | Biçim | The radio group on the request forms and the report page. |
| CSV (finding list) | CSV (bulgu listesi) | The label of the CSV choice; the file is "CSV dosyası". |
| Report file | Rapor dosyası | Replaces "PDF" where the sentence is about any format (verification page, e-mail). |


## Added during RPT-02 part 3 (report file retention)

| English | Turkish | Note |
|---|---|---|
| Retention period / retention policy (of a report file) | Saklama süresi / saklama politikası | As "Retention" above; the setting is "Rapor dosyalarının saklanacağı gün". |
| File removed (a report whose bytes the retention job removed) | Dosya kaldırıldı | The row stays; never "silindi" (the report is not deleted). |

## Added during RPT-02 part 2 (the Word format)

| English | Turkish | Note |
|---|---|---|
| Word (DOCX) | Word (DOCX) | The label of the Word choice; the file is "Word dosyası". |
| Editable copy | Düzenlenebilir kopya | A Word file can be edited, so its checksum no longer matches once it is saved again. |

## Added during RPT-02 part 4 (scan metadata read afterwards)

| English | Turkish | Note |
|---|---|---|
| Read afterwards (scan details the backfill read from the stored scan file) | Sonradan okundu | "Taranan dosyadan sonradan okundu"; the date comes first: "<tarih> tarihinde …". |
| Source of the scan details | Tarama ayrıntılarının kaynağı | The row of the scan stream table that says it. |

## Added during RPT-03 (electronic seal of the scan reports)

| English | Turkish | Note |
|---|---|---|
| Electronic seal (of a report) | Elektronik mühür (e-mühür) | The organisation's seal on a PDF report; upper case on the PDF stamp: "ELEKTRONİK MÜHÜR". Never "e-imza" (that is a person's). |
| Sealed / not sealed | Mühürlü / mühürsüz | The chip on the report list and pages. |
| Seal (verb) | Mühürlemek | "Rapor mühürlenemedi". |
| Signing key (PKCS#12) | İmza anahtarı | As the minisign "Signing key" above; the file is "PKCS#12 dosyası". |
| Certificate fingerprint | Sertifika parmak izi | As "Fingerprint (of a key)"; "Sertifika parmak izi (SHA-256)". |
| Signer (the certificate's subject) | İmzalayan | |
| Time stamp / time stamp server (RFC 3161, TSA) | Zaman damgası / zaman damgası sunucusu | "TSA" kept in English after the Turkish name. |
| Qualified electronic seal | Nitelikli elektronik mühür | 5070 / eIDAS term; the seal here is not one. |
| Self-signed | Kendinden imzalı | Of a certificate. |
| Serial number (of a certificate) | Seri numarası | |
| Extended key usage (of a certificate) | Genişletilmiş anahtar kullanımı | As "Key usage" (anahtar kullanımı), the extension that names the purposes. |
| Key derivation rounds (of a PKCS#12 file) | Anahtar türetme turu | |

## Added during INT-09, part 2 (feed coverage on Connected features; proposed, awaiting approval)

| English | Turkish | Note |
|---|---|---|
| Comes from the intel feed / Planned for the intel feed / Outside the intel feed (the mark on a Connected features row) | İstihbarat beslemesinden gelir / İstihbarat beslemesine planlandı / İstihbarat beslemesi dışında | "istihbarat beslemesi" as in the EPSS and KEV rows; "besleme" alone in running text |
| Feed mode (an installation with the intel feed on; used in the docs and code, not as a label) | besleme modu | not shown on a page; the page says "İstihbarat beslemesi açık." |
| Section (of the feed) in "The feed's %(sections)s section" | bölüm | the section names (`package-versions`, `osv-scanner`) stay in English, as identifiers |

## Added during CPE-02-F3 (the feed's NVD and release digest sections)

| English | Turkish | Note |
|---|---|---|
| Release digest (a Maven release's file list with digests and declared dependencies, in the feed) | Sürüm digest'i | "digest" stays English, as for an image's or an archive's digest (above); "Özet" stays the e-mail digest. "Package release digests": "Paket sürüm digest'leri" |
| Numbering authority (CNA, the party that assigns and describes a CVE) | Numaralandırma yetkilisi (CNA) | "CNA" is kept in English like CVE and CPE |
| Reduced (NVD's records as the feed carries them, cut to what the application reads) | İndirgenmiş | "NVD'nin kaydının indirgenmiş kopyası"; never "özet" |
| CVE Terms of Use (the CVE Program's licence) | kept as published | a licence name, like "CWE Terms of Use" |

## Added during CPE-02-F4 (product history on the CPE check card, the product map on the readiness card; awaiting approval)

| English | Turkish | Note |
|---|---|---|
| Product history (what the advisories of NVD's other CVEs of the same product were tied to) | Ürün geçmişi | the plan's own word; context about the product, never evidence about the CVE ("bağlam, kanıt değil") |
| Product map (which CVEs NVD ties to each product, built from the feed's `nvd-cve` section and NVD uploads) | Ürün haritası | "NVD ürün haritası"; a map of products, not the "Eşleme" an administrator writes (part 14) |
| Context (about the product, not evidence about this CVE) | bağlam | "Ürün geçmişi ürün hakkında bağlamdır, bu CVE hakkında kanıt değildir" |
| Other ecosystems only / Same ecosystem / Several ecosystems (the readings) | Yalnız başka ekosistemler / Aynı ekosistem / Birden çok ekosistem | the readings `foreign_ecosystem`, `own_ecosystem`, `mixed` |

## Added during INT-09, part 9 (Dependency-Check from the scanner database volume; proposed, awaiting approval)

| English | Turkish | Note |
|---|---|---|
| Dependency-Check updater (the CronJob that builds Dependency-Check's database on the volume) | Dependency-Check güncelleyicisi | "güncelleyici, bir sonraki çalışmasında"; the tool's own `--updateonly` stays as is |
| Scanner database volume (`MANUAL_SCAN_SCANNER_DB_VOLUME`) | tarayıcı veritabanı volume'u | "volume" kept in English (Kubernetes terms, above) |
| Your own Maven registry profile (a Maven profile that is not public Maven Central) | kendi Maven depo profiliniz | "depo profili" as on the Package registries page; "Maven Central" stays English |
| Published suppressions (Dependency-Check's hosted false positive list) | yayımlanmış bastırmalar | "bastırma" as for a scanner's own ignore |
| NVD data feed files (NVD's JSON 2.0 feed, the `nvd-datafeed` section) | NVD veri beslemesi dosyaları | "besleme" here is NVD's own feed, the section name stays English |

## Added during INT-08, part 4 (the intel feed's registry front on the runner side; proposed, awaiting approval)

| English | Turkish | Note |
|---|---|---|
| Intel feed registry, the intel feed's registry (the OCI registry front on the feed address) | istihbarat beslemesi registry'si, istihbarat beslemesinin registry'si | "registry" kept for container registries (row "Registry (package)" above); "depo" stays the package registry |
| Pull token (a registry's token for pulling an image) | çekme token'ı | "token" kept in English, as for API tokens |
| Image pull (a node pulling an image) | imaj çekimi | "çekmek" as in "runner imajı çekilemedi" |
| Node (a Kubernetes node) | düğüm | |
| Timeout (a tool's, `MANUAL_SCAN_TRIVY_TIMEOUT`) | zaman aşımı | as in "İş zaman aşımı" |
| Rotate (a licence key in a Secret) | değiştirmek | "anahtarı değiştirmeyin" |

## Added during manual scan 07-2 (the build sandbox; proposed, awaiting approval)

| English | Turkish | Note |
|---|---|---|
| Build sandbox | derleme korumalı alanı | from the "Sandbox" row; its image: "derleme korumalı alanı imajı" |
| Build resolution (the sandbox's account of the modules it resolved) | bağımlılık çözme | "çözmek" as the existing sentence has it ("bağımlılıklarını ... Maven Central'dan çözerdi"); a module "çözüldü" / "çözülemedi" |
| Module (a Maven or Gradle module) | modül | |
| Build volume (the sandbox's `/build` emptyDir) | derleme birimi | its limit: "Derleme birimi boyut sınırı" |

## Added during MS-07-F1 (sibling stubs checked against the registry; organizer default 2026-10-11, awaiting the organizer's approval)

| English | Turkish | Note |
|---|---|---|
| Coordinates (a Maven artifact's group, name and version) | koordinatlar | "yapıtın koordinatları"; the coordinates themselves stay as written (`group:name:version`) |
| Placeholder (the empty stub the sandbox writes for a module of the repository) | yer tutucu | "yer tutucu kullanıldı"; not "taslak", which is the plan's word for the same thing |
| Published artifact (the registry's own jar for a coordinate) | yayımlanmış yapıt | "yapıt" as in the ADV-15 row; "yayımlanmış" as in "yayımlanmış sürüm" |

## Added during DOCS-INFRA-01 (the user guide and its Help entry point; approved by the user 2026-10-10)

| English | Turkish | Note |
|---|---|---|
| Help (the top bar entry that opens the user guide) | Yardım | the button's title; "Help for this page" (DOCS-INFRA-03) is "Bu sayfanın yardımı" |
| User guide (the documentation served under /docs/) | Kullanıcı rehberi | "rehber", as for the OWASP guide pages |

## Added during DOCS-INFRA-03 (links from the dashboard into the user guide; organizer default 2026-10-10, awaiting the organizer's approval)

| English | Turkish | Note |
|---|---|---|
| Help for this page (the top bar Help button's title) | Bu sayfanın yardımı | the plan's wording; replaces the plain "Help" title, whose entry above stays for the guide's own pages |
| Read more in the guide (a What's new entry's link to the user guide) | Rehberde okuyun | "rehber" as in "Kullanıcı rehberi"; imperative, as the other links ("Sayfaya git") |
| Learn more (a hint card's link to the user guide) | Daha fazla bilgi | not "Daha fazlası", which is the CI wizard's "Read more" |

## Added during CIGEN-04 part 2 (the instructions file for a coding agent; approved by the user 2026-10-10)

| English | Turkish | Note |
|---|---|---|
| AI coding agent (Claude Code, Cursor, Copilot and the like) | yapay zekâ kodlama ajanı | approved by the user 2026-10-10. A different thing from a CI "agent", which stays English (above); "ajan" alone is fine once the sentence has said what it is: "ajanınız" |
| Use it with your AI coding agent | Yapay zekâ kodlama ajanınızla kullanın | the card's heading |
| Download .md | .md indir | the file is Markdown; the button next to Copy ("Kopyala") |

## Added during INTG-12 part A (rules that open issues automatically)

| English | Turkish | Note |
|---|---|---|
| Issue rule / Automatic issues (a rule that opens tracker issues for the findings it matches) | Issue kuralı / Otomatik issue'lar | "issue" stays as GitLab's own term (see "Issue (GitLab)"); "kural" as in "Otomatik risk kuralları" |
| Live (a rule's mode, against Dry run) | Canlı | "Deneme çalıştırması" stays the dry run (above) |
| Daily limit (the most issues a rule opens in a day) | Günlük sınır | |
| Dry-run decision / would create (what a rule in dry run records) | Deneme kararı / açardı | |

## Added during INTG-12 part B (the screens for issue rules; terms approved by the organizer from the part 0 mock's questions)

| English | Turkish | Note |
|---|---|---|
| Dry run (a rule's mode, the chip) | Deneme çalıştırması | the existing term; part A's "Canlı" is its pair ("Live") |
| Go live (switch a rule from dry run to live) | Canlıya al | the button and its confirmation: "Canlıya almak onay ister" |
| Grouping (one issue per component version) | Gruplama | the form's choice; refused until INTG-12 part C |
| Evaluate again (clear a rule's decisions so it looks at its findings afresh) | Yeniden değerlendir | |
| Exclude / Allow (automatic issues for one finding) | Hariç tut / İzin ver | the verbs; the buttons say "Otomatik issue açma" ("Don't open issues automatically") and "Otomatik issue’ya izin ver" |
| Checked again at the next run (findings a rule looks at again, no decision recorded) | yeniden bakılır | "Sonraki çalışmada yeniden bakılacak" is the card's heading |
| Decision (what a rule decided about one finding) | Karar | "Kararlar" is the list; the reasons are sentences, never the stored code |
| Product rule (the English UI says "Product" for the portfolio, user decision 2026-10-09) | Ürün kuralı | the part 0 mock said "Portfolio" / "Portföy"; the organizer follows "Product (portfolio)" → "Ürün" |

## Added during PROD-05 (trial licence and licence limits; pending the organizer's approval)

| English | Turkish | Note |
|---|---|---|
| Trial (licence kind) | Deneme | "Deneme lisansı", "Deneme süresi sona erdi"; the dry run stays "Deneme çalıştırması" |
| Subscription (licence kind) | Abonelik | |
| Sign out (the licence page) | Çıkış yap | as the glossary's "Logout" |
| Limit (what a licence allows) | sınır | "sınır yok"; the count of a limit is "sayım" |

## Added during PROD-05-F (fetching the licence with the key, the clock check; pending the organizer's approval)

| English | Turkish | Note |
|---|---|---|
| Clock (of the server) | saat | "Sunucunun saati"; "tarih ve saat" only where both are meant |
| Get (a licence from the feed service) | getirmek | "Lisansı getir"; "kurmak" stays for installing the file |
| Feed service address | Besleme hizmeti adresi | as the glossary's "Besleme hizmeti" |

## Added during FEED-ENRICH-01 (parts 3 and 5)

| English | Turkish | Note |
|---|---|---|
| Advisory enrichment | Güvenlik duyurusu zenginleştirmesi | the feed section and the facts it adds to the advisory records (CPE bridges, aliases, derived fix versions) |
| CPE bridge | CPE köprüsü | a feed enrichment fact that links a CPE product to an advisory package (ADV-28 / FEED-ENRICH-01-F1) |
| Package alias | Paket takma adı | another name of the same package named by the feed enrichment |

## Added during PROD-02-F2-4 (Semgrep rule source; terms from the existing catalogue, no new Turkish term)
| English | Turkish | Note |
|---|---|---|
| Semgrep Registry rules (the switch) | Semgrep Registry kuralları | "Semgrep Registry" stays in English (product name); the setting's label |
| Rule source (which rules a scan used) | Kural kaynağı | the line on the scan page and in a failed task's errors |
| Bundled open rules (the default) | gömülü açık kurallar | the existing term from AIR-08 |

## Added during INT-06 part G (the included AI service, the AI gateway as an AI review provider; awaiting approval)

| English | Turkish | Note |
|---|---|---|
| Included AI service (AI review through the subscription's gateway) | Dahil AI hizmeti | "Dahil" as in the licence's included rights; the catalog says "AI incelemesi" for AI review, so "AI" stays |
| Gateway (the subscription's AI gateway on the feed host) | Ağ geçidi | "Ağ geçidi lisans anahtarını kabul etmedi"; never the English word alone in a sentence |
| Data notice (what an administrator accepts before the service is used) | Veri bildirimi | "Veri bildirimini okuyun"; versioned |
| Sub-processor / Data processing agreement | Alt işleyici / Veri işleme sözleşmesi | the usual Turkish data protection terms |
| Fair use ceiling (the gateway's daily limit per customer) | Adil kullanım üst sınırı | |
| Model provider (the company that runs the language model) | Model sağlayıcı | "Sağlayıcı" alone is an AI review provider (OpenRouter, Google AI Studio) |
| Code excerpt (the lines of source code sent with a review) | Kod parçası | |

## Added during INT-06 part H (the included AI service card on the AI Review tab; awaiting approval)

| English | Turkish | Note |
|---|---|---|
| Test the connection (the card's button) | Bağlantıyı test et | as the existing "Test Connection"; the gateway's own refusal sentences keep "sınanamadı" from part G |
| Last known usage (the gateway's review count, limit, period) | Bilinen son kullanım | the figures are remembered for a minute only |
| Paused until (the service waits for its limit or licence) | … tarihine kadar duraklatıldı | "Duraklatıldı" as in Job Health |
## Added during K8S-1 A5 (the scanner data updater's last success on readiness and Job Health)
| English | Turkish | Note |
|---|---|---|
| Scanner data updater (the CronJob that fills the scanner database volume) | tarayıcı verisi güncelleyicisi | `CronJob` stays in English (Kubernetes name), like the Dependency-Check updater above |
| Updating (the updater's last success is recent) | Güncelleniyor | the Job Health card's state |
| Never succeeded / Suspended | Hiç başarılı olmadı / Askıda | CronJob `suspend` |
## Added during CVP-09 part 2 (the CWE page, `/cwe/<n>`)
| English | Turkish | Note |
|---|---|---|
| CWE definition | CWE tanımı | the catalogue's text; the name and description stay MITRE's English (`lang="en"`) |
| Bundled catalogue | Paketli katalog | the MITRE CWE catalogue that ships with the release |
| Not in the bundled catalogue | Paketli katalogda yok | the fallback page of a number that findings carry but the catalogue lacks |
| Weakness / Category / View (CWE kind) | Zayıflık / Kategori / Görünüm | `pgettext('CWE kind', …)` |
| Pillar / Class / Base / Variant / Compound (CWE abstraction) | Sütun / Sınıf / Temel / Varyant / Bileşik | chip labels; the concept "Base weakness" is "Temel zayıflık" |
| Stable / Draft / Incomplete / Deprecated / Obsolete (CWE status) | Kararlı / Taslak / Eksik / Kullanımdan kaldırıldı / Eskimiş | `pgettext('CWE status', …)` |
## Added during MS-07C (the image registry credential of Trivy Image scans; proposed, awaiting approval)
| English | Turkish | Note |
|---|---|---|
| Container image registry (OCI) (a Package Registries ecosystem; a registry an image is pulled from) | Kapsayıcı imaj registry'si (OCI) | "registry" kept for container registries (row "Registry (package)" above); "depo" stays the package registry |
| Image registry profile (a profile of that ecosystem) | imaj registry profili | "depo profili" is the package source (row "Registry profile" above) |
| The registry did not serve the image (the failed scan's sentence) | Registry imajı sunmadı | with the registry host only |
## Added during CPE-EXTRAS-02 (the pip extras CPE rule; proposed, awaiting approval)
| English | Turkish | Note |
|---|---|---|
| Pip extras name (the `[smb,s3]` part of a requirement, PEP 508) | pip extras adı | "extras" kept in English, as pip and PEP 508 write it |
| Made up (a CPE Dependency-Check built from a name that is not the package) | uydurulmuş | "bir pip extras adından uydurulmuş CPE" |
## Added during INV-03 (internal advisories; approved by the organizer, 2026-10-23)
| English | Turkish | Note |
|---|---|---|
| Internal advisory (an advisory the security team writes itself, `INT-<id>`) | kurum içi güvenlik duyurusu | "Kurum içi" as for the data classification; "Güvenlik duyurusu" as for Advisory |
| Publish / Withdraw (an internal advisory) | yayımlamak / geri çekmek | "yayımlamak" as in "Yayımcı"; a withdrawn one is "geri çekilmiş" |
| Draft (an internal advisory not yet published) | taslak | as for the CWE status "Draft" |
| Affected package (a row of an internal advisory) | etkilenen paket | "paket" for software packages |
| Version range (vulnerable range) | sürüm aralığı | |

## Added during CIH-01 (CI upload health; started on the plan's recommendations, 2026-10-23)
| English | Turkish | Note |
|---|---|---|
| CI upload health (page: per project and scanner, the last accepted upload and the refusals) | CI yükleme sağlığı | "Upload health" is "Yükleme sağlığı" |
| Refused upload / Last refusal | reddedilen yükleme / son ret | "Reddedilen" as in "Reddedilen yüklemeler" on Operations |
| Stale after N days | N gün sonra eskimiş sayılır | "Stale" is "Eskimiş" |
| Unknown scanner (a refusal whose scan_type matches no scanner) | bilinmeyen tarayıcı | |

## Added with SCANCFG-01 phase 4 (saved scan definitions; proposed, awaiting approval)

| English | Turkish | Note |
|---|---|---|
| Scan definition (a project's saved scanner configuration) | tarama tanımı | "Tarama tanımları", "Kayıtlı tanım kullan"; "tanım", not "profil" or "şablon" (a CI template is "şablon") |
| Extra arguments (a definition's own command-line flags) | ek argümanlar | one per line; a refusal names the position ("Ek argüman 3") and the flag, never the value |
| Use saved definition (the run and schedule forms' picker) | Kayıtlı tanım kullan | |
| Scan template / product template (SCANCFG-02: a Product's scan definition that every Project of it inherits) | tarama şablonu / ürün şablonu | the Product's own definition, written once; a Project "overrides" it (Üstüne yaz), "turns it off here" (Burada kapat) or "turns it on again" (Yeniden aç). The label in a picker or a report is "ad (ürün şablonu)". "Şablon" here is not the CI template |
| Revision / History (of a scan definition) | sürüm / geçmiş | "Sürüm 3": the definition's own version number, not a software release |
| Product template (a scan definition written once on a Product and inherited by its Projects; SCANCFG-02) | ürün şablonu | "(ürün şablonu)", "ci-default v3 (ürün şablonu)"; "ürün" is the Product level, so a Project's own definition is never called "şablon" |

## Added with ONB-01 part 1 (the Add a Project step by step wizard; proposed, awaiting approval)

| English | Turkish | Note |
|---|---|---|
| Add a Project step by step (the setup wizard) | Adım adım Proje ekle | "Onboarding" alone is a stream's first import |
| Scan token (an API token with the `scan` scope) | tarama token'ı | "token" kept; the scope name `scan` is not translated |
| CI snippet (the one CI job the wizard writes) | CI parçası | |

## I18N-13 owner decisions (2026-10-23)
| English | Turkish | Note |
|---|---|---|
| Advisory | güvenlik duyurusu | stays Turkish |
| Issue tracker | issue takip sistemi (kısaca takip sistemi) | not "tracker" |
| Manual (scan, finding) | manuel | "manuel tarama", "manuel bulgu"; not "elle" |
| Run (noun) | çalıştırma | not "koşu" |
| Actor (audit column) | Yapan | not "Aktör" |
| Access denied prefix | (none) | the "Erişim reddedildi:" prefix is dropped; the sentence says what is not allowed |
| Click a button (user guide) | "**Kaydet**'e tıklayın" | not "düğmesini seçin" |
| Branch | branch | not "dal"; "tag" likewise stays |
| Style | docs/i18n-style-tr.md | the voice and sentence rules for every Turkish string and page |

## Added with NAV-01 part 2 (sidebar sections; started on the plan's recommendations, 2026-10-23)
| English | Turkish | Note |
|---|---|---|
| Work (sidebar section: My Security, the queues, Findings) | Çalışma | K7 (a); not in the glossary before, the owner may change it. Not "Çalışma alanı" (that is Workbench) |
| Operations metrics (the metrics page; was "Operations" under Metrics) | Operasyon metrikleri | the sidebar section "Operations" stays "Operasyon" |
| Parsers (settings page; was "Universal parsers") | Ayrıştırıcılar | K8 |
| Connections (integration connections; was "Integrations" under Administration) | Bağlantılar | |

## Added with MS-07C-SEL (choosing the image registry login on Run scan; owner decision 2026-10-24)
| English | Turkish | Note |
|---|---|---|
| Registry login (the private image registry login an image scan uses; a Container image registry (OCI) profile) | Registry girişi | owner brief 2026-10-24; "registry" kept for container registries (row "Registry (package)") |
| No login (the choice to pull an image without a registry login) | Girişsiz | |
| Which Projects may use this login / Every Project / Only the Products and Projects below | Bu girişi hangi Projeler kullanabilir / Her Proje / Yalnız aşağıdaki Ürünler ve Projeler | Project = Proje, Product = Ürün |


## Added with DERIVED-CARD-01 (kind badges and provenance)

| English | Turkish | Notes |
|---|---|---|
| Derived finding | Türetilmiş bulgu | A finding opened by package relocation, the absent-package rule or Inventory Watch; existing catalogue term. |
| Package relocation | Paket taşıma | The CVE is tracked on the package the advisory names. |
| CNA signal | CNA sinyali | Inventory Watch evidence from CNA affected data and an approved package mapping; no fix is inferred. |
| Why this finding exists | Bu bulgu neden var? | The finding-page provenance card. |

## Added during READINESS-DB-01

| English | Turkish | Note |
|---|---|---|
| Database age at scan | Tarama anındaki veritabanı yaşı | Elapsed time from database date to the completed scan; never time since the scan. |

## Added during DERIVED-EVIDENCE-01

| English | Turkish | Note |
|---|---|---|
| Version inferred · unverified | Sürüm çıkarımlı · doğrulanmadı | Plain same-group version assumption; no evidence of installed presence. |
| Current package presence | Paketin güncel varlığı | Scanner silence leaves presence unknown. |

## Added with TERM-01 (no "hidden" for security data; owner decision delegated to the organizer, 2026-11-04)

| English | Turkish | Note |
|---|---|---|
| excluded (by policy) / redacted (a value removed or masked) / not shown, filtered out (a filter or view) | kapsam dışı bırakılan / maskelendi / gösterilmiyor | "hidden" / "gizli" is never used for findings, vulnerability categories, scan results or sensitive values. Pure UI elements (hints, panels) may keep "hidden". "Secret" as a finding type stays "Gizli bilgi". |
