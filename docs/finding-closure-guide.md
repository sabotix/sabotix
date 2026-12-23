# Zafiyet Kapatma Rehberi — CI/API ile rapor yükleme

> **Doğrulama:** 2026-09-29, kod üzerinden (FDI-13). Referans ağaç: `2c1b747` (dev, 0.7.3). v3 ve `scan_scope`
> `3708456` ile production'da; bu belgede anlatılan her davranış production'da.
>
> Kaynaklar: `routes/api_v2.py`, `services/import_service.py`, `services/dedup_service.py`,
> `services/parsers/*`, `services/finding_state_service.py`, `services/threat_intel_service.py`.
> İlgili dokümanlar: `docs/scan-stream-identity.md`, `docs/import-api-response.md`.

---

## Bölüm A — Rapor yükleyenler için

### A0. v3 — yeni entegrasyonlar için

`POST /api/v3/import-scan/` production'da (`3708456`). Alan isimleri doğal anlamlarıyla çalışır
(`product_name` = Product, `project_name` = Project, `environment` = Environment), hatalı bir alan sessizce yutulmaz,
yanıt bir yüklemenin neden hiçbir şey kapatmadığını `close.skipped_reason` ile söyler. `POST
/api/v3/import-scan/preflight/` yüklemeden önce isteğin hangi akışa düşeceğini gösterir. Referans ve v2 → v3 eşlemesi:
[docs/import-api-v3.md](import-api-v3.md). Bu bölümün geri kalanı v2 içindir; v2 çalışmaya devam ediyor.

### A1. Beş kural

1. **Kapatma istiyorsan `/api/v2/reimport-scan/` kullan.** `/api/v2/import-scan/` hiçbir finding'i kapatmaz. Yeni bulgu ekler, eşleşen kapalı bulguyu yeniden açabilir, ama raporda olmayanı kapatmaz.
2. **Kimlik alanlarını her koşuda birebir aynı gönder:** `product_name`, `project_name`, `scan_type`, `test_title`, `service`. Birini değiştirirsen yeni bir akış (stream) başlar, eski akıştaki açık bulgular bir daha hiçbir tarama tarafından kapatılamaz.
3. **`build_id` olarak tamsayı pipeline numarasını gönder** (`$CI_PIPELINE_ID`), yanına `commit_hash`. Aynı gün aynı akışa ikinci kez yüklenen bir rapor, sırası kanıtlanamazsa hiçbir şey kapatmaz.
4. **Trivy için `scan_scope` gönder** (`vuln`, `vuln,secret` … — Trivy'ye verdiğin `--scanners` değeriyle aynı). Göndermezsen v2 hangi taramaların koştuğunu rapordan tahmin eder: raporda lisans bulgusu ya da lisans sonucu yoksa, Trivy'nin varsayılan koşusu (`vuln,secret`) yapılmış sayılır. Böyle temiz bir rapor zafiyet ve secret bulgularını kapatır, lisans bulgularını kapatmaz. Sadece lisans ya da sadece secret tarayan bir iş varsayılan koşudan ayırt edilemez; bu işler `scan_scope` göndermeli. Dikkat:
   - **Boş gönderme.** `-F scan_scope=""` "hiçbir sınıf" beyanıdır ve hiçbir şey kapatmaz; alanı hiç göndermemekle aynı şey değildir.
   - Tanınmayan değerler v2'de yok sayılır ve log'a yazılır (kapatılanı daraltır, hiçbir zaman genişletmez); yalnız tanınmayan değerlerden oluşan bir kapsam hiçbir şey kapatmaz. v3 bunları 422 ile reddeder.
   - **Kapsam, tekrar deneme (idempotency) anahtarının parçasıdır.** Aynı dosya + `commit_hash` + `build_id` farklı bir `scan_scope` ile yeniden gönderilirse ayrı bir işlem sayılır ve kendi kapatmasını yapar; aynı sınıfların farklı sırası aynı işlemdir. Gönderilmemiş kapsam ile boş kapsam da ayrı işlemlerdir (`tests/test_fdi_scope_probes.py`).
   - v3'te Trivy + `close_old_findings=true` için zorunlu; Trivy dışındaki bir tarayıcıda gönderilirse v3 422 döner.
5. **Yanıtı oku, sadece HTTP koduna bakma.** `scan_status`, `stream_created`, `statistics.closed` ve `warnings` sana raporun ne yaptığını söyler (bkz. A4).

### A2. Form alanları ve anlamları

Form alanlarının isimleri DefectDojo uyumluluğu için eski haliyle duruyor, UI'daki karşılıkları farklı. İsimler
yanıltıcı: `product_name` bir Project'i, `project_name` bir Environment'ı gösterir. Doğal isimli sözleşme `/api/v3/`'te
(A0). v2 bu tablodaki anlamlarla çalışmaya devam eder.

| Form alanı | UI'daki karşılığı | Akış kimliğine girer mi? | Not |
|---|---|---|---|
| `product_type_name` | **Product** (portföy, ör. `contoso`) | Hayır | Opsiyonel. Verilirse Project bu portföye bağlanır. Project ya da portföy satırıyla sınırlı bir token, projeyi yalnız kendi yetkisi olan bir portföye taşıyabilir; token ayrıca projenin **bugünkü** portföyünü de kapsamalıdır (o Product için bir satır ya da tüm-projeler token'ı; yalnız Project satırı yetmez). Aksi halde yanıt 403'tür (ikinci durumun upload-rejection kodu `project_move_out`) ve proje yerinde kalır. Portföysüz bir Project'te yalnız hedef belirleyicidir. |
| `product_name` | **Project** (ör. `contoso-anomaly-engine`) | **Evet** (Environment'ı belirler) | Zorunlu. UI'da yeniden adlandırılan Project eski adla da bulunur. |
| `project_name` veya `engagement_name` | **Environment** (ör. `Tag Release`) | **Evet** → `environment_id` | Zorunlu. Project altında bu isimde Environment yoksa oluşturulur. |
| `environment` | — | Hayır | Eski `DD_ENV` alanı. **Yok sayılır**, sadece debug log'a yazılır. |
| `scan_type` | Tarayıcı | **Evet** → `scan_tool_id` | Zorunlu, büyük/küçük harf duyarlı, desteklenen listeden biri olmalı (A5). |
| `test_title` | Test başlığı | **Evet** | `close_old_findings=true` iken zorunlu. |
| `service` | Servis | **Evet** | `close_old_findings=true` iken zorunlu. |
| `branch_tag` | Branch/tag | **Hayır** | Sadece kayıt amaçlı. Akışları ayırmaz (bkz. A3 uyarısı). |
| `build_id` | — | Hayır | Aynı günkü koşuları sıralamak için. **Tamsayı** olmalı. |
| `commit_hash` | — | Hayır | `build_id` ile birlikte tekrar deneme (retry) algılamasını sağlar. |
| `scan_scope` | — | Hayır (tekrar deneme anahtarına girer) | Bu koşunun hangi bulgu sınıflarını kapatabileceği; `--scanners` ile aynı. Boş değer hiçbir şey kapatmaz (A1-4). v3'te Trivy + kapatma için zorunlu. |
| `close_old_findings` | — | — | Varsayılan **`true`**. |
| `do_not_reactivate` | — | — | Varsayılan `false`. `true` ise raporda tekrar görülen kapalı bulgu açılmaz. |
| `minimum_severity` | — | — | Altındaki bulgular yazılmaz ama "görüldü" sayılır, yani kapatılmaz. |
| `verified` | — | — | Varsayılan `false`. |
| `scan_date` | — | — | Kabul edilir ama **kullanılmaz**; tarama tarihi sunucunun bugünkü tarihidir. |
| `tags`, `version`, `source_code_management_uri` | — | Hayır | Bilgi amaçlı. |

**Akış (scan stream) = `(environment_id, scan_tool_id, test_title, service)`.** `environment_id`, `product_name` + `project_name` çiftinden çıkar. Kapatma yalnızca bu dördü birebir eşleşen testlerin bulgularına bakar.

### A3. Önerilen GitLab CI adımı

```yaml
trivy-container-scan:
  stage: security
  script:
    # --scanners ile scan_scope AYNI olmalı
    - trivy image --scanners vuln,secret --format json -o trivy-report.json "$IMAGE"
    - |
      curl --fail-with-body -sS -X POST "${SECOPS_URL}/api/v2/reimport-scan/" \
        -H "Authorization: Token ${SECOPS_API_TOKEN}" \
        -F product_type_name="contoso" \
        -F product_name="contoso-anomaly-engine" \
        -F project_name="Tag Release" \
        -F scan_type="Trivy Scan" \
        -F test_title="Trivy Container Scan" \
        -F service="anomaly-engine" \
        -F scan_scope="vuln,secret" \
        -F branch_tag="${CI_COMMIT_REF_NAME}" \
        -F commit_hash="${CI_COMMIT_SHA}" \
        -F build_id="${CI_PIPELINE_ID}" \
        -F close_old_findings=true \
        -F file=@trivy-report.json \
        -o secops-response.json
    - |
      jq '{scan_status, stream_label, stream_created, statistics: {new: .statistics.new, closed: .statistics.closed, reactivated: .statistics.reactivated}, warnings}' secops-response.json
      if [ "$(jq -r .stream_created secops-response.json)" = "true" ]; then
        echo "UYARI: Yeni bir scan stream açıldı. İlk yükleme değilse test_title/service/scan_type/project_name değişmiş olabilir."
      fi
```

- Token'ın `import` yetkisi olmalı. `Authorization: Token …`, `Authorization: Bearer …` veya `X-API-Key: …` kabul edilir.
- `test_title` ve `service` değerlerini paylaşılan bir CI şablonunda sabitle. Şablondaki bir değişiklik o şablonu kullanan her projede akışı aynı anda böler.
- **Branch'ler akışı ayırmaz, ayrım Environment ile yapılır.** Feature bazlı geliştirmede farklı branch'lerin aynı Environment'a yüklemesi beklenen durum; o akışta durumu en son yetkili rapor belirler. Bir branch'te düzeltilmiş bulgu, düzeltmeyi henüz almamış başka bir branch'in raporuyla tekrar açılabilir. Ayrı bir yaşam döngüsü gereken ortam için ayrı bir Environment (`project_name`) kullan.
- Aynı Environment'ta aynı tarayıcıyla iki farklı tarama (ör. container ve kaynak kod) yapıyorsan `test_title` ile ayır: `Trivy Container Scan`, `Trivy Code Scan`. Bunlar ayrı akış olmalı, olur da.

### A4. Yanıtı okumak

| Alan | Ne söyler |
|---|---|
| HTTP `201` | İşlendi. Kapatma olup olmadığını aşağıdaki alanlardan oku. |
| `scan_status` | `ok`: rapor geçerli ve tamamlanmış. `incomplete` / `unknown`: rapor işlendi ama **kapatma yetkisi yok**. `format_invalid` (HTTP 422): rapor bu tarayıcının biçiminde değil, hiçbir şey yazılmadı ve kapatılmadı. |
| `diagnostics` | Ayrıştırıcının rapor hakkındaki notları (ör. `empty Gitleaks array carries no run metadata`). |
| `stream_label`, `scan_stream` | Bu yüklemenin hangi akışa düştüğü. |
| `stream_created` | `true` ise bu akışa ilk yükleme. İlk yükleme değilse kimlik alanlarından biri değişmiştir. |
| `statistics.new / closed / reactivated / untouched` | Bu yüklemenin bulgu sayıları. |
| `idempotent_replay` | `true` ise aynı commit + build + dosya + seçenekler (`scan_scope` dahil) daha önce yüklenmiş. Eski sonuç döndü, hiçbir durum değişmedi. |
| `warnings`, `ignored_fields` | Tanınmayan alanlar ve eksik akış kimliği uyarıları. |

Hata kodları: `400` eksik zorunlu alan, bilinmeyen `scan_type` veya okunamayan dosya. `401`/`403` token yok ya da `import` yetkisi yok. `422` `close_old_findings=true` iken `test_title`/`service` eksik, rapor biçimi geçersiz ya da boyut/bulgu sınırı aşıldı. `429` çok fazla başarısız kimlik doğrulama. `500` beklenmeyen hata (yanıttaki `correlation_id` ile bize ulaş). Proje dışlama politikası da ayrı bir hata döndürür.

### A5. `scan_type` değerleri ve kapatma yetkisi

`scan_type` birebir şu listeden olmalı. Liste dışı bir değer, aynı isimde aktif bir özel ayrıştırıcı tanımı yoksa `400 Unknown scan type` döner.

| `scan_type` | Tarayıcı kaydı (akış) | Temiz rapor kapatır mı? |
|---|---|---|
| `Trivy Scan` | `Trivy Scan` | Envelope'lu raporda evet. Yalnız taranan sınıfları: `scan_scope`, verilmezse rapordan tahmin (lisans kanıtı yoksa `vuln,secret`). Temiz bir hedef (yalnız `Target`, `Class` ve `Type`; Trivy boş dizileri yazmaz) taranmış sayılır (PARSE-04). `trivy k8s` raporu (PARSE-12): yalnız Trivy her kaynağı taradıysa kapatır; `Error`'lu bir kaynak varsa ya da rapor `--report summary` ise hiçbir şey kapatmaz. `scan_scope` verilmezse (v2) bir k8s raporu `vuln`'u yalnız en az bir imaj sonucu (`os-pkgs`/`lang-pkgs`) varsa kapsar: `--skip-images` ya da yalnız config koşusu açıkları kapatmaz. |
| `Semgrep`, `Semgrep Scan`, `Semgrep SARIF` | Hepsi `Semgrep` (aynı akış) | Evet. `results` dizisi olmayan veya `executionSuccessful=false` olan run hariç. |
| `SARIF` | İçindeki araç adı (Semgrep ise `Semgrep`) | Aynı SARIF kuralları. |
| `Snyk Scan` | `Snyk Scan` | `vulnerabilities` dizisi ve Snyk proje üst verisi (`ok`, `projectName` ya da `packageManager`) varsa evet. `identifiers`'ı liste olan rapor (GitLab) Snyk sayılmaz. |
| `ZAP Scan` | `ZAP Scan` | En az bir `<site>` taranmışsa evet. |
| `Dependency Check Scan` | `Dependency Check Scan` | En az bir dependency analiz edildiyse evet. JSON raporda Dependency-Check başlığı (`reportSchema`, `scanInfo` ya da `projectInfo`) ya da her dependency'de `fileName` olmalı; yoksa (ör. pip-audit çıktısı) rapor reddedilir. |
| `CycloneDX SBOM` | `CycloneDX SBOM` | Geçerli ve tamamlanmış SBOM'da evet. |
| `OSV Scan`, `OSV-Scanner` | **İki ayrı kayıt** | Evet. İkisini karıştırma, farklı akış olurlar. |
| `Fortify Scan`, `Fortify`, `Fortify (FPR)` | **Üç ayrı kayıt** | `<Build>`/`<EngineData>` varsa evet. Birini seç, hep onu kullan. |
| `Gitleaks Scan` | `Gitleaks Scan` | **Hayır.** Temiz Gitleaks çıktısı `[]` ve koşunun bittiğini kanıtlamaz; eski secret bulguları kapanmaz. |
| `Trufflehog Scan` | `Trufflehog Scan` | **Hayır, hiçbir zaman.** Trufflehog temiz koşuda da çöken koşuda da hiçbir şey yazmaz; hiçbir rapor koşunun bittiğini kanıtlamaz. Trufflehog satırı içermeyen rapor reddedilir (422). |
| `Semgrep JSON Report` | `Semgrep JSON Report` | `paths` bloğu varsa ve `level: error` hata yoksa evet (`warn` tek dosyanın okunamadığıdır, kapatmayı engellemez). |
| `Bandit Scan` | `Bandit Scan` | `metrics._totals` varsa ve `errors` boşsa evet; Bandit'in okuyamadığı dosya varsa hayır. |
| `Gosec Scanner` | `Gosec Scanner` | `Stats` varsa ve `Golang errors` boşsa evet. |
| `SonarQube Scan`, `SonarQube Scan detailed` | `SonarQube Scan` | sonar-report JSON'da evet. Web API dökümünde yalnız tek sayfalık ve hem `issues` hem `hotspots` içeren dosyada; yalnız biri varsa hayır (ikisi aynı akışı paylaşır). |
| `Anchore Grype` | `Anchore Grype` | Grype'ın `descriptor` bloğu varsa evet (`matches: []` temiz koşudur). |
| `NPM Audit v7+ Scan` | `NPM Audit v7+ Scan` | `metadata` özeti varsa evet. npm'in hata çıktısı (`{"error": …}`) `incomplete` kaydedilir; npm 6 çıktısı reddedilir. |
| `pip-audit Scan` | `pip-audit Scan` | En az bir bağımlılık denetlendiyse evet. Denetlenemeyenler (`skip_reason`) `diagnostics`'te adıyla yazılır. |
| `GitLab SAST Report`, `GitLab Dependency Scanning Report`, `GitLab Container Scan`, `GitLab Secret Detection Report`, `GitLab DAST Report` | **Beş ayrı kayıt** (rapor türü başına) | `scan.status: success` ise evet; `failure` `incomplete` kaydedilir. `scan` nesnesi olmayan eski rapor (şema < 15) okunur ama kapatmaz. Başka türün raporu (ör. SAST raporu `GitLab DAST Report` olarak) reddedilir ve doğru `scan_type`'ı söyler. |
| `Checkov Scan` | `Checkov Scan` | Her framework'ün `summary`'si varsa, `parsing_errors` 0 ise ve en az bir kontrol değerlendirildiyse evet. Checkov'un okuyamadığı dosya varsa hayır. |
| `KICS Scan` | `KICS Scan` | `files_scanned` > 0 ve `files_failed_to_scan`, `queries_failed_to_execute` 0 ise evet. |
| `Nuclei Scan` | `Nuclei Scan` | **Hayır, hiçbir zaman.** JSON Lines'ta koşu kaydı yok; yarıda kalmış bir koşu kısa bir temiz koşudan ayırt edilemez. Boş dosya temiz koşu olarak kabul edilir ama kapatmaz. |
| `Burp Scan` | `Burp Scan` | **Hayır, hiçbir zaman.** XML dışa aktarımı, dışa aktarılmak üzere seçilen issue'lardır, taramanın tamamı değil. |
| `Tenable Scan` | `Tenable Scan` | Her host'ta `HOST_END` varsa evet. `HOST_END`'i olmayan host (durdurulmuş tarama) varsa `incomplete`, kapatmaz. |
| `OpenVAS Parser`, `OpenVAS Parser v2` | `OpenVAS Parser` (v2 takma addır) | `scan_run_status` `Done` ise evet; başka bir durum `incomplete`, durum yoksa kapatmaz. |
| `Snyk Code Scan` | `Snyk Code Scan` (`scan_type=SARIF` ve `SnykCode` sürücüsü de buraya çözülür) | Evet. Snyk'in ayrıştıramadığı dosya varsa (koşunun `coverage`'ında `FAILED_PARSING`) ya da hiç dosya analiz edilmediyse `unknown`, kapatmaz. Sürücüsü `SnykCode` olmayan SARIF reddedilir (422). |
| Özel ayrıştırıcı (Config'den tanımlı) | Tanım adı | **Hayır.** Özel ayrıştırıcılar koşunun bittiğini doğrulayamaz, hiçbir zaman kapatmaz. |

### A6. "Neden kapanmadı?" kontrol listesi

| Belirti | Olası neden | Ne yapmalı |
|---|---|---|
| `statistics.closed = 0`, düzeltilmiş olması gereken bulgu açık | `/import-scan/` kullanıldı | `/reimport-scan/` kullan. |
| `stream_created: true` (ilk yükleme değil) | `test_title`, `service`, `scan_type` veya `project_name` değişti | Eski değere dön. Değişiklik bilinçliyse Config → Scan streams'ten eski akışı yenisine taşı (adopt). Belirgin durumlarda sistem bunu kendi de yapar. |
| `scan_status: incomplete` / `unknown` | Rapor tamamlandığını kanıtlamıyor (boş Gitleaks, `results`'sız SARIF, envelope'suz Trivy, özel ayrıştırıcı…) | Tarayıcının tam çıktısını yükle. `diagnostics` sebebi yazar. |
| Aynı gün ikinci koşu hiçbir şey kapatmadı | `build_id` yok ya da tamsayı değil; koşu sırası kanıtlanamadı | `build_id=$CI_PIPELINE_ID` gönder. |
| Eski bir pipeline'ın raporu hiçbir şey kapatmadı | Aynı akışa daha yeni bir koşu zaten yüklenmiş | Beklenen davranış. Eski rapor yeni sonucu ezmez. |
| `idempotent_replay: true` | Sadece upload job'u yeniden çalıştırıldı; aynı dosya ve aynı `scan_scope` | Tarama job'unu yeniden çalıştır ki yeni bir rapor üretilsin. |
| `scan_scope` gönderildi, hiçbir şey kapanmadı | Değer boştu (`""`) ya da hiçbir değer tanınmadı | `vuln`, `secret`, `license`, `config` (uzun biçimleri de olur) gönder; `trivy k8s` için `rbac` da olur, misconfiguration'ları kapatır (PARSE-12). v3 yanlış değeri 422 ile söyler. |
| Temiz Trivy raporu lisans bulgularını kapatmadı | `scan_scope` gönderilmedi; rapor varsayılan koşu (`vuln,secret`) sayıldı | Lisans da taranıyorsa `scan_scope=vuln,secret,license` gönder. |
| Lisans taraması zafiyetleri kapatmadı | Rapor sadece lisans sınıfına kefil | Beklenen davranış. Her rapor sadece taradığı sınıfı kapatır. |
| Bulgu hep açık, raporda yok | False positive / risk acceptance değil de başka bir akışa ait | Bulgunun test'inin `test_title`/`service` değerine bak. |

### A7. "Neden tekrar açıldı?"

Kapalı (mitigated) bir bulgu aynı akıştaki bir sonraki raporda tekrar görülürse **yeniden açılır**. Tarayıcı onu hâlâ görüyorsa düzeltme yayına girmemiştir. İstisnalar:

- False positive ve risk acceptance kararları **korunur**. Reimport bunları açmaz.
- `do_not_reactivate=true` gönderilirse hiçbir kapalı bulgu açılmaz.
- Sırası kanıtlanamayan ya da daha eski bir koşu hiçbir bulguyu açmaz, kapatmaz.

---

## Bölüm B — Mekanizma (ekip ve iyileştirme çalışması için)

### B1. Bulgu hangi yollarla kapanır, hangi yollarla açılır

| Kapanış | Nasıl olur | Alanlar | Reimport açar mı? | Başka ne açar |
|---|---|---|---|---|
| Close-old | `/reimport-scan/`, bulgu akışta açık ve raporda yok, B2'deki kapıların hepsi geçildi | `active=False`, `mitigated=now` | **Evet**, görülürse (`do_not_reactivate=false` ise) | Manuel açma |
| Manuel mitigate | UI'da aktifliği kapatma | `active=False`, `mitigated=now` | **Evet** | Manuel açma |
| False positive | Kullanıcı kararı, FP bundle oluşur | `false_p=True`, `active=False` | Hayır | FP kararının geri alınması (bundle emekliye ayrılır, durum yeniden hesaplanır) |
| Risk acceptance (insan) | `risk_approval_service`, çift onay | `risk_accepted=True`, `active=False` | Hayır | RA'nın geri alınması / reddi. KEV/urgent olursa **açılmaz**, sadece audit'e eskalasyon yazılır. |
| Otomatik RA (kural motoru, No-Fix) | `create_pre_approved()` / No-Fix taraması | `risk_accepted=True`, `active=False` | Hayır | No-Fix: upstream'de düzeltilmiş sürüm çıkınca otomatik açılır; reimport kanıtı değiştirirse (sürüm, bileşen) yeniden doğrulanır. Bulgu KEV/urgent olursa otomatik RA iptal edilir ve bulgu açılır, başka onaylı RA, FP, mitigated, duplicate veya out-of-scope durumu yoksa. |
| Out of scope / duplicate | Kullanıcı kararı | `out_of_scope` / `duplicate=True`, `active=False` | ⚠️ `active=True` yapar, bayrak kalır (bkz. B5-7) | Bayrağın kaldırılması |

Tehdit istihbaratı değişimi (EPSS/KEV) bir **kapanış** yolu değil, otomatik risk kabulleri için bir **yeniden açılma** yoludur.

### B2. Close-old kapıları (sırasıyla)

Bir bulgunun reimport ile kapanması için hepsinin geçilmesi gerekir. Herhangi biri geçilmezse o yükleme hiçbir bulgu kapatmaz (v2'de sebep yalnız sunucu log'una yazılıyor; v3 yanıtta `close.skipped_reason` ile söyler).

1. Endpoint `/reimport-scan/` (`is_reimport`).
2. `close_old_findings=true` (varsayılan).
3. Rapor biçimi geçerli **ve** koşunun tamamlandığı kanıtlı (`ScanParseResult.may_close_old`). "Bilinmiyor" izin sayılmaz.
4. Koşu, akıştaki en yeni koşu olarak kanıtlanmış (`_is_authoritative_run`):
   - başka tamamlanmış koşu yoksa → yetkili;
   - daha sonraki `scan_date`'li bir koşu varsa → `superseded`;
   - aynı gün, iki tarafın da tamsayı `build_id`'si var ve karşı taraf büyükse → `superseded`;
   - aynı gün, sıra karşılaştırılamıyor ve akışta sıra bildiren biri varsa → `unknown`;
   - aynı gün, kimse sıra bildirmiyorsa → `unordered` (`IMPORT_REQUIRE_RUN_ORDERING_FOR_CLOSE` varsayılan açık, kapatmaz).
5. Sınıf kapsamı: `scan_scope` verildiyse o (boş ya da tamamen tanınmayan bir beyan hiçbir şey kapatmaz). Verilmediyse Trivy raporundan çıkarılır. Lisans kanıtı varsa (`Licenses` dizisi ya da `Class: license|license-file`) yalnız raporda görünen sınıflar kapsamdadır. Yoksa rapor Trivy'nin varsayılan koşusu sayılır: `vulnerability` ve `secret`, artı raporda görünen sınıflar (`Misconfigurations` → misconfiguration). Bu yüzden `"Results": null`, `[]` ya da yalnız `Packages` içeren temiz bir rapor zafiyet ve secret bulgularını kapatır, lisansları kapatmaz. Tanınmayan `scan_scope` değerleri yok sayılır ve log'a yazılır; bu, kapatılan bulguyu azaltır, hiçbir zaman artırmaz. Yalnız tanınmayan değerlerden oluşan bir kapsam hiçbir şey kapatmaz. v3 tahmin yapmaz: Trivy + `close_old_findings=true` için `scan_scope` ister, tanınmayan değeri 422 ile reddeder. Diğer ayrıştırıcılar sınıf iddiasında bulunmaz, kapsamsız kapatır.
6. Aday bulgular: akış filtresine (`environment_id`, `scan_tool_id`, `test_title`, `service`; branch hariç) uyan, `active=True` olan, bu raporda görülmemiş ve (5 varsa) kapsamdaki sınıftan olanlar.

`minimum_severity` altında kalan bulgular yazılmaz ama "görüldü" sayılır, kapanmaz.

### B3. Eşleşme (dedup)

- **Reimport:** önbellek yalnız bu akıştaki bulgulardan kurulur; proje dedup ayarı kapalı olsa bile.
- **Import:** proje `dedup_enabled` (varsayılan açık) ise `dedup_scope`'a göre: `environment` (varsayılan) ya da tüm Project. Aynı tarayıcının farklı `test_title`/`service` akışlarındaki bulgularla da eşleşebilir.
- **Sıra:** `(scan_tool_id, unique_id_from_tool)` → `(scan_tool_id, hash_code v2)` → `(scan_tool_id, legacy hash v1)`. Legacy eşleşmede dosya yolu, HTTP metodu ve parametre ayrıca uyumlu olmalı; eşleşen satırın hash'i v2'ye yükseltilir.
- `unique_id_from_tool` tarayıcı içinde tekildir, bu yüzden tarayıcı kimliğiyle birlikte anahtarlanır.
- **Hash alanları `scan_type` başına** (`DedupService.HASH_FIELDS_PER_SCAN_TYPE`):
  - Trivy, Snyk, Fortify, Grype, npm audit, pip-audit, GitLab raporlarının beşi: yalnız `unique_id_from_tool`
  - SARIF / Semgrep: `unique_id_from_tool`, `title`, `cwe`, `file_path`
  - OSV: `unique_id_from_tool`, `component_name`, `component_version`, `file_path`
  - ZAP: `title`, `cwe`, `severity`, `file_path`, `endpoint_method`, `endpoint_param`
  - Dependency-Check: `component_name`, `component_version`, `cve`
  - CycloneDX: `unique_id_from_tool` (`<vulnerability id>|<component>@<version>`), `component_name`, `component_version` (PARSE-04; `cve` artık yalnız CVE kimliği tutar)
  - Gitleaks / Trufflehog: `file_path`, `line`, `unique_id_from_tool`
  - Semgrep JSON, Bandit, Gosec, SonarQube: yalnız `unique_id_from_tool` (kural + dosya + satır; Semgrep'in gerçek `fingerprint`'i ya da SonarQube'un issue anahtarı varsa o)
  - Checkov, KICS, Nuclei, Burp, Tenable (Nessus), OpenVAS: yalnız `unique_id_from_tool` (aracın kimliği + konum; aşağıda)
  - Snyk Code: yalnız `unique_id_from_tool` (Snyk'in kendi kimliği; aşağıda)
  - Diğer / özel: tanımdaki `dedup_fields`, yoksa `title`, `cwe`, `file_path`, `line`, `severity`
- **Trivy `unique_id_from_tool` biçimleri** (hedefteki imaj etiketi atılır):
  - zafiyet: `<target>|<VulnerabilityID>|<PkgName>` — **sürüm yok**; paket yükseltilip aynı CVE sürerse aynı bulgu güncellenir
  - lisans: `license|<target>|<package>|<license>`
  - misconfig: `<target>|<ID>`
  - secret: `<target>|<RuleID>|<line>` — satır kayarsa eski bulgu kapanır, yenisi açılır
- **PARSE-02 ayrıştırıcıları** (hash yalnız `unique_id_from_tool`; kimlik tamamen uid'de). Advisory kimliği her zaman
  uid'de, CVE'si olmayan GHSA/PYSEC/npm advisory'si de; aynı paketteki iki advisory iki bulgudur (BUG-06):
  - Grype, dil paketi: `<vulnerability.id>|<artifact.type>|<ad>@<sürüm>|<ilk konum>` — lockfile aynı paketi birkaç sürümde tutabildiği için **sürüm var**
  - Grype, OS paketi (`deb`/`rpm`/`apk`…): `<vulnerability.id>|<tür>|<ad>|<konum>` — **sürüm yok** (Trivy gibi)
  - npm audit: `<GHSA ya da npm-advisory:<no>>|npm|<paket>` — npm kurulu sürümü raporlamaz
  - pip-audit: `<id>|pypi|<PEP 503 adı>` — **sürüm yok**; bir ortamda paketin tek sürümü olur
  - GitLab: rapordaki `id` kullanılmaz (şema yalnız UUID önerir; her koşuda yenisini üreten bir üretici her bulguyu
    yeniden açardı). Birincil tanımlayıcı (`identifiers[0]`, `<type>:<value>`) artı konum:
    - SAST / Secret Detection: `<tür>|<birincil>|<dosya>|<satır>` — satır kayarsa eski bulgu kapanır, yenisi açılır
    - Dependency Scanning: `dependency_scanning|<birincil>|<dosya>|<paket>@<sürüm>` — **sürüm var**
    - Container Scanning: `container_scanning|<birincil>|<imaj, etiket/digest'siz>|<paket>` — **sürüm ve etiket yok**
    - DAST: `dast|<birincil>|<METOT>|<normalize URL>|<parametre>`
  - Aynı uid'yi paylaşan satırlar (ör. imajda aynı paketin iki sürümü) tek bulgu olur: en yüksek önem derecesi kalır,
    açıklama kapsadığı sürümleri yazar.
- **PARSE-03 ayrıştırıcıları** (hash yalnız `unique_id_from_tool`). Aynı açık iki host'ta, iki portta ya da iki
  kaynakta iki bulgudur:
  - Checkov: `<check_id>|<dosya>|<kaynak>` — kaynak (`aws_s3_bucket.data`) satır kaymasından etkilenmez; aynı kontrol
    aynı kaynakta iki kez düşerse (Dockerfile'da iki `RUN`) ikisine `|L<satır>` eklenir
  - KICS: `<query_id>|<dosya>|<similarity_id>` (KICS'in kendi, satırsız kimliği; yoksa `search_key`). Aynı
    similarity id'yi paylaşan sonuçlar (bir RBAC kuralındaki dört wildcard) expected/actual değerlerinin kısa
    hash'iyle ayrılır
  - Nuclei: `<template-id>|<matcher>|<scheme://host:port/path>` (+ fuzzing parametresi) — sorgu dizesi
    (payload, OAST host'u) kimlik değil kanıttır
  - Burp: `<issue type>|<origin>|<location>`; eklenti issue'larında (tip `134217728`) ad da kimlikte.
    `serialNumber` kullanılmaz, Burp her dışa aktarımda yeniden numaralar
  - Tenable: `<pluginID>|<host>|<port>/<protokol>` — host taramanın verdiği ad (`ReportHost@name`), çözümlenmiş adres değil
  - OpenVAS: `<NVT OID>|<host adresi>|<port>`; aynı NVT aynı host/portta iki kez (iki Java kurulumu) sonuç metninin
    kısa hash'iyle ayrılır
- **PARSE-13 ayrıştırıcısı (Snyk Code)** (hash yalnız `unique_id_from_tool`). Satır kimliğe girmez, Snyk'in kendi kimliği girer:
  - `snyk-identity:<identity>`; yoksa `snyk-asset:<id>` (`snyk/asset/finding/v1` ya da `snyk/assets/finding/v1`); yoksa
    `fp0:<"0" parmak izi>`; üçü de yoksa `loc:<kural>|<dosya>|<satır>` — yalnız bu son biçim satır kaymasıyla değişir
  - Önek kimliğin kaynağını söyler. Aynı bulgu bir koşuda `identity`, sonrakinde yalnız `snyk-asset` taşırsa (ya da tersi)
    uid değişir ve eski bulgu tanınmaz (o koşu tamamsa kapanır, yenisi açılır); bu yüzden önek sebebi gösterir
  - `snyk/org/project/finding/v1` kullanılmaz: tek bir proje ve dala aittir, akış ise her dalı alır
  - Bir kimliği farklı yerlerdeki (kural, dosya, satır) sonuçlar paylaşırsa o sonuçlar kimliğin sonuna kısa bir yer özeti alır,
    iki ayrı bulgu tek olmaz; aynı satırda aynı parmak iziyle gelen iki sonuç tek bulgudur
  - Önem derecesi SARIF `level`'dan gelir (`error` High, `warning` Medium, `note` Low); Snyk'in öncelik puanı açıklamaya yazılır

### B4. Önceki analizin doğrulaması

| İddia | Sonuç | Düzeltme |
|---|---|---|
| Altı kapanış senaryosu | Kısmen doğru | Tehdit istihbaratı bir açılma yolu. Out-of-scope, duplicate ve kural motoru otomatik RA eksik. |
| Close-old: tekrar görülürse açılır | Doğru | Sadece `/reimport-scan/` kapatır. `do_not_reactivate` açılmayı engeller. |
| FP / RA reimport ile açılmaz | Doğru | — |
| No-Fix: fix çıkınca açılır | Doğru | KEV/urgent olunca da iptal edilip açılır. |
| Manuel toggle: sonraki reimport'ta açılır | Doğru | — |
| `unique_id_from_tool` tarayıcıyla namespace'lenir | Doğru | — |
| Üç aşamalı eşleşme | Doğru | Legacy aşamasında ek uyumluluk kontrolü var. |
| Trivy hash yalnız uid, ZAP altı alan | Doğru | — |
| Örnek uid `CVE-2024-12345\|lodash\|4.17.20` | Yanlış | Trivy: `<target>\|<CVE>\|<pkg>`, sürüm yok. |
| Akış = 4 alan (`scan_stream_filters`) | Doğru | `branch_tag` bilerek hariç. |
| `scan_type` normalize edilir | Kısmen | Sadece Semgrep varyantları ve `SARIF` araç tespiti. Diğerleri birebir saklanır; `Fortify`/`Fortify Scan`, `OSV Scan`/`OSV-Scanner` ayrı akışlar. |
| Örnekte `product_name="contoso"` | Yanlış seviye | `contoso` bir Product (portföy) → `product_type_name`. `product_name` Project'tir (`contoso-anomaly-engine`). |
| `project_name` → `environment_id` | Doğru | `environment` alanı yok sayılır. |
| `close_old_findings=true` iken `test_title`/`service` yoksa 422 | Doğru | `close_old_findings` varsayılan `true`, bu yüzden `/import-scan/`'de de (hiç kapatmadığı halde) zorunlu. |
| `test_title` değişimi eski akışı yetim bırakır | Doğru | Config → Scan streams'ten taşıma var; belirgin durumlarda otomatik taşıma (`SCAN_STREAM_AUTO_ADOPT_ENABLED`). |
| Satır numaraları (L21-43, L325, L328) | Yaklaşık | Satırlar değiştikçe kayar; fonksiyon adıyla referans ver. |
| Analizde yoktu | Eksik | Rapor tamamlanma kapısı, koşu sırası kapısı (`build_id`), Trivy sınıf kapsamı / `scan_scope`, idempotent tekrar deneme, `minimum_severity` davranışı. |

### B5. İyileştirme adayları

1. **[v3'te yapıldı]** **Kapatmama sebebini yanıtta döndür.** Tamamlanmamış rapor, `unordered`/`superseded`/`unknown` koşu ve boş sınıf kapsamı şu an sadece log'a yazılıyor. `close_skipped_reason` gibi bir alan kullanıcının en çok sorduğu soruyu cevaplar.
2. **[v3'te tek endpoint]** **`/import-scan/` tutarsızlığı.** Hiç kapatmıyor ama `close_old_findings` varsayılanı `true` olduğu için `test_title`/`service` istemeyince 422 dönüyor. Ayrıca kapatmadığı halde yeniden açabiliyor. Ya varsayılanı düzelt ya da uyarıyla belgelensin.
3. **[v3'te çözüldü]** **`build_id` eksik ya da tamsayı değilse uyar.** Aynı gün ikinci koşunun sessizce kapatmaması bunun sonucu. v3'te hiç `build_id` göndermeyen akış geliş sırasıyla sıralanır, tamsayı olmayan `build_id` 422 döner, kapatmama sebebi yanıtta yazar.
4. **[v3'te reddediliyor]** **`scan_date` alanı kabul edilip kullanılmıyor.** Ya uygula ya da `ignored_fields`'a koy.
5. **[düzeltildi]** **`environment` alanı yok sayılıyor**; `docs/scan-stream-identity.md` düzeltildi. v3'te bu alan Environment'ın kendisi.
6. **[v3'te katalogla]** **Takma adları normalize et:** `Fortify` / `Fortify Scan` / `Fortify (FPR)` ve `OSV Scan` / `OSV-Scanner`, Semgrep'te olduğu gibi tek tarayıcı kaydına insin.
7. **Out-of-scope / duplicate yeniden açılması.** Reimport sadece `false_p` ve `risk_accepted`'i korur; out-of-scope ve duplicate bulguyu `active=True` yapar, bayrak yerinde kalır. Robust-active filtresi bunları saymaz ama `active==True` okuyan yerler (API'nin `before/after` istatistikleri, close-old sorgusu) sayar.
8. **[görünür yapıldı]** **Gitleaks (temiz rapor), Trufflehog ve özel ayrıştırıcılar kapatamıyor.** Tarayıcı kataloğu ve preflight bunu tarayıcı başına gösteriyor; davranış değişmedi. Temiz Gitleaks taraması eski secret bulgularını kapatamaz; Trufflehog raporu koşunun bittiğini hiçbir zaman kanıtlamadığı için (`scan_complete` her zaman boş) hiçbir Trufflehog raporu kapatamaz. Çağıranın tamamlanmayı beyan edebileceği bir yol (`scan_scope`'a benzer) düşünülmeli.
9. **Branch'ler arası kapatma.** Aynı Environment'a farklı branch'lerden yükleme birbirini kapatır/açar. Bilinçli tasarım (kullanıcı kararı, 2026-09-27: yaşam döngüsünün birimi Environment); CI şablonlarında belgelensin.
10. **`scan_scope` yayını.** `3708456`'dan beri `scan_scope` göndermeyen v2 Trivy işlerinde temiz rapor zafiyet ve secret kapatır, lisans kapatmaz. Lisans da tarayan, ya da yalnız lisans veya yalnız secret tarayan işler `scan_scope` göndermeli. **[v3'te zorunlu]** Trivy + `close_old_findings=true` `scan_scope` olmadan 422 döner; v3 CI örneği `scan_scope` gönderiyor.
11. **[v3'te robust-active]** **API istatistikleri `active==True` sayıyor**, dashboard robust-active sayıyor; `statistics.before/after` ekrandaki sayılarla uyuşmayabilir.
