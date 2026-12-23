---
title: Issue takibi ve eşitleme
type: how-to
audience: [developer, maintainer, owner, admin]
verified: 0.9.9
updated: 2026-11-21
endpoints: [issue_bindings.save, issue_bindings.validate, issue_bindings.delete, issue_bindings.convert, issue_bindings.check_workflow, projects.create_issue, projects.read_finding_issue, reports.issues, integration_webhooks.receive, integration_connections.set_webhook, integration_connections.rotate_webhook_secret, integration_connections.save_webhook_signing_token, integration_connections.set_webhook_scan_trigger, integration_connections.set_polling, integration_connections.poll_connection_now]
settings: [INTEGRATION_WEBHOOKS_ENABLED, MANUAL_SCAN_ENABLED]
enabled_by:
---

# Issue takibi ve eşitleme {#issues-and-tracker-sync}

Projelerinize issue takip sistemi hedefleri bağlayın, güvenlik açığı bulgularından takip edilen biletler açın, eşitlenen issue durumlarını izleyin ve yoklama ile gelen webhook akışlarını yapılandırın.

## Başlamadan önce {#before-you-start}

- Bulgulardan issue oluşturma: Proje üzerinde en az geliştirici (`developer`) erişim düzeyi gerektirir.
- Proje issue tracker hedefi yapılandırma: `admin` veya `sec_admin` uygulama rolü ya da proje üzerinde sahip (`owner`) erişim düzeyi gerektirir.
- Issue takibi raporunu görüntüleme: Oturum açmış tüm kullanıcılar erişim iznine sahip oldukları projelerin issue'larını görebilir; `admin`, `sec_admin` ve `manager` rolleri sistemdeki tüm projeleri listeler.
- **Şimdi denetle** çalıştırma: `admin` veya `sec_admin` rolü ya da proje üzerinde sahip erişim düzeyi gerektirir.
- **Şimdi yokla** çalıştırma ve webhook düzenleme: `admin` uygulama rolü gerektirir.
- Önkoşullar: Issue oluşturmak için projeye bağlı bir issue tracker hedefi gerekir (aşağıya bakın); bunun için de **Entegrasyonlar › Bağlantılar** sayfasında Issue takibi etkinleştirilmiş en az bir entegrasyon bağlantısı (GitLab, GitHub, Jira veya Azure DevOps) tanımlanmış olmalıdır. Bitbucket issue açmaz; depoları Bitbucket'ta olan proje için bir Jira bağlantısı bağlayın.

## Projeye issue tracker hedefi bağlama {#binding-an-issue-tracker-target-to-a-project}

Her proje, bulgularından açılacak biletlerin yönlendirileceği tek bir issue takip sistemi hedefine bağlanabilir.

### Hedefi yapılandırma {#configuring-the-target}

1. Proje sayfasını açın ve **Ayarlar** düğmesini seçin; **Proje ayarları** penceresi açılır.
2. Açılan pencerede **Issue tracker hedefi** bölümüne kaydırın.

    ![Doğrulanmış bir hedefle Proje ayarları penceresinin Issue tracker hedefi bölümü](../img/integrations/binding-section.png#only-light)
    ![Doğrulanmış bir hedefle Proje ayarları penceresinin Issue tracker hedefi bölümü](../img/integrations/binding-section-dark.png#only-dark)
3. **Bağlantı** alanından etkin bir entegrasyon bağlantısı seçin.
4. Hedefi sağlayıcının adlandırdığı alana girin:
    - GitLab: **Proje yolu** (`grup/proje`).
    - GitHub: **Depo (owner/repo)**.
    - Jira: **Proje anahtarı** (örneğin `SEC`).
    - Azure DevOps: **Proje** (örneğin `Payments`).
5. Varsa sağlayıcıya özel alanları belirleyin:
    - Jira: Bir **Issue tipi** seçin (örneğin Bug veya Task; alt görevler bir üst kayıt gerektirdiğinden reddedilir), Jira üzerinde tanımlıysa bir **Güvenlik düzeyi** belirleyin ve bulgu önem derecelerini Jira önceliklerine eşleyin.
    - Azure DevOps: Bir **Work item tipi** (Bug, Issue veya Task gibi) seçin; isteğe bağlı olarak **Alan yolu** ve **İterasyon yolu** değerlerini girin.
    - **Ek etiketler**: Açılan her issue veya work item'a eklenecek virgülle ayrılmış etiketleri yazın.
6. **Etkin** seçeneğinin işaretli olduğundan emin olun.

### Doğrulama ve kaydetme {#validating-and-saving}

- **Doğrula**: Hedefi takip sisteminde denetlemek için **Doğrula** düğmesini seçin. **Doğrula**, hedefin var olduğunu ve issue aldığını, bağlantının erişimini ve hedefin sunduklarını (Jira: issue tipleri, güvenlik düzeyleri, öncelikler, durumlar; Azure DevOps: work item tipleri ve durumları) takip sisteminden okur.
- **İş akışını denetle**: Jira hedeflerinde, Done kategorisine ve başlangıç kategorilerine geçişlerin zorunlu alan eksikliği olmadan yürütülebildiğini sınamak için **İş akışını denetle** seçeneğini kullanın.
- **Hedefi kaydet**: Bağlamayı kaydetmek için **Hedefi kaydet** düğmesini seçin. Panel yapılandırmayı saklar ve doğrulama durumunu kaydeder.
- **Bu bağlamaya dönüştür**: Projenin eski bir proje eşlemesi varsa (**Proje eşlemeleri (eski)** sayfası, `/config`), GitLab bağlantısını ve o yolu tek adımda bağlamak için **Bu bağlamaya dönüştür** seçeneğini kullanın; eşleme satırı kalır.
- **Hedefi kaldır**: Projenin hedef bağlamasını silmek için **Hedefi kaldır** düğmesini kullanın. Hedef kaldırıldığında, eski bir hedef geçerli değilse projenin bulguları için artık yeni issue açılamaz.

### Issue nereye gider {#issue-target-layers}

Bir projenin issue hedefi, hedefi olan dört katmanın ilkidir. **Proje ayarları**'ndaki **Issue tracker hedefi** bölümü hangi katmanın yanıt verdiğini gösterir; **Issue oluştur** penceresi bunu bir rozetle gösterir:

1. **Projenin kendi hedefi** (**Bağlı hedef**): yukarıda ayarlanan hedef. Proje sahibi, bir `admin` ya da `sec_admin`'in onayladığı hedefler (**Dış bağlantılar** altındaki **Onaylı hedefler** kartı) ya da projenin deposu arasından seçer; `admin` ya da `sec_admin` herhangi bir hedefi yazabilir. Onaylı listede artık olmayan hedef çalışmaya devam eder ve **Onaylı listede değil** gösterir. Projenin kendi hedefi devre dışıysa alttaki katman devreye girmez: projenin hedefi yoktur.
2. **Ürün varsayılanı** (**Ürün varsayılanından**): Ürün sayfasındaki **Bu ürün için varsayılan issue hedefi** kartı. Ürünün, kendi hedefi olmayan projelerini kapsar.
3. **Kurulum varsayılanı** (**Kurulum varsayılanından**): **Dış bağlantılar** sayfasındaki **Kurulum varsayılan issue hedefi** kartı. Yukarıdakilerin hiçbiri olmayan her projeyi kapsar.
4. **Depo adresi** (**Kaynak deposu adresinden**; Proje ayarları'nda **Kaynak deposu adresinden otomatik**): yalnız **Issue hedefini kaynak deposu adresinden türet** (**Dış bağlantılar**'da **Otomatik issue'lar**, başta kapalı) açıkken kullanılır. Ortamları, issue açan kayıtlı bir GitLab bağlantısının bulunduğu bir ana makinedeki depoyu adlandıran projeye uygulanır.

Ürün ve kurulum varsayılanlarını yalnız `admin` ya da `sec_admin` yazar (**Varsayılanı kaydet**, **Varsayılanı kaldır**). Hiçbir katman yoksa Proje ayarları **Hedef yok** der. Varsayılan, var olan issue'ları taşımaz. Bağlantısı devre dışı olan ya da Issues'ı kapalı olan bir varsayılanı devralan projelerin hedefi olmaz.

## Bulgudan issue oluşturma {#creating-an-issue-from-a-finding}

### Tekil issue oluşturma {#single-issue-creation}

1. Aktif bir bulgu sayfasını açın.
2. İşlem çubuğundan **Issue oluştur** düğmesini seçin.

    ![Bağlı issue hedefi, başlık ve açıklamayla Issue oluştur penceresi](../img/integrations/create-issue.png#only-light)
    ![Bağlı issue hedefi, başlık ve açıklamayla Issue oluştur penceresi](../img/integrations/create-issue-dark.png#only-dark)
3. **Issue hedefi** alanını kontrol edin:
    - Projeye bir hedef uygulanıyorsa form, bağlantı adını ve hedefi, nereden geldiğini söyleyen bir rozetle gösterir: **Bağlı hedef**, **Ürün varsayılanından**, **Kurulum varsayılanından** ya da **Kaynak deposu adresinden** ([Issue nereye gider](#issue-target-layers) bölümüne bakın). Hedef formda değiştirilemez.
    - Hiçbiri uygulanmıyorsa, form tanımlıysa eski hedefleri listeler veya öncelikle bir hedef bağlanması gerektiğini (ya da projenin hedefinin devre dışı olduğunu) belirten bir uyarı gösterir.
4. Önceden doldurulan alanları gözden geçirin:
    - **Başlık**: Varsayılan olarak `[Vuln] <bulgu başlığı>` biçimindedir.
    - **Açıklama**: Başlık, önem derecesi, durum, bulunma tarihi, açıklama, önlem ve bulguya dönen bağlantıyı (**Panelde görüntüle**) içeren bir zafiyet raporuyla doldurulur.
5. **Issue oluştur** düğmesini seçin.

Panel bilet gövdesini hedef sağlayıcının biçimine göre oluşturur (GitLab ve GitHub için Markdown, Jira Cloud için Atlassian Document Format, Jira Data Center için Jira Wiki biçimlendirmesi ve Azure Boards için filtrelenmiş HTML) ve takip işaretini (`secops-finding:<id>`) ekler. Oluşturma tamamlandığında bilet bağlantısı bulgu sayfasında görünür.

### Toplu issue oluşturma {#bulk-issue-creation}

Birden fazla bulgu için aynı anda bilet açmak için:

1. Tüm bulguların aynı projeye ait olduğu proje sayfasını açın.
2. Tablodaki onay kutularını kullanarak bilet açmak istediğiniz etkin bulguları seçin.
3. Toplu işlem çubuğunda **Issue oluştur** seçeneğini belirleyin. **Toplu issue oluştur** penceresi açılır; bağlı hedefi (**GitLab proje yolu / ID**, salt okunur) ve bulgu sayısını gösterir. **Issue oluştur** ile onaylayın.
4. Panel eşzamanlı bir ön denetim gerçekleştirir:
    - Halihazırda bağlı bir issue'su bulunan bulgular atlanır.
    - Kapatılmış bulgular atlanır.
    - Proje hedefi devre dışı bırakılmış veya bağlanmamış bulgular atlanır.
    - Bir grup issue'sunun (bkz. [Kurala göre issue açma](issue-rules.md)) parçası olan bulgular atlanır: grubun issue'su onları izler.
5. Uygun bulgular arka plan teslim kuyruğuna alınır. Bir arka plan işi, takip sisteminin hız sınırlarına uyarak kuyruktaki biletleri sırayla oluşturur ve bulgulara bağlar.

Takip sistemi bilet oluşturmayı kalıcı olarak reddederse veya yeniden deneme sınırları aşılırsa, istek hata nedeni kaydedilerek ölü mektup (dead-letter) durumuna alınır.

### Kurallarla açılan issue'lar {#issues-opened-by-rules}

Bir yönetici kuralların projenin issue tracker hedefinde issue açmasına da izin verebilir: uyan her bulgu için bir issue ya da bileşen ve sürüm başına bir issue. Bu issue'lar elle açtıklarınız gibi teslim edilir ve eşitlenmiş tutulur. Bkz. [Kurala göre issue açma](issue-rules.md).

## Issue takibi raporu {#issue-tracking-report}

Projelerinizdeki bağlı biletleri merkezi rapordan izleyin:

![Özet kartları ve izlenen issue listesiyle Issue takibi raporu](../img/integrations/issues-report.png#only-light)
![Özet kartları ve izlenen issue listesiyle Issue takibi raporu](../img/integrations/issues-report-dark.png#only-dark)

1. Kenar çubuğundan **Analitik › Issue takibi** sayfasını açın.
2. Kapsam kuralları:
    - Sistem yöneticileri (`admin`), güvenlik yöneticileri (`sec_admin`) ve müdürler (`manager`, salt okunur) sistem genelinde tüm projelerin biletlerini görüntüler.
    - Diğer kullanıcılar yalnızca doğrudan erişim iznine sahip oldukları projelerin biletlerini görebilir.

### Özet kartları {#kpi-summary-cards}

- **Toplam bağlı**: Panel bulgularına bağlı toplam aktif bilet sayısı.
- **Açık issue'lar**: Takip sisteminde şu anda açık durumda olan biletler.
- **Kapalı issue'lar**: Takip sisteminde çözülmüş veya kapatılmış biletler.
- **Tracker'dan farklı**: Takip sistemindeki durumu paneldeki bulgu durumundan farklılaşan biletler (örneğin bulgu açıkken takip sisteminde elle kapatılanlar).

### Filtreleme seçenekleri {#filtering-tracked-issues}

Tabloyu daraltmak için filtre çubuğunu kullanın:

- **Proje**: Belirli bir projeye göre filtreleyin.
- **Ürün**: Ürüne göre filtreleyin. Birden çok Ürüne eriştiğinizde **Proje**nin önünde görünür.
- **Durum**: Paneldeki issue durumuna göre filtreleyin (**Açıldı** veya **Kapalı**).
- **Takip sistemi**: Eşitleme durumuna göre filtreleyin:
    - **Bulguyla uyuşuyor**: Takip sistemi durumu ile bulgu durumu birbirini doğrular.
    - **Bulgudan farklı**: Takip sisteminde bilet elle kapatılmış veya yeniden açılmıştır.
    - **Cevap vermiyor**: Takip sistemi yanıt vermemektedir veya bağlantı duraklatılmıştır.
    - **Kayıp**: Bilet takip sisteminden silinmiş veya taşınmıştır.

## Takip sistemi eşitlemesi ve yoklama {#tracker-synchronization-and-polling}

### Temel ilke: bulgular yoklama ile kendiliğinden değişmez {#core-rule-findings-never-change-from-tracker-polling}

Bağlantı kaydına işlenen durum uzak bileti yansıtır (`tracker_state`). **Bir bulgu, takip sistemi yoklamasıyla asla kendiliğinden kapatılmaz veya yeniden açılmaz.** Bir bulgu yalnızca yeni tarama sonuçlarıyla, yeni bir taramayla, bir kişinin durum değişikliğiyle veya otomatik bir kuralla kapanır. Bir bilet takip sisteminde kapatılmış olsa bile bulgu açık kalmaya devam eder; panel bu durumda bir uyarı bandı ve farklılık rozeti göstererek incelemecileri düzeltmeyi doğrulamaya veya yeniden tarama yapmaya yönlendirir.

### Yoklama takvimi ve hatları {#polling-schedule-and-lanes}

Arka plan işi `tracker_poll`, Issue takibi ve yoklama seçeneği açık olan her bağlantı için 10 dakikada bir çalışır.

- Yoklanan kayıtlar: Takip sisteminde açık görünen tüm aktif bağlantılar ile son 30 gün içinde kapatılmış biletler. Kapanışının üzerinden 30 günden fazla geçen biletler aktif yoklama kapsamından çıkarılır.
- Değişiklik hattı: Değişiklikleri hızlıca sorgulamak için toplu API uç noktalarını kullanır (GitLab istek başına 100, Jira Cloud bulkfetch 100, Azure Boards 200, GitHub güncelleme imleci).
- Doğrulama hattı: Silinmiş veya ulaşılamayan biletleri tespit etmek için henüz okunmamış veya en eski okunan bağlantılara öncelik vererek tekil sorgular (bağlantı başına en fazla 5) yürütür.
- İstek bütçeleri: Her bağlantı saatlik bir istek bütçesiyle çalışır (GitLab: 600, GitHub: 300, Jira: 300, Azure DevOps: 120). Bütçe tükendiğinde yoklama sonraki saat dilimine kadar atlanır.
- Duraklatmalar:
    - `401 Unauthorized`: Bağlantı, saat dilimi bitene veya geçerli yeni bir kimlik bilgisi kaydedilene kadar yoklamayı duraklatır.
    - `429 Too Many Requests`: Bağlantı, sağlayıcının `Retry-After` süresi boyunca (en fazla 2 saat) yoklamayı duraklatır.

### Elle yenileme seçenekleri {#manual-refresh-buttons}

- **Şimdi yokla**: Bağlantı sayfasındaki **Yoklama** kartında yer alır. Yalnızca yöneticilere açıktır ve bağlantı başına dakikada bir defayla sınırlandırılmıştır. Bağlantıyı saatlik bütçesi dahilinde hemen yoklar.
- **Şimdi denetle**: Bulgu sayfasındaki durum uyarı bandında yer alır. Yöneticiler, güvenlik yöneticileri ve proje sahipleri tarafından issue bağı başına dakikada bir defa kullanılabilir. İlgili bilet için tekil bir okuma yapar.

### Sahipsiz (orphaned) bağlantılar {#orphaned-links}

Tekil bir okuma `404 Not Found` (GitHub'da `410` da) yanıtı verirse bağ sahipsiz (`orphaned`) kalır: panel ona artık yazmaz, okumayı sürdürür ve bulgu için yeni bir issue açmanıza izin verir. Issue yeniden yanıt verirse bağ geri gelir.

## Gelen sağlayıcı webhook'ları {#inbound-provider-webhooks}

Gelen webhook'lar, harici takip sisteminde bir bilet değiştiğinde neredeyse anlık bildirim sağlar. Webhook kullanımı isteğe bağlıdır; temel çalışma biçimi periyodik yoklamadır.

### Gereksinimler {#requirements}

Webhook'ların çalışması için iki anahtarın açık olması gerekir:

1. **Sağlayıcı webhook'larını kabul et** (`INTEGRATION_WEBHOOKS_ENABLED`): **Entegrasyonlar › Dış bağlantılar › Gelen webhook'lar** altında yer alan genel anahtar (varsayılan olarak kapalıdır).
2. İlgili bağlantının kendi sayfasında **Webhook'lar** kartındaki **… adresinden webhook kabul et** anahtarı. Etiketin başında bağlantının adresi yazar; Azure DevOps bağlantısında sonunda "(basic kimlik doğrulaması)" bulunur.

### Güvenlik ve veri işleme kuralları {#security-and-payload-handling}

- Sır doğrulama: Bir yönetici **Webhook'lar** kartında **Sır üret** düğmesini seçer; sır bir kez gösterilir ("Şimdi kopyalayın: bir daha gösterilmez"), **Sırrı döndür** onu değiştirir. Gelen istekler geçerli bir kimlik doğrulaması taşımalıdır:
    - GitLab: `X-Gitlab-Token` başlığı veya 5 dakikalık zaman farkı toleransıyla `webhook-signature` üzerinden doğrulanan isteğe bağlı GitLab imzalama token'ı. `webhook-signature` taşıyan teslimat yalnızca imzasına göre değerlendirilir; kayıtlı imzalama token'ı yoksa reddedilir.
    - GitHub: `X-Hub-Signature-256` başlığında HMAC-SHA256 imzası.
    - Jira Cloud ve Bitbucket: `X-Hub-Signature` başlığında HMAC-SHA256 imzası.
    - Azure DevOps: HTTP basic kimlik doğrulaması (kullanıcı adı `webhook`, parola olarak sır); panelin adresi HTTPS olmalıdır.
    - Jira Data Center: İmzasız webhook'lar kabul edilmez; Data Center bağlantıları yalnızca yoklama kullanır.
- Güvenilmeyen gövde ilkesi: Teslimat yalnızca bir ipucudur: panel istek gövdesindeki durumu hiçbir zaman uygulamaz. Geçerli bir teslimat, issue'nun durumunu takip sisteminin API'sinden okuyan bir arka plan sorgusunu (`webhook_dispatch`) kuyruğa alır.

## Push ve tag olayları ile tarama tetikleme {#scan-triggers-from-push-and-tag-events}

Webhook'lar etkinleştirildiğinde, kod push ve tag olayları eşleşen ortamlarda otomatik taramalar başlatabilir:

- Gereksinimler: `INTEGRATION_WEBHOOKS_ENABLED` anahtarı, bağlantıdaki **Webhook'lar** anahtarı, bağlantıdaki **Push ve tag olaylarında tarama başlat** anahtarı ve genel elle tarama motorunun açık olması (`MANUAL_SCAN_ENABLED`) gerekir.
- Hedef eşleştirme: Gelen dal veya tag, depo adresi bu bağlantıdaki o depo olan ve son içe aktarımı push edilen dalda (tag push'ta: bir tag'de) yapılmış etkin ortamlarla eşleştirilir.
- Hız sınırı: Bir bağlantı saatte en fazla 20 tarama başlatabilir.
- Geçiş denetimleri: Halihazırda tarama yürüten meşgul ortamlar ve son 10 dakika içinde taranmış aynı commit'ler atlanır.

## Sorun giderme {#troubleshooting}

| Belirti | Olası neden | Çözüm |
|---|---|---|
| Webhook `404` yanıtı veriyor | Genel `INTEGRATION_WEBHOOKS_ENABLED` anahtarı kapalı, bağlantı webhook anahtarı kapalı veya sır henüz üretilmemiş. | Her iki anahtarın da açık olduğunu ve bağlantı sayfasında webhook sırrının tanımlandığını doğrulayın. |
| Webhook `401` yanıtı veriyor | Hatalı sır, eksik imza başlığı veya süresi dolmuş GitLab imzalama token'ı. | Sağlayıcı ayarlarındaki sırrı yenileyin veya tekrar yapıştırın. Azure DevOps için basic kimlik doğrulaması bilgilerini kontrol edin. |
| Yoklama kartında "Son yoklama atlandı" yazıyor | Bağlantı saatlik istek bütçesini aştı. | Bir sonraki saat dilimini bekleyin; bütçe yenilendiğinde yoklama kendiliğinden devam eder. |
| Kapatılan issue artık güncellenmiyor | Bilet 30 günden daha uzun bir süre önce kapatıldı. | Kapanışının üzerinden 30 gün geçen kayıtlar düzenli yoklamadan çıkarılır. İhtiyaç duyulduğunda bulgu sayfasındaki **Şimdi denetle** düğmesini kullanın. |
| Push olayı tarama başlatmıyor | Tarama tetikleme anahtarı kapalı, saatlik 20 tarama sınırına ulaşıldı, ortam meşgul veya commit yakın zamanda tarandı. | Bağlantı sayfasındaki teslimat kaydında belirtilen gerekçeyi (`busy`, `same commit`, `hourly limit`) inceleyin. |

## Ayrıca bakınız {#see-also}

- [Kurala göre issue açma](issue-rules.md)
- [Entegrasyonlara genel bakış](overview.md)
- [Tarama raporları](../notifications/scan-reports.md)
