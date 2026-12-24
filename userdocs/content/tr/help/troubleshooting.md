---
title: Sorun giderme ve sık sorulan sorular
type: how-to
audience:
  - everyone
verified: 0.9.19
updated: 2026-12-24
endpoints: []
settings:
  - APP_MODE
  - DEFAULT_LOCALE
  - MAIL_SERVER
  - MANUAL_SCAN_ENABLED
  - SCAN_REPORT_FILE_RETENTION_DAYS
  - SCAN_REPORT_KEEP_LATEST
enabled_by:
---

# Sorun giderme ve sık sorulan sorular {#troubleshooting-and-faq}

Sık karşılaşılan sorunlar, neye bakılacağı ve yanıtın panelin neresinde olduğu.

## Bulgumu listede göremiyorum {#cannot-find-finding}

Bildiğiniz bir bulgu bulgu çalışma alanında ya da bir proje sayfasında görünmüyorsa şunlara bakın:

- Açık ya da kapalı: çalışma alanı açık bulgularınızla açılır. Düzeltilmiş, yanlış pozitif ya da risk kabulü yapılmış bir bulgu o listede yoktur. **Daha fazla filtre** altında **Yanlış pozitifler** varsayılan olarak dışarıda bırakılır.
- Filtreler: etkin filtreler filtre çubuğunun altında etiket olarak görünür. Kaldırmak için **Tümünü temizle** düğmesini seçin.
- Erişim: erişiminiz olan Projelerin bulgularını görürsünüz; erişiminiz olmayan bir Projenin bulguları listelenmez.
- Ay: çalışma alanında, triyaj ve Kuyruğum sayfalarında ve proje sayfasında üst çubuktaki **Kapsam ayı seçimi** listeyi tek bir aya sınırlar. **Tümü** seçeneğine ya da ihtiyacınız olan aya geçin.
- Arama: serbest metin bulgu başlıklarını, CVE ya da GHSA kimliklerini, bileşenleri ve dosya yollarını eşler.

Daha fazla bilgi için: [Bulgu çalışma alanı](../findings/workbench.md).

## Taramam bulguyu kapatmadı {#scan-did-not-close-finding}

Bir tarama, yalnızca kapatması istendiğinde ve buna yetkisi olduğunda bulgu kapatır:

- İçe aktarma bunu istemelidir. API v3'te `import-scan`, `close_old_findings` doğruysa kapatır. Elle bir tarama bunu yalnız tüm depoyu taradığında ve başarıyla bittiğinde ister.
- Rapor eksiksiz olmalıdır. Geçerli olmayan ya da tarayıcısının çalışmanın bittiğini söylemediği bir rapor hiçbir şey kapatmaz.
- Akışın en yeni çalışması olmalıdır. Aynı akışın daha yeni bir çalışması tamamlandıysa ya da aynı güne ait iki çalışmanın sırası ayırt edilemiyorsa eski olan kapatmaz. Sıranın bilinmesi için artan bir `build_id` gönderin.
- Akış aynı olmalıdır. Farklı bir Ortam, tarama aracı, test başlığı ya da servis farklı bir akıştır; eski bulgular eski akışta açık kalır.
- Rapor neyi taradığını söylemelidir. Hiçbir tarama sınıfı belirtmeyen rapor ya da yalnız bazı sınıflarla (zafiyetler, gizli bilgiler, lisanslar) sınırlı bir tarama yalnız o sınıfların bulgularını kapatır.

Hiçbir şey kapanmadıysa içe aktarma yanıtı nedenini söyler: API v3'te `close.skipped_reason`.

Kuralları [Taramaları içeri almak](../scans/getting-scans-in.md) sayfasında inceleyin.

## Bulgu yeniden açıldı {#finding-reopened}

Kapattığınız bir bulgu yeniden açıksa:

- Tarayıcı, aynı akışın sonraki bir taramasında onu yeniden bildirdi; yani düzeltme taranan şeyin içinde değildi.
- Yanlış pozitif ya da risk kabulü yapılmış bir bulguyu içe aktarma yeniden açmaz. Düzeltme bekleyen kabul ise güvenlik duyurusunun adlandırdığı bir düzeltme paket için yayımlandığında yeniden açılır; yalnız daha yeni bir sürüm çıkması açmaz.

Daha fazla bilgi için: [Durum değiştirme ve toplu işlemler](../findings/changing-a-status.md).

## CPE denetimi taraması notunda registry reads not ok: N HTTP 401 yazıyor {#cpe-registry-reads-not-ok}

Bu not, özel paket deposu profilinin CPE denetimi taramasının kullandığı kimlik bilgisini reddettiğini gösterir. Kullanılabilir yanıt vermeyen bir depo, kısmi çalışma değil atlanan okuma olarak sayılır. Yalnızca bir bulgu değerlendirilirken oluşan hata, taramanın başarısız iş saymasını sağlar.

Saklanan okuma hatası Maven, PyPI ve npm için HTTP durumunu korur; örneğin `release error: HTTP 401` ya da `jar error: HTTP 401`. `1.0.0-20261009.141244-222` gibi zaman damgalı bir Maven snapshot'ı `1.0.0-SNAPSHOT/` dizininden okunur; zaman damgalı değer için ayrı bir depo yolu oluşturmayın.

1. **Entegrasyonlar** › **Paket depoları** yolunu açıp eşleşen profili düzenleyin.
2. Reddedilen kimlik bilgisini salt okunur bir token'la değiştirin. GitLab için token'a `read_package_registry` kapsamı, uzun bir son kullanma tarihi ve takip edilen bir sahip verin; grup deploy token'ı bu iş için uygundur.
3. Token'ı profilde kaydedin.
4. **Test et** bölümünü açın, örnek bir paket ve kurulu sürüm girin, ardından **Testi çalıştır** düğmesini seçin.

Başarısız satırlar yedi günlük RETRY_AFTER aralığından sonra yeniden okunabilir. Yeniden deneme başarılı olduktan sonraki ilk CPE denetimi taramasında not temizlenir.

## Risk kabulü talebimi onaylayamıyorum {#cannot-approve-risk-acceptance}

Bir risk kabulü talebi açtıysanız ve onaylayamıyorsanız:

- Kimse kendi talebini onaylayamaz, bir `admin` bile. Panel "Kendi risk kabulü talebinizi onaylayamazsınız." der. İkinci bir kişinin karar vermesi gerekir.
- `admin` ya da `sec_admin` rolündeki başka biri onaylayabilir. Diğer kişilerin en az Projenin belirlediği onay seviyesinde olması gerekir: "Bu talebi onaylamak için yeterli erişiminiz yok." Projedeki erişiminizin o seviyenin altında olduğunu, "Bu ürün güvenlik yöneticisi onayı gerektiriyor." ise yalnız `sec_admin` ve `admin` onaylayabileceğini söyler.

İş akışını [Risk kabulü](../governance/risk-acceptance.md) sayfasında okuyun.

## Issue oluşturulamadı veya hedef reddedildi {#issue-creation-failed}

Harici bir takip sisteminde issue oluşturma başarısız olduğunda:

- Bağlama: bir Projenin issue'ları issue tracker hedefine gider (kayıtlı bir bağlantı ve bir hedef). Bağlama kapalıysa, bağlantısı kapalıysa ya da issue'ları işlemiyorsa veya hedef bulgunun Projesine bağlı hedef değilse oluşturma reddedilir.
- Kimlik bilgisi: bağlantının token'ı geçerli olmalı ve o hedefte issue oluşturma izni olmalıdır. Bağlantıyı **Entegrasyonlar** › **Bağlantılar** altında test edin.
- Hedef: uzaktaki proje taşınmış ya da arşivlenmiş olabilir, ya da issue özelliği kapatılmış olabilir.

Bkz. [Issue takibi ve eşitleme](../integrations/issues-and-tracker-sync.md).

## Entegrasyon bağlantı testi başarısız {#connection-test-failed}

Kayıtlı bir bağlantının testi başarısız olduğunda:

- Adres: https:// ile başlamalıdır. Sayfa bunu söyler; loopback, link-local, bulut üst veri ve ayrılmış adresleri, bunlardan birine çözümlenen bir ana makine adı dahil, reddeder. 10.x ya da 192.168.x gibi özel adreslere izin verilir.
- Hata metni sorunun türünü ve bir referansı verir: zaman aşımı, TLS hatası (sertifika ya da protokol), çözümlenemeyen ana makine adı (DNS), reddedilen bağlantı ya da erişilemeyen ana makine. Ayrıntılar uygulama günlüğünde bu referansın altındadır; referansı yöneticinize iletin.

Daha fazla bilgi: [Entegrasyonlara genel bakış](../integrations/overview.md).

## E-posta bildirimi gelmedi {#email-not-received}

Beklediğiniz bir e-posta gelmiyorsa:

- Uygulama modu: `development` modunda (`APP_MODE`) panel e-posta göndermez, yerine bir günlük satırı yazar. Modu bir `admin` **Ayarlar** › **Uygulama** altında belirler; bkz. [E-posta sunucusu, SIEM iletimi ve uygulama modu](../administration/mail-siem-and-mode.md).
- E-posta sunucusu: SMTP sunucusu girilmemişse (`MAIL_SERVER` boş) hiçbir şey gönderilmez ve günlük bunu söyler. Bir `admin` bunu **Entegrasyonlar** › **E-posta** altında **Bağlantıyı test et** ile kontrol edebilir; test kendi hesabının e-posta adresine bir deneme iletisi gönderir.
- Kendi ayarınız: **Profil** › **E-posta bildirimleri** altında genel ayarın **Kapalı** olmadığını ve **Özel** seçiliyse o türün işaretli olduğunu kontrol edin. **Kendi ayarı olan projeler** altındaki bir Proje kendi ayarına uyar. Bkz. [E-posta bildirimleri](../you/my-preferences.md#email-notifications).
- Projenin ayarı: bir proje bakımcısı, Projenin bildirim ayarlarında tarama e-postalarını ve eskime uyarılarını herkes için kapatabilir.
- Erişiminiz: tarama e-postaları Projede erişimi olan herkese gider; geç kalan tarama, SLA ve düzeltme bekleyen kabul e-postaları geliştirici ya da daha yüksek erişim, zamanlanmış tarama raporları sahip erişimi ister.

Bildirim ayarlarını [Bildirimler ve etkinlik takibi](../notifications/notifications.md) ve [Tarama raporları](../notifications/scan-reports.md) sayfalarında inceleyin.

## Çok fazla e-posta alıyorum {#too-many-emails}

- Ne alacağınızı seçin: bir proje e-postasının sonundaki **E-posta bildirimlerinizi yönetin** bağlantısını ya da **Profil** › **E-posta bildirimleri** bölümünü açın. **Özel** seçip gerekmeyen türlerin işaretini kaldırın ya da **Kapalı** seçin.
- Çok ileti üreten tek bir Proje: Proje sayfasındaki zil düğmesini seçip o Projeye kendi ayarını verin. Diğer Projeler genel ayarınızda kalır.
- **Kapalı** seçiliyken de tarama e-postası geliyorsa: adresiniz büyük olasılıkla Projenin bildirim ayarlarında **Ek e-posta alıcıları (isteğe bağlı)** alanındadır. Bir proje bakımcısından çıkarmasını isteyin.
- Bazı e-postalar her zaman gönderilir, örneğin onay istekleri. Bkz. [Her zaman gönderilenler](../you/my-preferences.md#always-sent).

## Rapor dosyasını indiremiyorum {#cannot-download-report}

Bir tarama raporunu indirme başarısız olursa:

- Erişim: raporun Projesinde sahip erişimi ya da `admin` veya `sec_admin` rolü gerekir.
- Hazır değil: hâlâ hazırlanan bir rapor henüz hazır olmadığını söyler.
- Kaldırılmış dosya: **Rapor dosyalarının saklanacağı gün** (`SCAN_REPORT_FILE_RETENTION_DAYS`, varsayılan 90 gün) süresinden eski dosya kaldırılır; yalnızca raporunun son 3 dosyasından biri olan dosya (`SCAN_REPORT_KEEP_LATEST`) kaldırılmaz. Rapor sayfası "Dosya, saklama politikası gereği" bir tarihte kaldırıldığını söyler; numarası ve SHA-256 değeri durur, elinizdeki bir kopya yine doğrulanabilir.

Daha fazla bilgi için: [Tarama raporları](../notifications/scan-reports.md).

## Elle tarama başlamıyor {#manual-scan-does-not-start}

İsteğe bağlı bir tarama başlamıyorsa:

- Anahtar: bir `admin` **Ayarlar** › **Taramalar** altında **Taramaları etkinleştir** ayarını (`MANUAL_SCAN_ENABLED`, varsayılan kapalı) açmadığı sürece panel "Bu kurulumda elle tarama kapalı (MANUAL_SCAN_ENABLED)." yanıtını verir.
- Tek tarama: bir Ortamda aynı anda tek tarama çalışır. Etkin olanın bitmesini bekleyin ya da iptal edin.
- Rol: depo taraması başlatmak için Projede geliştirici, bakımcı ya da sahip erişimi veya `admin` ya da `sec_admin` rolü gerekir; DAST taraması için bakımcı ya da sahip veya `admin` ya da `sec_admin` gerekir.
- Politika: politikayla dışlanmış bir Proje taranamaz.

Bkz. [Elle taramalar](../scans/manual-scans.md).

## Arayüzde Türkçe ve İngilizce metinler karışık görünüyor {#mixed-language-display}

Türkçe kullanırken arayüzün bazı kısımları İngilizce görünüyorsa:

- Diliniz: kenar çubuğunun altındaki **Dil** menüsünden seçin. **Varsayılan**, yöneticinin belirlediği dili izler (`DEFAULT_LOCALE`). Tarayıcının dili yalnızca ilk giriş diyaloğunda ön seçim yapar; sayfalar yine seçiminizi ya da varsayılanı izler.
- Olduğu gibi kalan metinler: tarayıcı çıktısı, bulgu başlıkları ve açıklamaları, CVE verisi, saklanan değerler, denetim kaydı aksiyon adları ve ayrıntısı ile API yanıtları çevrilmez.

Bkz. [Profil ve Yenilikler](../you/my-preferences.md).

## Giriş sayfasına geri yönlendiriliyorum {#redirected-to-login}

Giriş sayfasına geri döndürülüyorsanız:

- Hareketsizlik: oturum 30 dakika etkinlik olmazsa sona erer.
- **Giriş denemenizin süresi doldu**: giriş çok uzun sürdü ya da bağlantısı daha önce kullanılmıştı, örneğin ikinci bir sekmeden ya da geri düğmesiyle. Yeniden başlamak için **Devam et** düğmesini seçin.
- **Giriş tamamlanmadı**: giriş iptal edildi ya da giriş hizmeti buna izin vermedi. Yeniden deneyebilirsiniz.
- **Kimlik doğrulandı, giriş kapalı**: hesabınız panelde devre dışı bırakılmış; yalnız bir yönetici yeniden açabilir.
- **Hesabınızda e-posta adresi yok**: giriş hizmeti panele bir e-posta adresi vermedi, panelin ise bir adrese ihtiyacı var. Yöneticinizden bir adres eklemesini isteyin.
- **E-posta adresi doğrulanmamış**: giriş hizmeti e-posta adresinizi doğrulamamış ve bu adresli panel hesabı farklı bir girişe ait. Yöneticinize başvurun.
- **Giriş şu anda yapılamıyor**: giriş hizmetine ulaşılamadı. Sayfa, iletebileceğiniz bir referans gösterir.

Daha fazla bilgi: [Giriş ve ilk bakış](../start/sign-in-and-first-look.md).

## Hata referans numarası ve bağıntı kimliği (correlation ID) ile ne yapılır {#error-correlation-id}

Beklenmeyen bir şey başarısız olduğunda panel, hata metni yerine kısa bir referans gösterir: **Beklenmeyen bir hata** sayfasındaki **Referans**, ya da bir iletide "referans" veya "bağıntı kimliği". 12 karakterdir, örneğin `a1b2c3d4e5f6`.

- Referansı yöneticinize iletin.
- Yönetici uygulama günlüğünde onu arar ve tam hatayı orada bulur.

Yöneticiler zamanlanmış işleri **Operasyon** › **İş durumu** altında da kontrol edebilir; bkz. [İş durumu, denetim kaydı ve geriye dönük aksiyonlar](../administration/job-health-and-audit.md).

## Ayrıca bakın {#see-also}

- [Giriş ve ilk bakış](../start/sign-in-and-first-look.md)
- [Bulgu çalışma alanı](../findings/workbench.md)
- [Taramaları içeri almak](../scans/getting-scans-in.md)
- [Ayarlar referansı](../administration/settings.md)
