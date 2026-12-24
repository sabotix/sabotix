---
title: Tarama raporları
type: how-to
audience: [owner, sec_admin, admin]
verified: 0.9.19
updated: 2026-12-24
endpoints: [reports.scan_reports, reports.scan_report_new, reports.scan_report_schedules, reports.scan_report_delta_new, reports.scan_report_verify]
settings: [SCAN_REPORT_FILE_RETENTION_DAYS, SCAN_REPORT_KEEP_LATEST, SCAN_REPORT_TSA_URL]
enabled_by:
---

# Tarama raporları {#scan-reports}

Ortamlar, projeler ve ürünler genelinde tarama raporları oluşturun, zamanlayın, karşılaştırın ve doğrulayın.

## Başlamadan önce {#before-you-start}

- Hedef projede veya üründe **Sahip** erişim seviyesine ya da genel `admin` veya `sec_admin` rolüne sahip olmalısınız.
- Geliştiriciler, bakımcılar ve görüntüleyiciler tarama raporu oluşturamaz ya da indiremez.

## Kimler üretebilir ve indirebilir {#who-can-generate-and-download}

Tarama raporlarına erişim proje yönetişim kurallarına dayanır:

- **Yöneticiler ve güvenlik yöneticileri** (`admin` ve `sec_admin`): tüm ürün ve projelerde rapor isteyebilir, görüntüleyebilir ve indirebilir.
- **Proje sahipleri**: doğrudan proje üyeliği, operasyon ekibi ataması ya da ürün sahipliği üzerinden sahip oldukları projeler için rapor üretebilir ve indirebilir.
- **Ürün raporları**: ürün raporunu, ürünün kendisinde sahip seviyesi olan ya da kapsadığı her projenin sahibi olan kişi isteyebilir.
- **Geçmiş listesi kapsamı**: rapor listesi, sahip yetkinizin bulunduğu projelerin raporlarını ve açabildiğiniz ürün raporlarını gösterir.

![Tarama raporları listesi](../img/reports/scan-list.png#only-light)
![Tarama raporları listesi](../img/reports/scan-list-dark.png#only-dark)

## Rapor isteme {#request}

Belirli bir ortam için tarama raporu oluşturun:

1. Proje sayfasını açın ve **Ortamlar** kartını bulun. Belgelemek istediğiniz ortamda **Rapor üret** seçeneğini belirleyin (ya da belirli bir tarama satırındaki **Rapor** düğmesini kullanın).

    ![Yeni tarama raporu formu](../img/reports/new-report.png#only-light)
    ![Yeni tarama raporu formu](../img/reports/new-report-dark.png#only-dark)
2. Rapor kapsamını seçin: tüm tarayıcıları, ortamın geçerli durumunu ya da belirli bir tarama koşusunu belirleyin. Her tarama akışı raporda bir kez yer alır; en yeni koşusu ve kapsadığı koşular gösterilir. Daha eski akışlar işaretlenir.
3. Dahil edilecek bulgu durumlarını işaretleyin: açık, giderildi, risk kabul edildi, yanlış pozitif ya da kapsam dışı.
4. En düşük önem derecesi eşiğini ve rapor biçimini (PDF, Word DOCX ya da CSV) seçin.
5. İsteğe bağlı bölümleri belirleyin: bulgu açıklamaları ve çözüm önerilerini, tarayıcı komut satırı ekini veya uyumluluk eşleme ekini (PCI DSS v4.0.1 ve ISO/IEC 27001:2022 Ek A kontrollerini kapsar) ekleyin.
6. Rapor üst verilerini tanımlayın: belge dilini, gizlilik etiketini (varsayılan *Gizli*), hedef kitleyi ve özel başlığı girin.
7. Talebi gönderin. Rapor arka planda üretilmek üzere kuyruğa alınır. Rapor sayfası durum bilgisini (*Kuyrukta*, *Üretiliyor*, *Hazır* ya da *Başarısız*) görüntüler ve otomatik olarak yenilenir.
8. Rapor hazırlandığında, belgenin paneldeki sayfasına yönlendiren bir bilgilendirme e-postası alırsınız. E-posta hiçbir ek dosya veya bulgu ayrıntısı taşımaz.

## Biçimler ve sınırlar {#formats-and-limits}

Tarama raporları üç biçimde sunulur:

- PDF: kapak sayfası (her tarayıcı bir kez, biliniyorsa sürümüyle), belge kontrol üst verileri, yönetici özeti, önem derecesi dağılımları, bulgu tabloları ve ekleri içeren eksiksiz belgedir. **Kontrol eden** ve **Onaylayan** alanları basılı raporda elle imzalanır. PDF'ler doğrudan tarayıcıda açılır ve elektronik olarak mühürlenebilir.
- Word (DOCX): aynı rapor, düzenlenebilir belge olarak.
- CSV: elektronik tablolar için tablo biçiminde dışa aktarımdır. Elektronik tablonun formül olarak çalıştırabileceği karakterlerin önüne koruyucu bir karakter eklenir; böylece metin olarak kalırlar.

Bağımlılık bulguları OWASP Top 10 2025 A03, Software Supply Chain Failures (tedarik zinciri hataları) kategorisine eşlenir.

Rapor üretiminde aşağıdaki sistem sınırları geçerlidir:

- Bir ortamın PDF raporu en fazla 20.000 bulgu listeler; 2.500 üstünde liste belgenin sonundaki **Ek D**'ye taşınır. Word belgeleri ve karşılaştırma raporları en fazla 2.500, CSV dökümleri en fazla 20.000 bulgu listeler.
- Bir proje ya da ürün raporu en fazla 40 ortamı ve 20.000 bulguyu kapsar.
- Ayrıntılı bulgu açıklamaları ve öneriler PDF ve Word biçimlerinde önem derecesi en yüksek 300 bulgu için basılır; CSV dışa aktarımı tüm satırların açıklamasını içerir.
- Üretilen en yüksek dosya boyutu 25 MB ile sınırlıdır.
- Her kullanıcı aynı anda kuyrukta veya üretilmekte olan en fazla 3 rapora sahip olabilir ve dakikada en fazla 3 rapor talebinde bulunabilir.

## Zamanlanmış raporlar {#schedules}

Düzenli güvenlik takibi için rapor üretimini otomatikleştirin:

![Yeni rapor zamanlaması formu](../img/reports/schedule-form.png#only-light)
![Yeni rapor zamanlaması formu](../img/reports/schedule-form-dark.png#only-dark)

1. Kenar çubuğundan **Analitik › Rapor zamanlamaları** sayfasını açın ya da bir proje sayfasında **Rapor** > **Raporu zamanla** seçeneğini belirleyin.
2. Çalışma sıklığını seçin: her hafta belirli bir iş gününde ya da her ay belirli bir günde (1 ile 28 arası günler).
3. Tarama akışını ve rapor seçeneklerini yapılandırın. Zamanlanmış raporlar her zaman tarayıcıların en son koşularını ya da ortamın geçerli durumunu değerlendirir.
4. Alıcıları gözden geçirin. Zamanlanmış bildirim e-postaları yalnızca proje sahiplerine ve zamanlamayı oluşturan kullanıcıya gider; bu proje için kendi ayarı **Raporlar** türünü kabul etmeyenler listeden çıkar. Bkz. [E-posta bildirimleri](../you/my-preferences.md#email-notifications).
5. Son çalıştırmadan bu yana bulgularda değişiklik olmamışsa, sistem raporu *Değişmedi* olarak işaretler ve mükerrer dosya üretmek yerine mevcut rapora yönlendirir.
6. Bir zamanlamayı otomatik çalışma tarihini beklemeden hemen çalıştırmak için zamanlama listesindeki **Şimdi çalıştır** düğmesini kullanın.

## Karşılaştırma raporları {#comparison}

İki değerlendirme noktası arasındaki ilerlemeyi inceleyin:

1. Bir proje sayfasında **Rapor** > **Karşılaştır** seçeneğini, içe aktarma geçmişindeki bir koşuda **Karşılaştır**'ı ya da hazır bir rapor sayfasında **Daha sonraki bir koşuyla karşılaştır** bağlantısını seçin.
2. Karşılaştırma noktalarını belirleyin: temel nokta (daha önceki bir rapor ya da tarama) ve hedef nokta (sonraki bir koşu ya da güncel veriler).
3. Raporu üreterek değişiklikleri beş grupta inceleyin:
    - **Yeni**: temel noktadan sonra ortaya çıkan ya da yeniden açılan zafiyetler.
    - **Giderildi**: temel noktadan sonra giderilen zafiyetler.
    - **Durumu değişti**: risk kabulüne alınan ya da yanlış pozitif olarak işaretlenen bulgular.
    - **Devam eden**: her iki noktada da açık kalmayı sürdüren zafiyetler.
    - **Görülmedi, kapanmadı**: temelde bulunan, hedefte görülmeyen ve kapatılmamış bulgular.

## Rapor doğrulama {#verify}

Bir tarama raporu belgesinin özgünlüğünü ve bütünlüğünü doğrulayın:

![Tarama raporu doğrula sayfası](../img/reports/verify.png#only-light)
![Tarama raporu doğrula sayfası](../img/reports/verify-dark.png#only-dark)

1. Kenar çubuğundan **Analitik › Tarama raporları** sayfasını açın ve **Rapor doğrula** bağlantısını seçin.
2. Rapor numarasını (`SR-2026-000123` gibi) girin ve belge dosyasını yükleyin ya da dosyanın SHA-256 özet değerini yapıştırın.
3. Doğrulama hizmeti, dosya özetini raporun verildiği anda kaydedilen kriptografik özetle karşılaştırır.
4. Dosya eşleşirse sayfa bunu söyler; raporu açabiliyorsanız projesini ve ortamını da yazar. Mühürlü bir PDF için imzalayanı ve mühür zamanını gösterir. Veriliş tarihi, dosya SHA-256 ve veri anlık görüntüsü SHA-256 değerleri rapor sayfasındadır.

## Elektronik mühür {#electronic-seal}

Kuruluşlar üretilen PDF raporlarını kriptografik olarak mühürleyebilir:

- **PAdES sertifikasyon imzası**: bir yönetici **Entegrasyonlar › E-posta** sayfasındaki **Elektronik mühür** bölümünde (yalnız `admin`) bir imza sertifikası (`.p12`/`.pfx`) tanımladığında, üretilen tüm PDF raporları kurumsal kaynağı ve belge bütünlüğünü kanıtlayan elektronik mühür taşır.
- **Zaman damgası**: **Entegrasyonlar › E-posta › Tarama raporları › Zaman damgası sunucusu (TSA)** alanında (`SCAN_REPORT_TSA_URL`, varsayılan boş; yalnız `admin`) bir RFC 3161 zaman damgası sunucusu tanımlanmışsa, raporlar bağımsız bir zaman damgası alır (PAdES B-T).
- **Biçim kısıtı**: yalnızca PDF belgeleri mühürlenir. Word ve CSV dosyaları düzenlenebilir yapıda olduklarından mühürlenmez.

## Saklama süresi ve dosya yaşam döngüsü {#retention-and-file-lifecycle}

Rapor dosyalarının depolanmasını kurumsal politikalara göre yönetin:

- Bir rapor dosyası üretildikten sonra 90 gün saklanır; gece bakım görevleri ardından onu kaldırır. Yöneticiler bunu **Entegrasyonlar › E-posta › Tarama raporları › Rapor dosyalarının saklanacağı gün** (`SCAN_REPORT_FILE_RETENTION_DAYS`, varsayılan 90) alanından değiştirebilir: 30 ile 3650 arasında bir değer gün sayısını belirler, 0 ise her dosyayı süresiz saklar.
- Her raporun en son dosyaları yaşı ne olursa olsun silinmez. **Son rapor dosyalarını her zaman sakla (rapor başına)** (`SCAN_REPORT_KEEP_LATEST`, varsayılan 3, 0 ile 50 arası; 0 hiçbirini saklamaz) altında bir yönetici kaç dosyanın tutulacağını belirler. "Her rapor", tek bir ortam ve tarayıcı akışı, bir ortamın karşılaştırma raporları, bir proje, bir portföy, bir rapor zamanlaması ya da tek bir kanıt paketi kapsamı (aynı projeler ve ortamlar) anlamına gelir; her dosya biçimi için ve dosyanın üretildiği zamana göre ayrı sayılır. Zaten kaldırılmış bir dosya sayılmaz.
- Temizlik işlemi yalnızca fiziksel belge dosyasını kaldırır. Rapor üst verileri, rapor numaraları, SHA-256 özetleri ve denetim kayıtları veritabanında kalıcı olarak saklanır; böylece geçmiş raporlar her zaman doğrulanabilir.
- Dosyası silinmiş bir raporu indirmeye çalışmak belgenin saklama süresine ulaştığını bildiren bir uyarı döner; istenirse güncel verilerle yeni bir revizyon üretilebilir.

## Ayrıca bakın {#see-also}

- [Giriş ve ilk bakış](../start/sign-in-and-first-look.md)
- [Ürünler ve projeler](../projects/concepts.md)
- [Risk kabulü](../governance/risk-acceptance.md)
