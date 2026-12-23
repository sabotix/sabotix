---
title: Raporları denetimde kullanma
type: concept
audience: [owner, sec_admin, admin]
verified: 0.9.13
updated: 2026-12-22
endpoints: [reports.scan_report_new, reports.scan_report_delta_new, reports.scan_project_report_new, reports.scan_portfolio_report_new, reports.scan_evidence_pack_new, reports.scan_report_verify]
settings: []
enabled_by:
---

# Raporları denetimde kullanma {#using-reports-in-an-audit}

Tarama raporu, yaptığınız zafiyet taramasının ve bulguları nasıl yönettiğinizin kanıtıdır. Denetçi için tek bir kanıt parçasıdır; denetim sonucu değildir.

## Raporun neyin kanıtı olduğu {#what-a-report-is-evidence-for}

Rapor formları aynı listeyi **Ne alırsınız** panelinde gösterir; uyum eşlemesi eki de basar. Kanıt rapordur; ek, bir gereksinimin karşılandığını iddia etmez.

![Rapor formunun Ne alırsınız paneli](../img/reports/what-you-get.png#only-light)
![Rapor formunun Ne alırsınız paneli](../img/reports/what-you-get-dark.png#only-dark)

| Standart | Kontrol | Rapor ne verir | Denetçi yine de neyi kontrol eder |
|---|---|---|---|
| ISO/IEC 27001:2022 | A.8.8 Teknik açıklıkların yönetimi | Listelenen tarayıcıların bulguları, önem dereceleri ve durumları, listelenen tarihlerde. | Taramanın kapsamınızdaki sistemleri içerdiğini ve bulduklarına karşı harekete geçtiğinizi. |
| ISO/IEC 27001:2022 | A.8.25 – A.8.28 | Uyum eşlemesi ekiyle, her kontrole bağlanan bulgular, OWASP Top 10 2025 kategorilerine göre. Eşleme bilgi amaçlıdır. | Güvenli geliştirme uygulamanızı; tarama bunu göstermez. |
| ISO/IEC 27001:2022 | A.8.29 Geliştirme ve kabulde güvenlik testi | Otomatik güvenlik taramalarının, tarayıcı ve sürümüyle birlikte çalıştığının kaydı. | Testlerin sürecinizin adını koyduğu aşamalarda yapıldığını. |
| PCI DSS v4.0.1 | 11.3.1 İç zafiyet taramaları | Tek bir iç tarama anının kaydı. | Standardın koyduğu aralığı ve dönemdeki her taramanın tarihini. |
| PCI DSS v4.0.1 | 6.3.1 Güvenlik açıkları belirlenir ve riske göre sıralanır | Her bulgu, önem derecesi ve risk seviyesiyle. | Sıralama yönteminizi ve kendi zafiyet bilgisi kaynaklarınızı. |
| SOC 2 | CC7.1 | Tarihli bir zafiyet izleme kaydı. | İzlemenin tüm denetim dönemi boyunca sürdüğünü. |
| NIST SP 800-53 Rev. 5 | RA-5 ve SI-2 | Tarama kaydı; hangi bulguların açık, düzeltilmiş, kabul edilmiş ya da yanlış pozitif olduğu. | Düzeltmelerin kendi politikanıza göre zamanlamasını. |
| KVKK (6698 sayılı Kanun) | Madde 12 | Tek bir teknik tedbirin, zafiyet taramasının kaydı. | Diğer teknik ve idari tedbirleri. |

## Raporun ne olmadığı {#what-a-report-is-not}

Rapor şunlar değildir:

- ISO/IEC 27001 belgelendirmesi ya da bir yönetim sisteminin ya da standardın karşılandığının kanıtı;
- PCI DSS ASV dış taraması (11.3.2); bunu yalnızca onaylı bir tarama sağlayıcısı yapabilir;
- sızma testi (PCI DSS 11.4) ya da düzenleyicinin istediği bağımsız test;
- nitelikli elektronik mühür.

**Bu rapor denetimi nasıl destekler** başlıklı 1.3 bölümü, her PDF ve Word raporunda aynısını söyler. CSV dosyasında bu bölüm yoktur.

## 1.2 bölümü denetçiye ne söyler {#scope-and-method}

**Kapsam ve yöntem** başlıklı 1.2 bölümü şunları listeler:

- rapordaki ortamlar ve her biri için tarayıcılar, sürümleri ve son tarama tarihi;
- güncel taraması olmayan tarama kategorileri ve nedeni; [Tarama kapsamı](../projects/scan-coverage.md) sayfası bunu nasıl veriyorsa öyle;
- sabit yöntem metni: bulgular otomatik tarayıcılardan gelir ve rapor bunları bir kişinin doğruladığını söylemez; AI incelemesi desteksiz bulduğu bir kararın bulgusunu yeniden açabilir, hiçbir bulguyu kapatmaz; bir bulgu açık durumdan bir kişinin kararıyla, bir yöneticinin açtığı otomatik bir kuralla ya da sonraki bir tarama onu artık bildirmediğinde çıkar.

Raporu teslim etmeden önce okuyun. Orada listelenen bir boşluk, denetçinin göreceği bir boşluktur.

## Kaynak ve bütünlük {#origin-and-integrity}

- **Mühürlü PDF:** bir yönetici imza sertifikası ayarladıysa her PDF kurumunuzun kendi sertifikasıyla mühürlenir. Mühür, dosyayı kurumunuzun verdiğini ve o günden beri değişmediğini gösterir. Nitelikli elektronik mühür değildir; bunu şart koşan bir denetçi onu nitelikli mühür olarak kabul etmez.
- **Sertifika ayarlı değil:** PDF mühürsüzdür. SHA-256 değeri yine de rapor numarasıyla saklanır, dosya kontrol edilebilir; ama bu yalnızca dosyanın verildiği gibi olduğunu gösterir, kimin verdiğini göstermez.
- **Word ve CSV:** bunlar düzenlenebilir kopyalardır ve hiçbir zaman mühürlenmez. Denetçiye PDF'i verin.
- **Dosyayı doğrulama:** **Rapor doğrula** altında rapor numarasını ve dosyayı girin. Bkz. [Tarama raporları](scan-reports.md#verify) ve [mühür](scan-reports.md#electronic-seal).

## Bir dönem değil, bir an {#one-moment-not-a-period}

Rapor, hazırlandığı andaki durumu gösterir. Bir denetim dönemi için **Raporu zamanla** ile her hafta ya da her ay bir rapor üretin. Her raporun kendi numarası ve veri anlık görüntüsü vardır; bunları sırayla gösterebilirsiniz. Bkz. [Zamanlanmış raporlar](scan-reports.md#schedules). Bir dönemin tamamını tek seferde teslim etmek için [kanıt paketini](#evidence-pack) kullanın.

## Kanıt paketi {#evidence-pack}

Denetçi bir anı değil bir dönemi soruyorsa **kanıt paketi** isteyin: seçtiğiniz ürünler, projeler ve ortamlar için, en çok 400 günlük bir dönemi kapsayan tek bir zip dosyası. Raporların ve panonun zaten kaydettiklerini toplar; yeni tarama raporu üretmez.

![Kanıt paketi formu](../img/reports/evidence-pack-form.png#only-light)
![Kanıt paketi formu](../img/reports/evidence-pack-form-dark.png#only-dark)

**Nasıl istenir.** Proje sayfasında **Rapor** > **Kanıt paketi**, ürün sayfasında **Kanıt paketi** ya da **Tarama raporları** altında **Yeni kanıt paketi** seçin. Bir ürünü işaretlemek tüm projelerini, bir projeyi işaretlemek tüm ortamlarını kapsar; tek tek ortamlar da işaretlenebilir ve işaretler toplanır. İlk ve son günü girin. Günler UTC'dir ve iki uç da dahildir. Paket arka planda hazırlanır; hazır olunca indireceğiniz sayfaya bağlantı içeren bir e-posta alırsınız. Raporlardaki gibi, aynı anda yalnızca birkaç isteğiniz bekleyebilir.

**Kimler isteyebilir.** Yönetici, güvenlik yöneticisi ya da kapsamdaki her projenin sahibi. Form yalnızca sahibi olduğunuz projeleri listeler; bir ürünü ise yalnızca tüm projelerinin sahibiyseniz gösterir. Manager rolü paket isteyemez ve açamaz.

**İçinde ne var.**

| Dosya | İçeriği |
|---|---|
| `reports/` | Kapsamdaki, dosyası dönem içinde üretilmiş PDF raporlar; verildikleri haliyle. Dosyası saklama politikası gereği silinmiş rapor zip'te yoktur; manifesto bunu söyler ve karmasını tutar. |
| `coverage.csv` | Her ortam ve tarama kategorisi için: dönemdeki başarılı taramalar, ilki ve sonuncusu, dönem sonundaki durum; güncel değilse nedeni. |
| `sla.csv` | Önem derecesine göre: açılan, kapanan, SLA içinde kapanan, süresinden sonra kapanan ve dönem sonunda gecikmiş bulgular. |
| `risk_acceptances.csv` | Dönemde istenen, karara bağlanan ya da yürürlükte olan risk kabulleri: kimin istediği ve kimin karar verdiği, ne zaman, kaynağı, durumu, bitiş tarihi ve bulgu sayısı. Kanıt metni dahil değildir. |
| `false_positives.csv` | Dönemde verilen ya da geri alınan yanlış pozitif kararları; gerekçe ve karar verenle. |
| `audit_log.csv` | Kapsamda dönem içinde kaydedilen eylemler: zaman, eylemi yapanın adı ve rolü, eylem ve ayrıntı. |
| `control_mapping.pdf` | Bu dosyaların hangi kontroller için kanıt olarak kullanılabileceği, kendi sözlerimizle. Uyum beyanı değildir. |
| `manifest.pdf` ve `manifest.json` | Paket numarası, kapsam, dönem, isteyen ve her dosyanın adı, boyutu ve SHA-256 değeri. Dönemde raporu olmayan ortamlar listelenir. |

**Mühür ve doğrulama.** `manifest.pdf`, rapor PDF'i gibi mühürlenir: sertifika ayarlıysa kurumunuzun sertifikasıyla, zaman damgası sunucusu yanıt verirse zaman damgasıyla. Nitelikli elektronik mühür değildir. Zip'in kendisi mühürlenmez; SHA-256 değeri paket numarasıyla saklanır, böylece **Rapor doğrula** paket numarası ve dosyayla zip'in bir kopyasını kontrol eder. Bkz. [mühür](scan-reports.md#electronic-seal).

**Paketteki kişiler.** Paket kişileri ad ve rolle anar: kimin istediği, onayladığı ya da karar verdiği ve denetim kaydında kimin işlem yaptığı. E-posta adresi, IP adresi ve kimlik numarası içermez. Paketin indirilmesi denetim kaydına yazılır; yalnızca ihtiyacı olanlarla paylaşın.

**Sınırlar ve saklama.** Bir paket en çok 100 MB, 200 rapor ve 50.000 denetim kaydı satırı olabilir. Daha büyük kapsam, dönemi ya da kapsamı daraltma önerisiyle reddedilir. Zip, rapor dosyaları kadar saklanır; sonrasında sayfası dosya listesini ve SHA-256 değerini tutar, indirme dosyanın silindiğini söyler.

## Raporu teslim etmeden önce {#handing-it-over}

1. PDF'i proje sayfasındaki **Rapor** menüsünden ya da ürün sayfasındaki **Ürün raporu** ile isteyin.
2. 1.2 ve 1.3 bölümlerini okuyun ve kapsamın denetime uyup uymadığına karar verin.
3. Denetçi bir riski kimin kabul ettiğini ya da bir yanlış pozitifi kimin işaretlediğini ve ne zaman olduğunu soracaksa ayrıntı bölümünü ekleyin. Ortam raporu kararı, kişiyi ve gerekçeyi orada listeler; proje ya da ürün raporu yalnız sayar. Bkz. [Risk kabulü](../governance/risk-acceptance.md).
4. Denetçiye PDF'i, rapor numarasını ve doğrulama adresini verin.

## Ayrıca bakın {#see-also}

- [Tarama raporları](scan-reports.md)
- [Tarama kapsamı](../projects/scan-coverage.md)
- [Risk kabulü](../governance/risk-acceptance.md)
