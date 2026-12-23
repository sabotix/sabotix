---
title: DAST taramaları
type: how-to
audience: [developer, maintainer, owner, sec_admin, admin]
verified: 0.9.10
updated: 2026-12-10
endpoints:
  - manual_scans.run_dast_form
  - manual_scans.run_dast_submit
  - manual_scans.preview_dast
  - manual_scans.schedules
settings: []
enabled_by:
---

# DAST taramaları {#dast-scans}

Kayıtlı bir DAST tarama tanımını panelden bir kez ya da zamanlamayla çalıştırın. Bir depoyu taramak için bkz. [Elle taramalar](manual-scans.md).

## DAST taraması çalıştırma {#dast-run}

DAST taraması, kayıtlı bir web adresini ZAP ile, Sabotix'in kendi tarama runner'ından tarar. Bir [DAST tarama tanımından](scan-definitions.md#dast-definitions) başlar; bu yüzden branch sorulmaz. API tanımı da aynı şekilde çalışır; bkz. [API taramaları](dast-api-scans.md).

### Başlamadan önce {#dast-before-you-start}

- DAST taraması başlatmak için projede `maintainer` ya da `owner` düzeyi veya `admin` ya da `sec_admin` rolü gerekir. `developer` depo taramaları başlatabilir ama bunu başlatamaz: **Web adresi (DAST)** bölümü, **Şimdi çalıştır** ve **Zamanla** gizlidir ve çalıştırma sayfası reddedilir.
- Bir yönetici kurulum için ZAP'ı kurmuş olmalı: ZAP imajını **Ayarlar › Taramalar › Runner › ZAP imajı** altında (digest ile sabitlenmiş: `@sha256:...` ile biten tek bir referans ya da bir etiket ile altındaki **ZAP imajı digest'i**; boş bırakılırsa platform DAST kapalı kalır) vermiş ve ZAP'ı **Ayarlar › Taramalar › Tarayıcı seçimi › Etkin tarayıcılar** altına eklemiş olmalı; **Taramaları etkinleştir** de açık olmalıdır. **Tarama gönderimi** **Tarama runner'ları** ise `dast` etiketli ve ZAP'ı olan bir [tarama runner'ı](../administration/scan-runners.md) da gerekir; ZAP imajı yalnız bu runner taramaları kendi kapsayıcısında çalıştırmıyorsa gerekir. Yalnız `admin` değiştirebilir ve her değişiklik denetim günlüğüne yazılır. ZAP kurulana kadar DAST tarama tanımları kaydedilebilir, hiçbir şey çalışmaz: çalıştırma sayfası bunu söyler, **Tarama başlat** düğmesi devre dışıdır ve **Tarama hazırlığı**ndaki **ZAP imajı** satırı engellidir. Satır neyin eksik olduğunu söyler: sabitlenmiş ZAP imajı yok ya da ZAP etkin tarayıcılar arasında değil.
- **DAST ana makineleri** satırı, DAST ana makine listesinin tanımın kayıtlı adresine izin verip vermediğini gösterir. Hazır olduğunda örneğin "app.example.com ana makinesi DAST ana makine listesinde." yazar; uyarı hangi parçanın eksik olduğunu söyler: ana makine, portu, https ya da etkin tarama izni. Bkz. [Ana makineler](../integrations/dast-routing.md#hosts).
- Bir ortamda aynı anda bir tarama, kurulum genelinde ise bir ana makinede aynı anda bir DAST taraması çalışır. Aynı ana makinenin ikinci taraması reddedilir.

### Başlatma {#dast-start}

1. **Taramalar › Tarama başlat** sayfasını açın. Depo formunun üstündeki **Web adresi (DAST)** bölümü, başlatabileceğiniz DAST tarama tanımlarını Ortamı, **Hedef**i ve **Mod**uyla listeler. Etkin olan kırmızıdır.
2. Bir satırda **Şimdi çalıştır**'ı seçin. **DAST taraması çalıştır** sayfası kayıtlı **Hedef**i, **Akış**ı, **Örümcek** süresini, **Son çalışma**yı, **Son içe aktarma**yı ve Ürünün ana makineye uyan **DAST yönlendirmesi** kurallarını gösterir. **Tarama başlat**'ı seçin.

Tarama kendi sayfasında açılır; bkz. [Taramayı izleme](following-scans.md#job-detail). Sayfa hedefi, akışı, modu, ziyaret edilen URL'leri, yönlendirmeyi ve bakımcılara ZAP'ın HTML raporunu gösterir.

### Başka bir adresi bir kez tarama {#dast-override}

**Bu çalıştırma için geçersiz kıl**'ı açın, **Bu çalıştırmanın web adresi**ni değiştirin ve **Etkisini denetle**'yi seçin. Sayfa, hiçbir şey başlamadan önce çalıştırmanın ne yapacağını söyler. Mod ve örümcek süresi tanımınki olarak kalır: etkin tarama kayıtlı, onaylanmış bir seçimdir, hiçbir zaman çalıştırma anı seçeneği değildir. Etkin bir tanım başka bir ana makineye yöneltilemez, API tanımı da yöneltilemez (belgesi kayıtlı ana makineye aittir) ve yeni adres ana makine listesinden geçmelidir. Üç durum vardır:

- **Aynı adres.** Sayfa "Bu çalıştırma DAST dast-dev akışına aittir. Taramanın yeniden görmediği bulgular kapatılır." der. Bulguları kapatan tek durum budur ve yalnız tarama tamamlandığında ve ziyaret edilen URL listesini yazdığında kapatır.
- **Aynı ana makine, başka yol.** Çalıştırma kayıtlı akışa aittir. ZAP taramaya o adresten başlar ve bağlantıları takip ederek ana makinenin tamamını gezebilir; bu yüzden tarama o yolla sınırlı değildir. Hiçbir şey kapatılmaz; kayıtlı adresin bulguları olduğu gibi kalır.
- **Başka ana makine.** Çalıştırma kayıtlı akışa ait değildir. Bulguları, tanımın başlığının sonuna "(ad hoc)" eklenmiş ayrı bir akışta açılır ve kayıtlı akışta hiçbir şey değişmez.

Geçersiz kılma kaydedilmez. Saklamak için yalnız bakımcılara, sahiplere, `admin` ve `sec_admin` rolüne gösterilen **Tanımı güncelle**'yi işaretleyin. Tanım önce yeni adresle yeni bir sürüm olarak kaydedilir (ana makine listesi denetlenir ve değişiklik denetim günlüğüne yazılır), çalıştırma da ilk durumdaki gibi onun akışına ait olur. Başlatmak için **Geçersiz kılmayla çalıştır**'ı seçin.

Hangi durum olursa olsun, başarısız olan, durdurulan ya da ziyaret edilen URL listesini yazmayan bir çalıştırma hiçbir şeyi kapatmaz. Tarama sayfası bunu söyler.

## DAST taramasını zamanlama {#dast-schedule}

Bir zamanlama bir DAST tarama tanımı çalıştırabilir. Tanımın **Tarama tanımları**'ndaki satırında **Zamanla**'yı seçin ya da **Taramalar › Zamanlamalar**'ı açın, projeyi, sonra **Kayıtlı bir tarama tanımı**nı seçin ve tanımı **Kayıtlı tanım kullan** altında seçin. Projenin deposu olması gerekmez: DAST tarama tanımı olan bir proje sunulur. Satır **Zamanla** ve **Şimdi çalıştır**'ı yalnız DAST taraması başlatabilenlere ve yalnız ZAP kurulduktan sonra gösterir; o zamana kadar eksik olanı söyler.

- Tanım kendi Ortamında, kayıtlı web adresine karşı, depo ya da branch olmadan çalışır. Zamanlama adresi hiçbir zaman geçersiz kılmaz.
- **Saat** tarama penceresidir: tarama, her [zamanlamada](manual-scans.md#schedules) olduğu gibi seçtiğiniz **Sıklık** ve gün ile o saatte kuyruğa alınır. Bir projenin tek zamanlaması vardır.
- Etkin bir tanım formda ve tabloda kırmızı görünür.
- Ana makine listesi ve ana makine başına tek tarama sınırı her çalıştırmada ve tarama başlarken yeniden denetlenir. Denetimin reddettiği bir çalıştırma kuyruğa alınmaz ve zamanlama nedenini gösterir; örneğin ana makine listeden kaldırıldığında ya da aynı ana makinenin başka bir taraması çalışırken.

## Ayrıca bakın {#see-also}

- [Elle taramalar](manual-scans.md)
- [Tarama tanımları](scan-definitions.md)
- [OpenAPI belgesinden API tarama](dast-api-scans.md)
- [Kayıtlı bir DAST taramasını CI'dan çağırma](dast-from-ci.md)
- [Taramayı izleme](following-scans.md)
