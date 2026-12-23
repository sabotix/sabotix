---
title: Bulgu çalışma alanı
type: how-to
audience: [everyone]
verified: 0.9.9
updated: 2026-11-21
endpoints: [dashboard.all_findings]
settings: [CPE_CHECK_ENABLED, EPSS_THRESHOLD]
enabled_by:
---

# Bulgu çalışma alanı {#findings-workbench}

Projelerinizdeki açık güvenlik bulgularını filtreleyin, arayın ve triyajını yapın.

## Başlamadan önce {#before-you-start}

- Giriş yapmış bir kullanıcı hesabına ihtiyacınız vardır.
- Bulgularını görebilmek için en az bir projeye erişim yetkiniz bulunmalıdır. `admin`, `sec_admin` veya salt okunur `manager` rolündeki kullanıcılar kurumdaki tüm projelerin bulgularını görür; hiçbir projede yetkisi olmayan kullanıcılar boş bir liste görür.

## Adımlar {#steps}

1. Kenar menüsünden **Çalışma › Bulgular** sayfasını açın. Çalışma alanı açık bulgularınızın listesiyle açılır. Üstteki KPI şeridi **Acil**, **Aksiyon gerekli**, **SLA ihlali**, **KEV'de** ve **Puan yok** durumundaki bulguların özet sayılarını gösterir.

    ![Açık ve Tümü anahtarı, KPI şeridi, hazır filtreler ve sonuç tablosuyla bulgu çalışma alanı](../img/findings/workbench.png#only-light)
    ![Açık ve Tümü anahtarı, KPI şeridi, hazır filtreler ve sonuç tablosuyla bulgu çalışma alanı](../img/findings/workbench-dark.png#only-dark)
2. Tablonun üzerindeki hazır filtrelerden birini seçerek listeyi tek tıklamayla daraltın. Tüm açık bulgular için **Açık olanlar**, çözüm süresi geçenler için **SLA ihlali**, CISA KEV listesindeki veya eşik değerine (`EPSS_THRESHOLD`, varsayılan 0.1) eşit ya da üzerindeki EPSS puanına sahip bulgular için **KEV / yüksek EPSS**, henüz incelenmemiş bulgular için **Triyaj bekliyor**, hesabınıza atanmış projeler için **Bana atananlar** veya paket uyuşmazlıkları için **Güvenlik duyurusu uyuşmazlığı** seçeneğini belirleyin.
3. Filtre çubuğunda arama yapın ve filtreleri özelleştirin. Bulgu başlıkları, CVE kimlikleri, etkilenen bileşenler, dosya yolları, açıklamalar ve etiketlerle eşleştirmek için arama kutusuna metin girin. `swagger-ui-5.10.3.jar` gibi taranan bir dosya adı kendi bulgusunu bulur. **Önem derecesi** (**Kritik**, **Yüksek**, **Orta**, **Düşük**), **Risk** (**Acil**, **Aksiyon gerekli**, **Orta**, **Düşük**, **Puan yok**), **Proje** ve **Araç** açılır filtrelerini belirleyin. **Proje** listesi yalnız bu sekmenin sizin için listelediği Projeleri içerir.

    ![Filtre çubuğu: arama, önem derecesi, Daha fazla filtre ve Uygula, numaralı](../img/findings/workbench-filters.png#only-light)
    ![Filtre çubuğu: arama, önem derecesi, Daha fazla filtre ve Uygula, numaralı](../img/findings/workbench-filters-dark.png#only-dark)
4. Gelişmiş ölçütleri görüntülemek için **Daha fazla filtre** alanını açın. **Süre** aralığına, **Doğrulama** durumuna, **Yanlış pozitifler** tercihine (varsayılan olarak hariç tutulur veya yalnız yanlış pozitifler gösterilir), **Güvenlik duyurusu** kararına, Linux paketleri için **Dağıtımın düzeltme durumu** seçeneğine, NVD doğrulaması etkinken (`CPE_CHECK_ENABLED`) **CPE denetimi** sonucuna veya bağlı takip kaydı **Issue** durumuna göre filtreleyin.

    ![Daha fazla filtre açıkken filtre çubuğu, Süre filtresiyle](../img/findings/more-filters.png#only-light)
    ![Daha fazla filtre açıkken filtre çubuğu, Süre filtresiyle](../img/findings/more-filters-dark.png#only-dark)
5. Filtre sorgunuzu çalıştırmak için **Uygula** düğmesini seçin. Siz yazarken liste otomatik olarak yenilenmez. Etkin filtreler, filtre çubuğunun altında kaldırılabilir etiketler olarak gösterilir; filtreleri sıfırlayıp sorun yok durumuna dönmek için **Tümünü temizle** düğmesini seçin.
6. Sonuçları inceleyin ve sıralayın. Tablo **Önem derecesi**, **Bulgu**, **Proje / varlık**, **Araç**, **Risk**, **SLA durumu**, **Süre** ve **Bulunma tarihi** sütunlarını gösterir. İstemci tarafında sıralamak için sütun başlıklarını seçin veya süre ya da önceliğe göre sunucudan sıralamak için **Süre** sütununu kullanın. Sayfalar arasında geçiş yapmak için alttaki sayfalama kontrollerini kullanın.
7. İşlem yapmak için satırları seçin. Geçerli sayfadaki satırları tek tek ya da başlık kutusunu kullanarak **Tümünü seç** seçeneğiyle belirleyin. Satırlar seçildiğinde altta toplu işlem çubuğu belirir.

8. KPI şeridinin üstündeki **Göster** seçimi **Açık** (varsayılan: aktif birikiminiz) ile **Tümü, kapalılar dahil** arasında geçiş yapar. İkincisi projelerinizin tüm bulgularını listeler: düzeltilmiş, yanlış pozitif, mükerrer, kapsam dışı veya riski kabul edilmiş olanlar dahil; tablonun üstündeki satır *kapalılar dahil* der. Her kapalı bulgu durumunu gösteren bir etiket taşır ve filtreler çalışmaya devam eder. Toplu işlem onay kutuları yalnızca açık bulgularda görünür; kapalı bulgular listelenirken toplu işlem çubuğundaki **Eşleşen N kaydın tümünü seç** sunulmaz. **Analitik › Güvenlik duruşu** sayfasındaki **Tüm zamanlar** kartı ile bir CVE ya da güvenlik duyurusu sayfasındaki **Ortamımızda** kartının **Kapalı bulguları göster** bağlantısı bu sayfayı bir durum filtresiyle açar; filtre kaldırabileceğiniz bir **Durum** etiketi olarak görünür.

## Sonra ne olur {#what-happens-next}

- Etkin filtreler tarayıcı URL'sinde korunur; böylece filtrelenmiş görünümü yer imlerine ekleyebilir veya ekip üyeleriyle paylaşabilirsiniz.
- Seçilen bulgular toplu durum değişiklikleri, risk kabulleri veya issue bağlantılarıyla birlikte güncellenebilir.

## Ayrıca bakın {#see-also}

- [Hoş geldiniz](../index.md)
