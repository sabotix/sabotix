---
title: CI yükleme sağlığı
type: how-to
audience: [developer, maintainer, owner, sec_admin, admin]
verified: 0.9.9
updated: 2026-11-21
endpoints: [ci_upload_health.uploads]
settings: [COVERAGE_FRESHNESS_DAYS]
enabled_by:
---

# CI yükleme sağlığı {#ci-upload-health}

Bir pipeline bir tarayıcının raporunu göndermeyi bırakırsa, o tarayıcının bulguları hiçbir uyarı vermeden eskir. **CI yükleme sağlığı** sayfası, her proje ve tarayıcı için yüklemelerin gelip gelmediğini gösterir. Kenar çubuğunda **Operasyon** altındaki **CI yükleme sağlığı** seçeneğini seçin.

Sayfa, üzerinde yetki (grant) sahibi olduğunuz projeleri listeler. Yöneticiler, güvenlik yöneticileri ve müdürler her projeyi görür. Her satır bir proje ve bir tarayıcıdır. Sütunlar şunlardır:

- **Proje** ve **Tarayıcı**. Hiçbir bilinen tarayıcıyla eşleşmeyen bir reddedilen yükleme **Bilinmeyen tarayıcı** olarak listelenir. Projesi bulunamayan bir reddedilen yükleme **Proje çözülemedi** olarak görünür; bunları yalnızca yöneticiler, güvenlik yöneticileri ve müdürler görür.
- **Durum**: satıra uygulanan ilk durum:
    - **Son deneme başarısız**: son yükleme kabul edilmedi ya da sunucu, son kabul edilen yüklemeden sonra bu tarayıcının bir yüklemesini son 7 günde reddetti.
    - **Eskimiş**: son kabul edilen yükleme, tarayıcının sınırından (aşağıda) daha eski.
    - **Kabul edilen yükleme yok**: bu projede bu tarayıcıdan hiçbir yükleme kabul edilmedi.
    - **Güncel**: son kabul edilen yükleme sınır içinde.
- **Son kabul edilen yükleme**: son kabul edilen içe aktarmanın tarihi.
- **Son deneme**: son yüklemenin ne yaptığı. **Kabul edilen** sunucunun raporu aldığı anlamına gelir. Bir güvenlik açığı taramasının çalıştığını göstermeyen SBOM yüklemesi de kabul edilmiş sayılır ve son denemesi **Kabul edilen (yalnız envanter)** olarak görünür. **Kabul edildi, bütünlük denetiminden önce** panelin raporun eksiksiz olup olmadığını denetlemeden önceki bir yüklemeyi işaretler. **Bu tarayıcının biçimi değil**, **Tarama bitmedi** ve **Doğrulanamadı** raporun bitmiş bir tarama olarak alınmadığı anlamına gelir.
- Yükleme sütunu: panelin satır için son 30 günde kaydettiği içe aktarma sayısı.
- Ret sütunu: son 7 günde ve son 30 günde reddedilen yükleme sayısı.
- **Son ret**: sunucunun son reddi için verdiği durum ve kod; tarihi, ortamı ve ayrıntısı. Yöneticiler, güvenlik yöneticileri ve müdürler ayrıca **Tüm reddedilen yüklemeler** seçeneğini görür; bu, Operasyon sayfasındaki reddedilen yüklemeler listesini açar.

Bir satırın tarayıcısının altında "N gün sonra eskimiş sayılır" yazar. Sınır, Gitleaks, Trivy, Dependency-Check, CycloneDX SBOM ve Semgrep için 7 gün; ZAP ve Fortify için 30 gündür. Diğer tarayıcılar, [tarama kapsamı](../projects/scan-coverage.md) sayfasındaki tazelik ayarını kullanır; varsayılanı 30 gündür.

Listeyi daraltmak için bir **Proje** ya da **Tarayıcı** seçin ya da yalnızca güncel olmayan ya da geç kalan tarama akışı olan satırları görmek için **Yalnız sorunlular** kutusunu işaretleyin. **Uygula** seçeneğini seçin; her şeyi yeniden görmek için **Temizle** seçeneğini seçin. Satırlar en kötü durumu en önce gelecek şekilde sıralanır.

Bir reddedilen yükleme 30 gün saklanır. Hiç yüklemesi ve hiç reddi olmayan bir projenin satırı yoktur. Bir satır sorun gösteriyorsa önce **Son ret** ayrıntısına bakın: sunucunun verdiği nedendir. Sonra o tarayıcıyı gönderen pipeline'ı kontrol edin, örneğin [Taramaları içeri almak](getting-scans-in.md#using-the-ci-wizard) sayfasındaki sihirbazla.

## Ayrıca bakın {#see-also}

- [Taramaları içeri almak](getting-scans-in.md)
- [Tarama kapsamı](../projects/scan-coverage.md)
