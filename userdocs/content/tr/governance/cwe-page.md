---
title: CWE sayfaları
type: how-to
audience: [everyone]
verified: 0.9.9
updated: 2026-11-21
endpoints: [cwe.cwe_detail]
settings: []
enabled_by:
---

# CWE sayfaları {#cwe-pages}

CWE-89 gibi bir zayıflık numarasının ne anlama geldiğini ve açık kod bulgularınızdan hangilerinin onu taşıdığını panelden ayrılmadan görün.

## Başlamadan önce {#before-you-start}

- Oturum açmış her kullanıcı bir CWE sayfasını açabilir.
- Tanım herkes için aynıdır. Sayfadaki sayılar, Projeler, bulgular ve CVE'ler yalnız erişiminiz olan Projeleri kapsar. Yöneticiler, güvenlik yöneticileri ve yöneticiler (manager) her Projeyi görür; diğer herkes erişimi olan Projeleri görür. Hiçbir Projeye erişiminiz yoksa sayılar sıfırdır ve sayfa hiçbir bulgu göstermez.
- Sayfa dış bir servise istek göndermez. Tanım panelle birlikte gelen katalogdan alınır; herkese açık kaynağa giden tek bağlantı panelin dışında açılır.
- Sayfa yalnız okur. Hiçbir bulguyu değiştirmez ve hiçbir şey yazmaz.

## CWE sayfasını açma {#opening}

Bir bulguda, bir CVE sayfasında ya da bir standart sayfasında CWE numarası `/cwe/<numara>` adresine bağlanır, örneğin `/cwe/89`.

1. Bir bulguyu açıp taksonomi satırındaki CWE'yi seçin; ya da bir CVE sayfasını açıp **Zayıflıklar** içindeki bir CWE'yi seçin; ya da bir OWASP kategori rehberini açıp **İlgili CWE tanımları** içindeki bir CWE'yi seçin.
2. Doğrudan gitmek için adresi kendiniz yazın. `/cwe/89`, `/cwe/CWE-89`, `/cwe/cwe-89` ve `/cwe/0089` çalışır: son üçü `/cwe/89` adresine yönlendirilir.

Sıfır, negatif, ondalık noktalı ya da altı haneden uzun bir numara "bulunamadı" yanıtı alır; paketli katalogda olmayan ve görebildiğiniz hiçbir açık bulgunun taşımadığı bir numara da öyle.

## Sayfanın gösterdikleri {#what-it-shows}

- **Üst bölüm**: CWE kimliği, kısa adı ve resmî adı; türü (örneğin Weakness), soyutlama düzeyi (örneğin Base) ve durumu için rozetler. Zayıflık CWE Top 25'te yer alıyorsa bir rozet sırasını ve yılını söyler. **N açık bulguyu görüntüle** bu CWE'nin bulgu listesini açar. `admin` ya da `sec_admin` ayrıca, issue kuralı formunu bu CWE dolu olarak açan **Issue kuralı oluştur** düğmesini görür.
- **Tanım**: katalogdaki açıklama. Yayımlandığı gibi, İngilizce olarak, iki arayüz dilinde de gösterilir.
- **OWASP Top 10 2025**: resmî CWE eşlemesinin bu zayıflığı yerleştirdiği her kategori; adı ve özetiyle. Kategori adı paneldeki rehberi açar; sayı bulguları açar. Eşleme yoksa sayfa bu CWE'nin OWASP Top 10 2025 eşlemesinde olmadığını söyler.
- **Açık bulgular**: önceliği en yüksek altı açık kod bulgusu; her birinde önem derecesi, başlık, Proje ve Ortam, tarayıcı, yaş ve varsa CVE'si. Başlık bulgu sayfasını açar. **Bulgularda aç** listenin tamamını açar.
- **Ortamımızda**: CWE'yi kaç açık bulgunun, Projenin ve Ortamın taşıdığı, en eskisinin yaşı, önem derecesine göre dağılım ve en çok bulgusu olan beş Proje. Bir Proje, bulgu listesini bu CWE ve o Projeye göre süzülmüş açar. Portföyün tamamını görmüyorsanız bir not **Sayılar yalnız erişebildiğiniz projeleri kapsar** der.
- **İlgili CVE'ler**: bu açık bulgularda bulunan en fazla altı CVE kimliği; her birinde onu taşıyan bulgu sayısı. Kimlik [CVE sayfasını](standards-and-cve-pages.md#cve-page) açar; sayı bu CWE ve o CVE'ye sahip bulguları açar. Hiçbir bulguda CVE yoksa kart gösterilmez. Katalogda CWE ile CVE arasında bir bağ yoktur; bu yüzden yalnız kendi bulgularınız kullanılır.
- **Bu CWE'yi anan issue kuralları** (`admin` ve `sec_admin`): kapsamı ve moduyla en fazla beş kural. Bkz. [Kurala göre issue açma](../integrations/issue-rules.md#write-a-rule).
- **Kaynaklar**: paketli kataloğun sürümü ve tarihi, CWE Kullanım Koşulları notu ve MITRE tanımına giden bir bağlantı. Bu bağlantı panelin dışında, yeni sekmede açılır.

## Hangi bulgular sayılır {#which-findings}

Sayfa, **Bulgularda aç**'ın listelediği bulguları sayar: CWE'si tam olarak bu numara olan açık kod bulguları. Açık bulgu; etkin olan, azaltılmamış, yanlış pozitif olmayan, yinelenen olmayan, kapsam dışı olmayan ve riski kabul edilmemiş bulgudur. Üçüncü taraf bileşenlerdeki bulgular (kütüphane ve işletim sistemi paketi bulguları) bir CWE taşısalar bile sayılmaz.

Sayfa ile bulgu listesi aynı kuralı kullandığı için üst bölümdeki sayı, **Bulgularda aç** listesi ile Proje ve CVE bağlantıları birbirini tutar.

## Sayfa eksik olduğunda {#states}

- **Katalogda olmayan bir CWE numarası** görebildiğiniz bir açık bulgu taşıyorsa: sayfa numaranın paketli katalogda olmadığını söyler, tanım göstermez ve bulguları yine listeler. Panel tanım tahmin etmez.
- **Açık bulgusu olmayan bir CWE**: sayfa tanımı ve OWASP eşlemesini sıfır sayılarla gösterir.
- **Yüklenemeyen sayılar**: tanım gösterilir ve sayılar yüklenemediğini söyler. Sayfayı yenileyin; sürerse bir yöneticiden günlüklere bakmasını isteyin.

## Ayrıca bakın {#see-also}

- [Güvenlik standartları ve CVE sayfaları](standards-and-cve-pages.md)
- [Bulgu çalışma alanı](../findings/workbench.md)
- [Bulgu sayfası](../findings/finding-page.md)
