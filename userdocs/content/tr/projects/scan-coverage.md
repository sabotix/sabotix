---
title: Tarama kapsamı
type: how-to
audience: [sec_admin, admin]
verified: 0.9.13
updated: 2026-12-22
endpoints:
  - config.scan_coverage
settings:
  - COVERAGE_EXPECTED_CATEGORIES
  - COVERAGE_FRESHNESS_DAYS
enabled_by:
---

# Tarama kapsamı {#scan-coverage}

Her proje için hangi tarama türlerinin yakın zamanda çalıştığını ve hangilerinin eksik olduğunu görün.

## Başlamadan önce {#before-you-start}

- Kapsam matrisi `admin` ve `sec_admin` rolleri içindir. Başka bir rol 403 alır.
- Proje sayfasındaki **Tarama kapsamı** kartı bu sayfanın sonunda anlatılır.

## Tarama kapsamı matrisini inceleme {#reading-the-scan-coverage-matrix}

1. **Operasyon › Tarama kapsamı** sayfasını açın. Sayfanın başlığı **Tarama kapsamı**'dır.

    ![Tarama kapsam matrisi](../img/projects/coverage.png#only-light)
    ![Tarama kapsam matrisi](../img/projects/coverage-dark.png#only-dark)
2. Üstte iki politika değeri görünür: "Güncellik: ≤ 30 gün" (sayı sizin ayarınızdır) ve "Zorunlu:" ile zorunlu kategoriler (varsayılan SCA ve Secrets).
3. Tabloda her proje için bir satır (**Proje adı** sütununun altında) ve her tarama kategorisi için bir sütun vardır:
   - SAST: statik analiz, örneğin Semgrep, SonarQube veya Fortify.
   - SCA: bağımlılık analizi, örneğin Trivy, Snyk, Grype veya Dependency-Check.
   - DAST: dinamik test, örneğin ZAP, Nuclei veya Burp.
   - Secrets: gizli bilgi tespiti, örneğin Gitleaks veya Trufflehog.
   - SBOM: yazılım malzeme listeleri, örneğin CycloneDX.
   - IaC: kod olarak altyapı, örneğin Checkov veya KICS. Bu sütun yalnızca bir projenin bu kategoride taraması olduğunda ya da kategori zorunlu olduğunda görünür.
4. **Etkin araçlar**, projede sonuç içe aktarmış tarayıcıları listeler.
5. **Ayrıntılar** proje sayfasını açar.

Panelin bu kategorilerden birine atamadığı bir tarayıcı yalnızca **Etkin araçlar** altında görünür.

## Durum rozetleri {#coverage-status-indicators}

Her hücre bir projenin bir kategorideki durumunu gösterir:

- **Güncel**: tazelik penceresi içinde başarılı bir içe aktarma var.
- **Eskimiş**: başarılı içe aktarmalar var ancak en son olanı tazelik penceresinden eski.
- **Doğrulanmamış**: taramalar doğrulama olmadan (eski içe aktarmalar) alınmış; başarılı bir çalıştırma doğrulanamıyor.
- **Başarısız**: başarılı içe aktarma yok ve en sonuncusu başarısız ya da eksik kalmış.
- **Eksik**: bu kategoride tarama yok ve kategori zorunlu.
- **Yok**: bu kategoride tarama yok ve kategori zorunlu değil.
- **Kısmi**: birden çok ortamı olan ve ortamları aynı durumda olmayan proje. En az bir ortam Güncel ya da Eskimiş; bir başkasında tarama yok, son deneme başarısız ya da yalnız doğrulanmamış içe aktarmalar var.
- **Çalıştırma başarısız**: son içe aktarma başarısız ya da eksik kaldığında **Güncel**, **Eskimiş** veya **Doğrulanmamış** rozetinin yanında görünür. Önceki geçerli tarama yine sayılır.
- **Dışarıda kalanlar**: kategorinin son taraması, bir şeyleri (örneğin yolları veya önem derecelerini) dışarıda bırakan kayıtlı bir tarama tanımından çalıştığında görünür. Üzerine gelince tanım ve dışarıda kalanlar görünür. Bkz. [Tarama tanımları](../scans/scan-definitions.md).

Birden çok ortamı olan projede her kategori, her ortam için kendi başına değerlendirilir. **Güncel** ya da **Eskimiş**, her ortamın o durumda olduğu anlamına gelir. Başka her karışım **Kısmi** görünür (hiçbir ortamda güncel ya da eskimiş tarama yoksa **Başarısız** ya da **Doğrulanmamış**).

### Hücre neden böyle görünüyor {#why-a-cell-reads-as-it-does}

**Kısmi**, **Eksik**, **Doğrulanmamış**, **Başarısız** veya **Eskimiş** yazan bir hücrenin nedenini görmek için rozetine basın. Rozet noktalı alt çizgili bir düğmedir: yanında küçük bir kutu açar; klavyeyle (Tab ile rozete gidip Enter veya Boşluk) ve dokunmatik ekranda çalışır, Esc tuşuyla ya da başka bir yere tıklayınca kapanır. Aynı anda tek kutu açıktır. **Güncel** ve **Yok** hücrelerinde açılacak bir şey yoktur. Kutu nedeni tek cümleyle söyler:

- **Kısmi**: ortamlar durumlarına göre, örneğin "Development'ta güncel; Tag Release'te tarama yok."
- **Eksik**: kategori kapsam politikasınca zorunlu ve hiçbir ortamda taraması yok; **Kapsam politikası**'na bağlantı.
- **Doğrulanmamış**: yalnız tamamlanma denetiminden önceki içe aktarmalar var ve sonuncusunun tarihi.
- **Başarısız**: son denemenin durumu, tarihi ve birden çok ortam varsa hangi ortam olduğu.
- **Eskimiş**: son başarılı taramanın tarihi ve aştığı tazelik penceresi.

Birden çok ortamı olan projede kutu her ortamı da listeler: ortamın durumu, bu kategoriyi ona aktaran tarayıcılar ve son başarılı taramanın tarihi; örneğin "Development: Güncel (Trivy Scan, 23 Eki 2026)" ve "Tag Release: tarama yok". Yalnız başka taramaları olan bir ortam, örneğin sürüm etiketi pipeline'larından gelen Fortify, tarayıcısı olmadığı kategoride "tarama yok" gösterir.

Tablonun altındaki **Matrisi okuma** kartında her durum için hücrelerdekiyle aynı rozetle bir satır vardır. **Yok** da burada, bir kez açıklanır: kategori zorunlu olanlar arasında değil ve taraması yok; **Kapsam politikası**'na bağlantı.

## Kapsam politikasını değiştirme {#configuring-coverage-policies}

1. Matris sayfasında **Değiştir**'i seçin ya da **Ayarlar › Taramalar** sayfasını açıp **Kapsam politikası** bölümünü bulun.
2. Şunları ayarlayın:
   - **Zorunlu tarama kategorileri** (`COVERAGE_EXPECTED_CATEGORIES`): her projede olması beklenen kategoriler. Bunlardan birinde güncel taraması olmayan proje kapsam açığı verir. Varsayılan SCA ve Secrets'tır.
   - **Bir tarama şu süre güncel sayılır** (`COVERAGE_FRESHNESS_DAYS`): gün sayısı, 1 ile 365 arasında. Varsayılan 30'dur. Bundan eski son başarılı tarama kategoriyi artık kapsamaz.
3. Sayfayı kaydedin.

## Proje sayfasındaki kapsam kartı {#project-scan-coverage-card}

Her proje sayfasının sağında bir **Tarama kapsamı** kartı vardır:

1. Bir proje sayfasını açın.
2. Kart, en son içe aktarılan beş tarama akışını, her birini son içe aktarmasıyla listeler: **Araç**, **İçe aktarma** tarihi ve **Etkin**, **Yeni** ve **Kapalı** sayıları.
3. Normalde belli bir ritimle çalışan ve ritmini kaçıran akışta "Geç kaldı:" ile başlayan, normalde ne kadar sürdüğünü ve en son ne kadar önce çalıştığını söyleyen bir rozet görünür.
4. **Geçmiş** tüm içe aktarmaların listesini açar.

## Ayrıca bakın {#see-also}

- [Proje yönetimi](project-management.md)
- [Ürün ve proje sayfaları](product-and-project-pages.md)
- [Taramaları içeri alma](../scans/getting-scans-in.md)
