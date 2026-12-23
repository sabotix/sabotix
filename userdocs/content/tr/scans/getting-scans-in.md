---
title: Taramaları içeri almak
type: how-to
audience: [developer, maintainer, owner]
verified: 0.9.13
updated: 2026-12-22
endpoints: [integration.wizard, integration.scanner_index, integration.ci_index]
settings: [CI_RECIPE_IMAGE_OVERRIDES, MANUAL_SCAN_ENABLED]
enabled_by:
---

# Taramaları içeri almak {#getting-scans-in}

CI entegrasyon sihirbazını, İçe aktarma API'si v3'ü ya da elle taramaları kullanarak güvenlik değerlendirme raporlarını panele aktarın.

## Başlamadan önce {#before-you-start}

- Projeyi sihirbazda seçebilmek için projede bir yetkiniz (doğrudan, ekip ya da Ürün) olmalı; yüklemenin kendisi yalnızca API token'ını kullanır.
- Hedef ürünü ya da projeyi kapsayan `import` izinli bir API token'ına ihtiyacınız vardır.

## İçe aktarma yöntemleri {#ingestion-methods}

Panel, güvenlik taraması verilerini içeri almak için üç temel yöntemi destekler:

1. **CI entegrasyon sihirbazı**: Güvenlik araçlarını çalıştıran ve raporları otomatik olarak yükleyen kopyalanabilir pipeline kodları üretir (**Taramalar › CI entegrasyonu**).
2. **İçe aktarma API'si v3**: [İçe aktarma API'si](app:/help/api/v3) üzerinden HTTP ile programatik olarak rapor yükleyin.
3. **Elle taramalar**: Panel üzerinden isteğe bağlı konteynerli tarama işleri yürütün (**Taramalar › Tarama başlat**). Yalnızca bir yönetici `MANUAL_SCAN_ENABLED` anahtarını açmışsa çalışır ve Bakımcı erişimi gerektirir.

Yönetici bir projeyi baştan (ürün, proje, tarama tanımları, tarama token'ı) [Adım adım Proje ekle](../projects/customer-onboarding.md) akışıyla kurabilir.

## CI araçları ve pipeline'lar {#ci}

Sihirbaz; GitLab CI, GitHub Actions, Azure DevOps, Bitbucket Pipelines ve Jenkins dahil olmak üzere başlıca CI platformları için, ayrıca bir kabuk betiği ve düz curl yüklemesi için otomatik pipeline yapılandırmaları sunar.

Çalıştırma mimarilerini ve platform gereksinimlerini [Nasıl çalışır](app:/integration/ci) bölümünden inceleyebilirsiniz. Hava boşluklu ya da kısıtlı ağ ortamlarında bir yönetici konteyner imajı ayna adreslerini **Ayarlar › Taramalar** altındaki **CI tarifleri** bölümünde, **Tarif imajları (yansı)** ayarından (`CI_RECIPE_IMAGE_OVERRIDES`) belirleyebilir.

### Dependency-Check ve Sonatype OSS Index {#dependency-check-oss-index}

Sihirbazın `Dependency Check Scan` tarayıcısı için ürettiği pipeline, dosyanın başına yakın, `Note:` ile başlayan iki yorum satırı taşır. Bunlar her CI aracında, kabuk betiğinde ve curl yüklemesinde bulunur.

- Birincisi, Dependency-Check'in veritabanını zamanında güncellemek için bir NVD API anahtarına ihtiyaç duyduğunu söyler: `--nvdApiKey "$NVD_API_KEY"` verin.
- İkincisi, Java kütüphaneleri için Dependency-Check'in paket düzeyinde Sonatype OSS Index üzerinden de eşleştirebildiğini ve bunun için bir hesap gerektiğini söyler. Kimlik bilgilerini maskeli CI değişkenlerinde, `$OSS_INDEX_USERNAME` ve `$OSS_INDEX_TOKEN` içinde tutun ve tarayıcı komutuna `--ossIndexUsername "$OSS_INDEX_USERNAME" --ossIndexPassword "$OSS_INDEX_TOKEN" --ossIndexRemoteErrorWarnOnly true` ekleyin. Bunlar olmadan bu eşleştirme kapalı kalır.

Üretilen komut bu seçenekleri içermez ve panel hiçbir kimlik bilgisi saklamaz: seçenekleri pipeline'a, değişkenleri CI ayarlarınıza siz eklersiniz. Tarayıcının [Tarayıcı belgeleri](app:/integration/scanners) altındaki sayfası aynı şeyi tek cümleyle söyler.

### Ortak CI şablonları {#shared-ci-templates}

Ortak CI şablonlarından oluşturulan pipeline'lar şu adımları çalıştırır:

- **Dependency-Check 12.2.2** her akışta tek bir ortak şablondan çalışır. GitLab değişkeni OSS_INDEX_TOKEN ayarlıysa Sonatype OSS Index'e de sorar; bu, kütüphane zafiyetlerini yalnızca NVD'nin CPE eşleştirmesiyle değil paket adıyla da bulur. Java jar akışı artık Trivy imaj taraması çalıştırmaz; Java kütüphaneleri Dependency-Check ve OSS Index'ten gelir.
- **Gizli bilgi taraması**: her akış depo geçmişi üzerinde gitleaks çalıştırır ve raporu **Gitleaks Scan** adıyla yükler. Bulunan gizli bilgiler job günlüğünde gizlenir. Job hiçbir zaman pipeline'ı engellemez. Her Gitleaks bulgusu kuralına göre derecelendirilir: genel bir API anahtarı Orta, diğer her kural Yüksek önem derecesindedir. Hiçbir Gitleaks bulgusu Kritik değildir. Bir bulgu, eşleşmenin bulunduğu satırı gizli bilgisi maskelenmiş olarak gösterir; böylece hiçbir gizli değer bir bulguya ulaşmaz.
- SBOM: her akış, CycloneDX SBOM'u Syft ile üretir; imaj üreten akışlarda oluşturulan imajdan, diğerlerinde kaynak koddan. **CycloneDX SBOM** adıyla yüklenir ve 30 gün boyunca job artifact olarak saklanır. Panelde SBOM bileşen envanterini doldurur; tek başına bulgu açmaz.
- **Go ve .NET için SAST**: bu akışlar, pipeline'ın commit'i üzerinde bir Semgrep taramasını kendi tarama runner'ında çalıştırmasını `POST /api/v3/scans/` üzerinden Sabotix'ten ister. GitLab değişkeni SECOPS_SCAN_TOKEN gerekir: `scan` kapsamlı ve taramasına izin verilen Ürünleri ya da Projeleri olan bir token ([API token'larını yönetin](../administration/api-tokens.md#generate-an-api-token)). Değişken yoksa job bir atlama kaydeder ve yeşil biter. Başarılı olmayan her yanıt job'ı turuncu bitirir (çıkış kodu 75, izin verilen başarısızlık); buna "bir tarama zaten çalışıyor" yanıtı da girer.
- **İlk yüklemeler**: [depo keşfi](../projects/project-management.md#repository-discovery) bir Proje ile bir Ortamı yeni oluşturduğunda, bu ikisine yapılan ilk yüklemeler artık sorun olarak işaretlenmez. Bu, `first_stream_in_environment` bilgisini gönderen panel sürümü canlıya alındığında çalışır; önceki sürümde ilk yükleme eskisi gibi işaretlenir.
- **Yeni bir tarayıcı**: CI şablonu bir tarayıcı eklediğinde, her Projenin o tarayıcıya ilk yüklemesi var olan bir Ortamda yeni bir akış oluşturur. Panel `first_stream_of_scan_type` gönderdiği için bu da artık sorun olarak işaretlenmez. Ortamda zaten bulunan bir tarayıcının değişmiş akış alanı (yeni başlık, servis ya da dal) yine işaretlenir.

## Desteklenen tarayıcılar {#scanners}

Panel; SCA, SAST, DAST, gizli bilgi, lisans ve kod olarak altyapı (IaC) tarayıcıları dahil çok çeşitli araçların çıktılarını kabul eder.

Desteklenen tüm araçların, dosya biçimlerinin ve parametre seçeneklerinin güncel listesi panelde [Tarayıcı belgeleri](app:/integration/scanners) altında yer alır.

## CI sihirbazını kullanma {#using-the-ci-wizard}

Deponuz için bir pipeline yapılandırması oluşturmak üzere şu adımları izleyin:

1. Gezinti kenar çubuğundan **Taramalar › CI entegrasyonu** menüsünü açın.
2. CI aracınızı seçin, ardından tarayıcınızı seçin (her biri komutunu, imajını ve raporunu gösterir; **Tüm belge** bağlantısı tarayıcının sayfasını açar).

    ![CI aracını seçtiğiniz CI entegrasyonu sayfasının 1. adımı](../img/scans/wizard-step1.png#only-light)
    ![CI aracını seçtiğiniz CI entegrasyonu sayfasının 1. adımı](../img/scans/wizard-step1-dark.png#only-dark)
3. Bulguların nereye aktarılacağını tanımlayın:
    - Seçicide bir **Ürün** seçin (ürün önceden var olmalıdır); aramak için yazın.
    - Var olan bir **Proje** seçin ya da yeni bir proje adı girin. Yeni projeler ilk yükleme sırasında otomatik olarak oluşturulur.
    - Var olan bir **Ortam** seçin ya da yeni bir ortam adı girin. Ortamlar bulguları yaşam döngüsü aşamalarına göre ayırır, dallar ise ayırmaz.
    - Ortamın o tarayıcı için zaten akışları varsa **Tarama akışı** bölümü görünür: **Var olan akışı sürdür** seçeneğini kullanın ya da **Yeni bir akış başlat** seçeneğini belirleyin.
    - **Ürün**, **Proje** ve **Ortam** tek satırda durur. Proje ve Ortam alanlarının altındaki bir satır, siz yazarken adın var olup olmadığını (**Mevcut proje**, **Mevcut ortam**) ya da yeni olup ilk yüklemede oluşturulacağını söyler. Adları içe aktarmanın eşleştirdiği gibi eşleştirir: adın çevresindeki boşluklar sayılmaz ama büyük/küçük harf sayılır; bu yüzden `Monarch-api`, `monarch-api` yanında yenidir. Var olan bir ada yakın bir ad **Demek istediniz mi** sorusunu ve bir **Kullan** düğmesini alır. Bir Projenin ya da Ortamın eski adı, güncel adıyla birlikte **için eski ad** olarak görünür: içe aktarma ona ad geçmişi üzerinden ulaşır.
    - **Gelişmiş: akışın adı** bir değer varsayılanından farklı olmadıkça kapalı kalır; altındaki bir satır akışı gösterir. **Akış adı** `test_title` olarak gönderilir; boş bir **Servis**, Projenin Ürün öneki olmadan adı olur.
    - GitLab için **Runner etiketleri** isteğe bağlıdır; virgülle ayrılır (en çok on). Her işe `tags:` olarak yazılır. Runner'larınız etiketsiz iş alıyorsa alanı boş bırakın; runner'ın istediği etiketi taşımayan iş boşuna bekler.
    - GitLab'da ZAP için 3. adım ayrıca **Kayıtlı tanımı Sabotix'in çalıştırmasını iste** seçeneğini sunar: job, platformu kayıtlı bir ZAP tanımını çalıştırması için çağırır ve hiçbir şey yüklemez. Bkz. [CI'dan DAST](dast-from-ci.md#wizard).
    - **Pipeline'ı asla engelleme** varsayılan olarak açıktır (aşağıda). Başarısız bir tarama ya da yüklemenin pipeline'ı durdurması için kapatın.

    ![CI entegrasyonu 3. adım: bulguların nereye gideceği](../img/scans/wizard-options.png#only-light)
    ![CI entegrasyonu 3. adım: bulguların nereye gideceği](../img/scans/wizard-options-dark.png#only-dark)
4. Pipeline kodunu oluşturun ve saklayın:
    - Oluşturulan kodu kopyalayın ya da pipeline dosyasını kaydetmek için indirin.
    - API token'ınızı deponuzda bir CI gizli ortam değişkeni olarak kaydedin. Oluşturulan kod hiçbir gizli anahtar taşımaz.
    - Yöneticiler ve güvenlik yöneticileri, bu adımda **Bu pipeline için token oluştur** düğmesini seçerek doğrudan pipeline'a özel bir token üretebilir. Token `import` kapsamlıdır; proje varsa o projenin satırıyla oluşur, yani ürünün başka projelerini kapsamaz. Proje henüz yoksa satır ürün içindir; sayfa hangisi olduğunu token oluşturmadan önce ve sonra söyler.
    - [Self-servis token'lar](../administration/api-tokens.md#self-service-tokens) açıksa var olan bir Projede developer ya da daha yüksek erişimi olan kişi de düğmeyi alır ve **Geçerlilik süresi** seçer. Henüz var olmayan bir Proje için token Ürün içindir; bunun için `po` rolü ve Üründe bir izin gerekir; başka birine bu seçim için token oluşturamayacağı söylenir.
    - Diğer seçimleriniz korunarak tarayıcı adımına dönmek için **Bu pipeline'a başka bir tarayıcı ekle**'ye tıklayın. Elinizdeki dosyaya yalnızca yeni tarayıcının işlerini ya da adımlarını ekleyin.
    - Raporların ulaştığını sonra denetlemek için **Bu projenin CI yükleme sağlığı**'na tıklayın.

    ![Trivy için üretilen GitLab CI dosyasını gösteren Pipeline kodu adımı](../img/scans/wizard-code.png#only-light)
    ![Trivy için üretilen GitLab CI dosyasını gösteren Pipeline kodu adımı](../img/scans/wizard-code-dark.png#only-dark)

Tarayıcının kendi kimlik bilgileri gerekiyorsa **Bu tarayıcının ihtiyacı** kartı CI/CD değişken adlarını listeler; örneğin Dependency-Check için `$NVD_API_KEY`, Snyk için `$SNYK_TOKEN`. Yalnızca adlar görünür; değerleri maskeli değişken olarak kendiniz saklayın. Tarayıcıyı bir container içinde çalıştıran CI aracının kartında, runner'ın container çalıştırabilmesi gerektiğini söyleyen bir etiket bulunur. Projede kayıtlı tarama tanımları varsa bir bant bunu söyler ve bu pipeline'ın onları okumadığını ekler. GitLab'da [Kayıtlı taramaları CI sihirbazından başlatma](../projects/customer-onboarding.md#platform-mode) bölümü, onları panelin çalıştırmasını anlatır.

### Üretilen pipeline'lar ne yapar {#generated-pipelines}

- **Sırlar Gitleaks raporlarına girmez.** Gitleaks işi sır değerlerini maskeler; değerler ne işin sakladığı rapor dosyasında ne de yüklemede olur.
- **Geçmişi okuyan tarayıcılar tam geçmişi alır.** Gitleaks ve Trufflehog tam klon alır; böylece sığ klon, eski bulguları kapatan bir yüklemenin eski bir commit'teki sırrı kapatmasına yol açamaz.
- **Başarısız tarama ya da yükleme pipeline'ı durdurmaz.** Uyarı olarak görünür ve başarısız taramanın kısmi raporu silinir; sonraki adım onu yükleyemez. 4. adımdaki çip **Pipeline'ı asla engellemez** ya da **Bir hata pipeline'ı durdurur** der. Düz curl yüklemesinde anahtar yoktur.

Bu değişiklikten önce ürettiğiniz pipeline'lar eski kodu korur. Maskelemeyi ve tam klonu almak için yeniden üretip dosyayı değiştirin.

Bir ad, üretilen pipeline koduna yazılır; bu yüzden adlar denetlenir. Sihirbaz ve Import API; satır sonu ya da başka bir denetim karakteri içeren, görünmez ya da yön değiştiren bir karakter içeren (sıfır genişlikli karakterler, bayt sırası işareti, soldan sağa ve sağdan sola gömmeler, geçersiz kılmalar ve yalıtımlar) ya da token veya kimlik bilgisi taşıyan bir adres gibi bir gizli bilgiye benzeyen Ürün, Proje, Ortam, test başlığı ve servis adlarını reddeder. Ret, alanı adlandırır ve değeri hiçbir zaman tekrarlamaz. Soldan sağa işareti ve sağdan sola işareti serbesttir.

## Eski bulguları kapatma {#closing-old-findings}

Tarama raporları var olan bir akışa yeniden aktarıldığında panel bulgu yaşam döngüsü durumlarını değerlendirir:

- **Eski bulguları kapatma**: Aynı akıştaki, yeni raporda yer almayan bulgular yalnızca yükleme bunu istediğinde kapanır (`close_old_findings=true`, sihirbazın **Raporun artık içermediği bulguları kapat** seçeneği). 4. adım üretilen kodun kapatıp kapatmadığını söyler; bazı tarayıcılar hiç kapatmaz.
- **Akış kimliği tutarlılığı**: Bir tarama akışı; ortam, tarama aracı, test başlığı ve servis alanlarıyla tanımlanır. Bu parametrelerin çalıştırmalar arasında aynı kalması, bulgu takibinin kesintisiz sürmesini ve kapatmanın doğru çalışmasını sağlar.
- **Trivy Kubernetes raporları**: `--skip-images` ile çalıştırılan bir küme taraması yine de kümenin kendi bileşenlerini (kontrol düzlemi ve düğüm bileşenleri) raporlar. Panel bunu artık bir imaj taraması saymaz; bu yüzden eski bulguları kapatan bir yükleme, küme akışının imaj zafiyetlerini kapatmaz. Bir manifestte bulunan gizli bilgi (bir ConfigMap'in verisi ya da bir iş yükünün ortam değişkenleri) bir yüklemeden diğerine kimliğini korur; bu yüzden yeni bir yükleme, yeni bir bulgu açıp eskisini kapatmak yerine mevcut bulguyu günceller.

## CI yükleme sağlığı {#ci-upload-health}

Bir pipeline bir tarayıcının raporunu göndermeyi bırakırsa, o tarayıcının bulguları uyarı vermeden eskir. **Operasyon** altındaki **CI yükleme sağlığı** sayfası her proje ve tarayıcı için yüklemelerin gelip gelmediğini ve sonuncusunun neden başarısız olduğunu gösterir. Bkz. [CI yükleme sağlığı](ci-upload-health.md).

## Sonra ne olur {#what-happens-next}

- Pipeline deponuzda çalıştığında, aktarılan bulgular anında proje sayfasında ve bulgular çalışma alanında görüntülenir.
- Yükleme durumunu, araç sürümlerini ve bulgu değişimlerini proje sayfasındaki **Ayrıntılı içe aktarma geçmişi** bölümünden inceleyebilirsiniz.

## Ayrıca bakın {#see-also}

- [Hoş geldiniz](../index.md)
