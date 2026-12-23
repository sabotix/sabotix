---
title: Elle taramalar
type: how-to
audience: [developer, maintainer, owner, sec_admin, admin]
verified: 0.9.13
updated: 2026-12-21
endpoints:
  - manual_scans.run_scan_form
  - manual_scans.list_jobs
  - manual_scans.job_detail
  - manual_scans.schedules
  - manual_scans.api_guide
settings:
  - MANUAL_SCAN_ENABLED
  - MANUAL_SCAN_SCANNERS
  - MANUAL_SCAN_IMAGE_SCAN_ENABLED
  - MANUAL_SCAN_BUILD_SCA_ENABLED
  - MANUAL_SCAN_PUBLIC_CLONE_ENABLED
  - MANUAL_SCAN_DEFAULT_BRANCH
  - MANUAL_SCAN_SCANNER_DB_VOLUME
  - MANUAL_SCAN_SEMGREP_EXCLUDE
  - MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED
  - MANUAL_SCAN_SEMGREP_RULESET
  - MANUAL_SCAN_SEMGREP_RULES_VOLUME
enabled_by: MANUAL_SCAN_ENABLED
---

# Elle taramalar {#manual-scans}

Panelden bir ortamın deposu için tarama başlatın, tarayıcısını ve kurallarını seçin, özel bir registry'deki kapsayıcı imajını tarayın, yinelenen taramalar zamanlayın ya da API ile bir tarama başlatın. Bir taramayı çalışırken izlemek, günlüklerini okumak, yeniden denemek ya da bulguların nasıl kapandığını görmek için bkz. [Taramayı izleme](following-scans.md).

## Başlamadan önce {#before-you-start}

- Tarama başlatmak için projede geliştirici, bakımcı ya da sahip düzeyine ya da `admin` veya `sec_admin` rolüne sahip olmalısınız. **Taramalar › Tarama geçmişi** görebildiğiniz projelerin taramalarını listeler; taramayı iptal etmek ve yeniden denemek, zamanlama oluşturmak veya silmek, formdan tanım kaydetmek ve runner günlüklerini okumak için bakımcı ya da daha yüksek düzey gerekir.
- Ortamın, bağlantısı olan bir ana makinedeki bir deponun ya da github.com veya gitlab.com üzerindeki herkese açık bir deponun adresi olmalı ([Herkese açık depoyu token olmadan tarama](#public-repository)) ve proje politika gereği hariç tutulmamış olmalıdır. Kayıtlı bir web adresinin [DAST taraması](dast-scans.md#dast-run) depo istemez.
- Bir ortamda aynı anda yalnızca bir tarama çalışabilir. Biri etkinken, bitene ya da iptal edilene kadar ikincisi başlatılamaz.
- Nelerin sunulacağını bir yönetici şu ayarlarla belirler:
    - **Ayarlar › Taramalar › Genel › Taramaları etkinleştir** (`MANUAL_SCAN_ENABLED`, varsayılan kapalı).
    - **Ayarlar › Taramalar › Tarayıcı seçimi › Etkin tarayıcılar** (`MANUAL_SCAN_SCANNERS`, varsayılan Trivy).
    - **Ayarlar › Taramalar › Tarayıcı seçimi › Kapsayıcı imajı taramalarını etkinleştir** (`MANUAL_SCAN_IMAGE_SCAN_ENABLED`, varsayılan kapalı).
    - **Ayarlar › Taramalar › Tarayıcı seçimi › Build SCA'yı etkinleştir** (`MANUAL_SCAN_BUILD_SCA_ENABLED`, varsayılan kapalı).
    - **Ayarlar › Taramalar › Runner › Varsayılan branch** (`MANUAL_SCAN_DEFAULT_BRANCH`, varsayılan `main`).
    - **Ayarlar › Taramalar › Runner › Çevrimdışı tarayıcı veritabanları** (`MANUAL_SCAN_SCANNER_DB_VOLUME`, varsayılan boş). Tarayıcı veritabanlarını tutan `pvc/scanner-db` gibi bir claim yazın. Tarama bu claim'in dört dizinini salt okunur bağlar ve veritabanı indirmez; besleme modunda da böyledir. Claim'i güncel tutmak kurulumun işidir.
    - **Ayarlar › Taramalar › Tarayıcı seçimi › Semgrep yol hariç tutmaları** (`MANUAL_SCAN_SEMGREP_EXCLUDE`, varsayılan boş). Semgrep'in atladığı dosyalar için virgülle ayrılmış kalıplar.
    - **Ayarlar › Taramalar › Runner › Semgrep Registry kuralları** (`MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED`, varsayılan kapalı, yalnız `admin` değiştirir). Bir yönetici açana kadar Semgrep yalnız tarama runner'ıyla gelen gömülü açık kuralları çalıştırır; bkz. [Hangi Semgrep kuralları çalışır](#semgrep-rules).
    - **Ayarlar › Taramalar › Runner › Herkese açık depoları token olmadan tara** (`MANUAL_SCAN_PUBLIC_CLONE_ENABLED`, varsayılan kapalı, yalnız `admin` değiştirir, bir sonraki taramadan itibaren uygulanır). Bkz. [Herkese açık depoyu token olmadan tarama](#public-repository).

## Elle tarama başlatma {#run}

1. **Taramalar › Tarama başlat** sayfasını açın. Proje sayfasındaki **Tarama** menüsünde **Tarama başlat** (geliştirici ya da daha yüksek) ve **Ortam yönetimi** sayfasında bir ortamın **Tarama başlat** düğmesi, ortamı seçili olarak aynı formu açar.

    ![Kontrol et'ten sonra Tarama başlat formu: Tarama hazırlığı, alanlar, Taramayı kuyruğa al ve altında Kapsam kontrolü](../img/scans/run-form.png#only-light)
    ![Kontrol et'ten sonra Tarama başlat formu: Tarama hazırlığı, alanlar, Taramayı kuyruğa al ve altında Kapsam kontrolü](../img/scans/run-form-dark.png#only-dark)
2. **Ürün**, **Proje** ve **Ortam** seçin.
3. **Branch / tag / commit ref** alanını doldurun. Alan zorunludur ve boş başlar: form sizin yerinize bir dal doldurmaz.
4. İsterseniz **Kapsam** girin: virgülle ayrılmış alt dizinler. Boş bırakmak tüm depo demektir.
5. **Kontrol et** düğmesini seçin. Ref'i bir commit'e çözer ve kapsamdaki manifestleri listeler (**Kapsam kontrolü**). Liste **Taramayı kuyruğa al** kartının altında açılır; **Şimdi çalıştır** düğmesinin üstündeki tek satırlık özet en kötü durumu ve manifest sayısını verir, listeye bağlantı içerir. Geçersiz bir ref burada ve taramayı kuyruğa alırken, ref'in "çözümlenemedi" olduğunu söyleyen bir iletiyle reddedilir.
6. **Tarayıcı** seçin. Trivy bağımlılıkları denetler ve varsayılan olarak test dizinlerini (`**/tests`, `**/test`, `**/*.Tests`) atlar ([tarama tanımında değiştirin](scan-definitions.md#trivy-skip-dirs)); Semgrep **Semgrep kural setleri**yle (gömülü açık kurallar ve etkinleştirildiğinde Registry paketleri) statik analiz yapar. Etkin olmayan tarayıcılar nedeniyle birlikte soluk gösterilir.
7. **Taramayı kuyruğa al** kartındaki **Şimdi çalıştır** düğmesini seçin. Kart, bir ref seçtikten sonra görünür. Düğme taramayı kuyruğa alır ve sayfasını açar; sayfayı [Taramayı izleme](following-scans.md#job-detail) anlatır.

Ortamın son taraması başka bir branch'te yapıldıysa, kuyruğa almadan önce form bir uyarı gösterir: bu branch'i taramak iki branch'in bulgularını tek bir ortamda karıştırır. Tüm depoyu kapsayan başarılı bir tarama, akışında raporlamadığı bulguları kapatır; bu yüzden yalnız diğer branch'in raporladığı bulgular kapanır. Branch'leri ayrı tutmak için başka bir ortam seçin.

Seçilen projede bildirim alıcısı yoksa form taramadaki yeni bulguların e-postayla gönderilmeyeceğini uyarır; bakımcı ve üstü düzeyler projenin **Bildirim ayarları** sayfasına bağlantı görür.

Formun üstündeki **Tarama hazırlığı** paneli, kurulumun tarama çalıştırıp çalıştıramadığını ve neyin eksik olduğunu gösterir.

Taramalar tarayıcı veritabanı volume'unu okuyorsa ve dispatcher runner namespace'indeki `scanner-data-updater` CronJob'ını okuyabiliyorsa listeye bir **Tarayıcı verisi güncelleyicisi** satırı eklenir. CronJob son 36 saat içinde başarılı olduysa satır hazırdır; daha önce başarılı olduysa ya da hiç başarılı olmadıysa uyarıdır. Satır hiçbir taramayı engellemez. [İş durumu](../administration/job-health-and-audit.md#system-health-indicators) sayfasında aynı CronJob için bir kart vardır.

## Herkese açık depoyu token olmadan tarama {#public-repository}

github.com ya da gitlab.com üzerindeki herkese açık bir depo, bağlantı olmadan ve kendi token'ınız olmadan taranabilir. Bir `admin` **Herkese açık depoları token olmadan tara** ayarını (`MANUAL_SCAN_PUBLIC_CLONE_ENABLED`, **Ayarlar › Taramalar › Runner**) açana kadar kapalıdır.

- **Ne zaman geçerli olur.** Anahtar açıktır, ortamın depo adresi `github.com`, `www.github.com` ya da `gitlab.com` üzerindedir ve o ana makine için **Entegrasyonlar › Bağlantılar** altında bağlantı yoktur. Kayıtlı bir bağlantısı olan ana makine, bağlantı açık da olsa kapalı da olsa, bağlantının kurallarını korur: onun için "token olmadan dene" seçeneği yoktur. Bitbucket, Azure DevOps ve kendi GitLab'ınız dahil başka her ana makine bir bağlantı ister.
- **Ne olur.** **Kontrol et** ve **Şimdi çalıştır**, dalı ya da etiketi ve dosya listesini ana makinenin herkese açık API'sinden kimlik bilgisi olmadan sorar. Tarama runner'ı da depoyu kimlik bilgisi olmadan klonlar. Böyle bir tarama için token saklanmaz ve gönderilmez; Project'in kendi token'ı olsa bile. **Tarama hazırlığı** "github.com üzerinde herkese açık depo: token olmadan taranır." der; klon kimlik bilgisi için de "Gerekmiyor: depo kimlik bilgisi olmadan klonlanır." der. Taramanın sayfası **Depo** altında **Token olmadan klonlandı** gösterir.
- **Kimler kullanabilir.** Herhangi bir taramayı başlatabilenler ([Başlamadan önce](#before-you-start)). Anahtarı yalnız bir `admin` açar ya da kapatır.
- **Sınırlar.**
    - Yalnız yukarıdaki iki ana makine.
    - Depoyu derleyen tarayıcı yok: Dependency-Check ve build SCA'nın .NET paket geri yüklemesi "Tokensiz tarama depoyu derlemez: dosya okuyan bir tarayıcı seçin ya da github.com için bir bağlantı ekleyin." iletisiyle reddedilir. Dosya okuyan tarayıcılar her zamanki gibi çalışır.
    - Submodule'ler ve Git LFS dosyaları alınmaz: submodule klasörü boş kalır, LFS dosyası işaretçi metni olarak kalır.
    - github.com, token olmadan gelen isteklere saatlik bir sınır uygular, gitlab.com da uygulayabilir; kısa sürede çok tarama, sınır geçene kadar reddedilebilir.
    - Deponun Trivy, Grype ya da Syft için taşıdığı yapılandırma dosyası (`trivy.yaml`, `.grype.yaml`, `.syft.yaml`) okunmaz: herkesin yazabildiği bir depo, tarayıcının nereye bağlanacağını seçemez. `.trivyignore` dosyası yine okunur.
    - Tarama runner'ı bu sürümün ya da daha yenisinin imajı olmalıdır. Eski bir imaj taramayı reddeder ve tarama, klonu başarısız olan bir tarama gibi biter (aşağıdaki son madde); bu yüzden bir yönetici anahtarı yalnız bu sürümün runner imajı kullanılmaya başladıktan sonra açar.
- **Depo özel ya da yoksa.** Tarama kuyruğa alınmaz ve sayfa şunu söyler: "github.com bu depoyu, dalı ya da etiketi tokensiz bir okuyucuya göstermedi. Adresi ve dalı ya da etiketi kontrol edin; depo özelse Entegrasyonlar › Bağlantılar altında github.com için bir bağlantı ekleyin." Ana makine istekleri sınırlıyorsa "github.com şu an tokensiz istekleri sınırlıyor. Daha sonra yeniden deneyin ya da github.com için bir bağlantı ekleyin." der. Ana makine yanıt vermezse "github.com tokensiz bir isteğe yanıt vermedi. Daha sonra yeniden deneyin ya da github.com için bir bağlantı ekleyin." der (o ana makine için ad `gitlab.com` olur).
- **Kuyruğa alındıktan sonra değişirse.** Kuyruğa alındıktan sonra özel yapılan bir depo, taramayı "Depo token olmadan klonlanamadı: özel, silinmiş ya da adı değişmiş, ya da host yanıt vermedi. Tarama yeniden denenmedi." iletisiyle bitirir; taramanın sayfasındaki **Taramayı yeniden dene** yeniden dener. Bir `admin` anahtarı kapatmadan önce kuyruğa alınmış bir tarama "Herkese açık depoların tokensiz taranması, bu tarama başlamadan kapatıldı." iletisiyle biter. Ana makinesi için bağlantı kaydedilmeden önce kuyruğa alınmış bir tarama da biter ve bunu söyler: yeniden çalıştırın, o bağlantının kurallarıyla ilerler.

## DAST ile web adresi tarama {#dast}

Kayıtlı bir web adresi, depo olmadan ZAP ile taranır. Çalıştırma, başka bir adresi bir kez tarama ve zamanlama [DAST taramaları](dast-scans.md) sayfasındadır.

## Özel registry'deki bir imajı tarama {#private-registry}

**Trivy Image**, bir kapsayıcı imajını digest'iyle (`<imaj>@sha256:...`) tarar. Anonim erişime izin veren bir registry için başka bir şey gerekmez. Özel bir registry için bir yönetici **Entegrasyonlar › Paket depoları** sayfasında bir profil ekler: ekosistem **Kapsayıcı imaj registry'si (OCI)**, adres `https://<host>` biçiminde, salt okunur bir hesapla Basic auth ya da Bearer token kimlik doğrulaması ve **Bu girişi hangi Projeler kullanabilir**: her Proje ya da yalnız işaretlenen Ürünler ve Projeler. Bir host'un birden çok profili olabilir. Kimlik bilgisi kaydedildikten sonra bir daha okunamaz.

İmaj alanının altındaki **Registry girişi**, imajın registry'sinde bu Projenin kullanabileceği girişleri ve **Girişsiz** seçeneğini listeler. Tek giriş varsa o seçilir; birden çoksa birini siz seçersiniz. "Bu registry'nin bir girişi var, ama bu Proje için değil." notu, oradaki girişlerin başka Projelere ait olduğunu söyler. Kayıtlı bir tarama tanımı girişini saklar. Girişi tarama başlamadan silinen, kapatılan, başka bir host'a taşınan ya da artık Projeye açık olmayan bir tarama sabit bir cümleyle başarısız olur. Kimlik bilgisi yalnız o taramaya, tarama bitince silinen bir dosya olarak ulaşır. Registry imajı sunmazsa başarısız tarama registry host'unu yazar. Özel ağ adresindeki bir registry için ayrıca kurulumun eklediği bir ağ kuralı gerekir.

![Trivy Image digest'i girilmiş Tarama başlat formu; altında tek girişi listeleyen Registry girişi alanı](../img/scans/run-form-registry-login.png#only-light)
![Trivy Image digest'i girilmiş Tarama başlat formu; altında tek girişi listeleyen Registry girişi alanı](../img/scans/run-form-registry-login-dark.png#only-dark)


## Hangi Semgrep kuralları çalışır {#semgrep-rules}

Semgrep taraması, tarama runner imajıyla gelen açık kuralları çalıştırır. Çalıştırma formu bunların kaç tane olduğunu ve hangi diller için olduğunu gösterir. Semgrep Registry'nin `p/default` setinden çok daha azdır; bu yüzden bulgusuz bir tarama kodun temiz olduğu anlamına gelmez. Tarama sayfası böyle bir görevi **Yalnız gömülü açık kurallar: dar kapsam** ile işaretler; görevin altındaki "Kural kaynağı" ile başlayan satır taramanın kullandığı kuralları söyler (kural adresindeki oturum bilgisi ya da token maskelenir).

Registry paketleri (`p/default`, `p/security-audit` ve diğer `p/`, `r/` ve `s/` paketleri) yalnız bir `admin` **Semgrep Registry kuralları** ayarını (`MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED`, varsayılan kapalı, sonraki tarama işinden itibaren geçerli) açtıktan sonra çalışır. Ayar, Registry kurallarının lisans uyarısını gösterir ve onay ister: ayarı açmak, o lisansı kabul etme kararını kuruluşunuzun vermesi demektir.

- **Ayar açık:** istihbarat beslemesi kapalıysa ve **Semgrep güvenlik kural setleri** (`MANUAL_SCAN_SEMGREP_RULESET`) boşsa Semgrep `p/default` çalıştırır. Bu ayara yazılan paketler çalıştırma formunda sunulur ve kullanılır.
- **Ayar kapalı:** `MANUAL_SCAN_SEMGREP_RULESET` ayarına yazılan paketler ayarda kalır ama kullanılmaz. Çalıştırma formu hiçbir Registry paketi sunmaz ve nedenini söyler, API isteğindeki bir Registry paketi HTTP 409 ile reddedilir; **Tarama hazırlığı** da kimsenin kullanmadığı paketleri listeler.
- **Değişiklikten önce kuyruğa alınmış:** Registry paketiyle kuyruğa alınmış bir tarama, işi kurulurken nedenini söyleyen bir cümleyle reddedilir. Yeniden çalıştırın.
- **Kendi kural sunucunuz:** kendi kural sunucunuzun adresi ayar kapalıyken de çalışır. Yalnız Semgrep'in barındırdığı kurallar (paketler, `auto`, semgrep.dev adresleri) ayarı gerektirir.
- **İstihbarat beslemesi açık:** besleme Registry kurallarını taşıyamaz; bu yüzden kurallar yalnız bir yönetici **Semgrep güvenlik kural setleri** alanına ayrıca bir paket yazdığında çalışır.
- **Yerel kurallar:** bir `admin`, kuruluşun kendi kurallarını **Yerel Semgrep kuralları** (`MANUAL_SCAN_SEMGREP_RULES_VOLUME`) olarak bağlayabilir. Semgrep onları gömülü kurallarla birlikte okur ve Semgrep Registry'ye hiç bağlanmaz.

Semgrep taraması yalnız kendisinde bulunan kuralların bulgularını kapatır. Kural setini değiştirdiğinizde yeni sette olmayan kuralların bulguları açık kalır; kaç tane olduğunu **Bulgu özeti** söyler ([ayrıntı](following-scans.md#closing-findings)). CI yüklemesi ise raporunda bulunmayan her şeyi kapatır.

## Tarama davranışı ve akışlar {#scan-behavior}

- **Bir deponun elle taraması, bir CI yüklemesi gibi artık bulamadığını kapatır.** Her çalıştırma kendi akışına yeniden içe aktarılır. Tarama tüm depoyu kapsadıysa ve başarıyla bittiyse o akışta raporlamadığı bulgu kapanır, yeniden raporladığı kapalı bulgu yeniden açılır. Bazı alt dizinleri kapsayan, başarısız olan, iptal edilen ya da zaman aşımına uğrayan ve bağımlılıkların bir kısmını denetleyemeyen taramalar hiçbir şeyi kapatmaz. Daha yeni bir işten sonra gelen eski bir işin raporu da kapatmaz. Trivy taraması yalnız zafiyet arar; bu yüzden lisans, secret ya da yanlış yapılandırma bulgusunu hiç kapatmaz. Tamamlanan ve hiç secret bulmayan bir Gitleaks taraması da önceki secret bulgularını kapatır. Taramanın bu sayfadan, API'den, bir zamanlamadan ya da bir tarama tanımından başlatılması fark etmez. Kayıtlı bir hedefin platform DAST çalıştırmaları da artık görmediklerini kapatır ([ayrıntı](following-scans.md#dast-scan)).
- **Bulgular kendi akışına gelir**; akışın adı `Manual Scan (scanner)` biçimindedir. Aynı taramayı yeniden çalıştırmak bu akışı günceller, CI pipeline'larınızdan gelen içe aktarmalara dokunmaz.

## Zamanlanmış taramalar {#schedules}

Zamanlama bir projeye aittir. **Ürün → proje**, **Sıklık** (Günlük ya da Haftalık), **Haftanın günü**, **Saat** (Türkiye saati), **Kapsam** ve **Tarayıcılar** seçip **Zamanlamayı kaydet** deyin. Her çalışma, projenin depo adresi olan etkin her ortamını son içe aktarılan taramasının branch'inde kuyruğa alır; önceki taraması olmayan ortam atlanır ve zamanlamada gösterilir.

![Tarama zamanlamaları sayfası](../img/scans/schedules.png#only-light)
![Tarama zamanlamaları sayfası](../img/scans/schedules-dark.png#only-dark)

1. **Taramalar › Zamanlamalar** sayfasını açın ya da bir proje sayfasındaki zamanlama düğmesini kullanın.
2. Tablo yapılandırılmış zamanlamaları sonraki çalıştırmalarıyla listeler. Bir satırda **Düzenle** veya **Sil** kullanın.

Kayıtlı bir DAST tarama tanımı da zamanlanabilir; bkz. [DAST taramasını zamanlama](dast-scans.md#dast-schedule).

## API ile tarama tetikleme {#api-trigger}

**Taramalar › API entegrasyonu** çağrıları gösterir: yöneticinin `scan` ve `read` kapsamlarıyla verdiği bir token bir ortamda tarama başlatır ve durumunu okur; runner çıktısı için ayrı `scan_logs` kapsamı gerekir. Tarayıcı, yapılandırma ve ortam başına tek tarama kuralları aynı şekilde geçerlidir.

Kayıtlı bir DAST tarama tanımı aynı şekilde, adıyla ve `ref` olmadan başlatılır; bkz. [Kayıtlı bir DAST taramasını CI'dan çağırma](dast-from-ci.md).

Durum yanıtında, `status` değeri `succeeded` olan bir görevdeki `error`, eksik bir sonuca dair bir nottur (bugün: Trivy bazı Maven sürümlerini belirleyemedi, bkz. [Eksik olarak işaretlenen tarama](following-scans.md#maven-incomplete)), hata değildir. İstemciler başarıyı `status` değerinden belirler.

## Ayrıca bakın {#see-also}

- [DAST taramaları](dast-scans.md)
- [Taramayı izleme](following-scans.md)
- [Taramaları içeri almak](getting-scans-in.md)
- [Bulgu çalışma alanı](../findings/workbench.md)
