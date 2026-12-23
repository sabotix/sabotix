---
title: Adım adım Proje ekle
type: how-to
audience:
  - sec_admin
  - admin
verified: 0.9.9
updated: 2026-12-22
endpoints:
  - onboarding.index
  - onboarding.product
  - onboarding.repository
  - onboarding.result
  - onboarding.definitions
  - onboarding.token
  - onboarding.ci
  - onboarding.ci_file
settings:
  - MANUAL_SCAN_PUBLIC_CLONE_ENABLED
enabled_by:
---

# Adım adım Proje ekle {#onboard-a-customer}

Bir projeyi tek bir yönlendirmeli akışta ekleyin: ürün, deposuyla proje, başlangıç tarama tanımları, tarama token'ı ve taramaları başlatan GitLab CI parçası.

## Başlamadan önce {#before-you-start}

- `admin` ya da `sec_admin` rolünüz olmalı. Başka rollerde, proje sahibi dahil, erişim hatası alırsınız.
- Sihirbaz depoyu okuyabilmeli. Özel bir depo ya da kendi sunucunuzdaki bir depo için önce GitLab, GitHub, Azure DevOps ya da Bitbucket bağlantısını ekleyin ([Entegrasyonlara genel bakış](../integrations/overview.md)).
- github.com ya da gitlab.com üzerindeki herkese açık bir depo için bağlantı gerekmez; bunun için Tarama başlat ve **Herkese açık depoları token olmadan tara** (`MANUAL_SCAN_PUBLIC_CLONE_ENABLED`, **Ayarlar › Taramalar › Runner**) açık olmalı, ana makinenin de kapalı olanlar dahil hiçbir bağlantısı olmamalıdır ([Herkese açık depoyu token olmadan tarama](../scans/manual-scans.md#public-repository)).
- Manuel taramalar açık olmalı; kapalıysa platform pipeline'ınızın istediği taramaları reddeder. Sihirbazı onlar olmadan da bitirebilirsiniz.

## Adımlar {#steps}

**Envanter › Proje yönetimi** sayfasını açın ve **Adım adım Proje ekle**'ye tıklayın. Açılan aynı adlı sayfa bitirmediğiniz projeleri de listeler ([Kaldığınız yerden devam](#resuming)). Beş adım var; üstteki şerit nerede olduğunuzu gösterir. Her adım yalnızca siz kaydedince yazar.

### 1. Ürün {#product}

Var olan bir **Ürün** seçin ya da **Yeni ürün…** seçeneğini bırakıp **Yeni ürün adı** alanına ad yazın, sonra **Devam**'a tıklayın. Yeni ürün, [Proje yönetimindeki](project-management.md#creating-a-product) ad kurallarına uyar ve ürünün sahibi siz olursunuz.

### 2. Proje ve depo {#repository}

1. **Depo** alanına depo yolunu (`group/project` gibi) ya da bağlantının kendi ana makinesindeki adresini yazın. Birden fazla bağlantınız varsa **Bağlantı** listesinden seçin. Bağlantı gerektirmeyen herkese açık bir depo için tam adresini yazın (`https://github.com/owner/repository` gibi); sihirbaz onu token olmadan okur. Başka her adres reddedilir.
2. **Ara**'ya tıklayın. İnceleme, sihirbazın yazacağı **Proje adı** ve **Ortam adı** değerlerini gösterir ve her birinin var olup olmadığını söyler. Var olan proje ya da ortam genişletilir, ikinci kez oluşturulmaz.
3. Adları kontrol edin, sonra **Projeyi ve depoyu kaydet**'e tıklayın.

Ortam adı varsayılan olarak `Development` gelir; CI şablonlarının gönderdiği ad budur. Ortamın başka bir depo adresi varsa, ana makinenin adresini öneren kutuyu işaretlemedikçe o adres kalır. Ürünün zaten sahip olduğu bir projeyle sürdürmek için **Ya da bu ürünün zaten sahip olduğu bir projeyle devam edin** altındaki etiketleri kullanın.

### 3. Tarama tanımları {#definitions}

Adım üç hazır ayar sunar: `gitleaks-default`, `trivy-default` ve `semgrep-default`. Seçenekleri boştur; her biri kurulumun kendi varsayılanlarıyla çalışır, bu yüzden hiçbir rapor projenin kimsenin seçmediği bir şeyi atladığını söylemez. **İşaretli tanımları oluştur**'a tıklayın.

Projede zaten olan hazır ayar **Var** olarak işaretlenir ve ikinci kez oluşturulmaz. Tarayıcısını bu kurulumun çalıştıramadığı hazır ayar gri görünür; nedeni yanında yazar. Tanımı sonradan kendi sayfasında düzenleyin. **Token'a geç** adımdan çıkar.

### 4. Tarama token'ı {#token}

**Token adı**nı kontrol edin; önerilen ad `onb-` ile projenin adıdır. Sonra **Token'ı oluştur**'a tıklayın. Token `scan` kapsamlıdır ve yalnızca bu projeyi kapsar. Tarama başlatır, başka bir şey yapmaz.

Değer bir kez, düğmeye yanıt veren sayfada görünür. **Kopyala**'ya tıklayıp CI'ınızda `$SECOPS_SCAN_TOKEN` adlı maskeli bir CI/CD değişkenine koyun. Panel değeri bir daha gösteremez; API token'ları sayfası da gösteremez. Alınmış bir ad ikinci token oluşturmaz. Projeyi zaten kapsayan canlı `scan` token'ları listelenir; CI'ınızda biri varsa adımı atlayabilirsiniz.

### 5. CI parçası {#ci}

Adım, seçilen her tanımı varsayılan branch'te platforma çalıştırtan bir GitLab CI işi yazar. **Ortam**'ı ve **Başlatılacak tarama tanımları**'nı seçin, yeniden yazmak için **Parçayı güncelle**'ye tıklayın.

1. GitLab projesine maskeli `$SECOPS_SCAN_TOKEN` değişkenini ekleyin ve 4. adımdaki token'ı verin.
2. İşi `.gitlab-ci.yml` dosyasına ekleyip push edin.

Depo, github.com gibi GitLab CI işi çalıştırmayan bir ana makinedeyse adım bunu söyler. Adımı bırakıp sonuç sayfasında **Şimdi tarama çalıştır**'a tıklayabilirsiniz.

Parçada hiçbir zaman token olmaz. Platform bir çağrıyı reddederse iş nedenini yazar ve 75 çıkış koduyla biter; GitLab bunu başarısız pipeline olarak değil, uyarı olarak gösterir. Bitirince **Tamam: sonucu göster**'e tıklayın.

## Kayıtlı taramaları CI sihirbazından başlatma {#platform-mode}

**Taramalar › CI entegrasyonu** sihirbazının 5. adımdakiyle aynı işi yazan üçüncü bir modu var. Proje ve kayıtlı tarama tanımları önceden varsa ve tarayıcıları runner'ınız yerine panelin çalıştırmasını istiyorsanız bu modu kullanın. İş tarayıcı çalıştırmaz, rapor yüklemez. Tarayıcı pipeline'ınızda çalışacaksa ya da rapor başka yerden geliyorsa yükleme modlarından birini seçin. Bu sürümde mod yalnızca GitLab içindir.

1. 2. adımda **Ya da kayıtlı bir taramayı platformda başlatın** altındaki **Kayıtlı bir tarama tanımını başlat**'a tıklayın. 3. adımda bunun yerine **Kayıtlı bir tarama tanımını platformda başlat**'ı da seçebilirsiniz.
2. Ürünü, projeyi ve ortamı seçin. Proje yoksa sayfa önce onu ve tanımlarını oluşturmanızı söyler; yöneticiler ve güvenlik yöneticileri bu sihirbaza bağlantı da görür.
3. **Başlatılacak tarama tanımları** altında tanımları işaretleyin, sonra **Pipeline'ı üret**'e tıklayın.
4. Kodu kopyalayın. Sihirbaz oturum açmış her role açıktır; token için **Bu Proje için bir tarama token'ı oluştur**'a tıklayın. Bu düğmeyi yalnızca yöneticiler ve güvenlik yöneticileri görür, diğerleri token'ı onlardan ister. Token `scan` kapsamlıdır, yalnızca o projeyi kapsar ve bir kez gösterilir.

İş yalnızca varsayılan branch'inizde çalışır. Her tarama kendi tarama akışını yazar ve hiçbir bulguyu kapatmaz.

## Sonra ne olur {#what-happens-next}

Sonuç sayfası her adımı **Tamam**, **Eksik** ya da **Engellendi** olarak listeler. Üstteki **Devam** tamamlanmamış ilk adıma götürür, **Şimdi tarama çalıştır** da projenin deposu için Tarama başlat sayfasını açar. **Sonraki adımlar** proje sayfasına, tarama tanımlarına, API token'larına, bir tarama çalıştırmaya, zamanlamalara ve [CI yükleme sağlığına](../scans/ci-upload-health.md) bağlanır.

CI parçası yalnızca platformda tarama başlatır. Bir tarayıcıyı kendi CI'ınızda çalıştırıp raporunu yüklemek için aynı sayfadan CI sihirbazını açın ([Taramaları içeri almak](../scans/getting-scans-in.md#ci)).

Bitirdiğiniz her adım denetim kaydına bir `onboarding_step` satırı yazar; tek bir süzgeç kurulumun tamamını gösterir.

### Kaldığınız yerden devam {#resuming}

Sihirbaz ilerlemeyi saklamaz. **Henüz bitmedi** listesi, depo adresi olup tarama tanımı ya da kendisini kapsayan canlı token'ı olmayan projeleri gösterir; bunu veriden okur. İlk eksik adıma gitmek için satırdaki **Devam**'a tıklayın.

## Ayrıca bakın {#see-also}

- [Proje yönetimi, erişim yetkileri ve depo keşfi](project-management.md)
- [Taramaları içeri almak](../scans/getting-scans-in.md)
- [API token'larını yönetin](../administration/api-tokens.md)
