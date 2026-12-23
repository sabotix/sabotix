---
title: Otomatik risk kuralları ve düzeltme bekleyen kabul
type: how-to
audience:
  - sec_admin
  - admin
  - maintainer
  - owner
verified: 0.9.9
updated: 2026-11-21
endpoints:
  - config.config_rules
  - config.no_fix_auto_ra_dashboard
  - config.package_registries
settings:
  - NO_FIX_AUTO_RA_ENABLED
  - NO_FIX_RECHECK_INTERVAL_DAYS
  - NO_FIX_EVIDENCE_MAX_AGE_DAYS
  - NO_FIX_TARGET_BRANCH_POLICY
  - NO_FIX_TRUST_LOCAL_ADVISORY_RANGES
enabled_by:
---

# Otomatik risk kuralları ve düzeltme bekleyen kabul {#automatic-risk-rules-and-awaiting-fix-acceptance}

Hedeflenen zafiyetler için kural tabanlı ön onayları ve henüz düzeltmesi bulunmayan bağımlılık bulgularının otomatik risk kabulünü yapılandırın.

## Başlamadan önce {#before-you-start}

- **Otomatik risk kuralları** sayfasını oturum açmış her kullanıcı açabilir; **Düzeltme bekleyen kabuller** ve **Paket depoları** sayfaları `admin` ve `sec_admin` içindir.
- Genel otomatik risk kuralları oluşturmak veya düzenlemek için `admin` ya da `sec_admin` rolüne sahip olmalısınız.
- Ürün ya da proje kapsamlı kurallar oluşturmak için hedeflenen her ürün veya projede en az `maintainer` ya da `owner` erişiminiz bulunmalıdır.

## Otomatik risk kuralları oluşturma ve yönetme {#auto-rules}

Otomatik risk kabulü kuralları, açık bulguları belirlediğiniz ölçütlere göre değerlendirir. Bir bulgu kural ile eşleştiğinde motor otomatik olarak önceden onaylanmış bir risk kabulü kaydı oluşturur ve bulgunun durumunu **Risk kabul edildi** olarak günceller.

![Politika rehberi ve kural tablosuyla Otomatik risk kabulü kuralları sayfası](../img/governance/auto-rules.png#only-light)
![Politika rehberi ve kural tablosuyla Otomatik risk kabulü kuralları sayfası](../img/governance/auto-rules-dark.png#only-dark)

### Kural ekleme {#adding-a-rule}

1. **Yönetişim › Otomatik risk kuralları** sayfasını açın.
2. **Kural ekle** düğmesini seçin.
3. **Otomatik risk kuralı ekle** penceresinde zorunlu **Kural adı** alanını doldurun.
4. Kuralın **Kapsam** türünü belirleyin:
    - **Genel (tüm projeler)**: Tüm ürün ve projelerde geçerli olur (yalnızca `admin` ya da `sec_admin`).
    - **Ürün başına kapsam**: Yalnızca seçilen ürünlerle sınırlıdır (seçilen her ürün için `maintainer` yetkisi gerekir).
    - **Proje başına kapsam**: Yalnızca seçilen projelerle sınırlıdır (seçilen her proje için `maintainer` yetkisi gerekir).
5. Eşleşme ölçütlerini belirleyin. Bir kuralda **CVE**, **Bileşen adı** ya da ikisi birden bulunmalıdır; form ikisi de boş olan kuralı kabul etmez, ikisi de olmadan kaydedilmiş bir kural ise hiç çalışmaz:
    - **CVE**: Tam bir CVE tanımlayıcısı.
    - **Bileşen adı**: Paket ya da bileşen adında aranan metin parçası (örneğin `log4j-core`).
    - **En yüksek önem derecesi**: Üst önem sınırı (`Kısıtlama yok`, `Kritik ve altı`, `Yüksek ve altı`, `Orta ve altı` [varsayılan], `Düşük ve altı` ya da `Yalnız bilgi`).
    - **En yüksek risk seviyesi**: Üst hesaplanan risk seviyesi (`Kısıtlama yok`, `Aksiyon gerekli ve altı`, `Orta ve altı` ya da `Yalnız düşük`).
6. Kaydetmeden önce penceredeki sayıya bakın: kuralın kabul edeceği açık bulguların sayısını ve bir örneğini gösterir. Kural reddedilecekse pencere nedenini söyler.
7. **Kural oluştur** (düzenlerken **Değişiklikleri kaydet**) düğmesini seçin.

### Güvenlik sınırları ve çalıştırma {#guardrails-and-execution}

Kural motoru, kural yapılandırmasıyla aşılamayan güvenlik sınırları uygular:

- **Gizli bilgi ve lisans bulguları engellenir**: Kural, CVE'si ya da bileşeni eşleşse bile hiçbir gizli bilgi bulgusunu (sızan bir kimlik bilgisi kabul edilmez, değiştirilir) ya da lisans bulgusunu kabul etmez.
- **Acil bulgular engellenir**: Risk seviyesi `urgent` (Acil) olan bulgular kesinlikle otomatik olarak kabul edilmez. CISA KEV kataloğunda listelenen tüm CVE bulguları bu koruma kapsamındadır.
- **Puansız ve güncel olmayan puanlar engellenir**: Hesaplanmış risk seviyesi bulunmayan veya puanı en son tehdit istihbaratı güncellemesinden önce hesaplanmış bulgular yeniden puanlanana kadar işleme alınmaz.
- **Yalnızca etkin bulgular**: Kurallar yalnızca henüz çözülmemiş, kabul edilmemiş, mükerrer işaretlenmemiş, yanlış pozitif olarak kapatılmamış ya da kapsam dışı bırakılmamış etkin bulguları değerlendirir.
- **İzlenebilir ön onay**: Bulgular eşleştiğinde panel Risk kabulleri listesinde `Auto-Rule: <kural adı>` adlı onaylı bir risk kabulü oluşturur, bulguları **Risk kabul edildi** durumuna alır ve kuralın adını taşıyan bir denetim kaydı yazar.
- **Zamanlama**: Kurallar her gece 05:15'te (Türkiye saati), gecenin tehdit istihbaratı güncellemesinden sonra çalışır.

## Düzeltme bekleyen kabul {#no-fix}

Düzeltme bekleyen kabul yalnız **Zafiyet istihbaratı › Düzeltme bekleyen kabul: kurallar ve sınırlar › Düzeltme bekleyen kabul** (`NO_FIX_AUTO_RA_ENABLED`, varsayılan kapalı) açıkken çalışır. Ayarı yalnız `admin` değiştirebilir. 0.8.26 sürümüne kadar adı Düzeltmesiz otomatik risk kabulüydü; ayar anahtarları, sayfa adresi ve denetim eylemi adları değişmedi.

Ayar açıkken panel, bir bağımlılık bulgusunun riskini onaylayan olmadan kendisi kabul eder; bunu **yükseltilecek bir sürüm olmadığı sürece** yapar, olduğunda kabulü sonlandırır. Bu durumdaki bulgu, bulgu sayfasında ve proje sayfasında **Düzeltme bekleniyor** rozetini taşır.

### Karar veren kural {#the-rule}

Panel bir bulguyu yalnız bir kontrol anında şunların tümü doğruysa kabul eder:

1. **Bir güvenlik duyurusu kurulu sürümü kapsıyor ve düzeltilmiş sürüm belirtmiyor.** Duyuru, panelin tuttuğu güvenlik duyurusu verisinden (ya da İstihbarat beslemesinden) gelmeli, son 7 gün içinde eşitlenmiş olmalı (süre sabittir), paketle ve ekosistemiyle eşleşmeli, sürüm aralıkları okunabilir olmalı ve kurulu sürümü içermelidir. Bir iç güvenlik duyurusu (Envanter için Inventory Watch'tan) hiçbir yönde sayılmaz.
2. **Paket deposunda daha yeni bir sürüm yok.** Depo (PyPI, npm, Maven Central ya da NuGet; ya da kendi depo profiliniz veya yansınız) kurulu sürümden daha yeni, ön sürüm olmayan bir sürüm listelemez. İstihbarat beslemesi açıkken onun sürüm listeleri kullanılır ve en çok 7 günlük olmalıdır.
3. **Bulgu uygundur** (aşağıya bakın).

Daha yeni sürüm bulunmaması tek başına yetmez: paketi adlandıran ve kurulu sürümü kapsayan bir güvenlik duyurusu yoksa kontrol karar veremez ve **hiçbir şey kabul edilmez**. Tek kanıt yerel olarak eşitlenmiş bir güvenlik duyurusuysa **Yerel güvenlik duyurusu aralıklarına güven** (`NO_FIX_TRUST_LOCAL_ADVISORY_RANGES`, varsayılan kapalı, yalnız `admin`) de açık olmalıdır.

Karar veremeyen bir kontrol (duyuru henüz gelmedi, aralıkları okunamadı, paket beslemede yok ya da duyurunun düzeltme saymadığı daha yeni bir sürüm var) hiçbir şeyi kabul etmez ve hiçbir şeyi sonlandırmaz. Bulgu açık kalır ve SLA'sı işler, **Karar bekleyen** altında listelenir ve 7, 14 ve 28 gün sonra, ardından varsayılanlarla her 30 günde yeniden kontrol edilir. Daha yeni bir sürüm varsa ve bulgu en uzun beklemede hâlâ karara bağlanmamışsa, tek bir vaka olarak İnceleme kuyruğuna verilir (**Düzeltme bekleyen kabul kontrolü karar veremedi**).

### Uygunluk kriterleri {#eligibility-criteria}

Bir bulgunun uygun olması için aşağıdaki koşulların tümünü karşılaması gerekir:

1. **SCA sınıflandırması**: Bulgu `sca`, `dependency-check` ya da `cyclonedx` etiketi taşımalı veya paket sınıflandırmasına sahip olmalıdır. İşletim sistemi paketleri (konteyner OS paketleri gibi) ve panel tarafından türetilen bulgular hariç tutulur.
2. **Desteklenen ekosistem**: Paket desteklenen bir ekosisteme ait olmalıdır: PyPI (`pypi`), npm (`npm`), Maven Central (`maven`) ya da NuGet (`nuget`).
3. **Boş veya şablon önlem metni**: Bulgunun önlem (`mitigation`) alanı boş olmalı veya yalnızca genel tarayıcı kalıp metninden ibaret olmalıdır. Snyk bulgusunda herhangi bir önlem açıklaması varsa bulgu uygun sayılmaz.
4. **Bileşen sürümü**: Bulgunun kayıtlı ve boş olmayan bir `component_version` değeri bulunmalıdır.
5. **Tehdit istihbaratı güvenlik kapısı**: İlgili CVE, CISA KEV kataloğunda yer almamalı, risk seviyesi `urgent` olmamalı ve bulgunun güncel bir hesaplanmış risk puanı bulunmalıdır.

### Kabulün sona erdiği durumlar {#when-it-ends}

- **Bir düzeltme yayımlanır.** Güvenlik duyurusu, kurulu sürümden daha yeni ve ön sürüm olmayan bir düzeltilmiş sürüm adlandırır ve depo bu sürümün yayımlandığını kanıtlar (**Düzeltme hedefi politikası** çerçevesinde). Sonraki gece kontrolünde panel bulguyu yeniden açar (başka bir onaylı risk kabulü ya da kapalı bir durum bulguyu hâlâ kapsamıyorsa), kabulü gerekçesiyle reddeder, bulguya not ekler, projenin irtibat kişilerine e-posta gönderir ve projenin sohbet kanalları açıksa oraya da yazar.
- **Yalnız daha yeni bir sürüm bulguyu yeniden açmaz**: bir depo CVE hakkında bir şey bilmez. Artık karar veremeyen bir kontrol yürürlükteki kabulü yürürlükte bırakır.
- **Kanıt eskir.** Kabul edilmiş bir bulgunun kontrolleri başarısız olmaya devam ediyorsa ve son doğrulayan kontrol **Kanıtın en yüksek yaşı (gün)** değerinden eskiyse, kabul yürürlükte kalır ve **Düzeltme bekleyen kabulün kanıtı eskimiş** vakası açılır. Sayfa bunları **Eskimiş kanıt** altında sayar.
- **Bulgu uygun olmaktan çıkar.** CISA KEV kataloğuna giren ya da `urgent` olan bir bulgu artık kabul edilmez: gecelik tehdit istihbaratı adımı, kabulün kendi sonraki kontrol tarihi ne olursa olsun, kabulü aynı gece sonlandırır ve bulgu yeniden açılır.
- **Bir kişi sonlandırır.** Bir kişi kabulü sonlandırır (süresini doldurur ya da iptal eder) veya bulguyu kabulün dışına çıkarırsa panel o kabule kişinin bıraktığı gibi dokunmaz, bulguyu gerekçesiyle birlikte uygun değil olarak gösterir ve paket ile sürüm değişmediği sürece onu yeniden kabul etmez. Farklı bir sürüm baştan değerlendirilir. Kabulü panelin kendisi sonlandırdıysa (yayımlanan bir düzeltme ya da tehdit istihbaratı adımı), kontroller geçtiğinde bulguyu yeniden kabul eder.

**Risk kabulleri** listesinde panelin sonlandırdığı bir kabul, gerekçesiyle birlikte reddedilmiş görünür. Riskin bilerek tutulmasını isteyen kişi kendi risk kabulünü ister: otomatik kabul sona erdiğinde o yürürlükte kalır.

### Bir kabulün dayandığı kanıt {#the-evidence}

**Bulgu sayfası** (**Düzeltme bekleniyor** satırının altı) ve **Risk kabulleri** listesinde kabulün ayrıntıları, son kontrolün neyi belirlediğini gösterir:

- **Son doğrulama**: kanıt belirleyen son kontrolün tarihi; hiçbiri belirlemediyse **Henüz doğrulanmadı**.
- **Güvenlik duyurusu** ve **Eşleşen aralık**: duyuru kimlikleri ve kurulu sürümü kapsayan sürüm aralığı.
- **Sorulan depo**: yanıtlayan depo ya da profil (**İstihbarat akışı**, hiçbir profil uygulanmadıysa **Genel varsayılan**).
- **Sonuç**: kontrolün neyi belirlediği ve nedeni.

![Bulgu sayfasındaki kanıt bloğu](../img/governance/no-fix-evidence.png#only-light)
![Bulgu sayfasındaki kanıt bloğu](../img/governance/no-fix-evidence-dark.png#only-dark)

Listede `admin` ve `sec_admin` ayrıca kabulün satırını **Düzeltme bekleyen kabuller** sayfasında açan **İzleme satırını aç** bağlantısını görür.

**Kanıtsız kabul.** Kontroller kanıtlarını kaydetmeden önce yapılan bir kabul, hiçbir kontrol onu hiç doğrulamamışken yürürlükte olabilir: sonucu **Karar verilemedi** olur ve blok **Henüz kanıt yok** der. Yürürlükte kalır; hiçbir şey geri alınmaz ve inceleme vakası açılmaz. Sayfa bunları **Kanıtsız kabul** altında sayar ve nedenleriyle, en eski önce olacak şekilde listeler.

### Gece taraması {#nightly-sweep-and-rechecks}

- **Gece çalışması**: Tur her gece 05:15'te (Türkiye saati), otomatik risk kurallarından önce ve gecenin tehdit istihbaratı güncellemesinden sonra çalışır. Bir taramanın yeni bulguları yüklemede kontrol edilmez: kuyruğa girer ve bir sonraki gece ilk sırada kontrol edilir.
- **Gecelik sınırlar**: En çok bir saatlik kontrol ve 200 yeni kabul; kalanlar ertesi geceye sırada kalır. Yeniden açmaların sınırı yoktur. Başarısız bir okuma ertesi gece yeniden denenir.
- **Kabul kaydı**: Koşulları sağlayan bulgular **Risk kabulleri** listesinde `Awaiting-fix acceptance (<paket>)` adlı bir risk kabulü altına alınır; kişinin kabulünün son kullanma tarihi gösterdiği yerde **Son doğrulama** ve tarih (ya da **Henüz doğrulanmadı**) gösterir. 0.8.26 sürümünden önce yapılan kabuller `Auto: No Fix Available (<paket>)` adını korur; liste hepsini adlarından değil kaynaklarından tanır. Denetim günlüğü işlemi yapanı **Awaiting-fix acceptance** diye adlandırır; önceki kayıtlarda **No-fix auto RA** yazar.
- **Ayar kapalıyken**: Ayarı kapatmak yalnız yeni kabulleri durdurur. Yapılmış kabuller her gece yine kontrol edilir ve düzeltme yayımlandığında sona erer.

Bu ayarlar **Zafiyet istihbaratı › Düzeltme bekleyen kabul: kurallar ve sınırlar** altındadır; `admin` ve `sec_admin` değiştirebilir:

- **Yeniden kontrol aralığı (gün)** (`NO_FIX_RECHECK_INTERVAL_DAYS`, varsayılan 1): kabul edilmiş bir bulgunun yukarı akışta yeniden kontrol edilmesi arasındaki gün sayısı.
- **Kanıtın en yüksek yaşı (gün)** (`NO_FIX_EVIDENCE_MAX_AGE_DAYS`, varsayılan 14): bir kabulün, kontrolleri başarısız olmaya devam ederken doğrulayan bir kontrol olmadan İnceleme kuyruğuna verilmeden önce geçirebileceği en uzun süre.
- **Düzeltme hedefi politikası** (`NO_FIX_TARGET_BRANCH_POLICY`, varsayılan **Güvenlik duyurusunun kapsadığı herhangi bir sürüm hattı**): kurulu sürüm için hangi yukarı akış sürümlerinin düzeltme sayılacağı. Diğer seçenekler **Yalnız aynı major.minor hattı** ve **Hiçbir zaman otomatik karar verme**.

### Düzeltme bekleyen kabuller sayfasını izleme {#monitoring-dashboard}

İşleyiş durumunu izlemek için **Yönetişim › Düzeltme bekleyen kabuller** sayfasını açın:

![Sayaçlarıyla Düzeltme bekleyen kabuller sayfası](../img/governance/no-fix-dashboard.png#only-light)
![Sayaçlarıyla Düzeltme bekleyen kabuller sayfası](../img/governance/no-fix-dashboard-dark.png#only-dark)

- **Özet kartları**:
    - **Düzeltme bekleniyor**: Düzeltme bekleyen kabul altındaki bulgular.
    - **Beklemede / atlandı**: Kuyruktaki, kontrol edilen veya düzeltmesi zaten bulunan bulgular.
    - **Kanıtsız kabul**: Hiçbir kontrolün doğrulamadığı yürürlükteki kabuller ve en eskisinin tarihi ([kanıta](#the-evidence) bakın). Kutuların altındaki liste her birini nedeniyle ve bir **Kanıt** bağlantısıyla gösterir.
    - **Karar bekleyen**: Kontrolün karar veremediği ve kabulü bulunmayan bulgular (yukarıya bakın).
    - **Kontrol başarısız**: Ağ sorunları veya geçersiz paket koordinatları nedeniyle oluşan depo sorgu hataları.
    - **Ekosistem bilinmiyor**: PyPI, npm, Maven ya da NuGet ile eşleştirilemeyen paket adları.
    - **Yeniden açılan**: Düzeltme yayımlandığı için yeniden açılan bulgular.
- **Kuyruk sağlığı**: **Süresi gelen birikmiş iş**, **Süresi en eski** kontrolün zamanı, **Eskimiş kanıt** sayısı (kontrolleri başarısız olmaya devam ederken en yüksek yaştan uzun süredir doğrulanmayan kabul edilmiş bulgular) ve işlem bekleyen **Takip edilmeyen etkin** bulgular.
- **Turu şimdi çalıştır** (yalnız `admin` ve `sec_admin`): **Düzeltme bekleyen kabul** açıkken ve günün taraması henüz çalışmamışken arka planda hemen bir tarama başlatır.

## Paket depolarını yapılandırma {#registries}

Panel varsayılan olarak herkese açık depolara (PyPI, npm, Maven Central) sorgu gönderir. Projeleriniz şirket içi yapıt depolarına (Nexus, Artifactory, GitLab Paket Deposu veya özel yansılar) dayanıyorsa, özel depo profilleri ve yönlendirme kuralları yapılandırabilirsiniz.

### Depo profili ekleme {#adding-registry-profile}

1. **Entegrasyonlar › Paket depoları** sayfasını açın.
2. **Depo profili ekle** kartında profil ayrıntılarını girin:
    - **Ad**: Depo için açıklayıcı bir ad.
    - **Ekosistem**: `PyPI`, `npm`, `Maven`, `NuGet` ya da **Kapsayıcı imaj registry'si (OCI)**: [imaj taramaları](../scans/manual-scans.md#private-registry) için, hangi Projelerin kullanabileceğini de belirten bir giriş.
    - **Protokol**: `PyPI Simple (PEP 503)`, `npm Registry`, `Maven Layout` ya da `NuGet v3`.
    - **Temel URL**: Özel deponun kök adresi.
    - **Kimlik doğrulama**: `Yok`, `Bearer token`, `Basic auth` ya da `Özel başlık`; ayrıca **Kullanıcı adı** (Basic auth), **Başlık adı** (özel başlık) ve **Kimlik bilgisi**. Kimlik bilgisi yalnız yazılabilir gizli bir ayar olarak saklanır ve bir daha gösterilmez.
    - **Zaman aşımı**, **Kurum CA'sı (PEM)** ve **Etkin**.
3. **Profil ekle** (düzenlerken **Profili kaydet**) düğmesini seçin.

NuGet profili sürüm kontrollerinde kullanılır; düzeltme bekleyen kabul PyPI, npm, Maven ve NuGet bulgularını kapsar. Başka bir ekosistemin paketi, bir depo yönlendirmesi ekosistemini belirtse bile otomatik olarak kabul edilmez.

#### Kurum CA'sı ve TLS {#registry-ca}

Sertifikası şirket içi bir sertifika yetkilisi tarafından imzalanmış bir depo (Nexus, Artifactory ya da şirket içi GitLab sunucusu gibi), profilinde o yetkilinin sertifikasına ihtiyaç duyar. Bunu **Kurum CA'sı (PEM)** alanına yapıştırın: kök ve varsa ara sertifika ya da sunucu sertifikasının kendisi (kendinden imzalıysa). Herkese açık bir sertifikası olan depo için alanı boş bırakın.

- Kayıt yalnız PEM biçimindeki sertifikaları kabul eder. Bir özel anahtar içeren, süresi dolmuş ya da henüz geçerli olmayan ve bir sertifika yetkilisi olmayan sertifika metnini reddeder. Her red sabit bir gerekçe gösterir.
- Profil listesi her CA'nın konusunu (subject), son kullanma tarihini ve bir SHA-256 parmak izini gösterir. Son kullanma tarihine 30 günden az kaldığında tarih bir uyarı olarak gösterilir.
- Panelin depoya yaptığı kendi istekleri, örneğin **Test et** düğmesi ve düzeltme bekleyen kabul kontrolleri, artık CA'yı kullanır. Elle taramalar ise bir sonraki tarama koşucusu imajı kurulduğunda CA'yı kullanır.
- TLS doğrulaması kapatılamaz. TLS'i doğrula anahtarı kaldırıldı ve her kayıt sunucu sertifikasını doğrular. Daha önce doğrulaması kapalı kaydedilmiş bir profil çalışmaya devam eder, ancak o profili yeniden kaydedene kadar listede **TLS doğrulaması kapalı (eski)** yazar.

### Yönlendirme kurallarını ayarlama {#setting-up-routing-rules}

Yönlendirme kuralları, belirli paketleri veya projeleri özel depolarınıza yönlendirir:

1. **Yönlendirme kuralı ekle** kartında kural yapılandırmasını tanımlayın:
    - **Ad**: Yönlendirme kuralı için açıklayıcı bir ad.
    - **Depo**: Hedef depo profili.
    - **Eşleşme türü**: `Tam`, `Önek` ya da `Varsayılan` seçeneklerinden birini belirleyin.
    - **Kalıp**: Bileşen adlarıyla eşleşen kalıp (örneğin `@northwind/` ya da `dahili-`).
    - **Proje kapsamı**: Kuralı belirli bir projeyle sınırlandırın ya da `Genel` olarak bırakın.
    - **Öncelik**: Büyükten küçüğe değerlendirilen tam sayı öncelik değeri.
    - **Paket yoksa**: Özel depoda paket bulunamadığında herkese açık depolara sessizce geçilmemesi için `Dur — yetkili` (varsayılan) ya da `Sonraki eşleşen yolu/herkese açığı dene` seçin.
2. **Kural ekle** (düzenlerken **Kuralı kaydet**) düğmesini seçin.

Bir projeye sınırlı kural genel kuraldan önce gelir.

## Ayrıca bakın {#see-also}

- [Risk kabulü](risk-acceptance.md)
- [Tehdit istihbaratı kaynakları](../threat-intel/sources-and-feed.md)
