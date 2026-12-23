---
title: Güvenlik duyurusu ve CPE kontrolleri
type: concept
audience:
  - sec_admin
  - admin
verified: 0.9.9
updated: 2026-11-21
endpoints:
  - config.settings
  - projects.finding_details
settings:
  - ADV_CONTENT_CHECK_ENABLED
  - ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED
  - ADV_CONTENT_AUTO_DISMISS_ENABLED
  - ADV_DERIVED_FINDINGS_ENABLED
  - OS_KERNEL_HEADER_AUTO_FP_ENABLED
enabled_by:
---

# Güvenlik duyurusu ve CPE kontrolleri {#advisory-and-cpe-checks}

Bir tarayıcı bir CVE için bir paket adı verir. Bu kontroller o iddiayı güvenlik duyurularıyla ve paketin kendi koduyla karşılaştırır ve sonucu bulguda gösterir. Çoğu yalnız gösterir; bir `admin` otomatik bir kuralı açmadıkça kararı bir kişi verir.

## Genel bakış {#overview}

Bir paketin ya da işletim sistemi paketinin bulgusunda **Güvenlik duyurusu paket kimliği** kartı tek bir soruyu yanıtlar: bu CVE için bir güvenlik duyurusu, tarayıcının bildirdiği paketin adını veriyor mu? Diğer kontroller bu yanıtın üstüne kurulur:

- yalnız adlar işi çözmediğinde paket içeriği kontrolü yapıtın içine bakar;
- işletim sistemi paketleri dağıtımını ve dağıtımın kendi düzeltme durumunu gösterir;
- isteğe bağlı bir kural, bir kapsayıcıda geçerli olamayacak çekirdek başlığı CVE'lerini kapatır;
- CPE denetimi, hiçbir güvenlik duyurusunun kapsamadığı bir Dependency-Check bulgusunun eşleşmesini sınar ([CPE kontrolleri](cpe-checks.md));
- türetilmiş bulgular, tarayıcı CVE'yi yanlış pakete koyduğunda onu takipte tutar ([Yer değiştiren risk](../governance/relocated-risk.md)).

Kimlik kontrolleri panelde saklanan güvenlik duyurusu verisiyle çalışır ve kart bu verinin tarihini gösterir (**Veri tarihi**). Anahtarlar **Ayarlar › Güvenlik duyurusu** sayfasındadır ve bu sayfanın sonunda anlatılır.

## Güvenlik duyurusu paket kimliği {#advisory-package-identity-verdicts}

Kart yedi sonuçtan birini gösterir:

- **Makine doğrulamalı eşleşme**: bildirilen paket, bir güvenlik duyurusunun adını verdiği paket ya da bilinen bir şemsiye paketin modülü.
- **Paket uyuşmazlığı**: bir güvenlik duyurusu bu CVE için başka bir paketin adını veriyor. Kart hangi duyuruyu ve hangi paketi, ayrıca adı verilen paket hakkında aynı taramada bilinenleri söyler.
- **Uyuşmazlık adayı**: bu CVE'nin güvenlik duyuruları yalnız başka ekosistemlerdeki paketlerin adını veriyor (aşağıya bakın).
- **Yerel güvenlik duyurusu yok**: panelde bu CVE için bulgunun ekosistemindeki bir paketin adını veren güvenlik duyurusu yok.
- **Güvenlik duyurusu kaynağı yok**: bir işletim sistemi paketi. Hiçbir dağıtımın güvenlik duyurusu yüklü değil; paket karşılaştırılmadı. Bu, bulgunun gerçek olup olmadığı hakkında bir şey söylemez.
- **Ekosistem bilinmiyor**: tarayıcı paket ekosistemini anlamaya yetecek bilgi vermedi; hiçbir şey karşılaştırılmadı.
- **Karar verilmedi**: güvenlik duyurusu verisi var, ama ad tek başına eşleşmeyi ne doğruluyor ne çürütüyor. Aşağıdaki içerik kontrolü bunu çözebilir.

![Paket uyuşmazlığındaki Güvenlik duyurusu paket kimliği kartı: duyuru ve adını verdiği paket, taşınan risk ve içerik kontrolü](../img/threat-intel/verdict-card.png#only-light)
![Paket uyuşmazlığındaki Güvenlik duyurusu paket kimliği kartı: duyuru ve adını verdiği paket, taşınan risk ve içerik kontrolü](../img/threat-intel/verdict-card-dark.png#only-dark)

Gözden geçirilmiş güvenlik duyurusu zenginleştirmesi de adı çözebilir. Zenginleştirme güvenlik duyurusu için bir paketin adını verirse (bir **CPE köprüsü** ya da bir **paket takma adı**) ve o paket bulgunun paketiyse, aksi hâlde **Paket uyuşmazlığı** ya da **Karar verilmedi** görünecek bir ad korunur: kart, CVE ile paketin tam eşleştiğini söylemek yerine paketi ve satırın türünü adlandırır. Bu veri bir bulguyu yalnız açık tutabilir; hiçbir zaman kapatmaz. Güvenlik duyurusu sayfası, bu yolla uyuşmazlığın dışında tutulan açık bulguları sayar.

Bulgu listeleri bu sonuca göre **Daha fazla filtre › Güvenlik duyurusu** altından süzülebilir. **Güvenlik duyurusu uyuşmazlığı** hazır filtresi uyuşmazlıkları listeler.

Bir **Paket uyuşmazlığı**'nda, Projede geliştirici ya da daha yüksek erişimi olan biri, bir `admin` veya `sec_admin`, bunu bulgu sayfasındaki [Karar kartı](../findings/finding-page.md#decision-card) üzerinden bir gerekçeyle yanıtlar: **Yanlış pozitif olarak işaretle** ya da **Geçerli — açık tut**; denetimin **Ayrıntılar** bölümündeki **Bu denetim yanlış** yalnız bu denetime katılmadığınızı kaydeder. Bu bulgu, testindeki CVE'nin tek kaydıysa **Yanlış pozitif olarak işaretle** sunulmaz, çünkü güvenlik duyurusunun adını verdiği paket orada etkilenen bir sürümle bulunur ve kendi bulgusu yoktur; bu durumda **Geçerli — açık tut** katıldığınızı kaydeder ve bulguyu açık tutar. Yanıt saklanır ve ikinci bir yanıt onun yerini almaz.

## Uyuşmazlık adayları {#cross-ecosystem-candidates}

Bir CVE birkaç ekosistemde bulunabilir. Güvenlik duyuruları yalnız başka ekosistemlerdeki paketlerin adını veriyorsa (örneğin duyurular Go ve Maven paketlerini adlandırırken bulgu bir PyPI paketindedir) sonuç uyuşmazlık değil **Uyuşmazlık adayı** olur. Her `ecosystem:name` duyuru kimlikleri rozet olarak kalacak şekilde bir kez listelenir ve kart aynı taramada olup olmadıklarını belirtir; açıklama **Neden?** altındadır.

Bir adayda hiçbir şey kapanmaz. Yukarıdakiyle aynı erişime sahip biri, aynı [Karar kartı](../findings/finding-page.md#decision-card) üzerinden bir gerekçeyle karar verir. Adayları **Daha fazla filtre › Güvenlik duyurusu › Uyuşmazlık adayı (başka ekosistemler)** ile süzün.

## Paket içeriği kontrolü {#package-content-check}

Eşleşen ya da eşleşmeyen bir ad, bir yapıtın başka bir paketin kodunu taşıyıp taşımadığını söylemez. İçerik kontrolü, bulgunun yapıtındaki dosyaları güvenlik duyurusunun paketinin dosyalarıyla karşılaştırır; Maven, PyPI ve npm için. Yalnız **Paket uyuşmazlığı** ya da **Karar verilmedi** sonucunda, **İçerik kontrolü** olarak görünür ve şu sonuçlardan birini verir:

- yapıt güvenlik duyurusu paketinin kodunu taşıyor: ad ne derse desin bulgu gerçektir;
- yapıt bundan hiçbirini taşımıyor;
- bir kısmını paylaşıyor ya da yapıtlar karşılaştırılamadı: kararı bir kişi verir;
- kontrol edilmedi: kontrol kapalı ya da bu bulguya henüz ulaşmadı.

npm için yalnız bulgunun kendi paketi okunur ve "hiçbirini taşımıyor", güvenlik duyurusu paketinin onun içinde paketlenmemiş olduğu anlamına gelir. Her paket sürümü için yalnız sıkıştırılmış bir dosya yolu listesi saklanır; yapıtın kendisi hiçbir zaman saklanmaz.

Kontrol varsayılan olarak kapalıdır ve üç anahtarı vardır; hepsi **Paket eşleştirme ve içerik kontrolü** bölümündedir:

- **Paket içeriğini kontrol et** (`ADV_CONTENT_CHECK_ENABLED`), karşılaştırmayı zaten saklanan dosya listelerinden ve paket deposu profillerinizden yapar. `admin` ve `sec_admin` değiştirebilir.
- **Paketleri herkese açık depolardan indir** (`ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED`), ne saklanan bir liste ne de bir profil pakete sahipken Maven Central, PyPI ya da npm'den indirmesine izin verir ve dışarı erişim ister. Açık değilse böyle bir paket karar verilmemiş kalır ve onun üzerinde hiçbir şey kapanmaz.
- **Yapıt, güvenlik duyurusundaki paketin kodundan hiçbirini taşımıyorsa yanlış pozitif olarak işaretle** (`ADV_CONTENT_AUTO_DISMISS_ENABLED`), bir `admin` tarafından bir onay penceresinden sonra değiştirilir ve bu bulguları yanlış pozitif işaretler. KEV'deki ya da acil bir bulgu asla etkilenmez. Kapatmak bunları kendiliğinden yeniden açmaz: içerik sonucu değişince bulgu yeniden açılır.

Dependency-Check bazen bir kütüphane ailesinin her jar'ına onlardan birinin adını verir; örneğin `spring-aop` jar'ına `spring-core`. Taranan dosya (bulgunun dosya yolu) tarayıcının verdiği addan başka bir yapıtsa kontrol adı değil dosyayı karşılaştırır. Kart "Taranan dosya … ; tarayıcı onu … olarak adlandırdı" der; içerik sonucu ve ona dayanan her kapatma dosyanın kendisinindir. Yalnız tam yapıt kimlikleri sayılır: `netty-codec`, `netty-codec-dns` değildir. Taranan dosyanın kendisi güvenlik duyurusunun paketlerinden biriyse, sürümü güvenlik açığı aralığındaysa ya da karşılaştırılamıyorsa kontrol bulguyu asla kapatmaz ve kart bunu söyler.

- Bir yeniden kontrol dosyaları getiremezse önceki sonuç kalır ve kontrol daha sonra yeniden dener.
- Kontrolün ada göre yaptığı bir kapatma bu kuralla bir kez daha kontrol edilir. Günlük çalışma, dosyanın sonucu artık "hiçbirini taşımıyor" değilse onu sistem olarak yeniden açar. Bir kişinin yeniden açtığı ya da yanlış pozitiften çıkardığı bulguya dokunulmaz.
- **Yapıt, güvenlik duyurusundaki paketin kodundan hiçbirini taşımıyorsa yanlış pozitif olarak işaretle** açıkken, adın açık tuttuğu bir bulgu, dosyası güvenlik duyurusundaki paketin kodundan hiçbirini taşımıyorsa yanlış pozitif işaretlenir. Önce diğer tüm engeller geçerlidir.
- **Geriye dönük aksiyonlar** sayfasında daha önce yapılmış kapatmalar için **Taranan dosyası tarayıcının verdiği ad olmayan içerik kontrolü kapatmaları** kartı vardır.

Bu yolla kapatılan bulgu bunu kartında söyler. `admin` ve `sec_admin`, saklanan sayıları bulgu listelerinde **Güvenlik duyurusu uyuşmazlığı** hazır filtresi altında, **Şimdi hesapla** ile birlikte **Güvenlik duyurusu içerik kontrolü: deneme çalıştırması** içinde görür. Son deneme çalıştırmasının sayıları ayrıca **Ayarlar › Güvenlik duyurusu** sayfasında, **Paket eşleştirme ve içerik kontrolü** bölümündedir. Bunlar, taranan dosyasından farklı bir yapıtı adlandıran bulguları ve taranan dosya güvenlik duyurusunun kendi paketi olduğu için kişilere bırakılan bulguları da içerir.

## İşletim sistemi paketleri {#operating-system-packages-and-distribution-fix-status}

Bir işletim sistemi paketindeki bulgu, tarayıcının bildirdiği hâliyle **İşletim sistemi**'ni (Debian 12 gibi dağıtım ve sürüm) ve **Dağıtımın düzeltme durumu**'nu gösterir: bilinmiyor, etkilenmiyor, etkileniyor ama düzeltilmiş paket yok, daha yeni bir paket sürümünde düzeltildi, dağıtım hâlâ inceliyor, düzeltilmeyecek, düzeltme ertelendi ya da desteği bitti. Eski bulgular bunu sonraki tarama içe aktarmasında alır.

Bulgu listelerinde **Daha fazla filtre › Dağıtımın düzeltme durumu** buna göre süzer. Durum, triyaj yapan kişi için bilgidir: bu yüzden hiçbir şey kapanmaz ya da kabul edilmez.

## `linux-libc-dev` üzerindeki çekirdek başlıkları {#linux-kernel-headers-false-positive}

Bir kapsayıcı imajında `linux-libc-dev` yalnız Linux çekirdek başlıklarını taşır ve kapsayıcı ana makinenin çekirdeğinde çalışır. Trivy yine de çekirdek CVE'lerini bu pakete karşı raporlar.

**Kapsayıcı imajlarında linux-libc-dev üzerindeki çekirdek CVE'lerini yanlış pozitif işaretle** (`OS_KERNEL_HEADER_AUTO_FP_ENABLED`, varsayılan kapalı, bir `admin` tarafından onay penceresinden sonra değiştirilir) açıkken bu bulgular yanlış pozitif işaretlenir. Yalnız aynı taramada çekirdek paketi bulunmayan Trivy kapsayıcı imajı taramalarına uygulanır; KEV'deki ya da acil bir bulguya ve bir kişinin kararına karşı hiçbir zaman uygulanmaz. Kapatılmış bir bulgu; CVE KEV'e girerse, bulgu acil olursa, taramada bir çekirdek paketi görünürse ya da anahtar kapatılırsa yeniden açılır. Bir kişi yeniden açarsa kural onu bir daha kapatmaz.

Önce var olan bulgulara **Geriye dönük aksiyonlar**'dan uygulayın: önizleme gösterir, yazılan bir sayı ister ve çalıştırma geri alınabilir. Bkz. [İş durumu, denetim kaydı ve geriye dönük aksiyonlar](../administration/job-health-and-audit.md#retroactive-actions).

## Dependency-Check'ten gelen Maven jar adları {#maven-jar-names}

Dependency-Check bazen aynı kütüphane grubunun ve sürümünün her jar'ına, o gruptaki eşleştirdiği tek bir yapıtın adını verir. Örneğin `spring-orm-6.1.1.jar`, `spring-core` olarak raporlanır. Bulgu o zaman dosyanın olmayan bir paket adını taşır.

Panel bulguyu taranan jar'ın adıyla adlandırır:

- Bu, taranan dosyasının adı `.jar`, `.war`, `.ear` ya da `.aar` ile biten ve yapıtı tarayıcının adını verdiği yapıt olmayan bir Maven bağımlılığına uygulanır. Grup tarayıcınınki olarak kalır. Dosyanın sürümü aynı sürümse sürüm tarayıcınınki olarak kalır, değilse dosyanın kendi sürümü alınır.
- Yapıt adları bütün olarak karşılaştırılır, hiçbir zaman önekle değil: `netty-codec` ile `netty-codec-dns` farklı yapıtlardır.
- Dosya adı net bir yapıt ve sürüm vermiyorsa (örneğin `log4j-1.2-api-2.17.1.jar`), gölgelenmiş (shaded) bir jar için ve arşiv olmayan bir dosya için tarayıcının adı korunur.

Var olan bir bulgu yeni adı akışının bir sonraki içe aktarmasında alır. Panel aynı bulguyu günceller: hiçbir şey açılmaz, kapanmaz ya da kopyalanmaz ve SLA bitiş tarihi değişmez. Dışa aktarmalar ve raporlar yeni adı gösterir, paket içeriği kontrolü de taranan jar'ı karşılaştırır. İçe aktarma günlüğü bu yolla adlandırılan bağımlılıkları sayar. Bunu denetleyen bir ayar yoktur.

## Güvenlik duyurusu sayfası {#advisory-settings}

**Ayarlar › Güvenlik duyurusu** `admin` ve `sec_admin` için açıktır; bazı ayarlar `sec_admin` için salt okunurdur. Bölümleri:

![Güvenlik duyurusu sayfası](../img/threat-intel/advisory-settings.png#only-light)
![Güvenlik duyurusu sayfası](../img/threat-intel/advisory-settings-dark.png#only-dark)

- **Güvenlik duyurusu verisi**: OSV ve GitHub güvenlik duyurularının günlük eşitlenip eşitlenmediği, eşitlenecek ekosistemler ve OSV bucket adresi. **Yükle**, internet erişimi olmayan bir kurulum için bir OSV ya da GHSA paketi alır; **Şimdi çek** hemen eşitler.
- **Paket eşleştirme ve içerik kontrolü**: yukarıdaki anahtarlar ve [Yer değiştiren risk](../governance/relocated-risk.md) sayfasında anlatılan **Güvenlik duyurusunun adını verdiği pakette türetilmiş bulgu aç**.
- **CPE denetimi**: CPE anahtarları, **CPE denetiminin hazırlığı** kartı ve **NVD kayıtları**; [CPE kontrolleri](cpe-checks.md#cpe-check-and-mappings) sayfasında anlatılır.
- **CPE paket eşlemeleri**; [CPE kontrolleri](cpe-checks.md#administrator-approved-cpe-mappings) sayfasında anlatılır.

## Ayrıca bakın {#see-also}

- [Yer değiştiren risk](../governance/relocated-risk.md)
- [Tehdit istihbaratı kaynakları](sources-and-feed.md)
- [Otomatik risk kuralları ve düzeltme bekleyen kabul](../governance/automatic-risk-rules.md)
- [Bulgu çalışma alanı](../findings/workbench.md)
- [Ayarlar referansı](../administration/settings.md)
