---
title: Kurum içi güvenlik duyuruları
type: how-to
audience: [everyone]
verified: 0.9.9
updated: 2026-11-21
endpoints: [internal_advisories.index, internal_advisories.new, internal_advisories.detail, internal_advisories.edit, internal_advisories.preview, internal_advisories.publish, internal_advisories.withdraw, internal_advisories.link_cve, cve.cve_detail]
settings: [INVENTORY_MATCH_FINDINGS_ENABLED]
enabled_by:
---

# Kurum içi güvenlik duyuruları {#internal-advisories}

Kurum içi güvenlik duyurusu, güvenlik ekibinin bir zafiyeti herkese açık hiçbir duyuru beslemesi henüz taşımıyorken panelin içinde kendi yazdığı kayıttır. `INT-<n>` kimliğini alır (örneğin `INT-7`) ve etkilenen paketleri ve sürüm aralıklarını adıyla söyler. Yayımlandığında Inventory Watch bu aralıkları panelin tuttuğu bileşen listeleriyle karşılaştırır ve etkilenen bir sürümü barındıran her ortamda bir bulgu açar.

Bir zafiyeti hiçbir besleme bilmeden önce öğrendiğinizde kullanın: örneğin bir tedarikçinin size haber verdiği sıfırıncı gün açığı ya da ekiplerinizin kendi yazdığı bir paketteki hata. Zafiyeti bir besleme zaten taşıyorsa gerek yoktur; beslemenin güvenlik duyurusu aynı işi görür.

## Başlamadan önce {#before-you-start}

- Kurum içi güvenlik duyurusunu yalnızca yöneticiler ve güvenlik yöneticileri yazar, yayımlar, düzenler ve geri çeker. Müdürler her duyuruyu okur, hiçbir şeyi değiştirmez. Diğer kişiler yalnızca üzerinde yetki (grant) sahibi oldukları bir projeye dokunan, yayımlanmış duyuruları okur ([Okuyucu ne görür](#reader)).
- Bulgu açmak ayrı bir anahtardır. **Inventory Watch: saklanan bileşen listelerinden bulgu aç** (`INVENTORY_MATCH_FINDINGS_ENABLED`), bir yönetici güvenlik duyurusu ayarlarında açana kadar kapalıdır. Anahtar kapalıyken yayımlamak duyuruyu saklar, hiçbir bulgu açmaz.
- Inventory Watch, taramaların yüklediği bileşen listelerini okur. Bileşen listesi yüklemeyen bir proje (SBOM ya da paket listeli bir tarama) hiç eşleşmez. Bkz. [Bileşenler](../projects/components.md).
- Yazdığınız her şey metin olarak saklanır ve metin olarak gösterilir. İçindeki biçimlendirme ya da HTML yorumlanmaz.

## Listeyi açma {#list}

Kenar çubuğunda **Yönetişim › Kurum içi güvenlik duyuruları** seçeneğini seçin. Bu giriş yalnızca yöneticilere ve güvenlik yöneticilerine görünür; müdürler ve diğer kişiler bir duyuruyu bir bağlantıdan açar, örneğin Inventory Watch'ın o duyurudan açtığı bir bulgudaki bağlantıdan.

Liste en yeni duyuruyu başa koyar; sütunlar **ID**, **Başlık**, **Durum**, **Önem derecesi**, **CVE**, **Etkilenen paketler**, **Açık bulgular**, **Kapalı** ve **Yayımlandı**'dır. Bir duyurunun üç durumundan biri vardır: **Taslak**, **Yayımlandı** ya da **Geri çekildi**. Girilmemiş önem derecesi **Derecelendirilmedi**, girilmemiş CVE ise **Henüz yok** olarak görünür.

## Duyuru yazma {#write}

1. Listede **Yeni kurum içi güvenlik duyurusu** seçeneğini seçin.
2. **Başlık** alanını doldurun (zorunlu, en çok 200 karakter). Formun üstündeki diğer her şey isteğe bağlıdır:
    - **CVE (isteğe bağlı)**: `CVE-YYYY-NNNN`. Sıfırıncı gün açığının çoğu zaman henüz CVE'si yoktur; boş bırakın, sonra ekleyin ([CVE'yi sonradan bağlama](#link-cve)).
    - **Önem derecesi**: Critical, High, Medium ya da Low; ya da derecelendirmeden bırakın.
    - **CVSS puanı**: 0,0 ile 10,0 arasında bir sayı. **CVSS vektörü**: boşluksuz vektör metni.
    - **Açıklama**: serbest metin, en çok 20.000 karakter.
    - **Referanslar**: her satıra bir http ya da https adresi, en çok 20. Duyuru sayfasında bağlantı olarak görünürler.
3. **Etkilenen paketler** alanını doldurun, en az bir satır ([aşağıda](#affected-packages)).
4. **Taslağı kaydet** seçeneğini seçin. Panel her alanı ve her satırı denetler, bulduğu ilk sorunu adıyla söyler. Form üç boş satır açar; daha fazlası için kaydedin, boş satırlar yeniden eklenir.

Taslak hiçbir şeyi etkilemez: bulgu açmaz ve onu yalnızca yöneticiler, güvenlik yöneticileri ve müdürler görebilir. Taslağı istediğiniz kadar düzenleyebilirsiniz. Silme yoktur; gerekmeyen bir taslak taslak olarak kalır.

### Etkilenen paketler {#affected-packages}

Her satır, bir ekosistemdeki bir paketin bazı sürümlerde etkilendiğini söyler. Satırın dört alanı vardır:

| Alan | Ne girilir |
|---|---|
| **Ekosistem** | Paket deposu: `npm`, `pypi`, `maven`, `nuget`, `go`, `crates.io`, `rubygems` ya da `packagist`. Java çalışma ortamı için `jdk` ve bileşen listelerinizin zaten tuttuğu işletim sistemi anahtarları (örneğin `debian` ya da `amazon:2023`). Başka bir ekosistem reddedilir. |
| **Paket** | Paket adı, bileşen listelerinizin yazdığı gibi: Maven için `group:artifact`, npm için `@scope/name`. Büyük/küçük harf fark etmez; PyPI için `-`, `_` ve `.` da fark etmez. |
| **Sürüm aralığı** | Örneğin `>=1.0.0, <1.4.2`, `== 1.3.0` ya da `<2.0`. Bir yan tümce bir işleç ve bir sürümdür; yan tümceleri virgülle ayırın. |
| **Düzeltildiği sürüm** | Varsa ilk düzeltilmiş sürüm. |

Bilmeniz gereken kurallar:

- Ne aralığı ne düzeltilmiş sürümü olan satır, paketin her sürümü demektir. Bu sizin kendi beyanınızdır ve eşleşir; aralığı olmayan bir besleme kaydı ise eşleşmez.
- Panel her aralığı içerdiği sürümlerle dener ve okuyamadığı satırı reddeder. Okunamayan bir aralık sessizce hiçbir şeyle eşleşmezdi.
- İşletim sistemi paketleri paket yöneticisinin sırasıyla (rpm, dpkg) karşılaştırılır; sürüm paket yöneticisinin yazdığı gibi yazılır, örneğin `1:2.34-52.amzn2023`. Alpine ailesinin (apk) sürümleri tam eşleşir: aralığı `== 1.2.4-r1` diye yazın ve **Düzeltildiği sürüm** alanını boş bırakın.
- `jdk` satırında paket olarak tedarikçi yazılır: `corretto`, `temurin`, `semeru`, `oracle`, `zulu` ya da `openjdk`. Sürümler Java'nın kendi sırasıyla karşılaştırılır.
- Aynı ekosistem, paket ve aralıkla önceki bir satırı tekrarlayan satır reddedilir. Bir form en çok 200 satır alır.

## Eşleşmeleri önizleme {#preview}

Yayımlamadan önce duyuru sayfasında **Eşleşmeleri önizle** seçeneğini seçin. Sayfa, Inventory Watch'ın duyuruyla şu anda ne yapacağını gösterir; hiçbir şey yazmaz, hiçbir şey göndermez.

- **Ortamlar**, **Bileşenler**, **Açılacak** ve **Açılmayacak** sayaçları.
- **Etkilenen projeler**: her proje için sahibi ve ortam başına **Eşleşmeler** ile kaçının **Açılacak** olduğu.
- Her neden için sayıyla **Bazıları neden açılmayacak**: **Zaten bir bulgu** (Inventory Watch ya da önceki bir çalıştırma zaten bir bulgu tutuyor), **Tarayıcı zaten bildiriyor** (ortamın kendi taraması bulguyu açık tutuyor), **Bir kişi zaten karar verdi** (biri tarayıcının bulgusunu yanlış pozitif, risk kabulü ya da kapsam dışı diye kapattı ve o karar geçerli) **Bileşen listesi eski** (paketi tutan listelerin tümü 30 günden eski) ve **Kurulu değil (yalnız kilit dosyasında)** (aşağıya bakın).
- Listelenen bir sürüm aralıkla karşılaştırılamadığında bir not.
- Yayımlamanın bulguları hemen açıp açmayacağını (anahtar açık) ya da yalnızca duyuruyu saklayacağını (anahtar kapalı) söyleyen bir bant.

Önizleme hiçbir proje göstermiyorsa hiçbir bileşen listesi satırlarınızın kapsadığı bir sürüm tutmuyordur. Önce ekosistemi ve paket yazımını denetleyin.

## Yayımlama {#publish}

Taslağın sayfasında **Yayımla** seçeneğini seçip onaylayın. Yayımlayan tek kişidir; ikinci bir onay yoktur. Güvenceler önizleme, denetim kaydı ve hemen yürürlüğe giren geri çekmedir.

Yayımlamak tek adımda üç şey yapar:

1. Duyuru **Yayımlandı** olur; sayfa yayımlayanı ve zamanı kaydeder.
2. Satırları, Inventory Watch'ın eşleştirdiği güvenlik duyurusu verisinin, beslemenin satırlarının yanındaki parçası olur.
3. Anahtar açıksa Inventory Watch gece çalışmasını beklemeden bulguları hemen açar. Yayımlama sonrası mesaj kaç bulgu açıldığını, anahtarın kapalı olduğunu ya da şu anda açılamadığını ve gece çalışmasının açacağını söyler.

Bir yayımlama, yayımlanmış duyurunun düzenlenmesi ve bir geri çekme, yapan kişiyle birlikte denetim kaydına gider.

## Duyurunun bileşenlerle ve bulgularla eşleşmesi {#matching}

Inventory Watch her tarama akışının en yeni bileşen listesini yayımlanmış duyurunun satırlarıyla karşılaştırır. Bir paket, bir satırla aynı ekosisteme ve aynı paket adına sahipse ve sürümü satırın aralığındaysa (ya da satırın ne aralığı ne düzeltilmiş sürümü varsa) eşleşir. Ortamın bir sonraki taramasını beklemez ve ortamın kendi tarayıcısının zafiyeti bilmesini gerektirmez.

Her eşleşme için, önizlemedeki nedenlerden biri geçerli değilse, panel o ortamda bir bulgu açar. Bulgu:

- `internal-advisory` etiketini taşır ve bulgu sayfasında, Inventory Watch kartında, kurum içi güvenlik duyurusundan oluşturulduğunu ve ona bir bağlantıyı gösterir;
- önem derecesini önce panelin CVE için birleştirdiği CVSS puanından alır, yoksa sizin girdiğiniz önem derecesinden, o da yoksa kurulumun herhangi bir yerindeki o CVE'nin en yüksek açık tarayıcı bulgusundan; hiçbiri yoksa Medium olur ve `severity:unrated` etiketini alır;
- SLA'sını açıldığı gün başlatır ve açıldığında bildirim göndermez.

CVE'si olmayan duyuru kendi kimliğiyle anahtarlanır. Bulgularının CVE'si yoktur ve hiçbir tarayıcı onları doğrulayamaz; yalnızca duyurunun kendisi değiştiğinde kapanırlar. CVE'li duyuru, o CVE'nin besleme satırlarıyla tek bir eşleşme paylaşır: ikisinin de adını verdiği paket tek bir bulgudur ve aralıkların birleşimine göre değerlendirilir.

Gece çalışması ve her içe aktarmadan sonraki denetim, anahtar açık olduğu sürece yeni eşleşmeler için bulguları aynı biçimde açar. Yayımladığınızda anahtar kapalıysa **Geriye dönük aksiyonlar** sayfasındaki kapsamlı bir çalıştırma duyuruyu sonradan uygulayabilir ([İş durumu ve denetim kaydı](../administration/job-health-and-audit.md#retroactive-actions)).

**Kurulu değil (yalnız kilit dosyasında).** Dependency-Check bir kilit ya da gereksinim dosyasını ortam işaretçilerini ve bağımlılık gruplarını hesaba katmadan okur; bu yüzden imajın hiç kurmadığı bir paketi (örneğin başka bir Python uygulaması için yazılmış bir satırı ya da yalnız belge grubundaki bir paketi) listeleyebilir. Bir paketi yalnız Dependency-Check'in listeleri tutuyorsa, aynı ortamda ekosistemi kapsayan başka bir tarayıcının (örneğin Trivy) güncel bir listesi varsa ve o liste paketi hiçbir sürümde tutmuyorsa panel bulgu açmaz, hedefi **Kurulu değil (yalnız kilit dosyasında)** olarak sayar. Dependency-Check'in tek tarayıcı olduğu ortamlar bundan etkilenmez, zaten açık olan bir bulgu da bu kuralla kapanmaz.

## Yayımlanmış duyuruyu değiştirme {#edit}

Sayfada **Düzenle** seçeneğini seçin. Yayımlanmış duyurudaki değişiklikler hemen uygulanır; formun kendisi de bunu söyler.

- Genişleyen bir aralık, artık kapsadığı ortamlarda bulgu açar.
- Daralan bir aralık ya da kaldırılan bir satır, artık kapsamadığı bulguları kapsam dışı diye kapatır.
- Yayımlanmış duyurunun CVE'si formda değiştirilemez. Hiç CVE'si yoksa bir tane bağlayın ([sonraki bölüm](#link-cve)).
- **Kaydet ve uygula** değişiklikleri kaydeder. Geri çekilmiş duyuru düzenlenemez.

## CVE'yi sonradan bağlama {#link-cve}

Zafiyet CVE'sini aldığında yayımlanmış duyuruyu açın ve sağdaki **CVE bağla** kartını kullanın: **Bu zafiyete verilen CVE** alanına CVE'yi girin ve **CVE'yi bağla** seçeneğini seçin.

Duyurunun satırları bundan sonra o CVE'nin besleme satırlarına katılır ve duyurunun bulguları aynı adımda CVE'yi alır. Bir ortam o CVE için zaten bir bulgu tutuyorsa (besleme önce geldiyse) duyurunun bulgusu onun kopyası olarak kapanır. Bağlama sonrası mesaj kaç bulgunun CVE'yi aldığını ve kaçının kopya diye kapandığını söyler. Bağlanan CVE değiştirilemez. Taslak CVE'sini formda alır, burada değil.

## Duyuruyu emekliye ayırma {#withdraw}

Duyuru yanlışsa ya da artık gerekmiyorsa açın ve **Geri çek** kartını kullanın: **Gerekçe (zorunlu)** alanına gerekçeyi yazın (en çok 2.000 karakter), **Güvenlik duyurusunu geri çek** seçeneğini seçin ve onaylayın.

- Yalnızca yayımlanmış duyuru geri çekilebilir. Taslak geri çekilmez; olduğu gibi bırakın ya da düzenleyin.
- Duyuru **Geri çekildi** olur; metnini, satırlarını ve gerekçenizi sayfada tutar; yöneticiler, güvenlik yöneticileri ve müdürler orada okur.
- Satırları artık eşleştirilmez ve Inventory Watch bulgularını hemen kapsam dışı diye kapatır. Bir kişinin yeniden açtığı bulgu açık kalır.
- Geri çekilmiş duyuru düzenlenemez, yeniden yayımlanamaz ve silinemez. Düzeltmek için yeni bir tane yazın.

## Okuyucu ne görür {#reader}

| Kim | Ne görür |
|---|---|
| Yönetici, güvenlik yöneticisi | Her durumdaki her duyuru; yazma, önizleme, yayımlama ve geri çekme düğmeleriyle. |
| Müdür | Her durumdaki her duyuru, salt okunur: hiçbir düğme bir şeyi değiştirmez. |
| Diğer herkes | Yalnızca üzerinde yetki (grant) sahibi olduğu bir projede en az bir Inventory Watch bulgusu olan, **Yayımlandı** durumundaki duyuru. Açıklamasını, etkilenen paketleri, referansları ve kendi projelerinin bulgularını görür. Başka her şey "bulunamadı" yanıtı verir ve duyurunun var olduğunu doğrulamaz. |

Yayımlanmış ya da geri çekilmiş bir duyurunun sayfasında bir şerit **Açıldı**, **Açık** ve **Kapalı** değerlerini gösterir: Inventory Watch'un duyuru için açtığı bulgular (bir yöneticinin geri çektikleri dahil), hâlâ açık olanların ve kapanmış olanların sayısı; okuyucunun görebildiği projeler üzerinden sayılır. **Bulgular** kartı proje ve ortam başına **Açık bulgular**, **Kapalı**, **Tüm bulgular** değerlerini ve **Son değişiklik** tarihini listeler. Bazıları kapalıysa **Kapanma nedeni** her neden için sayıyı verir: **Sürüm değişti veya paket gitti**, **Tarayıcı devraldı**, **Güvenlik duyurusu geri çekildi veya daraltıldı**, **Tarayıcı doğrulamadı**, **Kişi kararı** (yanlış pozitif, risk kabulü, kapsam dışı, giderildi veya mükerrer), **Bir yönetici geri çekti** ve **Diğer**. **Bu bulguları bulgu listesinde aç** bulgu listesini duyuruya göre süzülmüş olarak açar.

Yöneticiler ve güvenlik yöneticileri için şeridin üstündeki bir bant, anahtar kapalıyken açılmayan eşlemeler olduğunu söyler ("Anahtar kapalı: 3 eşleşme açılmadı."), yanında **Önizlemeyi aç** ile. Eşleşmeleri bulmak eşleştiriciyi çalıştırdığından sayfa önce çizilir, bant biraz sonra dolar. **Kayıt** kartı kimin oluşturduğunu, yayımladığını ve geri çektiğini (yalnızca yöneticiler, güvenlik yöneticileri ve müdürler için), CVSS vektörünü ve geri çekme gerekçesini gösterir.

## INT-<n> biçimindeki adresler {#addresses}

`INT-<n>` kimliği, panelin bir CVE ya da güvenlik duyurusu kimliğine bağlantı verdiği her yerde çalışır. `/cve/INT-7` adresini (ya da `int-7`, `INT-007`) açmak sizi 7 numaralı kurum içi güvenlik duyurusunun sayfasına götürür; sayfa, yukarıdaki gibi, onu okuyup okuyamayacağınızı denetler. Bir bulgunun Inventory Watch kartındaki duyuru kimlikleri aynı bağlantıyı kullanır. Bkz. [Güvenlik standartları ve CVE sayfaları](standards-and-cve-pages.md).

## Kurum içi güvenlik duyurusunun yapmadıkları {#limits}

Kurum içi güvenlik duyurusu güvenlik ekibinin erken uyarısıdır, bir tedarikçinin kaydı değildir; bu yüzden bulguları Inventory Watch üzerinden açar ve başka hiçbir şeye karar vermez. Bir besleme duyurusunun CVE sayfasındaki kararını değiştirmez, AI incelemesine kanıt olmaz, hiçbir bulguyu elemez ya da bastırmaz ve **Düzeltildiği sürüm** değeri bir yükseltme hedefi olarak kullanılmaz. Hiçbir tarayıcı da CVE'yi ondan öğrenmez.

## Ayrıca bakın {#see-also}

- [Güvenlik standartları ve CVE sayfaları](standards-and-cve-pages.md)
- [Bileşenler](../projects/components.md)
- [İş durumu ve denetim kaydı](../administration/job-health-and-audit.md#retroactive-actions)
- [Bulgu sayfası](../findings/finding-page.md)
