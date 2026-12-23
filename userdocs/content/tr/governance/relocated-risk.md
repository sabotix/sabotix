---
title: Yer değiştiren risk
type: concept
audience: [everyone]
verified: 0.9.13
updated: 2026-12-22
endpoints:
  - relocated_risk.index
  - relocated_risk.withdraw
settings:
  - ADV_DERIVED_FINDINGS_ENABLED
enabled_by: ADV_DERIVED_FINDINGS_ENABLED
---

# Yer değiştiren risk {#relocated-risk}

Yer değiştiren risk, bir tarayıcının CVE'yi yanlış pakette raporlaması ve güvenlik duyurusunun adını verdiği paketin aynı taramada bulunmasıdır. Panel bu durumları listeler; bir yönetici anahtarı açarsa riski güvenlik duyurusunun adını verdiği pakette izler.

## Nasıl çalışır {#how-it-works}

Bir tarayıcı bazen CVE'yi güvenlik duyurusunun adını verdiği pakette değil, yardımcı ya da kardeş bir pakette raporlar. Duyurunun paketi aynı taramada etkilenen ya da yamalı olduğu gösterilemeyen bir sürümle yer alıyorsa ve CVE'yi hiçbir bulgu o pakette taşımıyorsa, yanlış paketteki bulgular bu riskin tek kaydıdır. Onları kapatmak riski takipsiz bırakır.

**Güvenlik duyurusunun adını verdiği pakette türetilmiş bulgu aç** ayarı açıkken gece çalışması ve her içe aktarma, **Açılacak** diye işaretli satırlar için güvenlik duyurusunun adını verdiği pakette bir bulgu açar. Bu bulgu *türetilmiş bulgudur*. Ayar varsayılan olarak kapalıdır. Bir `admin`, **Ayarlar › Güvenlik duyurusu** sayfasındaki **Paket eşleştirme ve içerik kontrolü** bölümünden açar; önce bir onay penceresi sorar. Türetilmiş bulgular yalnız PyPI, Maven ve npm paketleri için açılır. Onay penceresi burada anlatılan iki türü de sayar.

İkinci bir durum: güvenlik duyurusu içerik kontrolü, taranan jar güvenlik açığı olan kodu taşımadığı için bir bulguyu yanlış pozitif işaretleyebilir ([Güvenlik duyurusu ve CPE kontrolleri](../threat-intel/advisory-and-cpe-checks.md#package-content-check)). Güvenlik duyurusunun adını verdiği paket projenin hiçbir taramasında yoksa CVE o zaman projeden hiçbir iz bırakmadan çıkar. Aynı ayar açıkken gece çalışması, her proje, paket, sürüm ve CVE için güvenlik duyurusunun adını verdiği pakette, kapatılan bulgunun sürümüyle bir türetilmiş bulgu açar. Bu, kapatılan bulguyla aynı gruptaki Maven paketleri için geçerlidir ve yalnız güvenlik duyurusu verisi 7 günden eski değilse. Bir gecede en çok 100 tane açılır; kalanı sonraki gecelerde açılır.

Paket, kapatılan bulgudan başka bir gruptaysa sürüm bilinmez ve bulgu açılmaz. Bulgunun kartı "Bu paket projenin hiçbir taramasında yok ve sürümü bilinmiyor." der; sayfa paketi **Hiçbir taramada yok, sürüm bilinmiyor** başlığı altında listeler. Paket sonradan bir taramada görünürse listeden çıkar.

## Yer değiştiren risk sayfası {#the-relocated-risk-page}

Oturum açmış herkes `/advisory/relocated-risk` sayfasını açabilir. Sayfa yalnız görebildiğiniz Projeleri listeler: `admin`, `sec_admin` ve `manager` hepsini, diğerleri erişim verilen Projeleri görür. `admin` ve `sec_admin`, sayfaya ayrıca bulgu listelerinin **Güvenlik duyurusu uyuşmazlığı** hazır filtresinde gösterdiği güvenlik duyurusu içerik kontrolü panelindeki **Yer değiştiren risk** bağlantısından da ulaşır.

![Özet şeridi, proje süzgeci ve iki satırlı tabloyla Yer değiştiren risk sayfası](../img/governance/relocated-risk.png#only-light)
![Özet şeridi, proje süzgeci ve iki satırlı tabloyla Yer değiştiren risk sayfası](../img/governance/relocated-risk-dark.png#only-dark)

Üstteki şerit şunları sayar:

- **Paket sürümleri**: aşağıdaki satırlar; her biri bir tarama, paket sürümü ve CVE için.
- **Yanlış paketteki bulgular**: bu satırların işaret ettiği bulgular.
- **Türetilmiş bulgu açılacak**: bir sonraki gece çalışmasında ya da içe aktarmada türetilmiş bulgu açılacak satırlar.
- **Türetilmiş bulgu var**: zaten türetilmiş bulgusu olan satırlar, geri çekilenler dahil.
- **Türetilmedi**: türetilmiş bulgu açılmayan satırlar. Satır nedenini söyler; örneğin sürüm karşılaştırılamıyor, güvenlik duyurusu verisi 7 günden eski ya da ekosistemin sürüm karşılaştırıcısı yok.

Her satır Projeyi ve Ortamı, taramayı, güvenlik duyurusunun adını verdiği paketi sürümüyle, CVE'yi, yanlış paketteki bulguları ve türetilmiş bulgunun durumunu gösterir. Listeyi daraltmak için açılır listeden bir Proje seçip **Uygula**'yı seçin; **Temizle** filtreyi kaldırır. `admin` ve `sec_admin` için şeridin üstündeki bant türetilmiş bulguların açık mı kapalı mı olduğunu söyler ve **Geriye dönük aksiyonlar** sayfasına bağlanır.

Listelenecek bir şey olduğunda sayfada ayrıca **Hiçbir taramada yok, sürüm bilinmiyor** tablosu bulunur: güvenlik duyurusunun adını verdiği, projenin hiçbir taramasının raporlamadığı ve kapatılan bulgudan başka bir grupta olan paketler, ait oldukları kapatılan bulgularla birlikte. Bunlar için hiçbir şey açılmaz.

## Türetilmiş bulguların yaşam döngüsü {#derived-findings-lifecycle}

- Her Ortamda *Türetilmiş bulgular* adlı ayrı bir testte tutulurlar; bu yüzden normal bir CI yüklemesi onları kapatmaz.
- SLA süresi, yanlış paketteki bulguların en eskisinin tarihinden başlar. Hiçbir taramada olmayan bir paket için bulgunun tarihi, geldiği bulguların içerik kontrolüyle kapatıldığı en erken gündür, ama SLA süresi türetilmiş bulgunun açıldığı günden başlar; böylece süresi geçmiş olarak doğmaz.
- Sonraki bir tarama paketi düzeltilmiş bir sürümle gösterdiğinde ya da tarayıcı CVE'yi güvenlik duyurusunun adını verdiği pakette raporlamaya başladığında türetilmiş bulgu kendiliğinden kapanır. Zafiyetli sürüm bir taramada yeniden görünürse yeniden açılır. Bir kişi yeniden açtıysa otomatik olarak yeniden kapatılmaz.
- Hiçbir taramada olmayan bir paket için açılan türetilmiş bulgu, güvenlik duyurusunun paketi projede aynı CVE ile açık bir tarayıcı bulgusu olarak görününce kopya olarak kapanır; geldiği bulgulardan hiçbiri içerik kontrolüyle hâlâ kapalı değilse ya da proje artık o paketi tarıyor ve taranan her sürüm güvenlik duyurusunun aralıklarının dışındaysa giderildi olarak kapanır. Sonradan bir içe aktarma kaynak bulguyu değiştirir ve içerik kontrolü yenisini kapatırsa o, türetilmiş bulguya eklenir; türetilmiş bulgu giderildi olarak kapanmışsa aynı bulgu yeniden açılır. Bir kişinin kapattığı, kopya olarak kapanmış ve geri çekilmiş olanlar yeniden açılmaz.
- AI otomatik triyajı ve düzeltme bekleyen kabul türetilmiş bulguları atlar. Issue kuralları, paket yer değiştirmesi ya da hiçbir taramada olmayan paket bulguları için issue açmaz.
- Ayarı kapatmak yeni bulgu açılmasını durdurur. Var olan türetilmiş bulgular açık kalır ve paketleri yükseltilince yine kapanır.

Tarayıcının sessiz kalması, taşınan risk bulgusunu tek başına kapatmaz. Güncel bileşen envanteri paketin olmadığını
veya başka sürümde olduğunu kanıtlayabilir; envanter yokken kaynak akışta başka sürüm görülmesi de değişim kanıtıdır.
Kanıt eksikse bulgu açık kalır. Güncel envanter ve güvenlik duyurusu kanıtı, otomatik giderildi kapanışını aynı satırda
geri açabilir. Tarayıcı import'u yerine geçen bulguyu kapatmışsa otomatik mükerrer kapanışı da geri açılabilir; kişinin
kapatması korunur. Inventory Watch geri çekildiğinde onun risk kaydına dayanan içerik kontrolü kapatmaları yeniden değerlendirilir.

### Bulgunun kaynağını okuyun {#why-this-finding}

Türetilmiş bulgunun başlığı altındaki rozet türünü söyler: **Türetilmiş · Paket taşıma**, **Türetilmiş · Hiçbir taramada olmayan paket**, **Inventory Watch** veya **CNA sinyali**. CNA rozeti, Inventory Watch'un kurulu bir sürümü onaylı paket eşlemesi ve CNA etkilenen sürüm verisiyle eşleştirdiğini belirtir; düzeltilmiş sürüm çıkarımı yapmaz. Bulgu başlıkları artık İngilizce türetme eklerini taşımaz. Normal tarayıcı bulgularının tarayıcı rozeti korunur.

Rozeti seçerek **Bu bulgu neden var?** kartına gidin. Kart bulguyu açan otomasyonu ve kuralını söyler, en fazla beş kaynak bulguya bağlanıp kalanların sayısını gösterir, güvenlik duyurusu kimliklerini listeler ve sürümün nereden geldiğini, bulguyu neyin kapatabileceğini açıklar. Yaşam döngüsü kararı kaydedilmişse son sonuç, kararı veren ve zamanı gösterilir. Açılış olayı bulunmayan eski bulguda, açanın kaydedilmediği belirtilir. Inventory Watch'un kanıtı saklanan bir bileşen listesi olduğundan kaynak bulgusu olmayabilir.

Kendi türünün kapanış kuralını okuyun. Paket taşıma, güncel bileşen envanterini, kaynak tarama akışlarındaki pozitif paket-sürüm gözlemlerini ve güncel güvenlik duyurusu aralıklarını izler; hiçbir taramada olmayan paket ise Projedeki tarayıcı kanıtını ve kaynaklarının içerik kontrolüyle kapatılmasını izler. Inventory Watch, kendi paket sürümü için güncel bileşen listelerini izler; ek güvenlik duyurusu, tarayıcı ve koruma kuralları da uygulanır. CNA sinyali ancak okunabilir güncel bileşen listelerinde etkilenen sürüm kalmadığında kapanır; tarayıcının bulgu bildirmemesi, CNA verisinin eksilmesi ya da geri çekilmesi ve eşlemenin kullanılamaması onu kapatmaz.

Paketin güncel varlığı doğrulanamıyorsa kart bunu belirtir. Hiçbir taramada olmayan paket bulgusunun dayanağı yalnız
düz bir ortak Maven grubuysa **Sürüm çıkarımlı · doğrulanmadı** rozeti görünür; kart gözlenen kaynak paketi ve sürümü
söyler. Ortak grup tek başına kurulu varlığı veya sürümlerin aynı olduğunu kanıtlamaz. Daha güçlü bağımlılık ilişkilerinin
mevcut davranışı korunur.

Kart, bu yaşam döngüsü rehberine ve **Yer değiştiren risk** sayfasında bulgunun satırına bağlanır. Karttaki **Geri çek** eylemini yalnız `admin` görür. Onayı ve aynı bulgu sayfasına dönüşü, tablodan geri çekmeyle aynıdır.

Sayfadaki **Türetilmiş bulgular** tablosu bunları **Durum** sütunuyla **Açık**, **Kapalı** ya da **Geri çekildi** olarak listeler. Hiçbir taramada olmayan bir paketin satırı "projenin hiçbir taramasında yok" der ve kaç bulgunun içerik kontrolüyle kapatılıp ona geldiğini söyler.

## Türetilmiş bulguları geri çekme {#withdrawing-derived-findings}

Geri çekme düğmelerini yalnız `admin` görür.

1. Bulguyu açıp **Bu bulgu neden var?** kartında **Geri çek**'i seçin veya **Yer değiştiren risk** sayfasındaki **Türetilmiş bulgular** tablosunu bulun. **Bulgu numarası** filtresi tabloyu tek bulguya daraltır.
2. Bir satırda **Geri çek**'i seçin ya da istediğiniz satırları işaretleyip **Seçilenleri geri çek**'i seçin. Onay, seçili sayısını söyler.
3. **Tümünü geri çek**, tablonun altındaki küçük bir eylemdir. Onayı sayıyı gösterir ve filtrelerinizin dışında kalanlar dahil tüm Projeleri kapsar. Inventory Watch bulguları buna dahil değildir; bunları tek tek veya seçili satırlar üzerinden geri çekin.

Geri çekilen türetilmiş bulgu kapatılır ve içe aktarmalar ya da gece çalışması onu bir daha açmaz. Yanlış paketteki bulgular yine CVE'nin tek kaydı olur. Geri çekme denetim kaydına yazılır.

## Ayrıca bakın {#see-also}

- [Güvenlik duyurusu ve CPE kontrolleri](../threat-intel/advisory-and-cpe-checks.md)
- [Otomatik risk kuralları](automatic-risk-rules.md)
- [Risk kabulü](risk-acceptance.md)
- [Ayarlar referansı](../administration/settings.md)
