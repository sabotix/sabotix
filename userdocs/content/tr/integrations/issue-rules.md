---
title: Kurala göre issue açma
type: how-to
audience: [admin, sec_admin, owner]
verified: 0.9.13
updated: 2026-12-22
endpoints: [issue_rules.list_rules, issue_rules.new_rule, issue_rules.edit_rule, issue_rules.preview_rule, issue_rules.rule_detail, issue_rules.set_mode, issue_rules.reset_decisions, issue_rules.delete_rule, issue_rules.project_section, issue_rules.exclude_finding, issue_rules.allow_finding]
settings: [ISSUE_RULES_ENABLED]
enabled_by: ISSUE_RULES_ENABLED
---

# Kurala göre issue açma {#issue-rules}

Bir kez kural yazın; panel, kurala uyan her bulgu için takip sisteminde issue açsın. Kimsenin issue'ları tek tek açması gerekmez.

## Başlamadan önce {#before-you-start}

- Kuralın ulaşmasını istediğiniz her projede etkin bir issue tracker hedefi olmalıdır. Bkz. [Issue takibi ve eşitleme](issues-and-tracker-sync.md#binding-an-issue-tracker-target-to-a-project). Hedefi olmayan proje atlanır ve kural bunu söyler.
- Bir proje için kural yazma: `admin`, `sec_admin` ya da projenin sahibi (owner). Bütün bir ürün ya da tüm projeler için kural yazma: `admin` ya da `sec_admin`. Projeye erişimi olan diğer kişiler o projenin kurallarını okur, değiştiremez.
- **Entegrasyonlar › Issue kuralları** kuralları listeler; bu menü girişini yalnız `admin` ve `sec_admin` görür. Projenin sahibi aynı kuralları **Proje ayarları › Otomatik issue'lar** altında bulur.
- Özelliği bir yönetici **Entegrasyonlar › Dış bağlantılar** altında, **Otomatik issue'lar** anahtarındaki **Kurala göre issue aç** (`ISSUE_RULES_ENABLED`) ile açar. O zamana kadar hiçbir kural çalışmaz. Kural yazabilir ve **Önizle** düğmesini kullanabilirsiniz.

Kendi hedefi olmayan bir proje, hedefini kaynak deposu adresinden alabilir. Bir yönetici "Issue hedefini kaynak deposu adresinden türet" ayarını açtığında (Entegrasyonlar › Dış bağlantılar, Otomatik issue'lar), ortamı, Issues açık kayıtlı bir GitLab bağlantısının sunucusundaki bir kaynak deposunu gösteren proje o GitLab projesini kullanır. Projede belirlenen hedef her zaman önceliklidir; ardından projenin ürünü için belirlenen varsayılan, sonra tüm kurulum için belirlenen varsayılan, en son deponun hedefi gelir. Ürün varsayılanını ürünün Ayarlar penceresinde, kurulum varsayılanını Entegrasyonlar › Dış bağlantılar, Otomatik issue'lar altında `admin` ve `sec_admin` belirler; projenin Issue tracker hedefi bölümü o zaman "Ürün varsayılanından" ya da "Kurulum varsayılanından" der. Projenin Issue tracker hedefi bölümü issue'ların nereye gittiğini gösterir ve projeyi GitLab'dan okuyan, hiçbir şey kaydetmeyen bir Kontrol et düğmesi sunar. Açılmış issue'lar bulundukları yerde kalır. Şimdilik yalnız GitLab böyle çalışır.

Yönetici olmayan bir proje sahibi, projenin issue hedefini yazmak yerine bir listeden seçer. Proje ayarları › Issue tracker hedefi bölümünde liste "Bu proje için varsayılanı kullan", "Bu projenin deposu" ve bir `admin` ya da `sec_admin`'in Entegrasyonlar › Dış bağlantılar, Otomatik issue'lar altındaki Onaylı hedefler kartında onayladığı her hedefi sunar (Onayla hedefi önce doğrular; Kaldır hedefi listeden çıkarır). Başka bir hedef, istek sayfadan gelmese bile reddedilir. Listede olmayan bir hedefe zaten bağlı olan proje çalışmaya devam eder ve "Onaylı listede değil" ile işaretlenir; onaylı bir hedefi kaldırmak hiçbir projeyi değiştirmez, hiçbir issue'yu taşımaz. `admin` ve `sec_admin` tam formu kullanmaya devam eder.

## Kural nasıl çalışır {#how-a-rule-works}

- Bir tarama içe aktarımı kurallara hangi projenin değiştiğini bildirir; yeniden açılan bulgu da aynısını yapar. Yaklaşık bir dakika sonra kurallar o projeye bakar, böylece kurala uyan bulgu taramadan birkaç dakika içinde kendi projesinin issue tracker hedefinde issue alır. Panel ayrıca her 20 dakikada bir tüm kuralları kontrol eder; bu kontrol, kuralın gün cinsinden en düşük süresine ulaşan bulguları ve bildirimin kaçırdığı her şeyi yakalar.
- Yeni kural **Deneme çalıştırması** modunda başlar. Hangi bulguları açacağını kaydeder, hiçbir şey açmaz. Listeyi okuyup kuralı **Canlı** yaptıktan sonra issue açılır.
- Bir bulgunun doldurduğunuz her kutuya uyması gerekir. Boş kutu hiçbir şeyi daraltmaz.
- Kapalı, riski kabul edilmiş ya da yanlış pozitif, kopya veya kapsam dışı işaretli bulgu hiçbir zaman eşleşmez. Zaten issue'su olan bulgu ikinci bir issue almaz. Onay bekleyen bir risk kabulü isteği olan bulguya, istek karara bağlanana kadar dokunulmaz.
- Panelin kendi türettiği bulgulardan yalnız Inventory Watch bulguları eşleşir: arkalarında bir tarayıcı bulgusu yoktur. Bir Inventory Watch bulgusunu doğrulayan tarayıcı bulgusu, o bulgunun issue'su açıkken ikinci bir issue almaz.
- Kural bir bulgu hakkında bir kez karar verir. Kuralın bulgulara yeniden bakmasını istiyorsanız **Yeniden değerlendir** düğmesini kullanın (aşağıda).
- Takip sistemi etiketleri destekliyorsa kuralın açtığı issue'lar `secops-auto` etiketini taşır; orada bu etikete göre süzebilirsiniz.

## Kural yazma {#write-a-rule}

1. **Entegrasyonlar › Issue kuralları** sayfasını açın ve **Kural ekle** düğmesini seçin. Proje içinden: proje sayfasını açın, **Ayarlar**'ı seçin, **Otomatik issue'lar** bölümüne gidin ve **Yeni kural**'ı seçin.

    ![Üç kuralı, ölçütleri, modu ve son çalışmasıyla Issue kuralları listesi](../img/integrations/issue-rules-list.png#only-light)
    ![Üç kuralı, ölçütleri, modu ve son çalışmasıyla Issue kuralları listesi](../img/integrations/issue-rules-list-dark.png#only-dark)

    ![Yeni issue kuralı formu](../img/integrations/issue-rule-form.png#only-light)
    ![Yeni issue kuralı formu](../img/integrations/issue-rule-form-dark.png#only-dark)
2. Bir **Ad** girin. Ad bulgu sayfasında ve denetim kaydında görünür.
3. **Kapsam**'ı seçin: **Proje**, **Ürün** ya da **Tüm projeler**. Ürün kuralı, üründeki issue tracker hedefi olan her projeyi kapsar; sonradan eklenen projeler de dahildir. Tüm projeler kuralı aynısını her ürün için yapar; bir şirket politikasıdır. Bir proje kuralı ile bir tüm projeler kuralı aynı bulguyla eşleşirse ilk açılan issue geçerlidir, bulgu için ikinci bir issue açılmaz. Kaydedilmiş bir kuralın kapsamı değişmez.
4. **Hangi bulgular** altındaki kutuları doldurun:
    - **Önem derecesi** ve **Risk seviyesi**. **Puanlanmamış**, henüz risk seviyesi olmayan bulgulara uyar.
    - **Yalnız KEV listesindeki zafiyetler**. Panel bulgunun üzerinde saklanan değeri değil, güncel tehdit istihbaratını okur.
    - **EPSS en az**: 0 ile 100 arasında bir yüzde; EPSS başka yerlerde de böyle gösterilir, ondalık yazılabilir. EPSS puanı olmayan bulgu hiçbir zaman eşleşmez.
    - **Bulgu türü**, **Tarayıcılar**, **CWE**, **CVE** ve **Bileşen adı kalıbı**. **CVE** en çok 100 kimlik alır; virgülle ya da satır başıyla ayrılır, büyük küçük harf fark etmez; bulgunun CVE'si listedekilerden biriyse eşleşir. Kalıpta yüzde işareti herhangi bir metni temsil eder.
    - **Ortamlar**, proje kuralında. Önce kuralı kaydedin, sonra ortamları seçmek için düzenleyin.
    - **En düşük süre (gün)**. Varsayılan 1'dir. Ne girerseniz girin, hiçbir kural bir dakikadan genç bulguya dokunmaz.
5. **Issue'lar nasıl açılır** altında **Gruplama**'yı seçin: **Bulgu başına bir issue** ya da **Bileşen sürümü başına bir issue** (bkz. [Bir bileşenin bulgularını gruplama](#grouping)).
6. **Günlük sınır**'ı belirleyin: kuralın bir UTC gününde açacağı en çok issue sayısı. Varsayılan 20'dir. Bir grup tek issue sayılır.
7. **Önizle**'yi seçin. Önizleme bulguları ve kayıtlı issue tracker hedeflerinizi okur, hiçbir şeyi değiştirmez. Şu an kaç bulgunun eşleştiğini, hangilerinin issue açacağını, hangilerinin neden atlandığını gösterir. Her birinin ilk 50'sini listeler.
8. **Kuralı kaydet**'i seçin. **Kural etkin** kutusunu işaretli bırakın.

Form okuyamadığı bir değeri (bilinmeyen bir tarayıcı, CWE numarası ya da CVE kimliği olmayan bir metin) reddeder ve kutuyu adıyla söyler. Kaydedilmiş bir kural kendi denetimlerinden geçemez hale gelirse her çalışmada atlanır ve hiçbir şey açmaz.

Yöneticiler ve güvenlik yöneticileri CVE ya da CWE sayfasındaki **Issue kuralı oluştur** düğmesini de kullanabilir. Formda ilgili numara ve ad dolu, **Tüm projeler** seçili açılır; kaydetme yine deneme çalıştırması modunda bir kural oluşturur. Sayfa, bu numarayı anan en fazla beş mevcut kuralı kapsamı ve moduyla listeler, kapalı kuralları **Kapalı** olarak işaretler ve kaç kural daha olduğunu söyler. Panelin henüz tanımadığı bir CVE de düğmeyi sunar; bilinmeyen CWE sayfası ile GHSA ve OSV advisory sayfaları sunmaz.

## Canlıya alma {#go-live}

1. Kuralı listeden açın (**Kuralı aç**). **Deneme çalıştırması** modundaki kural nelerin **Açılacak** olduğunu gösterir.
2. **Canlıya al…** düğmesini seçin ve onaylayın. Panel bunu denetim kaydına yazar.
3. Kuralın deneme kararları silinir. Bir sonraki kontrolde kural eşleşen her bulguya yeniden bakar ve her birini bir kez açar; günlük sınıra kadar. Sınırın tuttuğu bulgular sonraki günlerde açılır.

**Deneme çalıştırmasına dön** canlı bir kuralın yeni issue açmasını durdurur. Kuralın zaten açtığı issue'lar açık kalır. Canlı bir kuralın ölçütlerini ya da günlük sınırını değiştirmek, değişikliği onaylamanızı ister.

## Kural sayfasını okuma {#rule-page}

Kural sayfası son çalıştırmaları ve her bulgu için kuralın ne karar verdiğini gösterir. Üstteki sayılar **Canlı** kuralda **Son çalışma**, **Açıldı**, **Giderildi**, **Hâlâ açık** ve **Başarısız**; deneme çalıştırmasında **Son çalışma**, **Eşleşen**, **Açılacak**, **Atlandı** ve **Başarısız**'dır. Kapanmış bir bulgu karar yerine durumunu (örneğin Giderildi) gösterir; issue kapandığında issue'nun çipi bunu söyler. Kararlar şunlardır:

- **Açıldı**: kural issue'yu açtı.
- **Açılacak**: deneme çalıştırması bir eşleşme buldu.
- **Atlandı**: kural issue açmadı. Sayfa nedeni bir cümleyle söyler.
- **Başarısız**: takip sistemi issue'yu tekrarlanan denemelerden sonra kabul etmedi. Neden **İş durumu** sayfasındadır. **Yeniden değerlendir** bir kez daha dener.

En sık karşılaşacağınız nedenler:

| Neden | Ne yapmalı |
|---|---|
| Projenin issue tracker hedefi yok ya da hedef kapalı | **Proje ayarları** altında bir hedef bağlayın ya da etkinleştirin. Kural sonraki çalışmada yeniden bakar. |
| Takip sistemi bağlantısı bir hatadan sonra duraklatıldı | Bağlantıyı **Entegrasyonlar › Bağlantılar** altında düzeltin. Kural sonraki çalışmada yeniden dener. |
| Bulgunun zaten bir issue'su var | Bir şey yapmayın. Bulgu hiçbir zaman ikinci bir issue almaz. |
| Bu riski önce Inventory Watch buldu ve bulgusunun zaten bir issue'su var | Bir şey yapmayın. O issue kapandığında kural bu bulgu için issue açabilir. |
| Bir risk kabulü isteği bekliyor | Bir şey yapmayın. Kural karardan sonra yeniden bakar. |
| Kural günlük sınırına ulaştı | Bir şey yapmayın ya da **Günlük sınır**'ı artırın. Kural yarın yeniden bakar. |
| En düşük süreden genç | Bir şey yapmayın. Cümle bulgunun uygun hale geleceği günü söyler. |
| Biri bulgu için otomatik issue açmayı kapattı | Yönetici, güvenlik yöneticisi veya projenin sahibi bulgu sayfasında **Otomatik issue’ya izin ver** düğmesini seçer. |

**Yeniden değerlendir…** kuralın deneme ve atlama kararlarını siler; kural bu bulgular hakkında bir sonraki kontrolde baştan karar verir. Kuralın zaten kuyruğa aldığı ya da açtığı bulgular issue'larını korur ve bugünkü sınıra yine sayılır. **Kuralı sil…** kuralı ve kararlarını siler; kuralın açtığı issue'lar takip sisteminde kalır.

## Bir bileşenin bulgularını gruplama {#grouping}

**Bileşen sürümü başına bir issue** ile, bir projedeki aynı bileşenin ve sürümün paket ve işletim sistemi bulguları, ortamları ne olursa olsun tek issue'yu paylaşır. Çok zafiyetli bir kütüphane için kullanın; bulgu başına bir issue takip sistemini doldurur.

- Başlık `log4j-core 2.14.1: 7 vulnerabilities (Critical 2, High 5)` gibi okunur. Gövde her bulguyu önem derecesi ve ortamıyla listeler, panele geri bağlantı verir ve advisory verisi biliyorsa zafiyetleri düzelten sürümü söyler.
- Seçenek yalnız **Bulgu türü** **Paketler** ve **İşletim sistemi paketleri** ile sınırlıyken sunulur. Sürümü olmayan bulgu kendi issue'sunu alır.
- Açık bir gruba sonradan katılan bulgu, issue'ya yazılan tek bir yorumla eklenir.
- Gruptaki her bulgu kapanınca issue kapanır; biri geri gelince yeniden açılır. Kapalı grup yeni bulgu almaz: o bileşen ve sürümün sıradaki bulgusu, öncekini adıyla anan yeni bir issue açar.
- Biri grubun issue'sunu takip sisteminde kapatırsa bulgular olduğu gibi kalır. Panel farkı, her issue'da olduğu gibi gösterir ([Issue takibi ve eşitleme](issues-and-tracker-sync.md#core-rule-findings-never-change-from-tracker-polling)).

## Bulgu sayfasında {#finding-page}

Bulgu sayfasındaki **Otomatik issue'lar** kartı kuralların bulguyla ne yaptığını söyler: bir kural issue açacak, deneme çalıştırmasındaki bir kural issue açardı, bir issue kuyrukta, bir kural açtı, bir kural nedeniyle atladı ya da bulgu bileşeninin issue'suyla takip ediliyor. **Kuralı aç** kurala götürür. Kural yoksa **Bu proje için kural ekle** yeni bir kural başlatır.

Kuralları tek bir bulgudan uzak tutmak için **Otomatik issue açma** düğmesini seçin. Var olan issue olduğu gibi kalır. **Otomatik issue’ya izin ver** bunu geri açar. Panel ikisini de denetim kaydına yazar. Bu düğmeleri yalnızca yönetici, güvenlik yöneticisi ve projenin sahibi görür; geliştirici kartı ve otomatik issue'yu kimin kapattığını görür ama değiştiremez.

**Issue oluştur** ile elle issue açmaya devam edebilirsiniz. Gruptaki bulgu bunun dışındadır: bileşeninin issue'su onu zaten takip eder.

## Sonra ne olur {#what-happens-next}

Panel issue'ları normal takip sistemi temposunda açar ve diğer issue'lar gibi eşitlenmiş tutar. GitLab, GitHub ya da Jira issue'su, takip sistemi o e-posta adresini tanıyorsa projenin Geliştiricisine atanır. Kural, bir çalışmada bağlantı başına en çok 50 issue kuyruğa alır; büyük bir ilk çalışma birkaç çalışmaya yayılır. Özellik açık ve bir kural etkinken **İş durumu** sayfası `issue_rules` işini gösterir.

## Ayrıca bakın {#see-also}

- [Issue takibi ve eşitleme](issues-and-tracker-sync.md)
- [Entegrasyonlara genel bakış](overview.md)
- [Otomatik risk kuralları](../governance/automatic-risk-rules.md)
