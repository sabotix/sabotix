---
title: Risk kabulü
type: how-to
audience: [everyone]
verified: 0.9.13
updated: 2026-12-22
endpoints: [projects.risk_acceptances_list, projects.new_risk_acceptance, config.config_product_risk_approval]
settings: []
enabled_by:
---

# Risk kabulü {#risk-acceptance}

Açık bulguları risk sayımından geçici olarak çıkaran risk kabulü kararlarını talep edin, inceleyin ve izleyin.

## Başlamadan önce {#before-you-start}

- Oturum açmış bir kullanıcı hesabınız olmalıdır. **Yönetişim › Risk kabulleri** sayfasında `admin`, `sec_admin` ve `manager` her kabulü görür; diğerleri, erişim verildikleri bir Projede bulgusu olanları ve yalnız o bulguları görür. Listeyi Ürüne ve Projeye göre daraltıp **Uygula**'yı seçebilirsiniz.
- Risk kabulü talep etmek için hedef bulguları içeren projelerde en az geliştirici erişimine sahip olmalısınız.
- Risk kabulünü onaylamak ya da reddetmek için uygun bir onaylayıcı olmalısınız. İkili kontrol kuralı kesin olarak uygulanır: `admin` ve `sec_admin` kullanıcıları da dahil olmak üzere hiç kimse kendi talebini onaylayamaz.

## Risk kabulü talep etme {#request}

Risk kabulünü bulgu sayfasından ya da elle yeni bir grup oluşturarak talep edebilirsiniz.

=== "Bulgu sayfasından"

    1. Hedef bulgunun ayrıntı sayfasını açın.
    2. Sağdaki işlem kartında **Risk kabulü talep et** seçeneğini seçin.
    3. Açılan pencerede riski kabul etme nedenini açıklayan zorunlu **Gerekçe / kanıt** alanını doldurun.
    4. Güvenlik duvarı kuralları ya da telafi edici önlemler gibi isteğe bağlı **Güvenlik önlemleri / telafi edici kontroller** belirtin.
    5. Bir **Bitiş tarihi** belirleyin ya da kabulün süresi dolmayacaksa **Kalıcı — süresiz kabul et** seçeneğini işaretleyin.
    6. Yaşam döngüsü seçeneklerini inceleyin: süre dolduğunda bulgunun otomatik olarak yeniden açılması için **Süre dolunca bulguyu yeniden aç** seçeneğini açık bırakın ve isteğe bağlı olarak **Süre dolunca SLA sayacını yeniden başlat** seçeneğini belirleyin.
    7. **Talebi gönder** düğmesini seçin.

    ![Bulgu sayfasındaki Risk kabulü talep et penceresi](../img/governance/ra-request-modal.png#only-light)
    ![Bulgu sayfasındaki Risk kabulü talep et penceresi](../img/governance/ra-request-modal-dark.png#only-dark)

=== "Risk kabulleri sayfasından"

    1. Gezinti kenar çubuğundan **Yönetişim › Risk kabulleri** menüsünü açın.
    2. **Yeni risk kabulü talep et** düğmesini seçin.
    3. **Yeni grup ayrıntıları** altında **Grup adı** girin, **Grup sahibi** seçin ve **Gerekçe / kanıt** belirtin.
    4. İsteğe bağlı olarak **Güvenlik önerileri** ekleyin.
    5. **Bitiş tarihi** belirleyin ya da **Kalıcı — süresiz kabul et** seçeneğini işaretleyin.
    6. **İlk bulguları ekle** alanına virgülle ayrılmış bulgu numaralarını girin (örneğin `1024, 1025`).
    7. **Talebi gönder** düğmesini seçin.

## Talepleri inceleme {#reviewing-requests}

Gönderilen talepler bekleme durumunda kalır ve yetkili bir kullanıcı inceleyip onaylayana kadar yürürlüğe girmez. Onaylanana kadar bulgular açık kalmaya devam eder.

1. **Yönetişim › Risk kabulleri** menüsünü açın.
2. Bekleyen talepleri görmek için **Onay bekliyor** sekmesini seçin. Bekleyen onaylar **Etkinlik merkezi** içindeki **Onaylar** sekmesinde de listelenir.
3. Listede grubu bulun ve **Ayrıntılar** (ya da **Kararı incele**) düğmesini seçin.

    ![Bekleyen talebin göründüğü Risk kabulleri listesi](../img/governance/ra-list.png#only-light)
    ![Bekleyen talebin göründüğü Risk kabulleri listesi](../img/governance/ra-list-dark.png#only-dark)
4. Talep ayrıntılarını, gerekçeyi ve bağlı bulguları inceleyin:
    - Danışma amaçlı değerlendirme etkinse **AI ön kontrolü · yalnız tavsiye** bölümünde teknik inceleme notları görüntülenir. Bu ön kontrol yalnızca tavsiye niteliğindedir; nihai karar yetkisi insandadır.
5. Talep hakkında karar verin:
    - Riski kabul etmek için **Onayla** düğmesini seçip işlemi onaylayın. Bağlı bulgular anında risk kabulü olarak işaretlenir ve etkin bulgu sayımından çıkarılır.
    - Talebi geri çevirmek için **Reddet** düğmesini seçin, **Ret gerekçesi** alanını doldurun ve **Talebi reddet** düğmesini seçin. Bulgular açık kalmaya devam eder.

Uygunluk kuralları bir talebi kimin onaylayabileceğini ya da reddedebileceğini belirler:

- **İkili kontrol (görevler ayrılığı):** Bir risk kabulünü talep eden kişi kendi talebini onaylayamaz. Kendi kendini onaylama, `admin` ve `sec_admin` dahil tüm kullanıcılar için kesin olarak engellenir.
- **Genel yöneticiler:** `admin` ve `sec_admin` rolündeki kullanıcılar, başkaları tarafından açılan tüm Projelerdeki talepleri onaylayabilir veya reddedebilir.
- **Proje bakımcıları:** Genel yönetici olmayan kullanıcılar, ilgili Projede belirlenen en düşük onay düzeyine (varsayılan olarak bakımcı) sahip oldukları Projelerdeki talepleri onaylayabilir.
- **Çoklu Proje kapsamı:** Bir talep birden fazla Projeye ait bulguları kapsıyorsa, onaylayıcının kapsanan tüm Projelerde yetkili olması gerekir.

## Süre bitimini yönetme {#managing-expiration}

Bir risk kabulü, bitiş tarihi geçene kadar ya da bir bakımcı tarafından süresi elle bitirilene kadar etkin kalır.

- **Zamanlanmış süre bitimi:** Panel günlük bir süre bitimi taraması yürütür. Kabulün **Bitiş tarihi** geçtiğinde durumu **Süresi doldu** olarak güncellenir.
- **Elle süresini bitirme:** Bakımcılar ve yöneticiler, **Yönetişim › Risk kabulleri** listesindeki etkin bir grupta **Süresini bitir** seçeneğini seçerek onaylanmış bir kabulü istedikleri zaman sonlandırabilir.
- **Yeniden açılma davranışı:**
    - Kabulün süresi dolduğunda bağlı her bulgu yeniden değerlendirilir. Bulgu başka bir etkin risk kabulü ya da önlemle korunmuyorsa risk kabulü durumu kaldırılır.
    - Talep oluşturulurken **Süre dolunca bulguları yeniden aç** seçeneği etkinleştirilmişse, bulgu yeniden açık duruma gelir ve çalışma alanında tekrar listelenir.
    - **Süre dolunca SLA sayacını yeniden başlat** seçeneği etkinleştirilmişse, SLA sayacı bulgunun yeniden açıldığı günden itibaren başlar.

## Bir kabulü değiştirme ya da silme {#changing}

Kabulün bütün bulgularını göremiyorsanız bu düğmeler gizlenir.

- **Düzenle** (geliştirici erişimi), bekleyen bir talebi doğrudan değiştirir. Onaylı bir kabulde **Revizyonu onaya gönder** bir revizyon oluşturur; onaylayıcı karar verene kadar onaylı koşullar yürürlükte kalır.
- Düzenleme sayfasındaki **Bulguyu çıkar** (bakımcı erişimi) tek bir bulguyu kabulden çıkarır.
- Listedeki çöp kutusu düğmesi (bakımcı erişimi) kabulü siler: başka bir karar hâlâ kapsamıyorsa bağlı bulgular yeniden açılır.

## Proje onay kuralları {#approval-rules}

Her Proje, bulguları için risk kabulü taleplerini onaylayabilecek en düşük proje erişim düzeyini yapılandırabilir.

1. **Envanter › Proje yönetimi** (`/config/products`) sayfasını açın.
2. Projenin satırında **Risk kabulü onayı** ayarlarını (`/config/products/<id>/risk-approval`) açın.
3. **En düşük onaylayan düzeyi** alanını ayarlayın:
    - **Bakımcı ya da üstü (varsayılan)**: Bakımcı ya da sahip erişim düzeyindeki tüm proje üyeleri talepleri onaylayabilir.
    - **Yalnız sahip**: Yalnızca sahip erişim düzeyine sahip proje üyeleri talepleri onaylayabilir.
    - **Yalnız güvenlik yöneticisi**: Normal proje bakımcıları ve sahipleri talepleri onaylayamaz; onaylar için `sec_admin` (ya da `admin`) rolüne sahip bir kullanıcı gerekir.
4. **Değişiklikleri kaydet** düğmesini seçin.

Bu ayarı Projenin bakımcısı ya da sahibi, bir `admin` ya da bir `sec_admin` değiştirebilir.

Bu ayardan bağımsız olarak, `admin` ya da `sec_admin` rolündeki kullanıcılar bir emniyet sübabı olarak diğer kullanıcıların taleplerini her zaman onaylayabilir. Görevler ayrılığı kuralı kesindir: talep sahipleri hiçbir koşulda kendi taleplerini onaylayamaz.

## Sonra ne olur {#what-happens-next}

- Uygun bir onaylayıcı talebi onayladığında panel, bağlı bulguları tek bir bölünemez işlemde risk kabulü yapılmış ve etkin olmayan olarak işaretler. Bulgular artık açık birikmiş iş metriklerinde ya da etkin risk listelerinde görünmez.
- Talep gönderildiğinde uygun onaylayıcılara, onaylandığında ya da reddedildiğinde talep sahibine e-posta gönderilir (e-posta yalnız production modunda gönderilir).
- Talep reddedilirse grubun durumu belirtilen ret gerekçesiyle birlikte **Reddedildi** olarak güncellenir ve bağlı bulgular açık kalmaya devam eder.
- Onaylanmış bir risk kabulünü bitiş tarihinden önce geri almak için grubu **Yönetişim › Risk kabulleri** sayfasından açın ve **Süresini bitir** seçeneğini seçin.

## Ayrıca bakın {#see-also}

- [Hoş geldiniz](../index.md)
