---
title: Roller ve erişim
type: concept
audience: [everyone]
verified: 0.9.9
updated: 2026-11-21
endpoints: [config.product_access, config.product_type_access]
settings: [KEYCLOAK_MANAGER_GROUP]
enabled_by:
---

# Roller ve erişim {#roles-and-access}

Panel, yetkileri genel uygulama rolleri ve proje düzeyinde erişim izinleri olarak ikiye ayırır.

## Erişimin yapısı {#how-access-is-structured}

Panel iki katmanlı bir yetkilendirme modeli uygular:

1. **Genel uygulama rolleri**, hangi yönetim sayfalarını açabileceğinizi, hangi sistem ayarlarını düzenleyebileceğinizi ve kaynak sınır denetimlerini aşıp aşamayacağınızı belirler. Uygulama rolleri, Keycloak üzerinden giriş yaparken kimlik sağlayıcı gruplarınızdan otomatik olarak atanır.
2. **Proje erişim seviyeleri**, belirli ürün ve projelerin içinde neleri görüntüleyebileceğinizi, değiştirebileceğinizi ya da onaylayabileceğinizi belirler. Erişim seviyeleri, doğrudan üyelikler ya da ekip atamaları aracılığıyla varlıklara tanımlanır.

--8<-- "_generated/roles-table.md"

## Uygulama rolleri {#application-role-details}

Her kullanıcı hesabı tam olarak bir uygulama rolüne sahiptir. Devre dışı bırakılan hesabın rolü yoktur ve giriş yapamaz. Oluşturduğu API token'ları geri alınana kadar çalışır; yalnız self-servis token'lar hesapla birlikte çalışmaz olur (bkz. [API token'ları](../administration/api-tokens.md#self-service-tokens)).

- **Yönetici** (`admin`): Panel genelinde tam yönetim yetkisine sahiptir. Yöneticiler her ürün ve projede doğrudan **Sahip** seviyesinde hareket eder, tüm sistem ve güvenlik ayarlarını yapılandırabilir, kullanıcıları yönetebilir ve denetim kayıtlarını inceleyebilir.
- **Güvenlik yöneticisi** (`sec_admin`): Kuruluş genelinde güvenlik yönetişimini yürütür. Güvenlik yöneticileri çapraz proje görünürlüğüne sahiptir ve kaynak erişim kısıtlamalarını aşar. Risk kabullerini onaylayabilir, bulguları genel ölçekte triyaj edebilir ve dört güvenlik kategorisindeki ayarları düzenleyebilir: AI review, SIEM, Taramalar ve Güvenlik duyurusu; Entegrasyonlar › Dış bağlantılar sayfasında Bağımlılık güncellemelerini açabilir. Entegrasyonlar › Bağlantılar sayfasında eski bir entegrasyon kimlik bilgisini temizlemek yalnız yöneticilere aittir. E-posta sunucusu ve kimlik sağlayıcı gibi sistem yönetimi alanları yöneticilere ayrılmıştır.
- **Müdür** (`manager`): Bütün tabloyu görmesi gereken ama hiçbir şeyi değiştirmeyen kişiler için salt okunur roldür. Müdür, yöneticiler ve güvenlik yöneticileri gibi her ürünü ve projeyi görür: bulguları, Haftalık özeti, **Operasyon metrikleri** dahil **Analitik** sayfalarını, **Bağımlılık güncellemelerini**, **Issue takibi** raporunu, tarama raporlarını ve **Ayarlar**, **Entegrasyonlar** ile **Sistem yönetimi** bölümlerindeki ayar sayfalarını (her biri **Salt okunur** rozetiyle; Görünüm ve marka sunulmaz). Müdürün yaptığı hiçbir şey veriyi değiştiremez: bir şey oluşturacak, düzenleyecek, onaylayacak ya da silecek her istek reddedilir ve bunların düğmeleri gösterilmez. İstisna yalnızca kişinin kendi tercihleridir: arayüz dili, ipuçları ve Yenilikler. Proje izinleri (doğrudan, ekip ya da ürün) hiçbir şey saymaz; bu yüzden her proje **Görüntüleyici** olarak açılır, müdürün **Kuyruğum**, **Triyaj kuyruğu** ya da **İnceleme kuyruğu** yoktur ve kenar çubuğunda kullanıcı yönetimi, Görünüm ve marka, Lisans ya da denetim kaydı girişleri görünmez. Taramalar girişinde yalnızca **Tarama geçmişi** bulunur (bütün taramalar, salt okunur): Tarama başlat düğmesi, zamanlamalar ve entegrasyon sayfaları yoktur. E-posta yoluyla yalnızca haftalık yönetici raporunu alır. **Müdür grubu** (`KEYCLOAK_MANAGER_GROUP`, varsayılan `manager`) ayarında adı verilen Keycloak grubunun üyeleri bu rolü alır; kişi daha üst bir rolün grubundaysa üst rol geçerli olur.
- **Ürün sahibi** (`po`): Teknik ürün liderleri için tasarlanmıştır. Ürün sahipleri ayrıca kenar çubuğunda **Triyaj kuyruğu** bağlantısını, **Envanter** altında **Proje yönetimi**'ni ve **Yönetişim** altında **Otomatik risk kuralları**'nı görür. Yöneticilerden farklı olarak genel bir erişim ayrıcalığına sahip değildirler; projeler üzerindeki yetkileri rol tabanlı erişim denetimi izinlerine dayanır.
- **Kullanıcı** (`user`): Geliştiricilere ve ekip üyelerine atanan temel roldür. Kullanıcılar proje iş akışlarına katılır, zafiyet metriklerini inceler ve tanımlı proje erişim seviyelerine uygun olarak risk kabulü talebinde bulunabilir.

## Proje erişim seviyeleri {#project-access-level-details}

Varlıklar üst ürünler ve bağımsız projeler şeklinde düzenlenir. Her proje içinde yetkileriniz dört erişim seviyesinden birine karşılık gelir:

![Bir Bakımcı ve devralınan bir Sahip ile Doğrudan proje üyeleri kartı](../img/start/access-panel.png#only-light)
![Bir Bakımcı ve devralınan bir Sahip ile Doğrudan proje üyeleri kartı](../img/start/access-panel-dark.png#only-dark)

- **Görüntüleyici** (`viewer`): Okuma erişimi. Projeleri, ortamları, tarama geçmişini ve bulguları görüntüleyebilir, bulgulara not ekleyebilirsiniz. Kimliği doğrulanmış tüm kullanıcılar projelerde temel olarak görüntüleyici erişimine sahiptir.
- **Geliştirici** (`developer`): Etkin mühendislik erişimi. Bulgu durumunu değiştirebilir (yanlış pozitif, doğrulanmış, risk kabulü talebi), etiketleri düzenleyebilir, issue açabilir ve etkinse elle tarama başlatabilirsiniz.
- **Bakımcı** (`maintainer`): Operasyonel yönetim erişimi. Proje ayarlarını düzenleyebilir, projenin bildirimlerini yapılandırabilir, etkinse elle tarama başlatabilir ve projenin onay kuralı izin veriyorsa risk kabullerini onaylayabilirsiniz.
- **Sahip** (`owner`): Bakımcının yapabildiği her şey ve projede Erişimi yönet: kullanıcılara yetki verir, ekip atarsınız. Genel yöneticiler tüm projelerde otomatik olarak sahip yetkisine sahiptir; güvenlik yöneticileri (`sec_admin`) de proje panelinde erişim verebilir ve geri alabilir. Bir Proje veya Ürünü sahipsiz bırakacak herhangi bir işlem `admin` veya `sec_admin` dışında reddedilir.

## Erişim çözümleme sırası {#access-resolution-hierarchy}

Bir proje ya da üst ürünle etkileşim kurduğunuzda panel tüm olası erişim yollarınızı değerlendirir ve tanımlı en yüksek seviyeyi uygular:

1. **Genel yönetici önceliği**: `admin` uygulama rolüne sahip bir hesap, her ürün ve projede her zaman **Sahip** yetkisine sahiptir. `manager` rolü de her projeyi okur, ama yalnızca **Görüntüleyici** olarak: izinleri yok sayıldığı için 2. ile 5. adımlar müdürü Görüntüleyici'nin üstüne çıkarmaz.
2. **Doğrudan proje üyeliği**: Hedef projede doğrudan kullanıcı hesabınıza tanımlanmış erişim yetkisi.
3. **Ekip proje üyeliği**: Üyesi olduğunuz bir operasyonel ekibe hedef proje üzerinde verilmiş erişim yetkisi.
4. **Doğrudan ürün üyeliği**: Üst üründe doğrudan hesabınıza verilmiş ve bağlı tüm alt projelere devredilen erişim yetkisi.
5. **Ekip ürün üyeliği**: Üyesi olduğunuz bir ekibe üst ürün üzerinde tanımlanmış erişim yetkisi.
6. **Temel varsayılan**: Doğrudan ya da ekip üzerinden hiçbir yetkilendirme bulunmuyorsa, kimliği doğrulanmış her hesap **Görüntüleyici** erişimi alır.

En yüksek yetki geçerli olduğundan, bir ürün ekibinden devralınan **Geliştirici** erişimi ile belirli bir projede doğrudan tanımlanan **Bakımcı** yetkisi birleştiğinde, o projede bakımcı yetkisine sahip olursunuz.

## Görevler ayrılığı ve yönetişim {#separation-of-duties-and-governance}

Onay iş akışları katı görevler ayrılığı ilkelerine dayanır:

- **Kendi talebini onaylama engellenir**: Kendi oluşturduğunuz ya da revizyonunu sunduğunuz bir risk kabulü talebini onaylayamazsınız. Bu kısıtlama yöneticiler ve güvenlik yöneticileri dahil tüm hesaplar için istisnasız geçerlidir.
- **Güvenlik yöneticisi onayı**: Yöneticiler ve güvenlik yöneticileri, talebi bizzat açmadıkları sürece her projede risk kabullerini onaylayabilir.
- **Proje düzeyinde onaylayıcılar**: Diğer kullanıcılar için onay yetkisi, projenin yapılandırılmış onay eşiğine (**Sahip** ya da **Bakımcı**) bağlıdır. Bir ürün yalnızca güvenlik yöneticisi onayına (`sec_admin_only`) tabi kılınmışsa, proje sahipleri dahil diğer roller onay veremez. Birden fazla projeyi kapsayan taleplerde, kapsanan her projede yeterli onay yetkisine sahip olunması şarttır.

## Boş erişim durumları {#empty-access-states}

Erişim kapsamınızda henüz varlık bulunmadığında panel yetki hatası üretmek yerine boş durum ekranları sunar:

- **Bulgular** sayfasında oturum açmış her hesap tüm bulguları görür; yalnızca **Triyaj kuyruğu** ve **Kuyruğum** projelerinizle sınırlıdır.
- **Müdür** rolünün kuyruğu yoktur: **Kuyruğum**, **Triyaj kuyruğu** ve **İnceleme kuyruğu** kenar çubuğunda yer almaz; adresi elle açılan bir kuyruk sayfası boş görünür.
- **Triyaj kuyruğu** sekmesinde, yalnızca **Bakımcı** ya da **Sahip** yetkisine sahip olduğunuz projelerin bulguları yer alır. Hiçbir projede triyaj yetkiniz yoksa boş kuyruk bildirimi gösterilir.
- **Erişimi yönet** ekranlarında (`config.product_access` ve `config.product_type_access`), proje sahipleri, yöneticiler ve güvenlik yöneticileri (`sec_admin`) **Kullanıcıya yetki ver** ile doğrudan üye ekleyebilir, **Ekip ata** seçeneğiyle operasyonel ekipleri yetkilendirebilir ya da yetkileri geri alabilir. Bir Proje veya Ürünü sahipsiz bırakacak bir işlem `admin` veya `sec_admin` dışında reddedilir.

## Ayrıca bakın {#see-also}

- [Giriş ve ilk bakış](sign-in-and-first-look.md)
- [Ürünler ve projeler](../projects/concepts.md)
- [Risk kabulü](../governance/risk-acceptance.md)
