---
title: Bildirimler ve etkinlik takibi
type: how-to
audience: [maintainer, owner, sec_admin, admin]
verified: 0.9.20
updated: 2026-12-24
endpoints: [config.config_product_notifications]
settings: []
enabled_by:
---

# Bildirimler ve etkinlik takibi {#notifications-and-activity-tracking}

Bir projenin tarama e-postalarında nelerin listeleneceğini seçin, chat webhook'ları ekleyin ve panelin başka neler gönderdiğini ve gösterdiğini görün.

## Başlamadan önce {#before-you-start}

- Projede bakımcı ya da sahip erişiminiz veya `admin` ya da `sec_admin` rolünüz olmalıdır.
- E-posta ve chat mesajları yalnızca **Uygulama modu** üretim olduğunda gönderilir. Başka bir modda günlüğe yazılır, gönderilmez.
- E-posta için ayrıca **Entegrasyonlar › E-posta** altında SMTP sunucusu kurulmuş olmalıdır; bunu `admin` yapar.
- Chat mesajları için önce Slack'te veya Microsoft Teams'te bir gelen webhook oluşturun.

## Tarama e-postası nasıl gönderilir {#notification-pipeline}

Bir tarama içe aktarıldığında (CI yüklemesi ya da elle tarama):

- Toplulaştırma: içe aktarma 15 saniye boyunca bekleyen kuyruğunda durur. Aynı projenin bu aralıkta gelen içe aktarmaları, örneğin birlikte biten birkaç tarayıcı, tek mesaj olarak gider.
- Kimler alır: projenin ürün yöneticisi ve teknik sorumlusu, projede erişimi olan herkes (doğrudan, bir ekip üzerinden ya da ürünü üzerinden) ve sizin eklediğiniz **Ek e-posta alıcıları (isteğe bağlı)**. Tarama e-postalarını kapatan kişi listeden çıkar; bkz. [Kendi tercihleriniz](#user-preferences). Ek alıcılara her zaman yazılır.
- Dil: her alıcı e-postayı hesabındaki dilde alır. Hesabı olmayan bir adres ya da dil seçmemiş bir hesap kurulumun varsayılan dilini alır.
- Geliştirme dışı projeler: geliştirme dışı işaretli bir proje tarama e-postası almaz.

## Bir projenin bildirimlerini yapılandırma {#project-settings}

1. **Envanter › Proje yönetimi** sayfasını açın. **Proje yönetimi** öğesi `admin`, `sec_admin` ve `po` rollerinde görünür.
2. Projenin satırında zil düğmesini (**Bildirim ayarları**) seçin.
3. Formu düzenleyin:
    - **Tarama bildirimlerini etkinleştir**: varsayılan olarak açıktır. Yukarıda anlatılan tarama e-postasını gönderir.
    - **Eskime uyarılarını etkinleştir**: varsayılan olarak açıktır. Projenin son taraması 14 günden eskiyse uyarı gönderir (aşağıya bakın).
    - **En düşük önem derecesi eşiği**: tarama e-postasının yeni ve kapanan bulgular altında listelediği en düşük önem derecesi. Seçenekler **Bilgi ve üstü** (varsayılan), **Düşük ve üstü**, **Orta ve üstü**, **Yalnız yüksek ve kritik** ve **Yalnız kritik**'tir. E-postanın kendisini durdurmaz.
    - **Ek e-posta alıcıları (isteğe bağlı)**: virgülle ayrılmış e-posta adresleri, en çok 50.
    - **Chat bildirimlerini etkinleştir (Slack / Teams)**: varsayılan olarak kapalıdır. Aşağıdaki iki webhook'u açar.
    - **Slack webhook URL'si** ve **Microsoft Teams webhook URL'si**: herkese açık bir `https://` adresi. Panel başka şemaları, yerel makineyi ve özel ağdaki adresleri reddeder.

    ![Bir projenin bildirim ayarları formu](../img/notifications/product-notifications.png#only-light)
    ![Bir projenin bildirim ayarları formu](../img/notifications/product-notifications-dark.png#only-dark)
4. **Değişiklikleri kaydet** düğmesini seçin.

Kayıt denetim kaydına yazılır.

## Panelin zamanlanmış olarak gönderdikleri {#scheduled-digests}

Bu mesajlar projenin iletişim kişilerine gider: ürün yöneticisi, teknik sorumlu ve geliştirici ya da daha yüksek erişimi olan kişiler; e-postayı kendisi için kapatanlar dışarıda kalır. Proje için chat açıksa eskime ve SLA mesajları webhook'larına da gider.

- Eskime uyarısı: saatte bir, Türkiye saatiyle (UTC+3) 08:04 ile 17:04 arasında kontrol edilir. Projenin son taraması 14 günden eskiyse uyarır. Hiç taranmamış proje için uyarı gelmez; her proje günde en çok bir kez uyarılır. **Eskime uyarılarını etkinleştir** ayarını izler.
- SLA ihlal özeti: her gün Türkiye saatiyle 09:00'da, ihlal edilmiş bulgusu olan her proje için bir mesaj olarak gönderilir. Bkz. [SLA politikaları ve ihlaller](sla.md).
- Düzeltme bekleyen kabul sona erdi mesajı: gece kontrolü, güvenlik duyurusunun adlandırdığı bir düzeltmenin bir paket için yayımlandığını bulup o düzeltme beklenirken kabul edilmiş bir bulguyu yeniden açtığında gönderilir. Konusu **<paket> için düzeltme yayımlandı (<sürüm>): düzeltme bekleyen kabul sona erdi** biçimindedir. Projenin irtibat kişileri ayrıca nelerin yeni kabul edildiğini ve nelerin yeniden açıldığını içeren günlük bir özet alır. Yalnızca **Düzeltme bekleyen kabul** açıkken vardır. Bkz. [Otomatik risk kuralları](../governance/automatic-risk-rules.md#no-fix).

Haftalık PDF raporları [Haftalık raporlar](weekly-reports.md) sayfasında, zamanlanmış tarama raporlarının e-postaları [Tarama raporları](scan-reports.md) sayfasında anlatılır.

## Etkinlik merkezi {#activity-center}

1. Üst çubukta zil düğmesini (**Etkinlik ve bildirim merkezi**) seçin.

    ![İhlaller, Onaylar ve Taramalar sekmeleriyle Etkinlik Merkezi çekmecesi](../img/notifications/activity-center.png#only-light)
    ![İhlaller, Onaylar ve Taramalar sekmeleriyle Etkinlik Merkezi çekmecesi](../img/notifications/activity-center-dark.png#only-dark)
2. **Etkinlik merkezi** çekmecesinde üç sekme vardır. Yalnızca erişim yetkisi verilmiş olduğunuz projeleri listelerler:
    - **İhlaller**: SLA son tarihi geçmiş bulgular; ilk sekizi, en erken son tarih önce.
    - **Onaylar**: karar bekleyen risk kabulü talepleri; en yeni sekizi.
    - **Taramalar**: son altı tarama içe aktarması; tarayıcı, proje, yeni bulgu sayısı ve zaman ile.

Zildeki sayı, listelenen ihlaller ile karar vermeye yetkili olduğunuz onayların toplamıdır.

## Kendi tercihleriniz {#user-preferences}

- Herkes kendi e-postalarını **Profil › E-posta bildirimleri** altında seçer: tümü, yalnızca bazı türler ya da hiçbiri; istediği projeye ayrı bir ayar da verebilir. Proje sayfasındaki zil düğmesi (**E-posta bildirimlerim**) ve her proje e-postasının sonundaki bağlantı orayı açar. Bkz. [E-posta bildirimleri](../you/my-preferences.md#email-notifications).
- Seçim kişiyi izler: kişi projenin ürün yöneticisi ya da teknik sorumlusuysa ve oradaki adres hesabının adresiyse orada da geçerlidir. **Ek e-posta alıcıları (isteğe bağlı)** alanındaki bir adres için geçerli değildir.
- Kimse bir başkasının seçimini değiştiremez. Projenin kendi anahtarları (**Tarama bildirimlerini etkinleştir**, **Eskime uyarılarını etkinleştir**) bir e-postayı herkes için kapatır.
- Yanındaki küre düğmesi arayüz dilinizi belirler. Aldığınız e-postaların dili de odur.

## Ayrıca bakın {#see-also}

- [SLA politikaları ve ihlaller](sla.md)
- [Haftalık raporlar](weekly-reports.md)
- [Tarama raporları](scan-reports.md)
