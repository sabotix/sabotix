---
title: Ekipler ve sıralama
type: how-to
audience: [everyone]
verified: 0.9.13
updated: 2026-12-22
endpoints:
  - teams.list_teams
  - performance.leaderboard_page
  - developer.developer_profile
  - developer.developer_list
settings: []
enabled_by:
---

# Ekipler ve sıralama {#teams-and-leaderboard}

Ekipler, bir grup insana Projelere ve Ürünlere aynı erişimi verir. Sıralama, kişileri Projelerinin bulgularını ne kadar iyi ele aldıklarına göre dizer; geliştirici profili tek bir kişinin sayılarını gösterir.

## Başlamadan önce {#before-you-start}

- Oturum açan herkes **Ekip sıralaması**nı açabilir.
- Ekip listesini yalnız `admin` ya da `sec_admin` açabilir ve ekip oluşturabilir.
- Bir ekibin üyeliğini ve erişim yetkilerini `admin`, `sec_admin` veya ekipte **Sahip / ekip lideri** rolü olan bir üye yönetir.
- Herkesin listesi olan **Geliştirici profilleri** `admin` ya da `sec_admin` içindir. Diğerleri yalnız kendi profilini açabilir; başka birinin profili 404 döndürür.

## Ekipleri ve üyeleri yönetme {#managing-teams-and-memberships}

1. **Sistem yönetimi › Ekip yönetimi**'ni açın.

    ![Üyeleri ve erişebildiği Projeler ile Ürünlerle bir ekip sayfası](../img/analytics/team-detail.png#only-light)
    ![Üyeleri ve erişebildiği Projeler ile Ürünlerle bir ekip sayfası](../img/analytics/team-detail-dark.png#only-dark)
2. Ekip oluşturmak için **Ekip oluştur**'u seçin, **Ekip adı**nı (zorunlu) ve bir açıklama girin, sonra yeniden **Ekip oluştur**'u seçin. Var olan bir ad reddedilir.
3. Bir ekibi açmak için satırındaki **Yönet**'i seçin. Ekip sayfasını `admin`, `sec_admin` ve o ekibin üyeleri açabilir; başkası "Bu ekibi görüntüleme izniniz yok." uyarısı alır. **Ekip üyeleri**, üyeleri **Rol**'leriyle listeler.
4. Üye eklemek için **Üye ekle**'yi seçin. **Ekip üyesi ekle** penceresinde bir ya da daha fazla kullanıcı seçin (devre dışı bırakılmış hesaplar listelenmez ve eklenemez; ekleme girişimi "<ad> hesabı kapatılmış, erişim verilemez." (kişinin adıyla) ile reddedilir), **Ekipteki rolü**nü (**Üye** veya **Sahip / ekip lideri**) belirleyin ve **Üye ekle**'yi seçin. Zaten üye olan birini eklemek rolünü değiştirir.
5. Üyeyi çıkarmak için satırındaki **Üyeyi çıkar** düğmesini seçip onaylayın.

Ekibin **Sahip / ekip lideri** rolündeki üyesi ekibin üyelerini ve erişimini yönetebilir. Diğer üyeler yönetemez. `admin` veya `sec_admin` olmayan bir ekip sahibi, erişimi yalnız kendisinin de sahibi olduğu Projelerde ve Ürünlerde, en çok kendi düzeyinde verebilir, değiştirebilir ya da kaldırabilir. `admin` veya `sec_admin` olmayan bir ekip sahibi, ancak ekibin bütün Proje ve Ürün yetkileri kendi verebileceği erişim düzeyindeyse üye ekleyebilir ya da rol değiştirebilir; aksi halde pencere bunu belirtir ve bir yönetici ekler. Ekibin son sahibini çıkarma ya da rolünü düşürme işlemi `admin` veya `sec_admin` dışında reddedilir.

## Bir ekibe Projelere ve Ürünlere erişim verme {#linking-projects-and-portfolios}

Ekibin sayfasında **Atanmış projeler** ve **Atanmış üst düzey ürünler** ekibin ulaşabildiklerini listeler. Ekipteki herkes yetkinin erişim düzeyini alır.

1. Bir Proje vermek için **Proje ata**'yı seçin. **Proje erişimi ata** penceresinde Projeyi ve **Erişim düzeyi**ni seçin: **Görüntüleyici (salt okunur)**, **Geliştirici (düzeltme iş akışları)**, **Bakımcı (tam erişim)** veya **Sahip**. **Erişim ver**'i seçin.
2. Bir Ürünün tamamını vermek için **Ürün ata**'yı seçin, Ürünü ve **Erişim düzeyi**ni seçip **Erişim ver**'i seçin. Ekip, Ürünün her Projesinde o düzeyi alır.
3. Var olan bir yetkinin düzeyini değiştirmek için aynı Projeyi ya da Ürünü yeni düzeyle yeniden verin veya tablodaki düzey rozetini kullanın. Bir yetkiyi almak için satırındaki **Proje atamasını kaldır** ya da **Ürün atamasını kaldır** düğmesini kullanın.

## Sıralama {#leaderboard}

Kenar çubuğunda **Analitik** altındaki **Ekip sıralaması**nı seçin. **Performans sıralaması** başlıklı sayfa ekipleri değil kişileri sıralar. En iyi 10 puanı **İlk 10 şampiyon** altında, en düşük 10 puanı **İyileştirilmeli** altında listeler. Sayfada tarih filtresi yoktur: her zaman Projelerin güncel durumunu kullanır. Bir ismin üzerindeki ipucu, kişinin sahibi olduğu ve üzerinde çalıştığı Projeleri gösterir; isim kişinin geliştirici profilini açar. Geliştirme dışı işaretli Projeler ve ayarlarda kapsam dışı bırakılan Ürünler dışarıda bırakılır.

![En iyi sonuç alanlar ve gelişmesi gerekenlerle Performans sıralaması](../img/analytics/leaderboard.png#only-light)
![En iyi sonuç alanlar ve gelişmesi gerekenlerle Performans sıralaması](../img/analytics/leaderboard-dark.png#only-dark)

Tabloda kimin olduğunu erişim belirler. Bir kişi, doğrudan, bir ekip üzerinden ya da bir Ürün üzerinden geliştirici veya bakımcı erişimi olduğu her Proje için puanlanır. Bir Projenin sahibi (sahip düzeyi) olan kişi o Projeden verimlilik ya da uyum sayısı almaz, yalnız hacim bonusunu alır. Devre dışı bırakılmış kullanıcı atlanır.

Puan, Ortalama(Verimlilik, Uyum) + Bonus - Ceza'dır ve tam sayı olarak gösterilir:

- Verimlilik: kişinin Projelerindeki tüm bulgulardan düzeltilenlerin yüzdesi.
- Uyum: %100 eksi etkin bulgulardan SLA ihlalinde olanların oranı. Projesi olan ve etkin bulgusu olmayan kişinin uyumu %100'dür.
- Hacim bonusu: kişinin çalıştığı ya da sahibi olduğu her Proje için 1 puan, en çok 20.
- En eski bulgu cezası: kişinin Projelerindeki en eski bulgu 90 günden eskiyse, 90'ın ötesindeki her 10 gün için 1 puan.

Puanın üzerindeki ipucu cezayı gösterir.

## Geliştirici profilleri {#developer-profiles}

Geliştirici profili, bir kişinin geliştirici erişimi veya daha yükseği olduğu Projelerdeki sayılarını gösterir.

1. `admin` ya da `sec_admin` bu erişimi olan herkesi görmek için kenar çubuğunda **Analitik** altındaki **Geliştirici profilleri**ni, profili açmak için bir kartta **Profili görüntüle**'yi seçer. Sıralamadaki bir isim de profili açar.
2. Diğerleri yalnız kendi profilini açabilir; örneğin sıralamadaki kendi isminden.
3. Profil, kişinin Profilinin **Karne** bölümüdür (eski bir `/developer/<id>` bağlantısı onu orada açar). **Güvenlik derecesi**ni, Proje sayısını, Kritik, Yüksek ve etkin bulgu sayılarını, **SLA ihlalleri**ni, **Uyum**u ve **Giderme oranı**nı, **Zafiyet eğilimi (12 hafta)** grafiğini ve her biri için **Görüntüle** düğmesi olan **Atanmış projeler** tablosunu gösterir. Geliştirme dışı işaretli Projeler listelenir ama üstteki sayılara katılmaz.

## Ayrıca bakın {#see-also}

- [Metrikler](metrics.md)
- [Roller ve erişim](../start/roles-and-access.md)
- [Ana sayfalar](../start/home-pages.md)
