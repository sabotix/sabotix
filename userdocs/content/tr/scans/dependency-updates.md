---
title: Bağımlılık güncellemeleri
type: how-to
audience: [everyone]
verified: 0.9.13
updated: 2026-12-22
endpoints:
  - renovate.renovate_dashboard
settings:
  - RENOVATE_REFRESH_ENABLED
enabled_by: RENOVATE_REFRESH_ENABLED
---

# Bağımlılık güncellemeleri {#dependency-updates}

Renovate ve Dependabot'un depolarınızda açtığı pull ve merge request'leri en eskisi önce olacak şekilde görün; böylece eskimiş bir güncelleme fark edilmeden beklemez.

## Başlamadan önce {#before-you-start}

- Sayfayı oturum açmış herkes açabilir. Yalnız görebildiğiniz Projelerin güncellemelerini listeler: `admin` ve `sec_admin`, deposu hiçbir Projeye ait olmayan güncellemeler dahil her şeyi görür. Diğer herkes erişim verilen Projeleri görür. Hiç Projeniz yoksa sayfa **Gösterilecek Proje yok** der.
- Takip varsayılan olarak kapalıdır. Kapalıyken sayfa **Renovate takibi kapalı** der ve hiçbir güncelleme göstermez. Bir `admin` ya da `sec_admin` bunu **Entegrasyonlar › Dış bağlantılar** sayfasındaki **Bağımlılık güncellemeleri** anahtarından açar (`RENOVATE_REFRESH_ENABLED`); bu iki rol için boş durumda anahtarı açan bir düğme vardır.

## Açık güncellemeleri görme {#view}

1. Kenar çubuğundan **Bağımlılık güncellemeleri**'ni açın (**Envanter** bölümü). Bu öğe yalnız takip açıkken görünür.

    ![Dört kart ve açık Renovate merge request'lerinin tablosuyla Bağımlılık güncellemeleri sayfası](../img/scans/dependency-updates.png#only-light)
    ![Dört kart ve açık Renovate merge request'lerinin tablosuyla Bağımlılık güncellemeleri sayfası](../img/scans/dependency-updates-dark.png#only-dark)
2. Üstteki kartlar görebildiğiniz güncellemeleri sayar: **Toplam açık**, **Yeni (&lt;7 g)**, **Eskimiş (14-30 g)** ve **Kritik (&gt;30 g)**. 7 ile 14 gün arasındaki güncellemeler yalnız toplamda sayılır.
3. Tablo her güncellemeyi şunlarla listeler:
    - **Süre**; örneğin Bugün ya da 3 hafta, güncellemenin yaşına göre renkli;
    - **Başlık**, pull ya da merge request'i barındırma platformunda açan bağlantı;
    - **Depo**, sağlayıcının simgesiyle;
    - **Bot**: Renovate, Dependabot ya da Diğer;
    - **Etiketler**;
    - **Oluşturuldu**, açıldığı tarih;
    - **Bağlantı**, aynı isteği açan düğme.
4. Tablonun altındaki **Eskimiş güncellemelere göre projeler**, her depoyu açık güncellemelerinin **Sayı**'sı ve en eskisinin **En yüksek süre**'siyle listeler.

## Listeyi daraltma {#filter}

- **Proje:** listesinden bir depo seçin (**Tüm projeler** hepsini gösterir). Liste depoları, yollarındaki eğik çizgiler tireyle değiştirilmiş biçimde adlandırır.
- Yalnız metni içeren satırları tutmak için **Güncelleme ara…** alanına yazın.
- Tabloda bir depo adını ya da **Eskimiş güncellemelere göre projeler**'deki bir satırı seçerek o depoya göre süzün.

Seçim sayfa adresinde (`?project=`) kalır; böylece paylaşabilirsiniz.

## Liste nasıl oluşturulur {#refresh}

Liste, her GitLab, GitHub, Azure DevOps ve Bitbucket bağlantısından 10 dakikada bir yenilenir. Tablonun altındaki not, hangi pull ya da merge request'lerin her sağlayıcıda bağımlılık güncellemesi sayıldığını söyler; örneğin bir GitHub pull request'i Dependabot ya da Renovate açtıysa, "dependencies" etiketi varsa veya başlığı "chore(deps):" ya da "fix(deps):" ile başlıyorsa sayılır.

GitHub ara vermemizi isterse ya da istek sınırı azalırsa sayfa, son yenilemede bazı GitHub depolarının okunmadığını söyler. Bu depolar, sonraki bir yenileme onlara ulaşana kadar önceki listelerini gösterir.

## Ayrıca bakın {#see-also}

- [Taramaları içeri almak](getting-scans-in.md)
- [Entegrasyonlara genel bakış](../integrations/overview.md)
- [Ayarlar referansı](../administration/settings.md)
