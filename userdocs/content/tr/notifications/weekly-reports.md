---
title: Haftalık raporlar
type: concept
audience: [sec_admin, admin]
verified: 0.9.20
updated: 2026-12-24
endpoints:
  - config.test_manager_report
  - config.send_manager_report_now
  - dashboard.secadmin_brief
settings:
  - MANAGER_REPORT_RECIPIENTS
  - ENABLE_DEV_REPORTS
  - WEEKLY_MANAGER_REPORT_DAY
  - WEEKLY_MANAGER_REPORT_TIME
  - WEEKLY_DEVELOPER_REPORT_DAY
  - WEEKLY_DEVELOPER_REPORT_TIME
enabled_by:
---

# Haftalık raporlar {#weekly-reports}

Zamanlanmış olarak iki haftalık e-posta gider: yöneticiler için bir PDF ve her geliştirici için bir PDF.

## Nasıl çalışır {#how-it-works}

Zamanlayıcı her beş dakikada bir haftalık rapor vaktinin gelip gelmediğine bakar:

- Yönetici raporu: tek bir PDF; **Haftalık rapor alıcıları** (`MANAGER_REPORT_RECIPIENTS`) listesindeki adreslere ve `manager` rolündeki her hesaba e-postayla gönderilir. Devre dışı bırakılmış hesaplar ve **Profil › E-posta bildirimleri** altındaki genel ayarı raporları kabul etmeyen kişiler listeden çıkar. Alıcı kalmazsa hiçbir şey gönderilmez.
- Geliştirici raporu: kişi başına bir PDF; yalnızca **Haftalık geliştirici raporları** (`ENABLE_DEV_REPORTS`) açıkken gönderilir. Varsayılan olarak kapalıdır. Bir projede geliştirici ya da daha yüksek erişimi olan herkes kendi projeleri için rapor alır; geliştirme dışı işaretli projeler kapsam dışıdır. `manager` hesabı yalnız yönetici raporunu alır.
- Dil: her alıcı raporu hesabındaki dilde alır. Hesabı olmayan bir adres ya da dil seçmemiş bir hesap kurulumun varsayılan dilini alır.
- Haftada bir: her rapor haftada bir kez, vaktinden sonraki saat içinde gönderilir. Zamanlayıcı o saatin tamamında çalışmıyorsa rapor gelecek haftayı bekler.
- Uygulama modu: e-postalar yalnızca **Uygulama modu** üretim olduğunda gönderilir. Başka bir modda raporlar üretilir, gönderim bastırıldı diye günlüğe yazılır.

## Yönetici raporu {#executive-manager-pdf-report}

PDF'in beş bölümü vardır:

1. **Yönetici özeti**: açık kritik bulgular, bu haftaki net değişim, SLA son tarihi geçmiş bulgular, önem derecesi dağılımı ve haftanın öne çıkanları.
2. **Genel metrikler ve haftalık etkinlik**: bulgu sayıları, son 10 haftanın yeni ve düzeltilen bulguları bir grafikte ve bu haftanın yeni, düzeltilen ve SLA ihlali sayıları.
3. **En çok iyileşenler**: kapatma oranı en yüksek projeler ve ilk beşlik bir sıralama.
4. **Dikkat gerektirenler**: en çok açık bulgusu olan projeler (kritik, yüksek ve SLA ihlali sayılarıyla) ve iyileştirilmesi gereken sıralama kayıtları.
5. **Panel kullanıcı etkinliği**: hesaplar son girişe göre, etkin ve sessiz olarak.

Bir `admin`, PDF'e E-posta ayarları sayfasında istediği an **Raporu önizle** ile bakabilir ya da **Şimdi gönder** ile hemen gönderebilir.

## Geliştirici raporu {#developer-security-report}

PDF'in iki bölümü vardır:

- **Aksiyon gerekli: SLA ihlalleri ve uyarılar**: SLA'sı ihlal edilmiş ya da önümüzdeki 7 gün içinde ihlal edilecek bulgular. Önce en ciddi olanlar, sonra en eskiler.
- **Açık zafiyet envanteri**: kişinin projelerindeki açık bulgular, en ciddi olan önce.

Her bölüm en çok 100 satır gösterir ve toplamın kaç olduğunu söyler.

## Haftalık özet sayfası ile ilişkisi {#relation-to-the-weekly-brief}

**Çalışma › Haftalık özet** (`/brief`, `admin`, `sec_admin` ve `manager` için) **Etkin toplam** ve **Ort. MTTR** gibi kartların ve **Düzeltme ve keşif eğilimi** ile **SLA uyum eğilimi** gibi grafiklerin olduğu canlı bir sayfadır. Kendi başına bir sayfadır, PDF'in kopyası değildir. Bkz. [Ana sayfalar](../start/home-pages.md#weekly-brief).

## Alıcıları ve zamanlamayı yapılandırma {#configuring-recipients-and-schedule}

Bunları yalnızca bir `admin` değiştirebilir. **Entegrasyonlar › E-posta** sayfasını açın:

![E-posta yapılandırmasındaki Haftalık raporlar sekmesi](../img/notifications/weekly-report-settings.png#only-light)
![E-posta yapılandırmasındaki Haftalık raporlar sekmesi](../img/notifications/weekly-report-settings-dark.png#only-dark)

1. **Haftalık raporlar** bölümünde **Haftalık rapor alıcıları** (`MANAGER_REPORT_RECIPIENTS`) alanına e-posta adreslerini girin.
2. **Haftalık geliştirici raporları** (`ENABLE_DEV_REPORTS`) anahtarını açın veya kapatın.
3. **Haftalık rapor zamanlaması** bölümünde zamanı belirleyin:
   - **Yönetici raporu günü** (`WEEKLY_MANAGER_REPORT_DAY`) ve **Yönetici raporu saati** (`WEEKLY_MANAGER_REPORT_TIME`). Varsayılan Pazartesi 05:00'tir.
   - **Geliştirici raporu günü** (`WEEKLY_DEVELOPER_REPORT_DAY`) ve **Geliştirici raporu saati** (`WEEKLY_DEVELOPER_REPORT_TIME`). Varsayılan Pazartesi 08:00'dir.
4. Saatler 24 saatlik Türkiye saatidir (Europe/Istanbul, UTC+3). Değişiklik, yeniden başlatma gerekmeden bir sonraki beş dakikalık kontrolde uygulanır. Bu haftanın raporu henüz gitmediyse, yeni zaman hâlâ ileride ya da en çok bir saat geride ise rapor yeni zamanda gider; aksi hâlde değişiklik gelecek hafta başlar.

## Ayrıca bakın {#see-also}

- [Tarama raporları](scan-reports.md)
- [Ana sayfalar](../start/home-pages.md)
- [Ayarlar referansı](../administration/settings.md)
