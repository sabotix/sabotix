---
title: SLA politikaları ve ihlaller
type: concept
audience: [maintainer, owner, sec_admin, admin]
verified: 0.9.13
updated: 2026-12-22
endpoints: [config.sla_index]
settings: []
enabled_by:
---

# SLA politikaları ve ihlaller {#sla-policies-and-breaches}

Bir SLA politikası her önem derecesine bir gün sayısı verir. Günleri dolduğunda hâlâ açık olan bulgu bir ihlaldir.

## Son tarih nasıl belirlenir {#how-it-works}

- Son tarih, bulgunun tarihi artı önem derecesinin politikasındaki gündür. Bulgunun SLA sayacı yeniden başlatıldıysa (örneğin bir risk kabulü bittiğinde), bulgunun tarihi yerine yeniden başlatma tarihi kullanılır.
- Bulgunun risk seviyesi son tarihi kısaltabilir. **Riske dayalı SLA** kuralları önceliklendirme motoru ve risk seviyesi başına bir gün sayısı verir; önem derecesi günleri ile risk seviyesi günlerinden kısa olan geçerlidir. Bir risk kuralı, politikası olmayan bir önem derecesine son tarih vermez.
- Yalnızca açık bulgular sayılır. Giderilmiş, yanlış pozitif, yinelenen, kapsam dışı veya risk kabulü yapılmış bulgu ihlal değildir.
- Bir bulgunun son tarihi bugünden (UTC tarihi) önceyse ve önem derecesi için bir politika etkinse bulgu ihlaldir.

## Hangi politika geçerli olur {#policy-hierarchy}

Panel, bulgunun projesi ve önem derecesi için bulduğu ilk politikayı alır:

1. Projenin kendi istisnası, SLA sayfasındaki **İstisnalar** tablosunda ya da projenin ayarlar penceresinde **SLA yapılandırmaları (gün)** altında belirlenir. Devralınan değere eşit bir değer saklanmaz; böylece proje üstteki düzeyi izlemeye devam eder.
2. Projenin ürününün istisnası (projenin bağlı olduğu portföy), aynı tabloda belirlenir.
3. Kurulum varsayılanı, SLA sayfasında **Genel varsayılanlar** altında.

Hiçbir düzeyde politikası olmayan bir önem derecesinin son tarihi yoktur; bu yüzden bulguları hiçbir zaman ihlal olmaz. Bir alanı boşaltmak o düzeyin o önem derecesi için değerini kaldırır.

## Politikaları nerede değiştirirsiniz {#policies-page}

**Yönetişim › SLA istisnaları** sayfasını açın. `admin` ve `sec_admin` rolleri kullanabilir.

![SLA politikaları sayfası](../img/notifications/sla-page.png#only-light)
![SLA politikaları sayfası](../img/notifications/sla-page-dark.png#only-dark)

- **Genel varsayılanlar**: her önem derecesi için gün sayısı, ardından **Genel varsayılanları kaydet**.
- **İstisnalar**: **İstisna ekle** bir pencere açar; orada **Düzey** (**Ürün** ya da **Proje**), **Hedef**, **Önem derecesi** ve **Düzeltme için gün** seçilir. Tablo mevcut istisnaları düzenler ve **İstisnaları kaydet** ile kaydedilir.
- **Riske dayalı SLA**: **Kural ekle** bir **Önceliklendirme motoru**, bir **Risk seviyesi** ve **Düzeltme için en çok gün** ister.

## İhlaller nerede görünür {#breaches-and-indicators}

- Bulgular çalışma alanı: **SLA ihlali** çipi listeyi ihlallerle sınırlar; tabloda **SLA durumu** sütunu vardır.
- Bulgu sayfası: bir kutu, son tarihi ve kalan günü ile **SLA süresi**'ni ya da geciken günüyle **SLA aşıldı**'yı gösterir.
- Proje sayfası: **SLA aşıldı** sayısı ve **SLA uyumu** grafiği (SLA süresi içindeki açık bulguların payı).
- **Etkinlik merkezi**: **İhlaller** sekmesi. Bkz. [Bildirimler ve etkinlik takibi](notifications.md#activity-center).
- Günlük SLA özeti: her gün Türkiye saatiyle (UTC+3) 09:00'da, ihlal edilmiş bulgusu olan her proje için projenin iletişim kişilerine bir e-posta. Proje için chat açıksa webhook'larına da bir chat mesajı gider. Geliştirme dışı işaretli projeler almaz.
- Haftalık raporlar: geliştirici raporu ihlal edilmiş ya da 7 gün içinde edilecek bulguları listeler; yönetici raporu ihlalleri sayar. Bkz. [Haftalık raporlar](weekly-reports.md).

## Ayrıca bakın {#see-also}

- [Bildirimler ve etkinlik takibi](notifications.md)
- [Haftalık raporlar](weekly-reports.md)
