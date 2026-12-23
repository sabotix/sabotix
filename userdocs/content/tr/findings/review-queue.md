---
title: İnceleme kuyruğu
type: how-to
audience: [everyone]
verified: 0.9.9
updated: 2026-11-21
endpoints:
  - dashboard.review_queue
  - dashboard.assign_review_case
  - dashboard.resolve_review_case
settings: []
enabled_by:
---

# İnceleme kuyruğu {#review-queue}

İnceleme kuyruğu, otomatik bir kontrolün bitiremediği ve bir kişiye ihtiyaç duyan bulguları listeler: karar veremeyen ya da çalışamayan bir AI incelemesi, yeniden incelenmesi gelen bir yanlış pozitif, kanıtı değişmiş bir doğrulama ve benzerleri.

## Başlamadan önce {#before-you-start}

- Oturum açan herkes kenar çubuğundan **İnceleme kuyruğu**nu açabilir. Kuyruk, erişiminiz olan projelerin vakalarını listeler. `admin` ya da `sec_admin` her projenin vakalarını görür.
- Kuyrukta bir vakayı görebilen herkes onu atayabilir ve kapatabilir. Bunun için ayrı bir proje düzeyi gerekmez.

## İnceleme vakaları nasıl çalışır {#how-review-cases-work}

Otomatik bir kontrol bir bulguyu sonuçlandıramadığında bulguyu atlamak yerine bir inceleme vakası açar. Vakanın bir bulgusu, bir gerekçesi, bir son tarihi ve bir sorumlusu vardır. Sayfa başlığı açık vakaları ve kaçının gecikmiş olduğunu sayar. Vaka türleri şunlardır:

- **AI karar veremedi**: AI, bir kişinin yanlış pozitif ya da risk kabulü kararını elindeki kanıtla doğrulayamadı ya da yeni bir bulgunun otomatik triyajı elle inceleme istedi. Karar ya da bulgu olduğu gibi kalır. Son tarih 14 gün.
- **AI incelemesi başarısız**: bir AI inceleme işi yeniden denemelerinden sonra vazgeçti. Son tarih 7 gün.
- **Yanlış pozitif yeniden incelemesinin zamanı geldi**: bir yanlış pozitifin **İnceleme tarihi** geldi. Son tarih o tarihtir.
- **Doğrulama kanıtı değişti**: doğrulanmış bir bulgu doğrulandıktan sonra değişti ya da neye karşı doğrulandığını hiçbir şey kaydetmedi. Son tarih 30 gün.
- **Kaynak olmadan incelendi**: bir AI incelemesi ihtiyaç duyduğu kaynak kod olmadan çalıştı: dosya alınamadı, yalnız tarayıcının eşleştirdiği parça vardı ya da bulgunun ne kaynak satırı ne de paket verisi var. Yolu depodaki bir dosya olmayan bulgu (imaj katmanı, paket önbelleği) durum açmaz. Son tarih 14 gün.
- **Risk kabulünün yeniden doğrulanması gerekiyor**: onaylı bir risk kabulü 14 gün içinde bitiyor ya da bitti. Son tarih, bitiş tarihidir.
- **Düzeltme bekleyen kabulün kanıtı eskimiş**: düzeltme bekleyen bir kabul güvenlik duyurularına ve paket deposuna karşı yeniden kontrol edilemedi ve son doğrulayan kontrolü kanıtın en yüksek yaşından eski. Kabul yürürlükte kalır. Son tarih 7 gün.
- **Düzeltme bekleyen kabul kontrolü karar veremedi**: kabulü bulunmayan bir bağımlılık bulgusu için daha yeni bir sürüm var, güvenlik duyurusu onu düzeltme saymıyor ve kontrol en uzun beklemede hâlâ karara bağlanmamıştı. Son tarih 14 gün.
- **Inventory Watch bulgusu tarayıcı tarafından doğrulanmadı**: Inventory Watch bir bileşen listesinden bulgu açtı ve paketin ekosistemini okuyan bir tarayıcının tekrarlanan çalıştırmaları paketi o sürümde listeledi ama CVE'yi raporlamadı. Vakayı çözerek bulguyu tutun ya da bulguyu kapatın. Son tarih 14 gün.

Bir vaka açıkken bulgu inceleme altında olarak işaretlenir.

## Kuyruğu filtreleme {#filtering-the-review-queue}

1. Kenar çubuğunda **İnceleme kuyruğu**nu seçin.

    ![Vaka türü düğmeleri ve açık vakaların, sorumlularının ve son tarihlerinin tablosuyla İnceleme kuyruğu](../img/findings/review-queue.png#only-light)
    ![Vaka türü düğmeleri ve açık vakaların, sorumlularının ve son tarihlerinin tablosuyla İnceleme kuyruğu](../img/findings/review-queue-dark.png#only-dark)
2. Tablonun üstündeki düğmeleri kullanın:
   - **Açık olanlar** görebildiğiniz tüm açık vakaları gösterir.
   - Her vaka türü için bir düğme (**AI karar veremedi**, **AI incelemesi başarısız**, **Yanlış pozitif yeniden incelemesinin zamanı geldi**, **Doğrulama kanıtı değişti**, **Kaynak olmadan incelendi**, **Risk kabulünün yeniden doğrulanması gerekiyor**, **Düzeltme bekleyen kabulün kanıtı eskimiş**, **Düzeltme bekleyen kabul kontrolü karar veremedi**, **Inventory Watch bulgusu tarayıcı tarafından doğrulanmadı**) o türü, parantez içinde o türün açık vaka sayısıyla gösterir.
   - **Süresi geçti** son tarihi geçmiş vakaları gösterir.
   - **Bana atananlar** sizin sorumlu olduğunuz vakaları gösterir.
   - **Kapalı**, **Çözüldü** olarak kapatılmış vakaları gösterir.

Tablonun sütunları **Tür**, **Bulgu**, **Sahip**, **Son tarih** ve **Aksiyon**'dur. Her satır gerekçeyi gösterir; vakanın daha fazla metni varsa **Ayrıntı** onu açar. Liste sayfa başına 50 vaka gösterir.

## Bir vakayı atama {#assigning-a-case}

1. Vakayı tabloda bulun.
2. **Sahip** sütununda menüyü açın (**Atanmamış** ya da mevcut sorumluyu gösterir).
3. Kişiyi seçin. Liste, vakanın projesine erişimi olan kişileri içerir.

Atama, seçer seçmez kaydedilir ve denetim kaydına yazılır.

## Bir vakayı çözme veya kapatma {#resolving-or-dismissing-a-case}

1. **Aksiyon** sütununda **Kapat**'ı seçin.
2. Ne yapıldığını ya da neden aksiyon gerekmediğini yazın. Metin zorunludur.
3. **Çözüldü** ya da **Kapatıldı**'yı seçin.
4. **Kaydet**'i seçin.

Vaka kapanır ve kapanış aynı işlemde denetim kaydına yazılır. Bulgunun başka açık vakası yoksa bulgu artık inceleme altında olarak işaretli kalmaz.

## Ayrıca bakın {#see-also}

- [Triyaj kuyruğu ve Kuyruğum](triage-and-my-queue.md)
- [Bulgu sayfası](finding-page.md)
- [Bulgu çalışma alanı](workbench.md)
- [Risk kabulü](../governance/risk-acceptance.md)
- [AI incelemesi](ai-review.md)
