---
title: Öncelik puanı ve risk seviyeleri
type: concept
audience: [everyone]
verified: 0.9.9
updated: 2026-11-21
endpoints:
  - projects.finding_details
settings: []
enabled_by:
---

# Öncelik puanı ve risk seviyeleri {#priority-score-and-risk-levels}

0–1000 öncelik puanlama modelini, risk seviyesi eşiklerini ve hesaplama faktörlerini anlayın.

## Nasıl çalışır {#how-it-works}

Panel her bulguyu tarayıcının önem derecesinden, Projesinde tanımlı iş bağlamından ve tehdit istihbaratından puanlar.

### Ham önem derecesi yerine neden öncelik puanı? {#why-priority-score-matters}

Geleneksel bulgu triyajı yalnızca tarayıcının teknik önem derecesine (CVSS) dayanır. Ancak tek başına teknik önem operasyonel riski yansıtmaz:

- İzole bir kurum içi geliştirme ortamındaki Kritik bir zafiyet, düşük düzeyde acil tehlike oluşturur.
- Aktif olarak istismar edildiği bilinen (CISA KEV), internete açık canlı bir servisteki Yüksek bir zafiyet ise acil müdahale gerektirir.
- 0–1000 öncelik puanı; varlık kritikliği, veri sınıflandırması, ağ açıklığı, uyum kapsamı ve tehdit istihbaratını tek bir sayıda birleştirir.

### 0–1000 puanlama ölçeği {#the-scoring-scale}

Öncelik puanı 0–1000 ölçeğinde hesaplanır:

- 9 puanlama faktörünün her biri 0 ile 100 arasında bir ham puan üretir.
- Her faktörün geçerli önceliklendirme motorunda tanımlı bir yüzde ağırlığı vardır (ağırlıklar toplamı 100 olmalıdır).
- Her faktörün katkısı `(ham puan × ağırlık / 100) × 10` formülüyle hesaplanır.
- Tüm katkıların toplamı, en çok 1000 olacak şekilde nihai öncelik puanını oluşturur.

### Temel puanlama faktörleri {#scoring-factors}

Önceliklendirme motoru 9 faktörü değerlendirir:

![Öncelik puanı dökümüyle bir bulgunun Tehdit analizi kartı](../img/findings/priority-card.png#only-light)
![Öncelik puanı dökümüyle bir bulgunun Tehdit analizi kartı](../img/findings/priority-card-dark.png#only-dark)

1. **Önem derecesi** (varsayılan ağırlık %25): Teknik kusur etkisini ölçer. Tarayıcı sayısal bir CVSS v3 puanı (0.0–10.0) sağlıyorsa doğrudan ölçeklendirilir (0–100). CVSS puanı yoksa motor kategorik önem derecelerini kullanır. Bulgunun CVE'sinin resmi puanı tarayıcının önem derecesinden daha yüksek bir seviyeye denk geliyorsa bu etken yüksek olan puanı alır (bulgu sayfası bu durumda bir uyarı gösterir ve SLA politikası yüksek olan önem derecesine göre okunur); resmi puan daha düşük ya da eşitse hiçbir şey değişmez:
    - **Kritik**: 100
    - **Yüksek**: 60
    - **Orta**: 30
    - **Düşük**: 10
    - **Bilgi**: 0
2. **İstismar edilebilirlik** (varsayılan ağırlık %20): İstismar edilebilirlik ve tehdit istihbaratını değerlendirir. EPSS olasılık yüzdesine (0–100%) dayanır. Zafiyet CISA KEV kataloğunda listelenmişse ek +50 puan bonus uygulanır (en çok 100 ile sınırlı).
3. **İş kritikliği** (varsayılan ağırlık %12): Projenin iş değeridir:
    - **Çok yüksek**: 100
    - **Yüksek**: 80
    - **Orta**: 50
    - **Düşük**: 20
    - **Çok düşük**: 10
    - **Yok**: 0
4. **Veri sınıflandırması** (varsayılan ağırlık %10): Projenin işlediği verilerin hassasiyet düzeyidir:
    - **Çok gizli**: 100
    - **Gizli**: 60
    - **Kurum içi**: 25
    - **Herkese açık**: 0
5. **Uyum kapsamı** (varsayılan ağırlık %8): Bir Projenin etiketlenebileceği çerçeveler (PCI-DSS, HIPAA, GDPR, SOX, ISO 27001, FedRAMP, NIST) kapsamındaki düzenleyici gereksinimleri değerlendirir: çerçeve başına 20 puan, en çok 100.
6. **Ortam seviyesi** (varsayılan ağırlık %2): Projenin Ortam adlarını okur ve eşleşen en yüksek kademeyi alır (canlı 100, staging/UAT 60, QA/test 30, geliştirme 10); hiçbiri eşleşmezse 50.
7. **Kimlik doğrulama işliyor** (varsayılan ağırlık %5): Projenin kimlik doğrulama veya kullanıcı oturumlarını yönetip yönetmediği (doğruysa 100, yanlışsa 0).
8. **Dış kullanıcı kitlesi** (varsayılan ağırlık %3): Sistemin dış müşterilere veya iş ortaklarına hizmet verip vermediği (doğruysa 100, yanlışsa 0).
9. **İnternete açık** (varsayılan ağırlık %15): Sistemin doğrudan genel internetten erişilebilir olup olmadığı (doğruysa 100, yanlışsa 0).

### Risk seviyesi kademeleri ve eşikler {#risk-level-tiers}

Puanlanan her bulgu, öncelik puanına ve önceliklendirme motorunun eşiklerine göre bir risk seviyesi alır (varsayılanlar gösterilir):

- **Acil** (varsayılan eşik 700): 700–1000 puan aralığıdır. CISA KEV kataloğunda listelenen tüm güvenlik açıkları, sayısal puanı veya proje bağlamı ne olursa olsun koşulsuz olarak **Acil** seviyesine atanır. Kötü amaçlı paket bulgusu (`MAL-…` duyurusu) da aynı şekilde **Acil** olur.
- **Aksiyon gerekli** (varsayılan eşik 450): 450–699 puan aralığıdır.
- **Orta** (varsayılan eşik 200): 200–449 puan aralığıdır.
- **Düşük**: 0–199 puan aralığıdır.

Lisans bulguları puanlanmaz; çalışma alanı bunları **Puan yok** altında sayar.

### Motor kalıtımı ve yeniden hesaplama {#engine-inheritance}

Önceliklendirme motorları yöneticiler tarafından özelleştirilebilir:

1. Önce doğrudan Projeye atanmış motor kontrol edilir.
2. Doğrudan atama yoksa üst Ürüne (portföy) atanmış motor kullanılır.
3. İkisi de tanımlanmamışsa sistem genel varsayılan motora döner.

Proje risk bağlamı nitelikleri, varlık açıklığı seçenekleri veya motor ağırlıkları değiştiğinde etkilenen tüm bulgular otomatik olarak yeniden puanlanır.

## Sizin için anlamı {#what-it-means-for-you}

- Bulgu çalışma alanı varsayılan olarak öncelik puanına göre sıralar.
- SLA süresi yine önem derecesi politikasından gelir; daha yüksek bir risk seviyesi süreyi yalnız kısaltır, uzatmaz.
- Projedeki iş bağlamı (kritiklik, veri sınıflandırması, uyum, açıklık) puanı besler. Değiştiğinde Projenin bulguları yeniden puanlanır.

## Ayrıca bakın {#see-also}

- [Bulgu sayfası](finding-page.md)
- [Bulgu çalışma alanı](workbench.md)
- [Triyaj kuyruğu ve Kuyruğum](triage-and-my-queue.md)
