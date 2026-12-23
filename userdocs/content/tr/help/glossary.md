---
title: Sözlük
type: reference
audience:
  - everyone
verified: 0.9.13
updated: 2026-12-22
endpoints: []
settings: []
enabled_by:
---

# Sözlük {#glossary}

Bu kılavuzda kullanılan terimlerin tanımları ve uygulamanın İngilizce ile Türkçe terimleri yan yana.

## Temel kavramlar {#core-concepts}

Her maddede uygulamanın İngilizce terimi parantez içinde verilir.

- Bulgu (`finding`): bir Ortamda bir tarama tarafından bildirilen ya da elle girilen tek bir sorun.
- Zafiyet (`vulnerability`): kodda ya da bir bağımlılıkta bulunan, çoğu zaman bir CVE kimliğiyle adlandırılan zayıflık.
- Önem derecesi (`severity`): tarayıcının ya da yayımcının verdiği derece: Kritik, Yüksek, Orta, Düşük ya da Bilgi.
- Öncelik (`priority`): panelin bir bulgu için hesapladığı 0 ile 1000 arasındaki kendi puanı; önem derecesi, istismar edilebilirlik ve Projenin iş bağlamı gibi dokuz faktörden ağırlıklandırılır.
- Risk seviyesi (`risk level`): Acil, Aksiyon gerekli, Orta ya da Düşük (`Urgent`, `Needs Action`, `Medium`, `Low`); öncelik puanından ve Projenin önceliklendirme motorunun eşiklerinden gelir. CISA KEV listesinde olan bulgu Acil olur; kötü amaçlı paket bulgusu da öyle.
- Risk kabulü (`risk acceptance`): bir bulguyu bilerek açık bırakma talebi. İkinci bir kişi onaylar; kimse kendi talebini onaylayamaz.
- Yanlış pozitif (`false positive`): gerçek bir sorun olmadığına karar verilen bulgu. Açık sayılardan çıkar.
- Tarama akışı (`scan stream`): birbirine ait içe aktarmaların dizisi: aynı Ortam, tarama aracı, test başlığı ve servis.
- Ürün, Proje, Ortam (`product`, `project`, `environment`): hiyerarşi. Ürün en üstteki portföydür, Proje onun içindeki bir bileşendir, Ortam ise bir Projenin canlı gibi bir dağıtım hedefidir.
- SLA (`SLA`): bir bulguyu düzeltmek için önem derecesine göre belirlenen süre sınırı. Sınırı geçen bulgu ihlal edilmiş sayılır (`İhlal edildi`).
- EPSS (`EPSS`): FIRST.org'un, bir zafiyetin önümüzdeki 30 günde istismar edilme olasılığına ilişkin tahmini.
- KEV (`KEV`): CISA'nın Bilinen İstismar Edilen Zafiyetler kataloğu.
- Güvenlik duyurusu (`security advisory`): etkilenen paketleri ve sürümleri adlandıran yayımlanmış bildirim. Panel kendi duyuru verisini tutar ve tarayıcının bildirdikleriyle karşılaştırır.
- GHSA (`GHSA`): bir GitHub güvenlik duyurusunun `GHSA-…` kimliği. Bir tarayıcı GHSA kimliği bildirirse panel CVE'yi duyuru verisinde arar ve **GHSA-… üzerinden bulundu** gösterir.
- CPE (`CPE`): NIST'in ürün ve sürüm adlandırma düzeni. CPE denetimi yalnızca gözlemler: hiçbir bulguyu kapatmaz ya da yeniden açmaz.
- İnceleme vakası (`review case`): **İnceleme kuyruğunda** bir kişinin bakması gereken şey için tutulan kayıt, örneğin **AI karar veremedi**, **AI incelemesi başarısız** ya da **Risk kabulünün yeniden doğrulanması gerekiyor**.
- Bağlama (`issue tracker binding`): bir Projenin yeni issue'ları için kendi hedefi: kayıtlı bir bağlantı ile bir hedef. Kendi hedefi olmayan Proje bir varsayılanı devralabilir ([Issue nereye gider](../integrations/issues-and-tracker-sync.md#issue-target-layers)).
- Issue kuralı (`issue rule`): kurala uyan her bulgu için takip sisteminde issue açan kural ([Kurala göre issue açma](../integrations/issue-rules.md)).
- Tarama runner'ı (`scan runner`): kurduğunuz, panelde kuyruğa alınan taramaları alıp çalıştıran program ([Tarama runner'larını yönetin](../administration/scan-runners.md)).
- Bağlantı (`connection`): bir kaynak sunucusu ya da issue tracker gibi dış bir sisteme kayıtlı bağlantı; bir `admin` tarafından **Entegrasyonlar** › **Bağlantılar** altında kurulur. Kimlik bilgisi yalnız yazılır.
- Token kapsamı (`token scope`): bir API token'ının neler yapabileceği. Kapsam adları `read`, `import`, `gate`, `scan` ve `scan_logs`'tur.

## İngilizce ve Türkçe terim referansı {#english-and-turkish-term-reference}

Aşağıdaki tablo uygulama ve belgelerde kullanılan terimleri ve Türkçe karşılıklarını listeler:

--8<-- "_generated/glossary-table.md"

## Ayrıca bakın {#see-also}

- [Hiyerarşi ve kavramlar](../projects/concepts.md)
- [Bulgu çalışma tezgahı](../findings/workbench.md)
- [Öncelik puanı ve risk seviyeleri](../findings/priority-and-risk-level.md)
- [Tehdit istihbaratı kaynakları](../threat-intel/sources-and-feed.md)
