---
title: Açık kaynak lisans politikası
type: how-to
audience: [everyone]
verified: 0.9.13
updated: 2026-12-22
endpoints: []
settings: []
enabled_by:
---

# Açık kaynak lisans politikası {#open-source-licence-policy}

Kurulum, açık kaynak lisanslarının bir listesini ve her biri için bir karar tutar: **İzinli**, **İncelenecek** veya **Yasaklı**. Listeyi yöneticiler ve güvenlik yöneticileri doldurur. Panel, taramaların bulduğu her lisansın yanında kararı gösterir: bir projenin **Lisanslar** sayfasında, yasaklı ya da incelenecek lisanslı paketler listesinde ve her lisans bulgusunda.

Karar yalnızca bir etikettir. Hiçbir bulgunun durumu, ciddiyeti ya da SLA'sı bu nedenle değişmez.

## Başlamadan önce {#before-you-start}

- Politikanın bir satırını yalnızca bir yönetici ya da bir güvenlik yöneticisi ekleyebilir, değiştirebilir ya da silebilir. Diğer kişiler politika sayfasını görmez, ama aşağıda anlatılan sayfalarda kararları görür.
- Lisans bulguları, lisans denetimi açık olan Trivy taramalarından gelir. CI'da Trivy'nin `--scanners` seçeneğine `license` ekleyin; panelden başlatılan bir tarama lisans denetimi yapmaz. Bu denetimi içermeyen bir tarama lisans bulgusu açmaz, dolayısıyla bu sayfalarda hiçbir lisans görünmez.
- Politikanın bir satırı olana kadar hiçbir sayfa karar göstermez. Sayfalar politika tanımlı olmadığını söyler.

## Politikayı tanımlama {#define-the-policy}

1. Kenar çubuğunda **Yönetişim › Açık kaynak lisansları** seçeneğini seçin.
2. **Lisans ekle** başlığının altında **Lisans kimliği** alanına bir lisans girin, örneğin `GPL-3.0-only`. Bir **Karar** seçin ve isterseniz **Gerekçe (isteğe bağlı)** alanını doldurun. **Lisansı ekle** seçeneğini seçin.
3. Aşağıdaki tablo satırları **Lisans kimliği**, **Karar**, **Gerekçe**, **Son değişiklik** ve **Aksiyonlar** sütunlarıyla listeler.
4. Bir satırı değiştirmek için başka bir **Karar** seçin ya da **Gerekçe** alanını düzenleyip **Kaydet** seçeneğini seçin. Bir satırı kaldırmak için **Sil** seçeneğini seçin.

Her değişiklik denetim kaydına yazılır.

### Bir lisansın eşleşmesi {#matching}

- Bir lisans tam adıyla, harf büyüklüğüne bakılmaksızın eşleşir. `GPL-3.0` ile `GPL-3.0-only` iki ayrı satırdır. Tarayıcının gösterdiği adı yazın.
- Bir lisansın harf büyüklüğü ne olursa olsun yalnızca bir satırı olabilir.
- Satırı olmayan bir lisans **Politika: listede yok** olarak gösterilir. Hiçbir zaman izinli gibi gösterilmez.

Kararlar sayfalarda şöyle görünür.

| Karar | Gösterilen |
|---|---|
| İzinli | Politika: İzinli |
| İncelenecek | Politika: İncelenecek |
| Yasaklı | Politika: Yasaklı |
| Satır yok | Politika: listede yok |

## Kararların nerede göründüğü {#where-verdicts-show}

### Projenin Lisanslar sayfası {#project-licences}

1. Bir projeyi açın ve üst bölümde **Bileşenler** seçeneğinin yanındaki **Lisanslar** seçeneğini seçin.
2. Sayfa, projenin açık lisans bulgularını listeler; her paket, sürüm ve lisans için bir satır vardır. Sütunlar **Paket**, **Sürüm**, **Lisans**, **Tarayıcı kategorisi**, **Politika** ve **Son görülme** sütunlarıdır.
3. Satırlar önce Yasaklı, sonra İncelenecek, sonra listede olmayan, en sonda İzinli olacak şekilde sıralanır. Tek bir ortamı görmek için listeden onu seçin ve **Uygula** seçeneğini seçin. Tüm ortamları yeniden görmek için **Temizle** seçeneğini seçin.
4. Sayfada gösterilecek bir liste yoksa neden olduğunu söyler:
    - "Lisans politikası tanımlı değil, bu yüzden karar gösterilmiyor." Yöneticiler ve güvenlik yöneticileri burada **Lisans politikasını tanımla** bağlantısını görür.
    - "Bu kapsamda açık lisans bulgusu yok." Lisanslar yalnızca lisans denetimi açık olan Trivy taramalarından gelir. Sayfa, hiç lisans denetiminden geçmemiş bir projeyi, paketleri hiç lisans bulgusu üretmemiş bir projeden ayırt edemez.
    - "Bu projede bir sayfa sınırından fazla lisans bulgusu var, bu yüzden liste gösterilmiyor." Listeyi daraltmak için bir ortam seçin.

### Yasaklı veya incelenecek lisanslı paketler {#denied-and-review-packages}

Bu liste tüm kurulumu kapsar. Bir projenin **Lisanslar** sayfasındaki **Yasaklı ve incelenecek, tüm projeler** ya da politika sayfasındaki **Yasaklı veya incelenecek lisanslı paketler** düğmesiyle açın.

1. Sütunlar **Proje**, **Ortam**, **Paket**, **Sürüm**, **Lisans**, **Politika** ve **Son görülme** sütunlarıdır.
2. **Karar** listesinden bir karar seçin: varsayılan **Yasaklı ve incelenecek** ikisini birlikte gösterir; ya da yalnızca **Yasaklı** ya da **İncelenecek** seçin. **Uygula** seçeneğini seçin. Varsayılanı yeniden görmek için **Temizle** seçeneğini seçin.
3. Yalnızca üzerinde yetki (grant) sahibi olduğunuz projeleri görürsünüz. Yöneticiler, güvenlik yöneticileri ve müdürler her projeyi görür.
4. **CSV dışa aktar**, seçilen karar ve aynı kapsamdaki bütün satırları indirir; yalnızca gördüğünüz sayfayı değil. Her dışa aktarma denetim kaydına yazılır. Liste sayfa sınırından uzunsa sayfa listeyi göstermez. Tek bir karar seçip yeniden deneyin.

### Bir lisans bulgusunda {#on-a-finding}

Bir lisans bulgusunda, bulgu sayfasının sağ sütununda lisans kategori rozetinin yanında bir **Politika** rozeti durur. Rozet, kurulumunuzun o lisans için verdiği kararı gösterir: Politika: Yasaklı, Politika: İncelenecek ya da Politika: İzinli. Lisansın politikada satırı yoksa Politika: listede yok yazar. Rozetin üzerine gelerek satır için yazılmış gerekçeyi okuyabilirsiniz. Rozet bulgu listelerinde de bulgunun yanında görünür. Hiçbir politika tanımlı değilse rozet görünmez.

## Politikanın değiştirmedikleri {#what-it-does-not-change}

- Hiçbir bulgunun durumu, ciddiyeti, risk seviyesi, önceliği ya da SLA'sı değişmez; hiçbir bulgu açılmaz ya da kapanmaz.
- Bir satırı değiştirmek, sayfaların bir sonraki açılışta gösterdiği kararı değiştirir. Hiçbir bulgu yeniden yazılmaz.
- Bir paketteki lisans değişirse bu yeni bir lisans bulgusu olarak görünür. Politika bu yeni bulguyu değerlendirir.

## Ayrıca bakın {#see-also}

- [Bileşenler](../projects/components.md)
- [Ürün ve proje sayfaları](../projects/product-and-project-pages.md)
- [Bulgu sayfası](../findings/finding-page.md)
