---
title: AI incelemesi
type: concept
audience: [everyone]
verified: 0.9.12
updated: 2026-11-21
endpoints: [projects.finding_details]
settings: [AI_REVIEW_ENABLED, AI_FP_AUTO_APPLY_ENABLED, AI_FP_CONFIDENCE_THRESHOLD, AI_FP_MIN_ASSESSED_SAMPLES, AI_FP_MIN_PRECISION]
enabled_by: AI_REVIEW_ENABLED
---

# AI incelemesi {#ai-review}

AI incelemesi, bir dil modelinden bulguya bakıp gerçek bir sorun mu yoksa yanlış pozitif mi olduğunu söylemesini ister. Kişiye kontrol edeceği bir karar ve bir güven değeri verir; kişinin kararının yerini almaz.

## AI incelemesi nasıl çalışır {#how-ai-review-works}

AI incelemesi varsayılan olarak kapalıdır. Bir yönetici açar (`AI_REVIEW_ENABLED`, bkz. [AI incelemesi ayarları](../administration/ai-review-settings.md)).

Bir inceleme üç yolla başlar:

- Tarama içe aktarma: içe aktarmadan sonra yeni Kritik, Yüksek ve Orta bulgular arka planda incelenir.
- Kişinin kararı: biri bir bulguyu yanlış pozitif ya da risk kabul edilmiş olarak işaretlediğinde AI bu kararı kontrol eder (aşağıda "İnsan kararlarını inceleme").
- Yeniden deneme: bir kişi başarısız olan ya da karar veremeyen bir incelemeyi yeniden dener.

Her dakika bir tamamlama işi çalışır. Son 3 günde oluşturulmuş, henüz incelemesi olmayan ya da incelemesi başarısız olan Kritik, Yüksek ve Orta bulguları inceler. Daha eski bulgulara dokunmaz; uzun bir kesinti iş için birikmiş bir yığın bırakmaz.

Bazı bulgular hiç gönderilmez:

- `license` sınıflandırmasındaki bulgu: lisans bulgusu bir zafiyet değil bir politika sorusudur ve kart **Lisans bulguları AI ile incelenmez.** der.
- İşletim sistemi paketine ait bulgu.
- Ne kaynak konumu ne de paket üst verisi olan bulgu, örneğin ZAP uyarısı gibi bir DAST sonucu. Modele hiçbir şey gönderilmez ve kart **Uygulanamaz** der: AI incelemesi bu bulguya uygulanamaz, bulguyu bir kişi değerlendirir.
- AI incelemesinin kapalı olduğu bir Ürün, Proje ya da Ortamdaki bulgu. Her biri **Genel ayarı kullan**, **Etkin** veya **Kapalı** olarak ayarlanabilir; en özel ayar geçerlidir. **Etkin**, genel anahtarı aşmaz: `AI_REVIEW_ENABLED` kapalıyken hiçbir şey incelenmez.

Kaynak kod bulgusu, taranan commit'teki dosyayla incelenir. Yolu depodaki bir dosya değilse (örneğin bir konteyner imajı katmanında ya da `/root/.cache/uv/...` gibi bir paket önbelleğinde bulunan sır), uygulama dosyayı kaynak sunucudan istemez. İnceleme, tarayıcının eşleştirdiği parça ve açıklamayla çalışır, istem dosyanın depoda olmadığını söyler ve **Kaynak olmadan incelendi** durumu açılmaz; çünkü bir kişinin alabileceği eksik bir şey yoktur. Böyle bir inceleme, bir kişinin kararını geri çeviremez.

## İnceleme sonuçlarını okuma {#reading-review-results}

Sonuç, bulgu sayfasındaki **AI değerlendirmesi** kartındadır.

- Durum: bir rozet **Sürüyor**, **İnceleme gerekiyor**, **Başarısız** ya da **Henüz incelenmedi** der. Biten bir inceleme AI'ın kararını gösterir. İnceleme sürerken kart **AI incelemesi sürüyor...** der. AI elindeki kanıtla karar veremediğinde kart gerekçesiyle birlikte **AI incelemesi bir kişiye ihtiyaç duyuyor** der.
- Güven: küçük bir gösterge modelin güvenini yüzde olarak gösterir: %85'ten itibaren yeşil, %60'tan itibaren sarı, altında kırmızı.
- Gerekçe: aI'ın açıklaması kartta görünür. Öneri bir güvenlik duyurusu paket uyuşmazlığına dayanıyorsa kart, bulgunun paketini ve sürümünü duyurunun etkilediği paketlerin yanında da listeler. Güvenlik duyurusu verisi paket uyuşmazlığını doğruladığında kart **Güvenlik duyurusu verisiyle makine doğrulandı.** der.

![AI değerlendirmesi kartı: AI'ın kararı, güven göstergesi, "Güvenlik duyurusu verisiyle makine doğrulandı" ve Karar kartına yönlendirme](../img/findings/ai-review-card.png#only-light)
![AI değerlendirmesi kartı: AI'ın kararı, güven göstergesi, "Güvenlik duyurusu verisiyle makine doğrulandı" ve Karar kartına yönlendirme](../img/findings/ai-review-card-dark.png#only-dark)

## Yanlış pozitif önerisini uygulama {#applying-false-positive-recommendations}

AI bulgunun büyük olasılıkla yanlış pozitif olduğu sonucuna vardığında bulgu sayfasındaki [Karar kartı](finding-page.md#decision-card) üzerindeki satırı güven değeri ve bir gerekçeyle **Yanlış pozitif** gösterir; açıklama satırın **Ayrıntılar** bölümündedir.

Karar vermek için bulgunun Projesinde en az geliştirici erişimine ya da `admin` veya `sec_admin` rolüne sahip olmanız gerekir. Diğerleri **Karar vermek için geliştirici erişimi gerekir.** metnini görür.

1. Gerekçeyi ve açıklamayı okuyun; isterseniz önceden doldurulan **Gerekçe**'yi düzenleyin.
2. **Yanlış pozitif olarak işaretle**'yi seçin.
3. Kartta **Onayla**'yı seçin.

Bulgu, gerekçe olarak sizin yazdığınızla yanlış pozitif işaretlenir ve açık sayılardan çıkar. Kararı bir `admin` ya da `sec_admin` verirse bu, incelemenin insan değerlendirmesi de sayılır: **Yanlış pozitif olarak işaretle** için **Doğru**, **Geçerli — açık tut** için **Yanlış**.

## Otomatik yanlış pozitifler {#automated-false-positive-gate}

Otomatik yanlış pozitifler (`AI_FP_AUTO_APPLY_ENABLED`) varsayılan olarak kapalıdır. Bir yönetici açtığında AI inceleme botu bir bulguyu kişi olmadan yanlış pozitif işaretleyebilir, ama yalnız şunların hepsi doğruysa:

- İnceleme, nedeni güvenlik duyurusu paket uyuşmazlığı olan bir triyaj incelemesidir ve güvenlik duyurusu verisi uyuşmazlığı doğrulamıştır. Bulgunun duyuru kararı, bulgu kapatılırken hâlâ uyuşmazlık olmalıdır.
- Modelin güveni en az `AI_FP_CONFIDENCE_THRESHOLD` kadardır (varsayılan 0.95).
- İncelemenin grubunda (prompt sürümü, gerekçe, model ve kanıt kalitesi) bir `admin` ya da `sec_admin`'in değerlendirdiği en az `AI_FP_MIN_ASSESSED_SAMPLES` öneri vardır (varsayılan 50) ve bunların kesinliği, alt sınır olarak, `AI_FP_MIN_PRECISION` değerine ulaşır (varsayılan 0.99).
- Bulgu CISA KEV listesinde, acil ya da Kritik değildir; risk seviyesi vardır ve risk puanı günceldir.
- Güvenlik duyurusu içerik kontrolü, bulgunun yapıtında duyurudaki paketin kodunu bulmamıştır ve hiçbir paket düzeyi eşleşme CVE'yi bu paket için doğrulamıyordur.
- Bulgu hâlâ açıktır: bu arada onu kapatan kişinin kararı geçersiz kılınmaz.

Ayarlar sayfasındaki **Otomasyon durumu** paneli her grubu ve izin almasına ne kadar kaldığını gösterir.

## İnsan kararlarını inceleme {#reviewing-human-decisions}

AI ayrıca bir kişinin yanlış pozitif ya da risk kabulü kararını da kontrol eder. Kararı işaretlerse karar geri alınır. Her sonuçta (onaylandı, geri alındı ya da kişiye bırakıldı) AI inceleme botu bulguya bir not ekler; kararı veren kişiye ve Projede en az geliştirici erişimi olan herkese e-posta gider. Geri almayı üç şey sınırlar:

- `admin` ya da `sec_admin` rolünün kararı AI işaretlese bile korunur; not, kararın geçersiz kılındığını söyler. Risk kabulünde talep edenin değil, onaylayanın rolü sayılır.
- Geri alma, katı ve kanıtı güçlü bir yanıt ister: güven en az `AI_FP_CONFIDENCE_THRESHOLD`, yetkili ya da desteklenmiş kanıt ve kaynak kod bulgularında taramanın gördüğü commit'teki kaynak. Bu yoksa karar kalır ve inceleme **İnceleme gerekiyor** ile biter.
- AI bir kararı doğrulayamadığında karar olduğu gibi kalır ve [İnceleme kuyruğu](review-queue.md)nda bir vaka açılır.

## İnsan değerlendirmesi {#human-assessment-and-feedback}

Tamamlanmış bir incelemede `admin` ya da `sec_admin`, **Doğru** ve **Yanlış** düğmeleriyle **İnsan değerlendirmesi**ni görür. Seçim kişinin adıyla kaydedilir ve denetim kaydına yazılır. Otomatik yanlış pozitiflerin saydığı örnekler bu değerlendirmelerdir.

## Yeniden denemeler ve sınırlar {#retries-and-rate-limits}

İnceleme başarısız olduğunda kart **AI incelemesi başarısız** der (daha önceki tamamlanmış bir inceleme hâlâ gösteriliyorsa **Son AI incelemesi denemesi başarısız**). Başarısız bir incelemede ve **İnceleme gerekiyor** ile biten incelemede Projenin bakımcısı ya da sahibi, `admin` ve `sec_admin` **Yeniden dene** düğmesini görür.

Bir sağlayıcı kotasının bittiğini bildirdiğinde panel o sağlayıcıyı 30 dakika kullanmaz ve diğerlerini kullanır; kullanılabilir bir sağlayıcı olduğu sürece incelemeler sürer. Bir yönetici günlük token bütçesi koyduysa, bütçe bitince yeni çağrılar durur.

Bu sınır yalnız lisans gerektirecek biçimde kurulmuş bir kurulumda vardır. Lisansı dahil AI hizmetini sınırlayan bir kurulum, sınır dolunca bu hizmetle yeni inceleme yapmaz. Kart o zaman **Dahil AI hizmeti bu dönem için inceleme sınırına ulaştı** gösterir ve **Yeniden dene** sunmaz. Sınır yalnız dahil AI hizmetini durdurur: kendi sağlayıcılarınızdan biri çalıştığı sürece incelemeler sürer, kart bildirim göstermez ve **Yeniden dene** kalır. Bkz. [AI inceleme ayarları](../administration/ai-review-settings.md#before-you-start).

## Ayrıca bakın {#see-also}

- [Bulgu çalışma alanı](workbench.md)
- [Triyaj kuyruğu ve Kuyruğum](triage-and-my-queue.md)
- [Otomatik risk kuralları](../governance/automatic-risk-rules.md)
