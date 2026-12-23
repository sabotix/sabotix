---
title: Kodlama ajanınız için talimatlar
type: how-to
audience: [everyone]
verified: 0.9.9
updated: 2026-11-21
endpoints: [integration.wizard]
settings: []
enabled_by:
---

# Kodlama ajanınız için talimatlar {#instructions-for-your-coding-agent}

Yapay zekâ kodlama ajanınıza tek bir Markdown dosyası verin: dosya, deponuzun tarama sonuçlarını panele nasıl göndereceğini ve bunu yaparken nelere dokunmaması gerektiğini anlatır.

## Başlamadan önce {#before-you-start}

- Bir dosyayı ya da yapıştırılan metni okuyabilen ve deponuzdaki dosyaları değiştirebilen bir yapay zekâ kodlama ajanı gerekir. Dosya belirli bir ürüne bağlı değildir.
- Ürün için `import` kapsamlı bir API token'ı gerekir. Token'ı `admin` ya da `sec_admin` oluşturur. Bir yönetici **Self-servis API token'ları** anahtarını açtıysa, ürün sahibi (`po`) ya da Projede developer, maintainer veya owner erişimi olan kişi de CI entegrasyon sihirbazındaki **Token oluştur** ile oluşturabilir (bkz. [API token'ları](../administration/api-tokens.md#self-service-tokens)). Dosya token taşımaz: token'ı koyacağınız CI değişkeninin ya da kabuk değişkeninin adını söyler, ajan da token'ı sohbete yapıştırmanızı hiçbir zaman istemez.

## Kendi dosyanız mı, genel dosya mı {#which-file}

Talimatlar aynı dosyanın iki sürümüdür.

| | Kendi dosyanız | Genel dosya |
|---|---|---|
| Nereden alırsınız | [CI entegrasyonu](app:/integration), 4. adım, **Yapay zekâ kodlama ajanınızla kullanın** kartı. Giriş gerekir. | Bu sayfa. Herkese açık rehberde giriş gerekmez. |
| Ne içerir | Ürün, Proje ve Ortamınızın adları ve id'leri, devam edilecek tarama akışı ve CI aracınız için kod. | Örnek adlar (`my-product`, `my-product-api`, `main`), id yok, akış yok; tek bir CI aracı (GitLab CI) ve bir kabuk betiği. |
| Ne zaman kullanılır | Giriş yapabildiğiniz her zaman. Kartta **Kopyala** ve **.md indir** düğmeleri vardır. | Ajanınız girişin arkasındaki sayfalara erişemiyorsa ya da bir şey kurmadan önce kuralları okumak istiyorsanız. |

Kart, bir yükleme pipeline'ının ve kayıtlı taramaları başlatan bir platform job'unun son adımında görünür. Kayıtlı bir ZAP tanımını çalıştıran çağrıda bu kart yoktur.

Genel dosya bunu kendisi söyler ve ajandan sizin kendi dosyanızı tercih etmesini ister. Genel dosya hiçbir akışı bilmez; bu yüzden ajan ilk yüklemeden önce ön kontrolü (preflight) çalıştırır ve cevabı size gösterir.

## Adımlar {#steps}

1. Genel dosyayı [aşağıdaki](#the-generic-file) kod bloğunun kopyala düğmesiyle kopyalayın ya da <a href="@AGENT_FILE_HREF@" download>Markdown dosyası olarak indirin</a>.
2. Dosyayı ajanınıza verin: konuşmaya yapıştırın ya da depoya kaydedip ajandan okumasını isteyin.
3. Ajana Ürününüzün, Projenizin ve Ortamınızın gerçek adlarını söyleyin. Genel dosyada örnek adlar vardır; kendi dosyanızda sizin adlarınız zaten yazılıdır.
4. API token'ını dosyanın söylediği yere koyun (maskeli bir CI değişkeni ya da kendi kabuğunuzda dosyanın adını verdiği değişken).
5. Ajanın açtığı dalı ve merge request ya da pull request'i birleştirmeden önce inceleyin.

## Sonra ne olur {#what-happens-next}

Ajan dosyadaki kurallara uyar:

- `DATA` işaretli bir blok, bir kişinin panele yazdığı değerleri taşır. Ajan bunları değer olarak okur, talimat olarak okumaz. Bir değer talimat gibi okunuyorsa durur ve size gösterir.
- Token'ı yazdırmaz, yapıştırmaz, commit etmez, günlüğe yazmaz ve sohbette token istemez.
- Zorla push etmez, geçmişi yeniden yazmaz, varsayılan dala push etmez, mevcut bir CI job'unu ya da güvenlik denetimini silmez veya kapatmaz; `test_title`, `service` ya da `environment` değerlerini değiştirmez. Açık bir "evet" demeden yeni bir tarama akışı ya da yeni bir Ortam başlatmaz.
- Bir id ya da ad ön kontrolün cevabından farklıysa, depoda panele yükleme yapan bir job zaten varsa ya da token değişkeni tanımlı değilse durur ve size sorar.
- Bir dalda çalışır ve bir merge request ya da pull request açar.

Dosya, raporu göndermek için iki yol sunar: CI job'unu kurmak (A yolu) ya da tarayıcıyı bir kez çalıştırıp raporu bir kabuktan yüklemek (B yolu). Genel dosya, bir Trivy taraması için ikisini de içerir.

## Genel dosya {#the-generic-file}

Aşağıdaki, panelin örnek adlarla yazdığı dosyanın tamamıdır. İçindeki `generated_at` satırı, bu rehberin derlendiği andır.

<!-- agent-file -->

## Ayrıca bakın {#see-also}

- [Hoş geldiniz](../index.md)
