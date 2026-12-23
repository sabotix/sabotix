---
title: AI incelemesi ayarları
type: how-to
audience: [admin, sec_admin]
verified: 0.9.13
updated: 2026-12-22
endpoints:
  - config.settings
  - config.test_ai_review
settings:
  - AI_REVIEW_ENABLED
  - OPENROUTER_ENABLED
  - OPENAI_API_KEY
  - AI_REVIEW_MODEL
  - AI_REVIEW_MODEL_TRIAGE
  - AI_REVIEW_MODEL_DECISION
  - OPENROUTER_MAX_TOKENS
  - AI_REVIEW_MAX_CONCURRENT_JOBS
  - OPENROUTER_PROVIDER_ORDER
  - OPENROUTER_PROVIDER_IGNORE
  - OPENROUTER_PROVIDER_SORT
  - OPENROUTER_PROVIDER_ALLOW_FALLBACKS
  - GOOGLE_AI_STUDIO_API_KEY
  - GOOGLE_AI_STUDIO_MODEL
  - GOOGLE_AI_STUDIO_MODEL_TRIAGE
  - GOOGLE_AI_STUDIO_MODEL_DECISION
  - CUSTOM_OPENAI_ENABLED
  - CUSTOM_OPENAI_ENDPOINT
  - CUSTOM_OPENAI_MODEL
  - CUSTOM_OPENAI_API_KEY
  - CUSTOM_OPENAI_MAX_TOKENS
  - OPENROUTER_PRIORITY
  - GOOGLE_AI_STUDIO_PRIORITY
  - CUSTOM_OPENAI_PRIORITY
  - AI_FP_AUTO_APPLY_ENABLED
  - AI_FP_CONFIDENCE_THRESHOLD
  - AI_FP_MIN_ASSESSED_SAMPLES
  - AI_FP_MIN_PRECISION
  - AI_REVIEW_REQUIRE_SCANNED_COMMIT
  - AI_REVIEW_DAILY_TOKEN_BUDGET
  - AI_REVIEW_PROJECT_DAILY_TOKEN_BUDGET
  - AI_REVIEW_CACHE_TTL_SECONDS
  - AI_REVIEW_SINGLE_FLIGHT_LEASE_SECONDS
  - AI_REVIEW_SINGLE_FLIGHT_WAIT_SECONDS
  - AI_REVIEW_MAX_CODE_CHARS
  - AI_REVIEW_MAX_DESCRIPTION_CHARS
  - AI_REVIEW_MAX_NOTE_CHARS
  - AI_REVIEW_MAX_PROMPT_CHARS
  - AI_REVIEW_LOG_PROMPTS
enabled_by: AI_REVIEW_ENABLED
---

# AI incelemesi ayarları {#ai-review-settings}

AI incelemesini açın, kullandığı sağlayıcıları bağlayın, sıralarını belirleyin ve neyi ne kadar kullanabileceğini sınırlayın.

## Başlamadan önce {#before-you-start}

- `admin` ya da güvenlik yöneticisi (`sec_admin`) **Ayarlar › AI incelemesi** sayfasını açıp ayarlarını değiştirebilir. Müdür (`manager`) sayfayı açabilir ama hiçbir şeyi değiştiremez; diğer roller sayfayı açamaz. Tek istisna **İstemleri günlüğe yaz** (`AI_REVIEW_LOG_PROMPTS`) ayarıdır; onu yalnız `admin` değiştirebilir.
- AI incelemesi siz açana kadar kapalıdır.
- Her değer kaydettiğiniz anda geçerli olur.
- AI incelemesi lisans istemez. Bulguları yalnız aşağıda kendi anahtarlarınızla bağladığınız sağlayıcılara gönderir.
- Dahil AI hizmeti sunulmaz. Bu sayfa onun kartını yalnız istihbarat beslemesinin adresi ve anahtarı ayarlandığında gösterir; onun yerine kendi sağlayıcılarınızdan birini bağlayın.
- Aşağıdaki lisans bildirimleri yalnız lisans gerektirecek biçimde kurulmuş bir kurulumda vardır. Bir kurulumun lisans gerektirip gerektirmediği panel kurulurken belirlenir; bir sayfadaki hiçbir ayar bunu açmaz. Bu olmadan hiçbiri görünmez.
    - Kurulumun lisansı AI incelemesini içermiyorsa sayfa bunu söyler ve bu ayarlar ne derse desin hiçbir bulgu AI incelemesine gönderilmez. Ayarlar saklanır.
    - Bir lisans, kurulumun kaç AI incelemesi yapabileceğini sınırlayabilir.
    - Sınır varken AI incelemesi sayfası dönemle birlikte "Dahil AI hizmeti incelemeleri: 100 incelemenin 40 tanesi kullanıldı." gibi bir bant (sayılarınız farklıdır) ve sınıra ulaşıldığında "Dahil AI hizmeti bu dönemdeki 100 incelemesinin tamamını kullandı." gösterir. Aylık sınırda sayfa sayımın yeniden başladığı günü verir; tüm lisans için bir sınırda yeni incelemelerin daha yüksek sınırlı bir lisans kurulana kadar beklediğini söyler. Sınırın durdurduğu incelemeler, sınır izin verir vermez son 3 günde oluşturulmuş bulgular için yeniden alınır.
    - `admin` ve `sec_admin` ayrıca her sayfanın üstündeki bantta lisans sayfasına bağlantıyla **Bu dönem için AI inceleme sınırına ulaşıldı** görür.

## AI incelemesini açın {#general}

1. **Ayarlar** › **AI incelemesi** sayfasını açın.

    ![Genel sekmesi ve sağlayıcı sekmeleriyle AI incelemesi ayarları sayfası](../img/administration/ai-settings.png#only-light)
    ![Genel sekmesi ve sağlayıcı sekmeleriyle AI incelemesi ayarları sayfası](../img/administration/ai-settings-dark.png#only-dark)
2. **Genel** altında **AI incelemesi** (`AI_REVIEW_ENABLED`, varsayılan kapalı) ayarını açın.
3. Aşağıda anlatıldığı gibi en az bir sağlayıcıyı bağlayın, sonra **Değişiklikleri kaydet** düğmesini seçin.

## Sağlayıcıları bağlayın {#providers}

Panel üç sağlayıcı kullanabilir. Her birinin kendi bölümü vardır; bir sağlayıcı yalnız açıksa ve yapılandırılmışsa kullanılır.

- **OpenRouter**: **OpenRouter sağlayıcısı** (`OPENROUTER_ENABLED`, varsayılan açık) ve **OpenRouter API anahtarı** (`OPENAI_API_KEY`, yalnız yazılır). **Triyaj modeli** (`AI_REVIEW_MODEL_TRIAGE`) içe aktarmadan sonra bulguları doğrular ve triyaj eder, **Karar inceleme modeli** (`AI_REVIEW_MODEL_DECISION`) bir insan kararını inceler, **Yedek model** (`AI_REVIEW_MODEL`) eski tek model adıdır. **En fazla çıktı token'ı** (`OPENROUTER_MAX_TOKENS`, varsayılan 6000, 256 ile 65536 arası) bir yanıtın uzunluğunu sınırlar. **Eşzamanlı inceleme işleri** (`AI_REVIEW_MAX_CONCURRENT_JOBS`, varsayılan 6, 1 ile 16 arası), kurulum genelinde aynı anda çalışan inceleme işi sayısıdır.
- **Google AI Studio**: **Google AI Studio API anahtarı** (`GOOGLE_AI_STUDIO_API_KEY`, yalnız yazılır), **Triyaj modeli** (`GOOGLE_AI_STUDIO_MODEL_TRIAGE`), **Karar inceleme modeli** (`GOOGLE_AI_STUDIO_MODEL_DECISION`) ve **Yedek model** (`GOOGLE_AI_STUDIO_MODEL`).
- **Özel OpenAI uyumlu**: **Özel sağlayıcı** (`CUSTOM_OPENAI_ENABLED`, varsayılan kapalı) ayarını açın, sonra **Chat-completions uç noktası** (`CUSTOM_OPENAI_ENDPOINT`), **Özel sağlayıcı modeli** (`CUSTOM_OPENAI_MODEL`), **Özel sağlayıcı API anahtarı** (`CUSTOM_OPENAI_API_KEY`, yalnız yazılır) ve **En fazla çıktı token'ı** (`CUSTOM_OPENAI_MAX_TOKENS`, varsayılan 6000) alanlarını doldurun.

Bir sağlayıcıya güvenmeden önce kendi bölümündeki **Bağlantıyı test et** düğmesiyle denemesini yapın.

Üçünden hiçbiri zorunlu değildir ve hiçbiri tercih edilmez: kullanabildiğinizi ya da birden fazlasını bağlayın. Hangisinin önce deneneceğini [Sağlayıcıların sırasını belirleyin](#provider-priority) bölümü söyler.

### OpenRouter içindeki yönlendirme {#routing}

**OpenRouter yönlendirmesi** altında **Sağlayıcı sırası** (`OPENROUTER_PROVIDER_ORDER`), **Yok sayılan sağlayıcılar** (`OPENROUTER_PROVIDER_IGNORE`), **Sağlayıcı sıralaması** (`OPENROUTER_PROVIDER_SORT`: price, throughput ya da latency) ve **Yedeklere izin ver** (`OPENROUTER_PROVIDER_ALLOW_FALLBACKS`, varsayılan açık), OpenRouter'ın kendisinin hangi üst sağlayıcıları kullanacağını yönlendirir. Her adı OpenRouter'ın yazdığı gibi tam yazın: tanımadığı bir ad sessizce yok sayılır ve hiçbir yerde hata görünmez.

## Sağlayıcıların sırasını belirleyin {#provider-priority}

**Sağlayıcı önceliği** altında **OpenRouter önceliği** (`OPENROUTER_PRIORITY`, varsayılan 10), **Google AI Studio önceliği** (`GOOGLE_AI_STUDIO_PRIORITY`, varsayılan 20) ve **Özel sağlayıcı önceliği** (`CUSTOM_OPENAI_PRIORITY`, varsayılan 30) sırayı belirler. Küçük sayı önce denenir. Bir sağlayıcı kullanılamıyorsa ya da çağrısı başarısız olursa sıradaki denenir.

Bir sağlayıcı kotasının bittiğini bildirdiğinde panel o sağlayıcıyı 30 dakika duraklatır ve diğerlerini kullanır. Duraklatma sağlayıcı başınadır; biri duraklayınca diğerleri durmaz. En az bir sağlayıcı kullanılabildiği sürece AI incelemesi çalışır.

## Yanlış pozitifleri otomatikleştirin {#false-positive-automation}

**Yanlış pozitif otomasyonu** altında **Otomatik yanlış pozitifler** (`AI_FP_AUTO_APPLY_ENABLED`, varsayılan kapalı), panelin bir bulguyu kişi olmadan yanlış pozitif işaretlemesine izin verir; yalnız güvenlik duyurusu verisinin doğruladığı bir güvenlik duyurusu paket uyuşmazlığı için ve başka kontroller de geçilirse. Kontroller [AI incelemesi](../findings/ai-review.md) sayfasında sıralıdır. Şu değerler ne zaman davranabileceğini belirler:

- **Güven eşiği** (`AI_FP_CONFIDENCE_THRESHOLD`, boşsa 0.95): otomatik bir yanlış pozitif için modelin en düşük güveni. Aynı eşik, AI'ın bir kişinin yanlış pozitif ya da risk kabulü kararını geri alabilmesi için de en düşük güvendir.
- **En az değerlendirilmiş öneri** (`AI_FP_MIN_ASSESSED_SAMPLES`, boşsa 50): otomasyona izin verilmeden önce bir `admin` ya da `sec_admin`'in **Doğru** veya **Yanlış** diye değerlendirmiş olması gereken öneri sayısı.
- **En düşük kesinlik** (`AI_FP_MIN_PRECISION`, boşsa 0.99): değerlendirilen önerilerin alt sınır olarak ulaşması gereken kesinlik.

**Taranan commit zorunlu** (`AI_REVIEW_REQUIRE_SCANNED_COMMIT`, varsayılan açık), inceleme kaynak koda dayandığında AI'ın bir insan kararını geri alabilmesi için taramanın gördüğü tam commit'i ister. Yalnız tarayıcılarınız commit karması kaydetmiyorsa kapatın.

Bu ayarların altındaki **Otomasyon durumu**, otomasyonun açık olup olmadığını ve değerlendirilmiş önerilerin her grubunun izin almasına ne kadar kaldığını gösterir. Güvenlik duyurusu içerik kontrolü ve onun otomatik yanlış pozitifleri Güvenlik duyurusu sekmesindedir.

## AI incelemesinin kullanımını sınırlayın {#limits}

Bu ayarlar diğerlerinin altında, **Bütçeler, istem boyutu ve önbellek** adlı kendi bölümündedir ve kendi **Değişiklikleri kaydet** düğmesi vardır. Kaydettiğiniz bir değerin yanında **Sıfırla** görünür; ona basınca kaydedilen değer silinir ve ortam ya da varsayılan yeniden geçerli olur. İki tekil istek ayarı **Gelişmiş** altındadır.

- **Günlük token bütçesi** (`AI_REVIEW_DAILY_TOKEN_BUDGET`, varsayılan 0), tüm incelemelerin günde (UTC) kullanabileceği token sayısıdır; 0 sınır yok demektir. **Proje başına günlük token bütçesi** (`AI_REVIEW_PROJECT_DAILY_TOKEN_BUDGET`, varsayılan 0) aynısını tek proje için yapar ve en çok günlük bütçe kadardır.
- **Yanıt önbelleği ömrü (saniye)** (`AI_REVIEW_CACHE_TTL_SECONDS`, varsayılan 3600): aynı inceleme saklanan yanıtı ne kadar yeniden kullanır; 0 yanıtları süresiz tutar.
- **Tekil istek kirası (saniye)** (`AI_REVIEW_SINGLE_FLIGHT_LEASE_SECONDS`, varsayılan 120), aynı incelemenin sürmekte olan çağrısını bir işçinin ne kadar süre sahiplendiğidir. **Tekil istek bekleme süresi (saniye)** (`AI_REVIEW_SINGLE_FLIGHT_WAIT_SECONDS`, varsayılan 60), başka bir işçinin kendi çağrısını yapmadan önce o yanıtı ne kadar bekleyeceğidir; en çok kira kadardır.
- **İstemdeki kaynak kod (karakter)** (`AI_REVIEW_MAX_CODE_CHARS`, varsayılan 40000), **İstemdeki bulgu açıklaması (karakter)** (`AI_REVIEW_MAX_DESCRIPTION_CHARS`, varsayılan 3000), **İstemdeki analist notu (karakter)** (`AI_REVIEW_MAX_NOTE_CHARS`, varsayılan 4000) ve **İstemin tamamı (karakter)** (`AI_REVIEW_MAX_PROMPT_CHARS`, varsayılan 60000, son sınır) gönderilenin boyutunu sınırlar.
- **İstemleri günlüğe yaz** (`AI_REVIEW_LOG_PROMPTS`, varsayılan kapalı) bir sağlayıcıda hata ayıklamak içindir. Yalnız bir `admin` değiştirebilir ve sayfa değişikliği onaylamanızı ister. İstemler kaynak kod ve bulgu ayrıntıları içerir; bunlar uygulama günlüğünün gittiği her yere ulaşır.

## Kendi çalıştırdığınız model {#own-model}

Kendi sunucunuzdaki bir model, sunucu chat-completions biçimini konuşuyorsa **Özel OpenAI uyumlu** ile bağlanır. Başka hiçbir ana makineye bir şey gönderilmez.

1. **Özel OpenAI uyumlu** altında **Özel sağlayıcı** (`CUSTOM_OPENAI_ENABLED`) ayarını açın.
2. Sunucunuzun tam chat-completions URL'sini (örneğin `https://api.example.com/v1/chat/completions`) **Chat-completions uç noktası** (`CUSTOM_OPENAI_ENDPOINT`) alanına yazın.
3. Modelin adını, sunucunuzun bildiği biçimde, **Özel sağlayıcı modeli** (`CUSTOM_OPENAI_MODEL`) alanına yazın.
4. **Özel sağlayıcı API anahtarı** (`CUSTOM_OPENAI_API_KEY`) alanına bir değer yazın. Sağlayıcı yalnız adres, model ve anahtarın üçü de ayarlıysa kullanılır. Sunucunuz anahtar istemese de alana herhangi bir değer yazın: panel alanı zorunlu tutar, sunucunuz değeri yok sayabilir.
5. **Bağlantıyı test et**'e, sonra **Değişiklikleri kaydet**'e tıklayın.

## AI olmadan {#without-ai-review}

AI incelemesi isteğe bağlıdır ve panelin geri kalanı ona bağlı değildir. **AI incelemesi** (`AI_REVIEW_ENABLED`) kapalıyken ya da kullanılabilir bir sağlayıcı yokken, bir modele soracak bölümler hata vermeden atlanır, hiçbir şey başarısız işaretlenmez ve hiçbir sağlayıcıya bir şey gönderilmez. Anahtar açıkken hiçbir sağlayıcı kurulmamışsa da aynısı olur: hiçbir bulgu gönderilmez. İçe aktarmalar, triyaj, insan kararları, risk kabulü onayları, raporlar ve e-postalar eskisi gibi çalışır.

**Ayarlar › AI incelemesi** sayfasının üstündeki durum bandı iki durumu da gösterir: kapalıyken "AI incelemesi kapalı. Hiçbir şey bir modele gönderilmez; panelin diğer bütün bölümleri bunsuz çalışır. Kullanmak için aşağıdan bir sağlayıcı bağlayın, sonra açın.", açık olup bağlı sağlayıcı yokken ise "AI incelemesi açık, ancak bağlı sağlayıcı yok; bu yüzden hiçbir şey gönderilmez. Bir sağlayıcı sekmesinde anahtarı girin, sonra Bağlantıyı test et'i seçin." yazar. **Genel** altındaki **Ne gönderilir** kartı bağladığınız sağlayıcıya gönderilen bulgu alanlarını (başlık, önem derecesi, açıklama, CWE ve tarayıcı adı; kaynak kod bulgularında dosya yolu, satır, kod parçası, commit ve dal; bağımlılık bulgularında paket adı, sürüm, CVE ve güvenlik duyurusu kanıtları; karar incelemesinde kişinin adı ve notu) listeler, açıklamada, kod parçasında ve notta bulunan anahtarlar ile parolaların hiçbirinin kalmadığının güvencesi olmaksızın önce kalıpla maskelendiğini belirtir ve [AI incelemesi](../findings/ai-review.md) sayfasına bağlantı verir. Nelerin atlandığını ve diğer sayfaların ne yazdığını [İlk kurulum](../start/first-setup.md#without-ai-review) sayfası listeler.

## Ayrıca bakın {#see-also}

- [AI incelemesi](../findings/ai-review.md)
- [Ayarlar referansı](settings.md)
