---
title: GitHub bağlantısı
type: how-to
audience: [admin]
verified: 0.9.9
updated: 2026-11-21
endpoints: [integration_connections.new_connection, integration_connections.list_connections, integration_connections.edit_connection]
settings: [INTEGRATION_WEBHOOKS_ENABLED]
enabled_by:
---

# GitHub bağlantısı {#github-connection}

GitHub bağlantısı panelin github.com, GHE.com (veri yerleşimli Enterprise Cloud) ya da bir GitHub Enterprise Server'ı okumasını sağlar: depo keşfi, ref'ler, ağaçlar ve dosyalar, bağımlılık pull request'leri ve **Issue'lar** açıksa GitHub issue'ları.

## Başlamadan önce {#before-you-start}

- `admin` rolü gerekir. **Entegrasyonlar › Bağlantılar** menü girişini yalnız `admin` görür.
- Adres https olmalıdır. Özel ağlara izin verilir; loopback, link-local ve bulut metadata adresleri DNS çözümlemesinden sonra da reddedilir.
- Depoların sahibi olan hesapta ya da organizasyonda bir GitHub App oluşturabilmeniz veya ayrıntılı (fine-grained) bir kişisel erişim token'ı oluşturabilmeniz gerekir.

## Kimlik doğrulama yöntemleri {#authentication-methods}

- **GitHub App** (önerilen): depolara ve aşağıdaki izinlere göre daraltılmış, kısa ömürlü kurulum token'ları. App'in özel anahtarı panelde kalır.
- **Ayrıntılı kişisel erişim token'ı (fine-grained)**: bir kişiye bağlıdır ve süresi dolar. Kaynak sahibi olarak depoların sahibi hesabı ya da organizasyonu seçin ve yalnız taranacak depoları verin.

Aynı alana klasik bir token (`ghp_…`) da yapıştırılabilir. Uyarıyla kabul edilir, çünkü `repo` kapsamı bu bağlantının ihtiyaç duymadığı yazma erişimini de içerir.

## Gerekli izinler {#permissions}

| Özellik | GitHub App ve fine-grained token | Klasik token | Olmazsa |
|---|---|---|---|
| Depo keşfi | Metadata: read | `repo` (`public_repo` yalnız herkese açık depoları kapsar) | Depo listesi boş gelir ya da istek reddedilir. |
| Ref, ağaç ve dosyalar | Contents: read | `repo` | Branch ya da tag SHA'sı ve manifest tespiti yoktur; AI incelemesi dosyaları okuyamaz. |
| Bağımlılık güncellemeleri | Pull requests: read | `repo` | Bağımlılık güncellemeleri sayfası boş kalır. |
| Issue'lar (Issue'lar açıkken) | Issues: read and write, Metadata: read | `repo` | Issue açma, yorumlama, kapatma ve yeniden açma reddedilir. |
| Issue geri okuma (Issue'lar açıkken) | Issues: read and write, Metadata: read | `repo` | Issue'ları geri yoklama kısmi sonuç bildirir. |

Fine-grained token'da yalnız "Only select repositories" altında seçilen depolar listelenir. Issue'lar açıkken etiket ve atanan kişi için depoya push erişimi gerekir. GitHub kullanıcı araması için bir izin listelemez; arama bir şey döndürmezse atanan kişi boş kalır ve issue yine de açılır.

Bağlantı formunda aynı listeyi gösteren bir **Bu token'ın ihtiyaçları** kartı ve token'ı oluşturacak kişiye iletebileceğiniz bir **Kopyala** kutusu vardır.

## GitHub App'i oluşturma {#creating-app}

1. GitHub'da Settings › Developer settings › GitHub Apps › New GitHub App'i açın. Bir ad verin, ana sayfa adresi olarak herhangi bir adres yazın ve Webhook › Active seçeneğini kapatın.
2. Yukarıda listelenen depo izinlerini verin, başka bir şey vermeyin.
3. App'i oluşturun, ardından Generate a private key'e basın. `.pem` dosyası bir kez iner; saklayın ve formdaki özel anahtar alanına yapıştırın.
4. Install App ile hesaba ya da organizasyona, yalnız seçili depolarla kurun. Kurulum sayfasının adresi Installation ID ile biter.
5. GitHub Enterprise Server'da App kendi sunucunuza kaydedilir; github.com'daki bir App oraya kurulamaz.

## GitHub bağlantısını ekleme {#add-connection}

1. **Entegrasyonlar › Bağlantılar** sayfasını açın.
2. **Bağlantı ekle**'yi seçin, ardından **Sağlayıcı** olarak GitHub'ı seçin.

    ![GitHub seçili yeni bağlantı formu](../img/integrations/github-form.png#only-light)
    ![GitHub seçili yeni bağlantı formu](../img/integrations/github-form-dark.png#only-dark)
3. Formu doldurun:
    - **Sürüm**: github.com, GHE.com (Enterprise Cloud, veri yerleşimi) ya da GitHub Enterprise Server.
    - **Ad**: bu sayfada, Dış bağlantılar sayfasında ve denetim kaydında gösterilir.
    - **Adres**: yalnız https. github.com sabittir. GHE.com adresi `https://<altalan>.ghe.com` biçimindedir. Bir depo adresi bu bağlantıyı ana makinesiyle bulur.
    - **API adresi**: github.com ve GHE.com'da adresten türetilir. Enterprise Server'da isteğe bağlıdır: boşsa `<adres>/api/v3` kullanılır.
    - **Kimlik doğrulama**: **GitHub App** ya da **Ayrıntılı kişisel erişim token'ı (fine-grained)**.
    - GitHub App için: **App ID ya da Client ID** (Client ID, `Iv23li…`, önerilir; sayısal App ID de çalışır), **Installation ID** (kurulum sayfası adresinin sonundaki sayı) ve **Özel anahtar (PEM)**. Anahtar şifrelenmemiş bir RSA anahtarı olmalıdır.
    - Token için: **Kişisel erişim token'ı**.
    - **Kurum CA'sı (PEM)**: isteğe bağlı, yalnız bu ana makine için. TLS doğrulaması kapatılamaz.
    - **Yetenekler**: **SCM** ve GitHub issue'ları bu bağlantı üzerinden açılacaksa **Issue'lar**. Yeni bir GitHub bağlantısı Issue'lar işaretsiz başlar.
    - **Etkin**: devre dışı bir bağlantı kimlik bilgisini saklar ve üzerinden hiçbir çağrı yapılmaz.
4. **Kaydet**'i seçin.

Kimlik bilgileri yalnız yazılır. Anahtar ve token bir daha gösterilmez, denetim kaydına `***` yazılır. Kayıtlı bir App anahtarı için form, GitHub'ın App'in anahtarlarının yanında listelediği gibi boyutunu ve parmak izini gösterir. Bir bağlantıyı düzenlerken kayıtlı kimlik bilgisini korumak için alanı boş bırakın ya da **Kayıtlı özel anahtarı sil** ya da **Kayıtlı kimlik bilgisini sil**'i işaretleyin. Adresi değiştirirseniz kimlik bilgisini yeniden yazmanız gerekir.

GitHub eski ayarlarla kurulmuşsa liste **Bağlantıya dönüştür** düğmeli bir eski satır gösterir. Kimlik bilgisi kopyalanmaz: bağlantıda yeniden girersiniz. Eski belirteç, bir yönetici onu temizleyene kadar tablonun altındaki **Eski ayarlar** kartında listelenir.

## Bağlantıyı test etme {#test-connection}

Kaydetmeden önce de test edebilirsiniz: **Bağlantıyı test et** düğmesi, gerekli alanlar doldurulduğunda açılır; o zamana kadar formda neyin eksik olduğu listelenir. Düzenlemede **Kaydetmeden test et** değişikliklerinizi kaydetmeden denetler. **Entegrasyonlar › Bağlantılar** sayfasından bağlantıyı açıp **Bağlantıyı test et**'i seçin. Listede de bir **Test et** düğmesi vardır.

**Test sonucu** kartı adımları listeler. Başarısız olan ilk adım testi bitirir.

- GitHub App ile adımlar **App anahtarı kabul edildi** (`GET /app`), **Kurulum token'ı üretildi** (`POST /app/installations/<id>/access_tokens`) ve **Depolar görünüyor** (`GET /installation/repositories`).
- Token: **Token kabul edildi** (`GET /user`) ve **Depolar görünüyor** (`GET /user/repos`).

Adımlardan sonra kart **Yanıt**'ı ve GitHub'ın kimlik bilgisi hakkında söylediklerini gösterir: **Token**, **Oturum açan hesap**, **Token kapsamları** ya da **App izinleri**, **Bitiş**, her özellik için bir satır (kullanılabilir, eksik, doğrulanmadı ya da kapalı) ve uyarılar. GitHub bir fine-grained token'ın izinlerini bildirmez; bu yüzden o token için özellikler doğrulanmadı olarak görünür ve eksik bir izin, onu gerektiren adımda 403 ya da 404 olarak ortaya çıkar. Uyarı testi hiçbir zaman başarısız yapmaz.

Hata rozeti GitLab'daki gibi adlandırılır: **Kimlik bilgisi reddedildi**, **Erişim reddedildi**, **Bulunamadı: API adresini kontrol edin**, **İstek sınırına takıldı**, **Yanıt yok**, **Reddedilen** ya da **Adres reddedildi**. **Kurulum bulunamadı**, GitHub'ın bu Installation ID için böyle bir kurulumu olmadığı anlamına gelir.

## İstekler ve istek sınırları {#rate-limits}

Panel bir bağlantının isteklerini birbiri ardına, en az 0,1 saniye arayla yapar. GitHub bir sınıra takıldığını söylediğinde o bağlantıya giden istekler GitHub'ın verdiği zamana kadar, süre vermezse 60 saniye durur. Bu değerler kodda sabittir, ayar değildir.

## Issue'lar, yoklama ve webhook'lar {#polling-and-webhooks}

**Issue'lar** açıkken panel bağlı GitHub issue'larının durumunu 10 dakikada bir okur. Bağlantının **Yoklama** kartı son yoklamayı gösterir ve **Şimdi yokla** düğmesini içerir. Bir takip sistemi bulguyu hiçbir zaman değiştirmez: GitHub'dan okunan durum gösterilir, kararı bir kişi verir.

Gelen webhook'lar kapalıdır. İki anahtar gerekir: `INTEGRATION_WEBHOOKS_ENABLED` (**Sağlayıcı webhook'larını kabul et**, **Entegrasyonlar › Dış bağlantılar** altında, yalnız `admin`) ve bağlantıdaki **Webhook'lar** anahtarı. İkisi de açılana kadar GitHub'ı yalnızca yoklama okur.

## Ayrıca bakın {#see-also}

- [Entegrasyonlar genel bakış](overview.md)
- [Issue takibi ve eşitleme](issues-and-tracker-sync.md)
