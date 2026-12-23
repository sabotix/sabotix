---
title: Azure DevOps bağlantısı
type: how-to
audience: [admin]
verified: 0.9.13
updated: 2026-12-22
endpoints: [integration_connections.new_connection, integration_connections.list_connections, integration_connections.edit_connection]
settings: [INTEGRATION_WEBHOOKS_ENABLED]
enabled_by:
---

# Azure DevOps bağlantısı {#azure-devops-connection}

Azure DevOps bağlantısı panelin Azure DevOps Services'i (dev.azure.com) ya da bir Azure DevOps Server koleksiyonunu okumasını sağlar: depo keşfi, ref'ler, ağaçlar ve dosyalar, bağımlılık pull request'leri ve **Issue'lar** açıksa Azure Boards work item'ları.

## Başlamadan önce {#before-you-start}

- `admin` rolü gerekir. **Entegrasyonlar** menü girişini yalnız `admin` görür.
- Adres https olmalıdır. Özel ağlara izin verilir; loopback, link-local ve bulut metadata adresleri DNS çözümlemesinden sonra da reddedilir.
- Yeni bir Azure DevOps bağlantısı Issue'lar işaretsiz başlar.
- Kimlik bilgisini oluşturabilmeniz gerekir: Microsoft Entra'da bir uygulama kaydı (yalnız Services) ya da bir kişisel erişim token'ı.

## Sürümler ve adresler {#editions-and-addresses}

- Azure DevOps Services: adres organizasyonu adlandırır, `https://dev.azure.com/<organizasyon>`. Eski `https://<organizasyon>.visualstudio.com` adresi güncel biçimiyle kaydedilir. Bir kurulum tek bir Azure DevOps organizasyonuna bağlanır: ikinci bir `dev.azure.com` bağlantısı reddedilir.
- Azure DevOps Server: adres koleksiyonu sunucunun gösterdiği biçimde adlandırır, `https://<sunucu>[:port]/<sanal dizin>/<koleksiyon>`, örneğin `https://tfs.example.com/tfs/DefaultCollection`. Koleksiyon sunucusu başına tek bağlantı.

Azure DevOps'un ayrı bir API sunucusu yoktur: istekler `<adres>/_apis/…` adresine gider ve her istek `api-version` bildirir: Services'te 7.1, Server'da seçtiğiniz sürüm.

## Kimlik doğrulama yöntemleri {#authentication-methods}

- **Microsoft Entra hizmet sorumlusu: istemci gizli anahtarı** (Services için önerilen): kısa ömürlü token'lar ve bir kişi olmayan bir kimlik. Yalnız Services.
- **Microsoft Entra hizmet sorumlusu: sertifika**: aynısı, gizli anahtar yerine anahtar ve sertifikayla. Yalnız Services.
- **Kişisel erişim token'ı**: Azure DevOps Server'daki tek seçenek. Bir kişiye bağlıdır ve süresi dolar. Services'te organizasyon kapsamlı oluşturun.

## Gerekli izinler {#scopes-and-permissions}

Kişisel erişim token'ı kapsam taşır:

| Özellik | Kapsam | Olmazsa |
|---|---|---|
| Depo keşfi | `vso.project`, `vso.code` | Projeler ve depolar listelenmez. |
| Ref, ağaç ve dosyalar | `vso.code` | Branch ya da tag SHA'sı ve manifest tespiti yoktur; AI incelemesi dosyaları okuyamaz. |
| Manuel tarama (klonlama) | `vso.code` | Manuel tarama klonlamada başarısız olur. |
| Bağımlılık güncellemeleri | `vso.code` | Bağımlılık güncellemeleri sayfası boş kalır. |
| Issue'lar (Issue'lar açıkken) | `vso.work_write` | Issue açma, yorumlama, kapatma ve yeniden açma reddedilir. |
| Issue geri okuma (Issue'lar açıkken) | `vso.work_write` | Issue'ları geri yoklama kısmi sonuç bildirir. |

Hizmet sorumlusunun kapsamı yoktur. Ne yapabileceğini erişim düzeyi ve grupları belirler:

- Basic erişim düzeyi (Stakeholder depoları göremez) ve taranacak her projede Readers grubu.
- Issue'lar açıkken ayrıca work item'ların açılacağı projelerde Contributors grubu.
- Microsoft Entra uygulama izni gerekmez.

Bağlantı formunda aynı listeleri gösteren bir **Bu token'ın ihtiyaçları** kartı ve kimlik bilgisini oluşturacak kişiye iletebileceğiniz bir **Kopyala** kutusu vardır.

## Hizmet sorumlusunu hazırlama {#service-principal}

1. Microsoft Entra yönetim merkezinde App registrations › New registration'ı açın; yönlendirme URI'si vermeyin. Application (client) ID ve Directory (tenant) ID değerlerini not edin.
2. Certificates & secrets altında bir sertifika yükleyin (tercih edilen) ya da bir istemci gizli anahtarı oluşturun. Gizli anahtar değerini hemen kopyalayın; yalnız oluşturulurken gösterilir.
3. Azure DevOps'ta Organization settings › Users › Add users'ı açın. Hizmet sorumlusunu adıyla, yukarıdaki erişim düzeyi ve gruplarla, yalnız taranacak projelerde ekleyin.

Azure DevOps Server için koleksiyonda yukarıdaki kapsamlarla bir kişisel erişim token'ı oluşturun. Sunucuda IIS Basic Authentication'ı kapalı tutun: yalnız Windows kimlik doğrulamasıyla (NTLM ya da Kerberos) yanıt veren bir sunucu reddedilir.

## Azure DevOps bağlantısını ekleme {#add-connection}

1. **Entegrasyonlar › Bağlantılar** sayfasını açın.
2. **Bağlantı ekle**'yi seçin, ardından **Sağlayıcı** olarak Azure DevOps'u seçin.

    ![Azure DevOps seçili yeni bağlantı formu](../img/integrations/azure-devops-form.png#only-light)
    ![Azure DevOps seçili yeni bağlantı formu](../img/integrations/azure-devops-form-dark.png#only-dark)
3. Formu doldurun:
    - **Sürüm**: Azure DevOps Services ya da Azure DevOps Server.
    - **Ad**: bu sayfada, Dış bağlantılar sayfasında ve denetim kaydında gösterilir.
    - **Adres**: Sürümler ve adresler bölümüne bakın. Bir depo adresi bu bağlantıyı ana makinesiyle bulur.
    - **API adresi**: adresle aynı.
    - **Server sürümü (API sürümü)**: yalnız Server. Çalıştırdığınız sürümü seçin; kaydedilir ve her istekle gönderilir. Sunucu seçilen sürümü tanımazsa (HTTP 400) test bunu söyler: daha eski birini seçin. Team Foundation Server 2018 ve öncesi sunulmaz.
    - **Kimlik doğrulama**: yukarıdaki üç yöntemden biri.
    - Microsoft Entra için: **Dizin (kiracı) kimliği** ve **İstemci kimliği (uygulama kimliği)**, ardından **İstemci gizli anahtarı**; sertifika için **Özel anahtar ve sertifika (PEM)** (şifrelenmemiş RSA anahtarı ve uygulamaya kayıtlı sertifika, tek kutuda).
    - Token için: **Kişisel erişim token'ı**.
    - **Kurum CA'sı (PEM)**: yalnız Server. Çoğu Azure DevOps Server kurulumu iç bir CA ya da kendinden imzalı bir sertifika kullanır: yalnız bu ana makine için buraya yapıştırın. Services bunu kullanmaz. TLS doğrulaması kapatılamaz.
    - **Yetenekler**: **SCM** ve work item'lar bu bağlantıdan açılacaksa **Issues: Azure Boards work item'ları**.
    - **Etkin**: devre dışı bir bağlantı kimlik bilgisini saklar ve üzerinden hiçbir çağrı yapılmaz.
4. **Kaydet**'i seçin.

Kimlik bilgileri yalnız yazılır. Gizli anahtar, sertifika anahtarı ve token bir daha gösterilmez, denetim kaydına `***` yazılır. Kayıtlı bir sertifika için form **SHA-1 parmak izini** ve geçerlilik bitişini gösterir. Bir bağlantıyı düzenlerken kayıtlı kimlik bilgisini korumak için alanı boş bırakın ya da **Saklı sertifikayı temizle** ya da **Kayıtlı kimlik bilgisini sil**'i işaretleyin. Adresi değiştirirseniz kimlik bilgisini yeniden yazmanız gerekir.

Services için girilen bir token ona benzemiyorsa (84 karakter) form reddetmeden uyarır: token'ın tamamının yapıştırıldığını kontrol edin.

## Bağlantıyı test etme {#test-connection}

Kaydetmeden önce de test edebilirsiniz: **Bağlantıyı test et** düğmesi, gerekli alanlar doldurulduğunda açılır; o zamana kadar formda neyin eksik olduğu listelenir. Düzenlemede **Kaydetmeden test et** değişikliklerinizi kaydetmeden denetler. **Entegrasyonlar › Bağlantılar** sayfasından bağlantıyı açıp **Bağlantıyı test et**'i seçin. Listede de bir **Test et** düğmesi vardır.

**Test sonucu** kartı adımları listeler. Başarısız olan ilk adım testi bitirir.

- Hizmet sorumlusu için **Microsoft Entra token'ı verildi**.
- **Projeler görünüyor** (`GET /_apis/projects`).
- **Depolar görünüyor** (`GET /_apis/git/repositories`).

Adımların altında kart **Yanıt**'ı, **Token**'ı, **Token kapsamları**nı, her özellik için bir satırı (kullanılabilir, eksik, doğrulanmadı ya da kapalı) ve uyarıları gösterir. Azure DevOps bir kişisel erişim token'ının kapsamlarını bildirmez; bu yüzden eksik bir kapsam, onu gerektiren adımda 401 ya da 403 olarak ortaya çıkar. Hizmet sorumlusu için kart, ne yapabileceğini erişim düzeyinin ve grup üyeliğinin belirlediğini söyler.

Hata rozeti GitLab'daki gibi adlandırılır: **Kimlik bilgisi reddedildi**, **Erişim reddedildi**, **Bulunamadı: API adresini kontrol edin**, **İstek sınırına takıldı**, **Yanıt yok**, **Reddedilen** ya da **Adres reddedildi**.

## Azure Boards issue'ları {#issue-tracking}

**Issues: Azure Boards work item'ları** işaretliyken projeler, Proje ayarları'ndaki **Issue tracker hedefi** bölümünde bu bağlantıya bağlanabilir ve work item'ları bu bağlantıdan açılır. `admin` ya da `sec_admin` olmayan bir proje sahibi hedef yazmaz: bir yöneticinin onayladığı bir hedefi seçer ([Issue nereye gider](issues-and-tracker-sync.md#issue-target-layers)). Work item'lar atanan kişi olmadan oluşturulur. dev.azure.com'da bu bağlantı yeni work item'ları eski Azure DevOps token ayarından devralır; o ayar daha önce açılan work item'lara hizmet etmeye devam eder.

Panel bağlı work item'ların durumunu 10 dakikada bir okur. Bağlantının **Yoklama** kartı son yoklamayı gösterir ve **Şimdi yokla** düğmesini içerir. Bir takip sistemi bulguyu hiçbir zaman değiştirmez: Azure DevOps'tan okunan durum gösterilir, kararı bir kişi verir.

Gelen webhook'lar kapalıdır. İki anahtar gerekir: `INTEGRATION_WEBHOOKS_ENABLED` (**Sağlayıcı webhook'larını kabul et**, **Entegrasyonlar › Dış bağlantılar** altında, yalnız `admin`) ve bağlantıdaki **Webhook'lar** anahtarı. Azure DevOps service hook'ları imza taşımaz: teslimat HTTPS üzerinden HTTP basic kimlik doğrulaması kullanır, bu daha zayıftır; Azure Boards'u okumanın önerilen yolu yoklamadır.

## İstekler ve istek sınırları {#rate-limits}

Panel bir bağlantının isteklerini birbiri ardına, en az 0,2 saniye arayla yapar. Azure DevOps'tan gelen bir `Retry-After` ya da 429, o bağlantıya giden istekleri verdiği zamana kadar, süre vermezse 60 saniye durdurur. Services az sayıda işlem birimi kaldığını bildirdiğinde arka plan okumaları durur ve sonraki bir turda devam eder. Bu değerler kodda sabittir, ayar değildir.

## Ayrıca bakın {#see-also}

- [Entegrasyonlar genel bakış](overview.md)
- [Issue takibi ve eşitleme](issues-and-tracker-sync.md)
