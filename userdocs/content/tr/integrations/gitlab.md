---
title: GitLab bağlantısı
type: how-to
audience: [admin]
verified: 0.9.9
updated: 2026-11-21
endpoints: [integration_connections.new_connection, integration_connections.list_connections, integration_connections.edit_connection]
settings: [INTEGRATION_WEBHOOKS_ENABLED]
enabled_by:
---

# GitLab bağlantısı {#gitlab-connection}

GitLab bağlantısı panelin bir GitLab sunucusunu okumasını sağlar (gitlab.com ya da kendi kurulumunuz): depo keşfi, ref'ler, ağaçlar ve dosyalar, elle tarama klonları, bağımlılık merge request'leri ve **Issue'lar** açıksa GitLab issue'ları.

## Başlamadan önce {#before-you-start}

- `admin` rolü gerekir. **Entegrasyonlar › Bağlantılar** menü girişini yalnız `admin` görür.
- Adres https olmalıdır. Özel ağlara izin verilir; loopback, link-local ve bulut metadata adresleri DNS çözümlemesinden sonra da reddedilir.
- Önce GitLab'da erişim token'ını oluşturun (aşağıda).

## Token türleri ve asgari roller {#tokens-and-roles}

- Grup erişim token'ı (önerilen): tüm bir grup için tek token. Bot kullanıcısı bir kişi değildir.
- Proje erişim token'ı: tek bir projeyi kapsar.
- Kişisel erişim token'ı: yalnızca panele ayrılmış bir hesap için.

GitLab'da Group › Settings › Access tokens, Project › Settings › Access tokens ya da avatarınız › Edit profile › Access tokens altından oluşturun. Bir ad ve son kullanma tarihi verin.

### Gerekli rol {#required-role}

Rol, token'ın ait olduğu grupta veya projede Reporter'dır. Developer gerekmez. Guest, özel bir projenin kodunu okuyamaz.

Self-managed bir GitLab'da hesap, üye olmadan internal projeleri de listeler. Bir projede issue açmak için hesabı projeye ya da grubuna Reporter olarak ekleyin.

## Gerekli token kapsamları {#token-scopes}

| Özellik | Kapsam | Olmazsa |
|---|---|---|
| Depo keşfi | `read_api` | Depo listesi boş gelir ya da istek reddedilir. |
| Ref, ağaç ve dosyalar | `read_api` | Branch ya da tag SHA'sı ve manifest tespiti yoktur; AI incelemesi dosyaları okuyamaz. |
| Elle tarama (klon) | `read_repository` | Elle tarama klon adımında başarısız olur. |
| Bağımlılık güncellemeleri | `read_api` | Bağımlılık güncellemeleri sayfası boş kalır. |
| Issue'lar (Issue'lar açıkken) | `api` | Issue açma, yorumlama, kapatma ve yeniden açma reddedilir. |
| Issue geri okuma (Issue'lar açıkken) | `read_api` | Issue'ları geri yoklama kısmi sonuç bildirir. |
| E-postayla atanan kişi arama (Issue'lar açıkken) | `read_api` | Atanan kişi boş kalır; issue yine de açılır. |

`api` kapsamı `read_api` satırlarını da karşılar. **Issue'lar** kapalıyken `read_api` ve `read_repository` yeter. Açıkken `api` ve `read_repository` kullanın.

Atanan kişi araması e-posta adresini tam olarak eşleştirir; büyük ve küçük harf fark etmez. Yönetici token'ıyla GitLab hesap e-postasını karşılaştırır; başka bir token'la yalnızca kullanıcının herkese açık yaptığı e-postayı. GitLab sonuçlarda hiçbir e-posta göstermiyorsa tam olarak bir kullanıcı döndüren arama kabul edilir; birden çok sonuç kabul edilmez.

Bağlantı formunda aynı listeyi gösteren bir **Bu token'ın ihtiyaçları** kartı ve token'ı oluşturacak kişiye iletebileceğiniz bir **Kopyala** kutusu vardır. Bağlantının ihtiyaç duymadığı kapsamlar taşıyan bir token (`sudo`, `admin_mode` ya da `write_repository` gibi) kabul edilir; test bir uyarı gösterir.

## GitLab bağlantısını ekleme {#add-connection}

1. **Entegrasyonlar › Bağlantılar** sayfasını açın.
2. **Bağlantı ekle**'yi seçin. **Sağlayıcı** GitLab ile başlar.

    ![GitLab seçili yeni bağlantı formu](../img/integrations/gitlab-form.png#only-light)
    ![GitLab seçili yeni bağlantı formu](../img/integrations/gitlab-form-dark.png#only-dark)
3. Formu doldurun:
    - **Sürüm**: gitlab.com ya da Self-managed (kendi sunucunuz). gitlab.com için adres ne yazarsa yazsın panel `https://gitlab.com` kullanır; self-managed sizin adresinizi kullanır.
    - **Ad**: bu sayfada, Dış bağlantılar sayfasında ve denetim kaydında gösterilir.
    - **Adres**: yalnız https. Bir depo adresi bu bağlantıyı ana makinesiyle bulur.
    - **API adresi**: isteğe bağlı. Boşsa `<adres>/api/v4` kullanılır.
    - **Kimlik doğrulama**: **Kişisel, grup ya da proje erişim token'ı (PRIVATE-TOKEN)** ya da **OAuth ya da bearer token (Authorization: Bearer)**.
    - **Kimlik bilgisi**: token'ı yapıştırın. Yalnız yazılır: bir daha gösterilmez, denetim kaydına `***` yazılır.
    - **Kurum CA'sı (PEM)**: isteğe bağlı, yalnız bu ana makine için. İç bir sertifika yetkilisi kullanan self-managed kurulumun CA'sını yapıştırın. TLS doğrulaması kapatılamaz.
    - **Yetenekler**: **SCM: keşif, ref'ler, ağaçlar, dosyalar, taramalar, bağımlılık merge request'leri** ve **Issue'lar**. Yeni bir GitLab bağlantısında ikisi de işaretli başlar.
    - **Etkin**: devre dışı bir bağlantı kimlik bilgisini saklar ve üzerinden hiçbir çağrı yapılmaz.
4. **Kaydet**'i seçin.

Ana makine başına tek bağlantı vardır. Kaydettikten sonra depoları **Envanter › Depo keşfi** altında bulun.

Bir bağlantıyı düzenlerken kayıtlı kimlik bilgisini korumak için **Kimlik bilgisi** alanını boş bırakın ya da **Kayıtlı kimlik bilgisini sil**'i işaretleyin. Adresi değiştirirseniz kimlik bilgisini yeniden yazmanız gerekir.

## Bağlantıyı test etme {#test-connection}

Kaydetmeden önce de test edebilirsiniz: **Bağlantıyı test et** düğmesi, gerekli alanlar doldurulduğunda açılır; o zamana kadar formda neyin eksik olduğu listelenir. Düzenlemede **Kaydetmeden test et** değişikliklerinizi kaydetmeden denetler.

1. **Entegrasyonlar › Bağlantılar** sayfasından bağlantıyı açıp **Bağlantıyı test et**'i seçin. Listede de bir **Test et** düğmesi vardır.
2. Panel GitLab'dan token'ın üyesi olduğu bir proje ister; GitLab izin veriyorsa token'ın hangi hesapla oturum açtığını ve hangi kapsamlara sahip olduğunu da okur.

**Test sonucu** kartı sonucu gösterir; GitLab yanıt verdiyse şunları da:

- **Yanıt**: HTTP durumu ve geçen süre.
- **Üyesi olduğu**: token'ın kaç projenin üyesi olduğu. Keşif internal ve herkese açık projeleri de listeler; orada token yalnız okuyabilir.
- **Token**, **Oturum açan hesap**, **Token kapsamları** ve **Bitiş**. GitLab kapsamları 15.5 sürümünden itibaren bildirir; daha eski bir GitLab ya da OAuth token için kart kapsamların bildirilmediğini söyler.
- Bağlantının her özelliği için bir satır: kullanılabilir, eksik, doğrulanmadı ya da kapalı.
- Uyarılar: 14 gün içinde dolacak bir token, bağlantının ihtiyaç duymadığı kapsamlar ya da **Issue'lar** kapalıyken `api`. Uyarı testi hiçbir zaman başarısız yapmaz.

## Sorun giderme {#troubleshooting}

Test sonucundaki rozet neyin ters gittiğini söyler:

- **Kimlik bilgisi reddedildi**: GitLab 401 yanıtı verdi ve token'ı kabul etmedi.
- **Erişim reddedildi**: GitLab 403 yanıtı verdi.
- **Bulunamadı: API adresini kontrol edin**: GitLab 404 yanıtı verdi.
- **İstek sınırına takıldı**: GitLab 429 yanıtı verdi. Kart **Yeniden deneme** süresini gösterir.
- **Yanıt yok**: ana makine yanıt vermedi ya da sunucu hatasıyla yanıt verdi.
- **Reddedilen**: GitLab 400, 409 ya da 422 yanıtı verdi; ya da 200 ile kendi API'si olmayan bir şey (örneğin bir giriş sayfası) döndürdü. Adresi kontrol edin.
- **Adres reddedildi**: adres Başlamadan önce bölümündeki kuralları bozuyor.

## Atanan kişi ve anmalar {#assignee-and-mentions}

Panelin GitLab'da açtığı issue, projenin **Geliştirici** üyesine atanır: projede `developer` ya da `maintainer` yetkisi verilen ilk kullanıcı (bulgu sayfasının teknik kişi olarak gösterdiği kişi; önce en erken verilen yetki). İçe aktarılmış bir projenin eski teknik kişi alanı yalnızca Erişim'de böyle bir kullanıcı yoksa kullanılır. GitLab kişiyi panel hesabının e-posta adresiyle bulur.

Issue oluşturulur oluşturulmaz panel, projenin **Sahip** üyesini ve diğer geliştirici ile maintainer'ları anan tek bir yorum ekler; böylece gizli issue'dan haberleri olur:

```
Opened from the dashboard for this project's people.
Owner: @owner.username
Developers: @dev2.username, @dev3.username
```

Kimsenin olmadığı satır yazılmaz. Hesabında e-posta adresi olmayan ya da GitLab'ın bu adresle bulamadığı kişi atlanır. Atanacak geliştirici bulunamazsa ya da yorum reddedilirse issue yine de açılır. Yorum yalnızca GitLab'da eklenir; tek bir bulgu için de, ürün düzeyindeki bulgu grubu için de.

## Issue'lar, yoklama ve webhook'lar {#polling-and-webhooks}

**Issue'lar** açıkken panel bağlı GitLab issue'larının durumunu 10 dakikada bir okur. Bağlantının **Yoklama** kartı son yoklamayı gösterir ve **Şimdi yokla** düğmesini içerir. Bir takip sistemi bulguyu hiçbir zaman değiştirmez: GitLab'dan okunan durum gösterilir, kararı bir kişi verir.

Gelen webhook'lar kapalıdır. İki anahtar gerekir: `INTEGRATION_WEBHOOKS_ENABLED` (**Sağlayıcı webhook'larını kabul et**, **Entegrasyonlar › Dış bağlantılar** altında, yalnız `admin`) ve bağlantıdaki **Webhook'lar** anahtarı. İkisi de açılana kadar GitLab'ı yalnızca yoklama okur.

Kendi issue hedefi olmayan bir proje, bu bağlantı burada Issues açık olarak kayıtlıysa ve bir yönetici "Issue hedefini kaynak deposu adresinden türet" ayarını açtıysa (Entegrasyonlar › Dış bağlantılar, Otomatik issue'lar), kaynak deposu adresinin gösterdiği GitLab projesini kullanabilir. Projede seçilen hedef önceliklidir ve açılmış issue'lar bulundukları yerde kalır.

## Ayrıca bakın {#see-also}

- [Entegrasyonlar genel bakış](overview.md)
- [Issue takibi ve eşitleme](issues-and-tracker-sync.md)
- [Taramaları içeri almak](../scans/getting-scans-in.md)
