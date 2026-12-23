---
title: Bitbucket bağlantısı
type: how-to
audience: [admin]
verified: 0.9.13
updated: 2026-12-22
endpoints: [integration_connections.new_connection, integration_connections.list_connections, integration_connections.edit_connection]
settings: []
enabled_by:
---

# Bitbucket bağlantısı {#bitbucket-connection}

Bitbucket bağlantısı panelin Bitbucket Cloud'u (bitbucket.org üzerinde tek bir workspace) ya da bir Bitbucket Data Center kurulumunu okumasını sağlar: depo keşfi, ref'ler, ağaçlar ve dosyalar, bağımlılık pull request'leri. Bitbucket'ın issue tracker'ı yoktur; bu yüzden bir Bitbucket bağlantısı hiçbir zaman issue açmaz.

## Başlamadan önce {#before-you-start}

- `admin` rolü gerekir. **Entegrasyonlar** menü girişini yalnız `admin` görür.
- Adres https olmalıdır. Özel ağlara izin verilir; loopback, link-local ve bulut metadata adresleri DNS çözümlemesinden sonra da reddedilir.
- Bitbucket'tan bir token gerekir (aşağıda).
- Depoları Bitbucket'ta olan projelerin issue'ları bir Jira bağlantısına gider. Onu Proje ayarları'ndaki **Issue tracker hedefi** bölümünde bağlayın; bkz. [Jira bağlantısı](jira.md).

## Sürümler ve adresler {#editions-and-addresses}

- Bitbucket Cloud: adres workspace'i adlandırır, `https://bitbucket.org/<workspace>`. Workspace'in kısa adını kullanın, `{uuid}` değerini değil. Bir kurulum tek bir Bitbucket workspace'ine bağlanır: ikinci bir `bitbucket.org` bağlantısı reddedilir. İstekler `https://api.bitbucket.org/2.0` adresine gider.
- Bitbucket Data Center: adres, Bitbucket'ın gösterdiği biçimde kurulumdur; varsa bağlam yolunu (context path) da içerir. Sondaki `/rest` ya da `/scm` kaldırılır. Her iki biçimdeki depo adresleri bağlantıyı bulur: `…/projects/<KEY>/repos/<slug>` (web) ve `…/scm/<key>/<slug>.git` (klon). İstekler `<adres>/rest/api/latest` adresine gider. Ana makine başına tek bağlantı.

Data Center sürümü önce token olmadan okunur; yalnız bir giriş arkasında yanıt veren kurulum token'la yeniden sorulur. 8.0'ın altında bağlantı reddedilir ve token hiç gönderilmez; 9.0'ın altında test bir uyarı gösterir (Atlassian desteği dışı) ve bağlantı çalışır.

## Kimlik doğrulama yöntemleri {#authentication-methods}

Her token `Authorization: Bearer` olarak gönderilir. Basic kullanıcı adı ve parola yoktur.

- **API token'ı (Atlassian hesabı)**, Cloud: kapsamlı, en çok bir yılda sona erer, bir kişiye bağlıdır. `ATATT…` ile başlar.
- **Erişim token'ı (workspace, proje ya da depo)**, Cloud: workspace'e bağlıdır, bir kişiye değil. `ATCTT…` ile başlar. Workspace ve proje token'ları Premium plan ister. Workspace ya da proje token'ı altındaki tüm depoları görür; depo token'ı tek bir depoyu görür, bu yüzden keşif tek depo listeler. Her düzey 25 token'a izin verir: her entegrasyon için bir tane kullanın.
- **HTTP erişim token'ı**, Data Center 8.0 ya da üstü: kişisel, proje ya da depo. Proje token'ı önerilir.

Uygulama parolaları artık çalışmaz: Bitbucket onları 2025-09-09'da oluşturmayı bıraktı ve 2026-07-28'de kapattı. Biri yapıştırıldığında test bunu söyler. OAuth consumer'lar sunulmaz.

## Gerekli izinler {#scopes-and-permissions}

| Özellik | Cloud API token'ı | Cloud erişim token'ı | Data Center HTTP token'ı |
|---|---|---|---|
| Depo keşfi | `read:repository:bitbucket`, `read:project:bitbucket`, `read:workspace:bitbucket`, `read:user:bitbucket` | `repository` (Repositories: Read) | Project: Read, Repository: Read |
| Ref, ağaç ve dosyalar | `read:repository:bitbucket` | `repository` | Repository: Read |
| Manuel tarama (klonlama) | `read:repository:bitbucket` | `repository` | Repository: Read |
| Bağımlılık güncellemeleri | `read:pullrequest:bitbucket` | `pullrequest` (Pull requests: Read) | Repository: Read |

Depo kapsamı olmadan depo listesi, branch ya da tag SHA'sı ve manifest tespiti yoktur, manuel tarama klonlamada başarısız olur ve AI incelemesi dosyaları okuyamaz; pull request kapsamı olmadan Bağımlılık güncellemeleri sayfası boş kalır. Bir API token'ında `read:workspace` ve `read:user` olmadan bağlantı testi workspace ve token adımlarında başarısız olur; `read:project` olmadan keşif proje adlarını göstermez. Data Center'da bir depo izni projesinin izninden düşük olamaz.

Token'a yalnız okuma kapsamları verin. Yazan kapsamlar taşıyan bir token kabul edilir; test bir uyarı gösterir.

Bağlantı formunda aynı listeyi gösteren bir **Bu token'ın ihtiyaçları** kartı ve token'ı oluşturacak kişiye iletebileceğiniz bir **Kopyala** kutusu vardır.

## Token'ı oluşturma {#creating-token}

- Cloud API token'ı: id.atlassian.com › Security › API tokens › Create API token with scopes, ürün Bitbucket, yukarıdaki kapsamlar ve en çok bir yıllık son kullanma tarihi. Bir kez kopyalayın.
- Cloud erişim token'ı: Workspace settings › Access tokens (Premium), Project settings › Access tokens (Premium) ya da Repository settings › Access tokens; yukarıdaki kapsamlar ve bir son kullanma tarihiyle.
- Data Center: Project settings › HTTP access tokens ya da profiliniz › HTTP access tokens; yukarıdaki izinler ve bir son kullanma tarihiyle. CA iç bir CA ise bu ana makinenin CA'sını forma yapıştırın.

## Bitbucket bağlantısını ekleme {#add-connection}

1. **Entegrasyonlar › Bağlantılar** sayfasını açın.
2. **Bağlantı ekle**'yi seçin, ardından **Sağlayıcı** olarak Bitbucket'ı seçin.

    ![Bitbucket seçili yeni bağlantı formu](../img/integrations/bitbucket-form.png#only-light)
    ![Bitbucket seçili yeni bağlantı formu](../img/integrations/bitbucket-form-dark.png#only-dark)
3. Formu doldurun:
    - **Sürüm**: Bitbucket Cloud ya da Bitbucket Data Center.
    - **Ad**: bu sayfada, Dış bağlantılar sayfasında ve denetim kaydında gösterilir.
    - **Adres**: Sürümler ve adresler bölümüne bakın. Bir depo adresi bu bağlantıyı ana makinesiyle bulur.
    - **API adresi**: Cloud'da türetilir. Data Center'da isteğe bağlıdır: boşsa `<adres>/rest/api/latest` kullanılır; yalnız bir proxy API'yi başka yerden sunuyorsa doldurun.
    - **Kimlik doğrulama**: sürümün token türü.
    - **API token'ı**, **Erişim token'ı** ya da **HTTP erişim token'ı**: token'ı yapıştırın. Yalnız yazılır: bir daha gösterilmez, denetim kaydına `***` yazılır.
    - **Kurum CA'sı (PEM)**: yalnız Data Center. Çoğu kurulum iç bir CA ya da kendinden imzalı bir sertifika kullanır: yalnız bu ana makine için buraya yapıştırın. Cloud bunu kullanmaz. TLS doğrulaması kapatılamaz.
    - **Yetenekler**: **SCM**. Issue'lar kutusu soluktur: Bitbucket'ta issue takip sistemi yoktur.
    - **Etkin**: devre dışı bir bağlantı kimlik bilgisini saklar ve üzerinden hiçbir çağrı yapılmaz.
4. **Kaydet**'i seçin.

Bir bağlantıyı düzenlerken kayıtlı token'ı korumak için token alanını boş bırakın ya da **Kayıtlı kimlik bilgisini sil**'i işaretleyin. Adresi değiştirirseniz kimlik bilgisini yeniden yazmanız gerekir.

## Bağlantıyı test etme {#test-connection}

Kaydetmeden önce de test edebilirsiniz: **Bağlantıyı test et** düğmesi, gerekli alanlar doldurulduğunda açılır; o zamana kadar formda neyin eksik olduğu listelenir. Düzenlemede **Kaydetmeden test et** değişikliklerinizi kaydetmeden denetler. **Entegrasyonlar › Bağlantılar** sayfasından bağlantıyı açıp **Bağlantıyı test et**'i seçin. Listede de bir **Test et** düğmesi vardır.

**Test sonucu** kartı adımları listeler. Başarısız olan ilk adım testi bitirir.

- Cloud: **Token kabul edildi** (`GET /2.0/user`, yalnız API token'ı için: erişim token'ı bir kullanıcı değildir ve bunu çağıramaz), **Workspace görünüyor** (`GET /2.0/workspaces/<workspace>`; proje ya da depo erişim token'ı workspace'ini okuyamaz, bu hata değil uyarıdır) ve **Depolar görünüyor**.
- Data Center: **Sürüm okundu** (token olmadan), **Projeler görünüyor** ve **Depolar görünüyor**.

Adımların altında kart **Yanıt**'ı, **İstek sınırı**nı, **Token kapsamları**nı, her özellik için bir satırı (kullanılabilir, eksik, doğrulanmadı ya da kapalı) ve uyarıları gösterir. Bitbucket bir token'ın kapsamlarını listelemez; yalnız bir isteği reddederken adlandırır, bu yüzden bir adım başarısız olana kadar çoğu özellik doğrulanmadı olarak görünür. Data Center bir HTTP erişim token'ı için izin bildirmez: proje ve depo adımları geçerse okuyabilir.

Hata rozeti GitLab'daki gibi adlandırılır: **Kimlik bilgisi reddedildi**, **Erişim reddedildi**, **Bulunamadı: API adresini kontrol edin**, **İstek sınırına takıldı**, **Yanıt yok**, **Reddedilen** ya da **Adres reddedildi**. Data Center'da yönlendirme bir giriş sayfasıdır: yanlış context path ya da reddedilen token.

## Push olaylarından tarama {#webhooks}

Bitbucket'tan gelen bir push ya da etiket webhook'u tarama başlatabilir. Anahtarlar bağlantı sayfasındadır; bkz. [Push ve tag olayları ile tarama tetikleme](issues-and-tracker-sync.md#scan-triggers-from-push-and-tag-events).

## İstekler ve istek sınırları {#rate-limits}

Panel bir bağlantının isteklerini birbiri ardına yapar: Cloud'da en az 0,1, Data Center'da 0,25 saniye arayla. Bir 429'dan sonra bağlantıya giden istekler Bitbucket'ın verdiği süre kadar, süre vermezse Cloud'da 300, Data Center'da 15 saniye durur. Bitbucket Cloud token başına saatte yaklaşık 1.000 depo isteğine izin verir; bağlantının sınıra yakın olduğunu bildirdiğinde arka plan okumaları 15 dakika durur. Bağımlılık pull request okuması Cloud'da 100, Data Center'da 300 istekten sonra durur ve kaldığı yerden devam eder. Bu değerler kodda sabittir, ayar değildir.

## Ayrıca bakın {#see-also}

- [Entegrasyonlar genel bakış](overview.md)
- [Jira bağlantısı](jira.md)
- [Issue takibi ve eşitleme](issues-and-tracker-sync.md)
