---
title: Jira bağlantısı
type: how-to
audience: [admin]
verified: 0.9.13
updated: 2026-12-22
endpoints: [integration_connections.new_connection, integration_connections.list_connections, integration_connections.edit_connection]
settings: [INTEGRATION_WEBHOOKS_ENABLED]
enabled_by:
---

# Jira bağlantısı {#jira-connection}

Jira bağlantısı panelin bulgular için Jira issue'ları açmasını, bunları projenin iş akışıyla kapatıp yeniden açmasını ve durumlarını geri okumasını sağlar. Jira Cloud'u ve Jira Data Center'ı destekler. Jira bağlantısı yalnız issue taşır: depo okumaz.

## Başlamadan önce {#before-you-start}

- `admin` rolü gerekir. **Entegrasyonlar** menü girişini yalnız `admin` görür.
- Adres https olmalıdır. Özel ağlara izin verilir; loopback, link-local ve bulut metadata adresleri DNS çözümlemesinden sonra da reddedilir.
- Panel için bir Jira kullanıcısı oluşturun ve bulgu alacak her projeye ekleyin. Bağlantı o kullanıcı olarak çalışır ve onun gördüğünü görür.

## Bot kullanıcısı {#bot-user}

Kullanıcının bulgu alan projelerde şu izinlere ihtiyacı vardır: Browse projects, Create issues, Transition issues, Resolve issues (kapatırken çözüm), Edit issues (yeniden açarken çözümü temizleme), Assign issues, Add comments, Link issues (bulguya geri bağlantı) ve Data Center'da Schedule issues (bitiş tarihi). Bu kullanıcının göremediği bir geçişi API de sunmaz.

Yeni bir issue, o e-posta adresini gösteren atanabilir tek bir Jira kullanıcısı varsa projenin Geliştiricisine (bulgu sayfasının gösterdiği kişi) atanır. Yoksa atanmamış kalır.

## Sürümler ve kimlik doğrulama {#editions-and-authentication}

- Jira Cloud (`<site>.atlassian.net` ya da özel bir alan adı): hesabın e-postası ve bir API token'ı, `Authorization: Basic` olarak gönderilir. Token'ı Atlassian hesap ayarları › Security › API tokens altından oluşturun.
- Jira Data Center: bot kullanıcısının kişisel erişim token'ı, `Authorization: Bearer` olarak gönderilir. Sunulan tek türdür. Profile › Personal Access Tokens altından bir ad ve son kullanma tarihiyle oluşturun. Jira 8.14 ya da üstü; Jira Server aynı API'yi kullanır.

Kapsamlı bir Jira Cloud token'ı ve her servis hesabının token'ı yalnız Atlassian'ın API ağ geçidinde kabul edilir. **Token türü** altında **Kapsamlı API token / servis hesabı**'nı seçin: kaydederken siteden cloud id'si bir kez istenir (`<adres>/_edge/tenant_info`, kimlik bilgisi olmadan) ve ağ geçidi adresi kaydedilir. Issue bağlantıları site adresini korur. Böyle bir token'a `read:jira-user`, `read:jira-work` ve `write:jira-work` kapsamlarını verin. Servis hesabında e-posta, servis hesabının kendi e-postasıdır.

### Jira Data Center sürümleri {#version-policy}

Sürüm her testte, token gönderilmeden önce `serverInfo` üzerinden okunur.

| Jira | Sonuç |
|---|---|
| 8.14'ün altındaki Data Center | Reddedilir: 8.14'ten önce kişisel erişim token'ı yoktur. |
| 8.14 ile 10.2 arası | Uyarı: Atlassian desteği bitti ya da yakında bitecek. Bağlantı çalışır. |
| 10.3 ve sonrası | Tamam. |
| Jira Cloud | Tamam. Sürümü yoktur. |

## Jira bağlantısını ekleme {#add-connection}

1. **Entegrasyonlar › Bağlantılar** sayfasını açın.
2. **Bağlantı ekle**'yi seçin, ardından **Sağlayıcı** olarak Jira'yı seçin.

    ![Jira seçili yeni bağlantı formu](../img/integrations/jira-form.png#only-light)
    ![Jira seçili yeni bağlantı formu](../img/integrations/jira-form-dark.png#only-dark)
3. Formu doldurun:
    - **Sürüm**: Jira Cloud ya da Jira Data Center.
    - **Ad**: bu sayfada, Dış bağlantılar sayfasında ve denetim kaydında gösterilir.
    - **Adres**: yalnız https. Data Center'da Jira bir bağlam yolu (context path) altında çalışıyorsa onu, Jira'nın kendi Base URL'sinin gösterdiği biçimde ekleyin, örneğin `https://jira.example.com/jira`. Yazılan bir `/rest/api/2` kaldırılır. Ana makine başına tek bağlantı.
    - **API adresi**: adresten türetilir; Cloud'da `<adres>/rest/api/3`, Data Center'da `<adres>/rest/api/2`, bağlam yolu korunur.
    - **Kimlik doğrulama**: Cloud'da **E-posta ve API token'ı (Authorization: Basic)**, Data Center'da **Kişisel erişim token'ı (Authorization: Bearer)**.
    - **E-posta**: yalnız Cloud. API token'ının ait olduğu Atlassian hesabı. Sır değildir.
    - **Token türü**: yalnız Cloud. **API token'ı** site adresinde çalışır; **Kapsamlı API token / servis hesabı** ağ geçidinden geçer.
    - **API token'ı** ya da **Kişisel erişim token'ı**: token'ı yapıştırın. Yalnız yazılır: bir daha gösterilmez, denetim kaydına `***` yazılır.
    - **Kurum CA'sı (PEM)**: yalnız Data Center. Cloud bunu kullanmaz. TLS doğrulaması kapatılamaz.
    - **Yetenekler**: **Issue'lar**, yeni bir Jira bağlantısında işaretli başlar. Jira bağlantısında SCM kutusu yoktur.
    - **Etkin**: devre dışı bir bağlantı kimlik bilgisini saklar ve üzerinden hiçbir çağrı yapılmaz.
4. **Kaydet**'i seçin.

Bir bağlantıyı düzenlerken kayıtlı token'ı korumak için token alanını boş bırakın ya da **Kayıtlı kimlik bilgisini sil**'i işaretleyin. Kapsamlı ve kapsamsız token arasında geçmek yeni bir kimlik bilgisi ister. Adresi değiştirirseniz kimlik bilgisini yeniden yazmanız gerekir.

## Bağlantıyı test etme {#test-connection}

Kaydetmeden önce de test edebilirsiniz: **Bağlantıyı test et** düğmesi, gerekli alanlar doldurulduğunda açılır; o zamana kadar formda neyin eksik olduğu listelenir. Düzenlemede **Kaydetmeden test et** değişikliklerinizi kaydetmeden denetler. **Entegrasyonlar › Bağlantılar** sayfasından bağlantıyı açıp **Bağlantıyı test et**'i seçin. Listede de bir **Test et** düğmesi vardır.

**Test sonucu** kartı adımları listeler. Başarısız olan ilk adım testi bitirir.

- Cloud: **Kimlik bilgisi kabul edildi** (`GET /myself`) ve **Site yanıt verdi** (`GET /serverInfo`). Kapsamlı token'da **Projeler görünüyor** eklenir ve cloud id'si gösterilir.
- Data Center: **Site yanıt verdi** (`GET /serverInfo`, token olmadan), **Kimlik bilgisi kabul edildi** (`GET /myself`) ve **Projeler görünüyor**.

Kart ayrıca **Yanıt**'ı ve GitLab'daki gibi hata rozetini gösterir: **Kimlik bilgisi reddedildi**, **Erişim reddedildi**, **Bulunamadı: API adresini kontrol edin**, **İstek sınırına takıldı**, **Yanıt yok**, **Reddedilen** ya da **Adres reddedildi**. Kapsamlı bir token'ın kapsamları bir çağrıya izin vermiyorsa adım bunu söyler ve Atlassian'ın yanıtı adlandırıyorsa eksik kapsamı yazar. Data Center'da `serverInfo` 404 yanıtı verirse ya da Jira'nın API'siyle yanıt vermezse bir **İpucu** adresin Jira'nın bağlam yoluna ihtiyaç duyabileceğini söyler.

## Proje anahtarı ve iş akışı {#workflow-policies}

Bir proje bağlandığında bağlantıyı kullanır. Proje ayarları'nı ve **Issue tracker hedefi** bölümünü açın, bağlantıyı seçin, Jira proje anahtarını girin, **Doğrula**'yı ve ardından **Hedefi kaydet**'i seçin. Bunu yöneticiler, güvenlik ekibi ve projenin sahipleri yapabilir. `admin` ya da `sec_admin` olmayan bir proje sahibi anahtar yazmaz: bir yöneticinin onayladığı bir hedefi seçer ([Issue nereye gider](issues-and-tracker-sync.md#issue-target-layers)). Doğrulama o Jira projesinin sunduğu issue tiplerini, öncelikleri ve güvenlik düzeylerini listeler.

Aynı bölümün **İş akışı** bloğu, bulguların projenin issue'larını nasıl kapatıp yeniden açacağını belirler:

- **Kapat** ve **Yeniden aç**: varsayılan olarak Done kategorisine ilk geçiş; yeniden açmada To Do'ya, yoksa In Progress'e ilk geçiş. Dilerseniz **Bu geçiş:** ile adıyla bir geçiş seçin. Liste bir referans issue'dan okunur.
- **Kapatma nedenine göre çözüm**: bir bulgu issue'yu kapattığında neden başına ayarlanan çözüm. Varsayılan nedene göre belirlenir; projede olmayan bir ad atlanır.
- **Diğer zorunlu alanlar**: bir geçiş ekranının zorunlu tuttuğu alanların değerleri.
- **Doğrudan geçiş yoksa ara durumlardan geç**: varsayılan olarak kapalıdır. Açıkken bir kapatma birkaç geçiş yapabilir; yalnız ileriye doğru, en çok üç.
- İsteğe bağlı bir **Referans issue** ile **İş akışını denetle**, o issue'nun geçişlerini ve ekranlarını okur ve ayarları Jira'da ya da panelde hiçbir şeyi değiştirmeden üzerinde çalıştırır.

Hiçbir şeyin doldurmadığı zorunlu bir alan kapatmanın reddedilmesine yol açar. Teslimat yeniden denemek yerine hemen durur ve issue turu ilgili issue bağlantısını yeniden denemeden önce üç saat bekletir; düzeltilmiş bir politika yeniden kuyruğa almadan alınır.

## Yoklama, webhook'lar ve istek sınırları {#polling-and-webhooks}

Panel bağlı Jira issue'larının durumunu 10 dakikada bir okur: Cloud'da tek istekte 100 issue'ya kadar, Data Center'da anahtarla arama yoluyla. Bağlantının **Yoklama** kartı son yoklamayı gösterir ve **Şimdi yokla** düğmesini içerir. Bir takip sistemi bulguyu hiçbir zaman değiştirmez: Jira'dan okunan durum gösterilir, kararı bir kişi verir.

Gelen webhook'lar kapalıdır. İki anahtar gerekir: `INTEGRATION_WEBHOOKS_ENABLED` (**Sağlayıcı webhook'larını kabul et**, **Entegrasyonlar › Dış bağlantılar** altında, yalnız `admin`) ve bağlantıdaki **Webhook'lar** anahtarı. Jira Data Center'ın webhook sırrı desteği gerçek bir kurulumda doğrulanmadı; bu yüzden bir Data Center bağlantısı yalnızca yoklamayla okunur.

Bir Jira bağlantısına yazmalar dakikada en çok 60 istek gider. Bir 429 istek sınırı olarak ele alınır ve Jira'nın `Retry-After` değeri dikkate alınır. Bu değerler kodda sabittir, ayar değildir.

## Ayrıca bakın {#see-also}

- [Entegrasyonlar genel bakış](overview.md)
- [Issue takibi ve eşitleme](issues-and-tracker-sync.md)
- [Bitbucket bağlantısı](bitbucket.md)
