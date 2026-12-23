---
title: Entegrasyonlara genel bakış
type: how-to
audience: [admin]
verified: 0.9.9
updated: 2026-11-21
endpoints: [integration_connections.list_connections, integration_connections.new_connection, config.connected_features]
settings: [INTEGRATION_WEBHOOKS_ENABLED, MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED]
enabled_by:
---

# Entegrasyonlara genel bakış {#integrations-overview}

Panel genelinde kaynak kod yönetim platformlarına ve issue takip sistemlerine olan bağlantıları yapılandırın ve yönetin.

## Başlamadan önce {#before-you-start}

- Bağlantıları yönetmek için `admin` uygulama rolüne sahip bir kullanıcı hesabı gerekir. `sec_admin` ve `manager` hesapları da **Dış bağlantılar** sayfasını açar (`manager` rolü yalnızca okur, sayfa **Salt okunur** diye işaretlenir).
- Platform web adresinizi ve erişim token'ı veya kimlik bilgilerinizi hazırlayın.

## Bağlantı kavramları ve sağlayıcılar {#connection-concepts-and-providers}

Bir bağlantı; sağlayıcıyı, ana makine adresini, kimlik bilgilerini ve etkin yetenekleri tanımlayarak harici bir hizmeti panele tanıtır:

- **Desteklenen sağlayıcılar**: GitLab, GitHub, Azure DevOps, Bitbucket ve Jira örneklerini bağlayabilirsiniz.
- **Yetenekler**: Bağlantılar depo keşfi, dal takibi ve dosya incelemesi için kaynak kod yönetimini (SCM) ve bulgularla issue eşitlemesi için Issue takibini destekler.
    - GitLab: SCM ve Issue takibi yeteneklerini destekler.
    - GitHub: SCM yeteneğini destekler; yeni bağlantı oluşturulurken Issue takibi varsayılan olarak kapalıdır.
    - Azure DevOps: SCM yeteneğini destekler; Azure Boards iş öğesi takibi varsayılan olarak kapalıdır.
    - Bitbucket: Yalnızca SCM yeteneğini destekler; Issue takibi Jira üzerinden yürütülür.
    - Jira: Yalnızca Issue takibi için ayrılmıştır; SCM yeteneği sunmaz.
- **Ana makine yönlendirmesi**: Panel, depo web adreslerini ana makine adına göre kayıtlı bağlantılarla eşleştirir. Her ana makine için tek bir bağlantı kaydedilir (etkin ya da devre dışı).
- **Salt yazılır kimlik bilgileri**: Kaydedilen token ve sırlar salt yazılır niteliktedir. Veritabanına kaydedildikten sonra arayüzde bir daha asla gösterilmez; denetim kayıtlarında ise `***` şeklinde maskelenir.
- **Adres doğrulama kuralları**: Tüm bağlantı adresleri güvenli HTTPS (`https://`) protokolünü kullanmalıdır. Özel (RFC 1918) ağlara izin verilir. Yerel ana makine adları, geri döngü (loopback) aralıkları, bulut metadata adresleri (`169.254.169.254` veya `metadata.google.internal`) ve ayrılmış ağ hedefleri reddedilir.

## Bağlantı ekleme {#add}

Yeni bir harici platform örneği tanımlayın:

![Yeni bağlantı formu](../img/integrations/connection-form.png#only-light)
![Yeni bağlantı formu](../img/integrations/connection-form-dark.png#only-dark)

1. Kenar çubuğundan **Entegrasyonlar › Bağlantılar** sayfasını açın ve **Bağlantı ekle** düğmesini seçin.
2. **Sağlayıcı** alanından bağlanmak istediğiniz platformu seçin.
3. Sağlayıcının adlandırdığı sürümü seçin (Cloud, Kendi sunucunuzda, Data Center, Server) ve `https://` ile başlayan web adresini girin. Bulut sürümlerinde API adresleri otomatik olarak türetilir.
4. Kimlik doğrulama yöntemini seçin ve API token'ı, kişisel erişim token'ı veya uygulama kimlik bilgilerinizi girin.
5. Yeteneklerinizi yapılandırın. Depo erişimi için SCM seçeneklerini belirleyin; bulguları issue'larla eşitlemek istiyorsanız Issue takibini etkinleştirin.
6. Bağlantıyı veritabanına kaydetmek için **Kaydet** seçeneğini kullanın.
7. Tanılama kontrollerini çalıştırmak için **Bağlantıyı test et** düğmesini seçin. Kaydetmeden önce de test edebilirsiniz: düğme, gerekli alanlar doldurulduğunda açılır. Test; ağ erişilebilirliğini, HTTPS sertifikasını ve API kimlik doğrulamasını adım adım doğrular.

## Var olan bağlantıları yönetme {#managing-existing-connections}

Kayıtlı entegrasyonlarınızı bağlantılar tablosundan denetleyin:

![Entegrasyon bağlantıları listesi ve altında Eski ayarlar kartı](../img/integrations/connections-list.png#only-light)
![Entegrasyon bağlantıları listesi ve altında Eski ayarlar kartı](../img/integrations/connections-list-dark.png#only-dark)

- **Bağlantıları düzenleme**: Seçenekleri değiştirmek veya süresi dolan token'ları yenilemek için **Bağlantılar** listesinden ilgili kaydı açın. Token yenilerken yeni sırrı kimlik bilgisi alanına girin.
- **Etkinleştirme ve devre dışı bırakma**: Bir bağlantı üzerinden tüm çağrıları durdurmak için **Devre dışı bırak**, sürdürmek için **Etkinleştir** düğmesini seçin; kimlik bilgisi saklanır. Devre dışı bırakılan bağlantılar zamanlanmış sorguları ve keşif işlemlerini atlar.
- **Eski ayarlar köprüsü**: Paneliniz daha önce eski GitLab, GitHub, Jira veya Azure DevOps adres ve kimlik bilgisi ayarlarıyla yapılandırılmışsa, tablo bu ayarları sanal bağlantı biçiminde listeler; kimlik bilgisi sütununda **Tanımlı (ortam değişkeni, eski ayar)** yazar (değer daha önce Ayarlar sayfasından kaydedilmişse **Tanımlı (veritabanı)**). Veritabanı destekli güvenli bağlantıya geçmek için **Bağlantıya dönüştür** seçeneğini belirleyin. Bir ana makine için bağlantı kaydedildiğinde eski ayarların üzerine yazılır.
- **Eski ayarlar kartı**: Tablonun altındaki **Eski ayarlar** kartı, hâlâ değer taşıyan her eski ayarı, değerin nereden geldiğini ve şu anki durumunu (değiştirilmedi, bir bağlantıyla değiştirildi veya eski issue'lar tarafından hâlâ kullanılıyor) listeler. Kimlik bilgisi hiçbir zaman gösterilmez. Yöneticiler veritabanında saklanan bir değeri **Temizle** ile kaldırır; değişiklik denetim kaydına yazılır, kimlik bilgisinin kendisi kaydedilmez. Dağıtımın ortam değişkeniyle verdiği değerde düğme yoktur: değişkeni dağıtımdan kaldırın. Bu ayarlar artık panelde hiçbir yerde yazılamaz; yeni bir kimlik bilgisi kullanmak için bir bağlantı oluşturun.
- **Sil**: Kullanımdan kalkan örnekleri sistemden kaldırmak için **Sil** düğmesini kullanın.

## Dış bağlantılar ve giden yollar {#connected-features}

Kurulum genelindeki harici ağ iletişimlerini denetleyin:

![Dış bağlantılar sayfası](../img/integrations/connected-features.png#only-light)
![Dış bağlantılar sayfası](../img/integrations/connected-features-dark.png#only-dark)

1. Gezinme kenar çubuğundan **Entegrasyonlar › Dış bağlantılar** sayfasını açın.
2. Giden yolları inceleyin. Sayfa, panelin dışına erişen tüm ağ yollarını özetler; her birinin çalışma durumunu (**Açık**, **Kapalı**, **Yapılandırılmadı** ya da **Test edildiğinde**) ve ilgili ayar ekranına yönlendiren bağlantıları gösterir. **Semgrep kuralları** satırı yalnız bir tarama Semgrep Registry paketi kullanacaksa **Açık** olur; bunun için **Semgrep Registry kuralları** (`MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED`) açık olmalıdır. Semgrep'in varsayılan olarak çalıştırdığı açık kurallar hiçbir şey indirmez; bkz. [Hangi Semgrep kuralları çalışır](../scans/manual-scans.md#semgrep-rules).
    **Nereye gider** sütunu bir yolun eriştiği ana makineleri söyler. **Semgrep kuralları** için `semgrep.dev (Semgrep Registry)` yalnız bir taramanın kullanacağı kural kümelerinden biri Semgrep'in barındırdığı bir küme olduğunda listelenir. Kendi sunucunuzdaki her kural URL'sinin ana makinesi onu izler; küçük harfle, birer kez ve sıralı yazılır: `https://rules.example.com/p.yml` için satır `rules.example.com` gösterir. Bir tarama ağdan hiçbir şey çekmiyorsa (paketle gelen kurallar) satır Registry metnini korur, çünkü anahtarın nereye ulaşacağını söyler. Bir taramanın çekeceği tüm kural kümeleri kendi sunucunuzdaysa satırın yanındaki amaç metni, adı geçen ana makinenin kurulumun kendi kural sunucusu olduğunu ve Semgrep Registry'ye bağlanılmadığını söyler.
3. Gelen webhook'ları inceleyin. **Gelen: sağlayıcı webhook'ları** kartı webhook'ların kabul edilip edilmediğini gösterir. Bir yönetici `INTEGRATION_WEBHOOKS_ENABLED` anahtarını (**Entegrasyonlar › Dış bağlantılar › Gelen webhook'lar**) ve bağlantının kendi **Webhook'lar** anahtarını açmadıkça kapalıdır; o zamana kadar takip sistemleri sorgulamayla okunur.
4. Issue hedefi varsayılanlarını inceleyin. `admin` ve `sec_admin` için sayfada ayrıca **Kurulum varsayılan issue hedefi** kartı, **Onaylı hedefler** kartı ve **Otomatik issue'lar** altında projenin issue hedefini depo adresinden türeten anahtar bulunur. Katmanların nasıl birleştiği [Issue nereye gider](issues-and-tracker-sync.md#issue-target-layers) bölümündedir.

## Sonraki adımlar {#what-happens-next}

- Proje ayarlarından projelerinizi keşfedilen depolar ve issue takip sistemleriyle bağlayın.
- Issue takibi sayfasında eşitleme takvimlerini denetleyin.

## Ayrıca bakın {#see-also}

- [Giriş ve ilk bakış](../start/sign-in-and-first-look.md)
- [Ürünler ve projeler](../projects/concepts.md)
