---
title: API token'larını yönetin
type: how-to
audience: [admin, sec_admin, po, user]
verified: 0.9.10
updated: 2026-12-10
endpoints:
  - config.api_tokens
  - config.create_api_token_route
  - config.revoke_api_token_route
  - my_tokens.create
  - my_tokens.revoke
settings:
  - API_KEY
  - SELF_SERVICE_TOKENS_ENABLED
enabled_by:
---

# API token'larını yönetin {#manage-api-tokens}

Panelin API'sini çağıran her CI hattı ya da istemci için bir token oluşturun, neleri hangi projelerde yapabileceğini seçin ve artık gerekmediğinde geri alın.

## Başlamadan önce {#before-you-start}

- `admin` ve `sec_admin` rolleri **Entegrasyonlar › API token'ları** sayfasını açabilir, token üretebilir ve geri alabilir.
- Diğer roller sayfayı açamaz.

## API token'ı üretin {#generate-an-api-token}

1. **Entegrasyonlar › API token'ları** sayfasını açın.

    ![Token listesiyle API token yönetimi sayfası](../img/administration/api-tokens.png#only-light)
    ![Token listesiyle API token yönetimi sayfası](../img/administration/api-tokens-dark.png#only-dark)
2. **Yeni token üret** düğmesini seçin. **API token'ı üret** penceresi açılır.
3. Pencereyi doldurun:
    - **Token adı / istemci etiketi**: token'ı kullanacak hat ya da servis için bir etiket.
    - **İzin verilen kapsamlar**: `read` (ürünleri ve bulguları sorgula), `import` (tarama raporlarını yükle), `gate` (CI/CD politika kapısı kontrolü), `scan` (tarama başlat) ve `scan_logs` (runner terminal çıktısı). Başlangıçta `read`, `import` ve `gate` işaretlidir. Hiçbirini işaretlemezseniz token `read` alır.
    - **Token'ın işlem yaptığı projeler**: **Tüm projeler**'i işaretleyin ya da **Ürünler**, **Projeler** ya da ikisini seçin. Bir ürün, içindeki her projeyi ve sonradan oluşturulacak projeleri kapsar. **Tüm projeler** yalnızca `read`, `import` ve `gate` için geçerlidir: `scan` ve `scan_logs` için en az bir ürün ya da proje seçilmesi her zaman gerekir.
    - **Geçerlilik süresi (gün)**: isteğe bağlı. Boş bırakılırsa token'ın süresi dolmaz. Token'ı oluşturan kişiye, süre dolmadan 14 gün ve 1 gün önce e-posta gider.
4. **Token üret** düğmesini seçin.

Panel, projesi olmayan token'ı ve ürün ya da proje seçilmeden `scan` veya `scan_logs` verilen token'ı reddeder. Üretilen token denetim kaydına yazılır.

**SAST adımı için token.** Go ve .NET pipeline akışları Semgrep taramasını `scan` kapsamı olan bir token ile başlatır. Yukarıda anlatıldığı gibi üretin, başlangıçta işaretli kapsamların işaretini kaldırın (bu token'ın ayrıca rapor yüklemesi gerekiyorsa hariç), **İzin verilen kapsamlar** altında `scan` işaretleyin, pipeline'ın tarayabileceği Ürünleri ya da Projeleri seçin (kapsam en az birini gerektirir) ve ham token'ı CI/CD gizli bilgi deponuza SECOPS_SCAN_TOKEN GitLab değişkeni olarak kopyalayın.

## Ham token'ı güvenli şekilde saklayın {#store-the-token-safely}

Token oluşturulduktan sonra sayfanın üstünde token'ın tam değerini gösteren bir mesaj görünür:

- Yalnızca bir kez gösterilir. Panel yalnızca SHA-256 özetini saklar, bu yüzden token'ı yeniden gösteremez.
- Hemen CI/CD gizli bilgi deponuza kopyalayın.
- Kaybolan token kurtarılamaz: geri alın ve yenisini üretin.

## Token'ı API isteklerinde kullanın {#use-the-token-in-api-requests}

Token'ı şu başlıklardan biriyle gönderin:

- `X-API-Key: <token>`
- `Authorization: Bearer <token>`

### Kapsam ve proje denetimi {#scope-and-project-enforcement}

- **Kapsamlar**: token'ın sahip olmadığı bir kapsamı gerektiren istek, "Token missing required scope" ile başlayan bir mesajla HTTP 403 alır.
- **Projeler**: token yalnızca kendi projelerinde işlem yapar. Kendi projeleri dışındaki bir projeye içe aktarma HTTP 403 ile reddedilir; listeler ve yanıtlar token'ın dışındaki projeleri dışarıda bırakır, böylece adları açığa çıkmaz.
- Bilinmeyen ya da geri alınmış token'lar: HTTP 401. Aynı adresten tekrarlanan başarısız kimlik doğrulamaları sınırlanır; sonraki denemeler HTTP 429 alır.
- Hız sınırları: içe aktarmalar, içe aktarma ön kontrolleri ve tarama başlatmaları token başına sınırlıdır; sınırı aşan HTTP 429 alır.

### Token kullanımını izleme {#tracking-token-usage}

**Etkin ve geçmiş API token'ları** tablosu her token'ı listeler:

- **Token adı**.
- **Önek**: sırrı göstermeden token'ları ayırt etmek için token'ın ilk karakterleri.
- **Kapsamlar**.
- **Projeler**: **Tüm projeler**, ürünler ("(ürün)" işaretli) ve projeler. Hiçbiri yoksa **Proje yok** görünür; `scan` ya da `scan_logs` kapsamı olup projesi olmayan token'da "Tarama için proje gerekir; atanmış proje yok." uyarısı çıkar.
- **Oluşturan**, **Oluşturulma zamanı**: oluşturanı devre dışı bırakılmış etkin token'lar **Oluşturan devre dışı** rozeti taşır.
- **Son kullanım**: kimliği doğrulanan son isteğin zamanı; dakikada en çok bir kez güncellenir. Token hiç kullanılmadıysa **Hiç**.
- **Bitiş**: geçerlilik bitiş zamanı ya da süresi dolmayan token için **Süresiz**.
- **Durum**: **Etkin**, **Süresi doldu** ya da **Geri alındı**.

## Self-servis token'lar {#self-service-tokens}

Bir yönetici, güvenlik ekibi dışındaki kişilerin kendi token'larını oluşturmasına izin verebilir. **Self-servis API token'ları** (`SELF_SERVICE_TOKENS_ENABLED`) anahtarı bu sayfanın **Self-servis token'lar** bölümündedir. Başlangıçta kapalıdır ve yalnızca `admin` rolü değiştirir.

Anahtar açıkken:

- `po`, yetkisi olduğu Ürünler için token oluşturur. Böyle bir token Ürünün her projesini kapsar.
- Bir Projede developer, maintainer ya da owner erişimi olan kişi yalnızca o Proje için token oluşturur.
- Kişiler bunları profil sayfalarındaki **API token'larım** bölümünde ya da CI entegrasyon sihirbazındaki **Token oluştur** ile oluşturur.
- Self-servis token yalnızca `read`, `import`, `gate` ve `scan` taşır. Süresi her zaman dolar, en geç 365 gün sonra. Bir kişinin en fazla 5 etkin token'ı olur.
- Token'ı oluşturan kişi devre dışı bırakılınca ya da token'ın dayandığı rolü veya erişimi kaybedince token hemen çalışmaz olur.

Tabloda bu token'lar **Oluşturan** altında **Self-servis** olarak işaretlenir. Anahtarı kapattığınızda token'ları yalnızca yöneticiler oluşturur; daha önce oluşturulanlar süreleri dolana ya da geri alınana kadar çalışır.

## Token'ı geri alın {#revoke-a-token}

Hattı kullanımdan kalktığında ya da sır sızmış olabilirse token'ı geri alın:

1. **Entegrasyonlar › API token'ları** sayfasını açın.
2. Tabloda token'ı bulup **Geri al** düğmesini seçin.
3. Onay isteğini onaylayın.

Oluşturanı devre dışı bırakılmış etkin token'lar, kullanıcı yönetimi sayfasındaki (**Sistem yönetimi › Kullanıcı yönetimi**) karttan da tek tek ya da **Tümünü geri al (n)** ile geri alınabilir.

Token hemen **Geri alındı** olur ve onunla gelen istekler HTTP 401 alır. Geri alınan token yeniden etkinleştirilemez. Süresi dolan token da aynı şekilde reddedilir ve **Süresi doldu** olarak görünür.

## Kullanımdan kaldırılan ortak API anahtarı {#deprecated-shared-api-key}

**Eski ortak API anahtarı** ve **Kullanımdan kaldırıldı** etiketli **API anahtarı** (`API_KEY`) ayarı **Ayarlar › Uygulama** sayfasında, **Genel** bölümündedir.

- Ortak anahtar kullanımdan kaldırılmıştır ve kaldırılacaktır.
- Yalnızca `read`, `import` ve `gate` verir, her projede. Tarama başlatamaz ya da tarama günlüklerini okuyamaz; bu istekler HTTP 403 ve kapsamlı bir token oluşturmayı söyleyen bir mesaj alır.
- Ortak anahtarın doğruladığı her istek kaydedilir; böylece ayarı boşaltmadan önce bir istemcinin anahtarı hâlâ gönderip göndermediğini görebilirsiniz. Panel böyle her istek için bir kullanımdan kaldırma uyarısı günlüğe yazar. Ayrıca `legacy_api_key_used` aksiyonuyla bir denetim kaydı girdisi yazar; **Aksiyon** filtresi bunu "Legacy Api Key Used" olarak listeler. Girdi, her uygulama işlemi için saatte en fazla bir kez yazılır; bu yüzden bir saat içinde birden fazla girdi görünebilir. Ayrıntısı, o işlemde anahtarın son girdiden bu yana kaç isteği doğruladığını ve sonuncusunun hangi yolu çağırdığını söyler. Aktör `legacy-api_key` token'ıdır, hedef türü `api_key`'dir. Ne anahtar ne de bir istek başlığı yazılır.
- Boş bırakın ve her istemciye kendi token'ını verin.

## Ayrıca bakın {#see-also}

- [Kullanıcıları ve kimlik doğrulamayı yönetin](users-and-authentication.md)
- [Ayarlar referansı](settings.md)
- [Taramaları içeri alma](../scans/getting-scans-in.md)
