---
title: Kullanıcıları ve kimlik doğrulamayı yönetmek
type: how-to
audience: [admin, sec_admin]
verified: 0.9.9
updated: 2026-11-21
endpoints:
  - config.users
  - config.settings
settings:
  - KEYCLOAK_URL
  - KEYCLOAK_REALM
  - KEYCLOAK_CLIENT_ID
  - KEYCLOAK_CLIENT_SECRET
  - KEYCLOAK_IDP_HINT
  - KEYCLOAK_MANAGER_GROUP
enabled_by:
---

# Kullanıcıları ve kimlik doğrulamayı yönetmek {#manage-users-and-authentication}

Kullanıcı hesaplarını yönetin, uygulama rollerini atayın, Keycloak bağlantısını kurun ve giriş düğmesinin nereye gideceğini seçin.

## Başlamadan önce {#before-you-start}

- Yöneticiler ve güvenlik yöneticileri (`admin`, `sec_admin`) **Kullanıcı yönetimi** ve **Kimlik doğrulama** sayfalarını açabilir. Kullanıcı eklemek, parola sıfırlamak, rol değiştirmek, hesap devre dışı bırakmak, Keycloak ayarlarını kaydetmek ve **Bağlantıyı test et** yalnız `admin` içindir.
- Keycloak sunucusu panele erişilebilir durumda olmalıdır. Panelin kullandığı Keycloak istemcisine ait servis hesabı, yönetim API'si üzerinden kullanıcı oluşturabilmek ve parola sıfırlayabilmek için Keycloak'taki `realm-management` istemcisinden `manage-users` rolüne sahip olmalıdır.

## Kullanıcı yönetimi {#user-management}

Gezinme çubuğundan **Sistem yönetimi › Kullanıcı yönetimi** sayfasını açın.

![Kullanıcı listesi, rolleri ve durumlarıyla kullanıcı yönetimi sayfası](../img/administration/users.png#only-light)
![Kullanıcı listesi, rolleri ve durumlarıyla kullanıcı yönetimi sayfası](../img/administration/users-dark.png#only-dark)

Kullanıcı tablosu kayıtlı her kullanıcıyı adı, e-posta adresi, uygulama rolü (**Yönetici**, **Güvenlik yöneticisi**, **Ürün sahibi**, **Müdür** ya da **Kullanıcı**) ve **Son giriş** ile listeler. Bir kişinin adına tıklamak onun profil genel bakışını açar (kimlik kartı, erişim, son etkinlik ve karne); bkz. [Profil ve Yenilikler](../you/my-preferences.md#admin-view).

Panel, Keycloak üzerindeki güncel kullanıcı bilgilerini ve grup üyeliklerini okumak için her 15 dakikada bir arka plan eşitleme görevi çalıştırır.

## Kullanıcı oluşturma {#creating-a-user}

Keycloak'ta yeni bir hesap açın ve hesaba panel erişimi verin:

1. **Sistem yönetimi › Kullanıcı yönetimi** sayfasında **Kullanıcı ekle** düğmesini seçin.
2. Kişinin **E-posta** adresini ve tam adını (**Ad**) girin.
3. Başlangıç rolünü (**Rol**) belirleyin: **Kullanıcı**, **Ürün sahibi**, **Müdür**, **Güvenlik yöneticisi** ya da **Yönetici**.
4. İlk girişte çok faktörlü kimlik doğrulama kurulumunu zorunlu kılmak için **OTP kurulumu zorunlu** seçeneğini işaretleyin.
5. **Kullanıcı oluştur** düğmesini seçin.

Panel, hesabı açmak için Keycloak yönetim API'sini çağırır:

- Kriptografik olarak güvenli rastgele bir **Geçici parola** (büyük/küçük harf, rakam ve sembol içeren 20 karakter) üretilir.
- Geçici parola ekranda tek seferlik bir uyarı kartında gösterilir. Bu parolayı kopyalayın ve kullanıcıya güvenli bir kanal üzerinden iletin. Parola veritabanında saklanmaz, tarayıcı oturumunda tutulmaz ve günlüklere yazılmaz; sayfadan ayrıldığınızda ya da sayfayı yenilediğinizde yeniden görüntülenemez.
- Keycloak üzerinde bu e-posta adresiyle kayıtlı bir hesap zaten varsa, o hesap mevcut parolasını koruyarak seçilen rolle doğrudan panele bağlanır.
- Rol değişikliğinin denetimleri burada da geçerlidir. Mevcut hesap panelin yönetmediği bir rol grubunda da yer alıyorsa ya da rol grubu adı belirsizse hiçbir şey oluşturulmaz ya da değiştirilmez ve sayfa nedenini söyler. Yeni bir hesabın Keycloak grupları seçtiğiniz rolden farklı bir rol veriyorsa (örneğin bir realm varsayılan grubu aracılığıyla) hesap yeniden silinir ve burada hiçbir şey oluşturulmaz. Kullanıcı ekleme işleminin denetim kayıtlarında işlemi yapan kişi olarak siz görünürsünüz.

## Parola sıfırlama {#resetting-a-password}

Mevcut bir kullanıcı hesabı için yeni bir geçici parola tanımlayın:

1. **Sistem yönetimi › Kullanıcı yönetimi** sayfasında ilgili kullanıcı satırını bulun ve **Parolayı sıfırla** düğmesini seçin.
2. Açılan onay penceresinde, kullanıcının bir sonraki girişinde tek kullanımlık parola uygulaması tanımlamasını istemek için isteğe bağlı olarak **OTP kurulumu zorunlu** seçeneğini işaretleyin.
3. İşlemi onaylamak için **Parolayı sıfırla** düğmesini seçin.

Keycloak kullanıcının geçerli parolasını anında geçersiz kılar:

- Yeni bir **Geçici parola** üretilir ve ekranda tek seferlik gösterilir. Parolayı güvenli bir iletişim kanalıyla kullanıcıya iletin.
- Keycloak, kullanıcının bir sonraki girişinde yeni ve kalıcı bir parola belirlemesini zorunlu tutar.
- Sıfırlama işlemini gerçekleştiren yönetici denetim kaydına işlenir.

## Rol güncelleme ve hesap devre dışı bırakma {#updating-roles-and-deactivating-accounts}

Kullanıcı tablosundan uygulama rollerini değiştirin ya da erişimi kaldırın:

- Etkin bir kullanıcının rolünü değiştirmek için ilgili satırda rolü seçin: **Kullanıcı**, **Ürün sahibi**, **Müdür**, **Güvenlik yöneticisi** ya da **Yönetici**, sonra **Uygula** düğmesini seçin. **Yönetici** rolü verirken sayfa onay ister. Panel önce hesabı Keycloak'ta rolün grubuna taşır, sonra rolü kaydeder; Keycloak reddederse rol değişmez.
- Rol grupları başka bir grubun altında olabilir (örneğin `/Dashboard/admin`). Rol değişikliği önce kişinin Keycloak gruplarını okur ve yalnızca panelin kendi rol gruplarını değiştirir: oturum açmanın `admin`, `sec-admin`, `security-admin`, `product-owner` ve müdür grubu için okuduğu gruplar. Kişi, uç adı böyle bir ad olan başka bir grupta da yer alıyorsa (örneğin `/GitLab/admin`), Keycloak'a hiçbir şey yazılmaz ve rol değişmez. Sayfa bu grup yollarını gösterir, denetim kaydına `role_change_unverified` kaydı düşer. Kişiyi Keycloak'ta o gruptan çıkarın ya da grubu yeniden adlandırın, sonra rolü yeniden değiştirin.
- Değişiklikten sonra panel kişinin Keycloak gruplarını yeniden okur. Rol, yalnızca oturum açmanın kuralı bu gruplardan sizin seçtiğiniz rolü veriyorsa burada kaydedilir. Aksi halde sayfa grupların hangi rolü verdiğini söyler, buradaki rol değişmez ve bir `role_change_unverified` kaydı kişiyi, istenen rolü, grupların verdiği rolü ve rol grubu yollarını yazar.
- Bir rol grubu adı başka grupların altında birden fazla yerde varsa (örneğin `/A/admin` ve `/B/admin`) ve bu adda üst düzey bir grup yoksa panel hangisini kullanacağını bilemez. Değişiklik reddedilir ve sayfa grubu ile en fazla üç yolunu adıyla gösterir. Birini bırakın ya da grubu üst düzeyde oluşturun ve yeniden deneyin.
- Keycloak'a giden bir rol değişikliğinden sonra sayfa bir not ekler: her 15 dakikada bir çalışan Keycloak eşitlemesi buradaki rolleri Keycloak gruplarına göre ayarlar.
- Kullanıcı erişimini askıya almak için satırdaki **Devre dışı bırak** düğmesini seçin. Bu işlem kendi onayını ister ve rol değişikliğinden ayrıdır.

Bir hesap devre dışı bırakıldığında:

- Yerel veritabanında kullanıcı rolü `deactivated` durumuna geçer.
- Bu adım kişinin açık Keycloak oturumunu kapatmaz. Bir sonraki giriş denemesi reddedilir ve o girişin Keycloak oturumu hemen sonlandırılır.
- Bu hesabın sonraki giriş denemeleri geri çağırma adımında reddedilir ve uygulama oturumu açılmaz. Denetim kaydına engellenen giriş denemesi işlenir.
- Kişinin etkin API token'ları çalışmaya devam eder; yalnız self-servis token'lar (bkz. [API token'ları](api-tokens.md#self-service-tokens)) bunun dışındadır: böyle bir token yalnız oluşturanın, token'ın oluşturulduğu erişimi taşıdığı sürece kabul edilir, bu yüzden hesap devre dışı bırakılınca çalışmaz olur. Sayfa sayıyı uyarır ve "Devre dışı bırakılmış kullanıcıların oluşturduğu API token'ları hâlâ çalışıyor" kartında tek tek **Geri al** ya da **Tümünü geri al (n)** sunar.
- Devre dışı bırakılmış bir hesap ekibe eklenemez ve hesaba Proje veya Ürün erişimi verilemez.
- Devre dışı bırakılmış bir hesap, satırda etkin rollerden biri (**Kullanıcı**, **Ürün sahibi**, **Müdür**, **Güvenlik yöneticisi** ya da **Yönetici**) seçilip **Uygula** düğmesine basılarak her zaman yeniden etkinleştirilebilir.

## Keycloak grup eşleme {#keycloak-group-mapping}

Uygulama rolleri, kullanıcının Keycloak grup yollarının son parçasından (uç grup adı) otomatik olarak eşlenir:

- `admin` grubu (örneğin `/admin` ya da `/Dashboard/admin`) `admin` rolünü tanımlar.
- `sec-admin` ya da `security-admin` grubu `sec_admin` rolünü tanımlar.
- `product-owner` grubu `po` rolünü tanımlar.
- **Müdür grubu** (`KEYCLOAK_MANAGER_GROUP`, varsayılan `manager`) ayarında adı verilen grup salt okunur `manager` rolünü tanımlar.
- Eşleşmeyen diğer gruplar ya da hiçbir gruba atanmamış kullanıcılar varsayılan olarak `user` rolünü alır.

Bir kullanıcı birden fazla gruba üye olduğunda öncelik sırası uygulanır: `admin` rolü `sec_admin` rolünden, o `manager` rolünden, o `po` rolünden, o da `user` rolünden önce gelir. Grup eşlemeleri hem oturum açma sırasında token işlenirken hem de 15 dakikalık arka plan eşitleme görevinde değerlendirilir.

## Hesap yaşam döngüsü ve e-posta doğrulama {#account-lifecycle-and-email-verification}

Panel her kişi için tek hesap tutar ve hesabın kimliğini hiç değiştirmez:

- Kişinin kimliği, normalleştirilmiş e-posta adresine bağlıdır.
- Keycloak'ta bir hesap yeniden oluşturulduğunda ya da hesabın Keycloak subject kimliği değiştiğinde ve token doğrulanmış bir e-posta adresi taşıyorsa (`email_verified` true), panel hesabı yeni subject'e giriş sırasında ya da arka plan eşitlemesinde bağlar ve bir denetim kaydı yazar.
- E-posta adresi, farklı bir Keycloak subject'e bağlı mevcut bir hesapla eşleşiyor ve adres doğrulanmamışsa (`email_verified` false veya eksik), panel hesap ele geçirmeyi önlemek için girişi reddeder ve Keycloak oturumunu hemen sonlandırır.
- Doğrulanmamış e-posta engelini kaldırmak için adresin Keycloak üzerinde doğrulanmış olarak işaretlenmesi gerekir; sonraki giriş denemesinde hesap bağı başarıyla güncellenir.
- Bir adresi doğrulamak, o adrese sahip Keycloak kimliğinin o kişi olduğuna sizin karar verdiğiniz anlamına gelir. O kimliğin bir sonraki girişinde ya da bir sonraki arka plan eşitlemesinde panel hesabı ona geçer: hesabın rolü kimliğin gruplarını izler, girişte hesap kimliğin adını da alır.

## Kimlik doğrulama ayarları {#authentication-settings}

Tek oturum açma parametrelerini ve Keycloak realm bağlantısını yapılandırın:

![Keycloak alanlarıyla kimlik doğrulama ve SSO ayarları](../img/administration/auth-settings.png#only-light)
![Keycloak alanlarıyla kimlik doğrulama ve SSO ayarları](../img/administration/auth-settings-dark.png#only-dark)

1. Gezinme çubuğundan **Sistem yönetimi › Kimlik doğrulama** sayfasını açın.
2. **Keycloak** bölümünde bağlantıyı ayarlayın (yalnız `admin`):
    - **Keycloak sunucu URL'si** (`KEYCLOAK_URL`): Keycloak sunucusunun temel adresi.
    - **Keycloak realm adı** (`KEYCLOAK_REALM`): panelin kullanıcılarını barındıran realm.
    - **Keycloak istemci kimliği** (`KEYCLOAK_CLIENT_ID`): panel için oluşturulan OpenID Connect istemcisi.
    - **Keycloak istemci gizli anahtarı** (`KEYCLOAK_CLIENT_SECRET`): Keycloak'un ürettiği istemci gizli anahtarı.

## Keycloak bağlantısını test etme {#testing-keycloak-connection}

Panel sunucusunun Keycloak ile iletişim kurabildiğini doğrulayın:

1. **Sistem yönetimi › Kimlik doğrulama** sayfasında **Keycloak** bölümüne gidin.
2. **Bağlantıyı test et** düğmesini seçin (yalnız `admin`).

Panel arka planda realm'in OpenID Connect keşif uç noktasına (`/.well-known/openid-configuration`) istek gönderir. Başarılı yanıt, sunucu adresinin ve realm adının doğru ve erişilebilir olduğunu gösterir. Başarısız bir test Keycloak'un döndürdüğü durumu yazar; özel ya da dahili bir adres hiçbir istek gönderilmeden reddedilir.

## Kimlik sağlayıcı yönlendirmesi {#identity-provider-redirect}

Kişileri doğrudan kuruluşunuzun kimlik sağlayıcısına gönderin:

1. **Sistem yönetimi › Kimlik doğrulama** sayfasında **Giriş sayfası** bölümüne gidin.
2. **Devam et için kimlik sağlayıcı** (`KEYCLOAK_IDP_HINT`, varsayılan boş, yalnız `admin`) alanına, Keycloak'ta tanımlı kimlik sağlayıcının alias'ını yazın.

Bu alan doldurulduğunda, giriş sayfasında **Devam et** düğmesine basıldığında `kc_idp_hint` parametresi aktarılır ve kullanıcı Keycloak formunu görmeden doğrudan kurumsal kimlik sağlayıcısına yönlendirilir. Yerel parola ile giriş yapması gereken ya da acil durum erişimi kullanacak yöneticiler, giriş sayfasındaki **Diğer giriş seçenekleri** bağlantısını seçerek standart Keycloak giriş formuna her zaman ulaşabilir.

## Müdür grubu {#the-manager-group}

Salt okunur **Müdür** rolü, adını sizin seçtiğiniz bir Keycloak grubundan gelir:

1. **Sistem yönetimi › Kimlik doğrulama** sayfasında **Giriş sayfası** bölümüne gidin.
2. **Müdür grubu** (`KEYCLOAK_MANAGER_GROUP`, varsayılan `manager`, yalnız `admin`) alanına grubun Keycloak'taki adını yazın: yol olmadan tek bir ad. Harf, rakam, `.`, `_` ve `-` kabul edilir; başka bir rolün grubunun adı (`admin`, `sec-admin`, `security-admin`, `product-owner`) reddedilir.

Grubu önce Keycloak'ta oluşturun. Adını yalnız burada değiştirir, Keycloak'ta değiştirmezseniz üyeleri bir sonraki girişlerinde ya da 15 dakika içinde **Kullanıcı** olur. Müdür her projeyi görür ve hiçbir şeyi değiştirmez; bkz. [Roller ve erişim](../start/roles-and-access.md). Müdür ayar sayfalarını okumak için açabilir; her alan düzenleme denetimi olmadan gösterilir.

## Ayrıca bakın {#see-also}

- [Giriş ve ilk bakış](../start/sign-in-and-first-look.md)
