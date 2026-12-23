---
title: Görünüm ve marka, varsayılan dil ve sayfa ipuçları
type: how-to
audience: [admin, sec_admin]
verified: 0.9.13
updated: 2026-12-23
endpoints:
  - config.settings
  - branding.get_logo
  - branding.get_favicon
  - branding.upload_logo
  - branding.upload_favicon
  - branding.favicon_from_logo
  - branding.reset_logo
  - branding.reset_favicon
settings:
  - SITE_NAME
  - HEADER_TEXT
  - FOOTER_TEXT
  - SOURCE_CODE_URL
  - WEBSITE_URL
  - DEFAULT_LOCALE
  - HINTS_ENABLED
  - HINTS_DEFAULT_FREQUENCY
enabled_by:
---

# Görünüm ve marka, varsayılan dil ve sayfa ipuçları {#instance-branding-language-and-hints}

Kurum markanızı, özel logolarınızı, duyuru bantlarını, varsayılan arayüz dilini ve kurulum genelindeki sayfa ipuçlarını yapılandırın.

## Başlamadan önce {#before-you-start}

- **Sistem yönetimi › Görünüm ve marka** sayfasını yalnız `admin` açar ve bu sayfadaki ayarları yalnız `admin` değiştirir. Güvenlik yöneticisi (`sec_admin`) **Ayarlar › Uygulama** sayfasını açıp varsayılan dil ve ipucu ayarlarını görebilir, ancak değiştiremez. Diğer roller bu sayfaları açamaz.

## Görünüm ve markayı özelleştirme {#instance-branding}

Bu sayfada site adını belirler, üst bant ve alt bilgi metni ekler, logo ve favicon yüklersiniz.

![Genel sekmesi ve site adı alanıyla Görünüm ve marka ayarları](../img/administration/branding.png#only-light)
![Genel sekmesi ve site adı alanıyla Görünüm ve marka ayarları](../img/administration/branding-dark.png#only-dark)

### Site adı ve duyuru bantlarını ayarlama {#site-name-and-banners}

1. **Sistem yönetimi › Görünüm ve marka** sayfasını açın.
2. **Sistem yönetimi › Görünüm ve marka › Genel › Site adı** (`SITE_NAME`, varsayılan boş) ayarını güncelleyin. Bu ad tarayıcı başlığında, kenar çubuğunun üstünde, alt bilgideki telif satırında, giriş sayfasında ve panelin gönderdiği e-postalarda görünür. Boş bırakılırsa yerleşik varsayılan ad kullanılır.
3. **Sistem yönetimi › Görünüm ve marka › Duyuru bantları** bölümünde bant metinlerini yapılandırın:
    - **Üst bant** (`HEADER_TEXT`, varsayılan boş): Tüm panel sayfalarının en üstünde bilgilendirme bandı olarak gösterilecek Markdown metnini girin.
    - **Alt bilgi metni** (`FOOTER_TEXT`, varsayılan boş): Tüm panel sayfalarının en altında telif bildirimlerinin üzerinde gösterilecek Markdown metnini girin.
4. **Değişiklikleri kaydet** düğmesini seçin.

Bant içerikleri, görüntülenmeden önce güvenli olmayan HTML ve komut dosyalarını temizlemek amacıyla otomatik olarak filtreden geçirilir.

### Birden çok bölümü olan sayfayı kaydetme {#unsaved-changes}

Bir ayar sayfasında ayrı ayrı kaydedilen birkaç kısım olabilir: kendi **Değişiklikleri kaydet** çubuğu olan üstteki alanlar ve her biri kendi **Değişiklikleri kaydet** düğmesine sahip alttaki bölümler. Bir kısımda kaydedilmemiş değişiklik varken başka birinin düğmesine basarsanız henüz hiçbir şey gönderilmez; sayfanın altındaki çubuk hangi değişikliklerin kaydedilmediğini söyler. Değişiklikleri korumak için **Değişiklikleri kaydet**'e (birden çok kısımda değişiklik varsa **Tümünü kaydet**'e), onları bırakıp devam etmek için **Kaydetmeden devam et**'e, sayfada kalmak için **İptal**'e tıklayın.

### Logo ve favicon yükleme {#uploading-logo-and-favicon}

Panel logoyu ve favicon'u veritabanında saklar; böylece panelin her kopyası aynı görselleri gösterir.

1. **Sistem yönetimi › Görünüm ve marka** sayfasını açın.
2. **Görsel öğeler** kartlarını bulun:
    - **Özel logo**: **Logo yükle** düğmesini seçin. En çok 300 KB boyutunda PNG, JPEG, ICO, WEBP veya GIF biçiminde bir görsel dosyası belirleyin. Yüklenen logo, kenar çubuğundaki ve giriş sayfasındaki varsayılan simgenin yerini alır. Henüz favicon yüklenmemişse panel bu logodan bir favicon da üretir. Kendi yüklediğiniz favicon, logo yüklemesiyle hiçbir zaman değiştirilmez.
    - **Özel favicon**: **Favicon yükle** düğmesini seçin ve en çok 100 KB boyutunda ICO, PNG, GIF ya da WEBP dosyası seçin. Özel bir logo varsa **Logodan üret** düğmesi bunun yerine logodan 16, 32 ve 48 piksellik bir favicon üretir.
3. Tarayıcılar logoyu ve favicon'u bir saate kadar saklar; bu yüzden bir değişiklik ya da sıfırlama açık bir tarayıcıda o kadar geç görünebilir.

### Görsel öğeleri sıfırlama {#resetting-assets}

Görsel öğeleri varsayılan sistem simgelerine döndürmek için:

1. **Görsel öğeler** altında, logo ya da favicon kartındaki **Sıfırla** düğmesini seçin (yalnız özel bir görsel varken görünür).
2. Onay penceresinde **Varsayılana sıfırla** düğmesini seçin. Özel görsel kaldırılır ve varsayılan simge yeniden kullanılır.

Tarayıcılar logoyu ve favicon'u bir saate kadar saklar; bu yüzden bir sıfırlama açık bir tarayıcıda o kadar geç görünebilir.

## Lisans, kaynak kod ve web sitesi bağlantıları {#source-code-link}

Ürün özgür yazılımdır ve GNU Affero Genel Kamu Lisansı sürüm 3 (AGPL-3.0) ile lisanslıdır. Bu lisans, paneli ağ üzerinden kullanan herkese, kullandığı sürümün kaynak koduna erişme hakkı tanır. Bu nedenle, kurulumun kaynağı için bir adresi varsa sayfanın alt bilgisinde lisans belirtilir ve **Kaynak kod** bağlantısı görünür.

Bağlantı varsayılan olarak çalıştırdığınız sürümün içinde bulunan adrese gider. Değiştirilmiş bir sürüm çalıştırıyorsanız bağlantıyı kendi kaynağınıza yöneltin:

1. **Sistem yönetimi › Görünüm ve marka** sayfasını açın.
2. **Sistem yönetimi › Görünüm ve marka › Bağlantılar** bölümünde **Kaynak kod adresi** (`SOURCE_CODE_URL`, varsayılan boş) alanına adresi girin. Adres http ya da https olmalıdır; örneğin çatalınızın (fork) sayfası.
3. **Değişiklikleri kaydet** düğmesini seçin.

Alanın yanındaki **Sıfırla** düğmesi yerleşik adresi geri getirir. Yerleşik adresi olmayan bir sürüm, siz bir adres girene kadar lisans satırını da bağlantıyı da göstermez. Giriş sayfasında kaynak kod bağlantısı yer almaz.

### Web sitesi bağlantısı {#website-link}

Panel; üst çubukta yardım düğmesinin yanında, sayfanın alt bilgisinde ve giriş sayfasında ürünün web sitesine bağlantı verir. Bağlantıda site adınız yazar (dar ekranda üst çubukta yalnız bir simge görünür) ve bağlantı yeni sekmede açılır. Panelin kendisi o web sitesine hiçbir şey göndermez.

Bağlantıyı başka bir adrese, örneğin güvenlik ekibinizin sayfasına yöneltmek için:

1. **Sistem yönetimi › Görünüm ve marka** sayfasını açın.
2. **Sistem yönetimi › Görünüm ve marka › Bağlantılar** bölümünde **Web sitesi adresi** (`WEBSITE_URL`, varsayılan boş) alanına adresi girin. Adres http ya da https olmalıdır.
3. **Değişiklikleri kaydet**'e tıklayın.

Boş alan, çalıştırdığınız sürümün içinde bulunan adres demektir; alanın yanındaki **Sıfırla** ona döner. Yerleşik adresi olmayan bir sürüm, siz bir adres girene kadar web sitesi bağlantısı göstermez.

## Varsayılan dili ayarlama {#default-language}

Panel; Türkçe ve İngilizce arayüz yerelleştirmelerini destekler.

1. **Ayarlar › Uygulama** sayfasını açın.
2. **Ayarlar › Uygulama › Genel › Varsayılan dil** (`DEFAULT_LOCALE`, varsayılan English) ayarını bulun.
3. English ya da Türkçe seçin.
4. **Değişiklikleri kaydet** düğmesini seçin.

Seçilen varsayılan dil; giriş sayfası, sistem e-postaları ve henüz kişisel dil tercihi belirlememiş kullanıcılar için geçerli olur. Oturum açmış kullanıcılar kendi dillerini kenar çubuğunun altındaki **Dil** düğmesinden yine de seçebilir.

## Sayfa ipuçlarını yönetme {#page-hints}

Bağlamsal ipuçları, ilgili sayfalarda panel özelliklerini tanıtır. Yöneticiler ipucu görünürlüğünü kurulum genelinde düzenleyebilir:

1. **Ayarlar › Uygulama** sayfasını açın.
2. **Ayarlar › Uygulama › İpuçları** bölümünde şunları ayarlayın:
    - **Sayfa ipuçları** (`HINTS_ENABLED`, varsayılan açık): Kapatıldığında, bireysel kullanıcı tercihleri ne olursa olsun tüm kullanıcılar için sayfa ipuçları kurulum genelinde tamamen gizlenir.
    - **Varsayılan ipucu sıklığı** (`HINTS_DEFAULT_FREQUENCY`, varsayılan **Günde en fazla bir kez**): sıklık seçmemiş bir kullanıcının ipucu görme sıklığı — **Günde en fazla bir kez**, **Haftada en fazla bir kez** ya da **Her girişte bir kez**.
3. **Değişiklikleri kaydet** düğmesini seçin.

## Ayrıca bakın {#see-also}

- [Kullanıcıları ve kimlik doğrulamayı yönetme](users-and-authentication.md)
- [Profil ve Yenilikler](../you/my-preferences.md)
