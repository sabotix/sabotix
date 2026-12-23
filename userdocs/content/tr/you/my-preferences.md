---
title: Profil ve Yenilikler
type: how-to
audience: [everyone]
verified: 0.9.13
updated: 2026-12-22
endpoints:
  - profile.index
  - preferences.index
  - whats_new.page
settings:
  - HINTS_ENABLED
  - DEFAULT_LOCALE
enabled_by:
---

# Profil ve Yenilikler {#profile-and-whats-new}

Dilinizi ve temanızı seçin, hangi sayfa ipuçlarını ve rapor e-postalarını alacağınıza karar verin, her sürümde nelerin değiştiğini okuyun.

## Başlamadan önce {#before-you-start}

- Kişisel tercihler yalnızca kendi oturum açmış hesabınız için geçerlidir. Kurulum genelindeki varsayılanları değiştirmez ve diğer kullanıcıları etkilemez.
- Bir `admin`, ipuçlarını herkes için **Ayarlar › Uygulama › Sayfa ipuçları** (`HINTS_ENABLED`, varsayılan açık) ayarından kapatabilir; dil seçmemiş kişiler için dili **Ayarlar › Uygulama › Varsayılan dil** (`DEFAULT_LOCALE`, varsayılan İngilizce) ayarından belirler. İpuçları herkes için kapalıyken kendi ipucu seçimleriniz saklanır ama etkisi olmaz.

## Profiliniz {#profile}

Kenar çubuğunun altındaki **Profil** düğmesini (kişi simgesi) seçin. Solda bir kimlik kartı adınızı, e-posta adresinizi ve rolünüzü, ilk ve son oturum açma zamanınızı, ekiplerinizi, ulaşabildiğiniz Ürün ve Proje sayısını ve bir **Güvenlik karnesi** bağlantısını gösterir. Sağda beş sekme gerisini taşır: **Genel bakış**, **Karne**, **Tercihler**, **API anahtarları** (yalnız anahtar oluşturabiliyorsanız) ve **Güvenlik**. `/profile/#hints` gibi bir bağlantı, o bölümü taşıyan sekmeyi açar.

### Genel bakış {#overview}

**Genel bakış** sekmesi kendi işinizin bir resmidir:

- **Açık işim** atandığınız Projelerdeki açık bulguları ciddiyete göre, kaçının SLA'sını aştığını, kararınızı bekleyen risk kabullerini ve size atanmış inceleme vakalarını sayar. Her sayı arkasındaki listeye bağlanır.
- **Katkılarım** son 30 günde (büyük sayı) ve son 90 günde (küçük sayı) yaptıklarınızı sayar: triyaj kararları, yanlış pozitifler, istenen ve onaylanan risk kabulleri, notlar, açılan issue'lar ve başlatılan taramalar.
- **Etkinlik** son 12 aydaki günlük işlemlerinizin takvimidir. Her gün kendi metniyle bir hücredir; ekran okuyucu takvimi tablo olarak okur. Oturum açmak ve kendi tercihlerinizi değiştirmek sayılmaz.
- **Son işlemler** son 20 işleminizi en yenisi üstte listeler; erişiminiz varsa her biri bulgusuna, risk kabulüne, taramasına veya Projesine bağlanır. Açamadığınız hedef düz yazı görünür.
- **Hesap** erişiminiz olan Ürünleri ve Projeleri seviyenizle, ayrıca ekiplerinizi ve her birindeki rolünüzü gösterir. Salt okunurdur: adınız ve e-postanız oturum açtığınız yerden gelir, rolünüzü ve erişiminizi bir yönetici belirler. Uzun listelerde ilk kayıtlar ve **ve N tane daha** görünür.

### Karne {#scorecard}

**Karne** sekmesi, eskiden ayrı bir sayfa olan (**Geliştirici profilleri**) güvenlik karnesidir. Doğrudan, bir ekip ya da bir Ürün üzerinden geliştirici erişiminiz veya daha yükseği olan Projeleri kapsar:

- **Güvenlik derecesi**, Proje sayısı, Kritik, Yüksek ve etkin bulgu sayıları, **SLA ihlalleri**, **Uyum** ve **Giderme oranı**.
- Kritik, Yüksek ve etkin çizgileriyle **Zafiyet eğilimi (12 hafta)** grafiği.
- Her Projenin derecesi, sayıları, oranı, eğilimi ve son taraması ile bir **Görüntüle** düğmesi olan **Atanmış projeler** tablosu.

Geliştirme dışı işaretli Projeler tabloda listelenir ama üstteki sayılara katılmaz. Kimlik kartındaki **Güvenlik karnesi** bağlantısı bu sekmeyi açar; örneğin sıralamadaki bir isimden gelen eski bir `/developer/<id>` bağlantısı da onu açar.

### Tercihler, API anahtarları ve Güvenlik {#tabs}

- **Tercihler** aşağıda anlatılan **Dil**, **Rapor e-postaları** ve **İpuçları** bölümlerini taşır. Eskiden ayrı bir Tercihlerim sayfasındaydılar; eski adres artık Profilinizi açar.
- **API anahtarları** bir yönetici izin verdiğinde kendi anahtarlarınızı oluşturup iptal ettiğiniz yerdir.
- **Güvenlik** tek bir düğme içerir: **Parolayı, iki adımlı doğrulamayı ve oturumları değiştir**. Düğme hesap konsolunuzu yeni sekmede açar. Panonun kendi parola ya da e-posta alanı yoktur. Kurumunuzun dizini ya da bir çoklu oturum açma hizmeti gibi başka bir sağlayıcıyla oturum açıyorsanız parolanız orada yönetilir.

### Başka bir kişinin profilini açmak (admin ve sec_admin) {#admin-view}

Bir `admin` ya da `sec_admin` herkesin Profilini açabilir: **Kullanıcı yönetimi** sayfasında kişinin adını ya da **Geliştirici profilleri** sayfasında **Profili görüntüle**'yi seçin. Sayfa kimlik kartını, **Genel bakış**'ı ve **Karne**'yi (sekme olmadığı için Genel bakış'ın altında bir bölüm), kimin profili olduğunu söyleyen bir bandın altında gösterir. **Tercihler**, **API anahtarları** ve **Güvenlik** kişiye aittir ve gösterilmez; hesap konsolu bağlantısı da yoktur. Akıştaki bağlantılar sizin kendi erişiminize göre çalışır; kendi listelerinizi açan sayılar (Kuyruğum, onaylar) bağlantısız gösterilir.

Başka bir kişinin profilini açmak denetim kaydına `profile_viewed` olarak, aktör siz ve hedef kişi olacak şekilde yazılır ve diğer denetim satırları gibi SIEM'e gider. Kendi profilinizi bu yolla açmak sizi Profilinize götürür ve kayıt yazmaz. Bunun dışındaki herkes, `manager` dahil, bilinmeyen bir kişiyle aynı "bulunamadı" sayfasını görür.

## Arayüz dili {#interface-language}

Hiç dil seçmemiş bir kullanıcıya ilk girişte **Dilinizi seçin** penceresi çıkar ve tarayıcısının dili önceden seçilidir. **Şimdi değil** seçeneği hiçbir şey kaydetmez ve bir sonraki girişte yeniden sorar. Menüden **Varsayılan** seçmek de bir sonraki girişte bu pencereyi geri getirir.

Panel arayüz dilini dilediğiniz zaman, Profilinizin **Dil** bölümünden ya da şöyle değiştirebilirsiniz:

1. Kenar çubuğunun altında adınızın yanındaki **Dil** düğmesini seçin.
2. İstediğiniz dil seçeneğini belirleyin:
    - **Varsayılan (English)**: yöneticinin belirlediği varsayılan dili (`DEFAULT_LOCALE`) kullanır. Parantez içindeki ad o dildir.
    - English: Tüm sayfaları, bildirimleri ve menüleri İngilizce görüntüler.
    - Türkçe: Tüm panel arayüzünü Türkçe görüntüler.

Dil seçiminiz kullanıcı profilinize kalıcı olarak kaydedilir; farklı tarayıcılarda ve cihazlarda oturum açtığınızda korunur.

## Tema modu {#theme-mode}

Açık ve koyu tema arasında geçiş yapın:

1. Üst çubukta **Koyu temaya geç** düğmesini seçin.
2. Geri dönmek için **Açık temaya geç** düğmesini seçin.

Tema tercihi tarayıcınızın yerel depolama alanında saklanır ve sayfayı yenilemeye gerek kalmadan anında tüm ekranlara uygulanır.

## Sayfa ipuçları {#page-hints}

İpucu, bulunduğunuz sayfada görünen küçük bir karttır. Bir kullanım örneğini, bir uç durumu ya da bir çözümü anlatır:

1. Kenar çubuğunun altındaki **Profil** düğmesini seçin.
2. **İpuçları** kartında:
    - İpuçlarını açmak veya kapatmak için **İpuçlarını göster** anahtarını kullanın.
    - **Ne sıklıkla** başlığı altında **Varsayılan (…)** (yöneticinin seçimi), **Günde en fazla bir kez**, **Haftada en fazla bir kez** ya da **Her girişte bir kez** seçeneğini belirleyin.
    - **Türler** başlığı altında kullanım örnekleri, uç durumlar ve çözümlerden hangilerini görmek istediğinizi belirleyin.
3. Değişiklikleri kaydetmek için **Kaydet** düğmesini seçin.

Daha önce gördüğünüz ipuçlarının yeniden görüntülenmesini isterseniz **Gördüğüm ipuçlarını sıfırla** seçeneğini kullanabilirsiniz. İpucu kartındaki **Bunu bir daha gösterme** düğmesiyle gizlediğiniz ipuçları sıfırlamadan sonra da gizli kalır.

## Zamanlanmış rapor e-postaları {#scheduled-report-emails}

Zamanlanmış tarama raporlarının e-postasını alıp almayacağınızı seçin:

![Rapor e-postaları ve İpuçları kartlarıyla Profil sayfası (Hesap ve Oturum bölümleri eklenmeden önce alınmış görüntü)](../img/you/preferences.png#only-light)
![Rapor e-postaları ve İpuçları kartlarıyla Profil sayfası (Hesap ve Oturum bölümleri eklenmeden önce alınmış görüntü)](../img/you/preferences-dark.png#only-dark)

1. Kenar çubuğunun altındaki **Profil** düğmesini seçin.
2. **Rapor e-postaları** bölümünde **Zamanlanmış tarama raporlarını bana e-postayla gönder** anahtarını açın ya da kapatın.
3. **Kaydet** düğmesini seçin.

Zamanlanmış tarama raporunun e-postasını, **Sahip** erişiminiz olan projeler için alırsınız. **Kendi ayarı olan projeler** altındaki projelerde o ayar geçerlidir; bu sayfa onu değiştirmez. Tüm bildirimleri kapattıysanız bu anahtar hiçbir şeyi değiştirmez.

## Yenilikler penceresi ve sayfası {#whats-new}

Her sürümde kullanabileceğiniz değişikliklere bakın:

![Yenilikler sayfası](../img/you/whats-new.png#only-light)
![Yenilikler sayfası](../img/you/whats-new-dark.png#only-dark)

- Pencere: rolünüze yönelik girdileri olan bir sürümden sonra, yüklediğiniz ilk tam sayfada **Yenilikler** penceresi açılır; **Bir daha gösterme** düğmesini seçene kadar her girişte bir kez. Son üç sürümü ve bir **Biliyor muydunuz?** kartını gösterir. Yeni bir hesap, oluşturulduğu sırada çalışan sürümü görülmüş sayar; pencere ona o sürümü ve öncekileri göstermez.
- Sayfa: kenar çubuğunun altındaki **Yenilikler** düğmesi (ya da penceredeki **Tüm yenilikler**) sürüm sürüm görebildiğiniz değişiklikleri listeler; başka rollere yönelik girdiler gösterilmez.
- **Bunlar da var**: rolünüz için var olan özellikleri listeler; pencere bunlardan birini **Biliyor muydunuz?** olarak gösterir.

## Ayrıca bakın {#see-also}

- [Giriş ve ilk bakış](../start/sign-in-and-first-look.md)
