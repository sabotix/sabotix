---
title: Ayarlar referansı
type: reference
audience: [admin, sec_admin]
verified: 0.9.13
updated: 2026-12-21
endpoints: [config.settings, config.update_settings, config.reveal_setting, config.test_smtp, config.save_registry_settings, config.config_vuln_intel]
settings: [MAIL_PASSWORD, KEYCLOAK_CLIENT_SECRET, INTEGRATION_WEBHOOKS_ENABLED, SELF_SERVICE_TOKENS_ENABLED, MANUAL_SCAN_PUBLIC_CLONE_ENABLED]
enabled_by:
---

# Ayarlar referansı {#settings-reference}

Panel genelindeki sistem yapılandırma kategorileri, düzenleme yetki kapsamları, değer çözümleme öncelikleri ve sır yönetimi için referans.

## Kategoriler ve gezinme {#categories-and-navigation}

Sistem ayarları kategoriler halinde düzenlenmiştir. Kenar çubuğu bunları üç gruba dağıtır: **Ayarlar**, **Entegrasyonlar** ve **Sistem yönetimi**. Aşağıdaki her kategori yerini belirtir:

- **Kimlik doğrulama** (**Sistem yönetimi › Kimlik doğrulama**, `/config/settings/authentication`): Keycloak entegrasyonu, tekil oturum açma ayarları ve giriş davranışları.
- **SCM entegrasyonu** 0.8.27'ye kadar bir kategoriydi ve kaldırıldı; `/config/settings/scm-integration` adresi **Entegrasyonlar › Dış bağlantılar** sayfasını (`/config/connected-features`) açar. Üç anahtarı (Bağımlılık güncellemeleri, Gelen webhook'lar, Otomatik issue'lar) orada **Entegrasyon anahtarları** başlığı altındadır; hâlâ değer taşıyan eski GitLab, GitHub, Jira ve Azure DevOps kimlik bilgileri **Entegrasyonlar › Bağlantılar** sayfasında **Eski ayarlar** kartında listelenir (yalnız yöneticiler).
- **E-posta** (**Entegrasyonlar › E-posta**, `/config/settings/mail`): SMTP sunucu kimlik bilgileri, haftalık özet raporlar ve otomatik raporlama takvimleri. E-posta iletimini doğrulamak için bir **Bağlantıyı test et** düğmesi (`/config/test/smtp`, yalnız yöneticiler) içerir.
- **Uygulama** (**Ayarlar › Uygulama**, `/config/settings/application`): Genel panel davranışları, puanlama kuralları, varsayılan dil ve arayüz ipuçları.
- **Taramalar** (**Ayarlar › Taramalar**, `/config/settings/scans`): Tarayıcı seçimleri, elle tarama çalıştırıcı parametreleri ve kaynakları, içe aktarma ve akış kimliği, kapsam politikası, geciken akış eşikleri, yükleme sağlığı takibi ve CI tarifleri. **Runner** bölümünde **Herkese açık depoları token olmadan tara** (`MANUAL_SCAN_PUBLIC_CLONE_ENABLED`) bulunur: başlangıçta kapalıdır, yalnız `admin` değiştirir, bir sonraki taramadan itibaren uygulanır. Açıkken, ana makinesi için bağlantı olmayan ve github.com ya da gitlab.com üzerindeki bir depo kimlik bilgisi olmadan okunur ve klonlanır; panel dalı ve dosya listesini o ana makinenin herkese açık API'sinden sorar. Kurulumun dışına çıkan bir yoldur, bu yüzden **Entegrasyonlar › Dış bağlantılar** onu listeler; bkz. [Herkese açık depoyu token olmadan tarama](../scans/manual-scans.md#public-repository).
- **AI incelemesi** (**Ayarlar › AI incelemesi**, `/config/settings/ai-review`): AI inceleme motoru sağlayıcıları (OpenRouter, Google AI Studio, özel OpenAI uyumlu uç noktalar), çalıştırma limitleri ve yanlış pozitif otomasyonu.
- **Güvenlik duyurusu** (**Ayarlar › Güvenlik duyurusu**, `/config/settings/advisory`): Güvenlik duyuruları, paket eşleştirme, içerik doğrulaması, CPE kontrolleri ve yanlış pozitif kapatma politikaları.
- SIEM (**Entegrasyonlar** › SIEM, `/config/settings/siem`): SIEM iletim ayarları, mesaj biçimleri ve giden kutusu teslimat parametreleri.
- **API token'ları** (**Entegrasyonlar › API token'ları**, `/config/api-tokens`): **Self-servis token'lar** bölümünde tek bir anahtar vardır: **Self-servis API token'ları** (`SELF_SERVICE_TOKENS_ENABLED`, başlangıçta kapalı, yalnız `admin`, onay ister). Token'ların kendisi aynı sayfada oluşturulur ve iptal edilir; bkz. [API token'ları](api-tokens.md).
- **Görünüm ve marka** (**Sistem yönetimi › Görünüm ve marka**, `/config/settings/branding`): Site adı, duyuru bantları (üst bilgi ve alt bilgi metni), logo ve favicon.
- **Zafiyet istihbaratı** (**Ayarlar › Zafiyet istihbaratı**, `/config/vuln-intel`): Tehdit istihbaratı veri akışları, EPSS/KEV eşikleri ve düzeltme bekleyen kabulün kuralları ile sınırları.

## İzinler ve düzenleme yetkileri {#permissions-and-editability}

Ayar sayfaları rol tabanlı erişim denetimlerini uygular:

- Sistem yöneticisi (`admin`): Tüm ayar kategorileri ve yapılandırma anahtarları üzerinde tam okuma ve yazma yetkisine sahiptir.
- Güvenlik yöneticisi (`sec_admin`): Görünüm ve marka dışındaki her kategoriyi açabilir; AI incelemesi, SIEM, Taramalar ve Güvenlik duyurusu kategorilerinde (ve Dış bağlantılar sayfasındaki Bağımlılık güncellemeleri anahtarında), aşağıdaki tabloda **Kim düzenler** sütununda yalnız **Yönetici** yazan ayarlar dışında değişiklik yapabilir. Kimlik doğrulama, E-posta ve Uygulama salt okunurdur; `sec_admin` tarafından yapılan değişiklik istekleri reddedilir.
- Müdür (`manager`): Kenar çubuğunun kendisine sunduğu kategori sayfalarını (Kimlik doğrulama, E-posta, Uygulama, Taramalar, AI incelemesi, Güvenlik duyurusu, SIEM ve Dış bağlantılar; Görünüm ve marka ile Zafiyet istihbaratı sunulmaz) açabilir; her sayfa **Salt okunur** olarak işaretlidir: tüm alanlar düzenleme denetimleri olmadan gösterilir ve sırlar maskeli kalır. Müdürün gönderdiği her kaydetme isteği reddedilir.

## Değer çözümleme öncelik sırası {#value-resolution-precedence}

Çalışma zamanında bir yapılandırma anahtarının değeri çözümlenirken aşağıdaki öncelik sırası uygulanır:

1. Kaydedilen değer: Ayar sayfalarında kaydedilen değer ortam değişkeninin önüne geçer.
2. Ortam değişkeni: Kaydedilmiş bir değer yoksa panel ilgili ortam değişkenini okur.
3. Varsayılan değer: Ne kaydedilmiş bir değer ne de ortam değişkeni varsa panel yerleşik varsayılan değeri uygular.

Kaydedilen değer yeniden başlatma gerektirmez. Zamanlanmış bir işi yöneten ayar, o işin sonraki çalışmasında uygulanır; genel adres ve marka değerleri beş dakika içinde uygulanır.

## Gizli ayarlar ve göster denetimi {#secret-settings-and-reveal}

Parolalar, API token'ları ve istemci sırları gibi hassas değerler gizlilik denetimlerine tabidir:

- Salt yazılır sırlar: Bazı ayarlar salt yazılırdır (bu sayfalarda örneğin NVD API anahtarı ve **Zaman damgası sunucusu parolası**). Kaydedildikten sonra tarayıcıya geri gönderilmezler. Bağlantı kimlik bilgileri ve webhook sırları da salt yazılırdır, ancak burada değil **Entegrasyonlar › Bağlantılar** sayfasında girilir. Denetim kaydı bu işlemleri maskeli değerlerle (`***`) kaydeder. Bir sır alanı, değerin girilip girilmediğini gösterir. Değeri korumak için alanı boş bırakın; kayıtlı değeri silmek için **Temizle** kutusunu işaretleyin.
- Maskeli sırlar ve göster denetimi: Standart gizli anahtarlar (`MAIL_PASSWORD` veya `KEYCLOAK_CLIENT_SECRET` gibi) arayüzde maskeli biçimde gösterilir. İlgili kategoride yazma yetkisine sahip kullanıcılar açık metin değerini görmek için göster düğmesini (göz simgesi) kullanabilir. Bir sırrın açık metin olarak görüntülenmesi denetim günlüğüne kaydedilir (`secret_reveal`).

## Tüm ayarlar {#all-settings}

Aşağıdaki tablolar panelde bulunan tüm yapılandırma anahtarlarını kategori ve bölüm bazında açıklar.

--8<-- "_generated/settings-table.md"
