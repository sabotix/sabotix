---
title: İş durumu, denetim kaydı ve geriye dönük aksiyonlar
type: how-to
audience: [admin, sec_admin]
verified: 0.9.13
updated: 2026-12-22
endpoints:
  - config.job_health
  - config.audit_log
  - config.export_audit_log
  - config_retro.index
  - config_retro.preview
  - config_retro.apply
  - config_retro.undo
settings:
  - SETTINGS_ENCRYPTION_KEY
  - SETTINGS_ENCRYPTION_KEY_PREVIOUS
enabled_by:
---

# İş durumu, denetim kaydı ve geriye dönük aksiyonlar {#job-health-audit-log-and-retroactive-actions}

Zamanlanmış arka plan işlerinin çalıştığını kontrol edin, denetim kaydını okuyun ve otomatik bir kararı, açılmadan önce var olan bulgular üzerinde çalıştırın.

## Başlamadan önce {#before-you-start}

- Sistem yöneticileri ve güvenlik yöneticileri (`admin`, `sec_admin`), **İş durumu**, **Denetim kaydı** ve **Geriye dönük aksiyonlar** sayfalarına erişebilir.
- **İş durumu** ve **Geriye dönük aksiyonlar**, sol menüde **Operasyon** altında yer alır.
- **Denetim kaydı**, **Sistem yönetimi** › **Denetim kaydı** altında bulunur.
- Diğer roller, izinleri olmadığını söyleyen bir iletiyle ana sayfaya yönlendirilir.

## İş durumu {#job-health}

**Zamanlanmış işlerin sağlık paneli** (menü girişi **İş durumu**), günlük ve periyodik arka plan işlerinin durumunu, süresini ve zamanlama sağlığını gösterir.

![Veritabanı bağlantıları, zamanlayıcı durumu ve iş sayılarıyla zamanlanmış işlerin sağlık paneli](../img/administration/job-health.png#only-light)
![Veritabanı bağlantıları, zamanlayıcı durumu ve iş sayılarıyla zamanlanmış işlerin sağlık paneli](../img/administration/job-health-dark.png#only-dark)

1. **Operasyon** › **İş durumu** yolunu açın.
2. Üst kısımdaki özet kartlarını inceleyin:
    - **İzlenen işler**: tablodaki iş sayısı.
    - **Sağlıklı işler**: süresi geçmemiş ve çift tetiklenme işareti taşımayan işler.
    - **Süresi geçen işler**: beklenen başarılı çalışması görünmeyen işler.
    - **Çift tetiklenme uyarıları**: son 24 saatte çakışan bir çalışma penceresi olan işler.

### Arka plandaki zamanlanmış işler {#scheduled-jobs}

**Arka plandaki zamanlanmış işler** tablosunda her iş için bir satır vardır:

- **İş adı**: işin iç adı.
- **Durum**: En son çalıştırmanın sonucu:
    - **Başarı**: iş tamamlandı. Çalışıp yapacak iş bulamayan bir döngü de **Başarı** gösterir.
    - **Kısmi**: çalışma bitti ama işin bir kısmı başarısız oldu. Nedenini görmek için rozetin üzerine gelin. Örneğin gece çalışan güvenlik duyurusu içerik kontrolü (`advisory_content_sweep`), hiçbir taramada olmayan bir paket için türetilmiş bulgu açamadığında **Kısmi** gösterir; o çalışmada başka hiçbir şey başarılı olmadıysa **Başarısız** gösterir. **Hatayı görüntüle** o zaman kaç işin başarılı, kaçının başarısız olduğunu gösterir.
    - **Başarısız**: çalışma bir hatayla bitti. **Son hata çıktısı:** bölümünü açmak için **Hatayı görüntüle** düğmesini seçin. Hatası olmayan satırlarda **Hata yok** yazar.
    - **Çalışıyor**: iş şu anda çalışıyor.
    - **Hiç çalışmadı**: işin kayıtlı bir çalışması yok.
- **Son çalışma zamanı**: son çalışmanın ne zaman başladığı; altında işi çalıştıran pod ve işlem.
- **Süre**: son çalışmanın kaç saniye sürdüğü.
- **7 günlük çalışmalar**: son yedi gündeki çalışma sayısı.
- **Uyarılar**: **Normal**, **Süresi geçti** (eksik başarının ne zaman beklendiğini görmek için rozetin üzerine gelin) ya da **Çift tetiklenme** (son 24 saatte çakışan bir çalışma penceresi; ilgili işlemler rozetin altında listelenir).

### Başarılı çalışmalardaki notlar {#successful-run-notes}

Başarılı bir çalışma, başarısız sayılmadan ek bilgi bırakabilir. Satırında gri bir **Not** düğmesi görünür; soluk not metnini açmak için bu düğmeyi seçin. Kırmızı **Hatayı görüntüle** düğmesi yalnız **Başarısız** ve **Kısmi** çalışmalar için kullanılır.

![Gri Not düğmesi açılmış başarılı bir CPE denetimi taraması satırı](../img/administration/job-health-note.png#only-light)
![Gri Not düğmesi açılmış başarılı bir CPE denetimi taraması satırı](../img/administration/job-health-note-dark.png#only-dark)

Örneğin CPE denetimi taraması, bazı paket depoları okunamasa da başarıyla bitebilir. Notunda `registry reads not ok: 3 HTTP 401, 1 version list unreadable` yazabilir. Bu okumalar atlanmıştır; başarılı durum taramanın kendisinin tamamlandığını gösterir.

### Sistem sağlık göstergeleri {#system-health-indicators}

Özet kartlarının üstünde sayfa şu bannerları ve kartları gösterebilir. İlk ikisi yalnızca bildirilecek bir şey olduğunda görünür:

- Son saatlerde en iyi çabayla yazılan denetim olayları kaydedilemediğinde kırmızı bir banner; en son olay adıyla belirtilir. Kritik durum değişiklikleri aynı işlemde denetlenir ve buraya düşmek yerine bütün olarak başarısız olur.
- **OpenRouter duraklatıldı — kota tükendi.** ve **Google AI Studio duraklatıldı — kota tükendi.**: ilgili AI sağlayıcısı kota bekleme süresindeyken gösterilir. Çağrıları gösterilen zamana kadar atlanır. Diğer sağlayıcı yapılandırılmışsa AI incelemesi onun üzerinden sürer; ikisi de bekleme süresindeyse tamamen durur.
- **Ayar şifreleme anahtarı** (yalnız yöneticiler): ortamda gizli ayarlar için bir anahtar olup olmadığı ve bunlardan kaçının şifreli, henüz şifrelenmemiş ya da okunamaz olduğu. Bkz. [Şifreli gizli ayarlar](#encrypted-settings).
- **Veritabanı bağlantıları**: toplam bağlantı yuvası içinde kaç tanesinin kullanıldığı, kaçının bu uygulamadan geldiği ve havuz tavanı. Sunucu sınırına yaklaştığında bir uyarı satırı çıkar.
- **Zamanlayıcı**: zamanlayıcının kendi işleminde mi yoksa bir web çalışanında mı çalıştığı; sunucu, işlem, lider olduğu zaman ve son watchdog sinyali. **Çalışan zamanlayıcı yok** yazıyorsa hiçbir zamanlanmış iş (bildirimler dahil) çalışmıyor demektir.
- **Giriş**: **Giriş çalışıyor**, **Giriş denetimi başarısız** ya da **Henüz denetim sonucu yok**; **Devam et** düğmesinin gönderdiği kimlik sağlayıcı ipucu, son saatlerdeki başarılı giriş sayısı ve sınıfa göre başarısız giriş geri çağrıları.
- **Tarayıcı verisi güncelleyicisi**: tarayıcı veritabanı volume'unu dolduran CronJob'ın (runner namespace'indeki `scanner-data-updater`) volume'u güncel tutup tutmadığı. Tarama gönderimi tarama runner'larına ayarlıysa kart bunun yerine çevrimiçi runner'ların bildirdiği en eski tarayıcı verisinin yaşını gösterir (**Güncelleniyor**, **Eskimiş** ya da **Bilinmiyor**). Doğrudan modda CronJob son 36 saat içinde başarılı olduysa etiket **Güncelleniyor**, daha önce başarılı olduysa **Eskimiş** yazar (runner namespace'indeki son Job'ına bakın). Diğer etiketler **Hiç başarılı olmadı**, **Askıda**, **Bulunamadı**, **Yapılandırılmadı** (tarayıcı veritabanı volume'u ayarlı değil, güncelleyici beklenmiyor) ve **Bilinmiyor** (dispatcher CronJob'ları okuyamıyor ya da Kubernetes API'si okunabilir bir yanıt vermedi). Etiketin altındaki cümle CronJob'ın son başarılı çalışma zamanını söyler. Kart yalnız okur; hiçbir şeyi değiştirmez.
- **Tarama runner'ları** (yalnız tarama gönderimi runner'lara ayarlıyken): durumlarına göre runner'lar (**Çevrimiçi**, **Çevrimdışı**, **Eskimiş**, **Hiç bağlanmadı**, **Duraklatıldı**), **Runner'ların elindeki işler**, **Runner bekleyen taramalar** ve tarama beklerken çevrimiçi runner yoksa bir uyarı. Yöneticiler ayrıca **Runner'ları yönet** bağlantısını görür. Bkz. [Tarama runner'ları](scan-runners.md).
- **CI yüklemeleri**: CI yükleme API'sinin son 24 saatte kaç çağrıyı reddettiği. **Sorunlu projeler ve tarayıcılar**, [CI yükleme sağlığı](../scans/ci-upload-health.md) sayfasını açar.
- **Taramalarda eksik Maven parent'ları** (yalnız yakın tarihli taramalar böyle bir eksik bildirdiyse): son 30 günün taramalarında bulunamayan parent POM'lar ve BOM'lar. **Tohum satırı olarak kopyala**, bunları tarayıcı verisi güncelleyicisinin tohum listesi için kopyalar.
- **Teslim kuyruğu**: her hedef için **Beklemede**, **İşleme**, **Başarısız** ya da **Ölü mektup** durumundaki iletiler, en eski bekleyenin yaşı ve **Sağlıklı**, **Dikkat gerekiyor** ya da **Tüketici yok**.

### Şifreli gizli ayarlar {#encrypted-settings}

Panel, şifreli saklanan bir gizli ayarı `SETTINGS_ENCRYPTION_KEY` ortam değişkenindeki anahtarla okuyabilir (64 onaltılık karakter). Bu sürüm kendiliğinden hiçbir şeyi şifrelemez: bir değer yalnız aşağıdaki `seal` komutunu çalıştırdığınızda şifrelenir.

<!-- in-app-only -->
Anahtarın nasıl üretileceği ve nerede saklanacağı: [Ayar şifreleme anahtarı](../install/installation-guide.md#settings-encryption-key).
<!-- /in-app-only -->

**Ayar şifreleme anahtarı** kartı anahtar kimliğiyle **Anahtar var**, ya da **Anahtar ayarlı değil** veya **Anahtarın biçimi bozuk** yazar; ardından **Şifreli**, **Henüz şifrelenmemiş**, **Okunamıyor** ve **Önceki anahtarla şifreli** sayılarını ve henüz şifrelenmemiş ya da okunamayan ayarların adlarını gösterir. Hiçbir zaman bir değer göstermez.

Okunamayan bir ayar (anahtar yok, başka bir anahtar ya da bozuk değer) tanımlı değil gibi davranır ve ona ihtiyaç duyan işlem sabit bir iletiyle durur. Kaydedildiği anahtarı geri koyun ya da değeri `forget` ile silip yeniden girin.

`flask settings-secrets` komutu uygulamanın ortamının bulunduğu yerde, zamanlayıcı ve geçişler kapalıyken çalıştırılır:

```
DISABLE_SCHEDULER=1 SKIP_MIGRATIONS=1 flask --app app settings-secrets status
```

<!-- in-app-only -->
Docker Compose kurulumunda önce gizli değerleri yükleyin; komutu `deploy/compose` dizininden çalıştırın:

```
docker compose exec -e DISABLE_SCHEDULER=1 -e SKIP_MIGRATIONS=1 web sh -c 'set -a; . /run/dashboard-secrets/env; flask --app app settings-secrets status'
```
<!-- /in-app-only -->

| Komut | Ne yapar |
|---|---|
| `status` | Anahtarın ve önceki anahtarın durumunu, karttaki sayıları ve bekleyen ile okunamayan ayarların adlarını gösterir. Hiçbir şeyi değiştirmez. |
| `seal` | Düz metin saklanan gizli ayarları şifreler, önceki anahtarla (`SETTINGS_ENCRYPTION_KEY_PREVIOUS`) şifrelenmiş olanları geçerli anahtarla yeniden şifreler. Anahtar ister. |
| `unseal` | Okunabilen her şifreli ayarı düz metin olarak geri yazar. Şifreli ayarları okuyamayan, 0.9.13'ten eski bir sürüme dönmeden önce çalıştırın. |
| `forget <ad>` ya da `forget --all-unreadable` | Okunamayan şifreli ayarları siler; böylece yeniden girilebilirler. Okunabilen bir ayar reddedilir. |

`seal`, `unseal` ve `forget`, neyin değişeceğini listeleyip hiçbir şeyi değiştirmeyen `--dry-run` seçeneğini alır. Bir şeyi değiştiren her komut, ayarların adlarını içeren, hiçbir değer içermeyen tek bir denetim kaydı yazar. Çıktıda yalnız adlar ve sayılar bulunur. Çıkış kodları: 0 (tamam ya da yapacak bir şey yok), 1 (reddedildi ya da tamamlanmadı), 2 (komut satırı geçerli değil), 3 (beklenmeyen hata).

## Denetim kaydı {#audit-log}

**Denetim kaydı**, kullanıcı eylemlerinin ve sistem olaylarının kaydıdır. Sayfa başına 100 olayı, en yeniden başlayarak listeler.

![Filtreleri ve kayıtlı olay listesiyle denetim kaydı](../img/administration/audit-log.png#only-light)
![Filtreleri ve kayıtlı olay listesiyle denetim kaydı](../img/administration/audit-log-dark.png#only-dark)

### Denetim olaylarını filtreleme {#filtering-audit-events}

1. **Sistem yönetimi** › **Denetim kaydı** yolunu açın.
2. Filtre çubuğunu kullanın. Bazı filtreler **Gelişmiş** bölümündedir. Birlikte uygulanırlar:
    - **Kullanıcı adı / e-posta**: kullanıcıya göre arayın.
    - **Aksiyon**: kayıtta geçen aksiyonlardan birini seçin.
    - **Aktör türü**: **İnsan** (oturum açmış bir kişi), **API token'ı** (bir token), **Sistem** (zamanlanmış bir iş ya da başka bir otomatik süreç) ya da **Anonim**.
    - **Başlangıç tarihi (UTC)** ve **Bitiş tarihi (UTC)**: sonuçları bir tarih aralığıyla sınırlayın.
    - **API anahtarı kimliği, öneki ya da adı**: bir API token'ıyla yapılan olayları bulun.
    - **Hedef türü** (listeden seçilir) ve **Hedef kimliği**: tek bir nesne üzerindeki olayları bulun, örneğin `finding` ve numarası.
    - **Proje (kimlik ya da ad)** ve **Ortam kimliği**: tek bir Proje ya da Ortam üzerindeki olayları bulun.
    - **Ayrıntıda ara**: olay ayrıntısında kelime arayın.
3. **Filtrele** düğmesini seçin. Filtreler etkinken **Temizle** onları kaldırır; sayaç kaç kaydın eşleştiğini gösterir.

### Olay ayrıntılarını görüntüleme ve dışa aktarma {#event-details-and-export}

- Tablo her olay için **Zaman damgası** (Türkiye saati, UTC+03:00), **Kullanıcı**, **Rol**, **Aksiyon**, **Hedef** ve **Ayrıntı** sütunlarını listeler.
- Kendi sayfası olan bir **Hedef** bağlantıdır.
- Olayı açmak için satırdaki **Ayrıntılar** düğmesini seçin: olay kimliği, zaman, aksiyon, aktör türü, aktör, kaynak IP, hedef ve **Tüm ayrıntı**. **Tüm ayrıntı** içinde bulgu, Proje, Risk Kabulü, manuel tarama ve issue kuralı numaraları, CVE, GHSA ve CWE kimlikleri ve web adresleri bağlantıdır. İnceleme vakaları ve tarama içe aktarmaları için **Güncel bağlı bağlam** bölümü güncel kayıtlara bağlanır; kaydedilen olay tarihsel kaynak olarak kalır.
- **CSV dışa aktar**, filtrelenmiş olayları en yeni 50.000 kayda kadar indirir. Kesilmiş dosyanın adında `_TRUNCATED` bulunur. Hücreler e-tablo formül enjeksiyonuna karşı korunur ve dışa aktarmanın kendisi denetim kaydına yazılır.

## Geriye dönük aksiyonlar {#retroactive-actions}

Otomatik bir karar (örneğin AI yanlış pozitifleri ya da otomatik risk kabulü kuralları) normalde yeni bulgular üzerinde ya da kendi takviminde çalışır. **Geriye dönük aksiyonlar** onu, açılmadan önce var olan bulgular üzerinde çalıştırır. Önce önizleyin: önizlemenin gösterdiğini uygulamadan hiçbir şey değişmez ve her çalışma geri alınabilir.

![Eylem listesi ve Önizle düğmeleriyle Geriye dönük aksiyonlar sayfası](../img/administration/retro.png#only-light)
![Eylem listesi ve Önizle düğmeleriyle Geriye dönük aksiyonlar sayfası](../img/administration/retro-dark.png#only-dark)

### Aksiyonu önizleme {#previewing-an-action}

1. **Operasyon** › **Geriye dönük aksiyonlar** yolunu açın.
2. Kararın kartını bulun. **AI yanlış pozitifleri**, **Otomatik risk kabulü kuralları**, **Daha uzun SLA son tarihleri**, **Güvenlik duyurusunun adını verdiği paketteki bulgular**, **Kapsayıcı imajlarında linux-libc-dev üzerindeki çekirdek CVE'leri**, **Yalnız başka ekosistemlerde adlandırılan CVE'ler (çapraz ekosistem adayları)**, **Bir pip extras adından uydurulmuş CPE ile eşleşen CVE'ler (Dependency-Check)**, **Bilinen kötü amaçlı paketler için Kritik bulgular**, **Inventory Watch: saklanan bileşen listelerinden bulgular** ve **Taranan dosyası tarayıcının verdiği ad olmayan içerik kontrolü kapatmaları** için birer kart vardır. Her kart kararın bugün nasıl çalıştığını gösterir, örneğin **Canlı: yalnız yeni incelemeler**.
3. **Önizle** düğmesini seçin.
4. Canlı yolun kullandığı karar mantığı aday bulgular üzerinde çalışır. Hiçbir bulguya yazılmaz.
5. Sonucu inceleyin:
    - kaç bulgunun değişeceği, kaç bulgunun değerlendirildiği içinden;
    - önizlemenin kullandığı ayarlar (**Bu ayarlarla:**);
    - nedenlerin tablosu, **Değişmeyenler ve nedenleri**;
    - **Değişecek bulgulardan örnek**.

Envanter eşleşmeleri için **Inventory Watch** kartındaki örnek, her paket için açılabilecek ilk hedefin alacağı önem derecesini gösterir. Puan yoksa **Orta (puanlanmamış)** yazar. Önem derecesi olmayan örnekte **—** görünür. Önizleme bulgu açmaz.

Bir önizleme 15 dakika boyunca uygulanabilir. Bundan sonra ya da kullandığı ayarlar değiştiğinde kart bunu söyler ve yeniden önizlersiniz. Türetilmiş bulgular kartı, türetilmiş bulgular kapalıyken yalnızca önizlemedir (**Ayarlar** › **Güvenlik duyurusu**); uygulamak için bunları açın ve yeniden önizleyin. Kötü amaçlı paketler kartı da o bulgular kapalıyken aynı şekilde davranır. Inventory Watch kapalıyken kartı yalnız üzerinde seçtiğiniz bir Proje ya da Ortam için, pilot olarak uygulanır.

### Aksiyonu uygulama {#applying-an-action}

1. Kartta **Bu bulgulara uygulamak için 12 yazın** etiketli alanı bulun (12 yerine sizin sayınız).
2. Önizlemenin gösterdiği bulgu sayısını yazın.
3. **Uygula** düğmesini seçin.
4. Çalışma arka planda gruplar halinde sürer. Her bulgu, değişmeden hemen önce yeniden karara bağlanır; önizlemeden sonra değişmiş bir bulgu atlanır ve **Atlandı** altında sayılır.
5. Geçmiş tablosu çalışmayı **Uygulanıyor**, sonra **Uygulandı** (erken biterse **Durduruldu**) olarak, **Değiştirildi**, **Atlandı** ve **Başarısız** sayılarıyla gösterir.

Bir kartta aynı anda yalnız bir çalışma etkin olabilir; o sürede **Önizle** ve **Uygula** devre dışıdır.

### Uygulanan bir çalıştırmayı geri alma {#undoing-an-applied-run}

Geri alınacak uygulanmış bulgusu kalan bir çalışma geri alınabilir:

1. Kartın altındaki geçmiş tablosunda çalışmayı bulun.
2. **Geri al (5)** düğmesini seçin (parantez içindeki sayı geri alınacak bulgu sayısıdır; sizinki farklı olur).
3. Çalışmanın değişiklikleri geri alınır. Çalışmadan sonra bir kişinin değiştirdiği bulguya dokunulmaz; geçmişte korunmuş olarak görünür.
4. Geri almanın süre sınırı yoktur.

**Düzeltme bekleyen kabul** kartında burada önizleme yoktur: Düzeltme bekleyen kabul turu mevcut bulguları zaten her gece gözden geçirir ve kart, onu hemen çalıştırmak için kendi sayfasına bağlanır.

## Ayrıca bakınız {#see-also}

- [Kullanıcıları ve kimlik doğrulamayı yönetmek](users-and-authentication.md)
- [Ayarlar referansı](settings.md)
- [Otomatik risk kuralları ve düzeltme bekleyen kabul](../governance/automatic-risk-rules.md)
