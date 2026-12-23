---
title: E-posta sunucusu, SIEM iletimi ve uygulama modu
type: how-to
audience: [admin, sec_admin]
verified: 0.9.13
updated: 2026-12-22
endpoints:
  - config.settings
  - config.test_smtp
settings:
  - MAIL_SERVER
  - MAIL_PORT
  - MAIL_USERNAME
  - MAIL_PASSWORD
  - MAIL_USE_TLS
  - APP_MODE
  - DASHBOARD_URL
  - SIEM_ENABLED
  - SIEM_HOST
  - SIEM_PORT
  - SIEM_PROTOCOL
  - SIEM_FORMAT
  - SIEM_MIN_SEVERITY
  - SIEM_OUTBOX_RETENTION_HOURS
enabled_by:
---

# E-posta sunucusu, SIEM iletimi ve uygulama modu {#mail-server-siem-forwarding-and-application-mode}

Paneli bir SMTP sunucusuna bağlayın, denetim ve bulgu olaylarını bir SIEM'e iletin ve kurulumun e-posta ile sohbet mesajı gönderip göndermeyeceğine karar verin.

## Başlamadan önce {#before-you-start}

- E-posta ayarlarını, uygulama ayarlarını (`APP_MODE`, `DASHBOARD_URL`) değiştirmeyi ve SMTP testini yalnız `admin` yapabilir. `sec_admin` bu sayfaları açabilir ama değiştiremez.
- Güvenlik yöneticisi (`sec_admin`), `admin` gibi SIEM ayarlarını açıp değiştirebilir.
- Kaydedilen değer yeniden başlatma gerekmeden geçerli olur; tek istisna SIEM bağlantısıdır, o panel açılırken kurulur (aşağıya bakın).
- **Değişiklikleri kaydet** çubuğu bir alanı değiştirdiğinizde belirir.

## E-posta sunucusunu kurun {#mail}

1. **Entegrasyonlar** › **E-posta** sayfasını açın.

    ![Sunucu, bağlantı noktası ve kullanıcı adı alanları numaralı e-posta yapılandırması](../img/administration/settings-mail.png#only-light)
    ![Sunucu, bağlantı noktası ve kullanıcı adı alanları numaralı e-posta yapılandırması](../img/administration/settings-mail-dark.png#only-dark)
2. **Sunucu ayarları** altında **SMTP sunucusu** (`MAIL_SERVER`), **SMTP portu** (`MAIL_PORT`), **SMTP kullanıcı adı** (`MAIL_USERNAME`) ve **SMTP parolası** (`MAIL_PASSWORD`) alanlarını doldurun. Parola yalnız yazılır: sayfada maskelenir.
3. **TLS** (`MAIL_USE_TLS`, varsayılan açık) ayarını sunucunuza göre belirleyin.
4. **Bağlantıyı test et** düğmesini seçin. Panel, formdaki değerlerle (henüz kaydetmeseniz bile) bağlanır ve kendi hesabınızın e-posta adresine bir deneme iletisi gönderir. Sonuç sayfada görünür ve test denetim kaydına yazılır.
5. **Değişiklikleri kaydet** düğmesini seçin.

## Uygulama modunu seçin {#application-mode}

1. **Ayarlar** › **Uygulama** sayfasını açın.
2. **Genel** altında **Uygulama modu** (`APP_MODE`) ayarını `production` ya da `development` yapın.
3. **Genel** altında **Panel URL'si** (`DASHBOARD_URL`) ayarına insanların paneli açtığı adresi yazın, örneğin `https://dashboard.example.com`. Panelin gönderdiği e-postalardaki bağlantılar bu adresle kurulur.
4. **Değişiklikleri kaydet** düğmesini seçin.

Modun etkisi:

- **E-posta ve sohbet:** yalnız `production` gönderir. `development` modunda e-postalar ile Slack ve Teams mesajları gönderilmez; panel yalnız neyi göndereceğini bir günlük satırına yazar.
- **Hangi değer geçerli:** önce ayar sayfasında kaydedilen değer belirler; kayıtlı değer yoksa kurulumun `APP_MODE` ortam değeri belirler; ikisi de yoksa mod `development` olur.
- **Güvenlik ayarları:** oturum çerezinin güvenli işaretlenmesi, HSTS gönderilmesi ve gizli anahtarın zorunlu olması panel açılırken bir kez belirlenir. Kurulum ya da kayıtlı ayardan biri `production` derse katıdır. Sayfada `development` kaydetmek bunları hiçbir zaman gevşetmez.

## Olayları bir SIEM'e iletin {#siem}

1. **Entegrasyonlar** › SIEM sayfasını açın.

    ![Bağlantı sekmesiyle SIEM iletimi ayarları](../img/administration/siem.png#only-light)
    ![Bağlantı sekmesiyle SIEM iletimi ayarları](../img/administration/siem-dark.png#only-dark)
2. **Bağlantı** altında **SIEM iletimi** (`SIEM_ENABLED`, varsayılan kapalı), **Syslog sunucusu** (`SIEM_HOST`), **Syslog portu** (`SIEM_PORT`, boşsa 514) ve **Aktarım protokolü** (`SIEM_PROTOCOL`, boşsa `udp`, ya da `tcp`) ayarlarını yapın.
3. **Biçim** altında **Mesaj biçimi** (`SIEM_FORMAT`) ayarını `leef`, `cef` ya da `json` yapın; boşsa `leef` kullanılır. Yalnız o önem derecesindeki ve üstündeki bulgu olaylarını iletmek için **En düşük önem derecesi** (`SIEM_MIN_SEVERITY`) ayarını `Critical`, `High`, `Medium` ya da `Low` (İngilizce yazılır) yapın; boşsa hepsi iletilir. Denetim kayıtlarını süzmez.
4. **Giden kutusu** altında **Giden kutusu saklama süresi (saat)** (`SIEM_OUTBOX_RETENTION_HOURS`, boşsa 72) ayarını yapın.
5. **Değişiklikleri kaydet** düğmesini seçin.
6. Paneli yeniden başlatın. SIEM bağlantısı (sunucu, port, protokol, biçim ve en düşük önem derecesi) panel açılırken bir kez okunur; iletim ayrıca yalnız **SIEM iletimi** açıksa ve bir sunucu girilmişse başlar.

Her denetim kaydı, yazıldığı işlemle aynı işlemde bir giden kutusuna eklenir ve en az bir kez teslim edilir: yeniden deneme aynı kaydı tekrar gönderebilir, bu yüzden tekrarları `eventKey` alanıyla ayıklayın. `udp` ile SIEM'in kaydı aldığını hiçbir şey doğrulamaz. Bulgu olayları giden kutusundan geçmez; gönderilemeyen olay kaybolur. Teslim edilenler saklama süresinden sonra silinir. İletim kapalıyken henüz teslim edilmemiş kayıtlar kapatılır; iletimi yeniden açtığınızda en çok saklama süresi kadarı yeniden gönderilir.

## Ayrıca bakınız {#see-also}

- [Ayarlar referansı](settings.md)
- [Kullanıcıları ve kimlik doğrulamayı yönetmek](users-and-authentication.md)
