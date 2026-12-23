---
title: İlk kurulum
type: how-to
audience: [admin]
verified: 0.9.13
updated: 2026-12-23
endpoints:
  - setup.index
settings:
  - DASHBOARD_URL
  - APP_MODE
  - MANUAL_SCAN_ENABLED
  - VULN_INTEL_AUTO_FETCH_ENABLED
  - VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED
  - ISSUE_RULES_ENABLED
  - AI_REVIEW_ENABLED
enabled_by:
---

# İlk kurulum {#first-setup}

Yeni bir kurulum boş başlar ve varsayılanlarıyla çalışır. Bu sayfa, ilk girişten sonra neyi ayarlayacağınızı yapılma sırasıyla verir: her maddenin ne işe yaradığını, ayarlamazsanız ne olacağını ve nerede olduğunu. Panelin içinde **Sistem yönetimi › Kurulum listesi**, ilerleme saklamadan ya da bağlantı testi çalıştırmadan kurulumun o anki durumunu bu maddeler için okur; hiçbir adım zorunlu tutulmaz ya da bir başkasını engellemez. İlk üç adımdan herhangi biri hâlâ **Yapılacak** durumundayken **Envanter › Projeler** sayfası da `admin` ve `sec_admin` rollerine **Kurulum listesini aç** ve **Bu kartı gösterme** düğmeleriyle bir kart gösterir (**Sistem yönetimi › Kurulum listesi** sayfasındaki **Kartı Projeler sayfasında yeniden göster** düğmesi kartı geri getirir).

## Başlamadan önce {#before-you-start}

- `admin` olarak giriş yapmış olmalısınız. Aşağıdaki sayfaların bir kısmı diğer rollere kapalıdır; güvenlik yöneticisi (`sec_admin`) bazılarını açabilir.
- Yollar kenar çubuğunda göründüğü gibi yazılır: **Ayarlar › Uygulama**, **Ayarlar** grubundaki **Uygulama** öğesidir.
- Bu sayfadaki hiçbir madde ücretli bir servis gerektirmez. 1 ile 3 arasındaki maddeler panelin işe yarar bir şey göstermesi için gereklidir, 4 ile 9 arasındakiler önerilir, 10 ile 14 arasındakiler isteğe bağlıdır.

## Gerekli {#required}

1. Panel adresi (`DASHBOARD_URL`). İnsanların paneli açtığı adrestir; e-postalardaki ve issue'lardaki bağlantılar bundan üretilir. Ayarlanmazsa panel adresi ortamından ya da yerleşik bir yerel adresten alır ve bağlantılar yanlış yere gider. Nerede: **Ayarlar › Uygulama**.
2. İlk Ürün ve Proje. Ürün Projeleri gruplar, Proje de tek bir depo ya da uygulamadır; **Adım adım Proje ekle** sihirbazı ikisini de oluşturur, sonra tarama tanımlarına ve token'a geçer. Sihirbaz bir kaynak kod bağlantısı ister (5. madde); yalnız github.com ya da gitlab.com üzerindeki herkese açık bir depoyu, **Herkese açık depoları token olmadan tara** açıkken bağlantı olmadan okuyabilir. Hiç Proje yokken **Envanter › Projeler** sayfası ("Yakın zamanda eşitlendi" olmadan) **Henüz Proje yok**, **Envanter › Ürünler** sayfası **Henüz Ürün yok**, **Çalışma › Bulgular** sayfası **Henüz bulgu yok** gösterir. Nerede: **Envanter › Projeler**, **Envanter › Ürünler** ya da **Sistem yönetimi › Kurulum listesi** sayfasındaki **İlk Projeyi ekle**, veya **Envanter › Proje yönetimi**, sonra **Adım adım Proje ekle** ([Adım adım Proje ekle](../projects/customer-onboarding.md)).
3. İlk tarama sonucu. CI'ınızdan yüklenen bir rapor ya da panelden başlatılan bir tarama panele bulgularını verir. Hiçbiri yoksa bulgu da yoktur. Nerede: yükleme için **Taramalar › CI entegrasyonu**, panelden tarama için **Taramalar › Tarama başlat** ([Taramaları içeri almak](../scans/getting-scans-in.md)).

## Önerilen {#recommended}

4. Kişiler ve roller. Keycloak'taki `admin`, `sec_admin` ve Müdür rolünün grubu girişte kimin hangi rolü alacağını belirler; ekipler bir grup insana Projelere birlikte erişim verir. Hiçbir şey ayarlamazsanız tek hesap çalışır ve onay akışlarında onaylayacak ikinci kişi yoktur. Nerede: **Sistem yönetimi › Kullanıcı yönetimi**, **Sistem yönetimi › Ekip yönetimi** ve **Sistem yönetimi › Kimlik doğrulama** ([Kullanıcılar ve kimlik doğrulama](../administration/users-and-authentication.md)).
5. Kaynak kod bağlantısı (GitLab, GitHub, Azure DevOps ya da Bitbucket). Panelin depolarınızı okumasını sağlar. Olmazsa özel bir depo panelden taranamaz, depo keşfi ve issue açma çalışmaz, bir bulgu kaynak satırını gösteremez. Nerede: **Entegrasyonlar › Bağlantılar** ([Entegrasyonlara genel bakış](../integrations/overview.md)).
6. Tarama başlat ve runner (`MANUAL_SCAN_ENABLED`). Anahtar insanların panelden tarama başlatmasına izin verir, taramayı bir tarama runner'ı çalıştırır. Bırakırsanız CI yüklemeleri yine çalışır; yalnız panelden tarama başlatılamaz. Nerede: anahtar için **Ayarlar › Taramalar**, runner'lar için **Ayarlar › Runner'lar** ([Manuel taramalar](../scans/manual-scans.md), [Tarama runner'larını yönetin](../administration/scan-runners.md)).
7. Tehdit istihbaratı (`VULN_INTEL_AUTO_FETCH_ENABLED`, `VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED`). Bulgulara EPSS puanını ve KEV işaretini ekler, güvenlik duyurusu verisini indirir. Yeni kurulumda iki indirme de kapalıdır ve **Zafiyet istihbaratı indirmeleri** kartı bunları bir `admin` ya da `sec_admin` kullanıcısına sorar. **Aç ve şimdi indir** ikisini de açar ve geceyi beklemeden hemen indirir; **Kapalı kalsın** hiçbir şey indirmez. Kart cevaplanana kadar panel bu verinin hiçbirini kendiliğinden indirmez. İndirmeler kapalıyken EPSS puanı ve KEV işareti boş kalır. Dosyalar herkese açıktır, üç sunucudan bütün olarak gelir ve projeleriniz, paketleriniz ya da bulgularınız hakkında hiçbir şey gönderilmez; makinenin bu sunuculara erişmesine izin olup olmadığına bakın. İnternet erişimi yoksa **Kapalı kalsın**'ı seçin ve dosyaları elle yükleyin. Nerede: **Envanter › Projeler**, **Sistem yönetimi › Kurulum listesi** ya da **Ayarlar › Zafiyet istihbaratı** sayfasındaki kart; sonradan **Ayarlar › Zafiyet istihbaratı** ve **Ayarlar › Güvenlik duyurusu** ([Tehdit istihbaratı kaynakları](../threat-intel/sources-and-feed.md#first-run-question)).
8. E-posta ve uygulama modu (`APP_MODE`). Bir e-posta sunucusu panelin e-posta göndermesini sağlar, mod da gönderip göndermeyeceğine karar verir. Sunucu yoksa hiçbir e-posta gitmez. Sunucu olsa bile `development` modunda e-postalar ile Slack ve Teams mesajları yine gönderilmez; yalnız `production` gönderir. Nerede: **Entegrasyonlar › E-posta** ve **Ayarlar › Uygulama** ([E-posta sunucusu, SIEM iletimi ve uygulama modu](../administration/mail-siem-and-mode.md)).
9. API token'ları ve CI yükleme yolu. Bir token, bir pipeline'ın kimse olmadan rapor yüklemesini ya da tarama başlatmasını sağlar. Token yoksa CI rapor yükleyemez (madde 3). Nerede: **Entegrasyonlar › API token'ları**, yükleme arayüzü için **Taramalar › İçe aktarma API'si** ([API token'ları](../administration/api-tokens.md)).

## İsteğe bağlı {#optional}

10. SLA ve öncelik kuralları. Hazır kurallar geçerlidir; süreleriniz ya da risk ağırlıklandırmanız farklıysa değiştirin. Hiçbir şeyi değiştirmezseniz bir şey bozulmaz. Nerede: **Yönetişim › Önceliklendirme** ve **Yönetişim › SLA istisnaları** ([SLA](../notifications/sla.md)).
11. Issue takibi (GitLab ya da GitHub issue'ları, Jira, Azure Boards). Bulgular takip sisteminizde tek tek ya da kuralla issue açabilir (`ISSUE_RULES_ENABLED`, başlangıçta kapalı). Bağlı değilse bulgular panelin içinde atanır ve izlenir. Nerede: bağlantı için **Entegrasyonlar › Bağlantılar**, kurallar için **Entegrasyonlar › Issue kuralları**, anahtar için **Entegrasyonlar › Dış bağlantılar** ([Kurala göre issue açma](../integrations/issue-rules.md)).
12. Sohbet bildirimleri (Slack, Teams) ve SIEM. Sohbet mesajları bir Proje için verdiğiniz webhook'a gider, SIEM denetim ve bulgu olaylarını alır. İkisini de ayarlamazsanız bildirimler yalnız panelde görünür. Nerede: **Envanter › Proje yönetimi** sayfasında Projenin satırındaki zil düğmesi (**Bildirim ayarları**) ve **Entegrasyonlar** › SIEM ([Bildirimler](../notifications/notifications.md), [E-posta sunucusu, SIEM iletimi ve uygulama modu](../administration/mail-siem-and-mode.md)).
13. AI incelemesi (`AI_REVIEW_ENABLED`). Bağladığınız bir model yeni bulguları inceler ve insan kararlarını denetler. Başlangıçta kapalıdır ve panelin geri kalanı ona bağlı değildir. Kapalı bırakırsanız hiçbir modele bir şey gönderilmez; bkz. [AI olmadan](#without-ai-review). Nerede: **Ayarlar › AI incelemesi** ([AI incelemesi ayarları](../administration/ai-review-settings.md)).
14. Ad ve logo. Panel hazır bir ad ve logo gösterir; kuruluşunuzunkilerle değiştirin. Değiştirmezseniz bir şey bozulmaz. Nerede: **Sistem yönetimi › Görünüm ve marka** ([Marka ve dil](../administration/branding-and-language.md)).

## AI olmadan {#without-ai-review}

AI incelemesi isteğe bağlıdır. Bir modeli kendi anahtarınızla ya da kendi çalıştırdığınız bir modeli **Ayarlar › AI incelemesi** altında bağlarsınız; üç yoldan hiçbiri zorunlu değildir (bkz. [AI incelemesi ayarları](../administration/ai-review-settings.md#providers)). Bir modele soru sorabilecek her bölüm önce tek bir koşula bakar: **AI incelemesi** anahtarı açıktır ve en az bir sağlayıcı kullanılabilir. Koşul sağlanmıyorsa bölüm mesaj vermeden atlanır, hiçbir şey başarısız işaretlenmez ve kurulumdan hiçbir şey dışarı çıkmaz.

Atlananlar:

- İçe aktarmadan sonra yeni bulguların otomatik incelemesi. İçe aktarmanın kendisi her zamanki gibi çalışır.
- Bir yanlış pozitif ya da risk kabulü kararının AI ile denetimi. Karar, bir kişinin verdiği gibi kalır.
- Bir risk kabulü talebinin AI ön kontrolü. Onayı her zamanki gibi bir kişi verir.
- Otomatik yanlış pozitifler; zaten başlangıçta kapalıdır.
- Gece tehdit istihbaratı turunda, yeni güvenlik duyurusu gelen bulguları yeniden sormak.
- AI incelemesinin iki zamanlanmış işi çalışır, yapacak iş bulmaz ve boşta olduğunu kaydeder.

Çalışmaya devam edenler: içe aktarmalar, triyaj, durum değişiklikleri, risk kabulü onayları, tarama raporları (PDF ve e-posta), e-postalar, haftalık özet, ayrıştırıcı oluşturucu ve her ayar. Raporlar ve e-postalar AI incelemesi olsa da olmasa da AI içeriği taşımaz. Ayrıştırıcı oluşturucuda **AI önerisi** kartı nedeniyle birlikte **kapalı** görünür ve **AI'dan öneri iste** düğmesi gösterilmez.

Sayfaların yazdıkları:

- Henüz AI incelemesi olmayan bir bulguda Değerlendirme özeti **AI: Kapalı**, **AI değerlendirmesi** kartı ise **Kapalı** rozetiyle birlikte "Bu kurulumda AI incelemesi kapalı. Bu bulguyu insanlar değerlendirir." yazar. Anahtar açık olup bağlı sağlayıcı olmadığında yine **Kapalı** rozetiyle "AI incelemesi açık, ancak bağlı sağlayıcı yok; bu yüzden bir modele hiçbir şey gönderilmez." yazar. İki durumda da `admin` ve `sec_admin` ayrıca **Ayarlar › AI incelemesi** bağlantısını görür.
- Bir bulgunun **Durumu değiştir** kutusu, AI incelemesi kapalıyken ya da bağlı sağlayıcı yokken AI'ın katılmamasına ilişkin yönetici notunu göstermez.
- Ön kontrolü olmayan bekleyen bir risk kabulü talebi, AI incelemesi kapalıyken ya da bağlı sağlayıcı yokken AI ön kontrolü bildirimlerini göstermez: bulgu sayfasında "Bir bakımcının ya da güvenlik yöneticisinin onayı bekleniyor." yazar ve **Yönetişim › Risk kabulleri** sayfasında **AI ön kontrolü · yalnız tavsiye** bloğu gösterilmez.
- AI incelemesi kapalıyken ya da bağlı sağlayıcı yokken ve son 90 günde AI incelemesi bulunmuyorsa, **Çalışma › Haftalık özet** sayfası **AI denetimi** maddesini, AI güven metrikleri kartını ve işaretli incelemeler tablosunu göstermez; yerine "Bu kurulumda AI incelemesi kapalı; burada raporlanacak bir şey yok." satırını gösterir. **Analitik › Operasyon metrikleri** sayfasındaki **AI incelemesi** kartı da aynı satırı gösterir ve ikisi de `admin` ile `sec_admin` için **Ayarlar › AI incelemesi** bağlantısını verir. Son 90 günde inceleme varsa bu kartlar görünmeye devam eder.
- **Ayarlar › AI incelemesi** sayfası, AI incelemesi kapalıyken ("AI incelemesi kapalı. Hiçbir şey bir modele gönderilmez; panelin diğer bütün bölümleri bunsuz çalışır. Kullanmak için aşağıdan bir sağlayıcı bağlayın, sonra açın.") ya da açık olup bağlı sağlayıcı yokken ("AI incelemesi açık, ancak bağlı sağlayıcı yok; bu yüzden hiçbir şey gönderilmez. Bir sağlayıcı sekmesinde anahtarı girin, sonra Bağlantıyı test et'i seçin.") üstte bir durum bandı gösterir; **Genel** altında da **Ne gönderilir** kartı bir incelemenin ne gönderdiğini açıklar. **Sistem yönetimi › Kurulum listesi** sayfasında **AI incelemesi**, **İsteğe bağlı** altında kapalıyken **Ayarlanmadı**, açık olup kullanılabilir sağlayıcı yokken **Dikkat gerekiyor** olarak listelenir.
- **Envanter › Proje yönetimi** ve bir Projenin **Ortam yönetimi** sayfası, AI incelemesi kapalıyken ya da bağlı sağlayıcı yokken tablonun üstünde "AI incelemesi kurulumun tamamında kapalı; aşağıdaki Proje bazındaki değerler şimdilik etkisizdir." notunu gösterir. Ürün, Proje ve Ortam formları yine **Genel varsayılan** (ya da **Genel ayarı kullan**), **Etkin** ve **Kapalı** seçeneklerini sunar; bunlar yalnız kapsamı daraltır, genel anahtar belirleyicidir.
- Başarısız bir incelemenin yeniden dene düğmesi görünmez, çünkü yeniden denenecek inceleme yoktur. Yine de kullanılırsa yanıt "AI inceleme bu bulgu için şu anda kapalı." olur.
- `AI_REVIEW_ENABLED` kapalıyken AI incelemesiyle ilgili ipucu ve **Yenilikler** içindeki **Bunlar da var** bölümündeki AI incelemesi maddesi gösterilmez. **Yenilikler**'deki sürüm notlarında AI incelemesinden söz eden maddeler sürüm geçmişinde kalır.
- **Entegrasyonlar › Dış bağlantılar**, AI yollarını **Kapalı** ya da **Yapılandırılmadı** olarak listeler.

## Ayrıca bakın {#see-also}

- [AI incelemesi ayarları](../administration/ai-review-settings.md)
- [AI incelemesi](../findings/ai-review.md)
- [Giriş ve ilk bakış](sign-in-and-first-look.md)
- [Roller ve erişim](roles-and-access.md)
