---
title: Durum değiştirme ve toplu işlemler
type: how-to
audience: [developer, maintainer, owner, admin, sec_admin]
verified: 0.9.13
updated: 2026-12-22
endpoints:
  - projects.toggle_finding_status
  - projects.bulk_action
  - projects.delete_manual_finding
  - dashboard.all_findings
settings: []
enabled_by:
---

# Durum değiştirme ve toplu işlemler {#changing-status-and-bulk-actions}

Bulgu triyaj durumlarını güncelleyin, yanlış pozitifleri kapatın, risk kabulü talep edin ve etkin bulgular üzerinde toplu işlemler yürütün.

## Başlamadan önce {#before-you-start}

- Bulgunun Projesinde en az geliştirici erişimi ya da `admin` veya `sec_admin` rolü gerekir. Toplu işlem bunu seçilen her Projede ister.
- Bulguları yanlış pozitif olarak işaretlemek veya risk kabulü göndermek gerekçe notu girmeyi zorunlu kılar.
- Manuel bulguları silmek `maintainer` veya `owner` erişimi gerektirir. Tarayıcının bildirdiği bulgular silinemez; giderilmeli veya yanlış pozitif olarak kapatılmalıdır.
- `admin` ya da `sec_admin` rolündeki kullanıcılar, AI itiraz etse bile yanlış pozitif ve risk kabulü kararlarını korur.

## Tek bir bulguda durum değiştirme {#single-finding-status}

Bulgu çözümlerini doğrudan bulgu sayfasındaki kenar çubuğundan yönetin:

![Bulgu sayfasının sağ tarafında AI değerlendirmesi, Otomatik issue'lar ve Durumu değiştir kartları](../img/findings/status-menu.png#only-light)
![Bulgu sayfasının sağ tarafında AI değerlendirmesi, Otomatik issue'lar ve Durumu değiştir kartları](../img/findings/status-menu-dark.png#only-dark)

1. Bulgu çalışma alanından veya proje sayfasından hedef bulguyu açın.
2. Sağ sütundaki **Durumu değiştir** kartını bulun:
    - **Yanlış pozitif olarak işaretle**: **Yanlış pozitif olarak işaretle** seçeneğini seçin. **Yanlış pozitif olarak işaretle** penceresinde **Gerekçe** alanını doldurun; **İnceleme tarihi** bulguya yeniden bakmanız için bir hatırlatıcı belirler. Bulgu açık sayımlardan çıkar. **Yanlış pozitifi geri al** bulguyu yeniden etkin yapar.
    - **Risk kabulü talep et**: **Risk kabulü talep et** seçeneğini seçin. Bu eylem bulguyu doğrudan kapatmaz; bunun yerine onay bekleyen bir risk kabulü talebi oluşturur. Bulgu ancak yetkili bir bakımcı veya güvenlik yöneticisi talebi onayladığında risk kabul edildi durumuna geçer. Kapalı bir bulgu için risk kabulü talep edilemez. Etkin bir kabulü geri çekmek için **Risk kabulünü geri al** seçeneğini kullanın. Form ve onay adımları [Risk kabulü](../governance/risk-acceptance.md) sayfasında anlatılır.
    - **Bulguyu düzeltme**: **Düzeltildi** diye işaretleyecek bir düğme yoktur. Düzeltmeyi gönderip aynı Ortamda taramayı çalıştırın; tarayıcı bulguyu artık bildirmeyince panel onu giderildi olarak kapatır (sayfadaki **Bu zafiyet nasıl çözülür** kartı).

## Manuel bulguları silme {#delete-finding}

Yalnız elle oluşturulan bulgular silinebilir (bakımcı ya da sahip):

1. Manuel bulguyu açıp **Düzenle**'yi seçin.
2. **Sil**'i seçip onaylayın.

Silme denetim kaydına yazılır. Tarayıcının bildirdiği bulgular silinemez.

## Toplu işlem yapma {#bulk-actions}

Birden çok bulgu üzerinde aynı anda triyaj ve çözüm işlemlerini yürütün:

1. Çalışma alanını kullanmak için **Çalışma › Bulgular** sayfasını açın ya da bir Proje sayfasındaki bulgular sekmesini açın.
2. Sonuç tablosunda hedef bulguların yanındaki onay kutularını işaretleyin. Ekranın alt kısmında seçilen kayıt sayısını gösteren kayan toplu işlem çubuğu belirir.

    ![İki bulgu seçiliyken FP olarak işaretle ve RA talep et düğmeleriyle toplu işlem çubuğu](../img/findings/bulk-bar.png#only-light)
    ![İki bulgu seçiliyken FP olarak işaretle ve RA talep et düğmeleriyle toplu işlem çubuğu](../img/findings/bulk-bar-dark.png#only-dark)
3. Sayfadaki tüm satırları işaretleyin; filtre birden çok sayfayla eşleşiyorsa çubuk **Eşleşen N kaydın tümünü seç**'i önerir. İşlem o anki filtreyle eşleşen tüm bulgulara, en çok 500'e uygulanır; daha büyük bir küme reddedilir ve filtreyi daraltırsınız.
4. Bir eylem düğmesi seçin:
    - **Issue oluştur** (yalnız Proje sayfasında): seçilen her açık bulgu için Projenin bağlı issue takip sisteminde bir issue açar; panel bunları kuyruğa alır ve dakikalar içinde oluşturur. Zaten issue'su olan ya da kapalı bulgular atlanır.
    - **FP olarak işaretle**: Seçilen tüm bulguları tek işlemde yanlış pozitif olarak işaretler. Onay penceresinde zorunlu **Gerekçe / not** alanını doldurun.
    - **RA talep et**: Seçilen tüm bulguları kapsayan tek bir risk kabulü talebi gönderir. Talep onay bekler; onaylanana kadar bulgular etkin kalır.
5. Seçimleri iptal etmek veya temizlemek için kayan çubuktaki temizleme simgesini seçin.

## Sonrasında ne olur {#what-happens-next}

- Sayfanın üstündeki bir bildirim sonucu bildirir, örneğin bulgunun yanlış pozitif olarak işaretlendiğini ya da **Risk kabulü talep edildi — onay bekliyor.**; toplu işlemden sonra değişen ve atlanan bulguların sayısını söyler.
- Risk kabulü talebi uygun bir onaylayıcıyı bekler. Kimse kendi talebini onaylayamaz.
- Her karar denetim kaydına yazılır (**Sistem yönetimi › Denetim kaydı**); varsa bağlı issue güncellenir.
- Yanlış pozitif **Yanlış pozitifi geri al** ile, onaylanmış bir risk kabulü **Risk kabulünü geri al** ile geri alınabilir.

## Otomatik kapanma ve yeniden açılmayı anlama {#automated-closure}

Tarama içe aktarma süreci bulgu yaşam döngüsünü yönetir:

- **Otomatik kapanma**: Aynı Ortam, tarayıcı, test başlığı ve servis için yeni bir tarama yüklendiğinde (`close_old_findings=true`) ve çalıştırma eksiksiz olduğunda, o akıştaki açık bulgulardan tarayıcının artık bildirmediği bulgular giderildi olarak kapanır.
- Panelden başlatılan taramalar: deponun tamamını tarayan bir tarama, başarısız olmadıysa, iptal edilmediyse ve eksik değilse bulguları aynı şekilde kapatır. Semgrep ile bir bulguyu yalnız o bulgunun kuralı çalıştırmada varsa kapatır.
- **Yeniden açılma**: Aynı akıştaki sonraki bir tarama daha önce kapatılmış bir bulguyu tekrar bildirirse panel bulguyu yeniden açar.
- **Korunan kararlar**: Yanlış pozitif olarak kapatılan veya onaylı risk kabulüne sahip bulgular korunur; sonraki tarama içe aktarımları bunları yeniden açmaz.
- Düzeltme bekleniyor: panelin düzeltme bekleyen kabulle kabul ettiği bir bulgu, güvenlik duyurusunun adlandırdığı bir düzeltme yayımlandığında yeniden açılır; yalnız daha yeni bir sürüm çıkması açmaz; bkz. [Otomatik risk kuralları ve düzeltme bekleyen kabul](../governance/automatic-risk-rules.md#no-fix).

## Ayrıca bakın {#see-also}

- [Bulgu çalışma alanı](workbench.md)
- [Risk kabulü](../governance/risk-acceptance.md)
