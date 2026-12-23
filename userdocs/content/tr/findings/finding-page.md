---
title: Bulgu sayfası
type: concept
audience: [everyone]
verified: 0.9.12
updated: 2026-11-21
endpoints:
  - projects.finding_details
settings:
  - CPE_CHECK_ENABLED
  - AI_REVIEW_ENABLED
  - EPSS_THRESHOLD
enabled_by:
---

# Bulgu sayfası {#finding-page}

Belirli bir bulgunun güvenlik açığı ayrıntılarını, öncelik ve risk puanlarını, tehdit istihbaratını, kod konumlarını ve etkinlik geçmişini inceleyin.

## Nasıl çalışır {#how-it-works}

Bulgu sayfası, bir taramanın bulgu hakkında bildirdiklerini, puanlamada kullanılan Proje bağlamını, tehdit istihbaratını ve bulgu üzerinde alınan kararlarla notları gösterir.

![Bulgu ayrıntıları, önem derecesi, risk puanları ve önlem rehberini gösteren bulgu sayfası](../img/findings/finding-page.png#only-light)
![Bulgu ayrıntıları, önem derecesi, risk puanları ve önlem rehberini gösteren bulgu sayfası](../img/findings/finding-page-dark.png#only-dark)

### Başlık ve durum rozetleri {#badges-and-status}

Sayfanın üst kısmı bulgu durumunu ve temel risk göstergelerini gösterir:

![Önem derecesi rozeti, risk puanı ve KEV rozeti bulunan bulgu başlığı](../img/findings/finding-header.png#only-light)
![Önem derecesi rozeti, risk puanı ve KEV rozeti bulunan bulgu başlığı](../img/findings/finding-header-dark.png#only-dark)

- **Önem derecesi rozeti**: Tarayıcının teknik önem derecesini belirtir (**Kritik**, **Yüksek**, **Orta**, **Düşük** veya **Bilgi**).
- **Risk seviyesi ve öncelik puanı**: Hesaplanmış risk seviyesini (**Acil**, **Aksiyon gerekli**, **Orta** veya **Düşük**) 0–1000 öncelik puanıyla birlikte görüntüler.
- **Tehdit istihbaratı rozetleri**:
    - **EPSS** rozeti istismar olasılığını yüzde olarak gösterir. Eşik (**Ayarlar › Zafiyet istihbaratı › Beslemeler ve yüksek EPSS eşiği › Yüksek EPSS eşiği**, `EPSS_THRESHOLD`, varsayılan 0.1) bu rozette değil, çalışma alanındaki **KEV / yüksek EPSS** hazır filtresinde kullanılır.
    - **KEV**: Zafiyet CISA Bilinen İstismar Edilen Zafiyetler kataloğunda listelendiğinde gösterilir. KEV listesindeki bir CVE'ye sahip tüm bulgular koşulsuz olarak **Acil** seviyesine atanır.
- **OWASP standartları** kartı: bulgunun eşlendiği her OWASP Top 10 2025 kategorisi için bir kart; **Güvenlik rehberi** bağlantısı owasp.org'u değil panelin kendi rehber sayfasını açar.

### Açıklama ve teknik bağlam {#description-and-technical-context}

Orta bölüm bulguyu anlamak için gereken bağlamı sağlar:

- **Açıklama**: Güvenlik açığının nasıl çalıştığını ve olası güvenlik etkilerini açıklayan teknik arka plan.
- **Teknik bağlam**: Etkilenen bileşeni, kurulu paket sürümünü, dosya yolunu ve satır numaralarını belirtir. Mevcut olduğunda, önerilen düzeltme sürümü doğrudan kurulu sürümün yanında görüntülenir. DAST bulgusu hedef URL'yi, **HTTP yöntemi**, **Parametre** ve tarayıcı bir tane verdiyse tarayıcının kendi **Güven** sözcüğünü gösterir.
- **Saldırı** ve **Kanıt**: DAST bulgusunda tarayıcının gönderdiği ve gördüğü. **İstek / Yanıt** (siz açana kadar kapalı) Burp, Nuclei veya GitLab DAST'ın kaydettiği alışverişi içerir; içindeki sırlar maskelenir ve boyutu sınırlıdır.
- **Önlem**: tarayıcının düzeltme önerisi.
- **Bu zafiyet nasıl çözülür**: panelin beklediği üç adım: düzeltin, ortamda CI/CD taramasını çalıştırın, tarama bulguyu kapatır.
- **Referanslar**: Harici güvenlik duyuruları, üretici bültenleri ve araştırma bağlantıları.

### Lisans politikası kararı {#licence-policy-verdict}

Bir lisans bulgusunda, sağ sütundaki lisans kategori rozetinin yanında bir **Politika** rozeti durur. Rozet, kurulumunuzun o lisans için verdiği kararı gösterir: Politika: Yasaklı, Politika: İncelenecek ya da Politika: İzinli. Lisansın politikada satırı yoksa Politika: listede yok yazar. Rozetin üzerine gelerek satır için yazılmış gerekçeyi okuyabilirsiniz. Hiçbir lisans politikası tanımlı değilse rozet görünmez ve bulgunun hiçbir şeyini değiştirmez. Bkz. [Açık kaynak lisans politikası](../governance/licence-policy.md#on-a-finding).

### Kaynak kod bağlantısı {#source-code-link}

Dosya yolu depodaki bir yol olan bulgularda **GitLab üzerinde aç**, **GitHub üzerinde aç**, **Azure DevOps üzerinde aç** veya **Bitbucket üzerinde aç** bağlantısı bulunur. DAST ve OS paketi sınıfındaki bulgularda bu bağlantı hiç yer almaz.

- Bağlantı dosyayı ve satırı taramanın kaydettiği commit'te açar; tarama yalnız bir dal kaydettiyse dalı bugünkü hâliyle açar ve sayfa bunu söyler.
- Bağlantı, sağlayıcıya istek gönderilmeden depo bağlantısının web adresinden üretilir.
- Projede eşleşen bir depo bağlantısı yoksa veya dosya yolu göreli yol parçaları içeriyorsa bağlantı gösterilmez.

### Akışın son taraması {#stream-last-scan}

Bazı tarayıcılar, sonraki bir içe aktarma eski bir bulguyu artık raporlamasa da bu bulguyu kendiliğinden kapatmaz; örneğin Burp, Nuclei ve Trufflehog ile özel ayrıştırıcılar. Böyle bir tarayıcıdan gelen açık bir bulguda bir bant, akışın son içe aktarmasının bulguya ne yaptığını söyler: **Bu akışın son taraması: <tarih>. Bu bulgu yeniden raporlandı.** ya da **Bu akışın son taraması: <tarih>. Bu bulgu bu taramada raporlanmadı.** İkinci bant, tarayıcının bulguları kendiliğinden kapatmadığını ve kanıt sorunun bittiğini gösteriyorsa bulguyu bir kişinin kapatacağını ekler. Bulguları kendisi kapatan tarayıcılarda bant görünmez.

### Öncelik puanı dökümü {#priority-score-card}

Öncelik dökümü, 0–1000 puanının 9 ağırlıklı faktörden nasıl hesaplandığını gösterir:

- Faktör katkıları; tarayıcı önem derecesi, istismar edilebilirlik (EPSS ve KEV), iş kritikliği, veri sınıflandırması, uyum kapsamı, ortam seviyesi, kimlik doğrulama, dış kullanıcı kitlesi ve internete açıklık durumunu yansıtır.
- Her faktörün puanını, ağırlığını ve katkısını görmek için **Tam dağılım ve eşikler** bağlantısıyla **Öncelik ve risk puanını anlamak** penceresini açın. Formül için [Öncelik puanı ve risk seviyeleri](priority-and-risk-level.md) sayfasına bakın.

### Karar kartı {#decision-card}

Paket kimliği denetimi, CPE denetimi veya AI incelemesi açık bir bulgunun yanlış pozitif olduğunu söylediğinde sağ
sütunun en üstündeki **Karar** kartı hepsi için kararı alır:

- Her denetim için bir satır: kararı (**Yanlış pozitif**, **Muhtemelen yanlış pozitif**, **Geçerli**, **Kişi gerekiyor**)
  ve tek cümlelik kanıtı. **Ayrıntılar** o denetimin tüm kanıtını açar.
- Bir özet denetimlerin uyuşup uyuşmadığını söyler ("3 denetimin tümü yanlış pozitife işaret ediyor").
- **Gerekçe** zorunludur ve denetimlerden önceden doldurulur; serbestçe düzenleyin, **Sıfırla** ilk hâline döndürür.
- **Kapsam**: **Yalnız bu bulgu** (varsayılan) veya bir Dependency-Check yapıtı için **Bu yapıt**: bu testte paketin aynı
  CPE sonucunu taşıyan tüm açık bulguları. Kart dahil ettiği CVE'leri ve kendi kararını isteyenleri listeler.
- **Yanlış pozitif olarak işaretle** kartın içinde onay ister ve kapsamdaki bulguları kapatır. **Geçerli — açık tut**
  denetimlerin yanıldığını kaydeder ve bulguda hiçbir şeyi değiştirmez.
- Bu bulgu CVE'nin testteki tek kaydıysa (duyurunun kendi paketi buradadır ve yamalı görünmez) kart **Yanlış pozitif
  olarak işaretle** seçeneğini sunmaz ve nedenini söyler; **Geçerli — açık tut** bu durumda denetimlere katıldığınızı
  kaydeder ve bulguyu açık tutar.
- Yalnız bir denetime katılmıyorsanız onun **Ayrıntılar** bölümünü açıp **Bu denetim yanlış — bulguyu değiştirmeden
  kaydet** seçeneğini kullanın.
- KEV veya acil bir bulgu hiçbir zaman otomatik kapanmaz; kart bunu söyler ve kişi yine de karar verebilir.
- Karar vermek için projede geliştirici erişimi gerekir. Diğer kullanıcılar denetimleri eylemler olmadan görür.

![Karar kartı: denetim başına bir satır, özet, önceden doldurulmuş Gerekçe ile Yanlış pozitif olarak işaretle ve Geçerli — açık tut düğmeleri](../img/findings/decision-card.png#only-light)
![Karar kartı: denetim başına bir satır, özet, önceden doldurulmuş Gerekçe ile Yanlış pozitif olarak işaretle ve Geçerli — açık tut düğmeleri](../img/findings/decision-card-dark.png#only-dark)

### Güvenlik duyurusu paket kimliği {#threat-intel-and-advisory}

Bu kurulum bulgu için güvenlik duyurusu verisi tutuyorsa **Güvenlik duyurusu paket kimliği** kartı, bu verinin tarayıcının bildirdiği paketi adlandırıp adlandırmadığını gösterir:

- **Paket uyuşmazlığı** duyurunun başka bir paketi adlandırdığını söyler.
- **Yerel güvenlik duyurusu yok** hiçbir yerel duyurunun paketi adlandırmadığını söyler.
- **Uyuşmazlık adayı** duyuruların paketi yalnız başka bir ekosistemde adlandırdığını söyler. Birden fazla duyurunun adlandırdığı paketler bir kez duyuru rozetleriyle listelenir; adayın açıklaması **Neden?** altındadır. Karar kişinin; hiçbir şey kendiliğinden kapanmaz.

### Bu bulgu neden var? {#why-this-finding}

Bir tarayıcının değil panelin kendisinin açtığı bulgu, başlığının altında bir rozet (örneğin **Türetilmiş · Paket taşıma**, **Inventory Watch** veya **CNA sinyali**) ve **Bu bulgu neden var?** kartı taşır. Kart kuralı adlandırır ve tek cümlelik bir gerekçe verir; ardından **Açan**, bulgunun geldiği **Kaynak bulgular**, **Güvenlik duyurusu**, **Sürümün kaynağı** ve **Neyin kapatacağı** ile varsa **Son yaşam döngüsü kararı** gösterilir. Bir etiket, sürümün çıkarımla bulunduğunu ve doğrulanmadığını ya da bulgunun geri çekildiğini söyler. **Bu türetilmiş bulguyu Yer değiştiren risk sayfasında göster** aynı bulguyu o sayfada açar; `admin` burada ayrıca bulguyu geri çekmek için **Geri çek** düğmesini görür. Bu bulguların yaşam döngüsü [Yer değiştiren risk](../governance/relocated-risk.md#why-this-finding) sayfasındadır.

### CPE denetimi kartı {#cpe-check-card}

CPE denetimi açıkken (**Ayarlar › Güvenlik duyurusu › CPE denetimi › NVD CPE eşleşmelerini denetle**, `CPE_CHECK_ENABLED`, varsayılan kapalı):

- Yerel duyurusu bulunmayan Dependency-Check bulguları için CPE denetimi kartı görüntülenir.
- Kart karar rozetini ve ana nedeni gösterir; diğer nedenler ve kanıt satırları kapalı **Ayrıntılar** altında yer alır.
- NVD Common Platform Enumeration eşleşmelerini değerlendirerek meşru yazılım kütüphanesi açıklarını ilgisiz platform bileşenlerinden ayırır.
- Yanıtı [Karar kartı](#decision-card) üzerinden verilir; kartın **Ayrıntılar** bölümü bu kanıtı gösterir.
- Denetim yalnızca gözlemler: bu denetim nedeniyle hiçbir bulgu kapanmaz veya yeniden açılmaz.

### AI inceleme bölümü {#ai-review-section}

AI incelemesi açıkken (**Ayarlar › AI incelemesi › Genel › AI inceleme genel olarak etkin (açık için 1, kapalı için 0)**, `AI_REVIEW_ENABLED`, varsayılan kapalı) **AI değerlendirmesi** kartı incelemenin durumunu gösterir: **Uygulanamaz** (lisans bulguları AI ile incelenmez; kaynak konumu ve paket üst verisi olmayan, örneğin DAST sonucu bir bulgu da incelenmez), **Sürüyor**, **İnceleme gerekiyor**, **Başarısız** veya **Henüz incelenmedi**. Tamamlanmış bir inceleme kararını, gerekçesini ve bir **AI güveni** göstergesini gösterir.

- İnceleme yanlış pozitif öneriyorsa [Karar kartı](#decision-card) bunu bir kişiye sunar; karar verilmeden hiçbir şey kapatılmaz.
- AI'ın doğrulayamadığı bir karar yürürlükte kalır ve **İnceleme kuyruğu** sayfasında bir kişiyi bekler.
- AI inceleme botunun **Notlar ve etkinlik** bölümündeki notları karar rozetlerini taşır.
- Yalnız lisans gerektirecek biçimde kurulmuş bir kurulumda: kurulumun lisansındaki dahil AI hizmeti sınırı dolduğunda kart **Yeniden dene** düğmesi yerine **Dahil AI hizmeti bu dönem için inceleme sınırına ulaştı** gösterir; kendi sağlayıcılarınızdan biri çalışıyorsa ikisini de göstermez. Aylık sınırda sayımın yeniden başladığı günü ekler ("Bu bulgunun yeni incelemesi, sayım … tarihinde yeniden başlayana kadar bekler"); tüm lisans için bir sınırda incelemenin lisans yeniden izin verene kadar beklediğini söyler. Bkz. [AI inceleme ayarları](../administration/ai-review-settings.md#before-you-start).

### Takip sistemi bölümü {#issue-tracker}

Bulguya bağlı issue'nun harici takip sistemindeki durumunu gösterir:

- GitLab, GitHub, Jira ve Azure DevOps desteklenir.
- Takip sistemindeki geçerli issue durumunu ve en son ne zaman okunduğunu gösterir. **Şimdi denetle** issue'yu yeniden okur.
- Bulgu takip sistemi yüzünden hiçbir zaman değişmez: issue elle kapatılır ya da yeniden açılırsa sayfa bunu söyler ve kararı bir kişi verir.
- **Issue oluştur** penceresinde **Issue hedefi** elle yazılmaz. Issue'nun nerede açılacağını ve hedefin nereden geldiğini gösterir: **Bağlı hedef** (Proje için ayarlanmış), **Kaynak deposu adresinden**, **Ürün varsayılanından** veya **Kurulum varsayılanından**. Bir yönetici, güvenlik ekibi veya Proje sahibi Projenin ayarlarından başka bir hedef seçebilir. Bkz. [Bulgudan issue oluşturma](../integrations/issues-and-tracker-sync.md#single-issue-creation).

### Notlar ve tarama gözlemleri {#activity-and-notes}

**Notlar ve etkinlik** bulgunun notlarını tutar: sizin, ekibinizin ve kararıyla birlikte AI inceleme botunun notları. Bulguyu açabilen herkes not ekleyebilir; notu yalnız yazarı ya da bir `admin` düzenler veya siler.

![Bir bulgunun Notlar ve etkinlik kartı](../img/findings/timeline.png#only-light)
![Bir bulgunun Notlar ve etkinlik kartı](../img/findings/timeline-dark.png#only-dark)

**Tarama gözlemleri** her taramanın bulguya ne yaptığını listeler: yeni, yeniden açıldı, kapandı, güncellendi, değişmedi, taşındı.

## Sizin için anlamı {#what-it-means-for-you}

Sayfa, bir bulgunun risk seviyesini neden aldığını ve sırada ne yapılacağını gösterir: solda tarayıcının önerisi ve bulguyu kapatma adımları, sağda durum işlemleri ile AI değerlendirmesi. Koda ulaşmak için kaynak bağlantısını, puanı neyin belirlediğini görmek için öncelik dökümünü kullanın.

## Ayrıca bakın {#see-also}

- [Öncelik puanı ve risk seviyeleri](priority-and-risk-level.md)
- [Bulgu çalışma alanı](workbench.md)
- [Triyaj kuyruğu ve Kuyruğum](triage-and-my-queue.md)
