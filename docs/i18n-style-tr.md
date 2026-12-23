# Türkçe yazım rehberi — arayüz kataloğu ve kullanıcı rehberi

**Durum:** taslak, 2026-10-23 (I18N-13 planı). Sahibin kararı
(2026-10-23): "Türkçe doğrudan çeviri gibi okunuyor; hem belgeler hem arayüz bu uygulamanın
kitlesine uygun bir dille yazılmalı." Bu rehber o kitleyi ve o dili tanımlar. Terimlerin tek
kaynağı `docs/i18n-glossary.md` olmaya devam eder; buradaki §6 tablosu o sözlüğün güncellenme
kaynağıdır. İşaretleme kuralları (`_()`, `{% trans %}`, `|ldate`) `docs/i18n.md`'dedir ve
bu rehber onları değiştirmez.

Kanıt: katalog `translations/tr/LC_MESSAGES/messages.po` (10.739 giriş, `nplurals=1`) üzerinde
150 rastgele giriş, kenar menüsü, düğmeler, flash ve boş durum mesajları ile `services/whats_new.py`
girdileri; rehberde `userdocs/content/tr/` altındaki 63 sayfadan 7'si (giriş, bulgu sayfası,
çalışma alanı, ürün/proje sayfaları, elle taramalar, risk kabulü, ayarlar). Sayılar o taramanın
sayılarıdır (I18N-13 planı, "Teşhis").

## 1. Kitle

Sabotix'i Türkçe kullananlar:

| Kim | Ne okur | Ne bekler |
|---|---|---|
| Güvenlik mühendisi, AppSec | Bulgu sayfası, çalışma alanı, triyaj, risk kabulü, güvenlik duyurusu kartları | Kısa, kesin, teknik terim İngilizce kalsın (CVE, EPSS, SBOM, SAST). Açıklama değil karar ister. |
| DevOps / DevSecOps mühendisi | Taramalar, CI entegrasyonu, bağlantılar, runner günlükleri, ayarlar | Günlük dilinde pipeline, branch, token, webhook, imaj, registry der. "Dal", "kanca", "görüntü" okuyunca durup çevirir. |
| Geliştirici | Kuyruğum, bulgu sayfası, "nasıl düzeltilir", issue bağlantısı | Ne yapacağını söyleyen tek cümle. Emir kipi, gerekçe sonra. |
| Müdür, CISO, denetçi | Genel bakış, haftalık özet, raporlar, Yenilikler, yönetişim sayfaları | Düz Türkçe, sayı ve sonuç. Kısaltmalar tamam, jargon yığını değil. |
| Kamu ve büyük kurum kullanıcısı | Hepsi | Nezaket "siz" ile; argo yok; TDK yazımı; yerleşik Türkçesi olan sözcük İngilizce bırakılmaz (e-posta, sunucu, ağ, kullanıcı). |

Ortak nokta: bu kitle İngilizce arayüzlere alışkındır. Türkçe metnin işi İngilizceyi
sözcük sözcük karşılamak değil, aynı bilgiyi bir Türk mühendisin yazacağı gibi vermektir.
Ölçüt şudur: **metni sesli okuyan biri, bunun bir çeviri olduğunu anlamamalı.**

## 2. Yüzeye göre ses ve kayıt

| Yüzey | Kayıt | Örnek |
|---|---|---|
| Düğme | Emir kipi, 1–2 sözcük | Kaydet · Tarama başlat · Talebi gönder |
| Menü, sekme, sütun başlığı, alan etiketi | Ad öbeği, cümle düzeni küçük harf | Tarama geçmişi · Bulunma tarihi · Risk seviyesi |
| Sayfa ve kart başlığı | Ad öbeği; soru başlığı olabilir | Bulgu çalışma alanı · Neden ham önem derecesi yerine risk puanı? |
| Flash (başarı) | Bitmiş iş, tek cümle, sıfat yok | Proje oluşturuldu. · Ayarlar kaydedildi. |
| Flash (hata) | Ne olmadı + ne yapılacak; "Lütfen" yok | Rapor üretilemedi; günlüklere bakın. |
| Doğrulama | Eksik alan adı + "gerekli" ya da emir | Açıklama gerekli. · Bir proje seçin. |
| Boş durum | Ne yok + varsa ilk adım | Henüz tarama yok. İlk taramayı **Tarama başlat** ile açın. |
| Yetki | Kim olmanız gerektiği | Bu işlem için projede bakımcı olmanız gerekir. |
| Yardım metni, ipucu, ayar açıklaması | Açıklayıcı ama düz; "siz"; en çok iki cümle | Boş bırakırsanız panel tüm depoyu tarar. |
| Yenilikler (What's new) | Kullanıcıya faydası önce, mekanizma sonra; "artık" ile değişim | Her paketi hangi sürüme yükselteceğinizi artık proje sayfasında görürsünüz. |
| E-posta ve rapor | Resmî ama kuru değil; başlık kısa, gövde paragraf | Bu raporu %(site)s otomatik gönderdi; yanıtlamayın. |
| Kullanıcı rehberi | Okura anlatan, "siz"; bir adımda bir iş; faydası önce | Risk kabulünü bulgu sayfasından isteyebilirsiniz; onayı ikinci bir kişi verir. |

Kullanıcıya hitap **"siz"**dir, her yüzeyde. "Sen" yok, "kullanıcı … yapmalıdır" gibi üçüncü
kişi dolambacı yok.

## 3. Cümle kuralları

1. **Türkçe söz dizimi, yüklem sonda.** İngilizce sıralamayı taşıma: "Erişim reddedildi: ...
   gerekiyor" yerine "... için ... olmanız gerekir."
2. **Etken çatı.** Kim yapıyorsa özne odur: panel, tarayıcı, kural, siz. "X tarafından
   yapıldı" kalıbı yalnızca faili vurgulamak şartsa; o zaman da "%(who)s onayladı" biçimi
   öncelikli. Katalogda 76 "tarafından", rehberde 18; çoğu etkene döner.
3. **Geniş zaman ve şimdiki zaman.** "-mektedir / -maktadır / -mıştır" yok ("yanıt
   vermemektedir" → "yanıt vermiyor"). "-ir" genel kural, "-iyor" şu anki durum.
4. **"Bir" bir tanımlık değildir.** İngilizce "a/an" için yazılan her "bir" silinir; "bir"
   yalnızca sayı ("bir ortamda aynı anda bir tarama") ya da belirsizlik ("bir yönetici")
   anlamı taşıyorsa kalır. Katalogda 1.829, rehberde 1.431 "bir" var; büyük çoğunluğu gider.
   Ölçüt: "bir"i silince cümle bozuluyorsa kalır.
5. **"-e sahip olmak" yok.** "yetkiye sahip olmalısınız" → "yetkiniz olmalı"; "X'e ihtiyacınız
   vardır" → "X gerekir". "bulunmalıdır / bulunmaktadır" → "olmalı / var".
6. **Adlaştırma zinciri yok.** "öncelik puanlarının otomatik olarak yeniden hesaplanmasını
   tetikler" → "öncelik puanını yeniden hesaplar". Fiille anlatılan, adla anlatılmaz.
7. **Kısa cümle.** Hedef en çok 18 sözcük; rehberde 25 sözcüğü geçen 203 cümle var, hepsi
   bölünür. Noktalı virgül cümle yapıştırmak için değil, iki bağımsız yargı için.
8. **Bağlaç tercihi.** "ya da" ve "veya" ikisi de doğru; aynı sayfada karışmasın. Katalog "ya
   da" ağırlıklı (814/117), rehber de; yalnızca bunun için satır değiştirilmez.
9. **"yalnızca".** "yalnız" (226) belirsiz okunur (tek başına / ama); dokunulan satırda
   "yalnızca" yazılır.
10. **Literal deyim yok.** "Great job!", "stays put", "in sync" karşılığı aranmaz; anlam
    yazılır ("Harika iş!" → "Açık ihlal yok.").
11. **Ünlem yok, "Lütfen" yok, "başarıyla" yok.** Emir kipi Türkçede zaten naziktir;
    bitmiş iş zaten başarıdır. Katalogda 48 "başarıyla", 11 "Lütfen", 16 "!" var; hepsi gider.
12. **Noktalama ve yazım.** TDK: kesme işareti yalnızca özel ad ve İngilizce kalan terimde
    ("API token'ları", "CVE'ler"); Türkçe sözcükte yok ("projesi", "ortamı"). Tırnak içindeki
    adlar kesmesiz: `'%(name)s' projesi` → `%(name)s projesi`. Üç nokta tek karakter (…).
    Yüzde işareti sayıdan önce (%10). Sayı ve birim arasında boşluk (30 gün, 5 dk).
13. **Büyük harf.** Cümle düzeni: yalnızca ilk sözcük ve özel adlar büyük ("Risk kabulleri",
    "Risk Kabulleri" değil). İngilizce Title Case taşınmaz. İ/ı kuralı: `|upper_locale`.
    Ürün, tarayıcı, CVE adları olduğu gibi.
14. **Tarih ve saat.** Metinde "2026-10-23" ya da `|ldate`; "Türkiye saati" yalnızca saat
    yazıldığında.

## 4. Arayüz kuralları

- **Düğme = emir kipi, en çok 2 sözcük, hedef ≤ 20 karakter.** "Değişiklikleri kaydet" olur
  ama "Kaydet" yeter. Nesne gerekiyorsa nesne + fiil: "Token'ı temizle". Aynı msgid hem
  düğme hem sütun başlığıysa (ör. "Run" → "Çalıştırma", "Import" → "İçe aktarma") ad biçimi
  kalır; sütun başlığı kazanır. Bu girişler listeye "bağlam çakışması" notuyla yazılır;
  çözümü `pgettext` ile ayrı bağlam açmaktır ve bu planın dışındadır.
- **Etiket, menü, sütun = ad öbeği.** Fiil yok ("Görüntüle" bir düğmedir, "Görünüm" bir
  sekmedir). Kenar menüsü girişi hedef ≤ 28 karakter; tablo başlığı ≤ 16.
- **Durum değerleri = sıfat ya da bitmiş eylem.** Açık · Kapalı · Giderildi · Beklemede ·
  Onaylandı. "Risk kabul edildi" ad değil yargıdır; durum rozeti için "Risk kabullü" değil,
  sözlükteki "Risk kabul edildi" kalır (kullanıcı kararı).
- **Başarı mesajı:** `<nesne> <bitmiş fiil>.` — "Logo yüklendi." Nesne adı tırnaksız:
  "%(name)s projesi silindi."
- **Hata mesajı:** `<nesne> <olumsuz yeterlilik>` + gerekiyorsa tek bir sonraki adım, noktalı
  virgülle: "E-posta gönderilemedi; günlüklere bakın." Referans numarası parantezde sonda.
  Üç çizgi yerine noktalı virgül (— yok).
- **Doğrulama mesajı:** `<alan> gerekli.` ya da emir: "Gerekçe girin." "Lütfen" yok.
- **Yetki mesajı:** "Erişim reddedildi:" ön eki kalkar; cümle doğrudan şartı söyler: "Bu kuralı
  oluşturmak için hedeflenen her ürün ve projede bakımcı olmanız gerekir." (Test kilidi olan
  girişler için plan §"Kilit" bölümüne bakın.)
- **Boş durum:** önce ne yok, sonra varsa ilk adım. "Henüz not yok. Aşağıdan ekleyin!" →
  "Henüz not yok. İlk notu aşağıdan ekleyin."
- **Yardım metni:** en çok iki cümle, önce ne olur sonra nasıl. Ayar açıklamaları "(true/false)"
  gibi İngilizce değer notlarını korur; değerin kendisi koddur.
- **Yenilikler başlığı:** fiille biten, kullanıcıya dönük ("… görürsünüz", "… seçebilirsiniz");
  pasif ad öbeği değil ("İncelenmiş güvenlik duyurusu zenginleştirmesi" → "Güvenlik duyurusu
  zenginleştirmesi artık gözden geçirilerek yazılıyor").
- **Yer tutucu etrafı:** `%(name)s` çekim eki alacaksa kesme ile: "%(site)s'den" değil; ad
  bilinmediği için ek vermeyen yapı seçilir: "%(site)s adresinden", "%(who)s onayladı".
- **Uzunluk:** Türkçe İngilizceden %20–30 uzundur. Düğme ve menüde İngilizce sayısını geçen
  sözcük sayısı gerekçelendirilir; kısaltma yolu: sıfatı at, nesneyi at ("Değişiklikleri
  kaydet" → "Kaydet").

## 5. Rehber (userdocs) kuralları

Kullanıcı kılavuzunun üslup rehberi (DOCS-00) §1 bağlayıcıdır (okura "siz", faydası önce, kısa cümle, etken
çatı, belirsizlik yok). Buna ek olarak:

- **Adım cümlesi:** `<yer> → <eylem>`: "**Yönetişim › Risk kabulleri** sayfasını açın."
  Düğme için "**Kaydet**'e tıklayın"; menü ve sayfa için "açın"; onay kutusu için
  "işaretleyin"; açılır liste için "seçin". "düğmesini seçin" kalıbı kullanılmaz (sahip
  kararı bekliyor; plan "Açık sorular").
- **"Başlamadan önce" maddeleri** şart cümlesidir: "Projede en az geliştirici erişiminiz
  olmalı." "… ihtiyacınız vardır / … sahip olmalısınız" yok.
- **Ne gösterir, ne görüntüler:** "X sayfası Y'yi gösterir" cümlesi sayfada bir kez olur.
  Sonrakiler doğrudan içeriği anlatır: "Üstte durum rozetleri var: …". Rehberde 167 "gösterir",
  41 "görüntüle" sayıldı.
- **Kalın metin yalnızca arayüz etiketi** ve katalogdaki `msgstr` ile birebir (LBL-02). Etiket
  katalogda değişirse rehberdeki kalın metin de aynı batch'te değişir; menü yolu
  (`**A › B › C**`) parça parça kontrol edilir.
- **Başlıklar** İngilizce kimliği taşır (`## Adımlar {#steps}`) ve PAR-01 gereği başlık
  ağacı İngilizce sayfayla aynı kalır; yeniden yazım başlık eklemez, çıkarmaz.
- **Ürün adı "panel"dir** ("pano", "gösterge paneli", "dashboard" yok); "Genel bakış" yalnızca
  o sayfanın adı.
- **Teknik ad kod biçiminde:** ayar anahtarı, rol kodu (`admin`), dosya adı, komut. Kod
  biçimindeki şey çevrilmez ve çekim eki almaz; gerekirse önüne ad gelir: "`admin` rolü".

## 6. Terim politikası

Sözlük `docs/i18n-glossary.md` tek kaynaktır. Aşağıdaki tablo o sözlüğe işlenecek kararları
ve gerekçelerini toplar; "sahip kararı" yazanlar organizatör üzerinden sorulur ve sözlüğe
ancak ondan sonra girer. Karar ölçütü: **kitle o sözcüğü konuşurken hangi dilde söylüyor?**
Türkçesi yerleşmişse Türkçe (e-posta, sunucu, depo, bulgu, zafiyet); Türkçesi yapay ya da
belirsizse İngilizce (pipeline, token, branch, imaj, registry).

### İngilizce kalanlar

| Terim | Karar | Gerekçe |
|---|---|---|
| CVE, CWE, CVSS, EPSS, KEV, SBOM, VEX, SAST, DAST, SCA, OWASP, SLA, SIEM, SCM, CI/CD, API, AI | kalır | kısaltma; kitle böyle söyler |
| token, webhook, pipeline, commit, tag, runner, pod, Job/CronJob, claim, digest, endpoint | kalır | yerleşik DevOps dili; "kanca", "boru hattı" okunmuyor |
| branch | **branch** (sahip kararı) | katalog ve rehber "dal" ile "branch"i karıştırıyor ("Varsayılan branch" ayarı, rehberde "bir dal doldurmaz"); kitle "branch" der |
| image (container) | **imaj** (yerleşik) | 140 "imaj" / 45 "görüntü"; "görüntü" ekran görüntüsüyle karışır; hepsi "imaj" olur |
| registry (container) | **registry** | sözlük zaten böyle; "paket deposu" ayrı (aşağıda) |
| issue, MR, PR | kalır (sözlük) | GitLab/GitHub'ın kendi terimi; "Açık sorunlar" gibi çeviriler "açık issue" olur |
| self-managed GitLab | **self-managed** | GitLab'ın ürün terimi; "kendi barındırılan" (3) ile karışık kullanım kalkar |
| snippet | kalır ("CI snippet") (sahip kararı) | sözlükte "CI parçası"; kitle "snippet" der; alternatif "CI kod parçası" |
| JSON, XML, CSV, SARIF, PEM, PKCS#12, JSONPath | kalır | biçim adı |

### Türkçesi yerleşik olanlar (değişmez)

| İngilizce | Türkçe | Not |
|---|---|---|
| finding / vulnerability | bulgu / zafiyet | kullanıcı kararı 2026-09-28; rehberdeki "güvenlik açığı" (1 katalog, rehberde var) "zafiyet" olur |
| dashboard (ürün) | panel | "pano" (1) ve "gösterge paneli" kalkar; "Genel bakış" sayfa adı |
| repository | depo, kod deposu | "Depo keşfi", "kaynak deposu" |
| package registry | paket deposu | sözlük kararı; düzyazıda "paket deposu" (yalın "depo" kod deposunu da anlattığı için ilk geçişte tam ad) |
| e-mail | e-posta | 8 "email" düzelir |
| admin / sec_admin | yönetici / güvenlik yöneticisi | kod adı tırnak içinde kalır |
| mitigated | giderildi | 11 "düzeltildi" durumu anlatıyorsa "giderildi" olur; "düzeltme sürümü" (fix version) ayrı |
| duplicate (durum) | mükerrer | kullanıcı kararı; "kopya" (47) yalnızca kopyalama anlamında kalır, durum anlamındakiler "mükerrer" olur |
| host | ana makine | sözlük kararı; "sunucu" kendi çalıştırdığınız sunucu |
| advisory | güvenlik duyurusu | 146 katalog + 55 rehber girişi; "GitHub Security Advisory" açılımıyla örtüşür; "advisory" yalnızca İngilizce ürün adında ("GitHub Advisory") (sahip onayı istenir, aşağıda) |

### Karar bekleyenler (plan "Açık sorular")

| İngilizce | Bugün | Öneri | Gerekçe |
|---|---|---|---|
| issue tracker | "takip sistemi" (25 + 28), "tracker" (47 + 39), "izleyici" (2) | **"issue takip sistemi"**, kısaca "takip sistemi"; "tracker" düzyazıdan kalkar | tek terim; "tracker" cümle içinde çekim ekiyle çirkin ("tracker'ından") |
| manual (scan, finding) | "elle" (53, sözlük), "manuel" (30) | **"manuel"** sıfat ("manuel tarama"); "elle" yalnızca zarf ("elle kapatıldı") | kitle "manuel tarama" der; "Elle taramalar" sayfa başlığı çeviri gibi okunuyor |
| run (ad: bir çalıştırma) | "koşu" (104), "çalıştırma" (131) | **"çalıştırma"**; "koşu" kalkar | "koşu" Türkçe DevOps dilinde yok |
| actor (denetim kaydı sütunu) | "Aktör" | **"Yapan"** | "aktör" tiyatro çağrışımı; sütun "kim yaptı" sorusuna yanıt |
| Access denied: | "Erişim reddedildi: …" | ön ek kalkar; şart cümlesi | §4; 20 giriş, bir kısmı testte kilitli |
| advisory | güvenlik duyurusu | **kalsın** | yukarıda; sahip 2026-10-23 brifinde sordu |
| "düğmesini seçin" (rehber) | yaygın | **"…'e tıklayın"**; dokunmatik vurgusu gereken yerde "seçin" | kitle "tıkla" der; "seçin" İngilizce "select"in kalıbı |

## 7. Önce / sonra

Katalogdan (msgid → bugünkü msgstr → önerilen):

1. "An error occurred while applying configuration updates." → "Yapılandırma güncellemeleri uygulanırken bir hata oluştu." → **"Yapılandırma güncellenemedi."**
2. "Logo uploaded successfully." → "Logo başarıyla yüklendi." → **"Logo yüklendi."**
3. "Project '%(name)s' created successfully." → "'%(name)s' projesi başarıyla oluşturuldu." → **"%(name)s projesi oluşturuldu."**
4. "Please provide a description." → "Lütfen bir açıklama girin." → **"Açıklama gerekli."**
5. "Approved by %(who)s on %(date)s" → "%(who)s tarafından %(date)s tarihinde onaylandı" → **"%(who)s onayladı, %(date)s"**
6. "Excluded by a person" → "Bir kişi tarafından hariç tutuldu" → **"Bir kişi hariç tuttu"**
7. "Opened by a rule" → "Bir kural tarafından açıldı" → **"Kural açtı"**
8. "No licence is installed" → "Kurulu bir lisans yok" → **"Kurulu lisans yok"**
9. "No issue tracker (GITLAB_API_TOKEN) is configured." → "Yapılandırılmış bir issue takip aracı (GITLAB_API_TOKEN) yok." → **"Issue takip sistemi tanımlı değil (GITLAB_API_TOKEN)."**
10. "Held by the target and not by the baseline." → "Hedefte olup temelde olmayan." → **"Hedefte var, temelde yok."**
11. "New findings only: a scan stream's first import is onboarding and does not count as rising risk." → "Yalnız yeni bulgular: bir tarama akışının ilk içe aktarması ilk içe aktarmadır ve artan risk sayılmaz." (totoloji; anlam kaybı) → **"Yalnızca yeni bulgular: bir akışın ilk içe aktarması başlangıçtır, artan risk sayılmaz."**
12. "How much the business loses if this project is down or breached." → "Bu proje durursa veya ihlal edilirse işin ne kadar kayıp yaşayacağı." → **"Bu proje durursa ya da ihlal edilirse kurumun uğrayacağı kayıp."**
13. "Google AI Studio is <strong>also</strong> in cooldown right now — AI review is fully paused until one of them clears." → "Google AI Studio da şu anda <strong>ayrıca</strong> bekleme süresinde — biri açılana kadar AI inceleme tamamen duraklatıldı." → **"Google AI Studio <strong>da</strong> bekleme süresinde; biri açılana kadar AI incelemesi duruyor."** (etiket sayısı aynı)
14. "You can manage who has access to a Project" (Yenilikler) → "Bir projeye kimin eriştiğini siz yönetebilirsiniz" → **"Projeye kimin erişeceğine siz karar verirsiniz"**
15. "Reviewed advisory enrichment" (Yenilikler) → "İncelenmiş güvenlik duyurusu zenginleştirmesi" → **"Güvenlik duyurusu zenginleştirmesi artık gözden geçiriliyor"**
16. "Actor" → "Aktör" → **"Yapan"** (sahip kararı)
17. "Access denied: maintainer access on this project is required." → "Erişim reddedildi: bu projede bakımcı erişimi gerekiyor." → **"Bu işlem için projede bakımcı olmanız gerekir."**
18. "Failed to fetch EPSS data — check outbound internet access to epss.empiricalsecurity.com." → "EPSS verisi çekilemedi — epss.empiricalsecurity.com'a dışarıya internet erişimini kontrol edin." → **"EPSS verisi alınamadı; epss.empiricalsecurity.com adresine dışa erişimi kontrol edin."**
19. "Pick a Project and an Environment that already exist, and the streams they have for %(scanner)s are listed here." → "Var olan bir Proje ve Ortam seçin; onların %(scanner)s için sahip olduğu akışlar burada listelenir." → **"Var olan bir proje ve ortam seçin; %(scanner)s akışları burada listelenir."**
20. "Their current password stops working at once. They get a temporary password, which you see once, …" → "Kişinin mevcut parolası hemen geçersiz olur. Kişi, sizin bir kez göreceğiniz geçici bir parola alır ve …" → **"Eski parola hemen geçersiz olur. Geçici parolayı yalnızca bir kez görürsünüz; Keycloak sonraki girişte yeni parola ister."**
21. "No notes yet. Add one below!" → "Henüz not yok. Aşağıdan ekleyin!" → **"Henüz not yok. İlk notu aşağıdan ekleyin."**
22. "[OK] No immediate SLA breaches or warnings. Great job!" → "[OK] Yakın bir SLA ihlali ya da uyarısı yok. Harika iş!" → **"[OK] Yaklaşan SLA ihlali ya da uyarı yok."**

Rehberden (bugünkü → önerilen):

23. "Kurumunuz tarafından tanımlanmış bir hesaba ihtiyacınız vardır." → **"Kurumunuzun size açtığı bir hesap gerekir."** (start/sign-in-and-first-look)
24. "Panel kurulumunuzun web adresine ihtiyacınız vardır." → **"Panelin adresini bilmeniz gerekir."**
25. "Keycloak üzerinden kurum hesabınızla kimlik doğrulamak için **Devam et** düğmesini seçin." → **"**Devam et**'e tıklayın; Keycloak kurum hesabınızla giriş yaptırır."**
26. "Bulgularını görebilmek için en az bir projeye erişim yetkiniz bulunmalıdır." → **"Bulguları görmek için en az bir projeye erişiminiz olmalı."** (findings/workbench)
27. "Risk bağlamı parametrelerini güncellemek, ürün genelindeki tüm bulguların öncelik puanlarının otomatik olarak yeniden hesaplanmasını tetikler." → **"Risk bağlamını değiştirdiğinizde panel üründeki tüm bulguların öncelik puanını yeniden hesaplar."** (projects/product-and-project-pages)
28. "Ürün sayfası, bir portföye ait tüm projelerin merkezi bir genel bakışını sunar." → **"Ürün sayfası portföydeki tüm projeleri bir arada gösterir."**
29. "Başlık düğmeleri operatörlerin **Tarama başlat**, düzenli taramalar için **Taramayı zamanla**, **Erişim** yönetme, **Ayarlar** ya da **Yeni bulgu** oluşturma işlemlerini yapmasını sağlar." → **"Başlıktaki düğmeler: **Tarama başlat**, düzenli tarama için **Taramayı zamanla**, **Erişim**, **Ayarlar** ve **Yeni bulgu**."**
30. "Bir risk kabulü, bitiş tarihi geçene kadar ya da bir bakımcı tarafından süresi elle bitirilene kadar etkin kalır." → **"Risk kabulü, bitiş tarihine kadar ya da bir bakımcı sonlandırana kadar geçerlidir."** (governance/risk-acceptance)
31. "Gönderilen talepler bekleme durumunda kalır ve yetkili bir kullanıcı inceleyip onaylayana kadar yürürlüğe girmez. Onaylanana kadar bulgular açık kalmaya devam eder." → **"Talep, yetkili biri onaylayana kadar beklemede kalır; o zamana kadar bulgular açık görünür."**
32. "KEV listesindeki bir CVE'ye sahip tüm bulgular koşulsuz olarak **Acil** seviyesine atanır." → **"CVE'si KEV listesindeyse bulgu her durumda **Acil** olur."** (findings/finding-page)
33. "Risk kabulü talep etmek için hedef bulguları içeren projelerde en az geliştirici erişimine sahip olmalısınız." → **"Risk kabulü istemek için bulgunun projesinde en az geliştirici erişiminiz olmalı."**
34. "- **Cevap vermiyor**: Takip sistemi yanıt vermemektedir veya bağlantı duraklatılmıştır." → **"- **Cevap vermiyor**: takip sistemi yanıt vermiyor ya da bağlantı duraklatılmış."** (integrations/issues-and-tracker-sync)
35. "Çalışma zamanında bir yapılandırma anahtarının değeri çözümlenirken aşağıdaki öncelik sırası uygulanır:" → **"Panel bir ayarın değerini şu sırayla arar:"** (administration/settings)
36. "Sistem ayarları kategoriler halinde düzenlenmiştir." → **"Sistem ayarları kategorilere ayrılır."**
37. "Belirli bir bulgunun güvenlik açığı ayrıntılarını, öncelik ve risk puanlarını, tehdit istihbaratını, kod konumlarını ve etkinlik geçmişini inceleyin." → **"Bir bulgunun zafiyet ayrıntılarını, öncelik ve risk puanını, tehdit istihbaratını, kod konumunu ve geçmişini inceleyin."**

## 8. Satır başına kontrol listesi

Her değiştirilen msgstr ya da rehber cümlesi için:

- [ ] Sesli okununca çeviri gibi durmuyor; yüklem sonda; etken çatı.
- [ ] "bir" sayı ya da belirsizlik anlatıyor, tanımlık değil.
- [ ] "tarafından", "-mektedir", "sahip olmak", "ihtiyacınız vardır", "başarıyla", "Lütfen", "!" yok.
- [ ] Düğme emir kipi ≤ 2 sözcük; etiket ad öbeği; cümle düzeni büyük harf.
- [ ] Terim sözlükle aynı; İngilizce kalan terim sözlükte "kalır" listesinde.
- [ ] Yer tutucular (`%(ad)s`, `{0}`, `%%`) ve HTML etiketleri msgid ile birebir; sayı ve sırası aynı.
- [ ] Kalın arayüz etiketi (rehber) katalogdaki msgstr ile birebir.
- [ ] Cümle ≤ 18 sözcük ya da iki cümleye bölündü.
