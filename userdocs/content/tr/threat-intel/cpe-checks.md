---
title: CPE kontrolleri
type: concept
audience:
  - sec_admin
  - admin
verified: 0.9.13
updated: 2026-12-22
endpoints:
  - config.settings
  - config.cpe_mapping_create
  - config.cpe_mapping_update
  - config.cpe_mapping_active
  - config.cpe_mapping_delete
  - projects.finding_details
settings:
  - CPE_CHECK_ENABLED
  - CPE_NVD_FETCH_ENABLED
  - NVD_API_KEY
enabled_by:
---

# CPE kontrolleri {#cpe-checks}

Dependency-Check çoğu zaman bir paketi bir CVE'ye yalnız bir NVD CPE'si üzerinden bağlar. Bu sayfa bu eşleşmeyi sınayan CPE denetimini ve bir yöneticinin onayladığı CPE eşlemelerini anlatır. Güvenlik duyurusu kimliği ve içerik kontrolleri [Güvenlik duyurusu ve CPE kontrolleri](advisory-and-cpe-checks.md) sayfasındadır.

## CPE denetimi {#cpe-check-and-mappings}

Dependency-Check çoğu zaman bir paketi bir CVE'ye yalnız bir NVD CPE'si üzerinden eşler ve farklı ürünler adları paylaşır. Hiçbir güvenlik duyurusunun bir paketin adını vermediği bu bulgular için **CPE denetimi**, eşleşmeyi paketin kendi koduna, kaynak depolarına, sürüm şemasına ve diğer kanıtlara karşı sınar. Varsayılan olarak kapalıdır ve yalnız gözlemler: bir sonuç gösterir, hiçbir bulguyu değiştirmez.

Sonuç, **Yerel güvenlik duyurusu yok** bulgusunun **Güvenlik duyurusu paket kimliği** kartı içinde bir rozettir: **Kodla çürütüldü**, **Gözden geçirilmiş eşlemeyle çürütüldü**, **Çürütüldü**, **Muhtemelen başka ürün**, **Şüpheli**, **Paket düzeyinde doğrulandı**, **İki yönde de kanıt yok** ya da nedeniyle birlikte **Denetlenemiyor**. Kart rozeti ve en güçlü nedeni gösterir; kanıt ve diğer nedenler kapalı **Ayrıntılar** altında yer alır. Farklı bir paket adı hiçbir zaman kanıt sayılmaz.

Dependency-Check'in pip extras adından ürettiği bir CPE paketin CPE'si değildir. `example-lib[google-drive]==1.2.3` gibi bir gereksinim için Dependency-Check, extras adından gereksinimin kendi sürümüyle `google:drive` gibi bir CPE üretir ve NVD onu o başka ürünün CVE'leriyle eşler. Kart böyle bir CPE'yi "Bu CPE paketten değil, gereksinimin pip extras adından üretildi: gösterilir, karar için hiçbir zaman kullanılmaz." satırıyla gösterir. Denetim onu incelemez ve CVE'leri artık o ürünü kurulumunuza bağlamaz. Eşleşen her ürünü bu yolla üretilmiş olan bir bulgu, bu gerekçeyle **İki yönde de kanıt yok** gösterir. Paketin kendi CPE'si (`example-lib`), extras'sız bir ad ve başka sürümlü bir CPE eskisi gibidir.

Kart "Ürün geçmişi" ile başlayan bir satır da gösterebilir: NVD'nin aynı ürüne bağladığı diğer CVE'lerin güvenlik duyurularının nelere bağlandığı. Bu, ürün hakkında bağlamdır; bu CVE hakkında kanıt değildir ve sonucu asla değiştirmez. Panelde NVD ürün haritası yoksa satır "Ürün geçmişi okunamadı: NVD ürün haritası yok." der. Haritayı istihbarat beslemesinin NVD bölümü doldurur; **NVD kayıtları** altından yüklenen bir NVD JSON 2.0 dosyası da doldurur. Denetim açıkken **Daha fazla filtre › CPE denetimi** sonuca göre süzer.

Çürütülmüş ya da muhtemelen çürütülmüş bir sonuç için Projede geliştirici ya da daha yüksek erişimi olan biri, bir `admin` veya `sec_admin` bunu bulgu sayfasındaki [Karar kartı](../findings/finding-page.md#decision-card) üzerinden yanıtlar: gerekçeyle **Yanlış pozitif olarak işaretle** (**Bu yapıt** seçiliyse denetimin çürüttüğü aynı yapıtın her CVE'si; kart onaydan önce bunları listeler) ya da **Geçerli — açık tut**. Yalnız CPE denetimine katılmıyorsanız onun **Ayrıntılar** bölümünü açıp **Bu denetim yanlış — bulguyu değiştirmeden kaydet** seçeneğini kullanın. Kapatan bir kişidir; hiçbir şey kendiliğinden kapanmaz.

**CPE denetimi** bölümündeki ayarlar:

- **NVD CPE eşleşmelerini denetle** (`CPE_CHECK_ENABLED`), bir `admin` ya da `sec_admin` tarafından değiştirilir.
- **Denetlenen CVE'lerin NVD kayıtlarını her gün çek (05:15)** (`CPE_NVD_FETCH_ENABLED`, varsayılan kapalı) bu CVE'leri gece tehdit istihbaratı zincirinde NVD API'sinden ister ve dışarı erişim gerektirir. Açık değilse **NVD kayıtları** altından resmî NVD JSON 2.0 dosyalarını yükleyin; bir Dependency-Check raporu da kullandığı NVD girdilerini getirir, bunlar gösterilir ama hiçbir şeyi kapatmaz.
- **NVD API anahtarı** (`NVD_API_KEY`), isteğe bağlıdır ve bir `admin` tarafından değiştirilir. NVD anahtarla daha çok isteğe izin verir. Yalnız NVD'ye gönderilir ve bir daha gösterilmez.

Aynı bölümde CVE sayfalarında gösterilen NVD açıklamalarının anahtarı da vardır; denetimi etkilemez. Bkz. [Standartlar ve CVE sayfaları](../governance/standards-and-cve-pages.md).

**CPE denetiminin hazırlığı** kartı denetimin **Hazır**, **Eksik** ya da **Kör** olduğunu ve neyin eksik olduğunu gösterir.

### Onaylı CPE eşlemeleri {#administrator-approved-cpe-mappings}

Bir `admin` ya da `sec_admin`, bir paketin belirli bir CPE ürünü olduğunu belirtebilir.

1. **Ayarlar › Güvenlik duyurusu** sayfasını açıp **CPE paket eşlemeleri**'ni bulun.
2. Ekosistemi seçin (Maven, PyPI ya da npm), **Paket**'i girin (Maven: `groupId:artifactId` ya da bir grubun tamamı için `groupId:*`; PyPI ve npm: tam ad), **CPE üreticisi** ve **CPE ürünü**'nü, bir **Kanıt URL'si (zorunlu)** ve bir **Not** yazıp **Eşleme ekle**'yi seçin.
3. Bir satır düzenlenebilir (yalnız kanıt ve not), devre dışı bırakılıp etkinleştirilebilir ya da kaldırılabilir. Paketi veya ürünü değiştirmek için eşlemeyi kaldırıp doğrusunu ekleyin.

Eşleme koddan gelen bir kanıt değil, kimlik hakkında bir iddiadır. CPE denetimi onu bir sonraki çalışmasından itibaren kullanır ve bulguda kanıt bağlantısıyla gösterilir.

## Ayrıca bakın {#see-also}

- [Güvenlik duyurusu ve CPE kontrolleri](advisory-and-cpe-checks.md)
- [Tehdit istihbaratı kaynakları](sources-and-feed.md)
- [Bulgu çalışma alanı](../findings/workbench.md)
- [Ayarlar referansı](../administration/settings.md)
