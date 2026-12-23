---
title: Tehdit istihbaratı kaynakları
type: concept
audience:
  - sec_admin
  - admin
verified: 0.9.12
updated: 2026-12-23
endpoints:
  - config.config_vuln_intel
  - data_sources.index
settings:
  - VULN_INTEL_AUTO_FETCH_ENABLED
  - VULN_INTEL_KEV_URL
  - EPSS_THRESHOLD
  - VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED
  - VULN_INTEL_ADVISORY_ECOSYSTEMS
  - OS_KERNEL_HEADER_AUTO_FP_ENABLED
  - CPE_NVD_FETCH_ENABLED
  - CPE_CHECK_ENABLED
  - NO_FIX_AUTO_RA_ENABLED
  - ADV_DERIVED_FINDINGS_ENABLED
  - INTEL_FEED_URL
  - INTEL_FEED_LICENCE_KEY
enabled_by:
---

# Tehdit istihbaratı kaynakları {#threat-intelligence-sources}

Bulguları istismar olasılığı puanları, istismar edilen zafiyetler kataloğu ve paket güvenlik duyurularıyla zenginleştirin; ister internetten, ister yüklediğiniz dosyalarla.

## Genel bakış {#overview}

Panel, elindeki bulgulara tehdit istihbaratı ekler:

- **EPSS ve KEV**: bir CVE'nin istismar edilme olasılığı ve istismar edildiğinin bilinip bilinmediği.
- **Güvenlik duyurusu istihbaratı**: yazılım paketlerini her paket ekosistemi için güvenlik duyurusu veritabanlarıyla eşleştirir.
- **Veri kaynakları**: her dış yayıncıyı, lisansını ve kayıt sayısını listeleyen sayfa.

## Yeni kurulumdaki soru {#first-run-question}

Yeni kurulumda EPSS, KEV ve güvenlik duyurusu indirmeleri kapalıdır ve biri cevap verene kadar panel bu verinin hiçbirini kendiliğinden indirmez. **Zafiyet istihbaratı indirmeleri** kartı, bir `admin` ya da `sec_admin` kullanıcısına bunların açılıp açılmayacağını sorar. Kart, cevaplanana kadar **Envanter › Projeler**, **Sistem yönetimi › Kurulum listesi** ve **Ayarlar › Zafiyet istihbaratı** sayfalarında gösterilir. Tek bir cevap bütün kurulum için geçerlidir.

| Kaynak | Ne indirilir | Nereden | Ne zaman |
|---|---|---|---|
| EPSS puanları (FIRST) | Bütün CVE'lerin puanını taşıyan tek dosya, yaklaşık 3 MB | `epss.empiricalsecurity.com` | Hemen, sonra her gece 05:15'te |
| CISA KEV kataloğu | İstismar edildiği bilinen bütün CVE'leri taşıyan tek dosya, yaklaşık 2 MB | `www.cisa.gov` | Hemen, sonra her gece 05:15'te |
| OSV güvenlik duyuruları; GitHub güvenlik duyuruları bunun içindedir | Ekosistem başına bir arşiv (npm, PyPI, Maven, NuGet, Go, crates.io, RubyGems, Packagist), toplam yaklaşık 310 MB | `osv-vulnerabilities.storage.googleapis.com` | Hemen, sonra her gece EPSS ve KEV'den sonra |

Saat Türkiye saatidir (UTC+3). Yukarıdaki adresler ve ekosistemler varsayılanlardır; kart, kurulumda ayarlı olanları gösterir.

- **Dışarıya ne gider**: yalnız indirme istekleri. Dosyaların her biri herkese açıktır ve herkes için aynıdır; istek projeleriniz, paketleriniz ya da bulgularınız hakkında bir şey söylemez. Üç sunucu kurulumun ağ adresini görür. Her güvenlik duyurusu isteği ekosisteminin adını taşır; bu yüzden OSV sunucusu hangi ekosistemlerin seçili olduğunu da görür.
- **Soruya dahil değil**: AI incelemesi, NVD sorguları ve paket deposu denetimleri. Bunlar bulgu metni, CVE kimliği ya da paket adı gönderir; her birinin kendi anahtarı vardır.

İki cevap:

- **Aç ve şimdi indir** iki indirmeyi de açar (`VULN_INTEL_AUTO_FETCH_ENABLED` ve `VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED`) ve ilk indirmeyi hemen, arka planda başlatır. Kart bundan sonra her kaynak için verinin yüklendiğini (tarih ve kayıt sayısıyla), indirildiğini ya da indirmenin başarısız olduğunu gösterir; iki indirme adımı da başarılı olunca kaybolur. Daha önce içe aktarılan bulgular, EPSS ve KEV verisi gelince yeniden puanlanır.
- **Kapalı kalsın** hiçbir anahtarı değiştirmez ve hiçbir şey indirmez. Kart geri gelmez.

Cevap denetim günlüğüne yazılır. İki anahtarı sonradan **Ayarlar › Zafiyet istihbaratı** ve **Ayarlar › Güvenlik duyurusu** sayfalarından değiştirirsiniz. Bir anahtarı oradan açmak hemen indirmez: veri bir sonraki 05:15 çalışmasıyla ya da o sayfadaki çekme düğmesini seçtiğinizde gelir.

Yükseltme hiçbir ayarı değiştirmez ve hiçbir indirme başlatmaz. İki anahtardan biri kapalı olan, yükseltilmiş bir kurulumda da soru bir kez gösterilir. İki anahtar açıkken ya da istihbarat beslemesi açıkken soru gösterilmez.

### Bir indirme başarısız olursa {#download-fails}

Kart, erişilemeyen adresi yazar. Makinenin o adrese erişmesine izin olup olmadığına bakın, sonra yeniden çekin: EPSS ve KEV için **Ayarlar › Zafiyet istihbaratı** sayfasındaki **Şimdi çek**, güvenlik duyuruları için **Ayarlar › Güvenlik duyurusu** sayfasındaki **Şimdi çek**. Gece çalışması da yeniden dener. Panel ilk indirme sürerken yeniden başlarsa kart indirmenin bitmediğini gösterir; aynı yoldan yeniden çekin ya da geceyi bekleyin.

Bazı ağlardan `www.cisa.gov` adresine erişilemez. CISA, KEV kataloğunu GitHub'da da yayımlar. O kopyayı kullanmak için **Ayarlar › Zafiyet istihbaratı › Beslemeler ve yüksek EPSS eşiği** altındaki **CISA KEV kataloğu URL'si** (`VULN_INTEL_KEV_URL`) alanına aşağıdaki adresi yazın, kaydedin ve KEV için **Şimdi çek**'i seçin:

```
https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json
```

## EPSS ve KEV zenginleştirmesi {#epss-and-kev-enrichment}

Bulgular EPSS ve KEV değerlerini, taramanın içe aktarıldığı günün değerlerinden değil, puanlanırken bir CVE kayıt tablosundan okur:

![EPSS ve KEV besleme ayarlarıyla Zafiyet istihbaratı sayfası](../img/threat-intel/vuln-intel.png#only-light)
![EPSS ve KEV besleme ayarlarıyla Zafiyet istihbaratı sayfası](../img/threat-intel/vuln-intel-dark.png#only-dark)

- **EPSS (İstismar Tahmin Puanlama Sistemi)**: FIRST.org, bir zafiyetin otuz gün içinde istismar edilme olasılığını 0,0 ile 1,0 arasında günlük yayımlar. EPSS puanı **Ayarlar › Zafiyet istihbaratı › Beslemeler ve yüksek EPSS eşiği › Yüksek EPSS eşiği** (`EPSS_THRESHOLD`, varsayılan 0,1) değerine eşit veya üzerinde olan bulgular, bulgu filtrelerinde, bulgu sayfasında ve yeni metrik anlık görüntülerinde yüksek EPSS sayılır.
- **KEV (Bilinen İstismar Edilen Zafiyetler)**: ABD Siber Güvenlik ve Altyapı Güvenliği Ajansı (CISA), saldırılarda istismar edilen zafiyetleri listeler. CVE'si KEV listesinde olan bir bulgunun risk seviyesi, puanı ne olursa olsun Acil olur.

Dış ağ erişimi varsa **Ayarlar › Zafiyet istihbaratı › Beslemeler ve yüksek EPSS eşiği › EPSS ve KEV verilerini günlük çek (05:15)** ayarını (`VULN_INTEL_AUTO_FETCH_ENABLED`, varsayılan kapalı; [ilk açılış kartındaki](#first-run-question) **Aç ve şimdi indir** bunu açar) açarsanız ikisi de her gece indirilir. Açmazsanız bir `admin` ya da `sec_admin`, dosyaları **Ayarlar › Zafiyet istihbaratı** sayfasından yükler: **EPSS dosyası yükle** FIRST.org EPSS dosyasını (CSV veya `.csv.gz`), **KEV dosyası yükle** CISA KEV kataloğunu (JSON) alır.

## Güvenlik duyurusu istihbaratı {#advisory-intelligence}

Paket güvenlik duyuruları, bir paketin hangi sürümlerinin etkilendiğini söyler:

- Panel, OSV.dev ve GitHub Security Advisories kaynaklarındaki duyuruları **Ayarlar › Güvenlik duyurusu › Güvenlik duyurusu verisi › Eşitlenecek ekosistemler** (`VULN_INTEL_ADVISORY_ECOSYSTEMS`, varsayılan sekizinin tümü: npm, PyPI, Maven, NuGet, Go, crates.io, RubyGems ve Packagist) listesindeki ekosistemler için okur.
- **Ayarlar › Güvenlik duyurusu › Güvenlik duyurusu verisi › OSV ve GitHub güvenlik duyurularını günlük eşitle (05:15 EPSS ve KEV indirmesinden sonra)** (`VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED`, varsayılan kapalı; [ilk açılış kartı](#first-run-question) bunu da açar) bunları her gece indirir.
- Dış ağ erişimi yoksa bir `admin` ya da `sec_admin`, aynı bölümdeki **Güvenlik duyurusu dosyası** alanından bir OSV all.zip veya OSV JSON dosyası seçer ve **Yükle** düğmesini kullanır.

## Gece tehdit istihbaratı zinciri {#nightly-threat-intel-chain}

Tek bir iş, şu adımları her gece 05:15'te (Türkiye saati, UTC+3) sırayla çalıştırır. 06:15'teki ikinci tur yalnızca bir yeniden başlatmanın başlamasını engellediği adımları çalıştırır. Anahtarı olan adımlar yalnızca o anahtar açıkken çalışır. **Aç ve şimdi indir** sonrasındaki ilk indirme, 1. ve 2. adımı bu saati beklemeden hemen çalıştırır.

1. **EPSS ve KEV indirmesi**: **EPSS ve KEV verilerini günlük çek** (`VULN_INTEL_AUTO_FETCH_ENABLED`) açıksa.
2. **Güvenlik duyuruları**: **OSV ve GitHub güvenlik duyurularını günlük eşitle** (`VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED`) açıksa yeni OSV ve GitHub duyurularını indirir. İndirsin ya da indirmesin, ardından duyuru karar turu ve içerik turu açık bulguları saklı duyuru verisiyle karşılaştırır. **Ayarlar › Güvenlik duyurusu › Paket eşleştirme ve içerik kontrolü › Güvenlik duyurusunun adını verdiği pakette türetilmiş bulgu aç** (`ADV_DERIVED_FINDINGS_ENABLED`, varsayılan kapalı, yalnız `admin`) açıksa türetilmiş bulgular da bu adımda açılır.
3. **Çekirdek başlığı kuralı**: **Ayarlar › Güvenlik duyurusu › Paket eşleştirme ve içerik kontrolü › Kapsayıcı imajlarında linux-libc-dev üzerindeki çekirdek CVE'lerini yanlış pozitif işaretle** (`OS_KERNEL_HEADER_AUTO_FP_ENABLED`, varsayılan kapalı, yalnız `admin`) açıksa, kapsayıcı imajlarında `linux-libc-dev` üzerinde bildirilen çekirdek CVE'lerini yanlış pozitif işaretler.
4. **NVD kayıtları**: **Ayarlar › Güvenlik duyurusu › CPE denetimi › Denetlenen CVE'lerin NVD kayıtlarını her gün çek (05:15)** (`CPE_NVD_FETCH_ENABLED`, varsayılan kapalı) açıksa, CPE denetiminin baktığı CVE'lerin NVD kayıtlarını çeker.
5. **CPE denetimi**: **Ayarlar › Güvenlik duyurusu › CPE denetimi › NVD CPE eşleşmelerini denetle** (`CPE_CHECK_ENABLED`, varsayılan kapalı) açıksa NVD'nin CPE eşleşmelerini pakete karşı sınar. Yalnızca sonucu gösterir, hiçbir şeyi kapatmaz.
6. **Düzeltme bekleyen kabul turu**: **Ayarlar › Zafiyet istihbaratı › Düzeltme bekleyen kabul: kurallar ve sınırlar › Düzeltme bekleyen kabul** (`NO_FIX_AUTO_RA_ENABLED`, varsayılan kapalı, yalnız `admin`) açıksa, her bağımlılık bulgusunu güvenlik duyurularına ve paket deposuna karşı kontrol eder. Güncel bir güvenlik duyurusu kurulu sürümü kapsayıp düzeltilmiş sürüm belirtmiyorsa ve depoda daha yeni bir sürüm yoksa riski kabul eder; duyurunun adlandırdığı bir düzeltme yayımlandığında bulguyu yeniden açar.
7. **Otomatik risk kabulü**: otomatik risk kabulü kurallarını değerlendirir. Risk seviyesi Acil olan bir bulgu, KEV'deki her bulgu da dahil, hiçbir zaman otomatik kabul edilmez.

Her adımın kendi anahtarı ve kendi günlük kaydı vardır. Bir adım başarısız olursa panel hatayı günlüğe yazar ve sonraki adım yine de çalışır.

## İstihbarat beslemesi {#intel-feed}

Yukarıdaki her şey herkese açık kaynaklarla, bu sayfalardaki anahtarlarla ya da yüklediğiniz dosyalarla çalışır. İstihbarat beslemesi başka bir şeydir: aynı verinin imzalı bir arşivini bir besleme hizmetinden indiren bir istemci. Bu panel için bir besleme hizmeti sunulmaz ve bu sürüm hiçbir besleme imza anahtarına güvenmez; bu yüzden her arşivi reddeder. **Ayarlar › Zafiyet istihbaratı** sayfası **İstihbarat beslemesi** kartını yalnız besleme adresi ile lisans anahtarının ikisi de ayarlıyken, bir lisans kurulu veya gerekliyken ya da kurulu sürüm bir lisans imza anahtarına veya besleme imza anahtarına güveniyorken gösterir.

- Besleme adresi ve lisans anahtarı (`INTEL_FEED_URL`, `INTEL_FEED_LICENCE_KEY`) ayarsız kalsın. Adres yokken hiçbir yere bir şey gönderilmez. **Dış bağlantılar** sayfası istihbarat beslemesini yalnız o kart gösterildiğinde listeler; bu yüzden böyle kurulmuş bir panelde onun için bir satır yoktur.
- Birkaç veri kümesi yalnız beslemede bulunur: türetilmiş güvenlik duyurusu zenginleştirmesi ve paket sürüm özetleri. Bunlar olmadan onları okuyacak denetimler yalnız herkese açık veriyle çalışır.
- Diğer sayfalarda "istihbarat beslemesi açıkken" diye başlayan cümleler kurulumunuz için geçerli değildir.

## Veri kaynakları {#data-sources}

Kenar çubuğunun alt kısmında, **Yenilikler** düğmesinin yanındaki **Veri kaynakları** düğmesini seçin. Oturum açmış her kullanıcı açabilir:

![Veri kaynakları sayfası](../img/threat-intel/data-sources.png#only-light)
![Veri kaynakları sayfası](../img/threat-intel/data-sources-dark.png#only-dark)

- Her kaynağı, panelin ondan aldığı veriyle, lisansıyla, bağlı olup olmadığıyla, son güncellemesiyle ve kayıt sayısıyla listeler.
- OSV veritabanlarını duyuru kimliği önekine göre (GHSA, PYSEC, GO, RUSTSEC ve diğerleri) ve her birinin bildirdiği lisansla listeler.
- Panelle birlikte gelen referans verilerini, örneğin Common Weakness Enumeration (CWE, Ortak Zayıflık Sayımı) tanımlarını ve OWASP eşlemelerini listeler.

## Ayrıca bakın {#see-also}

- [Bulgular çalışma alanı](../findings/workbench.md)
