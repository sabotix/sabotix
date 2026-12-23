---
title: Ana sayfalar ve genel arama
type: reference
audience: [everyone]
verified: 0.9.9
updated: 2026-11-21
endpoints: [dashboard.index, dashboard.list_products, dashboard.developer_home, dashboard.secadmin_brief]
settings: [GRADING_ENABLED, EXCLUDED_TYPES, INCLUDED_PROJECTS]
enabled_by:
---

# Ana sayfalar ve genel arama {#home-pages-and-global-search}

Oturum açtıktan sonra karşılaştığınız sayfaların (Projeler, Ürünler, Güvenliğim ve Haftalık özet) neyi gösterdiği ve üst çubuktaki arama kutusunun neyi bulduğu.

## Hangi sayfayı kim görür {#before-you-start}

- **Projeler** ve **Ürünler**: oturum açmış her kullanıcı açar ve tüm projeleri görür; Projeler sayfası yöneticinin Filtreler ayarlarının hariç tuttuklarını listelemez.
- **Güvenliğim**: `user` rolünün giriş sonrası açılan sayfası; kenar çubuğunda **Çalışma › Güvenliğim** bağlantısı yalnızca bu rolde görünür, diğer roller `/home` adresinden açar.
- **Haftalık özet**: `admin`, `sec_admin` veya `manager` rolüne sahip kullanıcılara açıktır (`manager` rolü yalnızca okur).
- **Genel arama**: üst çubukta oturum açmış tüm kullanıcılara sunulur; **Kişiler** sonuçları yalnızca `admin` ve `sec_admin` için gelir.

## Projeler genel bakışı {#projects-overview}

**Envanter › Projeler** (`/`), `admin`, `sec_admin`, `manager` ve `po` hesaplarının giriş sonrası açılan sayfasıdır. Tüm projeleri risk sayılarıyla listeler.

![Özet kartları, filtreler ve Proje tablosuyla Projeler genel bakışı](../img/start/overview.png#only-light)
![Özet kartları, filtreler ve Proje tablosuyla Projeler genel bakışı](../img/start/overview-dark.png#only-dark)

### Özet kartları {#summary-cards}

Sayfanın üstündeki kartlar tüm projeler üzerinden sayar:

- **Etkin**: açık bulgular (etkin; giderilmemiş; yanlış pozitif, mükerrer, kapsam dışı ya da risk kabulü değil).
- **Kritik** / **Yüksek**: bu önem derecesindeki açık bulgular.
- **SLA ihlali**: etkin bir SLA politikasında süresi geçmiş açık bulgular.
- **30 günde giderilen**: son 30 günde giderilen bulgular.
- **Eskimiş taramalar**: hiç taranmamış ya da son 30 günde taranmamış projeler.

Toplamlar geliştirmesi bitmiş projeleri dışarıda bırakır; sayfa bunları kartların altında adlarıyla yazar. Her projenin **Derece**si (A–F) tabloda yer alır; **Ayarlar › Uygulama › Derecelendirme › Güvenlik derecesi** (`GRADING_ENABLED`, varsayılan açık) kapalıysa "—" görünür.

### Öncelikli eylemler {#priority-actions}

**Şimdi harekete geç** en çok beş projeyi, her biri bir satırda ve en acil durumuyla listeler: **SLA ihlalini gider** (**İhlal edilen bulguları görüntüle** projenin ihlal edilmiş bulgularını açar), **Bilinen istismar riskini incele** (**İstismar edilebilir bulguları incele** KEV listesindeki bulgularını açar) ya da **Kritik bulguları triyajla** (**Kritik bulguları aç** Kritik bulgularını açar). **Öncelik kuyruğunu aç** bulgu listesini önceliğe göre sıralı açar.

### Görünümler ve filtreler {#views-and-filters}

Tablonun üstündeki anahtar projeleri dilimler:

- **Tümü**: tüm projeler.
- **SLA ihlali**: en az bir açık SLA ihlali olan projeler.
- **Uyumlu**: SLA ihlali olmayan projeler.
- **KEV'de**: CISA KEV listesinde en az bir açık bulgusu olan projeler.
- **Eskimiş**: hiç taranmamış ya da son 30 günde taranmamış projeler.

Tabloyu **Ürün** açılır listesi, **Proje** adı araması ve **Kişi** araması (projenin yöneticisi ya da teknik irtibatı) ile daraltıp **Uygula**'yı seçin; **Sıfırla** filtreleri temizler.

Bir yönetici **Ayarlar › Uygulama › Filtreler › Hariç tutulan ürünler** (`EXCLUDED_TYPES`) ayarını yaptıysa o Ürünlerin projeleri Projeler sayfasında yer almaz; **Dahil edilen proje istisnaları** (`INCLUDED_PROJECTS`) adı yazılan projeyi Ürünü hariç tutulsa da listede tutar.

## Ürünler {#products-portfolio-directory}

**Envanter › Ürünler** (`/products`) her Ürün için bir kart gösterir: açıklaması, **N proje** çipi ve **Bağlı projeler** altında her projenin yöneticisi ile teknik irtibatı. **Görüntüle** proje sayfasını, Ürün adı ve **Ürünü yönet** Ürün sayfasını açar.

## Güvenliğim {#my-security}

**Çalışma › Güvenliğim** (`/home`) kendi projelerinizin bulgularını gösterir:

![Özet kartları ve düzeltilecekler listesiyle Güvenliğim sayfası](../img/start/my-security.png#only-light)
![Özet kartları ve düzeltilecekler listesiyle Güvenliğim sayfası](../img/start/my-security-dark.png#only-dark)

- Atanan kapsam: doğrudan, bir ekip üzerinden ya da üst Üründeki bir izinle size verilmiş projeler.
- Kartlar: **Kritik risk**, **Yüksek önem derecesi**, **Etkin toplam** (projelerinizin açık bulguları), **MTTR (ort.)** (yalnız projeleriniz değil, kurum geneli), **Yanlış pozitif oranı**, **Birikmiş işin ortalama yaşı** ve **Birikmiş iş yaş dilimleri**.
- **Güvenlik eğilimi (projeleriniz)** **Son 12 hafta** için **Yeni bulgular** ile **Giderilen bulgular**'ı karşılaştırır; **SLA uyumu** projelerinizin uyumunu çizer; **SLA'yı ihlal eden projeler** en çok ihlali olan en fazla beş projenizi listeler.
- **Bunları şimdi düzeltin (ilk 10)**: projelerinizin SLA bitiş tarihine göre sıralı on açık bulgusu (SLA'sı olmayanlar sonda); **Görüntüle** bulguyu açar.
- **Tarama kapsamı boşluğu uyarısı**, projelerinizden birinin güncel Gizli bilgiler ya da SCA taraması yoksa görünür.

## Haftalık özet {#weekly-brief}

**Çalışma › Haftalık özet** (`/brief`), `admin`, `sec_admin` ve `manager` hesapları için tek sayfalık **Haftalık güvenlik özeti**dir:

- **Etkin toplam**: açık bulgular ve bu hafta kaç tanesinin yeni olduğu; bir tarayıcının ilk yüklemesi **+ yeni bağlanan tarayıcılardan N** olarak ayrı gösterilir.
- **Kritik ve yüksek**, **Ort. MTTR** (kurum geneli), **Güvenlik puanı**, **Yanlış pozitif oranı**, **Birikmiş işin ortalama yaşı**, **Birikmiş iş yaş dilimleri**.
- **Düzeltme ve keşif eğilimi** (12 hafta) ve **SLA uyum eğilimi** (son 12 hafta).
- **Stratejik odak**: **Birikmiş işin azalması**, **MTTR hedefi**, **AI denetimi** ve **Triyaj kuyruğunu aç**.
- **AI inceleme doğruluğu ve güven metrikleri (son 90 gün)** ve **İşaretli AI incelemeleri (doğrulama gerekli)**: henüz kimsenin değerlendirmediği en yeni on işaretli AI incelemesi; **Doğrula** bulguyu açar.

## Genel arama {#global-search}

Üst çubuktaki arama kutusu (**Proje, paket, geliştirici, #bulgu ara…**; Ctrl+K ya da Cmd+K aynı aramayı pencere olarak açar) siz yazdıkça sonuçları gösterir; ok tuşları ve Enter birini açar.

- **Zafiyet**: bir CVE ya da GHSA kimliği **CVE sayfası** sonucu verir ve paneldeki CVE ya da duyuru sayfasını açar; bu kimliği taşıyan bulgular **Bulgular** altında listelenir (en çok beş).
- **Ürünler** ve **Projeler**: ada göre; sonuç Ürün ya da proje sayfasını açar.
- **Bulgular**: bulgu kimliği (`1042` ya da `#1042`) bulguyu açar.
- **Paketler**: projelerinizin güncel paket listelerinden adı yazdığınız metinle başlayan en çok beş paket, her birini tutan ortam sayısıyla; sonuç o paket için Bileşenler aramasını açar. `java` ya da `jdk` araması, Bileşenler genel görünümünün gösterdiği **Çalışma zamanlarını** da listeler. Son satır, **… için bileşen ara**, yazdığınız metin için Bileşenler aramasını açar.
- **Kişiler** (yalnızca `admin` ve `sec_admin`): ada ya da e-postaya göre kullanıcı hesapları; sonuç geliştirici profilini açar.

## Ayrıca bakınız {#see-also}

- [Giriş ve ilk bakış](sign-in-and-first-look.md)
- [Roller ve erişim](roles-and-access.md)
- [Bulgu çalışma alanı](../findings/workbench.md)
