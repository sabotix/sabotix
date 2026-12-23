---
title: Bileşenler
type: how-to
audience:
  - viewer
  - developer
  - maintainer
  - owner
  - manager
  - admin
  - sec_admin
verified: 0.9.13
updated: 2026-12-22
endpoints:
  - components.project_components
  - components.component_search
  - components.component_coverage
  - components.component_export
  - components.environment_sbom
  - components.stream_sbom
settings: []
enabled_by:
---

# Bileşenler {#components}

Bileşenler sayfaları, taramalarınızın her ortamda kurulu olarak bulduğu paketleri gösterir. Bu sayfalar iki soruyu yanıtlamanıza yarar: belirli bir paket nerede kurulu ve hangi ortamların hiç paket listesi yok. Bir projenin Bileşenler sayfasından bir ortamın yazılım malzeme listesini (SBOM) de indirebilirsiniz; dosyada bulgularınızdaki kararlar VEX olarak yer alır.

## Başlamadan önce {#before-you-start}

- Bir paket burada yalnız bir tarama onu listelediğinde görünür. Dependency-Check ve CycloneDX BOM taramaları okuduğu her paketi listeler. Trivy taraması ise tüm paketlerini listelemek üzere çalıştırıldığında listeler; deponun Trivy ile [Tarama başlat](../scans/manual-scans.md) taraması böyle çalışır.
- Her tarama akışının (bir tarayıcının bir ortamdaki taramaları) yalnız en yeni paket listesi gösterilir. Eski listeler geçmişe aittir ve görünmez. 30 günden uzun süredir yükleme yapmayan bir akış hiç gösterilmez (bkz. [Yüklemeyi bırakan akışlar](#stale)).
- Sayfalar yalnız görebileceğiniz şeyi gösterir. Projenin Bileşenler sayfasında bu, proje sayfasındaki projedir. Arama ve kapsam sayfalarında yalnız üzerinde yetki (grant) bulunan projeleri görürsünüz. `admin`, `sec_admin` ya da `manager` rolündeki kullanıcılar her projeyi görür.
- Bu sayfalar hiçbir şeyi değiştirmez. Bir indirmenin bıraktığı tek kayıt bir denetim kaydıdır.

## Projenin Bileşenler sayfası {#project-components}

1. Bir proje açın ve üst kısımdaki **Bileşenler** düğmesini seçin.
2. Birden çok tarayıcı listelese bile her satır bir ortamda, bir paketin bir sürümüdür. En çok açık bulgusu olan satırlar başta gelir, sonra paket, sürüm ve ortam sırası izlenir. Sütunlar **Paket**, **Sürüm**, **Ekosistem**, **Ortam**, **Tarayıcılar**, **Açık bulgular** ve **Son görülme** şeklindedir.
    - **Açık bulgular**, o ortamda o paket ve sürüm üzerindeki açık bulguların sayısını gösterir.
    - **Tarayıcılar**, paketi o sürümde en yeni listesinde bulunduran her tarayıcıyı ada göre sıralı olarak yazar.
    - **Son görülme**, bu listeler arasındaki en yeni tarama tarihidir.
3. Tek bir ortamı görmek için listeden onu seçin ve **Uygula** düğmesini seçin. **Temizle** düğmesi yeniden **Tüm ortamlar** görünümünü açar.
4. Tek bir ekosistemi görmek için **Tüm ekosistemler** listesinden onu seçin ve **Uygula** düğmesini seçin: `npm` gibi bir dil, Java çalışma zamanları için `jdk` ya da `amazon:2023` gibi bir işletim sistemi. Taranan bir imajın işletim sistemi paketleri, ekosistem olarak dağıtımıyla listelenir; Java çalışma zamanı **Çalışma zamanı** etiketi taşır. Ortamın kendi işletim sistemi tablonun üstüne ya da ortam adının altına yazılır ve bir satır değildir.
5. Paket listesi olmayan bir ortam asla boş bir tablo olarak gösterilmez. Seçtiğiniz ortamın listesi yoksa sayfa **Envanter yok** yazar ve bu ortamı hangi tür taramanın dolduracağını açıklar. Orada neyin kurulu olduğu bilinmediği için sayfa ortamın boş olduğunu söylemez.

## Yükseltme planı {#upgrade-plan}

Yükseltme planı, bir proje için tek bir soruyu yanıtlar: her paketin açık bulgularını hangi sürüm kapatır. Projenin ortamlarındaki açık paket bulgularını okur ve hiçbir şey yazmaz.

1. Bir projeyi açın ve üst bölümde **Yükseltme planı** seçeneğini seçin. Proje sayfasında bir ortam seçtiyseniz plan o ortam için açılır.
2. Sayfanın üstündeki bant, planın tamamını özetler: plan kaç paketi yükseltir, bu kaç açık bulguyu kapatır (kaçı kritik ya da yüksek) kaç bulgunun bilinen düzeltmesi olmadığı ve kaç bulgunun kurulu sürümden eski ya da ona eşit bir düzeltme adı verdiği.
3. Her satır tek bir pakettir; kaç sürümü kurulu olursa olsun. Sütunlar şunlardır:
    - **Paket**: yanında ekosistemi (örneğin PyPI ya da Maven) küçük bir etiket olarak gösterilir.
    - **Kurulu**: taramaların bulduğu her kurulu sürüm için bir çip; yanında sürümün bulunduğu ortamlar yazılır, örneğin `10.1.54 · Tag Release`. Sayfa tek bir ortamı gösteriyorsa ortamlar yazılmaz. Bir paketin sürümlerinin hedefleri farklıysa her çip kendi hedefini de gösterir.
    - **Hedef**: bilinen düzeltmesi olan her bulguyu kapatan en küçük sürüm; sürümlerin hedefleri farklıysa bunların en yükseği. **ana sürüm** etiketi, hedefin kurulu bir sürümden daha yüksek bir ana sürüm olduğunu, yani yükseltmenin kod değişikliği gerektirebileceğini söyler. Bir sürüm okunamıyorsa etiket gösterilmez. Paketin bulgularının hiçbirinin bilinen düzeltmesi yoksa hücre **Bilinen düzeltme yok** der. Sürümler sıraya konamıyorsa hedef gösterilmez. Hedefin altında küçük bir not, **Sürüm sırası okunamadı** ya da bilinen düzeltmesi olmayan bulgu sayısını söyler. İkinci bir not, kurulu sürümden eski ya da ona eşit bir düzeltme adı veren bulgu sayısını söyler ve paketin bulgularına bağlanır.
    - **Kapatır**: hedefin kapattığı açık bulgu sayısı; ardından yalnızca bulgusu olan ciddiyetler ve bunların kaçının bilinen istismar edilen (KEV) bulgular olduğu. Sayıyı seçerek paketin açık bulgularını, paket adıyla aranmış olarak proje sayfasında görün. Paketin birden çok sürümü olsa da bir bulgu bir kez sayılır.
    - **Issue**: paket ve sürüm için takip sisteminde açık bir issue varsa o issue. Seçerek issue'yu yeni sekmede açın. Sütun yalnızca sayfadaki bir satırın issue'su varsa görünür. Plan hiçbir issue oluşturmaz.
4. Bilinen düzeltmesi olan satırlar önce gelir. Bunların içinde, bilinen istismar edilen bulguları kapatan satırlar önce, sonra ciddiyete göre satırlar (Kritik'ten aşağıya) gelir. Hedefi olmayan satırlar en sona düşer.
5. Tek bir ortamı görmek için listeden onu seçin ve **Uygula** seçeneğini seçin. Tüm ortamları yeniden görmek için **Temizle** seçeneğini seçin.
6. Satırları, kurulu paket sürümü başına bir satır olarak; ortamlar, not ve issue ayrı sütunlarda olacak biçimde indirmek için **CSV** seçeneğini seçin. Düğme yalnızca plan dışa aktarılacak kadar küçükse görünür. Aksi halde bir ortam seçip yeniden deneyin.

Bir bulgunun düzeltmesi, panelin tuttuğu güvenlik duyurusu verisinden ya da tarayıcının o bulgu için bildirdiği düzeltme sürümünden gelir. Panelin bulamadığı bir sürüm asla tahmin edilmez.

İki not aynı şeyi söylemez. **Bilinen düzeltmesi olmayan** bulgunun hiçbir kaynakta düzeltme sürümü yoktur; plan bu bulguya yardım edemez. **Kurulu sürümden eski ya da ona eşit bir düzeltme adı veren** bulgu farklıdır: kurulu sürüm düzeltmeyle aynı sürümde ya da ondan yenidir, yani tarayıcı büyük olasılıkla kurulu sürümü kapsamayan bir sürüm aralığıyla eşleşmiştir; bu, olası bir yanlış pozitiftir. Böyle bir bulguda işlem yapmadan önce tarayıcının güvenlik duyurusuna bakın. Plan bu bulguları hedefin ve **Kapatır** sayısının dışında tutar. CSV'nin son sütunu, **Fix at or below installed**, bunların sayısını taşır.

Kapsamda açık paket bulgusu yoksa sayfa bunu söyler. Kapsamda, sayfanın plan çıkaramayacağı kadar çok açık paket bulgusu varsa plan göstermez ve bir ortam seçmenizi ister. Bileşen adı ya da sürümü olmayan bir paket bulgusu plana alınmaz ve sayfa bunların sayısını söyler.

## Özet {#overview}

Kenar çubuğunda **Envanter** bölümünde, **Projeler**'in altındaki **Bileşenler**'i seçin. Siz arama yapana kadar sayfa, kapsamınızdaki paketlerin özetini gösterir.

- Beş kutu: **Paketler** (en yeni listelerdeki farklı paketler), **Envanteri olan ortamlar** (envanteri olmayanların sayısı **Kapsam boşlukları** sayfasına bağlanır), **Açık bulgusu olan paketler** (yalnızca onları listelemek için seçin), **Ekosistemler** ve **Çalışma zamanları** (Java kurulumları; kutuların altında her üretici ve ana sürüm için, örneğin corretto 21, nerede kurulu olduğunu arayan bir bağlantı bulunur).
- Her paketin tek satır olduğu bir tablo: **Paket**, **Ekosistem**, **Kullanılan sürümler** (ilk beşi, sonra +N), **Projeler**, **Ortamlar**, en yüksek önem derecesiyle birlikte **Açık bulgular** ve lisans politikanızın kararıyla **Lisans**. Hiçbir lisans taraması paketi adlandırmadıysa lisans hücresi boş kalır.
- En çok açık bulgusu olan paketler önce gelir, ardından en çok projede kullanılanlar.
- Tabloyu daraltmak için bir ekosistem (ya da **Tüm ekosistemler**), bir ürün (**Tüm ürünler**) ya da bir proje (**Tüm projeler**) seçin, **Yalnızca açık bulgusu olanlar** kutusunu işaretleyin ve **Uygula**'yı seçin. Ürün ve proje süzgeçleri kutuları da değiştirir.
- Her sürümün nerede kurulu olduğunu görmek için paketin adını seçin; sayfa o paketi arar.

## Yüklü paketleri arama {#search}

1. Kenar çubuğunda **Envanter** bölümünde, **Projeler**'in altındaki **Bileşenler**'i seçin.
2. **Paket adı** alanına bir ad yazın. Bir ad, o adla başlayan bütün paketleri bulur; bu nedenle log4j, log4j-core ve log4j-api paketlerini bulur. Grubu olmayan bir ad, aynı artifact adına sahip Maven paketini de bulur. Kapsamı (scope) olmayan bir ad ise herhangi bir kapsamdaki npm paketini de bulur.
3. İsterseniz bir **Ekosistem** seçin ya da **Tüm ekosistemler** olarak bırakın, ardından bir **Sürüm aralığı** yazın. Sürüm aralığı için bir ekosistem gerekir. Aralığı virgülle ayrılmış koşullar olarak yazın; her koşulda >=, >, <=, < ya da = işlemlerinden biri bulunur, örneğin < 2.17.1. Karşılaştırma, seçtiğiniz ekosistemin sürüm kurallarını izler. Karşılaştırılamayan bir sürüm yine listelenir ve okunamaz olarak işaretlenir. Ekosistemler arasında `debian:12` gibi işletim sistemleri ve adı üretici olan (örneğin corretto) `jdk` bulunur. Alpine gibi bir apk dağıtımı için aralık değil, tek bir tam sürüm yazın.
4. **Ara** düğmesini seçin. Her satır bir kuruluma karşılık gelir ve **Proje**, **Ortam**, **Paket**, **Sürüm**, **Ekosistem**, **Tarayıcılar**, **Açık bulgular** ve **Son görülme** bilgilerini gösterir. En çok açık bulgusu olan satırlar başta gelir. Sayfa kaç kurulum bulduğunu da yazar.
5. Hiçbir şey eşleşmezse sayfa, kapsamınızdaki hiçbir güncel paket listesinde bu paketin olmadığını yazar. Bu, paketin olmadığının kanıtı değildir: paket listesi olmayan bir ortam neyi içerdiğini söyleyemez. Sayfa **Kapsam boşlukları** sayfasına bağlanır ve görebildiğiniz bu tür ortamların sayısını gösterir.

## Kapsam boşlukları {#coverage}

**Kapsam boşlukları** sayfası, son 30 günde Dependency-Check ya da Trivy tarafından taranan ama güncel paket listesi olmayan ortamları listeler. Tüm listeleri 30 günden eski olan bir ortam da bunlardandır ve **Paket listesi** sütunu son listesinin tarihini verir. Her satır **Proje**, **Ortam**, **Son tarama**, **Tarayıcı** ve **Paket listesi** bilgilerini gösterir. Bu durumdaki hiçbir ortam yoksa sayfa **Kapsam boşluğu yok** yazar.

Bir Trivy taraması, bir ortamı yalnız tüm paketlerini listelediğinde doldurur. Bir ortamı doldurmak için tarama şablonunu güncelleyin ve taramayı yeniden çalıştırın.

## Yüklemeyi bırakan akışlar {#stale}

Yüklemeyi bırakan bir tarama akışı (tarayıcısı kaldırılmış ya da başlığı veya servisi yeniden adlandırılmıştır) son paket listesini korur ve o listenin adını verdiği paketler artık olmayabilir. Bu yüzden Bileşenler sayfaları, arama ve CSV'si, özet, SBOM dosyaları ve **SBOM** menüsü bir akışın listesini yalnız akışın en yeni listesi en çok 30 günlükken kullanır. Projenin Bileşenler sayfası **N tarama akışı 30 günden uzun süredir yükleme yapmadı; paketleri gösterilmiyor** yazar ve bu akışları adıyla sayar. Yalnız böyle akışları olan bir ortamda **Envanter yok** görünür. Bu akışların bulguları olduğu gibi kalır.

## Bir aramayı CSV olarak dışa aktarma {#export}

Aramanın satırları varsa **CSV dışa aktar** aynı satırları bir CSV dosyası olarak indirir. Dosya, bir elektronik tablonun metin hücrelerini formül olarak çalıştırmayacağı biçimde yazılır. Her indirme denetim kaydına işlenir.

Aramada 50.000'den fazla satır varsa dışa aktarma yapılmaz: panel indirmeyi reddeder. Önce bir ekosistem ya da sürüm aralığıyla aramayı daraltın, ardından yeniden dışa aktarın.

## VEX'li SBOM indirme {#sbom}

SBOM, bir ortamın bileşenlerini CycloneDX 1.6 biçiminde, tek bir JSON dosyası olarak listeler. VEX ile birlikte aynı dosya, ortamın bulgularındaki kararlarınızın her bileşen için ne anlama geldiğini de söyler.

Projede en az geliştirici (developer) erişimi olan herkes ve `admin` ya da `sec_admin` rolündeki kullanıcılar SBOM indirebilir. Görüntüleyici (viewer) indiremez.

1. Projeyi açın ve **Bileşenler**'i seçin.
2. **SBOM** düğmesini seçin. Menüde her ortam listelenir; her ortamın altında **VEX'li SBOM** ya da **Yalnız SBOM** seçeneklerinden biri vardır.
3. Birini seçin. Tarayıcı dosyayı indirir. Dosyanın adında proje, ortam ve tarih bulunur.

Dosya, her ortamın en yeni listelerindeki paketleri, sürümleri, ekosistemleri ve bunları listeleyen tarayıcıları içerir. Projeyi, ortamı ve listelerin tarihlerini de adlandırır. İşletim sistemi paketleri dağıtımı adlandıran rpm, deb ya da apk Package URL'li bileşenlerdir; Java çalışma zamanı bir platform bileşeni, işletim sistemi ise bir işletim sistemi bileşenidir. VEX ile birlikte, bir pakete bağlı her bulgu için bir kayıt da içerir.

İki ya da daha fazla tarama akışı olan bir ortamda her akış da listelenir; her akışın altında **VEX'li SBOM** ve **Yalnız SBOM** seçenekleri vardır. Tarama akışı, bir tarayıcının tek bir servis için yaptığı yüklemedir; örneğin Trivy'nin `payments` raporu. Her satırda tarayıcının, rapor başlığının ve servisin adı yazar. Akışın dosyasında yalnızca o akışın en son listelediği paketler ve yalnızca o tarayıcı bulunur. VEX ile birlikte yalnızca o akışın bildirdiği bulgular ve bunlara verdiğiniz kararlar da gelir. Ortamdaki bütün kararlar için ortamın dosyasını indirin.

Bulgu bildirmeyen bir akışın, örneğin Syft'in CycloneDX SBOM'unun, VEX bölümü boştur. Bu, akışın kendine ait bulgusu olmadığı anlamına gelir; paketlerinde zafiyet olmadığı anlamına gelmez. Dosya bunu `secops:vex_scope` özelliğinde söyler. Dosyayı panel, sakladığı paket listesinden üretir. Yüklediğiniz dosyayı saklamaz; o dosya yeniden indirilemez.

Tablo, her kararın VEX dosyasında ne anlama geldiğini gösterir:

| Sabotix'teki karar | VEX dosyasının söylediği |
|---|---|
| Açık, doğrulanmamış | in triage: bulgu hâlâ incelemede |
| Açık, bir kişi tarafından doğrulanmış | exploitable, bir kişinin doğruladığı tarihle birlikte |
| Açık, bir tarayıcı, bir CI işi ya da bir içe aktarma tarafından doğrulanmış | in triage: bir tarayıcının bulguyu yeniden görmesi bir karar değildir |
| Giderildi | resolved, hiçbir taramanın bulguyu bildirmediği tarihle birlikte |
| Yanlış pozitif | false positive, girdiğiniz gerekçeyle birlikte |
| Risk kabul edildi | exploitable, yanıt olarak will not fix; panel, yukarı akım projenin düzeltmesi olmadığı için riski kendisi kabul ettiyse can not fix. Dosya riski kimin ve ne zaman kabul ettiğini söyler. Gerekçe ve kanıt dahil edilmez. |
| Kapsam dışı | etkilenmiyor (not affected), bir gerekçe olmadan |

Bir yapay zekâ değerlendirmesi VEX dosyasını asla değiştirmez: bu bir kanaattir, bir karar değildir. Yinelenen bir bulgu dosyada yer almaz.

50.000'den fazla bileşeni olan bir ortam indirilemez. Panel indirmeyi reddeder; dosyayı asla kısaltmaz.

## Ayrıca bakın {#see-also}

- [Ürün ve proje sayfaları](product-and-project-pages.md#project-page)
- [Tarama kapsamı](scan-coverage.md)
- [Taramaları içeri almak](../scans/getting-scans-in.md#scanners)
