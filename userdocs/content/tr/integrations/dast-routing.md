---
title: DAST yönlendirmesi
type: how-to
audience: [admin, sec_admin, maintainer, owner]
verified: 0.9.13
updated: 2026-12-22
endpoints:
  - dast_routing.index
  - dast_routing.new_rule
  - dast_routing.edit_rule
  - dast_routing.undo_move
  - dast_routing.scan_move
  - dast_routing.scan_move_submit
  - dast_routing.scan_moves
  - dast_routing.undo_scan_move
  - dast_routing.dismiss_suggestion
  - dast_routing.restore_suggestion
  - dast_routing.load_source
  - dast_routing.fetch_source
  - dast_routing.add_host
  - dast_routing.remove_host
  - dast_routing.toggle_host
  - dast_routing.add_login
  - dast_routing.replace_login_secret
  - dast_routing.toggle_login
  - dast_routing.remove_login
settings: []
enabled_by:
---

# DAST yönlendirmesi {#dast-routing}

DAST yönlendirmesi, bir Ürünün her DAST bulgusunun hangi Projeye ait olduğunu bulgunun URL'sine bakarak belirler. Bir kural bir ana makineyi, isteğe bağlı bir yol önekini ve bir Projeyi adlandırır; Ürünün her DAST yüklemesine uygulanır.

Aynı sayfa, Sabotix'in kendisinin tarayabileceği web [ana makinelerinin](#hosts) Ürün listesini de tutar. Liste, [DAST tarama tanımlarının](../scans/scan-definitions.md#dast-definitions) iznidir.

## Başlamadan önce {#before-you-start}

- Oturum açmış herkes bir Ürünün DAST yönlendirmesi sayfasını açıp yönlendirilmemiş bulgularını ve kurallarını görebilir. Sayılar yalnız kişinin görebildiği Projeleri kapsar.
- Kural yazmak, değiştirmek ya da silmek, bulgu taşımak ve **Öneriler** sekmesi için `admin` ya da `sec_admin` rolü ya da Üründe bakımcı ya da sahip düzeyi gerekir. Başkaları için sayfada **Yeni kural** düğmesi ve **Öneriler** sekmesi görünmez.
- Sayfayı açabilen herkes **Ana makineler** sekmesini okuyabilir. Ürünün ana makine listesini yazmak için Üründe sahip düzeyi ya da `admin` veya `sec_admin` rolü gerekir; Proje bakımcısı yazamaz. Kurulum geneli listeyi yalnız `admin` yazar.

## Yönlendirilmemiş bulguları görme {#viewing-unrouted-findings}

Bir yükleme, Ürünün etkin bir kuralı olduğu sürece bir bulguyu yönlendirilmemiş diye işaretler. Henüz kuralı olmayan bir Ürünün burada gösterecek bir şeyi yoktur; **Öneriler** sekmesi bu ilk yüklemeleri de listeler.

1. Ürün sayfasını açın ve **DAST yönlendirmesi**'ni seçin. Düğme, hiçbir kuralın yönlendirmediği kaç açık DAST bulgusu olduğunu gösterir.
2. **Yönlendirilmemiş bulgular** sekmesi dört sayıyla açılır: **Yönlendirilmemiş, açık**, **URL yok**, **Hedef hariç tutulmuş** ve **Son yönlendirilmiş yükleme**.
3. Tablo bulguları önce ana makineye, sonra yola göre gruplar. Bir yolun sayısı altındaki yolları da içerir. Her yol için **Açık** bulguları, **Kapalı** bulguları, **Önem derecesi**'ni, **Şu an nerede** (bulguların şimdi bulunduğu yer) ve **Son görülme**'yi gösterir.
4. **Bulgular**, bulgu listesini o ana makine ve yola göre süzerek açar. **Bulgularda aç**, Ürünün tüm yönlendirilmemiş bulguları için açar.
5. **Kapalı**, o yolun altında artık açık olmayan (düzeltilmiş, yanlış pozitif, yinelenen, kapsam dışı ya da risk kabullü) ve hiçbir kuralın yönlendirmediği bulguları sayar. Bir kural bunları açık bulgularla birlikte taşır; bu yüzden sayı, kuralı oluşturmadan önce taşıma önizlemesinin neyi listeleyeceğini gösterir.

URL'si olmayan bulgular yola göre yönlendirilemez, bu yüzden taramanın yüklendiği Projede kalırlar; bu genellikle site düzeyinde bir uyarıdır. Nessus ve OpenVAS gibi bir ana makine ile port bildiren tarayıcılar ana makineye göre yönlendirilir: onları yalnızca yolu boş bir kural alır ve tablo bunları **Tüm ana makine** olarak listeler. O satırdaki **Kural oluştur** böyle bir kuralı doldurur.

**Kurallar** sekmesinde, etkin kuralı olmayan bir Ürün (henüz kuralı yok ya da tüm kuralları devre dışı) için, her DAST bulgusunun yüklendiği Projede kaldığı ve eşleşmeyen URL'lerin ilk kural oluşturulunca yönlendirilmemiş diye işaretleneceği yazar.

## Kural oluşturma {#rules}

1. **Kurallar** sekmesini açın ve **Yeni kural**'ı seçin. **Yönlendirilmemiş bulgular** sekmesinde bir satırdaki **Kural oluştur**, aynı formu o ana makine ve yol dolu olarak açar.

    ![Üç kuralı, her birinin bulguları gönderdiği Projeyi ve durumunu gösteren DAST yönlendirmesi Kurallar sekmesi](../img/integrations/dast-routing.png#only-light)
    ![Üç kuralı, her birinin bulguları gönderdiği Projeyi ve durumunu gösteren DAST yönlendirmesi Kurallar sekmesi](../img/integrations/dast-routing-dark.png#only-dark)

    ![DAST yönlendirmesinin Yeni kural penceresi](../img/integrations/dast-rule-form.png#only-light)
    ![DAST yönlendirmesinin Yeni kural penceresi](../img/integrations/dast-rule-form-dark.png#only-dark)
2. Formu doldurun:
    - **Ana makine**: port 80 ya da 443 değilse portla birlikte, örneğin `admin.example.com:8443`.
    - **Yol öneki**: öneki ve altındaki her şeyi kapsar. `/api/payments`, `/api/payments/7`'yi alır, `/api/paymentsx`'i almaz. Boşsa tüm ana makine.
    - **Gönderilecek proje**: aynı Ürünün bir Projesi. Bulgular onun aynı adlı ortamına düşer.
    - **Etkin: sonraki yüklemeleri yönlendir**: devre dışı bir kural hiçbir şey yönlendirmez.
    - Taşıma kutusu, **Bu kuralın kapsadığı N bulguyu şimdi taşı**. Yeni bir kuralda, taşınacak bir şey varsa işaretli başlar.
3. **Önizleme: henüz hiçbir şey yazılmadı** kartı kuralın şimdi kapsadığı bulguları listeler: her birinin nereden geldiği, neden orada olduğu ve kaçının açık, kaçının kapalı olduğu.
4. **Kural oluştur**'u ya da taşıma kutusu işaretliyse **Kuralı oluştur ve N bulguyu taşı**'yı seçin.

Taşınan bulgular notlarını, triyajını, risk kabulünü, issue bağlantılarını ve tarihlerini korur. Kutu işaretsizse yalnız sonraki yüklemeler yönlendirilir; önceden yüklenmiş bulgular, bir tarama onları orada kapatana kadar bulundukları yerde kalır.

Bir kural nasıl eşleşir:

- En uzun eşleşen önek kazanır. Öneki olmayan bir kural ana makinesinin geri kalanını alır.
- Bir önek yalnız kendi alt ağacını kapsar.
- Ana makinenin harf büyüklüğü, varsayılan port, sorgu ve parça önemli değildir.

Hedef Proje taramalardan hariç tutulmuşsa içine hiçbir şey taşınamaz. Kural yine de kaydedilebilir; bulguları hariç tutma kalkana kadar yönlendirilmemiş kalır. Bir bulgu hedef Projede zaten açıksa iki kopya da içeri taşınır; sonraki tarama birini tutar, ötekini kapatır.

## Kuralları değiştirme ve silme {#managing-rules}

**Kurallar** sekmesi her kuralı **Ana makine**, **Yol öneki**, **Proje**, **Durum**, **Yönlendirilmiş, açık**, **Son eşleşme** ve **Oluşturan** ile listeler. Bir kuralı değiştirmek için **Düzenle**'yi, açıp kapatmak için **Devre dışı bırak** ve **Etkinleştir**'i seçin.

Ürünün son etkin kuralını devre dışı bırakmak bulgularının yönlendirme işaretlerini temizler; bu yüzden sayfa önce sorar. **Kuralı sil**, düzenleme formunda bir kuralı siler; yönlendirdiği bulgular bulundukları yerde kalır.

## Taşımayı geri alma {#undoing-finding-moves}

1. Kuralı **Düzenle** ile açın. **Bu kuralın taşımaları** kartı her taşımayı listeler.
2. **Taşımayı geri al**'ı seçin ve onaylayın.

Bulgular önceki yerlerine döner ve kural devre dışı kalır. Bir taşıma, hedef Projenin sonraki taramasına kadar geri alınabilir; sonra düğmenin yerini nedeni alır.

## Taramayı taşıma {#moving-a-scan}

Bir tarama yanlış Projeye yüklendiyse kural yazmadan taşıyın. Bu yalnız DAST için değil, her tarayıcı için geçerlidir ve yalnız aynı Ürünün Projeleri arasında çalışır.

1. Projeyi ve **Ayrıntılı içe aktarma geçmişi**'ni açın. Taramanın satırında **Taşı**'yı seçin.
2. Projeyi ve isterseniz Ortamını seçin. Seçmezseniz aynı adlı Ortam kullanılır, yoksa oluşturulur. **Önizle**'yi seçin.
3. Önizleme bulguları (açık ve kapalı), taramanın yüklemelerini ve hedefte zaten açık olan bulguları sayar. **Taşı**'yı seçin.

Taramanın her bulgusu notları, kararları, risk kabulleri ve sorun bağlantılarıyla taşınır. Her iki Projede de bakımcı veya sahip düzeyi ya da `admin` veya `sec_admin` rolü gerekir.

Taramanın sonraki yüklemesi, pipeline'ın hedefi değişmedikçe yine eski Projeye düşer. URL'li bir DAST taraması için yönlendirme kuralı daha iyi çözümdür, çünkü sonraki yüklemeyi de yakalar; önizleme ana makine doldurulmuş kural formuna bağlanır.

**Tarama taşımaları** Ürünün son taşımalarını listeler. **Geri al**, iki Projeden birinin sonraki taramasına kadar bulguları geri verir.

## Öneriler {#suggestions}

**Öneriler** sekmesi hiçbir kuralın kapsamadığı açık DAST bulgularını ana makine ve yol önekine göre gruplar ve her birinin büyük olasılıkla hangi Projeye ait olduğunu söyler. Bir öneri hiçbir zaman kural yazmaz.

- **Kabul et**, Proje önceden seçiliyse kural formunu ana makine, önek ve Projeyle dolu açar. Kural yalnız kaydettiğinizde oluşur ve denetim kaydı bir öneriden geldiğini not eder.
- **Kural oluştur**, Proje size bırakıldığında aynı işi yapar.
- **Yoksay**, ana makineyi ve öneki geri alana kadar gizler; isteğe bağlı bir not yazabilirsiniz. Bulgular bulundukları yerde kalır ve hâlâ yönlendirilmemiş sayılır.
- **Yoksayılan öneriler** kartı gizlediklerinizi listeler; **Geri al** biri geri getirir.

**Hedef nasıl eşlenir** kartı düzeyleri açıklar. Belge Projenin kendi deposundan geliyorsa ya da bir servis adı Proje adına eşitse eşleşme yüksek, normalleştirilmiş adlar eşitse orta, adlar bir sözcüğü paylaşıyor ve tek aday varsa düşüktür. Eşleşme yoksa ya da birden çoksa Projeyi siz seçersiniz.

## Kaynaklar {#sources}

Kaynaklar panele hangi servisin hangi ana makine ve yola yanıt verdiğini söyler; böylece bir öneri Proje ve kanıt kazanır. Kaynak yoksa öneriler yalnız bulgulardan gelir. **Öneriler** sekmesindeki **Kaynaklar** kartı kaynak eklemenin iki yolunu sunar.

- **Bir Ingress ya da HTTPRoute listesi ya da bir OpenAPI belgesi yükleyin**, ardından **Yükle**. Dosya JSON ya da YAML olur, en çok 2 MiB: Kubernetes Ingress (API sürümü v1), Gateway API HTTPRoute, OpenAPI 3.x ya da Swagger 2.0. Yalnız yönlendirme için gereken alanlar okunur. Secret'lar, ConfigMap'ler, annotation'lar ve güvenlik şemaları okunmadan atlanır; dosyanın kendisi saklanmaz.
- **Bir projenin deposundan oku**: Projeyi, bir **Dal ya da etiket**'i seçin ve **Oku**'yu seçin. Panel depo kökünde ve `docs/`, `api/`, `k8s/`, `deploy/` ile `manifests/` altında `openapi` ve `swagger` dosyalarını ve adı `*ingress*` ya da `*httproute*` olan manifestleri okur; tek bir commit'ten en çok 20 dosya. Helm şablonları okunmadan atlanır. Okuma deponun bağlantısı üzerinden ve yalnız **Oku**'yu seçtiğinizde yapılır. Deposu okunamayan bir Proje soluk görünür.

Kart her kaynağı **Tür**, **Etiket**, **Satır**, **Yüklenme** ve **Durum** ile listeler: Güncel, Yerini yenisi aldı ya da Kaldırıldı. Aynı tür ve adla yeni bir yükleme öncekinin yerini alır. **Kaldır** bir kaynağı kapatır ve önerilerini düşürür; önceden oluşturulmuş kurallar kalır. Yerine yenisi geçen ya da kaldırılan bir kaynak tarihiyle birlikte 90 gün saklanır, sonra silinir.

Bir pipeline da aynı dosyaları gönderebilir: dosya ve Ürün adıyla `POST /api/v3/dast-route-sources/`, Ürünü kapsayan `import` kapsamlı bir API token'ı ile. Kaynak bu durumda geldiği yer olarak **CI** gösterir, dosyanın adı da etiketidir. Dosya göndermek hiçbir kural yazmaz.

## Ana makineler {#hosts}

Sabotix, bir web adresini yalnız ana makinesi bir listede olduğunda kendisi tarar. Proje bakımcısı bir [DAST tarama tanımını](../scans/scan-definitions.md#dast-definitions) yalnız Ürünün listesinde ya da kurulum geneli listede olan bir ana makine için kaydedebilir; böylece bakımcı, Ürün sahiplerinin listelemediği bir ana makineye tarama yöneltemez. Aynı denetim tarama kuyruğa alındığında ve başladığında yeniden çalışır.

Ürün sayfasını açın, **DAST yönlendirmesi**'ni, sonra **Ana makineler** sekmesini seçin. Sekme iki liste gösterir: Ürünün kendi listesi ve **Kurulum geneli ana makineler**. Her satır **Ana makine**yi, **Port**unu, **Şemalar**ını, **Etkin taramalar**ın izinli olup olmadığını, **Durum**unu ve **Ekleyen**i gösterir.

### Hangi listeyi kim yazar {#host-writers}

- **Ürünün listesi:** Ürünün bir sahibi (doğrudan ya da bir ekip aracılığıyla), bir `admin` ya da bir `sec_admin`. Proje bakımcısı ve yalnız bir Projenin sahibi olan kişi listeyi okuyabilir, değiştiremez.
- **Kurulum geneli liste:** yalnız bir `admin`. Her Ürüne uygulanır.

### Ana makine listeleme {#listing-a-host}

1. **Ana makineler** sekmesinde, değiştirebildiğiniz listenin altındaki formu doldurun:
    - **Ana makine**: yalnız DNS adı, örneğin `app.example.com`. Şema, yol ya da port yazmayın. Küçük harfle kaydedilir.
    - **Port**: boş bırakılırsa yalnız 80 ve 443 portları. Bir sayı yalnız o portu belirtir; bu yüzden `https://app.example.com:8443/` için `8443` portlu bir satır gerekir. Bir ana makinenin farklı portlarla birden çok satırı olabilir.
    - **Not**: serbest metin, en çok 500 karakter.
    - **https'in yanında düz http'ye de izin ver**: işaretli değilse yalnız `https` adreslerine izin verilir.
    - **Etkin taramalara izin ver (hedefteki verileri değiştirirler)**: işaretli değilse ana makine **Yalnızca pasif**tir. Etkin tarama formlar gönderir ve saldırı istekleri yollar; bu yüzden bu izni ve tanımdaki onayı gerektirir.
2. **Ana makineyi listeye ekle**'yi seçin.

Bu Ürünün yönlendirme kurallarından biri zaten bir ana makineyi adlandırıyorsa sekme onu bir düğme olarak sunar. Düğmeyi seçmek ana makineyi listeler; bir yönlendirme kuralı bir ana makineyi kendiliğinden listelemez.

Her değişiklik, yapan kişiyle birlikte denetim günlüğüne yazılır.

### Tam adlar ve sonekler {#host-suffix}

Bir Ürünün listesindeki satır tam bir addır: `app.example.com`, `www.app.example.com` adresini kapsamaz. Bir `admin` kurulum geneli listeye `*.example.com` biçiminde bir sonek satırı da yazabilir. Bu satır `example.com` altındaki adları kapsar, `example.com` adresinin kendisini kapsamaz ve en az iki etiket ister: `*.com` gibi bir üst düzey alan adının tamamı reddedilir. Birden çok satır uyduğunda önce Ürünün tam satırı, sonra kurulumun tam satırı, sonra en uzun sonek kullanılır.

### Bir ana makineyi kapatma ve kaldırma {#host-status}

**Kapat** satırı tutar ve artık hiçbir şeye izin vermez; **Aç** onu geri getirir. **Kaldır** satırı siler. Ana makineye dayanan bir tanım silinmez: bir sonraki kaydında reddedilir ve değişiklikten önce kuyruğa alınmış bir tarama başlamaz. Tarama "DAST ana makine listesi bu tarama için artık app.example.com adresine izin vermiyor; tarama başlatılmadı." iletisiyle başarısız olur; ana makine yeniden listelendikten sonra taramayı yeniden çalıştırırsınız.

### Neler reddedilir {#host-refusals}

Aynı kurallar ana makine satırları ve bir DAST taramasının her web adresi için geçerlidir:

- Herhangi bir yazımda bir IP adresi: noktalı, tek sayı, onaltılık, sekizlik ya da köşeli parantezli IPv6. Ana makineyi DNS adıyla yazın.
- Yerel makinenin adı ve altındaki adlar.
- Adreste kullanıcı adı ya da parola (`https://user@app.example.com/`).
- Sorgu dizesi ya da parça (`?a=1`, `#top`).
- `http://` ve `https://` dışındaki her şema ve 1 ile 65535 arasında olmayan bir port.

Sabotix bir ana makine adını hiçbir zaman çözümlemez. Liste kimin taranabileceğini söyler; tarama runner'ının nelere ulaşabileceğini kurulumun ağı belirler. Runner'ın ulaşamadığı bir ana makine, örneğin özel bir ağ adresindeki biri, tarama başladığında "hedef tarama runner'ından yanıt vermedi" iletisiyle başarısız olur; bir yöneticiye başvurun.

## Tarama giriş bilgileri {#scan-logins}

Tarama giriş bilgisi, bir [DAST taramasının](../scans/scan-definitions.md#dast-login) oturum açmış bir kullanıcının gördüğünü görmesini sağlar: Sabotix, kimlik sağlayıcınızdan aldığı bir token'ı tek bir ana makineye gönderir. Ürünün bir sahibi, bir `admin` ya da bir `sec_admin` giriş bilgilerini **Ana makineler** sekmesinde [ekler](#host-writers); sekme her birinin adını, ana makinesini, türünü ve istemci kimliğini gösterir.

**Tür**ü seçin: **Tarama istemcisi (istemci kimlik bilgileri)** ya da **Tarama kullanıcısı (parola akışı, açık istemci)**; ikincisi **Kullanıcı adı (yalnızca tarama kullanıcısı)** de ister. **Ad**, **Ana makine**, **Token uç noktası**, **İstemci kimliği**, **Gizli bilgi** (istemci gizli anahtarı ya da kullanıcının parolası) ve **Kapsam (isteğe bağlı)** alanlarını doldurup **Giriş bilgisi ekle**'yi seçin. Ana makine [listelenmiş](#listing-a-host) olmalıdır; token yalnız ona gider. Token uç noktası https olmalı ve listelenmiş bir ana makinede ya da bu kurulumun Keycloak'unda olmalıdır.

Gizli bilgi bir daha gösterilmez. Onu **Değiştir**, giriş bilgisini **Kapat** ya da **Kaldır**. Kapatılmış ya da kaldırılmış bir giriş bilgisini saklayan tanım, bir sonraki kaydında reddedilir.

## Ayrıca bakın {#see-also}

- [Entegrasyonlar genel bakış](overview.md)
- [Taramaları içeri almak](../scans/getting-scans-in.md)
- [Proje yönetimi](../projects/project-management.md)
