---
title: Tarama tanımları
type: how-to
audience: [viewer, developer, maintainer, owner, sec_admin, admin]
verified: 0.9.13
updated: 2026-12-22
endpoints:
  - scan_definitions.project_definitions
  - scan_definitions.new_definition
  - scan_definitions.edit_definition
  - scan_definitions.definition_history
  - manual_scans.run_scan_form
  - manual_scans.run_dast_form
  - manual_scans.schedules
  - manual_scans.job_detail
settings: []
enabled_by:
---

# Tarama tanımları {#scan-definitions}

Bir projenin nasıl taranacağını bir kez kaydedin; sonra çalıştırın, zamanlayın ya da CI'dan adıyla çağırın.

Tarama tanımı tek bir tarayıcıyı ve o tarayıcının nasıl çalışacağını tutar: kapsam, dışarıda bıraktıkları, seçenekleri
ve varsa ek argümanlar. Manuel tarama, zamanlama ve CI taraması aynı tanımı çalıştırabilir; böylece her çalıştırma aynı
şekilde tarar.

ZAP'ın Sabotix'in kendisinden çalıştırdığı bir web adresi taraması da aynı şekilde, bir [DAST tarama tanımı](#dast-definitions) olarak kaydedilir.

![Bir projenin tarama tanımları](../img/scans/scan-definitions.png#only-light)
![Bir projenin tarama tanımları](../img/scans/scan-definitions-dark.png#only-dark)

## Başlamadan önce {#before-you-start}

- Projeyi açabilen herkes tanımlarını, her birinin en son ne zaman çalıştığını ve bir sonraki çalıştırmayı görür.
- Tanım oluşturmak, değiştirmek ve zamanlamak için projede `maintainer` ya da `owner` düzeyi veya
  `sec_admin` ya da `admin` rolü gerekir. **Şimdi çalıştır** DAST tarama tanımı dışında `developer` düzeyine de açıktır; DAST tarama tanımını yalnız onu zamanlayabilenler başlatabilir. Diğer kullanıcılar listeyi
  düğmeler olmadan görür.
- Bir tanımı çalıştırmak için manuel taramaların kurulmuş olması gerekir; her [manuel tarama](manual-scans.md) gibi.

## Tanım oluşturma {#create}

1. Projeyi açın, sonra **Tarama** › **Tarama tanımları**'na gidin.
2. **Yeni tarama tanımı**'na tıklayıp tarayıcıyı seçin. Form o tarayıcının seçeneklerinden oluşur; tanımın tarayıcısı
   sonradan değişmez.
3. Bir ad verin: harf, rakam, nokta, alt çizgi ve tire. CI taraması tanımı bu adla çağırır.
4. Gerekenleri doldurun: **Kapsam yolları**, tarayıcının seçenekleri ve **Ek argümanlar**. Boş bıraktığınız alan
   kurulumun varsayılanını kullanır.
5. **Ortam** alanını **Tüm ortamlar** olarak bırakın ya da tanımı tek bir ortama bağlayın.
6. **Tarama tanımını kaydet**'e tıklayın.

Proje sayfasındaki **Tarama** menüsü, projenin şu anda çalıştırabileceği tanım sayısını gösterir: projenin açık
tanımları ile ürününün, projenin üstüne yazmadığı ya da kapatmadığı açık şablonları.

### Trivy dizin hariç tutmaları {#trivy-skip-dirs}

Varsayılan olarak bir depo Trivy taraması `**/tests`, `**/test` ve `**/*.Tests` kalıplarına uyan test dizinlerini atlar (**Trivy Image** ile yapılan kapsayıcı imajı taramaları bu kalıpları kullanmaz).

- **Atlanan dizinler**, bu varsayılanların yanında atlanacak depo göreli dizinlerini ekler.
- **Ek argümanlar**, glob kalıplarıyla ya da depo içindeki yollarla `--skip-dirs` kullanımına izin verir (örneğin ayrı satırlarda `--skip-dirs` ve `**/vendor` ya da `--skip-dirs=**/vendor`). Bir Trivy tanımı **Ek argümanlar** içinde kendi `--skip-dirs` değerini verdiğinde, bu kalıplar varsayılan test dizini kalıplarının yerini alır. Depo dışındaki yollar ve `..` parçaları reddedilir.

## Tanımı çalıştırma ve zamanlama {#run-and-schedule}

Listedeki her satırda iki düğme vardır:

- **Şimdi çalıştır**, **Tarama başlat** sayfasını tanım seçili ve salt okunur olarak açar. DAST tarama tanımı için [DAST çalıştırma sayfasını](dast-scans.md#dast-run) açar. Projede birden fazla ortam
  varsa ve tanım bir ortama bağlı değilse ortamı, ardından branch'i seçip **Şimdi çalıştır**'a tıklayın. Başka
  ayarlarla çalıştırmak isterseniz **Bu tanım olmadan çalıştır**'a tıklayın.
- **Zamanla**, **Tarama zamanlamaları** sayfasını tanım seçili olarak açar. Sıklığı ve saati seçip
  **Zamanlamayı kaydet**'e tıklayın. Tek bir ortama bağlı tanımda **Zamanla** düğmesi yoktur; DAST tarama tanımı bunun dışındadır, kendi ortamında zamanlanır; bkz. [DAST taramasını zamanlama](dast-scans.md#dast-schedule).

Liste ayrıca her tanım için şunları gösterir:

- **Son çalışma**: bu projedeki en son taramasının durumu (o taramaya bağlantılı) ve tarihi.
- **Sonraki çalıştırma**: projenin zamanlamasının onu bir sonraki çalıştıracağı zaman ya da tire.

## DAST tarama tanımları {#dast-definitions}

DAST tarama tanımı, ZAP'ın Sabotix'in kendi tarama runner'ından tarayacağı tek bir web adresini tutar. Deposu, branch'i ve kapsam yolu yoktur; tek bir Ortama bağlıdır. Kaydetmek için projede `maintainer` ya da `owner` düzeyi veya `sec_admin` ya da `admin` rolü gerekir; `developer` onu kaydedemez ve başlatamaz. Çalıştırmak için bir yöneticinin ZAP'ı kurmuş olması gerekir: **Tarama gönderimi** **Doğrudan (Kubernetes Job)** ise **Ayarlar › Taramalar › Runner** altındaki **ZAP imajı**; **Tarama runner'ları** seçiliyse `dast` etiketli ve ZAP bulunan bir runner, bkz. [Tarama runner'ları](../administration/scan-runners.md). Ayrıca bkz. [DAST taraması çalıştırma](dast-scans.md#dast-run).

**Kaydetmeden önce**, web adresinin ana makinesi projenin Ürününün DAST ana makine listesinde ya da kurulum geneli listede olmalıdır. Bakımcı ana makine ekleyemez: Ürünün bir sahibinden onu **Ana makineler** sekmesinde listelemesini isteyin; bkz. [Ana makineler](../integrations/dast-routing.md#hosts). Liste olmadan form adresi, Ürünün adını ve ana makinenin nereye ekleneceğini söyleyerek reddeder.

1. Projenin adres için bir Ortamı olduğundan emin olun. Depo istemez; bu yüzden depo adresi boş bir Ortam, örneğin `dast-production` adlı biri, uygundur. Ortamı olmayan bir proje formda bunu söyler: önce bir Ortam oluşturun.
2. Projeyi açın, sonra **Tarama** › **Tarama tanımları**'na gidip **Yeni tarama tanımı**'nı seçin. ZAP tarayıcısını seçin.
3. Her tanımda olduğu gibi bir ad verin.
4. Formu doldurun:
    - **Ortam**: zorunlu. Web adresi bu Ortama aittir, başka hiçbirine değil.
    - **Taranacak web adresi**: `http://` ya da `https://` ve bir DNS adı; gerekirse port ve yol. IP adresi, yerel makinenin adı, kullanıcı adı ya da parola, sorgu dizesi olmaz.
    - **Örümcek süresi (dakika)**: ZAP'ın rapor vermeden önce adresten başlayarak bağlantıları ne kadar izleyeceği, 1 ile 30. Boş 5 demektir. Örümcek süresi artı pasif tarama için 10 dakika, kurulumun tarama süre sınırına sığmalıdır; sığmazsa tanım reddedilir. [API taramasında](#dast-api) uygulanmaz.
    - **Mod**: **Pasif** ya da **Etkin**; aşağıya bakın.
    - **Servis**: akışın servis adı. Boş `web` demektir.
    - **Akış**: gösterilir, düzenlenemez.
    - **API belgesi**: olağan bir web taraması için **Yok: web adresinden bağlantıları izle**, ya da bir API'yi taramak için bir OpenAPI belgesi kaynağı; bkz. [API taramaları](#dast-api). **Belge adresi**, **Depodaki belge yolu**, **Dal ya da etiket** ve **Veriyi değiştiren işlemleri gönder** ona aittir.
    - **Tarama giriş bilgisi** ve **Kontrol adresi**: isteğe bağlı, oturum açmış bir kullanıcı olarak taramak için; bkz. [Oturum açma](#dast-login).
5. **Tarama tanımını kaydet**'e tıklayın.

DAST tarama tanımı Ürün şablonu olamaz: bir web adresi tek bir projenin tek bir Ortamına aittir.

### Pasif ve etkin {#dast-modes}

**Pasif** varsayılandır. ZAP adresin bağlantılarını izler ve yanıtları okur; uygulamaya saldırmaz.

**Etkin** ayrıca formlar gönderir ve bulduğu her parametreye saldırı istekleri yollar; hedefte veri oluşturabilir, değiştirebilir veya silebilir. İkisi de gerekir:

- **Ana makineler** sekmesindeki ana makine satırında **Etkin taramalara izin ver (hedefteki verileri değiştirirler)** işaretli olmalı; böylece **Etkin taramalar** sütunu **İzinli** der ve
- formdaki onayınız: bu adrese karşı etkin tarama çalıştırma yetkiniz olduğunu ve bunun orada verileri değiştirebileceğini veya silebileceğini söyleyen kutu.

Onay adınız, tarih ve ana makineyle birlikte kaydedilir. Adresi başka bir ana makineye değiştirmek ya da pasif bir tanımı etkine çevirmek yeniden onay ister; pasife dönmek onayı düşürür. Çalıştırma sayfası, zamanlama ve CI çağrısı etkin bir tanımı kırmızıyla gösterir. Bir çalıştırmanın geçersiz kılması etkin bir tanımı başka bir ana makineye yöneltemez.

### Servis ve akış {#dast-stream}

Bir DAST tarama tanımının bulguları tek bir akışa gelir: Ortamı, ZAP tarayıcısı, başlık ve servis. Başlık `DAST ` ve tanımın adıdır; tanım oluşturulurken yazılır ve hiç değişmez: tanımı yeniden adlandırmak akışını korur. **Servis**'e de aynı gözle bakın: akış onu içerir; bu yüzden sonradan değiştirilen bir servis, sonraki taramanın yeni bir akış açmasına yol açar ve eski bulgular olduğu yerde kalır.

Aynı adresin bir ZAP raporunu yükleyen bir CI job'unun, varsayılan olarak başka başlıklı kendi akışı vardır; böylece ikisi birbirinin bulgularını kapatmaz.

### Oturum açma {#dast-login}

Giriş bilgisi olmadan DAST taraması, oturum açmamış bir ziyaretçinin gördüğünü görür. Oturum açmış bir kullanıcı olarak taramak için bir tarama giriş bilgisi seçin. Giriş bilgilerini Ürünün bir sahibi, bir `admin` ya da bir `sec_admin` **Ana makineler** sekmesinde ekler; bkz. [Tarama giriş bilgileri](../integrations/dast-routing.md#scan-logins).

- **Tarama giriş bilgisi**: liste, projenin Ürününün açık olan giriş bilgilerini adı ve ana makinesiyle gösterir. Varsayılan **Giriş bilgisi yok: oturum açmadan tara**'dır. Bir giriş bilgisi tek bir ana makine içindir: web adresinden başka bir ana makine için olan, kaydederken reddedilir.
- **Kontrol adresi**: isteğe bağlı. Hedefin, yalnız oturum açıldığında başarı durumuyla (2xx) yanıt veren bir adresi, örneğin `https://app.example.com/api/me`. Web adresiyle aynı şemaya, ana makineye ve porta sahip olmalı ve bir giriş bilgisi ister. Sabotix, ZAP başlamadan önce bu adresi token ile bir kez sorar; başka bir yanıt taramayı durdurur. Boş bırakılırsa giriş bilgisi kontrol edilmez.

ZAP bundan sonra token'ı web adresinin kendi ana makinesine ve portuna giden her istekle gönderir ve tarama sırasında yeniler. Örümceğin bir bağlantıyla ulaştığı başka bir ana makineye ya da porta hiçbir şey göndermez. Bir çalıştırmanın geçersiz kılması yolu değiştirebilir, ana makineyi değiştiremez: başka bir ana makineye karşı çalıştırma giriş bilgisini kullanamaz. Giriş bilgili etkin tarama, o giriş bilgisinin kullanıcısı olarak veriyi değiştirir; çalıştırma sayfası bunu söyler.

Tarama sayfası, giriş bilgisinin adıyla bir **Tarama giriş bilgisi** satırı gösterir ve şunlardan birini yazar: **Kimlik doğrulandı: evet**, **Kimlik doğrulandı: kontrol edilmedi (kontrol adresi yok)**, çalışırken **Kimlik doğrulandı: henüz bilinmiyor** ya da **Kimlik doğrulandı: hayır. Giriş bilgisi reddedildi, bu yüzden hiçbir şey taranmadı.** Adımları **Erişilebilirlik**, **Oturum açma**, örümcek ve tarama, **Rapor**'dur.

### Reddedilen giriş bilgisi {#dast-login-refused}

Giriş başarısız olduğunda tarama **Oturum açma** adımında 78 çıkış koduyla durur. Hiçbir şey taranmaz ya da içeri alınmaz; tarama sayfası dört durumdan hangisinin olduğunu söyler:

- **Kimlik sağlayıcı giriş bilgisini reddetti.** İstemci kimliğini, gizli bilgiyi, kullanıcıyı ve kapsamı Ana makineler sekmesinde, istemciyi de kimlik sağlayıcıda kontrol edin. Değiştiyse gizli bilgiyi orada **Değiştir**.
- **Giriş bilgisi token alamadı.** Kimlik sağlayıcı tarama runner'ına yanıt vermedi ya da yanıtında kullanılabilir bir token yoktu. Runner kendi imajının sertifika yetkililerine güvenir; bu yüzden özel bir sertifika yetkilisi kullanan token uç noktası böyle başarısız olur.
- **Hedef giriş bilgisini kabul etmedi.** Bu, kontrol adresinde olur: hedef bearer token kabul etmiyor olabilir ya da giriş bilgisinde bir rol eksik olabilir.
- **Giriş bilgisi ZAP konteynerine ulaşmadı.** Taramayı yeniden çalıştırın; tekrarlarsa tarama numarasıyla bildirin.

Tarama kuyruğa alındıktan sonra kapatılan ya da kaldırılan bir giriş bilgisi, tarama başlamadan başarısız olur: iletide giriş bilgisinin adı geçer ve Ana makineler sekmesini kontrol etmeniz istenir.

Reddedilen bir giriş bilgisi, onu kabul etmeyen bir hedef ve taramaya ulaşmayan bir giriş bilgisi yeniden denenmez; aynı giriş bilgisi yine başarısız olur: düzeltin, sonra taramayı yeniden çalıştırın. Yalnızca token alamayan bir giriş bilgisi bir kez daha denenir.

### OpenAPI belgesinden API taramaları {#dast-api}

Bir tanım, bağlantıları izlemek yerine bir API'yi OpenAPI belgesinden tarayabilir: bir **API belgesi** kaynağı ve belgenin adresini ya da depodaki yolunu seçin. Böyle bir tarama varsayılan olarak yalnız GET, HEAD ve OPTIONS işlemlerini gönderir. Bkz. [OpenAPI belgesinden API tarama](dast-api-scans.md).

## Bir taramanın ayarlarını saklama {#keep-settings}

Tanımsız bir tarama başlatırken ayarlarını saklayabilirsiniz.

1. **Tarama başlat** sayfasında ortamı, branch'i, tarayıcıyı ve kapsamı her zamanki gibi seçin.
2. Formun altındaki **Bu ayarları sakla** bölümünü açın.
3. **Tanım olarak kaydet** kutusunu işaretleyin. Ad tarayıcıdan, kapsamdan ve branch'ten önerilir, örneğin
   `semgrep-services-api-main`; isterseniz değiştirin. Ad projede benzersiz olmalıdır.
4. Düzenli çalışsın istiyorsanız **Zamanlanmış çalıştır** kutusunu da işaretleyip sıklığı, günü ve saati seçin.
   Zamanlama her zaman bir tanım çalıştırır; bu kutu **Tanım olarak kaydet** kutusunu da işaretler.
5. Taramayı çalıştırıp kaydetmek için **Şimdi çalıştır ve kaydet**'e, çalıştırmadan kaydetmek için
   **Yalnızca kaydet**'e tıklayın.

Tanım, zamanlama ve tarama birlikte kaydedilir. Ad başka bir tanımda kullanılıyorsa ya da tarama başlatılamıyorsa hiçbiri
kaydedilmez ve form doldurduğunuz gibi geri gelir.

Bir projenin tek zamanlaması vardır. Projenin zaten bir zamanlaması varsa burada kaydedilen onun yerini alır; form bunu
söyler.

## Biten bir taramanın ayarlarını saklama {#from-a-scan}

Tanımsız çalışmış bir taramanın sayfasında iki düğmeli **Bu ayarları sakla** bölümü görünür:

- **Tanım olarak kaydet**, tanım formunu taramanın tarayıcısı, kapsamı, Semgrep kural setleri ve önerilen bir adla dolu
  açar. Kontrol edip kaydedin.
- **Bunu zamanla**, **Tarama zamanlamaları** sayfasını aynı ayarlar yeni bir tanım olarak kaydedilmeye hazır şekilde açar.

Düğmeler yalnızca bir tanımın tutabileceği tek bir tarayıcıyla (Semgrep, Trivy, Trivy Image ya da Gitleaks) çalışmış
taramalarda görünür.

## Zamanlamalar tanım çalıştırır {#schedules}

Her zamanlama bir tarama tanımı çalıştırır. **Tarama zamanlamaları** sayfasında projeyi seçtikten sonra:

- **Kayıtlı bir tarama tanımı** seçeneğini seçip tanımı **Kayıtlı tanım kullan** altında seçin ya da
- **Bu ayarlar, yeni bir tarama tanımı olarak kaydedilir** seçeneğini seçip bir ad (boş bırakılırsa tarayıcı ve
  kapsamdan adlandırılır), kapsam ve tek bir tarayıcı girin. Tanım zamanlamayla birlikte kaydedilir.

Zamanlama, projenin deposu olan her etkin ortamını en son taranan branch'iyle kuyruğa alır. Tek bir ortama bağlı tanım
burada seçilemez; yalnız kendi Ortamında çalışan DAST tarama tanımı bunun dışındadır.

Bu sürüm kurulduğunda, tanımı olmayan ve tek tarayıcı (Gitleaks, Semgrep ya da Trivy) çalıştıran her zamanlamaya,
zamanlamanın kapsamıyla `trivy-schedule-12` gibi adlandırılan bir tanım verildi. Birden fazla tarayıcı çalıştıran
zamanlamalar olduğu gibi bırakıldı: siz düzenleyip kaydedene kadar o tarayıcıları çalıştırmaya devam eder ve listede
henüz tarama tanımı olmadığı yazar.

## Düzenleme sayfası {#edit-page}

Tanımın adına ya da **Düzenle**'ye tıklamak formunu açar. Formun altında:

- **Çalışmalar** en son taramalarını, en yenisi önce, durumları, branch'leri ve çalıştırdıkları tanım sürümüyle listeler.
- **Zamanlamalar** onu çalıştıran zamanlamaları, bir sonraki çalıştırma zamanı ve **Düzenle** bağlantısıyla listeler.

**Geçmiş** tanımın kaydedilen her sürümünü ve kimin kaydettiğini listeler.

## Ayrıca bakın {#see-also}

- [Elle taramalar](manual-scans.md)
- [Kayıtlı bir DAST taramasını CI'dan çağırma](dast-from-ci.md)
- [Taramaları içeri almak](getting-scans-in.md)
