---
title: OpenAPI belgesinden API tarama
type: how-to
audience: [maintainer, owner, sec_admin, admin]
verified: 0.9.13
updated: 2026-12-22
endpoints:
  - scan_definitions.new_definition
  - scan_definitions.edit_definition
  - manual_scans.run_dast_form
  - manual_scans.job_detail
settings: []
enabled_by:
---

# OpenAPI belgesinden API tarama {#dast-api-scans}

DAST taraması, bağlantıları izlemek yerine isteklerini bir API'nin OpenAPI belgesinden alabilir. Bu sayfa iki belge kaynağını, nelerin denetlendiğini, taramanın ne gönderdiğini, tarama giriş bilgisinin nasıl uygulandığını ve retin nasıl göründüğünü anlatır. Tarama bir [DAST tarama tanımı](scan-definitions.md#dast-definitions) olarak kaydedilir ve her [DAST taraması](dast-scans.md#dast-run) gibi çalıştırılır.

Bir API'nin bağlantı izlenecek sayfaları yoktur. Tanım bunun yerine ZAP'a API'nin OpenAPI belgesini (OpenAPI 3.x ya da Swagger 2.0) verebilir. ZAP bu durumda belgedeki her işlemi üretilmiş değerlerle bir kez ister ve yanıtlara pasif kurallarını uygular; [etkin modda](scan-definitions.md#dast-modes) API'ler için etkin kurallarını da çalıştırır. Örümcek yoktur; **Örümcek süresi** bu yüzden uygulanmaz. API taraması ZAP'ı ve pasif taramasını en çok 15 dakika bekler; bu süre kurulumun tarama süre sınırına sığmalıdır, sığmazsa çalıştırma reddedilir.

Kaynağı **API belgesi** altından seçin:

- **Yok: web adresinden bağlantıları izle.** Varsayılan: API alanları olmayan, olağan bir web taraması.
- **Hedefteki bir adres.** **Belge adresi**ni doldurun, örneğin `https://api.example.com/openapi.json`. Taranacak web adresiyle aynı şemaya, ana makineye ve porta sahip olmalıdır. Tarama runner'ı onu tarama başlarken, yönlendirme izlemeyen tek bir istekle alır.
- **Projenin deposundaki bir dosya.** **Depodaki belge yolu**nu, `docs/openapi.yaml` gibi, `.json`, `.yaml` ya da `.yml` dosyasına giden göreli bir yol olarak ve **Dal ya da etiket**i, örneğin `main`, doldurun. Dosya, bir çalıştırma kuyruğa alınırken deponun bağlı olduğu ana makinenin bağlantısıyla okunur; tarama sayfası dosyanın hangi commit'ten geldiğini gösterir. Tanımı kaydetmek hiçbir şey okumaz; yalnız panelin okuyabildiği bir depo gerekir.

**Yok**'a dönmek diğer API alanlarını düşürür. Belge, kayıtlı ana makineye aittir: bir çalıştırma başka bir ana makineye yöneltilemez (bkz. [Başka bir adresi bir kez tarama](dast-scans.md#dast-override)).

## Belgede neler denetlenir {#dast-api-checks}

Belge, ZAP onu görmeden denetlenir: depodaki dosyayı bir çalıştırmayı kuyruğa alırken panel, bir adresteki belgeyi tarama runner'ı denetler. Belge şu durumlarda reddedilir:

- UTF-8 JSON ya da YAML değilse, bir OpenAPI 3.x ya da Swagger 2.0 belgesi değilse ya da birden fazla belge içeren bir YAML dosyasıysa (YAML takma adı ya da özel etiket okunamaz sayılır);
- 768 KiB'tan büyükse ya da taranamayacak kadar çok girdisi varsa;
- belgenin dışına işaret eden bir `$ref` içeriyorsa: yalnız `#` ile başlayan başvurular kabul edilir, çünkü aksi hâlde ZAP öbür dosyayı getirirdi;
- içindeki bir sunucu adresi (en üstte, bir yolda ya da bir işlemde; Swagger için `host` ve `schemes`) hedefin şemasında, ana makinesinde ve portunda değilse. Yalnız yoldan oluşan `/v1` gibi bir sunucu sorun değildir;
- taranacak hiçbir işlemi yoksa;
- depodan gelen dosya `{{ … }}` yer tutuculu bir şablonsa.

## Yazmaya izin vermedikçe yalnız okuma {#dast-api-writes}

ZAP, mod ne olursa olsun belgenin her işlemini ister; bu yüzden tarama varsayılan olarak veriyi değiştirenleri önce çıkarır. **Yazmaya izin vermeyen bir tarama yalnız GET, HEAD ve OPTIONS işlemlerini gönderir.** ZAP belgeyi içe aktarmadan önce tarama runner'ı başka yöntemli her işlemi (POST, PUT, PATCH, DELETE ve diğerleri) çıkarır; hiç işlemi kalmayan bir yol da gider. Kaydettiğiniz belge değişmez ve taramadan saklanan yönlendirme kaynağı her yolu yine listeler. ZAP çalıştıktan sonra tarama sayfası şunu söyler: **Yalnız okuma işlemleri (GET, HEAD, OPTIONS) gönderildi: diğerleri ZAP belgeyi içe aktarmadan önce belgeden çıkarıldı.** Kaydederken bir yöntem yüzünden hiçbir şey reddedilmez.

Her işlemi göndermek için **Veriyi değiştiren işlemleri gönder**i işaretleyin. [Etkin mod](scan-definitions.md#dast-modes) gibi ikisi birden gerekir; ana makineyi değiştirmek ya da işareti sonradan koymak onayı yeniden ister:

- ana makinenin **Ana makineler** sekmesindeki satırında **Etkin taramalara izin ver (hedefteki verileri değiştirirler)** işaretli olmalı ve
- formdaki onayınız.

Etkin modlu bir API taraması da her işlemi gönderir ve aynı iki şeyi ister. İşaretsiz pasif tarama, belgesinde POST ve DELETE işlemleri olsa bile ikisini de istemez. İzin varsa belge ZAP'a bütün olarak gider ve ZAP çalıştıktan sonra tarama sayfası kırmızıyla şunu gösterir: **Veriyi değiştiren işlemlere izin verildi: ZAP belgedeki her işlemi bir kez gönderdi.**

Tüm işlemleri veriyi değiştiren bir belgede, yazmaya izin verilmediğinde gönderilecek bir şey kalmaz. Depodaki dosya, çalıştırma kuyruğa alınırken reddedilir ve hiçbir tarama oluşmaz. Bir adresteki belge, taramanın **API belgesi** adımında reddedilir. İkisi de her işlemin veriyi değiştirdiğini söyler ve yazmaya tanımda izin vermenizi ya da okuma işlemleri olan bir belge kullanmanızı ister.

## Belge ve tarama giriş bilgisi {#dast-api-login}

[Oturum açma](scan-definitions.md#dast-login)daki tarama giriş bilgisi belgeyi de kapsar. Tanımın bir giriş bilgisi varsa tarama runner'ı **Belge adresi**ni giriş bilgisinin token'ıyla alır; böylece giriş bilgisinin arkasındaki bir belge okunabilir. Token'ı yalnız hedefteki bir adrese gönderir ve saklamaz. Giriş bilgisi yoksa adres kimlik bilgisi olmadan alınır ve giriş bilgisinin arkasındaki bir belge reddedilir. Depodaki dosyayı panel okur ve token gerekmez.

## API taraması çalıştırma {#dast-run-api}

Bir OpenAPI belgesinden API tarayan tanım, her DAST taraması gibi başlar. Çalıştırma sayfası kaynağı gösteren bir **API belgesi** satırı ekler: ya adresiyle **Hedefteki bir adres** ya da yolu ve dal ya da etiketiyle **Projenin deposundaki bir dosya**. Altında sayfa, ZAP'ın belgedeki her işlemi üretilmiş değerlerle bir kez isteyeceğini ve ardından iki durumdan birini söyler:

- **Yalnız okuma işlemleri (GET, HEAD, OPTIONS) gönderilir**: diğerleri ZAP belgeyi içe aktarmadan önce belgeden çıkarılır. Tanım veriyi değiştiren işlemlere izin vermedikçe durum budur ve etkin tarama izni gerekmez.
- **Veriyi değiştiren işlemlere bu tanım için izin verilir**, kırmızıyla. Ana makinenin **Ana makineler** sekmesindeki satırı etkin taramalara izin vermelidir; vermiyorsa **Tarama hazırlığı**ndaki **DAST ana makineleri** satırı bunu söyler.

Depodaki dosya için **Tarama başlat** dosyayı okur ve denetler; denetimi geçemeyen ya da yazmaya izin verilmediği hâlde yalnız veriyi değiştiren işlemleri olan bir belge orada reddedilir ve hiçbir tarama kuyruğa alınmaz. Bir adresteki belgenin denetimleri tarama runner'ında yapılır ve ret, tarama sayfasında **API belgesi** adımında görünür. Tarama sayfası belgeyi, depodaki dosyanın commit'ini ve yazmaya izin verilip verilmediğini gösterir. Ret ve hangilerinin yeniden denendiği [Belge reddedildiğinde](#dast-api-refused) bölümündedir.

## Belge reddedildiğinde {#dast-api-refused}

Tarama sayfası şu adımları gösterir: **Erişilebilirlik**, **Oturum açma** (giriş bilgisi varsa), **API belgesi**, **API istekleri ve pasif tarama** (etkin modda **API istekleri ve etkin tarama**) ve **Rapor**. Reddedilen bir belge taramayı **API belgesi** adımında 79 çıkış koduyla durdurur: ZAP başlatılmaz, hiçbir şey taranmaz ya da içeri alınmaz ve sayfa nedenini söyleyen cümleyi gösterir. Bu cümleler yukarıdaki denetimler ve yalnız yazma işlemleri olan belgeye ilişkin olandır; bir de şu vardır: **API belgesinin adresi belgeyle yanıt vermedi.**

- **Reddedilir, yeniden denenmez.** Aynı belge yine reddedilirdi: denetimi geçemeyen belge, taranacak bir şeyi olmayan belge ve 401, 403 ya da bir yönlendirmeyle (izlenmez) yanıt veren adres. Tarama hemen **Teslim edilemeyen** olarak kapanır ve sayfası yeniden denenmediğini söyler. Belgeyi ya da tanımı düzeltin, sonra taramayı yeniden çalıştırın ya da **Taramayı yeniden dene**'yi seçin; bkz. [Taramayı izleme](following-scans.md#job-detail).
- **Bir kez daha denenir.** Yanıt vermeyen bir adres, örneğin zaman aşımı ya da 5xx, geçici bir sorun olabilir; bu yüzden tarama kapanmadan önce bir kez daha denenir.

## Taranan belge saklanır {#dast-api-routing}

Bir API taraması tamamlandığında ZAP'ın taradığı belge, Ürünün bir yönlendirme kaynağı olarak saklanır ve **Kaynaklar** kartında **DAST API taraması** diye görünür (bkz. [Kaynaklar](../integrations/dast-routing.md#sources)); böylece DAST yönlendirme önerileri onun yollarını kullanabilir. Belge, alındığı ya da okunduğu hâliyle saklanır; bu yüzden taramadan çıkarılan işlemleri de listeler. Aynı belge yeniden saklanmaz; başarısız olan ya da reddedilen bir tarama hiçbir şey saklamaz.

## Ayrıca bakın {#see-also}

- [Tarama tanımları](scan-definitions.md)
- [Manuel taramalar](manual-scans.md)
- [Kayıtlı bir DAST taramasını CI'dan çağırma](dast-from-ci.md)
- [DAST yönlendirme](../integrations/dast-routing.md)
