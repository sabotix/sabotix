---
title: Kayıtlı bir DAST taramasını CI'dan çağırma
type: how-to
audience: [developer, maintainer, owner, sec_admin, admin]
verified: 0.9.13
updated: 2026-12-22
endpoints:
  - manual_scans.api_guide
  - integration.wizard
settings: []
enabled_by:
---

# Kayıtlı bir DAST taramasını CI'dan çağırma {#dast-from-ci}

Bir pipeline, ZAP'ı CI runner'ında çalıştırmak yerine Sabotix'ten kayıtlı bir [DAST tarama tanımını](scan-definitions.md#dast-definitions) adıyla çalıştırmasını isteyebilir. ZAP, Sabotix'in tarama runner'ında tanımın web adresine karşı çalışır; bu yüzden pipeline'da ne web adresi ne de giriş bilgisi bulunur.

## Başlamadan önce {#before-you-start}

- DAST tarama tanımı vardır ve açıktır; ana makinesi Ürünün [ana makine listesinde](../integrations/dast-routing.md#hosts) bulunur.
- Bir yönetici kurulum için ZAP'ı kurmuştur ve [DAST taraması çalıştırma](dast-scans.md#dast-before-you-start) bölümündeki diğer koşullar sağlanır. **Tarama gönderimi** **Doğrudan (Kubernetes Job)** ise bu, **Ayarlar › Taramalar › Runner** altındaki **ZAP imajı**dır. **Tarama runner'ları** seçiliyse `dast` etiketli bir runner'da ZAP bulunmalıdır; bkz. [Tarama runner'ları](../administration/scan-runners.md).
- Ürün ya da Proje için `scan` kapsamlı, DAST taraması başlatabilecek biri tarafından oluşturulmuş bir API token'ınız vardır: bkz. [Token kimin adına çalışır](#token).

## Pipeline'dan çağırma {#pipeline}

Ortak şablonları içeren bir pipeline'da çağrıyı uygulamayı deploy eden job'un ardına koyun:

```sh
secops_scan_trigger "product_name=$DD_PRODUCT_TYPE" "project_name=$PRODUCT_NAME" "environment=Development" "definition=dast-dev"
```

Tarama, çağrının adlandırdığı Ortamda, tanımda kayıtlı web adresi, mod ve örümcek süresiyle çalışır. Bir OpenAPI belgesinden API tarayan tanım (bkz. [API taramaları](dast-api-scans.md)) aynı şekilde çağrılır: çağrı bir belge adlandırmaz, tarama tanımda kayıtlı belge kaynağını kullanır.

Ortak GitLab şablonu bu çağrıyı sonraki bir şablon sürümünden itibaren kabul eder. O sürüm çıkana kadar isteği aşağıdaki gibi kendiniz gönderin.

## API'yi çağırma {#api}

```sh
printf 'Authorization: Token %s\n' "$SECOPS_API_TOKEN" | curl --fail-with-body -sS -H @- \
  -H 'Content-Type: application/json' \
  --data '{"environment_id": 42, "definition": "dast-dev"}' \
  "${SECOPS_URL%/}/api/v3/scans/"
```

- **`ref` göndermeyin.** DAST taramasının branch'i yoktur. `ref`'i çıkarın ya da boş bir dize gönderin. Değer taşıyan bir `ref` HTTP 400 ile reddedilir; böylece pipeline bir branch taradığını sanmaz.
- **Hedef hakkında başka bir şey göndermeyin.** Tarama web adresini ya da modu değiştiremez. `scanner`, `scope`, `image_ref` ve depoyla ilgili diğer alanlar bir `definition` ile birlikte reddedilir.
- **Yanıt ana makineyi söyler.** 201 yanıtında `"target": "shop.example.com"` bulunur: yalnız ana makine; şema, port ya da yol asla. Durum çağrısı aynı değeri gösterir.

Her alan ve yanıt [İçe aktarma API'si](app:/help/api/v3) sayfasında listelenir.

## Token kimin adına çalışır {#token}

Bir yöneticinin oluşturduğu token personel adına çalışır. Bir kişinin kendisi için oluşturduğu token (self-service) her çağrıda o kişi olarak çalışır. Bu yüzden bir `developer`'ın oluşturduğu token HTTP 403 ve "This API token cannot start a DAST scan" iletisiyle reddedilir; yapanın bakımcı ya da sahip düzeyini sonradan kaybettiği token da öyle. Token'ı bakımcı, sahip ya da yönetici olarak oluşturun; bkz. [API token'larını yönetme](../administration/api-tokens.md#generate-an-api-token).

## Ret durumları {#refusals}

- **HTTP 422:** ana makine Ürünün ana makine listesinde yok ya da liste şemasına, portuna ya da etkin taramaya izin vermiyor.
- **HTTP 422, API tanımı için:** belge, tarama kuyruğa alınırken reddedilir. Bu, denetimi geçemeyen ya da tanım izin vermediği hâlde yalnız veriyi değiştiren işlemleri olan, depodaki bir dosyada olur. Yanıt, çalıştırma sayfasındakiyle aynı cümleyi taşır. Bir adresteki belge bunun yerine tarama runner'ında denetlenir; çağrı başarılı olur ve ret tarama sayfasında görünür; bkz. [Belge reddedildiğinde](dast-api-scans.md#dast-api-refused).
- **HTTP 409:** aynı ana makinenin ya da Ortamın başka bir taraması kuyrukta veya çalışıyor ya da ZAP kurulu değil.
- **HTTP 403:** token, DAST taraması başlatma yetkisi olmayan biri adına çalışıyor ya da kurulumda taramalar kapalı.

Tarama başladığında ana makine listesine karşı yeniden denetlenir. Ana makine arada kaldırıldıysa tarama başarısız olur ve bunu kendi sayfasında söyler; bkz. [Taramayı izleme](following-scans.md#job-detail).

## CI sihirbazını kullanma {#wizard}

GitLab'da CI sihirbazının ZAP Scan tarifinin 3. adımı **Kayıtlı tanımı Sabotix'in çalıştırmasını iste** seçeneğini sunar. Ortamın kayıtlı ZAP tanımlarını listeler ve yukarıdaki tek satırlık çağrıyı onların adlarından yazar.

ZAP'ı CI runner'ında çalıştırıp raporunu yüklemek için, ki bu tarama runner'ının ulaşamadığı bir web adresine uygundur, diğer seçeneği seçin; bkz. [Taramaları içeri almak](getting-scans-in.md#ci).

## Ayrıca bakın {#see-also}

- [Tarama tanımları](scan-definitions.md)
- [Elle taramalar](manual-scans.md)
- [Taramaları içeri almak](getting-scans-in.md)
