---
title: Genel ayrıştırıcılar
type: how-to
audience: [sec_admin, admin]
verified: 0.9.13
updated: 2026-12-22
endpoints: [config.list_parsers, config.parser_builder]
settings: [AI_REVIEW_ENABLED]
enabled_by:
---

# Genel ayrıştırıcılar {#universal-parsers}

Panelin hangi tarayıcılardan rapor kabul edeceğini seçin, ayrıştırıcıların raporları ne kadar iyi okuduğunu kontrol edin ve panelin tanımadığı bir rapor biçimi için ayrıştırıcı ekleyin.

## Başlamadan önce {#before-you-start}

- Sayfayı açmak, tarayıcı kataloğunu değiştirmek ve ayrıştırıcı oluşturucuyu kullanmak için `sec_admin` ya da `admin` rolü gerekir.
- AI'dan taslak tanım istemek için `admin` rolü, açık **AI incelemesi** (`AI_REVIEW_ENABLED`) ve kullanılabilir bir AI sağlayıcısı gerekir.

## Ayrıştırıcılar sayfası {#builtin-parsers}

**Ayarlar › Ayrıştırıcılar** sayfasını açın. Sayfanın dört bölümü vardır.

- **Tarayıcı kataloğu**: içe aktarma API'sinin kabul ettiği `scan_type` değerleri. Bir yükleme tarayıcı oluşturmaz; tarayıcıyı burada eklersiniz. Her satır kullandığı **Ayrıştırıcı**'yı, **Kategori**'sini, **Ayrıca kabul edilen** adları, **Kapatma** bilgisini ve **İçe aktarmalar**'ın etkin olup olmadığını gösterir. **Kapatma**, o tarayıcıdan gelen bir içe aktarmanın raporda artık bulunmayan bulguları kapatıp kapatamayacağını söyler: **Bulguları kapatır**, **Rapor boş değilse kapatır** ya da **Bulguları hiçbir zaman kapatmaz**. Eklemek için **Tarayıcı ekle**'yi, değiştirmek için satırdaki düzenle düğmesini, içe aktarmalarını kabul etmeyi durdurmak ya da sürdürmek için **Devre dışı bırak** veya **Etkinleştir**'i kullanın. Tarayıcı adı sonradan değiştirilemez.
- **Ayrıştırıcı sağlığı**: her ayrıştırıcının bulgularda bıraktığı izlerin günlük kontrolü; örneğin her şey için tek önem derecesi, eksik beklenen alan ya da hiçbir eşlemenin tanımadığı önem derecesi sözcükleri. Her tarayıcı **Sağlıklı**, **Kontrol et** ya da **Yeterli veri yok** görünür. Hiçbir şeyi değiştirmez.
- **Önceden tanımlı yerleşik ayrıştırıcılar**: panelle gelen ayrıştırıcılar; örneğin Trivy, Snyk, SARIF, ZAP, Fortify, Dependency Check, Gitleaks, Trufflehog, Semgrep ve Grype. Bir ada tıklayınca bulguları hangi yoldan okuduğunu ve alanları nasıl eşlediğini görürsünüz.
- **Birleşik özel ayrıştırıcılar**: sizin oluşturduğunuz ayrıştırıcılar. Her satırda **Test et** ve **Sil** vardır. Oluşturucuda yapılan bir ayrıştırıcıda ayrıca **Oluşturucuda düzenle** ve **Revizyonlar**, eski bir ayrıştırıcıda ise bunların yerine **Düzenle** bulunur.

Özel bir ayrıştırıcı bulguları kendi başına hiçbir zaman kapatmaz. Varsayılan tarayıcılar ayrıştırıcılarını korur, çünkü değiştirmek var olan bulguların eşleşme biçimini değiştirirdi.

## Özel ayrıştırıcı oluşturma {#builder}

Bunu, panelin tanımadığı bir tarayıcının en çok 8 MB'lık JSON, XML ya da CSV raporu için kullanın. Arşiv ya da ikili bir rapor bir tanımla okunamaz; aşağıdaki kodla yazılmış ayrıştırıcı talebine bakın.

![Ayrıştırıcı oluşturucunun 1. adımı, Yükleme](../img/scans/parser-builder.png#only-light)
![Ayrıştırıcı oluşturucunun 1. adımı, Yükleme](../img/scans/parser-builder-dark.png#only-dark)

1. **Ayrıştırıcılar** sayfasında **Özel ayrıştırıcı oluştur**'u seçin.
2. **1 · Yükleme**: pipeline'ınızın `scan_type` olarak gönderdiği **Ayrıştırıcı adı**'nı girin, bir **Kategori** seçin, isterseniz tarayıcı sürümünü ekleyin ve bir **Örnek rapor** seçin. Aynı tarayıcının **İkinci çalıştırma**'sı isteğe bağlıdır ama önerilir, çünkü deneme çalıştırması bulgu kimliklerinin tekrar ettiğini bununla kontrol eder. Örnek tarayıcınızda kalır ve her adımda yeniden gönderilir; sunucu onu saklamaz. **İncelemeye geç**'i seçin.
3. **2 · İnceleme**: sayfa raporun yapısını gösterir (anahtarlar, türler ve sayılar; hiçbir değer yok). **Elle eşle**'yi seçin ya da AI'dan isteyin (sonraki bölüm).
4. **3 · Tanım**: anahtar adlarından yapılan ilk tahmini düzenleyin. **Bulgu yolu**'nu belirler, her **Çıktı alanı**'nı bir kaynağa eşler, sabit bir listeden dönüşümler ekler, **Önem derecesi tablosu**'nu doldurur ve **Kimlik (tekilleştirme alanları)**'nı, yani bir bulguyu yeniden içe aktarmada tanıyan alanları seçersiniz. Önem derecesi ya da açıklama gibi değişken alanlar seçilemez. **Deneme çalıştırmasını başlat**'ı seçin.
5. **4 · Deneme çalıştırması**: tanım örnek üzerinde bellekte çalıştırılır. Hiçbir şey içe aktarılmaz. Sayıları, çıkarılan alanları ve önem derecelerini kontrol edip **Etkinleştirmeye geç**'i seçin.
6. **5 · Etkinleştirme**: özeti gözden geçirin, isterseniz **Bu revizyon için not** ve diğer adlar ekleyin, tarayıcının yüklemeler için hemen etkin olup olmayacağını seçin. **Etkinleştir**'i seçin (var olan bir ayrıştırıcıyı düzenliyorsanız **Revizyonu kaydet**). Bu, tanımı 1. revizyon olarak yazar, tarayıcıyı kataloğa ekler ve bir denetim kaydı yazar.

Tablonun tanımadığı önem derecesi sözcükleri sayılır ve her içe aktarma için **Ayrıştırıcı sağlığı**'nda görünür. Açık bulgular oluştuktan sonra bir tanımın kimliği artık değiştirilemez.

## AI'dan taslak isteme {#ai-proposal}

AI incelemesi açıkken ve bir sağlayıcı kullanılabilirken bir `admin`, **2 · İnceleme** adımında **AI'dan öneri iste**'yi seçebilir. Kullanılamıyorsa kart nedenini söyler; örneğin AI incelemesinin kapalı olduğunu.

- Sağlayıcı yalnız **Gönderilecek veri** altında gösterilen yapıyı alır: dosya yok ve maskeleme kurallarının maskelediği hiçbir değer yok.
- Yanıtı siz görmeden önce tanımların sabit sözcük dağarcığına göre kontrol edilir ve deneme çalıştırmasından geçirilir; yazdığı hiçbir şey çalıştırılmaz.
- Taslak düzenleyiciyi doldurur. Etkinleştirmeden önce yine deneme çalıştırmasıyla test edersiniz.

## Revizyonlar ve kodla yazılmış ayrıştırıcı talepleri {#revisions}

- Bir özel ayrıştırıcının kaydedilen her sürümü bir revizyondur. Görmek için satırdaki **Revizyonlar**'ı açın. **Buna geri dön**, önceki bir sürümü yeni bir revizyon olarak etkinleştirir. Açık bulgular farklı bir kimlikle içe aktarıldıysa geri dönüş reddedilir; bunun yerine başka bir adla yeni bir tanım oluşturun.
- Bir biçim tanım olarak yazılamıyorsa (örneğin birkaç belgeli arşiv, birkaç alandan hesaplanan önem derecesi ya da ayrı bir arama tablosu), oluşturucuda **Kodla yazılmış ayrıştırıcı talebi oluştur**'u seçin. **Talebi indir (.md)** ya da **JSON olarak indir** geliştiriciler için yapılandırılmış bir talep verir. Talep raporun yapısını taşır; örnek dosyayı ve içindeki hiçbir değeri taşımaz.

## Ayrıca bakın {#see-also}

- [Taramaları içeri almak](getting-scans-in.md)
- [Tarama akışları](scan-streams.md)
- [Bulgu çalışma alanı](../findings/workbench.md)
