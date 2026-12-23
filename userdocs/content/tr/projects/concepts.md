---
title: Hiyerarşi ve kavramlar
type: concept
audience: [everyone]
verified: 0.9.9
updated: 2026-11-21
endpoints: []
settings: []
enabled_by:
---

# Hiyerarşi ve kavramlar {#hierarchy-and-concepts}

Panel genelindeki yapısal hiyerarşiyi, tarama akışı yaşam döngülerini ve bulgu durumlarını anlayın.

## Yapısal hiyerarşi {#structural-hierarchy}

Panel, güvenlik bilgilerini beş katmanda düzenler:

- **Ürün**: Bir yazılım portföyünü, iş ürününü ya da uygulama ailesini temsil eden en üst düzey gruptur. Bir ürün; bağlı projeleri için ortak risk bağlamını, varsayılan SLA sürelerini ve ürün düzeyinde erişim yetkilerini tanımlar.
- **Proje**: Bir ürün içindeki belirli bir yazılım bileşenini, kod tabanını ya da uygulama modülünü temsil eder. Bir proje; ortamları, içe aktarma geçmişlerini ve güvenlik bulgularını bir araya getirir.
- **Ortam**: Bir proje içindeki mantıksal dağıtım aşaması ya da hedefidir (üretim, ön sürüm, geliştirme veya belirli bir dal gibi). Bir ortam, depo adreslerini yönetir ve tarama akışı yaşam döngülerini yalıtır.
- **Tarama**: Bir ortama aktarılan bağımsız bir güvenlik aracı çalıştırması ya da değerlendirme raporudur.
- **Bulgu**: Bir tarama tarafından tespit edilen belirli bir güvenlik açığı, yapılandırma hatası ya da kusurdur.

## Tarama akışları ve servisler {#scan-streams-and-services}

Bir tarama akışı; güvenlik açığı takibi, yeniden içe aktarma karşılaştırması ve eski bulguların otomatik kapatılması için yaşam döngüsü sınırını belirler.

- **Akış kimliği**: Mantıksal bir tarama akışı dört parametreyle benzersiz biçimde tanımlanır: ortam, tarama aracı, test başlığı ve servis.
- **Servis yalıtımı**: Servis parametresi, aynı ortamda aynı araçla taranan kardeş iş yüklerini birbirinden ayırır. Örneğin bir frontend servisi ile bir api servisi için yapılan konteyner taramaları, aynı ortam altında ayrı akışlar olarak çalışır.
- **Akış sınırları**: Taramalar yalnızca kendi akışları içindeki eski bulguları değerlendirir ve kapatır. Bu dört parametreden herhangi birinin değişmesi, mevcut akışın yerine geçmek yerine yeni bir akış başlatır.

## Açık bulgular {#active-findings}

Açık bir bulgu; proje risk puanlarına ve birikmiş iş metriklerine dahil edilen, çözümlenmemiş etkin bir güvenlik riskini temsil eder.

Bir bulgu etkinse ve giderilmiş, yanlış pozitif, yinelenen, kapsam dışı ya da risk kabul edilmiş değilse açık risk sayılır:

- **Açık bulgular**: Bir bulgu, kod taramaları onu tespit etmeye devam ettiği sürece açık kalır.
- **Giderilen bulgular**: Bir bulgu, aynı akışa sonraki bir yükleme onu artık raporlamadığında ve o yükleme eski bulguları kapatıyorsa (üretilen CI işleri kapatır, tüm depoyu kapsayan başarılı bir manuel tarama da kapatır, bkz. [Elle taramalar](../scans/manual-scans.md#scan-behavior); kayıtlı bir hedefin platform DAST çalıştırması yeniden görmediğini kapatır, bkz. [Taramayı izleme](../scans/following-scans.md#dast-scan)) ya da bir kişi onu giderildi olarak işaretlediğinde kapanır.
- **Yanlış pozitifler**: Yanlış pozitif olarak işaretlenen bir bulgu, denetim kaydı korunarak açık risk sayımından çıkarılır.
- **Risk kabulü**: Onaylanmış bir risk kabulü kapsamındaki bir bulgu, kabul süresi dolana kadar geçici olarak açık bulgu sayımından çıkarılır.

## Adlandırma kuralları {#naming-conventions}

Projeler, bağlı oldukları üst ürünü temel alan standart bir adlandırma kuralını izler: `<ürün>-<ad>`.

Örneğin `payment` adlı bir ürün; `payment-gateway`, `payment-api` ve `payment-worker` adlı bileşen projelerini gruplar. Bu kural; projelerin genel arayüzde, arama pencerelerinde ve otomatik bildirimlerde kolayca ayırt edilmesini sağlar.

## Ayrıca bakın {#see-also}

- [Hoş geldiniz](../index.md)
