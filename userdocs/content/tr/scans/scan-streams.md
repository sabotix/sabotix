---
title: Tarama akışları
type: how-to
audience: [sec_admin, admin]
verified: 0.9.13
updated: 2026-12-22
endpoints: [config.scan_streams]
settings:
  - SCAN_STREAM_AUTO_ADOPT_ENABLED
  - SCAN_STREAM_AUTO_CLOSE_ENABLED
  - SCAN_STREAM_AUTO_ADOPT_MIN_OVERLAP
  - SCAN_STREAM_AUTO_ADOPT_MIN_ROUNDS
  - STREAM_LATE_ENABLED
enabled_by:
---

# Tarama akışları {#scan-streams}

İçe aktarma almayı bırakmış ama bulguları hâlâ açık olan tarama akışlarını bulun ve bu bulguları onların yerini alan akışa taşıyın.

## Başlamadan önce {#before-you-start}

- **Tarama akışları** sayfasını açmak ve bir akışı devralmak için `sec_admin` ya da `admin` rolü gerekir.
- Aşağıdaki otomasyon ayarlarını bir `admin` değiştirir.

## Tarama akışı nedir {#concepts}

Tarama akışı, tek bir tarayıcıdan tek bir Ortama gelen içe aktarma dizisidir. Kimliği Ortam, tarama aracı, test başlığı ve servistir. Branch kimliğe dahil değildir.

Panelden yapılan [Tarama başlat](manual-scans.md) çalıştırmasının her tarayıcı için kendi akışı vardır; bu sayfada `Manual Scan (<tarayıcı>)` olarak görünür. Diğer akışlardan farkı yoktur: aynı Ortamda aynı tarayıcının başka bir akışının gerisine düşerse sahipsiz olarak listelenir ve aşağıdaki otomasyon ona da uygulanır.

Bir pipeline yeniden adlandırılırsa ya da başlık veya servis değişirse içe aktarmalar yeni bir akışa gider ve eski akış içe aktarma almayı bırakır. Sonraki bir içe aktarma eski bulguları yalnız içe aktardığı akışın içinde kapatır. Eski akışta kalan bulgular açık kalır ve hiçbir tarama onları kapatamaz. Böyle bir akışa *sahipsiz* denir.

## Sahipsiz akışları inceleme {#review-orphans}

1. **Operasyon › Tarama akışları** sayfasını açın.

    ![Eskime penceresi ve sahipsiz akışlar listesiyle Tarama akışları sayfası](../img/scans/scan-streams.png#only-light)
    ![Eskime penceresi ve sahipsiz akışlar listesiyle Tarama akışları sayfası](../img/scans/scan-streams-dark.png#only-dark)
2. **Eskime penceresi**ni (gün olarak, varsayılan 30) ayarlayıp **Uygula**'yı seçin. Bir akış, aynı Ortam ve tarama aracı altındaki bir kardeşinin o kadar gün gerisine düştüyse listelenir.
3. Tablonun sütunları şunlardır:
    - **Proje / ortam** ve **Tarama aracı**.
    - **Sahipsiz akış**: akışın etiketi, test sayısı ve örnek dosya yolları.
    - **Açık bulgular**: içinde hâlâ açık olan bulgular.
    - **Zaten varsayılan hedefte**: kimliği hedef akışta zaten bulunan bulgular. Bunlar bölünmenin ürettiği mükerrerlerdir; sonraki tarama her kimlikten birini açık tutar, diğerini kapatır.
    - **Son içe aktarma**.
    - **Devralacak akış**: devralabilecek akışlar; her biri son içe aktarması ve ortak bileşenleriyle gösterilir. En olası olan seçilidir.
    - **Geride**: sahipsiz akışın kaç gün geride olduğu.

Liste sınırında kesilirse sayfa bunun tam bir envanter olmadığını söyler.

## Sahipsiz bir akışı devralma {#adopt-stream}

Aynı tarama aracı altındaki iki akış çoğu zaman iki ayrı taramadır; bu yüzden aynı şeyi tarayan akışı seçin.

1. Satırda **Devralacak akış** altından akışı seçin.
2. **Devral**'ı seçip onaylayın.

Devralma, sahipsiz akışın testlerini ve açık bulgularını seçilen akışa taşır. Hiçbir şeyi kapatmaz. Hangi bulguların açık kalacağına o akışın sonraki gerçek taraması karar verir. Devralma denetim kaydına yazılır.

## Otomatik devralma ve kapatma {#automation}

Günlük bir iş önce devralır, sonra kapatır. İkisi de **Ayarlar › Taramalar** sayfasında **İçe aktarma ve tarama akışı kimliği** bölümündeki ayarlardır ve ikisi de varsayılan olarak açıktır.

- **Yeniden adlandırılan akışları devral**, tek bir aday varsa, aday sahipsiz akış durduktan sonra başlamışsa, sahipsiz akışın servisi varsa aynı servisi taşıyorsa ve sahipsiz akışla **Devralma: en düşük bulgu örtüşmesi** ayarındaki oranı (varsayılan 0,5) en az paylaşıyorsa sahipsiz akışı ardılına taşır. Ağustos geçişinden kalan bir akış, daha yeni bir akış çalıştıktan sonra devralınmaz, kapatılır.
- **Sahipsiz akışları kapat**, kimsenin devralmadığı sahipsiz akışın açık bulgularını "Scan stream retired" gerekçesiyle kapatır. Aynı Ortam ve tarama aracı altındaki daha yeni bir akış, sahipsiz akışın son içe aktarmasından beri **Akış durmuş sayılır: ardılın çalıştırma sayısı** ayarındaki sayıda (varsayılan 3) geçerli çalıştırma yapana kadar bekler. Geçiş akışı, onun yerini alan akışın tek bir geçerli çalıştırmasından sonra kapanır. Tehdit istihbaratının artık acil saydığı bir bulgu açık bırakılır. Bu anahtar kapalıyken sahipsiz akışlar bir kişi için **Tarama akışları** sayfasında açık kalır.

## Geç kalan akışlar {#late-streams}

Olağan ritmini kaçıran düzenli bir akış **Analitik › Operasyon metrikleri** sayfasında **Geç kalan akışlar** kartında geç kalan olarak gösterilir. Hiçbir bulguyu değiştirmez. **Ayarlar › Taramalar** sayfasındaki **Geç kalan akışlar** bölümünde **Geç kalan akış tespiti** ayarı bu kartı açıp kapatır. Varsayılan olarak açıktır; bir `admin` ya da `sec_admin` değiştirebilir.

## Ayrıca bakın {#see-also}

- [Taramaları içeri almak](getting-scans-in.md)
- [Genel ayrıştırıcılar](parsers.md)
- [Bulgu çalışma alanı](../findings/workbench.md)
