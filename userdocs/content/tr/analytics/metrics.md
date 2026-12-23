---
title: Güvenlik metrikleri ve derecelendirme
type: concept
audience: [everyone]
verified: 0.9.9
updated: 2026-11-21
endpoints:
  - dashboard.metrics_posture
  - dashboard.metrics_flow
  - dashboard.metrics_operations
settings:
  - GRADING_ENABLED
  - GRADE_CAP_CRITICAL
  - GRADE_CAP_HIGH
  - GRADE_CAP_MEDIUM
  - GRADE_CAP_LOW
  - GRADE_PENALTY_CRITICAL
  - GRADE_PENALTY_HIGH
  - GRADE_PENALTY_MEDIUM
  - GRADE_PENALTY_LOW
  - GRADE_PENALTY_BREACH
  - GRADE_THRESHOLD_A
  - GRADE_THRESHOLD_B
  - GRADE_THRESHOLD_C
  - GRADE_THRESHOLD_D
enabled_by:
---

# Güvenlik metrikleri ve derecelendirme {#security-metrics-and-grading}

Ne kadar risk açık, ne kadar hızlı düzeltiliyor ve arkasındaki hatlar çalışıyor mu: **Analitik** bölümünde üç görünüm: **Güvenlik duruşu**, **Güvenlik akışı** ve **Operasyon metrikleri**.

## Genel bakış {#overview}

Panel, güvenlik metriklerini her biri tek bir soruya yanıt veren üç görünümde toplar:

- **Güvenlik duruşu**: "Şu anda ne kadar açık risk var ve nerede yoğunlaşıyor?"
- **Güvenlik akışı**: "Ekipler zafiyetleri, yenileri gelmeden daha hızlı düzeltiyor mu?"
- **Operasyon**: "Taramalar, AI incelemeleri ve inceleme kuyrukları beklendiği gibi işliyor mu?"

Her görünüm ürün ve projeye göre daraltılır. Güvenlik duruşu ve Güvenlik akışı ortama göre de daraltılır.

## Güvenlik duruşu {#posture}

Kenar çubuğundan **Analitik › Güvenlik duruşu** sayfasını açın.

![Açık iş yükü kutuları ve Tüm zamanlar kartıyla Güvenlik duruşu sayfası](../img/analytics/posture.png#only-light)
![Açık iş yükü kutuları ve Tüm zamanlar kartıyla Güvenlik duruşu sayfası](../img/analytics/posture-dark.png#only-dark)

Güvenlik duruşu, açık birikimin şu anki görüntüsüdür. Tarih aralığı yoktur:

- **Önem derecesine göre açık bulgular**: açık bulguların Kritik, Yüksek, Orta ve Düşük dağılımı.
- **Önce ilgilenilmesi gereken açık bulgular**: kaçının Acil olduğu, KEV'de listelendiği, yüksek EPSS taşıdığı ya da SLA son tarihini geçtiği.
- **Açık bulguların süresi**: açık bulgular **30 güne kadar**, **31–60 gün**, **61–90 gün** ve **90 günden fazla** gruplarında.
- **Sonraki aksiyonlar**: önce yapılacaklar; örneğin Kritik bulguları çözmek ya da SLA ihlallerini kapatmak.
- **Projeler**: her projenin derecesi, önem karması, açık, Acil, KEV, yüksek EPSS ve SLA'sı aşılmış bulgu sayıları ve açık toplamdan aldığı pay.

### Tüm zamanlar {#all-time}

Açık bulgu şeritlerinin altındaki **Tüm zamanlar** kartı başka bir soruyu yanıtlar: bu kurulum ilk taramadan beri kaç bulgu gördü ve onlara ne oldu. İlk kaydedilen bulgunun tarihini ve üç sayıyı gösterir: **Kaydedilen bulgular**, **Şu an açık** ve **Kapalı**.

Altında **Kapalı, gerekçeye göre** kapalı bulguları böler. Bir bulgu aynı anda birden çok işaret taşıyabilir (örneğin hem düzeltilmiş hem yanlış pozitif işaretli), bu yüzden her bulgu, aşağıdakilerden uygulanan ilkinde ve yalnızca bir kez sayılır:

1. **Şu an açık**: hâlâ açık, işaretsiz.
2. **Yanlış pozitif**
3. **Mükerrer**
4. **Kapsam dışı**
5. **Düzeltme bekleyen kabul**: paketin henüz düzeltilmiş sürümü olmadığı için kabul edilen risk.
6. **Risk kabul edildi**: bir kişi veya kural tarafından kabul edilmiş, düzeltme beklemeyen risk.
7. **Düzeltildi veya artık raporlanmıyor**: tarayıcı raporlamayı bıraktı.
8. **Kapalı, gerekçe kaydı yok**: yalnızca yukarıdakilerden hiçbiri olmadan pasif bir bulgu varsa görünür.

Dolayısıyla **Kaydedilen bulgular**, **Şu an açık** ile tüm kapalı satırların toplamına tam olarak eşittir. Yüzde gösterilmez. Herhangi bir sayıyı seçtiğinizde **Bulgular** sayfası aynı bulgu kümesiyle açılır; listedeki satır sayısı sayının söylediği kadardır. Kart sayfa filtrelerini (ürün, proje, ortam, önem derecesi) izler ve yalnızca görmeye yetkili olduğunuz projeleri gösterir. Yukarıdaki toplamların aksine lisans bulgularını ve mükerrerleri de içerir.

## Güvenlik derecesi {#security-health-grade}

Derece projeye göre hesaplanır ve **A+** ile **F** arasındadır. Varsayılan olarak açıktır. Bir `admin` bunu tüm kurulum için **Ayarlar › Uygulama › Derecelendirme › Güvenlik derecesi** alanından kapatabilir (`GRADING_ENABLED`, varsayılan açık). Derecelendirme kurulum genelinde ya da **Envanter › Proje yönetimi** sayfasında o projenin düzenleme penceresindeki **Derecelendirme etkin** alanından o proje için kapalıysa derece yerine tire (—) görünür. Derece her önem derecesini kapsadığından, önem filtresi seçiliyken de gösterilmez.

- Açık bulgusu olmayan bir proje **A+** alır.
- Açık bulgusu olan bir projede puan 100'den başlar ve en ağır açık bulguya göre sınırlanır. Her üst sınır, aynı **Derecelendirme** bölümünde bir ayardır:
    - Açık Kritik bulgu puanı **Kritik bulguda puan üst sınırı** değerine (`GRADE_CAP_CRITICAL`, varsayılan 40) indirir.
    - Açık Yüksek bulgu **Yüksek bulguda puan üst sınırı** değerine (`GRADE_CAP_HIGH`, varsayılan 60) indirir.
    - Açık Orta bulgu **Orta bulguda puan üst sınırı** değerine (`GRADE_CAP_MEDIUM`, varsayılan 80) indirir.
    - Açık Düşük bulgu **Düşük bulguda puan üst sınırı** değerine (`GRADE_CAP_LOW`, varsayılan 95) indirir.
- Sonra her açık bulgu puan düşürür:
    - Kritik: **Kritik bulgu başına ceza** (`GRADE_PENALTY_CRITICAL`, varsayılan 5).
    - Yüksek: **Yüksek bulgu başına ceza** (`GRADE_PENALTY_HIGH`, varsayılan 3).
    - Orta: **Orta bulgu başına ceza** (`GRADE_PENALTY_MEDIUM`, varsayılan 2).
    - Düşük: **Düşük bulgu başına ceza** (`GRADE_PENALTY_LOW`, varsayılan 1).
    - SLA son tarihini geçen her bulgu: **SLA ihlali başına ceza** (`GRADE_PENALTY_BREACH`, varsayılan 3).
- Puan (en az 0) bir harfe dönüşür:
    - 90 ve üzeri: **A** (**A derecesi eşiği**, `GRADE_THRESHOLD_A`).
    - 75 ile 89 arası: **B** (**B derecesi eşiği**, `GRADE_THRESHOLD_B`).
    - 60 ile 74 arası: **C** (**C derecesi eşiği**, `GRADE_THRESHOLD_C`).
    - 40 ile 59 arası: **D** (**D derecesi eşiği**, `GRADE_THRESHOLD_D`).
    - 40'ın altı: **F**.

Derece, bulunmuş bulguların önem derecesini ve SLA durumunu yansıtır. Hiç taranmamış ya da taraması eskimiş bir proje, riski ölçülmemişken **A+** gösterebilir.

## Güvenlik akışı ve MTTR {#flow}

Kenar çubuğundan **Analitik › Güvenlik akışı** sayfasını açın.

![Dönem filtreleri, sayaçlar ve günlük grafikle güvenlik akışı sayfası](../img/analytics/flow.png#only-light)
![Dönem filtreleri, sayaçlar ve günlük grafikle güvenlik akışı sayfası](../img/analytics/flow-dark.png#only-dark)

Akış görünümü, 7, 14, 30, 90 ya da 180 günlük (varsayılan 30) bir tarih aralığında nelerin girdiğini ve çıktığını gösterir:

- **Aralıktaki risk akışı**: yeni, yeniden açılan, düzeltilen, kabul edilen ve yanlış pozitif bulgular ile net hareket. Günlük ya da haftalık grafikler aynı akışı gösterir.
- **İlk içe aktarma** ve **Kullanımdan kaldırılan**: bir tarama akışının ilk içe aktarması yeni bulgu artışı olarak değil, **İlk içe aktarma** olarak gösterilir. Sahipsiz akış turunun kapattığı bulgular (içe aktarması duran bir akış) **Kullanımdan kaldırılan** olarak gösterilir ve düzeltme sayılmaz.
- **Düzeltme süresi** (MTTR): keşiften ya da en son yeniden açılmadan düzeltmeye kadar geçen süre; **Medyan**, **Ortalama** ve **90. yüzdelik** olarak, aynı uzunluktaki önceki dönemle karşılaştırmalı gösterilir.
- Artışta olan projeler: seçilen aralıkta, aynı uzunluktaki önceki döneme göre daha çok yeni bulgu gelen projeler (siz bir önem derecesi seçmedikçe Kritik ve Yüksek). İlk içe aktarma sayılmaz.

## Operasyon {#operations}

Kenar çubuğundan **Analitik › Operasyon metrikleri** sayfasını açın. Yalnızca `admin`, `sec_admin` ve salt okunur `manager` açabilir.

![Kuyruk sayaçları ve tarayıcıya göre tarama koşularıyla Operasyon sayfası](../img/analytics/operations.png#only-light)
![Kuyruk sayaçları ve tarayıcıya göre tarama koşularıyla Operasyon sayfası](../img/analytics/operations-dark.png#only-dark)

Operasyon görünümü taramaların ve incelemelerin çalışıp çalışmadığını, kuyrukların birikip birikmediğini gösterir. Kuyruklar şu anki durumdur; tarama koşuları ve AI incelemeleri seçtiğiniz gün sayısını (7, 14, 30 ya da 90) kapsar:

- **Şu anki kuyruklar**: triyaj bekleyen bulgular, onay bekleyen risk kabulleri ve açık inceleme kayıtları; triyaj, onay ve inceleme kuyruklarına bağlantılarla.
- **Tarayıcıya göre tarama koşuları**: tarayıcı başına koşu, başarılı, doğrulanmamış ve başarısız sayıları ile son koşu.
- **AI incelemesi**: inceleme, onaylanan, işaretlenen ve geri alınan sayıları.
- **Reddedilen yüklemeler**: reddedilen içe aktarma ve ön kontrol çağrıları.
- **Geç kalan akışlar**: olağan aralığında içe aktarma yapmamış tarama akışları.
- **Risk kabulleri**: 30 gün içinde sona erecek ya da sona ermiş kabuller.
- **Tarama kapsamı**: güncel ve doğrulanmış taraması eksik olan ortamlar.

## Gezinme ve filtre kapsamı {#navigation-and-filter-scoping}

- Kapsam filtreleri (ürün, proje, ortam), **Güvenlik duruşu**, **Güvenlik akışı** ve **Operasyon** arasında geçerken, hedef sayfa o filtreyi alıyorsa korunur.
- Metrik filtreleri bulgu sayfalarının filtrelerinden ayrıdır. Bir bulgu sayfasında girilen arama ya da önem filtresi metrik kapsamını değiştirmez.
- Önceki metrik sekmelerine giden eski yer imleri bu sayfalara yönlenir.

## Ayrıca bakın {#see-also}

- [Bulgular çalışma alanı](../findings/workbench.md)
