---
title: Taramayı izleme
type: how-to
audience: [maintainer, owner, sec_admin, admin]
verified: 0.9.12
updated: 2026-12-10
endpoints:
  - manual_scans.list_jobs
  - manual_scans.job_detail
settings:
  - MANUAL_SCAN_SCANNER_DB_VOLUME
enabled_by: MANUAL_SCAN_ENABLED
---

# Taramayı izleme {#following-a-scan}

Elle başlatılan bir taramayı kuyruktan sonuna kadar izleyin: tarama geçmişi, aşamaları ve runner günlüğüyle tarama sayfası, bir taramanın neden başarısız olduğu, yeniden deneme ve tüm depoyu kapsayan bir taramanın artık bildirmediği bulguları ne zaman kapattığı. Tarama başlatmak için bkz. [Elle taramalar](manual-scans.md).

## Başlamadan önce {#before-you-start}

- **Taramalar › Tarama geçmişi** görebildiğiniz projelerin taramalarını listeler. Bir taramayı iptal etmek, yeniden denemek ve runner günlüğünü okumak için projede maintainer veya owner düzeyi ya da `admin` veya `sec_admin` rolü gerekir.
- Taramaların bir yönetici tarafından kurulmuş ve açılmış olması gerekir; bkz. [Elle taramalar](manual-scans.md#before-you-start).

## Tarama geçmişini izleme {#history}

1. **Taramalar › Tarama geçmişi** sayfasını açın.
2. Tablo her taramayı ortamı, ref'i ve commit'i, tarayıcıları, durumu, talep edeni ve zamanıyla listeler.
3. **Durum** (Kuyrukta, Dağıtılıyor, Çalışıyor, İçe aktarılıyor, Başarılı, Kısmen başarılı, Başarısız, Zaman aşımı, İptal edildi, Teslim edilemeyen) veya **Ortam** (görebildiğiniz taramaların ortamları üzerinde, projesinin adıyla gösterilen bir arama kutusu) ile süzüp **Uygula** deyin. Bir taramanın sayfasını **Açık** düğmesi açar.

## İş ayrıntıları, günlükler ve tanılama {#job-detail}

1. **Taramalar › Tarama geçmişi** sayfasından bir tarama açın. Sayfa yeniden yüklenmez: etkin taramayı iki saniyede bir (kuyrukta beş saniyede bir) izler, tarama bitince durur. **Yenile** bir kez daha sorar.

    ![Biten bir taramanın sayfası: aşamalar, runner günlüğü ve aşağıdaki kartlar](../img/scans/job-detail.png#only-light)
    ![Biten bir taramanın sayfası: aşamalar, runner günlüğü ve aşağıdaki kartlar](../img/scans/job-detail-dark.png#only-dark)
2. **Aşamalar** Checkout'u, her tarayıcıyı ve Yükleme ve içe aktarma'yı durumu, başlangıç saati ve süresiyle listeler; tarayıcı satırı ne ilettiğini söyler ("Teslim edildi · 12 yeni, 1 kapandı → İçe aktarma #811"). Günlükte o aşamaya gitmek için aşamayı, yalnız onu görmek için **Yalnız bu aşama**yı seçin.
3. **Runner günlüğü** tüm aşamalar için tek akıştır (bakımcı ya da daha yüksek düzey; diğerleri yalnız aşamaları görür). **Takip et** en yeni satırı görünür tutar; yukarı kaydırmak durdurur, **yeni satır** düğmesi ya da End tuşu sürdürür. Aramak için **/** tuşuna basın; **Kopyala** ve **İndir** yanındadır.
4. Aşağıdaki **Zaman çizelgesi**, **Bulgu özeti** ve tarayıcı kartları kendiliğinden güncellenir; tarayıcı kartı çıkış kodunu, sürümleri ve iletilen raporları gösterir.
5. **Başarısız** bir taramada aşama nedeniyle kırmızı gösterilir: klonlama hatası, imaj çekme hatası, bellek yetersizliği ya da tarayıcının çıkış kodu. **İptal edilen** ya da **zaman aşımına uğrayan** taramada durduğu aşama başarısızlık olarak değil gri gösterilir ("10:03'te a@b tarafından durduruldu (gerekçe)", "10:03'te zaman aşımı").
6. Tarama çalışırken **Taramayı iptal et** onu durdurur (gerekçe isteğe bağlıdır; içe aktarılmış bulgular kalır). Başarısız, Zaman aşımı ya da Teslim edilemeyen durumundaki bir taramada **Taramayı yeniden dene** yeni bir deneme başlatır ve önceki denemelerin geçmişini saklar.
7. Build SCA kullanan bir tarama (**Build SCA'yı etkinleştir**, bkz. [Elle taramalar](manual-scans.md#before-you-start)) ayrıca **Bağımlılık çözme** bölümünü gösterir: derleme korumalı alanının çözdüğü Maven ya da Gradle modülleri ve çözemediği her modülün nedeni. Depo yanıt vermediği için ya da depoda çok fazla modül olduğu için kontrol edilmeden kalan bir modül "depoya karşı kontrol edilemedi" olarak sayılır. O zaman görevin **Teslim edildi** rozeti uyarı rengi taşır ve derleme tamamlanmış gösterilmez: modülün koordinatlarıyla yayımlanmış bir yapıt varsa taranmamış olabilir; bu yüzden eksik bir bulgu modülün temiz olduğu anlamına gelmez.

İşin projesinde bildirim alıcısı yoksa sayfanın üstündeki uyarı şeridi bu taramadaki yeni bulguların e-postayla gönderilmeyeceğini söyler; bakımcı ve üstü düzeyler projenin **Bildirim ayarları** sayfasına bağlantı görür.

### DAST taraması {#dast-scan}

Bir DAST taramasının (platformun çalıştırdığı kayıtlı web adresi ya da API taraması) sayfası; depo, ref ve kapsam yerine hedefi anlatır: **Mod** (pasif ya da uyarıyla birlikte etkin), **Hedef**, API taraması için **API belgesi**, **Akış**, kimlik doğrulama sonucuyla **Tarama giriş bilgisi**, **Üstüne yaz**, **Ziyaret edilen URL'ler** (bakımcı ya da daha yüksek düzey **Listeyi indir** seçeneğini kullanabilir), **Kapatma** (çalışmanın yeniden görmediği bulguların kapatılıp kapatılmadığı), **DAST yönlendirmesi** (proje başına: açılan, kapanan ve açık tutulan) ve **HTML raporu**. Bunların nasıl ayarlanacağı [Tarama tanımları](scan-definitions.md#dast-definitions) ve [API tarama](dast-api-scans.md) sayfalarındadır.

### 78 çıkış koduyla duran tarama {#osv-no-database}

OSV-Scanner kartı 78 çıkış kodunu ve "OSV-Scanner başlatılmadı (çıkış kodu 78)" nedenini gösterir. Runner, çevrimdışı OSV taramasını başlatmayı reddetti, çünkü tarayıcı veritabanı volume'unda OSV veritabanı yok. Yine de başlasaydı hiçbir şey bulamaz ve temiz sonuç gibi görünürdü; bu yüzden başlamaz. Bu durum, **Çevrimdışı tarayıcı veritabanları** (`MANUAL_SCAN_SCANNER_DB_VOLUME`) ayarlıyken volume boşsa ya da henüz doldurulmamışsa olur.

1. Volume'un tarayıcı veritabanlarını tutan volume olduğunu kontrol edin (**Ayarlar › Taramalar › Runner › Çevrimdışı tarayıcı veritabanları**).
2. Volume'u doldurun: tarayıcı veri güncelleyicisini çalıştırın. **İş durumu** sayfasındaki **Tarayıcı verisi güncelleyicisi** kartı güncelleyicinin son başarılı çalışmasını gösterir ([İş durumu](../administration/job-health-and-audit.md#job-health)).
3. Başarısız taramada **Taramayı yeniden dene** düğmesini seçin.

### Eksik olarak işaretlenen tarama {#maven-incomplete}

Bir Trivy kartı uyarı rozetiyle **Teslim edildi** gösterebilir ve şu notu taşır: "Eksik tarama: Trivy bazı Maven bağımlılıklarının sürümünü belirleyemedi (N kez bildirildi); bu yüzden bu bağımlılıklar ve alt bağımlılıkları kontrol edilmedi." Rapor içe aktarılır ve listelediği bulgular gerçektir, ama burada bulgusu olmayan bir tarama temiz sonuç sayılmaz.

Bu durum Trivy çevrimdışı çalıştığında olur (taramalar tarayıcı veritabanı volume'unu okuyorsa ya da istihbarat beslemesi açıksa). Çevrimdışıyken Trivy, sürümü bir üst POM'dan ya da içe aktarılan bir BOM'dan gelen Maven bağımlılığını çözemez (örneğin `spring-boot-starter-parent`); bu bağımlılığı ve altındakileri atlar. Bunları başka bir yolla kontrol edin; örneğin derlemeyi çözen bir pipeline taramasıyla.

Volume bir Maven deposu da tutuyorsa kart, bu depoda bulunmayan parent POM'ları ve BOM'ları listeler. Yöneticiler **Tohum satırı olarak kopyala** düğmesiyle satırı güncelleyicinin Maven tohum listesine (sayfa adını söyler) ekler, güncelleyicinin çalışmasını bekler ve taramayı yeniden çalıştırır. Yalnızca tanıdığınız koordinatları ekleyin.

## Tam taramalarda bulguların kapanması {#closing-findings}

Tüm depoyu kapsayan başarılı bir tarama (kapsam boş bırakılmış, iptal edilmemiş, zaman aşımına uğramamış ve raporu temizce ayrıştırılmışsa) herhangi bir tarama akışı gibi, kendi tarama akışında artık bildirmediği açık bulguları kapatır. Taramanın kapattığı bulgular **Bulgu özeti** bölümünde ve iletilen her rapor satırında görünür.

Her çalıştırma bulgu kapatmaz:

- **Kapsam** alanına alt dizin yazılmış bir tarama bulduklarını içe aktarır, ancak deponun başka yerlerindeki bulguları kapatmaz.
- Başarısız olan, iptal edilen, zaman aşımına uğrayan ya da eksik rapor üreten bir çalıştırma hiçbir şeyi kapatmaz.
- Bir Trivy çalıştırması yalnızca çalıştırdığı tarayıcı sınıflarındaki bulguları kapatır; bu yüzden bir zafiyet taraması lisans, gizli bilgi ve yanlış yapılandırma bulgularını açık bırakır.
- Bir Semgrep çalıştırması yalnızca kendisinde bulunan kuralların bulgularını kapatır. Çalıştırmada olmayan kuralların bulguları açık kalır, çünkü tarama onları aramamıştır; kaç tane olduğunu **Bulgu özeti** söyler. Kural seti değiştiğinde, bir kural setten çıkarıldığında ve tarama tanımındaki önem derecesi sınırı bir kuralı dışarıda bıraktığında böyle olur. Bu bulguları kapatmak için düzeltmeden sonra önceki kural setiyle bir kez tarayın ya da durumlarını kendiniz değiştirin. **Bastırılan Semgrep kural kimlikleri** alanındaki bir kuralın bulguları kapanabilir.
- Hariç tutmalar ya da bir tarama tanımı nedeniyle çalıştırma dışında kalan bulgular artık bildirilmez ve sonraki başarılı tam depo çalıştırmasında kapanır; sonraki bir çalıştırmada yeniden görülen bir bulgu yeniden açılır.

## Ayrıca bakın {#see-also}

- [Elle taramalar](manual-scans.md)
- [Bulgu çalışma alanı](../findings/workbench.md)
