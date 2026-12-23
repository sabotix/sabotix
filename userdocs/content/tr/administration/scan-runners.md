---
title: Tarama runner'larını yönetin
type: how-to
audience: [admin]
verified: 0.9.12
updated: 2026-12-22
endpoints:
  - scan_runners.list_runners
  - scan_runners.new_runner
  - scan_runners.edit_runner
  - scan_runners.pause_runner
  - scan_runners.resume_runner
  - scan_runners.reset_runner_token
  - scan_runners.delete_runner
settings:
  - MANUAL_SCAN_DISPATCH_MODE
enabled_by:
---

# Tarama runner'larını yönetin {#manage-scan-runners}

Kurulumun tarama runner'larını kaydedip kurun, taramaları kimin başlatacağını seçin ve dashboard'un bir runner ve elindeki taramalar hakkında ne söylediğini okuyun.

## Tarama runner'ı nedir {#what-a-runner-is}

Tarama runner'ı, bu uygulamadan kuyruktaki bir taramayı isteyen, tarayıcıları kendi makinesinde çalıştıran, günlüğü ve raporları geri gönderen bir programdır. Bağlantıyı her zaman runner açar; dashboard runner'a hiç bağlanmaz.

- Her runner kurulumun runner'ıdır. Product runner'ı ya da Project runner'ı yoktur; hiçbir Product ya da Project sayfası runner listelemez.
- Runner'ı bir yönetici ya da kurulumu işleten kişi bir komutla oluşturur. Runner, dashboard'a kendini tanıtan bir token taşır.
- Runner'a tarama yalnız onu çalıştırabiliyorsa verilir. Dashboard bunu etiketlere ve runner'ın çalıştırabildiğini bildirdiği şeylere bakarak kararlaştırır.

Bir taramanın runner'a yönlendirilmesi:

- **Etiketler.** DAST taraması `dast` etiketini ister. Derleme korumalı alanı (build sandbox) gerektiren bir tarama (örneğin Dependency-Check içeren) `build-sandbox` etiketini ister; tarayıcıları kendi konteynerinin içinde süreç olarak çalıştıran bir runner'da bu etiket hiç sayılmaz. Diğer her taramanın etiketi yoktur ve **Etiketsiz işleri çalıştır** işaretli olan bir runner'a gider.
- **Tarayıcılar.** Taramanın her tarayıcısı, runner'ın bildirdiği tarayıcılardan biri olmalıdır. Runner yalnız yapılandırıldığı hâliyle çalıştırabildiği tarayıcıları bildirir.
- **Tarayıcı verisi.** Tarayıcı veritabanlarını bir birimden ya da intel feed'den okuyan bir tarama, yalnız tarayıcı verisini bir birimden okuduğunu bildiren runner'a gider. Bir runner hangi tarayıcı verisini tuttuğunu bildirdiğinde, ondan veri okuyan bir tarama ona yalnız o taramanın bütün verisini tutuyorsa gider: OSV-Scanner OSV verisini, Trivy iki Trivy veritabanını, Grype kendi veritabanını, Dependency-Check kendi veritabanını okur. Yalnız verinin orada olup olmadığı sayılır, yaşı sayılmaz. Verisi hakkında hiçbir şey bildirmeyen runner eskisi gibi yönlendirilir.
- **Sağlanan dosyalar.** Runner'ın kendisinin sağlaması gereken bir şeye (feed registry girişi ya da yerel Semgrep kuralları gibi) ihtiyaç duyan tarama, yalnız bunu sağladığını bildiren runner'a gider.
- **Sıra.** Bir runner'ın alabileceği taramalar arasında en eskisi önce gider.

Hiçbir runner'ın alamadığı tarama kuyrukta bekler.

## Başlamadan önce {#before-you-start}

- **Ayarlar › Runner'lar** sayfasını yalnız `admin` rolü açar ve runner'ları yönetir. Güvenlik yöneticileri dahil her diğer rol, listeyi okumak için bile olsa HTTP 403 ile reddedilir.
- Runner'lar tarama yalnız **Tarama runner'ları** gönderim kipinde (sonraki bölüm) ve tarama etkinken alır. Duraklatılmış bir runner ve kilitli bir lisans da tarama vermez.

<!-- in-app-only -->
Bir runner programını başlatmak için [Tarama runner'ı kurun](install-scan-runner.md) sayfasına bakın.
<!-- /in-app-only -->

## Taramaları kimin başlatacağını seçin {#dispatch-mode}

**Ayarlar › Taramalar › Runner › Tarama gönderimi** iki seçenek sunar. Yalnız bir yönetici değiştirir.

- **Doğrudan (Kubernetes Job)**, varsayılan: bu uygulama her taramayı bir Kubernetes Job'u olarak başlatır. Hiçbir runner, ne bildirirse bildirsin, tarama almaz.
- **Tarama runner'ları**: kayıtlı runner'lar taramaları alır ve bu uygulama kendisi hiçbirini başlatmaz.

Taramaları bir anda tek yol dağıtır. Değişiklik, dağıtılacak sonraki taramaya uygulanır. Zaten çalışan bir tarama, başladığı yolla biter; yeniden denenen tarama o andaki kipin yolundan gider. **Aynı anda çalışan taramalar** sınırı iki yolu birlikte sayar.

**Tarama runner'ları** kipinde Kubernetes kurulum satırları (runner namespace'i, geri çağırma, runner imajı ve Kubernetes API) **Tarama hazırlığı**'nda gösterilmez; geri çağırma adresi ve runner imajı için kurulum uyarıları da çıkmaz: runner'lar bunların hiçbirine ihtiyaç duymaz. Onların yerine bir **Tarama runner'ı** satırı gelir.

## Runner oluşturun {#create-a-runner}

1. **Ayarlar › Runner'lar** sayfasını açın.
2. **Runner oluştur** düğmesini seçin.
3. Formu doldurun:
    - **Ad**: en çok 100 karakter. Benzersiz olması gerekmez.
    - **Etiketler**: boşluk ya da virgülle ayırın. En çok 20; her biri 1 ile 32 karakter, küçük harf, rakam, `_` ve `-`, bir harf ya da rakamla başlar. Genel amaçlı bir runner için boş bırakın.
    - **Etiketsiz işleri çalıştır**: başta işaretlidir. Yalnız etiketlerinden birini isteyen taramalara hizmet edecek bir runner için işareti kaldırın.
4. **Runner'ı oluştur** düğmesini seçin.

Sonraki sayfa, **Runner token'ı**, yeni runner'ın token'ını gösterir.

## Token'ı güvenle saklayın {#store-the-token}

- Token o sayfada yalnız bir kez gösterilir. Dashboard yalnız bir parmak izini saklar, bu yüzden token'ı bir daha gösteremez. Kaybolursa token'ı sıfırlayın.
- **Kopyala** ile kopyalayın ve runner'ın yapılandırmasına yazın.
- Sayfayı yenilemeyin: tarayıcı formu yeniden gönderir ve bir runner daha, sıfırlamadan sonra ise bir token daha üretir.
- Runner token'ı bir API token'ı değildir. Runner'ı dashboard'a tanıtır, başka bir işe yaramaz.

## Listeyi okuyun {#the-list}

**Ayarlar › Runner'lar** silinmemiş runner'ları, yenisi üstte olacak biçimde listeler. Her satırda şunlar vardır:

- **Ad** ve altında **Token** sözcüğünden sonra token'ın ilk karakterleri.
- **Etiketler** ve runner'ın etiketsiz taramaları da alıp almadığı (**Etiketsiz işleri de çalıştırır** ya da **Yalnız kendi etiketlerindeki işleri çalıştırır**).
- **Durum**; runner duraklatılmışsa yanında **Duraklatıldı** rozeti.
- **Son bağlantı**: ne kadar önce ya da **Hiç**.
- **Runner'ın bildirdikleri**: runner'ın söylediği hâliyle executor, sürüm, platform ve sürümleriyle tarayıcılar. İlk bağlantıdan önce **Henüz bir şey bildirilmedi**.
- **Elindeki işler**: devredilmekte olan, çalışan ya da içe aktarılan, runner'ın elindeki taramalar.
- **Oluşturuldu**: kim tarafından ve ne zaman.
- **Aksiyonlar**.

Durum son bağlantıdan hesaplanır; hiçbir şey saklanmaz:

| Durum | Anlamı |
|---|---|
| **Çevrimiçi** | Son bir dakika içinde dashboard'a bağlandı. |
| **Çevrimdışı** | Bir dakikadan uzun, en çok 7 gündür bağlantı yok. |
| **Eskimiş** | 7 günden uzun süredir bağlantı yok. Hiç bağlanmamış ve 7 günden eski oluşturulmuş bir runner da **Eskimiş** görünür. |
| **Hiç bağlanmadı** | Dashboard'a henüz bağlanmadı. |

## Runner'ı değiştirin, duraklatın ve sürdürün {#edit-pause-resume}

- **Düzenle**; ad, etiketler ve **Etiketsiz işleri çalıştır** için formu açar. **Değişiklikleri kaydet** ile kaydedin. Değişiklik, runner'ın isteyeceği sonraki taramaya uygulanır.
- **Duraklat**, runner'ı bağlı tutar ve ona yeni tarama vermez. Elindeki taramalar sürer. **Sürdür**, ona yeniden tarama verir.

## Token'ı sıfırlayın {#reset-the-token}

Token sızmış olabilirse ya da kaybolduysa sıfırlayın.

1. Listede runner'ın satırında **Token'ı sıfırla** düğmesini seçin.
2. Onay sayfasını okuyun ve **Token'ı sıfırla** düğmesini seçin.
3. Yeni token'ı **Runner token'ı** sayfasından kopyalayın ve runner'ın yapılandırmasına yazın.

Eski token hemen çalışmayı bırakır; runner yeni token'ı alana kadar başka tarama alamaz. Elindeki bir tarama kendi kimlik bilgisini kullandığı için etkilenmez. Runner yeni bir token'ı kendisi de isteyebilir; denetim kaydı bunu bir sistem olayı olarak yazar.

## Runner'ı silin {#delete-a-runner}

1. Listede runner'ın satırında **Sil** düğmesini seçin.
2. Onay sayfası runner'ın şu an kaç tarama tuttuğunu söyler. **Runner'ı sil** düğmesini seçin.

Token hemen çalışmayı bırakır ve runner listeden çıkar. Elindeki bir tarama kendi kimlik bilgisini korur ve bitebilir; durmasını istiyorsanız taramayı kendi sayfasından iptal edin. Geçmiş taramalar runner'ın adını korur ve tarama sayfası onu **silindi** olarak işaretler. Silinen runner geri getirilemez: yenisini oluşturun.

## Tarama sayfaları ne söyler {#scan-pages}

**Tarama runner'ları** kipinde, Tarama başlat sayfalarındaki **Tarama hazırlığı**'nda bir **Tarama runner'ı** satırı bulunur. Engellendi durumundaki bir satır kartı engeller; uyarı durumundaki satır kartı hazır bırakır. Yalnız duraklatılmamış runner'lar sayılır.

| Satırın söylediği | Satır | Ne yapmalı |
|---|---|---|
| Çevrimiçi bir tarama runner'ı var ve bu taramayı alabilir. | hazır | Bir şey yapmayın. |
| Çevrimiçi tarama runner'ı yok. Tarama, biri bağlanana kadar kuyrukta bekler. | uyarı | Bir tarama runner'ının çalıştığını ve bu uygulamaya ulaşabildiğini denetleyin. |
| Hiç tarama runner'ı yok. | engellendi | Bir tarama runner'ı oluşturun. |
| Bütün tarama runner'ları duraklatılmış. | engellendi | Bir tarama runner'ını sürdürün. |
| Çevrimiçi hiçbir tarama runner'ı etiketsiz tarama almıyor. | engellendi | Bir runner'ın etiketlerini değiştirin ya da uygun olanı oluşturun. |
| Çevrimiçi hiçbir tarama runner'ında dast etiketi yok. | engellendi | Aynısı, DAST taraması için. |
| Çevrimiçi hiçbir tarama runner'ında etkin bir tarayıcı yok. | engellendi | Tarayıcıyı taşıyan bir tarama runner'ı kullanın. |
| Çevrimiçi hiçbir tarama runner'ında ZAP yok. | engellendi | Aynısı, DAST taraması için. |
| Tarayıcı verisi burada bir birimde ya da intel feed'de tutuluyor ve çevrimiçi hiçbir tarama runner'ı ona erişimi bildirmiyor. | engellendi | Tarayıcı verisi birimini okuyabilen bir tarama runner'ı kullanın. |

Hazır bir **Tarama runner'ı** satırının yanında **Runner'lardaki tarayıcılar** satırı (her zaman uyarı), taramalarını çevrimiçi hiçbir runner'ın almayacağı her açık tarayıcıyı adıyla yazar: bir runner'da tarayıcı var ama hiçbir runner verisini tutmuyorsa "Çevrimiçi hiçbir tarama runner'ı … tarayıcı verisini tutmuyor", hiçbir runner'da tarayıcı yoksa "Çevrimiçi hiçbir tarama runner'ında … yok". Böyle bir tarayıcıyla tarama kuyrukta bekler. O veriyi bir runner'da tutun (runner'ın kendi yapılandırmasındaki tarayıcı listesi ya da birim için tarayıcı verisi güncelleyicisi) ya da tarayıcıyı kapatın.

Bir yönetici, hazır olmayan satırın altında **Runner'ları aç** bağlantısını da görür.

Bir runner'dan geçen taramanın sayfası şunları gösterir:

- **Tarama runner'ı**: adı; silinmişse **silindi**; yönetici için **Runner'ları aç**.
- **Devredildi**: taramanın runner'a verildiği an.
- **Runner hatası**: runner taramanın başarısız olduğunu bildirdiğinde, birkaç sabit cümleden biri; örneğin "Bu taramanın bir adımı hatayla bitti." ya da "Tarama runner'da süre sınırını aştı ve durduruldu." Sayfa, runner'ın kendi yazdığı metni hiç göstermez.

Kuyruktaki tarama ya da başarısız olmuş ve denemesi kalmış tarama, nedeniyle birlikte **Runner bekleniyor** satırını ve beklemeyi bıraktığı anı gösteren **Bekleme sınırı** satırını gösterir. Neden, şunlardan uygun olan ilkidir:

1. Çevrimiçi tarama runner'ı yok. Bu tarama, biri bağlanana kadar bekler.
2. Çevrimiçi hiçbir tarama runner'ında bu taramanın gerek duyduğu etiket yok, ya da Çevrimiçi hiçbir tarama runner'ı etiketsiz tarama almıyor.
3. Çevrimiçi hiçbir tarama runner'ında bu taramanın gerek duyduğu tarayıcı yok; tarayıcılar adıyla yazılır.
4. Bu tarama, tarayıcı verisini bir birimden ya da intel feed'den okuyor ve çevrimiçi hiçbir tarama runner'ı ona erişimi bildirmiyor.
5. Çevrimiçi hiçbir tarama runner'ı bu taramanın gerek duyduğu tarayıcı verisini tutmuyor; tarayıcılar adıyla yazılır. Kendi verisini tutan ve verisi eksik olduğu için bir tarayıcıyı bildirmeyen runner da bu nedeni verir.
6. Bu taramayı bir tarama runner'ının alması bekleniyor.

Gösterilen süreye kadar hiçbir runner taramayı almazsa tarama "Süre sınırı dolmadan hiçbir runner bu taramayı almadı." cümlesiyle zaman aşımına uğrayarak biter.

## Bir runner kaybolursa {#runner-gone}

Runner bir taramayı kira ile tutar. Kira başta 60 saniyedir ve runner onu ilk durum bildirimiyle onaylar. Dashboard'un kabul ettiği her durum bildirimi, günlük parçası ve rapor yüklemesi kirayı o andan itibaren 120 saniyeye taşır; runner en az 30 saniyede bir bildirir.

- **Runner hiç onaylamadı.** Taramayı ona veren yanıt yolda kaybolmuş olabilir. Kira dolunca tarama, sıradaki runner için kuyruğa döner. Deneme bütçeye geri verilir; bir tarama için en çok iki kez. Tarama sayfası "Hiçbir runner bu taramayı başlattığını doğrulamadı; tarama yeniden bir runner bekliyor." der.
- **Runner ortada durdu.** Onaylamış bir runner'ın kirası dolunca deneme "Runner'dan bildirim gelmiyor." cümlesiyle başarısız biter. Deneme sayılır. Deneme kaldıysa tarama yeniden kuyruğa alınır ve uygun herhangi bir runner onu sonraki deneme olarak alır; yoksa yeniden denenmez. Teslim edilmiş raporlar kalır.
- **Runner geç döner.** Eski denemeye ait çağrıları reddedilir ve taramayı durdurur.
- **Dashboard yeniden başlar.** Yeni sürecin ilk 120 saniyesinde hiçbir kira dolmuş sayılmaz; böylece dashboard'a ulaşamayan sağlıklı bir runner'dan vazgeçilmez.
- **Biri taramayı iptal eder.** Runner sonraki çağrısında bunu öğrenir, durur ve tarama iptal edilir. Runner yanıt vermezse tarama kirası dolunca iptal edilir. Hiçbir runner'ın almadığı kuyruktaki tarama hemen iptal edilir.

## Denetim kayıtları {#audit}

Her değişiklik, değişiklikle aynı işlemde [denetim kaydına](job-health-and-audit.md#audit-log) yazılır. **Aksiyon** filtresi adları boşluklu ve büyük harfli listeler, örneğin "Scan Runner Created". Token hiç yazılmaz, yalnız ilk 12 karakteri yazılır.

| Aksiyon | Ne zaman yazılır | Yapan |
|---|---|---|
| `scan_runner_created` | Runner oluşturulur: ad, etiketler, etiketsiz taramaları alıp almadığı, token öneki. | Yönetici ya da kurulumun ilk açılış komutu |
| `scan_runner_updated` | Runner değiştirilir, duraklatılır ya da sürdürülür: değişen alanlar. Hiçbir şey değişmediyse yazılmaz. | Yönetici |
| `scan_runner_token_reset` | Token sıfırlanır: eski ve yeni önek. | Yönetici, runner'ın kendisi ya da ilk açılış komutu |
| `scan_runner_deleted` | Runner silinir: ad ve elindeki tarama sayısı. | Yönetici |
| `scan_runner_registered` | Runner ilk kez bağlanır: sistem kimliği, sürüm, executor ve adres. | Sistem |
| `manual_scan_leased` | Bir tarama runner'a verilir: runner, sistem kimliği, adres ve deneme. | Sistem |

## Ayrıca bakın {#see-also}

- [Elle taramalar](../scans/manual-scans.md)
- [Taramayı izleme](../scans/following-scans.md)
- [İş durumu, denetim kaydı ve geriye dönük aksiyonlar](job-health-and-audit.md)
