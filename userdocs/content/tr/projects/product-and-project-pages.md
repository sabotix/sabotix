---
title: Ürün ve proje sayfaları
type: concept
audience: [everyone]
verified: 0.9.10
updated: 2026-12-10
endpoints: [dashboard.product_detail, projects.project_page]
settings: []
enabled_by:
---

# Ürün ve proje sayfaları {#product-and-project-pages}

Ürün ve proje görünümleri üzerinden portföy sağlığını izleyin, proje bileşenlerini yönetin ve ortam yaşam döngülerini inceleyin.

## Ürün sayfası {#product-page}

Ürün sayfası, bir portföye ait tüm projelerin merkezi bir genel bakışını sunar.

![Projeleriyle bir Ürün sayfası](../img/projects/product-page.png#only-light)
![Projeleriyle bir Ürün sayfası](../img/projects/product-page-dark.png#only-dark)

Gezinti kenar çubuğundan **Ürünler** menüsünü açıp bir ürün adı seçerek sayfaya ulaşabilirsiniz:

- **Metrik özeti**: Üstteki KPI şeridi **Kritik**, **Yüksek**, **Etkin** ve **Giderildi** bulgu toplamlarını gösterir ve tüm etkin projelere göre hesaplanan genel güvenlik notunu görüntüler.
- **Hızlı aksiyonlar**: Başlık bölümü; isteyebilecek kişiler için **Ürün raporu** ve **Kanıt paketi** ([Tarama raporları](../notifications/scan-reports.md) ve [Raporları denetimde kullanma](../notifications/using-reports-in-an-audit.md#evidence-pack) sayfalarına bakın), yönlendirme kuralları için **DAST yönlendirmesi** (hiçbir kuralın yönlendirmediği açık DAST bulgularının sayısıyla birlikte), **Tarama şablonları** (bir kez yazılan ve Ürünün her Projesinin devraldığı tarama ayarları; bkz. [Tarama tanımları](../scans/scan-definitions.md)), rol atamaları için **Erişim yönetimi** ve portföy genelindeki yapılandırmalar için **Ayarlar** düğmelerini sunar.
- **Ana makineye göre DAST**: Ürünün DAST bulguları veya ziyaret edilen URL kanıtı taşıyan yüklemeleri olduğunda görünür. Son yüklemelerdeki ziyaret edilen URL eğilimiyle birlikte her **Ana makine** için **Son tarama**, **Açık bulgular**, **Yönlendirildi** ve **Yönlendirilmedi** sayılarını listeler.
- **Bağlı projeler tablosu**: Atanmış **Sahip**, **Geliştirici**, **Açık sorunlar** sayısı ve **SLA ihlalleri** ile her bileşen projeyi listeler. Bileşen ayarları penceresini açmak için **Ayarlar** düğmesini, proje sayfasına geçmek için **Görüntüle** düğmesini seçin.

Ürün sayfasında **Ayarlar** düğmesini seçmek yapılandırma penceresini açar:

- **Meta veri**: Ürün adını ve açıklamasını düzenleyin.
- **Varsayılan ürün SLA'ları (gün)**: Önem derecesine göre çözüm sürelerini yapılandırın (**Kritik**, **Yüksek**, **Orta**, **Düşük** ve **Bilgi**). Bu değerler, SLA sürelerini devralan tüm bileşen projeler için genel varsayılanların yerine geçer.
- **AI inceleme**: Ürün için otomatik yanlış pozitif ve risk kabulü analizinin açık olup olmayacağını belirleyin (**Genel ayarı kullan**, **Etkin** ya da **Kapalı**).
- **Varsayılan ürün risk bağlamı**: Otomatik bulgu önceliklendirmesi için bileşen projelerin devralabileceği temel risk parametrelerini tanımlayın:
    - **İş kritikliği**: İş önem derecesini atayın.
    - **Veri sınıflandırması** (gizlilik etiketi): Duyarlılık düzeyini belirleyin.
    - **Uyum kapsamı**: Geçerli yasal düzenleme standartlarını seçin.
    - Açıklık: Servislerin internete açık olup olmadığını veya kullanıcı kimlik doğrulaması içerip içermediğini işaretleyin.

- **SCM klonlama token'ını geçersiz kılma**: ürünün her Projesinin taramaları için genel SCM token'ının yerine geçen bir **Klonlama token'ı**. Genel token'ı kullanmak için boş bırakın; bir Proje yine de kendi token'ını belirleyebilir.
- **Bu ürün için varsayılan issue hedefi**: `admin` ve `sec_admin` rollerine görünür; kendi hedefi olmayan ürün Projelerinin devraldığı varsayılan issue tracker hedefini belirler.

Ürün ayarlarını kaydetmek için Üründe bakımcı erişimi gerekir. Risk bağlamı parametrelerini güncellemek, ürün genelindeki tüm bulguların öncelik puanlarının otomatik olarak yeniden hesaplanmasını tetikler.

## Proje sayfası {#project-page}

Proje sayfası, belirli bir yazılım bileşeni ya da deposu için operasyonel çalışma alanıdır.

![Ortamlarıyla bir Proje sayfası](../img/projects/project-page.png#only-light)
![Ortamlarıyla bir Proje sayfası](../img/projects/project-page-dark.png#only-dark)

Ürün sayfasında proje adını seçerek ya da genel aramayı kullanarak bir projeyi açabilirsiniz:

- **Başlık ve hızlı aksiyonlar**: Proje güvenlik notunu, SLA durum rozetlerini ve proje kimliğini görüntüler. **Tarama** menüsünde, tarama çalıştırabilenler için **Tarama başlat** ve düzenli taramalar için **Taramayı zamanla**, projeyi açan herkes için **Tarama tanımları** ve **Yükleme sağlığı** bulunur. Başlık düğmeleri ayrıca operatörlerin **Erişim** yönetmesini, **Ayarlar** penceresini açmasını ya da **Yeni bulgu** oluşturmasını sağlar. **Rapor** menüsünde **Rapor üret**, **Proje raporu**, **Karşılaştır**, **Raporu zamanla**, **Kanıt paketi** ve **Raporları denetimde kullanma** bulunur. **Diğer** menüsünde bağlantılı depo, **Geliştirici rehberi**, **JSON dışa aktar**, **Suppressions XML** ve **Fortify filtresi** bulunur.
- **Bileşenler**: Başlıktaki **Bileşenler** düğmesi, projenin ortamlarındaki taramaların listelediği paketleri, açık bulgularıyla birlikte açar. Her ortamın SBOM dosyasını VEX ile birlikte de indirebilir. Bkz. [Bileşenler](components.md).
- **Yükseltme planı**: Başlıktaki **Yükseltme planı** düğmesi, her paket için açık bulgularını kapatan sürümü, kapattığı bulguları ve varsa açık issue'yu gösterir. Bkz. [Bileşenler](components.md#upgrade-plan).
- **Lisanslar**: Başlıktaki **Lisanslar** düğmesi, projenin taramalarının bildirdiği açık kaynak lisanslarını, her biri için kurulumun lisans politikasındaki kararıyla birlikte açar. Bkz. [Açık kaynak lisans politikası](../governance/licence-policy.md#project-licences).
- **Bağlam özeti**: Etkin iş riski özelliklerini görüntüler ve projenin bağlamını üst üründen devralıp devralmadığını gösterir.
- **Tarama kapsamı**: önem derecesi dağılımının yanındaki bir panel, Projenin tarama akışlarını en son içe aktarmalarına göre, **Geç kalan akışlar** ve **Son reddedilen yüklemeler (7 gün)** ile birlikte listeler. Platform taramalarından gelen akışlar tarayıcı adının yanında tarama sayfasına bağlanan **Tarama başlat** rozeti taşır. Bkz. [Tarama kapsamı](scan-coverage.md).
- **Ortamlar tablosu**: Her dağıtım ortamını (üretim veya test gibi) **Ortam adı**, kimliği, tarih aralığı ve durumuyla listeler. Bir ortam seçmek, sayfadaki tüm verileri ve bulguları o ortama göre filtreler. Ortamlar kartı **Rapor üret** düğmesini korur.
- **Ayrıntılı içe aktarma geçmişi**: Tarama alma işlemlerini, tarama araçlarını, çalıştırma kaynağını (dallar, commit'ler, derlemeler) ve bulgu değişimlerini (yeni, yeniden açılan, dokunulmayan ve giderilen sayıları) izleyen genişletilebilir bir bölümdür.
- **Bulgular tablosu**: Duruma (**Etkin**, **Giderildi**, **Kabul edilen**, **Yanlış pozitif** ve **Tümü**), tarama aracına, kaynağa ve arama sorgusuna göre hızlı filtreleme seçenekleriyle açık güvenlik açıklarını listeler. Düzeltme bekleniyor kuralının kabul ettiği bir bulgu **Düzeltme bekleniyor** rozeti taşır (bkz. [Düzeltme bekleyen kabul](../governance/automatic-risk-rules.md#no-fix)).

## Taramayı silme {#delete-a-scan}

Bir rapor yanlış yere yüklendiğinde kullanın. Her tarayıcı için çalışır. Projenin Bakımcısı veya Sahibi, `admin` ve `sec_admin` yapabilir.

1. Proje sayfasında **Ayrıntılı içe aktarma geçmişi**ni açın ve yüklemenin satırında **Taramayı sil**i seçin.
2. Önizlemeyi okuyun. Taramanın ilk bildirdiği bulguların sayısını, kaçının açık olduğunu, kaçının issue bağlantısı taşıdığını ve kaçının risk kabulü altında olduğunu gösterir. Aynı tarama akışının sonraki taramalarının yeniden gördüğü bulgular da sayılır, çünkü bir bulgu onu ilk bildiren taramada kalır.
3. Bir bulgunun açık issue'su veya yürürlükte bir risk kabulü varsa sayfa onu adıyla söyler. Bağlantı kaldırılır; issue, issue takip sisteminde açık kalır. Kabul etmek için ikinci kutuyu işaretleyin.
4. İlk kutuyu işaretleyin ve **Taramayı sil**i seçin. Silme, sayılarla birlikte denetim kaydına yazılır ve geri alınamaz.

Önizleme, silmeden sonra akışın ne göstereceğini de söyler. En son taramayı silerseniz akışın son taraması bir öncekidir; tarayıcı hâlâ bildiriyorsa bir bulgu sonraki yüklemede yeni olarak geri gelir.

## Depo adresleri ve öneriler {#repository-addresses-and-proposals}

Her ortam; otomatik issue izleyici bağlantıları, tarama çalıştırıcı klonlamaları ve kaynak kod doğrulaması için kullanılan bir depo adresi tutar.

- **Yetki kuralları**: Bağlantı kimlik bilgilerinin yetkisiz kullanımını önlemek amacıyla, kayıtlı bir bağlantısı bulunan bir sunucudaki depo adresini belirlemek ya da değiştirmek için proje sahibi, `admin` ya da `sec_admin` yetkisi gerekir. Bakımcılar yalnızca bağlantısı bulunmayan sunucularda adres belirleyebilir.
- **CI üzerinden önerilen adres**: Otomatik bir CI taraması, ortamda kayıtlı adresten farklı bir depo adresi gönderdiğinde, panel mevcut doğrulanmış adresi korur ve gelen adresi bir öneri olarak kaydeder.
- **Önerileri yanıtlama**: Proje sayfasında **Güncel** adresi ve **Önerilen** adresi gösteren bir durum şeridi görüntülenir. Bir proje sahibi, `admin` ya da `sec_admin`, ortam adresini güncellemek için **Kabul et** ya da öneriyi geri çevirmek için **Yoksay** düğmesini seçebilir. Kabul edilene kadar işlemler güncel adresi kullanmayı sürdürür.

## Proje ayarları penceresi {#project-settings-modal}

Proje bakımcıları, sahipleri ve yöneticileri proje başlığındaki **Ayarlar** düğmesinden bu pencereyi açabilir:

![Proje ayarları penceresi](../img/projects/project-settings.png#only-light)
![Proje ayarları penceresi](../img/projects/project-settings-dark.png#only-dark)

- **Proje yaşam döngüsü**: Projenin **Geliştirme dışı** olup olmadığını işaretleyin. Geliştirme dışı olarak işaretlenen projeler tarama almaya devam eder, ancak bulguları kurum genelindeki metriklerden, güvenlik notlarından ve yönetici raporlarından hariç tutulur.
- **Tekilleştirme ayarları**: **Tekilleştirmeyi etkinleştir** ve **Tekilleştirme kapsamı**: **Ortam kapsamı** ya da **Proje kapsamı**.
- **AI inceleme modu**: Bu proje için **Genel ayarı kullan**, **Etkin** ya da **Kapalı**.
- **Risk bağlamı**: İş riski bağlamının üst üründen devralınmasını (**Üründen devral**) ya da proje düzeyinde özel iş kritikliği, veri sınıflandırması ve açıklık ayarları yapılmasını belirleyin.
- **SLA yapılandırmaları (gün)**: Bu proje için önem derecesine göre çözüm süreleri (**Kritik**, **Yüksek**, **Orta**, **Düşük** ve **Bilgi**); boş bırakılan alan ürünün ya da genel SLA'yı izler.
- **SCM klonlama token'ını geçersiz kılma**: Bu projenin taramaları için, ürünün ya da genel token'ın yerine kullanılan bir **Klonlama token'ı**.

Proje adı, açıklaması ve kişiler bu pencerede değildir; sayfada görünen sahip ve geliştirici erişim yetkilerinden gelir (bkz. [Proje yönetimi](project-management.md)).

## Ayrıca bakın {#see-also}

- [Hoş geldiniz](../index.md)
