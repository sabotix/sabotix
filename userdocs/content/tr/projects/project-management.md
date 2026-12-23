---
title: Proje yönetimi, erişim yetkileri ve depo keşfi
type: how-to
audience:
  - maintainer
  - owner
  - sec_admin
  - admin
verified: 0.9.9
updated: 2026-11-21
endpoints:
  - config.config_products
  - config.product_access
  - config.product_type_access
  - config.discover_projects
  - config.index
settings: []
enabled_by:
---

# Proje yönetimi, erişim yetkileri ve depo keşfi {#project-management-access-and-repository-discovery}

Kurumsal projeleri oluşturup yapılandırın, kullanıcı ve ekip erişim yetkilerini yönetin, kaynak kod sistemlerindeki depoları keşfedin ve eski proje eşlemelerini dönüştürün.

## Başlamadan önce {#before-you-start}

- **Proje yönetimi** `admin` ve `sec_admin` için, bir de en az bir projede bakımcı ya da sahip olan herkes için açılır; yalnız o projeleri listeler.
- Ürün ya da proje oluşturma ve silme işlemleri `admin` ya da `sec_admin` rolü gerektirir.
- Mevcut bir projeyi düzenlemek için `admin` ya da `sec_admin` rolüne, veya ilgili projede `maintainer` ya da `owner` yetkisine sahip olmalısınız.
- Bir projede kullanıcı veya ekip erişimini yönetmek için o projede `owner` erişimi ya da `admin` veya `sec_admin` rolü gerekir.
- Bir portföyde erişimi yönetmek için o portföyde `owner` erişimi ya da `admin` veya `sec_admin` rolü gerekir.
- Depo keşfi için yapılandırılmış SCM bağlantıları (GitLab, GitHub, Azure DevOps veya Bitbucket) ve `admin` ya da `sec_admin` rolü gerekir.

## Ürün ve projeleri yönetme {#products-and-projects}

Projeler, Ürünler (portföyler) altında düzenlenen tarama hedeflerinizi temsil eder.

![Proje tablosuyla Proje yönetimi sayfası](../img/projects/project-management.png#only-light)
![Proje tablosuyla Proje yönetimi sayfası](../img/projects/project-management-dark.png#only-dark)

### Proje bulma {#finding-a-project}

Tablonun sütunları **Proje**, **Ürün**, **Sahip**, **Erişim**, **Tekilleştirme**, **AI inceleme** ve **Aksiyonlar**'dır. Tablonun üstünde **Proje ara…** alanına adın bir kısmını yazın, **Tüm ürünler** listesinden bir Ürün seçin ve **Ara** düğmesini seçin; **Temizle** ikisini de kaldırır. Satırın aksiyonları simge düğmeleridir (adı için imleci üzerine getirin): **Ortamları yönet**, **Erişimi yönet**, **Bildirim ayarları**, **Risk kabulü onay ayarları**, **Düzenle** ve `admin` ile `sec_admin` için **Sil**.

Arama metni ve Ürün seçimi, bir projeyi düzenledikten ya da sildikten sonra korunur: sayfa aynı süzülmüş listeye döner. Proje oluşturmak tam listeye döner, böylece yeni proje görünür.

### Proje oluşturma {#creating-a-project}

1. **Envanter › Proje yönetimi** sayfasını açın.
2. **Proje oluştur** düğmesini seçin (yalnız `admin` ve `sec_admin`).
3. **Yeni proje oluştur** penceresinde zorunlu **Proje adı** alanını doldurun.
4. İsteğe bağlı olarak şunları doldurun:
    - **Açıklama**: Projenin amacını özetleyen metin.
    - **Ürün**: Bağlı olacağı üst Ürün (portföy). **Ürün yok** projeyi atanmamış bırakır.
    - **Tekilleştirme ayarları**: Yinelenen bulguların nasıl ele alınacağı.
5. **Oluştur** düğmesini seçin.

**Yeni proje oluştur** penceresi yalnızca bu alanları sorar. Diğer ayarlar, AI incelemesi ve iş bağlamı dahil, sonradan **Projeyi düzenle** penceresinde yapılır. Bu pencerede her alanın yanında açıklama metni vardır.

### Ürün oluşturma {#creating-a-product}

Ürün eklemek için Proje yönetimi sayfasında **Yeni ürün** düğmesini seçin. **Yeni proje oluştur** penceresinde **Yeni ürün…** seçeneği yeni bir Ürün ile projeyi tek adımda oluşturur. İkisi de `admin` ve `sec_admin` rolü gerektirir.

### İş bağlamı ve irtibat kişileri {#business-context}

**Yeni proje oluştur** penceresinde iş bağlamı alanları yoktur. Projenin satırından **Projeyi düzenle** penceresini açın; **İş bağlamı (önceliklendirme motoru)** bölümünde şunlar bulunur:

- **Derecelendirme etkin**.
- **Kritiklik**: `Yok`, `Çok düşük`, `Düşük`, `Orta`, `Yüksek` ya da `Çok yüksek`.
- **İnternete açık**, **Dış kullanıcı kitlesi**, **Tahmini kullanıcı kaydı sayısı** ve **Tahmini yıllık gelir ($)**.

**Değişiklikleri kaydet** düğmesini seçin. Bu değerleri değiştirmek projenin bulgularını yeniden puanlar.

İrtibat kişileri alan değildir: sahip, projede `owner` yetkisi verilen ilk kullanıcıdır; teknik irtibat ise `developer` ya da `maintainer` yetkisi verilen ilk kullanıcıdır. "İlk", en erken verilen yetki demektir; iki yetki aynı anda verildiyse kullanıcı kimliği belirler. Proje için açılan issue'lar teknik irtibata atanır ve sahibi ile diğer geliştiricileri anar (GitLab entegrasyonu sayfasına bakın). Uyum kapsamı ve veri sınıflandırması, Proje sayfasındaki **Proje ayarları** penceresinin **Risk bağlamı** bölümündedir.

### Projeleri düzenleme ve silme {#editing-and-deleting}

- Düzenleme: Projenin satırında **Düzenle** seçeneğiyle adını, açıklamasını, Ürününü, tekilleştirme, AI inceleme ve iş bağlamı ayarlarını değiştirirsiniz. Bir projeyi başka bir Ürüne taşımak için iki Üründe de `owner` erişimi (Ürünü olmayan proje için: projede ve hedef Üründe) ya da `admin` veya `sec_admin` rolü gerekir; başka biri mevcut Ürünü düz metin olarak görür.
- Silme: Yönetici kullanıcılar (`admin` ya da `sec_admin`) **Sil** seçeneğini belirleyebilir; kurulum deneme lisansında çalışırken sunulmaz. Bir projeyi silmek; ortamlarını, taramalarını ve ilişkili tüm bulgularını kalıcı olarak kaldırır.

## Proje ve portföy erişimini yönetme {#access-control}

Panel, dört proje üyelik düzeyiyle rol tabanlı erişim denetimi uygular:

| Düzey | Yetkiler |
|---|---|
| `viewer` (**Görüntüleyici (salt okunur)**) | Bulguları, metrikleri ve raporları görüntüler; bulgularda ya da ayarlarda değişiklik yapamaz. |
| `developer` (**Geliştirici (düzeltme ve notlar)**) | Bulguları triyajlar, risk kabulü talep eder, manuel tarama başlatır ve proje ayrıntılarını inceler. |
| `maintainer` (**Bakımcı (yapılandırma erişimi)**) | Proje ayarlarını düzenler, manuel tarama başlatır ve kendi projeleri için otomatik risk kurallarını yapılandırır. |
| `owner` (**Sahip (yetkilendirme denetimleri)**) | Tüm bakımcı haklarına ek olarak kullanıcı ve ekip erişim yetkilerini yönetir. |

### Kullanıcılara ve ekiplere yetki verme {#granting-access}

1. **Envanter › Proje yönetimi** sayfasını açın.
2. Bir proje için satırındaki **Erişimi yönet** seçeneğini seçin. Bir Ürün (portföy) için Ürün sayfasını açıp oradaki **Erişim yönetimi** seçeneğini kullanın.
3. Erişim panelinde:
    - Kullanıcı eklemek için **Kullanıcıya yetki ver** düğmesini seçin. **Kullanıcıya doğrudan erişim ver** penceresinde **Kullanıcı hesapları** ve **Yetki düzeyi** alanlarını doldurup **Yetkiyi kaydet** düğmesini seçin.
    - Ekip eklemek için **Ekip ata** düğmesini seçin. **Operasyon ekibi ata** penceresinde **Operasyon ekibi** ve **Yetki düzeyi** alanlarını doldurup **Ekibi eşle** düğmesini seçin.
4. Düzeyi değiştirmek için kullanıcıya ya da ekibe yeni düzeyle yeniden yetki verin; kaldırmak için **Erişimi geri al** (ekip için **Ekip atamasını kaldır**) seçeneğini seçin.

### Portföy yetkisi mirası {#portfolio-inheritance}

Portföy düzeyinde verilen erişim, o portföyün içerdiği tüm projelere otomatik olarak miras kalır. Devralınan bir üyelik tek bir proje düzeyinde kaldırılamaz; üst portföyün erişim panelinden yönetilmelidir. Panel bunu söyler: "Devralınan izinler burada geri alınamaz. … düzeyinde yönetin ya da geçersiz kılmak için daha yüksek bir rol seçin."

## Depoları keşfetme ve içe aktarma {#repository-discovery}

Depo keşfi, bağlı Kaynak Kod Yönetimi (SCM) platformlarınızın gördüğü depoları listeler, her birinin alacağı adları önerir ve depoları tek işlemde içe aktarır. İçe aktarana kadar hiçbir şey yazılmaz.

### SCM bağlantısı seçme {#selecting-connection}

1. **Envanter › Depo keşfi** sayfasını açın.
2. Birden fazla SCM bağlantısı varsa, **Bağlantı** açılır menüsünden hedef kaynağı seçin ve **Depoları göster** düğmesini seçin.
3. Panel, seçilen sağlayıcının API'sini sorgular:
    - GitLab: Token'ın görebildiği her projeyi listeler: hesabın üyelikleri artı instance'ın internal ve public projeleri. Listede olmayan bir proje yoluyla **Ara** ile bulunabilir.
    - GitHub: Hesap ya da kurulum depolarını (GitHub App veya kişisel erişim token'ı ile) sorgular.
    - Azure DevOps: Kuruluş genelindeki projeleri ve Git depolarını sorgular; tabloda **Proje** sütunu görünür.
    - Bitbucket: Cloud, bağlantının çalışma alanındaki depoları listeler; Data Center, token'ın görebildiklerini listeler. İkisinde de **Proje** sütunu görünür.
4. Depo tablosunu inceleyin. Her satır deponun görünürlüğünü ve geçerli durumunu gösterir:
    - Görünürlük: **Özel**, **Kurum içi** ya da **Herkese açık · burada issue açılmaz**. Azure DevOps projenin görünürlüğünü gösterir: **Özel proje** ya da **Herkese açık proje · burada issue açılmaz**. **Arşivlendi** de gösterilir. Herkese açık bir depo içe aktarılıp taranabilir, ancak içinde issue açılmaz.
    - Durum: **Yeni** (henüz içe aktarılmamış), **İçe aktarıldı** (bir projeyle eşleşmiş), `İçe aktarıldı, <sağlayıcı> üzerinde adı değişmiş (depo kimliğiyle eşlendi)` (depo kimliğiyle eşleşen ancak yolu değişmiş) ya da **İçe aktarıldı (URI'nin sunucusu farklı)**.

Depo kaynağı bağlı değilse sayfa, nasıl bağlanacağını anlatır.

### Ad önerilerini gözden geçirme {#reviewing-names}

1. İçe aktarmak istediğiniz depoları seçin (tek seferde en çok 100 depo seçilebilir). **Tümünü seç** listedeki tüm depoları seçer.
2. **Seçilen depoları gözden geçir** düğmesini seçin.
3. İnceleme ekranı, gelen CI tarama raporlarıyla uyumlu sağlayıcıya özgü varsayılan adlandırmaları gösterir:
    - GitLab: Ürün = proje ad alanı slug'ı, Proje = proje yolu slug'ı (63 karakterlik slug), Ortam = Development.
    - GitHub: Ürün = depo sahibi, Proje = owner-repo, Ortam = Development.
    - Azure DevOps: Ürün = Azure DevOps projesi, Proje = project-repository, Ortam = Development.
    - Bitbucket: Ürün = Bitbucket projesi, Proje = project-repository, Ortam = Development.
4. İçe aktarmadan önce inceleme kartındaki üretilen Ürün, Proje veya Ortam adlarını dilediğiniz gibi düzenleyebilirsiniz.

**Ortam** alanı, projenin zaten sahip olduğu ortamları önerir. **Yeni ürün adı** alanı yalnızca yeni bir Ürün için görünür. Hatalar ekranın üstünde listelenir ve her biri ilgili satırına bağlıdır. Herhangi bir satırı içe aktarmanın dışında bırakabilirsiniz.

### Depoları içe aktarma {#importing-repositories}

İnceleme sayfasının altındaki **N depoyu içe aktar** düğmesini seçin; N, sayfadaki depo sayısıdır. Panel; ilgili Ürünleri, projeleri ve ortamları oluşturur; her deponun kimliğini ve web adresini kaydeder.

## Eski proje eşlemeleri {#legacy-mappings}

**Proje eşlemeleri (eski)** sayfası (`/config`) `admin` ve `sec_admin` için açıktır ve eski GitLab monorepo yolu geçersiz kılmalarını gösterir. Artık kenar menüde yoktur; **Kullanıcı yönetimi** ve **Ayrıştırıcılar** sayfalarındaki yol göstergesinin Yapılandırma bağlantısından açılır.

- Projeye özgü issue tracker hedefi artık her projenin ayarlarında, **Proje ayarları** penceresinin **Issue tracker hedefi** bölümünde belirlenir.
- Mevcut eski eşlemeler, projeye özel bir bağlama yapılana kadar issue oluşturma işlemlerinde geçerli kalmaya devam eder.
- Eski eşlemeleri issue tracker bağlamalarına dönüştürmek için **Hepsini bağlamaya dönüştür** (ya da bir satırdaki **Bağlamaya dönüştür**) seçeneğini yalnız `admin` kullanabilir.

## Ayrıca bakın {#see-also}

- [Ürünler, projeler ve ortamlar](concepts.md)
- [Roller ve erişim yetkileri](../start/roles-and-access.md)
- [Entegrasyonlara genel bakış](../integrations/overview.md)
