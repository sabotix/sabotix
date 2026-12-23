---
title: Giriş ve ilk bakış
type: tutorial
audience: [everyone]
verified: 0.9.12
updated: 2026-11-21
endpoints: [auth.login, auth.start, auth.logout, dashboard.developer_home, dashboard.index]
settings: [DEFAULT_LOCALE, KEYCLOAK_IDP_HINT]
enabled_by:
---

# Giriş ve ilk bakış {#sign-in-and-first-look}

Panele nasıl giriş yapacağınızı, arayüzde nasıl gezineceğinizi ve ilk çalışma alanınızı nasıl kullanacağınızı öğrenin.

## Başlamadan önce {#before-you-start}

- Kurumunuz tarafından tanımlanmış bir hesaba ihtiyacınız vardır.
- Panel kurulumunuzun web adresine ihtiyacınız vardır.

## Adımlar {#steps}

1. Tarayıcınızda panel adresini açın. Giriş sayfası parola sormaz; Keycloak üzerinden kurum hesabınızla kimlik doğrulamak için **Devam et** düğmesini seçin. Kurulumunuzda bir kimlik sağlayıcı ipucu ayarlanmışsa (`KEYCLOAK_IDP_HINT`, varsayılanı boş), **Devam et** sizi doğrudan o sağlayıcıya yönlendirir. Bunun yerine doğrudan kimlik doğrulama servisinin sayfasını açmak için **Diğer giriş seçenekleri** düğmesini seçin. Hesabınız devre dışı bırakılmışsa sayfada bir bildirimle birlikte **Başka bir hesapla giriş yap** seçeneği görünür; kimlik doğrulama servisine ulaşılamıyorsa **Yeniden dene** düğmesini seçin.

    ![Devam et düğmesiyle giriş sayfası](../img/start/login.png#only-light)
    ![Devam et düğmesiyle giriş sayfası](../img/start/login-dark.png#only-dark)
2. Giriş yaptıktan sonra ilk açılan sayfanızı kontrol edin. Daha önce hiç dil seçmediyseniz ilk girişte **Dilinizi seçin** penceresi çıkar (daha sonra kenar menüsünün altındaki **Dil** menüsünden de değiştirebilirsiniz). Uygulama rolünüz `user` ise, atandığınız ürünleri, bulgu özetini ve çözüm metriklerini gösteren **Güvenliğim** sayfasına yönlendirilirsiniz. `admin`, `sec_admin`, `po` veya `manager` rolüne sahipseniz, kurum genelindeki projeleri ve risk seviyelerini özetleyen **Projeler** sayfasına yönlendirilirsiniz. Son ziyaretinizden bu yana yeni özellikler yayımlanmışsa sürüm özetlerini içeren bir **Yenilikler** penceresi açılır.
3. Üst çubuktaki kontrolleri inceleyin. Sayfa yolu geçerli sayfanızı gösterir. Projeleri, geliştiricileri ve bulguları bulmak için **Genel arama** kutusunu kullanın (veya Ctrl+K tuşlarına basın). Desteklenen bulgu ve triyaj görünümlerinde (**Bulgular**, **Triyaj kuyruğu**, **Kuyruğum** ve proje ayrıntı sayfası), bulguları keşif tarihine göre filtrelemek için ay seçiciyi kullanın veya **Tümü** seçeneğini belirleyin; diğer sayfalar bu filtreyi göstermez. Uyarıları, onayları ve taramaları görmek üzere çekmeceyi açmak için zil simgesiyle **Etkinlik merkezi** düğmesini seçin. Tema anahtarını kullanarak renk düzenini değiştirmek için **Koyu temaya geç** veya **Açık temaya geç** düğmesini seçin; tema tercihiniz tarayıcınızda yerel olarak saklanır.
4. Kenar menüsü bölümlerini inceleyin. **Çalışma** altında **Kuyruğum**, **Bulgular** öğelerine ve rolünüze özel **Güvenliğim**, **Haftalık özet**, **Triyaj kuyruğu** veya **İnceleme kuyruğu** görünümlerine ulaşın. **Envanter** altında **Ürünler**, **Projeler**, **Bileşenler** ve **Bağımlılık güncellemeleri** sayfalarını açın. **Taramalar** altında **Tarama geçmişi**, **Tarama başlat**, **Zamanlamalar**, **API entegrasyonu**, **İçe aktarma API'si** ve **CI entegrasyonu** sayfalarına erişin. **Operasyon** altında **CI yükleme sağlığı** sayfasını açın. **Analitik** altında **Güvenlik duruşu**, **Güvenlik akışı**, **Ekip sıralaması**, **Issue takibi**, **Tarama raporları** ve **Rapor zamanlamaları** sayfalarını, görebilen roller için ayrıca **Operasyon metrikleri** ve **Geliştirici profilleri** sayfalarını inceleyin. **Yönetişim** altında **Risk kabulleri**, **Yanlış pozitifler** ve **Güvenlik standartları** sayfalarını yönetin. Yöneticiler ve güvenlik yöneticileri ayrıca **Ayarlar**, **Entegrasyonlar** ve **Sistem yönetimi** bölümlerini (bir lisans kuruluyken ya da gerekliyken **Lisans** dahil) görür; müdür aynı üç bölümde açabildiği ayar sayfalarını, her biri **Salt okunur** rozetiyle görür. Kenar menüsünün alt kısmında, arayüz dilinizi değiştirmek veya sistem ayarını (`DEFAULT_LOCALE`) izlemek için **Varsayılan** seçeneğini kullanmak üzere **Dil** menüsünü açın, **Profil** sayfasına gidin, **Veri kaynakları** sayfasını açın, **Yenilikler** penceresini açın veya **Çıkış yap** düğmesini seçin.

    ![Kenar menüsü ve üst çubuk kontrolleri, adımların anlattığı sırayla numaralandırılmış](../img/start/shell-tour.png#only-light)
    ![Kenar menüsü ve üst çubuk kontrolleri, adımların anlattığı sırayla numaralandırılmış](../img/start/shell-tour-dark.png#only-dark)
5. Çıkış yapmak için kenar menüsünün altındaki **Çıkış yap** düğmesini seçin. Panel yerel oturumunuzu temizler ve kimlik doğrulama servisi oturumunu sonlandırarak sizi bir bildirimle giriş sayfasına geri döndürür.

## Sonuç {#what-you-have-now}

Panele giriş yaptınız, üst çubuk ve kenar menüsündeki arayüz kontrollerini incelediniz ve ilk çalışma alanınızı tanıdınız.

## Ayrıca bakın {#see-also}

- [Hoş geldiniz](../index.md)
