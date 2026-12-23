---
title: Triyaj kuyruğu ve Kuyruğum
type: how-to
audience: [developer, maintainer, owner, sec_admin]
verified: 0.9.13
updated: 2026-12-22
endpoints: [dashboard.triage_queue, dashboard.my_queue]
settings: []
enabled_by:
---

# Triyaj kuyruğu ve Kuyruğum {#triage-queue-and-my-queue}

Zafiyet yönetimi iş akışlarınızı, bakımını üstlendiğiniz projelerde ya da size atanan portföyde değerlendirme bekleyen bulgulara odaklayın.

## Başlamadan önce {#before-you-start}

- Projelere ya da atanmış portföylere erişimi olan oturum açmış bir kullanıcı hesabı gerekir.
- Triyaj kuyruğu **Bakımcı** ya da **Sahip** olduğunuz projeleri listeler; yöneticiler ve güvenlik yöneticileri tüm projeleri görür. Bir bulgunun durumunu değiştirmek için projede **Geliştirici** erişimi gerekir.
- Salt okunur `manager` rolünün kuyruğu yoktur.

## Kuyruk kapsamları ve sekmeler {#queue-scopes-and-tabs}

Çalışma alanı başlığı, ortak filtre çubuğunu, KPI özet şeridini ve tablo yapısını paylaşan üç bölümlü görünüm sunar:

- **Tüm bulgular**: Görüntüleme yetkiniz olan tüm projelerdeki bulguları listeler.
- **Triyaj kuyruğu**: Bulguları hesabınızın **Bakımcı** ya da **Sahip** erişim seviyesine sahip olduğu projelerle sınırlar.
- **Kuyruğum**: Bulguları doğrudan proje üyeliği, ekip atamaları ya da üst ürün portföy erişimiyle hesabınıza atanmış projelerle sınırlar.

## Triyaj kuyruğu {#triage-queue}

Bakımını üstlendiğiniz projelerdeki yeni ve yüksek öncelikli zafiyetleri inceleyin:

![İlk bakış bekleyen bulguları içeren Triyaj kuyruğu](../img/findings/triage.png#only-light)
![İlk bakış bekleyen bulguları içeren Triyaj kuyruğu](../img/findings/triage-dark.png#only-dark)

1. Bulgu çalışma alanında **Triyaj kuyruğu** sekmesini açın (yöneticiler, güvenlik yöneticileri ve ürün sahipleri kenar çubuğunda **Çalışma › Triyaj kuyruğu** bağlantısını da görür).
2. Proje kapsamınızı kontrol edin. Kuyruk, sorgusunu otomatik olarak bakımcı veya sahip yetkisine sahip olduğunuz projelerle sınırlar. Yöneticiler ve güvenlik yöneticileri tüm projelerdeki bulguları görür. Hiçbir projede triyaj yetkiniz yoksa boş kuyruk bildirimi görüntülenir.
3. Bulgu öncelik sırasını inceleyin. Kuyruk çalışma alanının varsayılan sırasını kullanır, en yüksek öncelik önce; yalnızca doğrulanmamış, incelemedeki ve acil bulguları görmek için **Triyaj bekliyor** seçeneğini seçin.
4. Tablo üzerindeki hazır filtrelerle önceliklendirin. Önce süresi geçen bulguları ele almak için **SLA ihlali** seçeneğini, ardından CISA KEV listesindeki ya da yüksek istismar olasılığı puanı taşıyan zafiyetlere odaklanmak için **KEV / yüksek EPSS** seçeneğini belirleyin. Çubukta ayrıca **Açık olanlar**, **Bana atananlar** ve **Güvenlik duyurusu uyuşmazlığı** seçenekleri bulunur.
5. Bulgular üzerinde işlem yapın. Zafiyet ayrıntılarını görmek için **Ayrıntılar** bağlantısını açın ya da dar ekranlarda her kartın **FP** ve **RA** düğmeleriyle yanlış pozitif bildirin veya risk kabulü talep edin. Toplu durum değişiklikleri uygulamak için satır onay kutularını işaretleyin.
6. Bakımını üstlendiğiniz projelerdeki tüm etkin bulgular triyaj edildiğinde, **Triyaj kuyruğu boş** iletisi başka bir acil inceleme gerekmediğini gösterir.

## Kuyruğum {#my-queue}

Size ya da ekiplerinize atanmış projelerdeki zafiyetleri takip edin:

1. Gezinme kenar çubuğundan **Çalışma › Kuyruğum** bağlantısını açın ya da bulgu çalışma alanında **Kuyruğum** sekmesini seçin.
2. Atanmış proje sınırlarını doğrulayın. Kuyruk; doğrudan üyelikler, operasyonel ekip üyelikleri ve üst ürün portföy yetkileri dahil rol tabanlı erişim denetimi atamalarınızın bulunduğu projelerdeki bulguları listeler.
3. Proje atamasını filtrelerle birleştirin. **Kuyruğum**, el ile proje seçimi yapmaya gerek kalmadan kişisel proje kapsamınızı korur ve tarayıcı aracı, önem derecesi, süre veya bağlı issue durumu gibi filtreleri uygulamanıza olanak tanır (süre ve issue **Daha fazla filtre** altındadır).
4. Boş kuyruk durumlarını değerlendirin. Etkin filtrelerinizle eşleşen bulgu bulunmadığında ya da atandığınız projelerdeki tüm zafiyetler çözüldüğünde **Kuyruğunuz boş** uyarısı görünür. Üzerinde çalıştığınız bir proje listede yer almıyorsa, proje sahibinden size doğrudan yetki vermesini ya da ekibinizi projeye atamasını isteyin.

## Sonraki adımlar {#what-happens-next}

- Kuyruklarda triyaj edilen ya da güncellenen bulgular metriklere ve sıralamalara bir sonraki yenilemede yansır (kenar çubuğu sayısı bir dakika içinde).
- Etkin filtre seçimlerinizi kaybetmeden **Triyaj kuyruğu**, **Kuyruğum** ve **Tüm bulgular** sekmeleri arasında geçiş yapabilirsiniz.

## Ayrıca bakın {#see-also}

- [Bulgu çalışma alanı](workbench.md)
- [Giriş ve ilk bakış](../start/sign-in-and-first-look.md)
- [Risk kabulü](../governance/risk-acceptance.md)
