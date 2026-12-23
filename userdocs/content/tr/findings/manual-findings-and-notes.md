---
title: Manuel bulgular ve notlar
type: how-to
audience: [developer, maintainer, owner, admin, sec_admin]
verified: 0.9.13
updated: 2026-12-22
endpoints:
  - projects.new_finding
  - projects.edit_finding
  - notes.add_finding_note_route
  - notes.edit_finding_note_route
  - notes.delete_finding_note_route
  - config.config_findings
  - projects.delete_manual_finding
settings: []
enabled_by:
---

# Manuel bulgular ve notlar {#manual-findings-and-notes}

Sızma testi ve kod incelemesi bulgularını elle kaydedin, bir bulgunun ayrıntılarını düzeltin, bulgulara not yazın ve bir Ortamın manuel değerlendirmelerini tutun.

## Başlamadan önce {#before-you-start}

- Bir bulgu oluşturmak ya da düzenlemek için Projede en az geliştirici erişimine ya da `admin` veya `sec_admin` rolüne sahip olmanız gerekir.
- Bir bulguyu silmek için Projede en az bakımcı erişimine ya da `admin` veya `sec_admin` rolüne sahip olmanız gerekir. Yalnız elle oluşturulan bulgular silinebilir.
- Bir bulgunun notlarını görmek ve not eklemek için Projede en az görüntüleyici erişimi gerekir. `admin` ve `sec_admin` her zaman not ekleyebilir.
- Bir notu düzenlemek ya da silmek için notun yazarı olmanız veya `admin` rolüne sahip olmanız gerekir.
- Bir Ortamın manuel değerlendirme bulgularını yönetmek için Projede bakımcı ya da sahip erişimine ya da `admin` veya `sec_admin` rolüne sahip olmanız gerekir.

## Manuel bulgu oluşturma {#creating-a-manual-finding}

Sızma testinde, tehdit modellemesinde ya da elle yapılan kod incelemesinde bulunan bir sorun için manuel bulgu kullanın.

![Yeni manuel bulgu formu](../img/findings/new-finding-form.png#only-light)
![Yeni manuel bulgu formu](../img/findings/new-finding-form-dark.png#only-dark)

1. Proje sayfasını açıp **Yeni bulgu**'yu seçin. Politika gereği dışlanmış bir Proje bulgu kabul etmez ve sayfa bunu söyler.
2. **Temel bilgiler** altında zorunlu alanları doldurun:
   - **Bulgu başlığı**.
   - **Önem derecesi**: **Kritik**, **Yüksek**, **Orta**, **Düşük** veya **Bilgi**.
   - **Ortam**: Projenin Ortamlarından biri.
   - **Açıklama** (Markdown desteklenir).
   - İsteğe bağlı olarak **Önlem** ve **Yeniden üretme adımları** (Markdown desteklenir).
3. **Teknik bağlam** altında isteğe bağlı olarak **Bileşen adı**, **Bileşen sürümü**, **Dosya yolu** ve **Satır numarası** girin.
4. **Zafiyet metrikleri** altında isteğe bağlı olarak **CVE**, **CWE (yalnız numara)**, **CVSSv3 puanı** (0 ile 10 arası) ve **Referanslar** girin. Bulguyu doğruladıysanız **Doğrulandı olarak işaretle**'yi açın.
5. **Bulgu oluştur**'u seçin.

Panel, bir SLA politikası geçerliyse SLA son tarihini önem derecesinden belirler, önceliği hesaplar, denetim kaydına bir satır yazar ve sizi Proje sayfasına döndürür.

## Bulgu düzenleme {#editing-a-finding}

Manuel bulguları ve tarayıcıdan içe aktarılan bulguları düzenleyebilirsiniz.

1. Bulguyu açıp **Düzenle**'yi seçin.
2. Alanları değiştirin. **Bulgu başlığı**, **Önem derecesi** ve **Açıklama** zorunludur. Tarayıcı yanlış tahmin ettiyse **Kaynak sınıflandırması**nı da değiştirebilirsiniz (**OS**, **Paket**, **Kod**, DAST, **Gizli bilgi** veya **Lisans**).
3. **Değişiklikleri kaydet**'i seçin ya da kaydetmeden çıkmak için **İptal**'i seçin.

İçe aktarılmış bir bulguda sayfa, taramanın yeniden içe aktarılmasının değişikliklerinizin üzerine yazabileceği ya da bulguyu çözebileceği uyarısını verir.

Kayıt, denetim kaydına bir satır yazar ve bulguya değiştirdiğiniz alanları listeleyen bir not ekler. Yeni bir önem derecesi SLA son tarihini yeniden hesaplar. Doğrulanmış bir bulgunun dosya yolunu, satırını, bileşenini, CVE'sini ya da CWE'sini değiştirirseniz doğrulama silinir ve [İnceleme kuyruğu](review-queue.md)nda bir vaka açılır.

## Manuel bulguyu silme {#deleting-a-manual-finding}

1. Manuel bulguyu açıp **Düzenle**'yi seçin.
2. **Sil**'i seçip onaylayın.

Yalnız elle oluşturulan bir bulgu silinebilir. Silme denetim kaydına yazılır.

## Bulgulardaki notlar {#managing-finding-notes}

Notlar, bulgu sayfasındaki **Notlar ve etkinlik** bölümündedir. Aynı liste, panelin kendi yazdığı notları da içerir; örneğin elle yapılan bir düzenlemeyi kaydeden not ve AI Review Bot'un notları.

![Not alanının bulunduğu, bir bulgunun Notlar ve etkinlik kartı](../img/findings/timeline.png#only-light)
![Not alanının bulunduğu, bir bulgunun Notlar ve etkinlik kartı](../img/findings/timeline-dark.png#only-dark)

- Not eklemek için notu alana yazıp **Not ekle**'yi seçin. Boş not yok sayılır. Notlar Markdown olarak gösterilir.
- Notu düzenlemek için menüsünü açın, **Düzenle**'yi seçin, **Notu düzenle** penceresinde metni değiştirip **Değişiklikleri kaydet**'i seçin.
- Notu silmek için menüsünü açın, **Sil**'i seçip onaylayın.

Menü yalnız değiştirmenize izin verilen notlarda görünür. AI Review Bot'un notlarında menü yoktur.

## Bir Ortamın manuel bulguları {#managing-environment-manual-findings}

Bir Ortamın, panelin listeyi ilk açtığınızda oluşturduğu Manual Assessment adlı bir testte tutulan kendi manuel bulgu listesi vardır.

1. **Envanter › Proje yönetimi**'ni seçin ve Projenin Ortamlarını açın.
2. Ortamın satırında **Bulgular** başlıklı düğmeyi seçin.
3. **Bulgu ekle**'yi seçin. **Manuel bulgu ekle** penceresinde **Başlık** (zorunlu), **Önem derecesi** (varsayılan **Orta**) ve **Durum** (**Etkin** ya da **Etkin değil**) girin; isteğe bağlı olarak **Bileşen adı**, **Bileşen sürümü**, **Açıklama** ve **Önlem** girin. **Bulgu ekle**'yi seçin.
4. Bir kaydı değiştirmek için satırındaki düzenleme düğmesini kullanın, **Manuel bulguyu düzenle** penceresinde alanları değiştirin ve **Değişiklikleri kaydet**'i seçin.
5. Bir kaydı kaldırmak için satırındaki silme düğmesini kullanın ve onaylayın.

## Ayrıca bakın {#see-also}

- [Bulgu sayfası](finding-page.md)
- [Durum değiştirme ve toplu işlemler](changing-a-status.md)
- [Bulgu çalışma alanı](workbench.md)
- [Proje yönetimi](../projects/project-management.md)
