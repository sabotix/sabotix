---
title: Yanlış pozitifler
type: how-to
audience: [everyone]
verified: 0.9.13
updated: 2026-12-22
endpoints: [projects.false_positives_list, projects.delete_false_positive, projects.remove_finding_from_fp, projects.mark_finding_false_positive]
settings: [ADV_CONTENT_CHECK_ENABLED, ADV_CONTENT_AUTO_DISMISS_ENABLED, OS_KERNEL_HEADER_AUTO_FP_ENABLED, ADV_CROSS_ECOSYSTEM_AUTO_FP_ENABLED, CPE_EXTRAS_AUTO_FP_ENABLED, AI_FP_AUTO_APPLY_ENABLED]
enabled_by:
---

# Yanlış pozitifler {#false-positives}

Yanlış pozitif kararı bir grup olarak saklanır: bir ya da daha fazla bulgu için tek bir gerekçe ve isteğe bağlı bir inceleme tarihi. Bu sayfa grupları listeler, içlerinde ne olduğunu gösterir ve geri çekmenizi sağlar. Ayrıca bir bulgunun kişi olmadan yanlış pozitif olabileceği yolları sıralar.

## Başlamadan önce {#before-you-start}

- Oturum açan herkes listeyi açabilir. `admin`, `sec_admin` ve `manager` her grubu görür. Diğerleri, erişim verildikleri bir Projede bulgusu olan grupları ve yalnız o bulguları görür.
- Bir bulguyu yanlış pozitif işaretlemek için Projesinde en az geliştirici erişimine ya da `admin` veya `sec_admin` rolüne sahip olmanız gerekir.
- Bir grubu geri çekmek ya da gruptan bulgu kaldırmak için grubun kapsadığı her Projede en az bakımcı erişimine ya da `admin` veya `sec_admin` rolüne sahip olmanız gerekir.

## Bir grup nasıl oluşur {#how-a-bundle-is-made}

Bulgu sayfasında **Yanlış pozitif olarak işaretle**'yi seçin. Pencerede **Gerekçe** (zorunlu) ve isteğe bağlı olarak **Grup adı (isteğe bağlı)** ile **İnceleme tarihi (isteğe bağlı)** girin. İnceleme tarihi ayrıca [İnceleme kuyruğu](../findings/review-queue.md)nda o tarihe kadar son tarihli bir **Yanlış pozitif yeniden incelemesinin zamanı geldi** vakası açar. Seçili birkaç bulguda **FP İşaretle**, her bulgu için ayrı bir grup oluşturur.

## Grupları görüntüleme {#view-bundles}

1. Kenar çubuğunda **Yönetişim** altındaki **Yanlış pozitifler**'i seçin.

    ![Paketleriyle yanlış pozitifler listesi](../img/governance/fp-list.png#only-light)
    ![Paketleriyle yanlış pozitifler listesi](../img/governance/fp-list-dark.png#only-dark)
2. Listeyi daraltmak için bir Ürün ya da Proje seçip **Uygula**'yı seçin.
3. Tabloda her grup için bir satır vardır, en yenisi üstte:
    - **Grup adı**.
    - **İnceleme tarihi** ya da **İnceleme tarihi yok**.
    - **Bağlı bulgular**: bulgu sayısı ya da bunların kaçını görebildiğiniz. Ayrıntıları açmak için seçin.
    - **Gerekçe**: grup oluşturulurken verilen neden.
    - **Durum**: **Etkin** ya da **Geri çekildi**. Tarihi ve gerekçeyi görmek için **Geri çekildi** üzerine gelin.
    - **Aksiyonlar**: **Ayrıntılar** ve grup etkinken ve bütün bulgularını görebiliyorsanız **Geri çek**.

## Bir grubu inceleme {#bundle-details}

1. Bir satırda **Ayrıntılar**'ı ya da bağlı bulgu sayısını seçin.
2. Pencere **Sahip**, **Oluşturan**, **İnceleme tarihi** ve **Durum** bilgisini, tam **Gerekçe**'yi ve geri çekilmiş bir grup için kimin, ne zaman ve neden geri çektiğini gösterir. **Bağlı bulgular** her bulguyu önem derecesiyle listeler.
3. İşiniz bitince **Kapat**'ı seçin.

## Gruptan bulgu kaldırma {#remove-finding}

Bir bulgu artık yanlış pozitif olmayacak, ötekiler kalacaksa:

1. **Ayrıntılar** ile grubu açın.
2. **Bağlı bulgular** içinde bulgunun yanındaki **Kaldır**'ı seçip onaylayın.

Başka bir karar hâlâ kapsamıyorsa bulgu yeniden açılır.

## Bir grubu geri çekme {#withdraw-bundle}

Kararın tamamı artık geçerli değilse:

1. Grubun satırında **Geri çek**'i seçin.
2. **Geri çekme gerekçesi**ni girin. Zorunludur.
3. **Grubu geri çek**'i seçin.

Bağlı her bulgu tek tek yeniden değerlendirilir ve bir risk kabulü ya da ikinci bir grup gibi başka bir karar hâlâ kapsamıyorsa yeniden açılır. Grup, gerekçesi ve sizin yazdığınız neden ile listede **Geri çekildi** olarak kalır.

## Kişi gerektirmeyen yanlış pozitifler {#automated-sources}

Altı kaynak, bir bulguyu kişi olmadan yanlış pozitif yapabilir:

- Tarayıcı baskılamaları: tarayıcının kendisinin baskılanmış diye işaretlediği bir sonuç (SARIF baskılamaları, Gosec, Semgrep JSON ve Checkov) yanlış pozitif olarak içe aktarılır. Sonraki bir içe aktarma onu baskılamasız bildirirse yeniden açılır. Bir kişinin kararına dokunulmaz.
- Paket içerik kontrolü: `ADV_CONTENT_CHECK_ENABLED` ve `ADV_CONTENT_AUTO_DISMISS_ENABLED` birlikte açıkken, yapıtı güvenlik duyurusundaki paketin kodunu hiç taşımayan bulgu yanlış pozitif işaretlenir. KEV listesindeki ya da acil bir bulgu hiç işaretlenmez. İçerik sonucu sonradan değişirse bulgu yeniden açılır. İki ayar da varsayılan olarak kapalıdır ve ayarların Güvenlik duyurusu sekmesindedir.
- Çekirdeğin başlık dosyaları: `OS_KERNEL_HEADER_AUTO_FP_ENABLED` açıkken (varsayılan kapalı), Trivy'nin bir kapsayıcı imajında `linux-libc-dev` için bildirdiği çekirdek CVE'leri, aynı taramada çekirdek paketi yoksa yanlış pozitif işaretlenir. KEV listesindeki ya da acil bir bulguya ve bir kişinin kararına karşı hiç uygulanmaz.
- Başka ekosistemlerin güvenlik duyuruları: `ADV_CROSS_ECOSYSTEM_AUTO_FP_ENABLED` açıkken (varsayılan kapalı), CVE'sinin güvenlik duyuruları yalnız başka ekosistemlerin paketlerini adlandıran bir Dependency-Check bulgusu yanlış pozitif işaretlenir. KEV listesindeki, acil ya da Kritik bir bulguya ve bir kişinin kararına karşı hiç uygulanmaz. Bkz. [Uyuşmazlık adayları](../threat-intel/advisory-and-cpe-checks.md#cross-ecosystem-candidates).
- pip extras adları: `CPE_EXTRAS_AUTO_FP_ENABLED` açıkken (varsayılan kapalı), yalnız bir pip extras adından üretilmiş CPE'ye dayanan bir Dependency-Check bulgusu yanlış pozitif işaretlenir. Yalnız CPE denetimi açıkken çalışır; KEV listesindeki, acil, puanlanmamış ya da Kritik bir bulguya ve bir kişinin kararına karşı hiç uygulanmaz.
- AI incelemesi: yalnız `AI_FP_AUTO_APPLY_ENABLED` açıkken (varsayılan kapalı) ve [AI incelemesi](../findings/ai-review.md) sayfasındaki kontroller geçilirse. Aksi halde AI yalnız yanlış pozitif önerir ve onu bir kişi uygular.

## Bir bulgu ne zaman geri döner {#reopening}

Yanlış pozitif bir bulgu şu durumlarda yeniden etkin olur:

- bir grup geri çekilirse ya da bulgu yukarıda anlatıldığı gibi gruptan kaldırılırsa;
- biri bulgu sayfasında **Yanlış pozitifi geri al**'ı seçerse;
- yukarıdaki otomatik kaynaklardan biri onu yeniden açarsa;
- bir kişinin yanlış pozitif kararına yapılan AI incelemesi kararı işaretleyip geri alırsa. Bu, `admin` ya da `sec_admin` rolündeki bir kişinin kararında olmaz. Bkz. [AI incelemesi](../findings/ai-review.md).

## Ayrıca bakın {#see-also}

- [Bulgu çalışma alanı](../findings/workbench.md)
- [Durum değiştirme ve toplu işlemler](../findings/changing-a-status.md)
- [Risk kabulü](risk-acceptance.md)
- [AI incelemesi](../findings/ai-review.md)
