---
title: Risk kabulü talep etmek
type: how-to
audience: [owner, developer]
verified: 0.8.7
updated: 2026-10-10
endpoints: [dashboard.all_findings, projects.finding_details]
settings: [MANUAL_SCAN_ENABLED, NO_SUCH_SETTING]
enabled_by: MANUAL_SCAN_ENABLED
---

# Risk kabulü talep etmek {#request-a-risk-acceptance}

**Bulgular**'ı açın ve **Risk kabulü talep et**'i seçin. Risk kabulü sonra **İki kişi kuralı**'nı bekler.
Bir yönetici `MANUAL_SCAN_ENABLED` anahtarını **Yönetim › Ayarlar › E-posta** sayfasında açar. CI'nız `CI_UPLOAD_URL` tanımlar.
Temizlemek için **3 bulguyu sil**, sonra **Değişiklikleri kaydet**. Emin değilseniz user@example.com adresine yazın.

[Import API](app:/help/api/v3) ve [bulgu sayfası](app:/finding/12) panelin sayfalarıdır.

![Filtreler](../img/guide/existing-shot.png#only-light)
![Filtreler](../img/guide/existing-shot-dark.png#only-dark)

## Adımlar {#steps}

1. **Bulgular**'ı seçin.

## Ayrıca bakın {#see-also}

- [Hoş geldiniz](../index.md)
