---
title: Kurulum
type: concept
audience: [admin]
verified: 0.9.15
updated: 2026-12-23
endpoints: []
settings: []
enabled_by:
---

# Kurulum {#install}

Üç yol: paneli tek makinede deneyin, bir ekip için çalıştırın ya da tarama yapan bir makine ekleyin.

## Hangi yol {#which-way}

| İstediğiniz | Kullanın |
|---|---|
| Tek makinede denemek | [Docker Compose](try-with-docker-compose.md): tek komut, düz http, yalnız o makineden erişilir. |
| Bir ekip için çalıştırmak | [Helm chart'larıyla Kubernetes](installation-guide.md): https, gecelik veritabanı dökümü, her servisten tek sunucu. |
| Tarama yapan bir makine eklemek | [Tarama runner'ı](../administration/install-scan-runner.md). |

## Her birinin istedikleri {#requirements}

| Yol | Makine | Bellek ve disk | Ağ |
|---|---|---|---|
| Docker Compose | Docker ve Compose kurulu x86_64 ya da aarch64 | Boşta yaklaşık 2,3 GiB, tarama sırasında daha fazla. Yaklaşık 10 GB disk; zafiyet istihbaratı indirmeleriyle yaklaşık 1,4 GB daha. | İmajları ve tarayıcı verisini indirir. |
| Kubernetes | NetworkPolicy uygulayan bir ağ eklentisi olan Kubernetes 1.30 ya da sonrası ve Helm 3 | Varsayılan değerlerle: istenen 3,7 GiB bellek ve 1,6 CPU, 26 GiB volume. | TLS'li iki ana makine adı. |
| Tarama runner'ı | Docker kurulu x86_64 ya da aarch64, ya da bir küme | Tarama sırasında 4 GiB'a kadar bellek, imaj ve tarayıcı verisi için birkaç GiB. | Panele https; depolarınıza ve tarayıcıların veri kaynaklarına dışarı bağlantı. |

Docker Compose kurulumunun kendi tarama runner'ı vardır. Helm chart'ları runner kurmaz.

## Ayrıca bakın {#see-also}

- [Desteklenen sürümler](supported-versions.md)
- [İlk kurulum](../start/first-setup.md)
