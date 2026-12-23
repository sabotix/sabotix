---
title: Desteklenen sürümler
type: reference
audience: [admin]
public: false
verified: 0.9.15
updated: 2026-12-23
endpoints: []
settings:
  - VALKEY_URL
  - CACHE_REDIS_URL
  - REDIS_URL
enabled_by:
---

# Desteklenen sürümler {#supported-versions}

Panelin hangi PostgreSQL, Keycloak ve diğer parça sürümleriyle test edildiği ve yükseltmenin nasıl işlediği.

## Panelin test edildiği sürümler {#tested-with}

| Parça | Sürüm | Notlar |
|---|---|---|
| PostgreSQL | 18 | Desteklenen tek veritabanı türü. Panel başka biriyle başlamayı reddeder. Testleri PostgreSQL 18 üzerinde koşar. Docker Compose kurulumu ve Helm chart'ları imaj özetiyle sabitlenmiş 18.7'yi çalıştırır. |
| Keycloak | 26.5.3, 26.5.7 ve 26.8.4 | Girişin denendiği sürümler. Docker Compose kurulumu ve Helm chart'ları, içinde giriş teması bulunan ürünün kendi imajıyla 26.8.4'ü çalıştırır; giriş, hesap açma ve grup okuma bu sürümle Compose'da, `linux/arm64` üzerinde denendi. Bir sürüm aralığı iddia edilmez. |
| Valkey ya da Redis | Valkey 7.2.14 ve 8.1.10, Redis 7.4.11 | İsteğe bağlı. Panel adresi sırayla `VALKEY_URL`, `CACHE_REDIS_URL`, `REDIS_URL` değişkenlerinden okur. İki işçinin gerçek bir sunucuda tek sayaç paylaştığı testler üçünde de geçer; Valkey 9 ve Redis 8 denenmedi. Docker Compose kurulumu ve Helm chart'ları imaj özetiyle sabitlenmiş Valkey 8.1.13'ü çalıştırır. |
| Docker ve Compose | Docker 29.1.3 ve Compose 2.40.3 | [Docker Compose kurulumunun](try-with-docker-compose.md) çalıştırıldığı sürümler: Ubuntu 24.04, x86_64 ve aarch64. Aralık iddia edilmez. macOS ve Windows'ta Docker Desktop denenmedi. |
| Kubernetes ve Helm | Kubernetes 1.30 ya da sonrası, Helm 3 | [Helm chart'larının](installation-guide.md) istedikleri. Uygulama imajı yerine bir vekil imajla k3s üzerinde kuruldular. NetworkPolicy altındaki tarama Job'ları v1.37.0 üzerinde denendi (tek düğümlü kind kümesi, Calico v3.33.0). |

Panel imajı ve tarama runner imajı `linux/amd64` ve `linux/arm64` için yayımlanır. Helm chart'ları `linux/arm64` üzerinde denenmedi.

## Hangi panel sürümleri düzeltme alır {#supported-releases}

Güvenlik düzeltmeleri son iki ara sürüme yapılır. Ara sürüm, `x.y.z` sürümündeki `x.y` kısmıdır. Bir güvenlik açığının nasıl bildirileceğini kaynaktaki `SECURITY.md` anlatır.

## Yükseltme {#upgrading}

Yeni imajı dağıtın. Panel veritabanı değişikliklerini kendisi, başlarken uygular ve işi bitirene kadar, en çok üç dakika, `/ready` 503 verir. Her değişiklik önceki sürümün çalışmasını korur; bu yüzden kademeli güncelleme eski ve yeni pod'ları yan yana çalıştırabilir.

Panel kurulu sürümle yeni sürüm arasındaki her değişikliği sırayla uygular; veritabanı açısından sürüm atlanabilir.

## Ayrıca bakın {#see-also}

- [Kubernetes'e kurulum](installation-guide.md)
- [Sürüm notları](../help/release-notes.md)
