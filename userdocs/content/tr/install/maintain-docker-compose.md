---
title: Docker Compose kurulumunu işletmek
type: how-to
audience: [admin]
public: false
verified: 0.9.15
updated: 2026-12-23
endpoints: []
settings: []
enabled_by:
---

# Docker Compose kurulumunu işletmek {#run-and-maintain-the-docker-compose-installation}

Bir [Docker Compose kurulumunun](try-with-docker-compose.md) verilerini bulun, kurulumu durdurup başlatın, yükseltin, yedekleyin, geri yükleyin ve kaldırın. Her komutu `compose.yml` dosyasının bulunduğu dizinde çalıştırın.

## Veriler nerede {#data}

Docker verileri Compose projesine, yani `appsec-dashboard` projesine ait volume'larda tutar. `docker volume ls` bunları `appsec-dashboard_` öneğiyle listeler.

| Volume | Neyi tutar |
|---|---|
| `pgdata` | PostgreSQL'in verileri: panelin ve Keycloak'ın veritabanları. |
| `secrets` | `init`'in yazdığı, üretilmiş her parola ve anahtar. |
| `pg-init`, `keycloak-import` | `init`'in her açılışta uygulama imajından kopyaladığı dosyalar: veritabanı kurulum betiği ve Keycloak'ın realm dosyası. |

`pgdata` ve `secrets` birbirine aittir. Veritabanı parolaları ikisinde de vardır; bu yüzden `secrets` volume'u olmayan bir veritabanı ya da tersi başlamaz.

## Durdurmak ve başlatmak {#stop-start}

| Komut | Ne yapar |
|---|---|
| `docker compose stop` | Kapsayıcıları durdurur. Hiçbir şey silinmez. |
| `docker compose up -d --wait` | Onları yeniden başlatır ya da durmuş olanı başlatır. |
| `docker compose down` | Kapsayıcıları ve ağı siler. Volume'lar kalır; yani veriler ve parolalar kalır. |

Valkey oturumları yalnızca bellekte tuttuğu için, yeniden başladığında (`stop` ve `down` bunu yapar) herkes yeniden giriş yapar. Servislerin yeniden başlatma ilkesi `unless-stopped`'dır: siz durdurmadıysanız Docker'ın kendisi başladığında Docker onları yeniden başlatır.

## Yükseltmek {#upgrade}

1. Önce [yedek alın](#backup). Yeni sürüm açılırken veritabanını değiştirir; öncekine dönmenin yolu yedeğinizdir.
2. Yeni sürümün dosyalarını, [Dosyaları alın](try-with-docker-compose.md#get-the-files) bölümündeki gibi yeni bir dizine indirin ve `.env` dosyanızı oraya kopyalayın.
3. O `.env` dosyasında üç imaj satırındaki sürümü değiştirin. Eski satırlarla eski imajlar çalışmayı sürdürür.
4. Yeni dizinde `docker compose up -d --wait` komutunu çalıştırın. İmajları kendiniz derliyorsanız [İmajları kendiniz derlemek](try-with-docker-compose.md#build-from-source) bölümündeki komutu kullanın.

Veriler volume'larında kalır. Yeni bir Keycloak sürümü açılırken kendi veritabanını yükseltir.

26.8.2'den eski bir Keycloak çalıştırmış kurulum bir izin daha ister; `keycloak-upgrade` bunu kendisi ekler. Bunun için `temp-admin` olarak giriş yapar. O hesabı sildiyseniz ya da parolasını değiştirdiyseniz `docker compose logs keycloak-upgrade` çıktısını okuyun: elle yapılacak adımı yazdırır. O zamana kadar herkes giriş yapabilir, ama panel hesap açamaz ve grupları okuyamaz. Böyle bir kurulumun `keycloak-providers` volume'u artık kullanılmaz.

`web` açılırken eski ve yeni sürüm arasındaki her veritabanı değişikliğini uygular; bitirene kadar `/ready` 503 verir. Komut bir hatayla biterse ya da `web` sağlıklı olmazsa `docker compose logs web` çıktısını okuyun.

## Yedek almak {#backup}

Yedek iki dosyadır. İkisini de `compose.yml` dosyasının bulunduğu dizinden, kurulum çalışırken alın:

```
docker compose exec -T postgres pg_dumpall -U postgres | gzip > dashboard-backup.sql.gz
docker compose run --rm -T init export-secrets > dashboard-secrets.tar
chmod 600 dashboard-backup.sql.gz dashboard-secrets.tar
```

- `dashboard-backup.sql.gz`, panelin ve Keycloak'ın veritabanlarının veritabanı rolleriyle birlikte dökümüdür.
- `dashboard-secrets.tar`, üretilmiş parolaları ve anahtarları tutar.

**İki dosyayı da gizli değerler gibi saklayın.** Döküm, giriş istemcisinin sırrını ve eklediğiniz her bağlantının token'ını düz metin olarak, her hesabın parola özetini de tutar. Tar dosyası üretilmiş her parolayı tutar. İkisini de kurulumdan uzakta, yalnızca sizin okuyabileceğiniz bir yerde saklayın. Yedeği zamanlayan bir şey yoktur.

## Geri yüklemek {#restore}

Hiç başlatılmamış bir kuruluma geri yükleyin: başka bir makineye ya da bu makinede kurulumu `docker compose --profile "*" down -v` ile kaldırdıktan sonra. Yedeğin geldiği kurulumdaki `.env` dosyasının aynısını kullanın: döküm, o kurulumun adreslerini taşıyan Keycloak realm'ini içerir.

Sıra önemlidir. **Gizli değerler ilk açılıştan önce girer.** Kurulum bir kez başlarsa dökümün artık uyuşmadığı kendi parolalarını üretir: Keycloak `password authentication failed` hatasıyla sürekli yeniden başlar ve `up -d --wait` bir hatayla biter.

1. `dashboard-backup.sql.gz` ve `dashboard-secrets.tar` dosyalarını `compose.yml` dosyasının yanına koyun.
2. Eski kurulumun parolalarını yeni `secrets` volume'una koyun:

    ```
    docker compose run --rm -T init import-secrets < dashboard-secrets.tar
    ```

    Son satır `init: imported the raw secret values; start the installation as usual` olur. Kurulumun parolaları zaten varsa ya da tar dosyası `export-secrets` komutunun yazdığından başka dosyalar içeriyorsa, `init: refused:` ile başlayan tek bir satırla reddeder ve hiçbir şeyi değiştirmez.

3. Yalnızca PostgreSQL'i başlatın:

    ```
    docker compose up -d --wait postgres
    ```

4. PostgreSQL'in ilk açılışında oluşan boş veritabanlarını ve rolleri silin; böylece döküm kendilerini oluşturabilir:

    ```
    docker compose exec -T postgres psql -U postgres -c 'DROP DATABASE dashboard' -c 'DROP DATABASE keycloak' -c 'DROP ROLE dashboard' -c 'DROP ROLE keycloak'
    ```

5. Dökümü yükleyin:

    ```
    gunzip -c dashboard-backup.sql.gz | docker compose exec -T postgres psql -U postgres -d postgres -X -q > /dev/null
    ```

    `ERROR:  role "postgres" already exists` satırı beklenir: kurulumda bu rol zaten vardır. Başka her `ERROR` satırı geri yüklemenin çalışmadığını gösterir.

6. Her şeyi başlatın:

    ```
    docker compose up -d --wait
    ```

7. `http://localhost:8080` adresini açın ve eski kurulumun yönetici parolasıyla giriş yapın.

## Kurulumu kaldırmak {#remove}

```
docker compose --profile "*" down -v
```

Kapsayıcıları, ağı ve her volume'u siler: veriler ve parolalar gider. Docker imajları tutar; `docker image rm` birini siler.

## Ayrıca bakın {#see-also}

- [Paneli Docker Compose ile deneme](try-with-docker-compose.md)
- [Kubernetes'e kurulum](installation-guide.md)
- [Desteklenen sürümler](supported-versions.md)
