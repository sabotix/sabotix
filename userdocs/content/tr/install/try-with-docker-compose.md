---
title: Paneli Docker Compose ile deneme
type: how-to
audience: [admin]
verified: 0.9.15
updated: 2026-12-23
endpoints: []
settings:
  - APP_MODE
enabled_by:
---

# Paneli Docker Compose ile deneme {#try-the-dashboard-with-docker-compose}

Yalnızca Docker'ı olan bir makinede ürünün tamamını başlatın, giriş yapın ve ilk raporu yükleyin.

## Önce bunu okuyun {#read-this-first}

!!! warning "Bu bir deneme kurulumudur, üretim kurulumu değildir"
    Tek makinede çalışır, ona yalnızca o makineden erişirsiniz ve adresler düz http'dir. Ürünü kendi raporunuzla incelemek için kullanın. İçine kaybetmeyi göze alamayacağınız veri koymayın ve başka makinelere açmayın.

Neleri var, neleri yok:

- **Tek makine, http, TLS yok.** Panel ve giriş servisi Keycloak yalnızca `127.0.0.1` üzerinde (8080 ve 8081 portları) dinler.
- **Development kipi.** Kurulum `APP_MODE` değeri `development` olarak çalışır; girişin http üzerinden çalışmasını bu kip sağlar. Bu kipte e-postalar ile Slack ve Teams mesajları bastırılır ([E-posta sunucusu, SIEM iletimi ve uygulama modu](../administration/mail-siem-and-mode.md)).
- **Yedek yok, ikinci makine yok.** Sizin yerinize yedek alan bir şey yoktur; makine bozulursa devralan da yoktur. [Yedek almak](maintain-docker-compose.md#backup) bölümü yedeği elle nasıl alacağınızı gösterir.
- **Bir tarama runner'ı var ve Tarama başlat açık.** Kurulum bir tarama runner'ı başlatır ve Tarama başlat'ı Trivy, Semgrep ve Gitleaks ile açar. github.com ya da gitlab.com üzerindeki herkese açık bir depo token istemez; başka her depo, kendi token'ınızla bir bağlantı ister ([Tarama yapmak](#run-scan)).
- **Runner'ın tarayıcı verisi dışında varsayılan olarak hiçbir dış bağlantı yok.** Zafiyet istihbaratı indirmeleri, bir yönetici girişten sonra [bunlarla ilgili soruyu](../threat-intel/sources-and-feed.md#first-run-question) cevaplayana kadar kapalıdır; AI incelemesi, kaynak kod ve Jira bağlantıları bir yönetici kurana kadar kapalıdır. Tarama runner'ı ilk açılışında tarayıcı veritabanlarını internetten indirir ([Makineden neler çıkar](#outbound)).

Bir ekip için ya da kaybetmeyi göze alamayacağınız veri için [Kubernetes'e kurun](installation-guide.md).

## Neler gerekir {#requirements}

- **x86_64 ya da aarch64 bir makinede Compose'lu Docker.** `docker compose version` bir sürüm yazdırmalı. Kaynaktan derlenen imajlarla, Ubuntu 24.04 üzerinde Docker 29.1.3 ve Compose 2.40.3 ile, x86_64 ve aarch64 üzerinde çalıştırıldı. Başka sürümler, Docker Desktop ve eski `docker-compose` komutu denenmedi ([Desteklenen sürümler](supported-versions.md)).
- **Yaklaşık 2,3 GiB bellek.** Kurulum boştayken bu kadar, bir tarama çalışırken daha fazla. Keycloak ve panel yaklaşık 0,8 GiB'ı, tarama runner'ı henüz tarayıcı verisini indirirken 0,3 GiB'ı aldı; kalanını zamanlayıcı, PostgreSQL ve Valkey kullandı. Tarama runner'ı sınırı olan 4 GiB'a kadar kullanabilir; bizim çalıştırmamızda, küçük bir depoyla, en yüksek ölçümü 0,7 GiB oldu. Zafiyet istihbaratı indirmelerini açarsanız panel, birkaç dakika süren ilk indirme sırasında yaklaşık 1,2 GiB'a kadar, sonrasında yaklaşık 0,9 GiB bellek kullanır. Yuvarlaktır.
- **Yaklaşık 10 GB disk.** Verileriniz için gereken yerin üstüne: imajlar için yaklaşık 4,8 GB (panel yaklaşık 0,8 GB, tarama runner'ı yaklaşık 2,4 GB, PostgreSQL, Valkey ve Keycloak birlikte yaklaşık 1,6 GB) ve runner'ın indirdiği tarayıcı verisi için yaklaşık 3,4 GiB ([Tarama yapmak](#run-scan)). Zafiyet istihbaratı indirmelerini açarsanız PostgreSQL volume'ünde yaklaşık 1,4 GB daha gerekir: yaklaşık 0,5 GB veri, kalanı yazma öncesi günlüğü (WAL). Panel ve tarama runner'ı 2026-12-22'de, zafiyet istihbaratı indirmeleri 2026-12-23'te linux/amd64 üzerinde ölçüldü.
- `curl`, `tar` ve `gzip` bulunan **bir Linux ya da macOS kabuğu.** Windows kabuğu denenmedi.
- **Boş 8080 ve 8081 portları.** Başka portları ilk açılıştan önce de ayarlayabilirsiniz ([Bir ayarı değiştirmek](#settings)).
- İndirme için **internet erişimi.** Ne Git ne de derleme gerekir.

## Dosyaları alın {#get-the-files}

Bu komutlar @APP_VERSION@ sürümünü indirir ve `deploy/compose` dizinini açar:

```
mkdir dashboard-@APP_VERSION@
curl -fsSL https://github.com/sabotix/sabotix/archive/refs/tags/v@APP_VERSION@.tar.gz | tar -xz -C dashboard-@APP_VERSION@ --strip-components=1
cd dashboard-@APP_VERSION@/deploy/compose
```

Bu sayfadaki sonraki her komutu bu dizinde çalıştırın.

## Kurulumu başlatmak {#start}

1. Başka portlar ya da başka bir e-posta adresi istiyorsanız şimdi ayarlayın ([Bir ayarı değiştirmek](#settings)).
2. Bu sürümün yayımlanmış imajlarını `.env` dosyasına yazın:

    ```
    cat >> .env <<'EOF'
    INSTALL_DASHBOARD_IMAGE=ghcr.io/sabotix/dashboard:@APP_VERSION@
    INSTALL_KEYCLOAK_IMAGE=ghcr.io/sabotix/keycloak:@APP_VERSION@
    INSTALL_RUNNER_IMAGE=ghcr.io/sabotix/scan-runner:@APP_VERSION@
    EOF
    ```

3. Her şeyi başlatın:

    ```
    docker compose up -d --wait
    ```

4. Komut dönene kadar bekleyin. Çalışmayı sürdüren her servis sağlıklı bildirince döner ve çıkış kodu 0'dır. Docker imajları indirdiği için ilk açılış sonrakilerden uzun sürer.
5. Servisleri denetleyin:

    ```
    docker compose ps
    ```

    `postgres`, `valkey`, `keycloak`, `web` ve `scheduler` sağlıklı, tarama runner'ı `runner` çalışıyor görünür (onun sağlık denetimi yoktur). `init`, `keycloak-upgrade` ve `runner-init` listede yoktur: her açılışta bir kez çalışır ve çıkarlar. `init` gizli değerleri ve diğer servislerin okuduğu dosyaları yazar; `keycloak-upgrade` eski bir kuruluma yeni Keycloak sürümlerinin istediği erişimi verir; `runner-init` tarama runner'ını kaydeder.

Komut bir hatayla biterse ya da bir servis sağlıklı olmazsa günlüğüne bakın: `docker compose logs web` (ya da `keycloak`, `postgres`, `scheduler`).

Parola yazmazsınız: `init` parolaları ve anahtarları ilk açılışta üretir ve korur.

## İmajları kendiniz derlemek {#build-from-source}

Yayımlanmış imajlar yerine üçünü de indirdiğiniz kaynaktan derleyebilirsiniz. Üç imaj satırını `.env` dosyasına yazmayın ve şununla başlatın:

```
docker compose -f compose.yml -f build.compose.yml up -d --wait --build
```

Derleme herkese açık temel imajları ve tarayıcıları indirir.

## İlk yönetici olarak giriş yapmak {#first-sign-in}

1. İlk yöneticinin geçici parolasını yazdırın:

    ```
    docker compose run --rm init show
    ```

    İki satır yazdırır:

    ```
    First administrator (user name: admin), temporary password: <64 characters>
    Keycloak administrator (user name: temp-admin, realm master), temporary password: <64 characters>
    ```

    İkinci satır Keycloak'ın kendi yönetimi içindir. Paneli kullanmak için gerekmez.

2. Bir tarayıcıda `http://localhost:8080` adresini açın. Adresi aynen yazın: `http://127.0.0.1:8080` Keycloak'ta hataya gider, çünkü bu kurulumun giriş istemcisi yalnızca `localhost` adresini tanır.
3. **Devam et**'i seçin. Tarayıcı, Keycloak'ın `keycloak.localhost:8081` adresindeki giriş sayfasına gider.
4. Kullanıcı adı olarak `admin` ve geçici parolayı yazın.
5. Keycloak yeni bir parola ister. Bir parola belirleyin.
6. Panel açılır. Hesabınızın rolü `admin`'dir; panel bunu ilk girişte Keycloak'taki `admin` grubundan alır.

İlk sayfa ayrıca **Zafiyet istihbaratı indirmeleri** sorusunu sorar. **Aç ve şimdi indir** herkese açık EPSS, KEV ve güvenlik duyurusu dosyalarını hemen indirir; **Kapalı kalsın** hiçbir şey indirmez ([Makineden neler çıkar](#outbound)).

Tarayıcınız `keycloak.localhost` adresini açamıyorsa, `.localhost` ile biten adı çoğu sistem makinenin kendisine çözer, sizinki çözmüyor demektir. Makinenin hosts dosyasına şu satırı ekleyin (Linux ve macOS'ta `/etc/hosts`, Windows'ta `C:\Windows\System32\drivers\etc\hosts`), sonra sayfayı yeniden yükleyin:

```
127.0.0.1 keycloak.localhost
```

## Sırada ne ayarlanır {#set-up-next}

[İlk kurulum](../start/first-setup.md) sayfası, ilk girişten sonra neyin ayarlanacağını sırasıyla listeler.

## İlk raporu yüklemek {#first-report}

Kurulum boş başlar. Bir Product ve bir Project oluşturun (**Envanter › Proje yönetimi**), bir API token'ı üretin ve aynı makineden İçe aktarma API'si v3 ile `http://localhost:8080` adresine bir rapor yükleyin. Her adım [Taramaları içeri almak](../scans/getting-scans-in.md) sayfasında anlatılır.

## Tarama yapmak {#run-scan}

İlk açılıştan sonra açık olanlar:

- Tarama başlat açıktır, üç tarayıcıyla: Trivy (bağımlılıklar), Semgrep (kaynak kod, gömülü açık kurallarla) ve Gitleaks (gizli bilgiler). **Ayarlar › Taramalar** bunu gösterir ve değiştirir ([Manuel taramalar](../scans/manual-scans.md)).
- Taramalar kurulumun kendi tarama runner'ına, `runner` servisine gider. **Ayarlar › Runner'lar** sayfasında `compose-runner` adıyla listelenir ([Tarama runner'larını yönetin](../administration/scan-runners.md)).
- Hiçbir depo ana makinesi bağlı değildir.

Runner ilk açılışında açık olan tarayıcıların veritabanlarını indirir: Trivy için iki tane. Trivy'nin verisi hızlı bir ağda runner başladıktan yaklaşık 100 saniye sonra yerindeydi; yavaş bir ağda daha uzun sürer. OSV-Scanner ve Grype kapalıdır: runner bunlar için hiçbir şey indirmez, açsanız da onları çalıştırmaz. Veriyi günde bir kez yeniler. Semgrep ve Gitleaks veri istemez ve hemen çalışabilir; bir Trivy taraması runner Trivy'nin verisini edinene kadar bekler.

Bir depoyu taramak için (github.com ya da gitlab.com üzerindeki herkese açık bir depo için 1. adım gerekmez, ama [sınırları](../scans/manual-scans.md#public-repository) vardır):

1. **Entegrasyonlar › Bağlantılar** altında deponun ana makinesi için, depoyu okuyabilen kendi token'ınızla bir bağlantı ekleyin ([GitLab bağlantısı](../integrations/gitlab.md)). Adres https olmalıdır. Ana makine iç bir sertifika yetkilisinin sertifikasını kullanıyorsa o yetkiliyi **Kurum CA'sı (PEM)** alanına yapıştırın.
2. **Envanter › Proje yönetimi** altında **Adım adım Proje ekle**'yi seçin ve adımları izleyin; herkese açık bir depo için tam https adresini girin ([Adım adım Proje ekle](../projects/customer-onboarding.md)). Elle yapmak için **Yeni ürün**'ü, sonra **Proje oluştur**'u, sonra Project'in adını ve **Ortam oluştur**'u seçin ve depo adresini girin.
3. **Taramalar › Tarama başlat** sayfasını açın, ortamı seçin, branch'i yazın, bir tarayıcı seçin ve **Şimdi çalıştır**'ı seçin ([Manuel tarama başlatma](../scans/manual-scans.md#run)).

Ana makineye bu makineden erişilebilmelidir: runner depoyu buradan klonlar.

Taramaları kapatmak için **Ayarlar › Taramalar › Genel › Taramaları etkinleştir**'i kapatın. Runner'ın kendisi çalışmayı ve verisini yenilemeyi sürdürür. `docker compose stop runner` onu bir sonraki `docker compose up`'a kadar durdurur.

## Bir web uygulamasını taramak {#dast}

Web uygulamalarının ZAP taramaları, yalnızca `dast` profiliyle başlayan ikinci bir runner'da çalışır:

```
docker compose --profile dast up -d --wait
```

Bu runner **Ayarlar › Runner'lar** sayfasında `dast` etiketiyle, `compose-dast-runner` adıyla listelenir; ilk açılışı ZAP'ı tarayıcılara ekler ([DAST taramaları](../scans/dast-scans.md)). Profil ZAP'ın imajını indirir: 1,2 GB, diskte 3,6 GB. Bir deneme uygulamasının pasif taraması yaklaşık 20 saniye sürdü ve en çok 0,9 GiB bellek kullandı. Profili bir kez kullandıysanız kurulumu `docker compose --profile dast down` ile durdurun: düz `down` profilin kapsayıcılarını bırakır.

Runner özel adresleri reddeder. Kendi ağınızdaki bir uygulamayı taramak için adreslerini `.env` dosyasına ekleyin ve komutu yeniden çalıştırın:

```
RUNNER_DAST_ALLOWED_TARGET_CIDRS=10.20.0.0/24
```

Yalnızca taramak istediğinizi yazın: ZAP, bu aralıkta bir tarama tanımının verdiği her adrese istek gönderir. Runner yalnızca `web` ve `runner` ile bir ağı paylaşır; PostgreSQL, Valkey ve Keycloak'a ulaşamaz.

## Bir ayarı değiştirmek (ilk açılıştan önce) {#settings}

Kurulum birkaç ayarı `compose.yml` dosyasının yanındaki `.env` dosyasından okur. Hiçbiri zorunlu değildir. `env.example` onları listeler ve anlatır; istediklerinizi `.env` dosyasına ekleyin. Bilmeniz gereken üç satır şunlardır:

```
INSTALL_DASHBOARD_PORT=8080
INSTALL_KEYCLOAK_PORT=8081
INSTALL_ADMIN_EMAIL=admin@example.com
```

İlk ikisi bu makinedeki portlardır. Birini değiştirdiğinizde açacağınız adres de değişir: `INSTALL_DASHBOARD_PORT=9090` ile adres `http://localhost:9090` olur. Son satır ilk yöneticinin e-posta adresidir.

Bunu ilk açılıştan önce yapın. Keycloak realm'ini bu adreslerden yalnızca bir kez, ilk açılışta oluşturur ve bir daha oluşturmaz. Sonradan değiştirmek için kurulumu kaldırın ([Kurulumu kaldırmak](maintain-docker-compose.md#remove)) ve yeniden başlatın; verilerini kaybedersiniz.

## Makineden neler çıkar {#outbound}

İmajlar yerine geldikten sonra panel, zamanlayıcı, PostgreSQL ve Valkey başka bir ana makineye bağlanmaz. Bu, bir ilk açılış ve bir giriş sırasında denetlendi. Makineden çıkan bağlantılar şunlardır:

- **Sizin başlattığınız indirmeler.** Docker, panelin, Keycloak'ın ve tarama runner'ının imajlarını `ghcr.io` adresinden, PostgreSQL ve Valkey imajlarını Docker Hub'dan, `dast` profiliyle de ZAP'ın imajını `ghcr.io` adresinden çeker. Bunlar ağ ister.
- **Tarama runner'ı.** Runner ilk açılışında, sonra da günde bir kez, tarayıcı veritabanlarını tarayıcıların kendi herkese açık kaynaklarından indirir ([Tarama yapmak](#run-scan)). Bir tarama, deposunu bağladığınız ana makineden klonlar.
- **Bir yönetici açarsa zafiyet istihbaratı indirmeleri.** Soru cevaplanmadan önce panel hiçbir sunucudan kendiliğinden tehdit verisi istemez. **Aç ve şimdi indir** sonrasında üç sunucudan, herkese açık dosyaları bütün olarak, hemen ve sonra her gece indirir: EPSS puanları (yaklaşık 3 MB) `epss.empiricalsecurity.com` adresinden, CISA KEV kataloğu (yaklaşık 2 MB) `www.cisa.gov` adresinden, OSV güvenlik duyurusu arşivleri (toplam yaklaşık 310 MB) `osv-vulnerabilities.storage.googleapis.com` adresinden. İstekler projeleriniz, paketleriniz ya da bulgularınız hakkında bir şey söylemez; üç sunucu ağ adresinizi görür, OSV sunucusu hangi ekosistemlerin seçili olduğunu da görür. **Kapalı kalsın** sonrasında hiçbir şey indirilmez ([Tehdit istihbaratı kaynakları](../threat-intel/sources-and-feed.md#first-run-question)).
- **Bir yöneticinin açtıkları.** Panel, bir yönetici bir yolu açana ya da kurana veya bir kişi herkese açık bir depoyu ekleyene ya da taratana kadar başka bir ana makineye bağlanmaz: zafiyet istihbaratı indirmeleri, kendi anahtarınızla bir AI incelemesi sağlayıcısı, kaynak kod ve Jira bağlantıları, bir posta sunucusu, bir sohbet webhook'u ya da bir SIEM. **Entegrasyonlar › Dış bağlantılar** her yolu, açık olup olmadığını ve nereye gittiğini listeler ([Kubernetes'e kurulum](installation-guide.md#air-gapped)).

## Ayrıca bakın {#see-also}

- [Docker Compose kurulumunu işletmek](maintain-docker-compose.md)
- [Kubernetes'e kurulum](installation-guide.md)
- [Desteklenen sürümler](supported-versions.md)
- [Taramaları içeri almak](../scans/getting-scans-in.md)
- [E-posta sunucusu, SIEM iletimi ve uygulama modu](../administration/mail-siem-and-mode.md)
- [Tehdit istihbaratı kaynakları](../threat-intel/sources-and-feed.md)
