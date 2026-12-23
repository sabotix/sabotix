---
title: Tarama runner'ı kurun
type: how-to
audience: [admin]
public: false
verified: 0.9.15
updated: 2026-12-23
endpoints:
  - scan_runners.new_runner
  - scan_runners.reset_runner_token
settings:
  - MANUAL_SCAN_DISPATCH_MODE
enabled_by:
---

# Tarama runner'ı kurun {#install-a-scan-runner}

Bir tarama runner'ını Docker kurulu bir makinede ya da Kubernetes üzerinde başlatın ve ilk runner'ı komut satırından oluşturun.

## Başlamadan önce {#before-you-start}

Tarama runner'ı, kendi komutlarından biriyle başlatılan tarama runner imajıdır. İki executor'ü vardır. Varsayılan olan `in-process`, tarayıcıları runner'ın kapsayıcısı içinde süreç olarak çalıştırır. `kubernetes`, her taramayı runner'ın kendisinin çalıştığı kümede bir Job olarak çalıştırır. İki durumda da **Tarama gönderimi** ayarını **Tarama runner'ları** yapın ([Taramaları kimin başlatacağını seçin](scan-runners.md#dispatch-mode)); yoksa hiçbir runner tarama almaz.

Runner dashboard'a `https://` ile bağlanır. `http://` yalnız `localhost` ya da bir Compose hizmet adı için ve yalnız `--allow-insecure-url` (ya da `SCAN_RUNNER_ALLOW_INSECURE_URL=true`) ile kabul edilir. Kendi sertifika otoritenizin sertifikası için dosyasını `--tls-ca-file` ya da `REQUESTS_CA_BUNDLE` ile verin.

Panelle aynı sürümün runner imajını kullanın: x86_64 ve aarch64 için üretilen `ghcr.io/sabotix/scan-runner:@APP_VERSION@`. Runner'ın depolarınıza ve tarayıcıların veri kaynaklarına dışarı bağlantısı olmalıdır.

## Docker kurulu bir makinede {#install-docker}

1. Panelde [bir runner oluşturun](scan-runners.md#create-a-runner) ve token'ını kopyalayın.
2. Runner'ın makinesinde token'ı yalnız sizin okuyabileceğiniz bir dosyaya koyun. Yapıştırın, Enter'a, sonra Ctrl+D'ye basın:

    ```
    (umask 077; cat > runner-token)
    ```

3. Runner'ı, panelinizin adresiyle başlatın:

    ```
    docker run -d --name scan-runner --restart unless-stopped --init --user 0 \
      --cap-drop ALL --cap-add SETUID --cap-add SETGID --cap-add KILL --cap-add CHOWN --cap-add DAC_OVERRIDE \
      --security-opt no-new-privileges:true --read-only \
      --tmpfs /workspace:size=2g,mode=0755 --tmpfs /tmp:exec,size=2g,mode=1777 \
      --tmpfs /var/run/secrets:size=1m,mode=0755 --tmpfs /etc/image-registry:size=1m,mode=0755 \
      --memory 4g --memory-swap 4g \
      --mount type=bind,source="$PWD/runner-token",target=/run/runner-secrets/token,readonly \
      -v scan-runner-data:/var/lib/scan-runner/data \
      -e SCAN_RUNNER_URL=https://dashboard.example.com \
      -e SCAN_RUNNER_TOKEN_FILE=/run/runner-secrets/token \
      -e SCAN_RUNNER_SCANNER_DATA=cache \
      -e SCAN_RUNNER_DATA_DIR=/var/lib/scan-runner/data \
      -e SCAN_RUNNER_SYSTEM_ID_FILE=/var/lib/scan-runner/data/.runner_system_id \
      -e SCAN_RUNNER_DATA_SCANNERS=Trivy,Semgrep,Gitleaks \
      ghcr.io/sabotix/scan-runner:@APP_VERSION@ run
    ```

4. Günlüğünü `docker logs scan-runner` ile okuyun. **Ayarlar › Runner'lar** sayfası panelin runner'dan haber alıp almadığını gösterir.
5. **Ayarlar › Taramalar** sayfasını açın, **Taramaları etkinleştir**'i açın ve tarayıcıları seçin.

Runner, komutta adı geçen üç tarayıcının verisini ilk açılışında indirir ve günde bir kez yeniler. Veri isteyen bir tarama veriyi bekler. Bu ayarlar Docker Compose kurulumundaki runner'ın ayarlarıdır; bu komut gerçek bir panele karşı çalıştırılmadı.

## Docker Compose kurulumunda {#install-compose}

Docker Compose kurulumunda bir runner zaten vardır; kaydedecek bir şey yoktur. Her başlatmada tek seferlik `runner-init` hizmeti, `compose-runner` adlı runner'ın var olduğundan ve token'ının `runner` hizmetinin okuduğu birimde bulunduğundan emin olur.

Kurulumun kendisi [Paneli Docker Compose ile deneme](../install/try-with-docker-compose.md) sayfasında anlatılır.

- Token'ını değiştirmek için sayfada [token'ı sıfırlayın](scan-runners.md#reset-the-token), ardından `docker compose up -d --wait` komutunu çalıştırın. `runner-init`, dosyada runner'ınkinden başka bir token olduğunu görür, runner'a yeni bir token verir ve dosyayı yazar.
- Runner'ın daha çok kopyasını çalıştırmak için `docker compose up -d` komutuna `--scale runner=3` ekleyin. Kopyalar aynı token'ı kullanır ve her biri bir anda bir tarama çalıştırır.

## Runner'ı yapılandırma dosyasıyla kaydedin {#register}

Sayfada [runner'ı oluşturun](scan-runners.md#create-a-runner), token'ını runner'ın makinesinde bir dosyaya kaydedin ve şu komutları tarama runner imajında çalıştırın. İmajın giriş noktası `/opt/scan-runner/runner.py` olduğu için her komut imaj adından sonra yazılır.

```
register --url https://dashboard.example.com --token-file <token dosyası>
run
reset-token
```

- `register`, token'ı dashboard ile denetler; yalnız sahibinin okuyabildiği `/etc/scan-runner/config.toml` dosyasını ve yanına `.runner_system_id` dosyasını yazar. Kapsayıcı değiştirildiğinde bu dizini koruyun. `--config` başka bir dosya adı verir, `--executor` `in-process` ya da `kubernetes` seçer, `--name` dosyaya yazılan adı belirler. `--token <token>` da çalışır, ancak token süreç listesinde görünür.
- `run`, `config.toml` dosyasını okur ve durdurulana kadar tarama ister. Bir anda bir tarama çalıştırır. Durdurma sinyali alınca yeni tarama almaz ve elindekini bitirir; ikinci sinyal o taramayı iptal eder.
- `reset-token`, dashboard'dan yeni bir token ister ve onu eskisinin geldiği yere yazar. Eski token hemen çalışmayı bırakır.

`config.toml` yoksa ve `SCAN_RUNNER_URL` ile `SCAN_RUNNER_TOKEN_FILE` ayarlıysa `run` yapılandırmasını ortamdan alır ve `register` gerekmez. Executor'ü `SCAN_RUNNER_EXECUTOR` seçer. Token her zaman bir dosyadan okunur.

Çıkış kodları: 0 (durdu), 1 (dashboard'a ulaşılamıyor ya da beklenmeyen bir yanıt verdi), 2 (yapılandırma geçerli değil), 3 (token reddedildi).

`in-process` executor'ünde tarama adımları, yalnız runner `SETUID`, `SETGID`, `KILL`, `CHOWN` ve `DAC_OVERRIDE` yetenekleriyle root olarak, `/workspace` ve `/tmp` de kendi başına bağlama noktaları olacak biçimde başlatıldığında ayrı ve yetkisiz bir kullanıcıyla çalışır. Deponun `deploy/compose/runner.compose.yml` dosyasındaki `runner` hizmeti bu kapsayıcı ayarlarını gösterir. Bunlar olmadan adımlar runner'ın kendi kullanıcısıyla çalışır ve token'ı dahil runner'ın okuyabildiği her şeyi okuyabilir. Bunlar varken de taramalar runner'ın çekirdeğini, kapsayıcısını ve ağını paylaşır. Birbirine güvenmeyen ekiplerin depoları için `kubernetes` executor'ünü kullanın.

## Kubernetes üzerinde {#install-kubernetes}

`kubernetes` executor'ü için tarama runner imajını `run` komutuyla, küme içinde bir Deployment olarak çalıştırın. Runner için bir chart ya da manifest verilmez: onları aşağıdaki iki tablodan siz yazarsınız. `SCAN_RUNNER_IMAGE` için imaj digest'ini `docker buildx imagetools inspect ghcr.io/sabotix/scan-runner:@APP_VERSION@` yazdırır. [Runner'ı oluşturun](scan-runners.md#create-a-runner), token'ını dosya olarak bağlanan bir Secret'ta tutun ve şu değişkenleri ayarlayın:

| Değişken | Zorunlu | Ne tutar |
|---|---|---|
| `SCAN_RUNNER_URL` | evet | Dashboard'un adresi. |
| `SCAN_RUNNER_TOKEN_FILE` | evet | Runner token'ını tutan dosya. |
| `SCAN_RUNNER_EXECUTOR` | evet | `kubernetes`. |
| `SCAN_RUNNER_NAMESPACE` | evet | Tarama Job'larının oluşturulduğu namespace. |
| `SCAN_RUNNER_IMAGE` | evet | Job'ların çalıştırdığı tarama runner imajı, digest ile sabitlenmiş (`<imaj>@sha256:...`). Runner başka biçimle başlamaz. |
| `SCAN_RUNNER_SERVICE_ACCOUNT` | hayır | Tarama Job'larının servis hesabı. Varsayılan `scan-runner`. |
| `SCAN_RUNNER_CALLBACK_URL` | hayır | Tarama pod'unun raporlarını yüklediği adres. Varsayılan: `SCAN_RUNNER_URL`. |
| `SCAN_RUNNER_WORKSPACE_SIZE_LIMIT`, `SCAN_RUNNER_TMP_SIZE_LIMIT` | hayır | Tarama pod'unun iki geçici biriminin boyutu. Her biri için varsayılan `2Gi`. |
| `SCAN_RUNNER_SCANNER_DB_VOLUME` | hayır | `pvc/<ad>`, tarayıcı veritabanı volume'u. |
| `SCAN_RUNNER_SEMGREP_RULES_VOLUME` | hayır | `configmap/<ad>` ya da `pvc/<ad>`, yerel Semgrep kuralları. |
| `SCAN_RUNNER_FEED_CREDENTIAL_SECRET` | hayır | İstihbarat beslemesinin registry girişini tutan Secret. |

Birimler ve Secret namespace'te önceden var olmalıdır. Runner, başka bir ad isteyen taramayı reddeder.

Runner'ın kendi pod'unun servis hesabı yalnız o namespace'te şunlara ihtiyaç duyar:

| Kaynak | Fiiller |
|---|---|
| `jobs` (`batch`) | `create`, `get`, `list`, `delete` |
| `pods` | `list` |
| `pods/log` | `get` |
| `secrets`, `configmaps` | `create`, `update`, `delete`, `deletecollection` |
| `leases` (`coordination.k8s.io`) | `get`, `create`, `update` |

Tarama Job'ları **Doğrudan (Kubernetes Job)** kipindekilerle aynıdır; bu yüzden namespace'lerinde Job'ların servis hesabı, kısıtlı (restricted) Pod Security profili ve NetworkPolicy uygulayan bir ağ eklentisi bulunmalıdır.

## İlk runner'ı sayfa olmadan oluşturun {#create-from-command-line}

Otomatik bir kurulum, web hizmeti başlayıp veritabanını hazırladıktan sonra, uygulama imajındaki bir komutla runner oluşturabilir:

```
DISABLE_SCHEDULER=1 SKIP_MIGRATIONS=1 flask --app app scan-runner create --name <ad> --token-file <mutlak yol>
```

Komut token'ı yalnız sahibinin okuyabildiği dosyaya yazar ve hiç ekrana basmaz. `--tag` (yinelenebilir) etiketleri, `--no-run-untagged` runner'ın etiketsiz taramaları alıp almayacağını belirler. `--enable-scans Trivy,Semgrep,Gitleaks` taramaları bu tarayıcılarla açar, `--add-scans ZAP` listeye tarayıcı ekler; ikisi de yalnız runner'ı oluşturan çağrıda işe yarar.

Dosya runner'ın token'ını zaten tutuyorsa komutu yeniden çalıştırmak hiçbir şeyi değiştirmez. Dosya yoksa ya da başka bir token tutuyorsa runner yeni bir token alır ve dosya yazılır. Çıkış kodları: 0 (tamam), 1 (reddedildi), 2 (komut satırı geçerli değil), 3 (beklenmeyen hata).

## Ayrıca bakın {#see-also}

- [Tarama runner'larını yönetin](scan-runners.md)
