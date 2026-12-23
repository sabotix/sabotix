---
title: Kubernetes'e kurulum
type: how-to
audience: [admin]
verified: 0.9.15
updated: 2026-12-23
endpoints:
  - auth.login
  - auth.callback
  - licence.page
  - config.connected_features
  - config.settings
  - config.test_keycloak
  - health
  - ready
settings:
  - APP_MODE
  - DATABASE_URL
  - FLASK_SECRET_KEY
  - SETTINGS_ENCRYPTION_KEY
  - VALKEY_URL
  - DASHBOARD_URL
  - KEYCLOAK_URL
  - KEYCLOAK_REALM
  - KEYCLOAK_CLIENT_ID
  - KEYCLOAK_CLIENT_SECRET
  - KEYCLOAK_MANAGER_GROUP
  - SECOPS_LICENCE_REQUIRED
  - PROXY_FIX_X_FOR
  - PROXY_FIX_X_PROTO
  - GUNICORN_WORKERS
  - DB_POOL_SIZE
  - DB_MAX_OVERFLOW
  - DISABLE_SCHEDULER
  - INTEL_FEED_URL
  - INTEL_FEED_LICENCE_KEY
enabled_by:
---

# Kubernetes'e kurulum {#install-on-kubernetes}

Paneli ve ihtiyaç duyduklarını iki Helm chart'ıyla kurun ve ilk yönetici olarak giriş yapın.

## Neler denendi {#what-was-tried}

!!! warning "Gerçek uygulama imajıyla henüz çalıştırılmadı"
    İki chart, uygulama imajı yerine bir vekil imajla k3s üzerinde kuruldu. Bu sayfadaki yükseltme, geri yükleme ve Ingress örneği bir kümede çalıştırılmadı. Önce kaybetmeyi göze alabileceğiniz bir kümede deneyin.

| Chart | Ne kurar |
|---|---|
| `charts/dashboard` | Web pod'ları, bir zamanlayıcı pod'u ve bir Service; isteğe bağlı olarak Ingress ya da HTTPRoute ve NetworkPolicy. |
| `charts/dashboard-deps` | PostgreSQL 18, Valkey, realm'iyle Keycloak, gecelik veritabanı dökümü ve isteğe bağlı bir Cloudflare tüneli. Her birinden tek sunucu; yüksek erişilebilirlik yok. |

Chart'lar hiç Secret oluşturmaz ve hiç gizli değer tutmaz. [Tarama runner'ı](#scan-runner) kurmazlar. Ürünü bunun yerine tek makinede denemek için [Docker Compose](try-with-docker-compose.md) kullanın.

## Başlamadan önce {#before-you-start}

- **Kubernetes 1.30 ya da sonrası** ve NetworkPolicy uygulayan bir ağ eklentisi; düğümler x86_64 ya da aarch64. Chart'lar aarch64 üzerinde denenmedi.
- Makinenizde **Helm 3**, `kubectl`, `openssl`, `curl` ve `tar`.
- **Varsayılan bir StorageClass.** Volume'lar: PostgreSQL için 15 GiB, dökümler için 10 GiB, Valkey için 1 GiB.
- **Boş kapasite.** Varsayılan değerlerle pod'lar 1,6 CPU ve 3,7 GiB bellek ister. `charts/dashboard/ci/single-node-tunnel-values.yaml` dosyasında, 2 CPU ve 8 GiB'lık tek bir düğüm için daha küçük değerler vardır.
- **TLS'li iki ana makine adı**: biri panel, biri giriş servisi Keycloak için. Bu sayfa `dashboard.example.com` ve `auth.example.com` adlarını kullanır.

## Chart'ları alın {#get-the-charts}

Chart'lar her sürümün kaynağındadır. Bu sayfadaki sonraki her komutu şu komutların oluşturduğu dizinde çalıştırın:

```
mkdir dashboard-@APP_VERSION@
curl -fsSL https://github.com/sabotix/sabotix/archive/refs/tags/v@APP_VERSION@.tar.gz | tar -xz -C dashboard-@APP_VERSION@ --strip-components=1
cd dashboard-@APP_VERSION@
```

## Secret'ları oluşturun {#secrets}

Bunu bir kez yapın. Bazı değerler iki Secret'a birden girer ve ikisinde aynı olmalıdır.

```
kubectl create namespace dashboard-deps
kubectl create namespace dashboard
umask 077; dir=$(mktemp -d)
for n in superuser-password dashboard-password keycloak-password valkey client-secret admin-password first-admin-password flask settings; do
  openssl rand -hex 32 | tr -d '\n' > "$dir/$n"
done
kubectl -n dashboard-deps create secret generic postgresql-auth --from-file="$dir/superuser-password" \
  --from-file="$dir/dashboard-password" --from-file="$dir/keycloak-password"
kubectl -n dashboard-deps create secret generic valkey-auth --from-file=password="$dir/valkey"
kubectl -n dashboard-deps create secret generic keycloak-auth --from-file=db-password="$dir/keycloak-password" \
  --from-file="$dir/admin-password" --from-file="$dir/client-secret" --from-file="$dir/first-admin-password"
cat > "$dir/dashboard.env" <<EOF
DATABASE_URL=postgresql://dashboard:$(cat "$dir/dashboard-password")@postgresql.dashboard-deps.svc:5432/dashboard
VALKEY_URL=redis://:$(cat "$dir/valkey")@valkey.dashboard-deps.svc:6379/0
KEYCLOAK_CLIENT_SECRET=$(cat "$dir/client-secret")
FLASK_SECRET_KEY=$(cat "$dir/flask")
SETTINGS_ENCRYPTION_KEY=$(cat "$dir/settings")
EOF
kubectl -n dashboard create secret generic dashboard-env --from-env-file="$dir/dashboard.env"
echo "$dir"
```

Son satırın yazdırdığı dizindeki değerleri, en başta [ayar şifreleme anahtarını](#settings-encryption-key), bir parola yöneticisine kopyalayın. Sonra o dizini silin.

## Nasıl erişileceğini seçin {#publish}

| | Cloudflare tüneli | Ingress denetleyicisi |
|---|---|---|
| Açık gelen port | yok | 443 |
| Sertifikalar | Cloudflare'ın | sizin |
| Keycloak | chart yayımlar, yalnız giriş yolları | Ingress'i siz yazarsınız |
| Panelden hesap yönetimi | evet | hayır, aşağıya bakın |

İki durumda da iki dosya yazarsınız: `deps.yaml` ve `dashboard.yaml`. Herkese açık adresleri ilk kurulumdan önce girin: Keycloak realm'ini onlardan bir kez oluşturur.

### Cloudflare tüneliyle {#tunnel}

1. Cloudflare'da bir tünel oluşturun ve token'ını, başka hiçbir şey olmadan, bir dosyaya kaydedin. Sonra:

    ```
    kubectl -n dashboard-deps create secret generic tunnel-token --from-file=token=<token file>
    ```

2. Cloudflare'da tünelin iki herkese açık adını `http://tunnel-gateway:8080` adresine yönlendirin ve "Always Use HTTPS" seçeneğini açın.
3. Keycloak'ın küme içindeki adresinin sertifikasını oluşturun:

    ```
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -subj "/CN=auth.example.com" \
      -addext "subjectAltName=DNS:auth.example.com" -keyout tls.key -out tls.crt
    kubectl -n dashboard-deps create secret tls tunnel-gateway-tls --cert=tls.crt --key=tls.key
    kubectl -n dashboard create configmap gateway-ca --from-file=ca.crt=tls.crt
    ```

4. Kümenizin Service aralığından boş bir adres seçin. Aşağıdaki dosyalar k3s aralığından `10.43.0.60` adresini kullanır.

`deps.yaml`:

```
dashboard: {url: https://dashboard.example.com}
keycloak:
  url: https://auth.example.com
  firstAdminEmail: admin@example.com
  image: ghcr.io/sabotix/keycloak:@APP_VERSION@
tunnel: {enabled: true, internalClusterIP: 10.43.0.60}
```

`dashboard.yaml`:

```
image: {repository: ghcr.io/sabotix/dashboard}
config:
  dashboardUrl: https://dashboard.example.com
  keycloak: {url: https://auth.example.com}
hostAliases:
  - {ip: 10.43.0.60, hostnames: [auth.example.com]}
extraCA: {existingConfigMap: gateway-ca}
networkPolicy:
  enabled: true
  ingressFrom:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: dashboard-deps}}
      podSelector: {matchLabels: {app.kubernetes.io/component: tunnel-gateway}}
```

Tünel Keycloak'ın yönetimini yayımlamaz. Panel ona `hostAliases` sayesinde küme içinden ulaşır. 100 MB'tan büyük istekler reddedilir.

### Ingress denetleyicisiyle {#ingress}

Bu örnek k3s'in `kube-system` namespace'indeki Traefik'ini kullanır. Başka bir denetleyici için sınıfı ve namespace'i değiştirin.

`deps.yaml`:

```
dashboard: {url: https://dashboard.example.com}
keycloak:
  url: https://auth.example.com
  firstAdminEmail: admin@example.com
  image: ghcr.io/sabotix/keycloak:@APP_VERSION@
  ingressFrom:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: kube-system}}
```

`dashboard.yaml`:

```
image: {repository: ghcr.io/sabotix/dashboard}
config:
  dashboardUrl: https://dashboard.example.com
  keycloak: {url: https://auth.example.com}
ingress: {enabled: true, className: traefik, tls: {secretName: dashboard-tls}}
networkPolicy:
  enabled: true
  ingressFrom:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: kube-system}}
```

Sertifikalarınızdan iki TLS Secret'ı oluşturun:

```
kubectl -n dashboard create secret tls dashboard-tls --cert=<certificate> --key=<key>
kubectl -n dashboard-deps create secret tls auth-tls --cert=<certificate> --key=<key>
```

Bağımlılık chart'ında Keycloak için bir Ingress yoktur. Aşağıdakini `keycloak-ingress.yaml` olarak kaydedin ve [kurulumdan](#install) sonra `kubectl apply -f keycloak-ingress.yaml` ile uygulayın. Girişin ihtiyaç duyduklarını yayımlar, Keycloak'ın yönetimini yayımlamaz.

```
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: keycloak, namespace: dashboard-deps}
spec:
  ingressClassName: traefik
  tls: [{hosts: [auth.example.com], secretName: auth-tls}]
  rules:
    - host: auth.example.com
      http:
        paths:
          - {path: /realms/dashboard/protocol/openid-connect/, pathType: Prefix, backend: &kc {service: {name: keycloak, port: {number: 8080}}}}
          - {path: /realms/dashboard/login-actions/, pathType: Prefix, backend: *kc}
          - {path: /realms/dashboard/broker/, pathType: Prefix, backend: *kc}
          - {path: /realms/dashboard/.well-known/openid-configuration, pathType: Exact, backend: *kc}
          - {path: /resources/, pathType: Prefix, backend: *kc}
```

Bu Ingress ile kişiler giriş yapar ve rollerini gruplarından alır. Panel hesap oluşturamaz, parola sıfırlayamaz ve grupları okuyamaz, çünkü Keycloak'ın yönetimi yayımlanmaz. Hesapları Keycloak'ın kendi aracıyla, pod'unun içinde yönetin:

```
kubectl -n dashboard-deps exec -it deploy/keycloak -- /opt/keycloak/bin/kcadm.sh config credentials \
  --server http://localhost:8080 --realm master --user temp-admin
```

## Kurun {#install}

1. İki chart'ı da kurun. İlk komuta `--wait` eklemeyin: dökümlerin volume'u ancak ilk döküm çalışınca bağlanır.

    ```
    helm upgrade --install deps charts/dashboard-deps -n dashboard-deps -f deps.yaml
    helm upgrade --install dashboard charts/dashboard -n dashboard -f dashboard.yaml
    ```

2. Web pod'larını bekleyin. İlk açılış veritabanı tablolarını oluşturur ve daha uzun sürer:

    ```
    kubectl -n dashboard rollout status deployment/dashboard-web --timeout=15m
    ```

3. Veritabanının tamamlandığını denetleyin:

    ```
    curl -fsS https://dashboard.example.com/ready
    ```

    `"schema":"current"` ifadesini arayın. `/ready`, tabloları üç dakika bekledikten sonra da 200 verir ve o zaman `behind` yazar; bekleyin ve `kubectl -n dashboard logs deployment/dashboard-web` çıktısını okuyun.

## İlk yönetici olarak giriş yapın {#first-administrator}

1. `admin` kullanıcısının geçici parolasını okuyun:

    ```
    kubectl -n dashboard-deps get secret keycloak-auth -o jsonpath='{.data.first-admin-password}' | base64 --decode; echo
    ```

2. `https://dashboard.example.com` adresini açın, **Devam et**'i seçin, giriş yapın ve yeni bir parola belirleyin.
3. **Sistem yönetimi › Kimlik doğrulama** sayfasını açın ve **Bağlantıyı test et**'i seçin.

Girişten sonra panel ayrıca **Zafiyet istihbaratı indirmeleri** sorusunu sorar: herkese açık EPSS, KEV ve güvenlik duyurusu dosyaları indirilsin mi. Siz cevaplayana kadar bunların hiçbirini kendiliğinden indirmez ([Yeni kurulumdaki soru](../threat-intel/sources-and-feed.md#first-run-question)).

Keycloak'ın kendi yöneticisi, `master` realm'indeki `temp-admin`, geçicidir. Kalıcı bir yönetici oluşturun ve onu silin. Sırada ne ayarlanacağını [İlk kurulum](../start/first-setup.md) sayfası listeler.

## Tarama runner'ı ekleyin {#scan-runner}

Taramalar bir tarama runner'ı ister ve chart'lar runner kurmaz. Docker kurulu bir makinede ya da bir kümede [tarama runner'ı kurun](../administration/install-scan-runner.md). Sonra **Ayarlar › Taramalar** sayfasını açın, **Taramaları etkinleştir**'i açın ve tarayıcıları seçin.

Aynı kümede çalışıp `dashboard-web` Service'ini doğrudan çağıran bir runner'ın namespace'i `networkPolicy.ingressFrom` içinde olmalıdır.

## Yükseltme {#upgrade}

1. Sürüm notlarını okuyun ve [yedek alın](#backup). Yeni sürüm açılırken veritabanını değiştirir.
2. Yeni sürümün [chart'larını alın](#get-the-charts) ve `deps.yaml` ile `dashboard.yaml` dosyalarını oraya kopyalayın.
3. `deps.yaml` dosyasında `keycloak.image` satırındaki sürümü değiştirin. Uygulama imajı chart'ın sürümünü izler.
4. [Kurun](#install) bölümündeki iki `helm upgrade` komutunu yeniden çalıştırın.

Eski web pod'ları yenileri hazır olana kadar hizmet verir. Keycloak realm'ini yeniden içe aktarmaz.

## Yedek alın {#backup}

Her gece iki veritabanı da `pg-backups` volume'una dökülür ve yedi gün saklanır. Volume aynı kümededir; bu yüzden kopyaları dışarı alın:

```
kubectl -n dashboard-deps exec postgresql-0 -- pg_dump -U postgres -Fc dashboard > dashboard.dump
kubectl -n dashboard-deps exec postgresql-0 -- pg_dump -U postgres -Fc keycloak > keycloak.dump
```

Dosyalar gizli değerleri düz metin olarak tutar. Yalnız sizin okuyabileceğiniz biçimde saklayın. [Secret'ların](#secrets) değerlerini onlardan ayrı tutun: geri yükleme ikisini de ister.

## Geri yükleme {#restore}

Secret'ları eski değerleri tutan ve aynı iki dosyayla kurulmuş yeni bir kuruluma geri yükleyin.

1. Veritabanlarını kullananları durdurun:

    ```
    kubectl -n dashboard scale deployment dashboard-web dashboard-scheduler --replicas=0
    kubectl -n dashboard-deps scale deployment keycloak --replicas=0
    ```

2. İki veritabanını da boşaltın ve dosyaları yükleyin:

    ```
    for db in dashboard keycloak; do
      kubectl -n dashboard-deps exec postgresql-0 -- dropdb -U postgres --force "$db"
      kubectl -n dashboard-deps exec postgresql-0 -- createdb -U postgres -O "$db" "$db"
      kubectl -n dashboard-deps exec postgresql-0 -- psql -U postgres -c "REVOKE ALL ON DATABASE $db FROM PUBLIC"
      kubectl -n dashboard-deps exec -i postgresql-0 -- pg_restore -U postgres -d "$db" --exit-on-error < "$db.dump"
    done
    ```

3. Değerlerinizde yazan sayıda web pod'uyla (varsayılan 2) yeniden başlatın:

    ```
    kubectl -n dashboard-deps scale deployment keycloak --replicas=1
    kubectl -n dashboard scale deployment dashboard-scheduler --replicas=1
    kubectl -n dashboard scale deployment dashboard-web --replicas=2
    ```

## Kaldırma {#uninstall}

```
helm uninstall dashboard -n dashboard
helm uninstall deps -n dashboard-deps
```

Volume'lar ve Secret'larınız kalır. Onları, dolayısıyla bütün veriyi de silmek için:

```
kubectl delete namespace dashboard dashboard-deps
```

## Kendi PostgreSQL, Keycloak ve Valkey'iniz {#own-services}

Yalnız `charts/dashboard` chart'ını kurun. [Secret'ları oluşturun](#secrets) bölümündeki beş anahtarla, chart'ın namespace'inde `dashboard-env` Secret'ını oluşturun ve Keycloak'ınızı `dashboard.yaml` içinde `config.keycloak` altında belirtin.

### PostgreSQL 18 {#prepare-postgresql}

Boş bir veritabanı ve ona sahip bir kullanıcı oluşturun: panel kendi tablolarını oluşturur ve günceller. Her web pod'u en çok `GUNICORN_WORKERS` × (`DB_POOL_SIZE` + `DB_MAX_OVERFLOW`) bağlantı açar; varsayılan 80'dir. Kademeli güncelleme için bir web pod'u daha, zamanlayıcı için 20 sayın ve sunucunun `max_connections` değerinin altında kalın. Sunucuda `tcp_keepalives_idle = 60`, `tcp_keepalives_interval = 10` ve `tcp_keepalives_count = 3` ayarlayın; kopan bir bağlantı böylece yaklaşık 90 saniyede düşer.

### Keycloak {#prepare-keycloak}

Kendi realm'inizde:

1. İstemci kimlik doğrulaması ve servis hesabı açık bir OpenID Connect istemcisi oluşturun.
2. Dönüş adresini `https://dashboard.example.com/auth/callback`, çıkıştan sonraki adresi `https://dashboard.example.com/auth/login` yapın.
3. İstemcinin servis hesabına `realm-management` istemcisinin `manage-users` rolünü verin.
4. Keycloak 26.8.2 ve sonrasında istemcinin varsayılan scope'larına `kc-admin-api` scope'unu ekleyin. Bu olmadan kişiler giriş yapar, ama panel hesap oluşturamaz ve grupları okuyamaz.
5. Belirtecin bir `groups` claim'i taşıması için "Group Membership" eşleyicisi ekleyin.
6. Kişilere rollerini veren grupları oluşturun: `admin`, `sec-admin`, `product-owner` ve `manager` (sonuncu ad `KEYCLOAK_MANAGER_GROUP` ayarıdır). Hiçbirinde olmayan kişi `user` olur.
7. Her hesaba bir e-posta adresi verin. E-postasız giriş reddedilir.

Giriş teması, uygulama imajındaki `/app/deploy/compose/keycloak/login-theme.jar` dosyasıdır. Onu Keycloak'ınızın `providers` dizinine koyun ve realm için `secops` temasını seçin; ya da Keycloak'ın kendi sayfalarını kullanın.

### Valkey {#prepare-valkey}

Valkey oturumları, önbelleği ve zamanlayıcının kilidini tutar. Onsuz, zamanlayıcıyı ve yalnız bir web pod'u çalıştırın.

## Panelin okuduğu ayarlar {#configure}

Chart bunları Secret'ınızdan ve değerlerinizden ayarlar.

| Ad | Neyi tutar |
|---|---|
| `DATABASE_URL` | Parolasıyla PostgreSQL adresi. |
| `FLASK_SECRET_KEY` | Oturumları imzalayan uzun, rastgele bir değer. Production modunda zorunludur. |
| `SETTINGS_ENCRYPTION_KEY` | Bkz. [Ayar şifreleme anahtarı](#settings-encryption-key). |
| `VALKEY_URL` | Valkey adresi. |
| `KEYCLOAK_URL`, `KEYCLOAK_REALM`, `KEYCLOAK_CLIENT_ID`, `KEYCLOAK_CLIENT_SECRET` | Keycloak ve panelin istemcisi. |
| `APP_MODE` | Varsayılan `production`: güvenli çerezler, sıkı taşıma başlığı. |
| `DASHBOARD_URL` | Herkese açık adres. |
| `PROXY_FIX_X_FOR`, `PROXY_FIX_X_PROTO` | Öndeki, iletilen başlıklarına güvenilen vekil sayısı. Tünel ve tek ingress denetleyicisi için 1. |
| `DISABLE_SCHEDULER` | Zamanlanmış işleri bir zamanlayıcı pod'u çalıştırırken web pod'larında `1`. |

### Ayar şifreleme anahtarı {#settings-encryption-key}

Ayar sayfalarında girilen token'lar, parolalar ve anahtarlar veritabanında saklanır. Sonraki bir sürüm onları `SETTINGS_ENCRYPTION_KEY` ile şifreli saklayacak; bu sürüm böyle değerleri okur ve kendiliğinden hiçbir şeyi şifrelemez.

- Tam 64 onaltılık karakterdir; örneğin `openssl rand -hex 32` çıktısı. Başka biçim yok sayılır ve günlüğe yazılır.
- Şimdilik isteğe bağlıdır. Sonraki sürüm production modunda onsuz başlamayı reddedecek.
- Bir kopyasını veritabanı yedeklerinden ayrı tutun. Kaybolan anahtar kurtarılamaz ve onunla şifrelenen değerlerin yeniden girilmesi gerekir.
- **Operasyon › İş durumu** anahtarın var olup olmadığını gösterir. Bkz. [Şifreli gizli ayarlar](../administration/job-health-and-audit.md#encrypted-settings).

## Lisans sayfası, istihbarat beslemesi ve dahil AI hizmeti {#licence-feed-ai}

Panel lisans anahtarı istemez ve hiçbir özellik lisans olmadan kilitlenmez. Kodda ayrıca bir lisans sayfası, imzalı bir istihbarat beslemesinin istemcisi ve bir dahil AI hizmeti vardır; bunlar sunulmayan barındırılan hizmetler için yazıldı.

- `SECOPS_LICENCE_REQUIRED` ayarlamayın. Ayarlıyken hiçbir şeyi kilitlemez, ama AI incelemesi hiçbir sağlayıcıya bir şey göndermez ve herkes güncellemelerin duraklatıldığını söyleyen bir bant görür.
- `INTEL_FEED_URL` ve `INTEL_FEED_LICENCE_KEY` ayarsız kalsın. Bu sürüm hiçbir lisans dosyasını ve besleme arşivini kabul etmez.
- Tehdit istihbaratı [herkese açık kaynaklardan](../threat-intel/sources-and-feed.md) gelir. AI incelemesi, kendi anahtarınızla [bağladığınız bir sağlayıcıyla](../administration/ai-review-settings.md) çalışır.

## İnternet erişimi olmadan kurmak {#air-gapped}

Panel, bir yönetici bir yolu açana kadar başka bir ana makineye bağlanmaz. **Dış bağlantılar** sayfası her yolu, açık olup olmadığını ve nereye gittiğini listeler.

1. İmajları ve sürümün kaynağını ağınıza taşıyın, `dashboard.yaml` ile `deps.yaml` içinde kendi registry adresinizi yazın. Diğer imajları `charts/dashboard-deps/values.yaml` adlandırır.
2. İlk girişten sonra **Zafiyet istihbaratı indirmeleri** kartında **Kapalı kalsın**'ı seçin.
3. EPSS ve KEV dosyalarını **Ayarlar › Zafiyet istihbaratı** sayfasından, OSV güvenlik duyurusu dosyalarını **Ayarlar › Güvenlik duyurusu** sayfasından elle yükleyin.
4. Tarama runner'larına tarayıcı veritabanlarını ağınızın içinden verin.
5. **Ayarlar › Taramalar › Runner › Herkese açık depoları token olmadan tara** ayarını, başlangıçta olduğu gibi kapalı bırakın.

## Ayrıca bakın {#see-also}

- [Desteklenen sürümler](supported-versions.md)
- [Tarama runner'ı kurun](../administration/install-scan-runner.md)
- [Kullanıcıları ve kimlik doğrulamayı yönetmek](../administration/users-and-authentication.md)
- [Roller ve erişim](../start/roles-and-access.md)
