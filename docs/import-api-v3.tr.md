# İçe aktarma API'si v3 {#import-api-v3}

`POST /api/v3/import-scan/` bir tarama raporu yükler. `POST /api/v3/import-scan/preflight/` aynı alanlarla yapılacak
bir yüklemenin nereye düşeceğini, hiçbir şey yazmadan gösterir.

**Token.** İkisi de `import` scope'lu bir API token'ı gerektirir. Token'ı bir yönetici ya da güvenlik yöneticisi
**Entegrasyonlar › API token'ları** altında oluşturur; token bir kez gösterilir. Bir token, kendisi için seçilen projelerde
işlem yapar (bir proje; bir Ürün, ki bu bir içe aktarmanın o Ürün'de oluşturduğu projeleri de kapsar; ya da tüm
projeler); başka bir projeye içe aktarma, o proje var olsun ya da olmasın,
`403 {"detail": "Token is not scoped to this project."}` ile reddedilir.
Token'ı `Authorization: Token <token>`, `Authorization: Bearer <token>` ya da `X-API-Key: <token>` olarak gönderin.
Gizli bir CI değişkeninde tutun; aşağıdaki örnekler token'ı `SECOPS_API_TOKEN`'dan, panel adresini `SECOPS_URL`'den
okur.

**Makine tarafından okunabilir sözleşme.** `GET /api/v3/openapi.json`, bu API'nin OpenAPI 3.1 olarak tanımıdır ve
onu uygulayan koddan üretilir. Oturum açmış bir kullanıcı ya da geçerli herhangi bir API token'ı (herhangi bir scope)
gerektirir.

**Kodlama ajanı için.** **CI entegrasyonu** sayfasının 4. adımında bir yapay zekâ kodlama ajanına bu API'yi tek bir depo için
nasıl kullanacağını anlatan bir Markdown dosyası vardır; dosya sizin adlarınızı, id'lerinizi ve tarama akışınızı taşır,
token'ı taşımaz. Örnek adlı ve id'siz [genel sürümü](/docs/tr/agents/secops-agent.html) kullanıcı rehberindedir.

## Alanlar {#fields}

Multipart form. Burada listelenmeyen her alan, en yakın geçerli alanın adıyla birlikte **400** ile reddedilir.

| Alan | Zorunlu | Anlamı |
|---|---|---|
| `product_name` | evet | **Ürün** (portföy), örn. `northwind`. Önceden var olmalıdır; v3 hiçbir zaman Ürün oluşturmaz (**422**, benzer adlarla birlikte; projelere kapsamlanmış bir token'a yalnız o projelerin bağlı olduğu Ürünler önerilir). |
| `project_name` | evet | **Proje**, örn. `northwind-billing-api`. Yoksa Ürün'ün altında oluşturulur. Başka bir Ürün'e bağlıysa: **409**; arayüzden taşıyın, sonra yeniden çalıştırın. |
| `environment` | evet | **Ortam**, örn. `Tag Release`. Serbest metin; yoksa oluşturulur. Var olan bir ortamın yazım hatası gibi görünen bir ad uyarıyla kabul edilir. |
| `scan_type` | evet | Katalogdaki bir tarayıcı (aşağıda). Büyük/küçük harf, boşluk, `-` ve `_` fark etmez: `TrivyScan` = `Trivy Scan`. Bilinmeyen: **422**. |
| `test_title` | evet | Taramanın Ortam içindeki adı, örn. `Trivy Container Scan`. Akış kimliğinin parçasıdır. |
| `service` | evet | Bileşen, örn. `billing-api`. Akış kimliğinin parçasıdır. |
| `close_old_findings` | evet | `true` ya da `false`. `true`, bu akışın bulgularından raporun artık içermediklerini kapatır. Başka bir değer: **422**. |
| `file` | evet | Rapor. Ön kontrolde isteğe bağlıdır; ön kontrol dosyayı yalnız DAST yönlendirmesini saymak için okur (bkz. Ön kontrol). |
| `visited_urls` | hayır | Bir dosya yüklemesi: DAST taramasının ziyaret ettiği URL'ler, her satırda bir tane. Yalnız DAST yönlendirmesi uygulanıyorsa okunur; yönlendirilen bir Projenin yalnız ziyaret edilenleri kapatmasını sağlar (bkz. Ziyaret kanıtıyla kapatma). |
| `content_index` | hayır | Bir dosya yüklemesi: taranan derlemenin kullandığı yapıtların dosya listeleri, güvenlik duyurusu içerik kontrolü için. JSON Lines, düz ya da gzip'li. Yalnız bu yüklemenin bildirdiği bulgular için okunur (bkz. İçerik dizini). |
| `build_id` | hayır | Pozitif bir tamsayı koşu numarası, örn. `$CI_PIPELINE_ID`. Aynı gündeki koşuları sıralar. Başka bir değer: **422**. |
| `commit_hash` | hayır | 7–64 onaltılık karakter. `build_id` ile birlikte, yeniden denenen bir yüklemenin tanınmasını sağlar (bkz. Tekrarlanan yüklemeler). |
| `branch_tag` | hayır | Yalnız kaydedilir. Dallar akışları **ayırmaz**; bunun için farklı bir `environment` kullanın. |
| `repository_url` | hayır | Deponun web adresi; yalnız http(s). Ortam'da yalnız henüz yoksa saklanır; aynı depo hiçbir şeyi değiştirmez. Farklı bir değer bildirilir ve Projenin sahibinin karara bağlaması için öneri olarak kaydedilir, hiçbir zaman yazılmaz. CI üreticisinin işleri bunu kimlik bilgisi (`kullanıcı:parola@`) olmadan gönderir. |
| `scan_scope` | `close_old_findings=true` ile Trivy | Bu koşuda etkin olan tarayıcılar, `trivy --scanners`'daki gibi: `vuln`, `secret`, `license`, `misconfig`, `rbac` (örn. `vuln,secret`; `trivy k8s`: `vuln,misconfig,secret,rbac`). Yalnız bu sınıfların bulguları kapatılır; `rbac` yanlış yapılandırmaları kapatır. Trivy raporu hangi tarayıcıların çalıştığını göstermez, bu yüzden v3 tahmin etmez: eksik ya da bilinmeyen değerler **422**'dir. Başka bir tarayıcıda gönderilirse: **422**. |
| `do_not_reactivate` | hayır | `true`, rapor yeniden içerse bile kapalı bulguları kapalı tutar. Varsayılan `false`. |
| `minimum_severity` | hayır | `info`, `low`, `medium`, `high`, `critical`. Daha düşük bulgular saklanmaz, ama yine de görülmüş sayılır (kapatılmazlar). |
| `version`, `tags` | hayır | Bilgi amaçlı; `tags` virgülle ayrılır. |
| `source_root` | hayır | Mutlak bir dizin, ör. `$CI_PROJECT_DIR`: tarayıcının çalıştığı checkout. Raporun kaynak dosya yollarının başından, tam yol parçaları üzerinden kaldırılır; bunu yalnız yolları okuyan tarayıcılar yapar (`Gosec Scanner`, `Bandit Scan`, `Semgrep JSON Report`, `SonarQube Scan`, her SARIF tarayıcısı, `Snyk Code Scan`). Başka bir tarayıcıda hiçbir şey değiştirmez ve bir uyarı bunu söyler. Göreli bir yol olduğu gibi kalır; dizinin dışındaki mutlak bir yol da olduğu gibi kalır ve `diagnostics`'te sayılır. Mutlak değilse, `.` ya da `..` parçası, bir kontrol karakteri içeriyorsa, 1024 karakteri aşıyorsa ya da dosya sisteminin kökü ise: **422**. |
| `scanner_version` | hayır | Tarayıcının kendi sürümü, ör. `0.74.0` (`trivy --version` yazdırır). Rapor kendi sürümünü taşımıyorsa (Trivy'nin JSON'u taşımaz) taramanın tarayıcı sürümü olarak saklanır ve tarama raporunda gösterilir. Raporun kendi taşıdığı sürüm her zaman önceliklidir. Harf, rakam ve `. _ + - ~ :`, en çok 50 karakter; başka her şey **422** ile reddedilir (`field`: `scanner_version`). |

**Alan uzunlukları.** Sınırından uzun bir değer, hiçbir şey yazılmadan önce **422** ile reddedilir (`field` alanı adını verir; yanıt değeri değil sınırı söyler): `product_name`, `project_name` ve `environment` 255 karakter, `test_title` 500, `service` 200, `branch_tag` ve `build_id` 150, `version` 100, `repository_url` 500 (kimlik bilgisi, sorgu dizesi ve parça kaldırıldıktan sonra ölçülür).

**Akış kimliği** = Ortam + tarayıcı + `test_title` + `service`. Bir bulgu yalnız aynı tarama akışına yapılan sonraki
bir yüklemeyle kapatılır. Bu dördünden herhangi birini değiştirirseniz yeni bir akış başlatmış olursunuz; eski akışın açık
bulguları bir daha hiç kapatılmaz. Bir CI şablonunu değiştirmeden önce ön kontrolü çalıştırın.

### Tarayıcılar (`scan_type`) {#scanners-scan_type}

Liste kapalıdır. Aşağıdakiler yerleşiktir; bir yönetici **Ayarlar › Ayrıştırıcılar › Tarayıcı kataloğu**
altında yenilerini ekleyebilir.

| `scan_type` | Kabul edilen diğer adlar | Bulguları kapatır |
|---|---|---|
| `Trivy Scan` | | evet, `scan_scope`'ta adı geçen sınıfları; `trivy k8s` raporu yalnız Trivy her kaynağı taradıysa, özet raporu ise hiçbir zaman (aşağıya bakın) |
| `Dependency Check Scan` | | evet |
| `Fortify Scan` | `Fortify`, `Fortify (FPR)` | evet |
| `Semgrep` | `Semgrep Scan`, `Semgrep SARIF` | evet |
| `Snyk Scan` | | evet |
| `ZAP Scan` | | evet |
| `CycloneDX SBOM` | | evet, BOM'da `vulnerabilities` bölümü varsa (boş bölüm temiz bir taramadır). JSON ya da XML, 1.4 ya da sonrası |
| `OSV Scan` | `OSV-Scanner` | evet |
| `Gitleaks Scan` | | yalnız raporda bulgu varsa |
| `Trufflehog Scan` | | hiçbir zaman |
| `Semgrep JSON Report` | | evet, Semgrep error düzeyinde bir hata bildirmedikçe |
| `Bandit Scan` | | evet, Bandit tarayamadığı bir dosya listelemedikçe |
| `Gosec Scanner` | | evet, bir paket derlenememiş olmadıkça (`Golang errors`) |
| `SonarQube Scan` | `SonarQube Scan detailed` | sonar-report JSON: evet. Web API dışa aktarımı: yalnız hem `issues` hem `hotspots` içeren tek sayfalık bir dosya |
| `Anchore Grype` | | evet, raporda grype'ın `descriptor`'ı varsa |
| `NPM Audit v7+ Scan` | | evet, raporda npm'in `metadata` özeti varsa |
| `pip-audit Scan` | | evet, en az bir bağımlılık denetlendiyse |
| `GitLab SAST Report` | | evet, `scan.status` `success` ise |
| `GitLab Dependency Scanning Report` | | evet, `scan.status` `success` ise |
| `GitLab Container Scan` | | evet, `scan.status` `success` ise |
| `GitLab Secret Detection Report` | | evet, `scan.status` `success` ise |
| `GitLab DAST Report` | | evet, `scan.status` `success` ise |
| `Checkov Scan` | | evet, Checkov ayrıştıramadığı dosyalar bildirmedikçe ya da hiçbir şey değerlendirmemiş olmadıkça |
| `KICS Scan` | | evet, KICS hiç dosya taramamış ya da başarısız dosyalar ya da sorgular listelemiş olmadıkça |
| `Nuclei Scan` | | hiçbir zaman: Nuclei çıktısında koşu kaydı yoktur |
| `Burp Scan` | | hiçbir zaman: XML dışa aktarımı bütün bir taramayı değil, dışa aktarım için seçilen issue'ları içerir |
| `Tenable Scan` | | evet, her ana makinede `HOST_END` varsa |
| `OpenVAS Parser` | `OpenVAS Parser v2` | evet, `scan_run_status` `Done` ise |
| `Snyk Code Scan` | | evet, Snyk Code bazı dosyaları ayrıştıramamış (koşunun coverage'ında `FAILED_PARSING`) ya da hiçbirini analiz etmemiş olmadıkça |

`scan_type=SARIF`, tarayıcıyı dosyadan alır: her run'ın `tool.driver.name` değeri kayıtlı bir tarayıcıya ait olmalıdır.
Farklı araçların run'larını içeren bir dosya reddedilir (her araç için ayrı bir dosya yükleyin); kayıtlı olmayan bir
driver, yönetici için yönergelerle reddedilir. Bir SARIF tarayıcısını doğrudan adlandırmak (`scan_type=Semgrep`),
dosyanın driver'ının onunla eşleşmesini gerektirir.

`CycloneDX SBOM`, CycloneDX **JSON ya da XML, sürüm 1.4 ya da sonrasını** okur. İki biçim aynı kimliklerle aynı
bulguları verir; bu yüzden bir akış, hiçbir şey yeniden oluşturmadan ya da kapatmadan birinden diğerine geçebilir.
Yalnız BOM'un `vulnerabilities` bölümü içe aktarılır ve bir zafiyetin her `affects` hedefi ayrı bir bulgudur; bu bölümü
olmayan bir BOM envanterdir ve hiçbir şeyi kapatmaz. XML, bir CycloneDX ad alanındaki
(`http://cyclonedx.org/schema/bom/1.N`) bir `<bom>` olmalıdır; zafiyetlerini
`http://cyclonedx.org/schema/ext/vulnerability/1.0` uzantısında taşıyan CycloneDX 1.2/1.3 XML reddedilir (**422**:
CycloneDX 1.4 ya da sonrasını dışa aktarın).

`SonarQube Scan` yalnız JSON okur: kaydedilmiş bir `/api/issues/search` ve/veya `/api/hotspots/search` yanıtı ya da
sonar-report (`--save-report-json`) dışa aktarımı. Açık VULNERABILITY issue'larını ve açık güvenlik hotspot'larını içe
aktarır; BUG ve CODE_SMELL issue'ları, çözülmüş issue'lar ve incelenmiş hotspot'lar atlanır ve `diagnostics`'te sayılır.
Her açık issue kendi başına bir bulgudur; bu yüzden `SonarQube Scan detailed` (DefectDojo'nun buna verdiği ad) aynı
tarayıcıdır.

`Gosec Scanner`, gosec'in yazdığı dosya yollarını saklar ve gosec mutlak yollar yazar (onu çalıştıran makinenin
checkout dizini). Bir bulgunun kimliği yolunu içerir; bu yüzden checkout dizinini `source_root` olarak gönderin (GitLab
CI'da `$CI_PROJECT_DIR`), gosec'i sabit bir dizinden çalıştırın ya da yüklemeden önce yolları depoya göreli yapın; yoksa
değişen bir derleme dizini her bulguyu yeniden oluşturur. `source_root`, dizini yüklemeden önce silmekle aynı yolları,
dolayısıyla aynı bulguları verir; önceden göreli yapılmış bir rapor da alanla ya da alansız aynı okunur.
CI üreticisinin Gosec işleri bunu yapar: raporu gosec'in yazdığı gibi yükler ve CI sisteminin checkout dizinini
(`$CI_PROJECT_DIR`, `$GITHUB_WORKSPACE`, `$BUILD_SOURCESDIRECTORY`, `$WORKSPACE`; iş gosec'i bir kapsayıcıda çalıştırıyorsa
kapsayıcının çalışma dizini) `source_root` olarak gönderir. Bu değişiklikten önce üretilmiş bir pipeline raporu `sed` ile
yeniden yazıyordu; çalışmaya devam eder ve yeniden üretildikten sonraki ilk yüklemesi yeni koşu sayılır (bkz.
Tekrarlanan yüklemeler), bulgular aynıdır.

`Snyk Code Scan`, `snyk code test --sarif` çıktısını okur. Her run'ın `tool.driver.name` değeri `SnykCode` olmalıdır;
bu driver'a sahip bir SARIF dosyası `scan_type=SARIF` olarak gönderilirse bu tarayıcıya gider, başka bir aracın SARIF'i
reddedilir (**422**), `Snyk Scan` (Snyk Open Source) olarak gönderilen Snyk Code çıktısı da reddedilir. Önem derecesi
SARIF `level` değeridir (`error` Yüksek, `warning` Orta, `note` Düşük); Snyk'in öncelik puanı, etkenleri ve veri akışı
uzunluğu açıklamadadır. Bulgu, satırı değil Snyk'in kendi kimliğidir (`identity`, yoksa `snyk/asset/finding/v1`, yoksa
parmak izi `0`); bu yüzden yeri değişen bir satır aynı bulgudur. Snyk'in yok sayıldı diye bildirdiği bir sonuç
(`--include-ignores`) bastırmasını taşır ve **yanlış pozitif** olarak içe aktarılır (bkz. aşağıda "SARIF
`suppressions`"): yok sayma kategorisi, bitiş tarihi ve yok sayan kişinin adı gerekçede yer alır, e-posta hiçbir zaman
saklanmaz. Snyk'in bazı dosyaları ayrıştıramadığı bir rapor okunur, ama hiçbir şeyi kapatmaz.

`Tenable Scan` `.nessus` XML dışa aktarımını, `OpenVAS Parser` Greenbone XML raporunu okur; ikisi de aracın CSV dışa
aktarımını okumaz. `Nuclei Scan` JSON Lines (`-jsonl`) ya da JSON dizisi dışa aktarımını (`-json-export`) okur; boş bir
dosya Nuclei'nin temiz koşusudur ve kabul edilir, ama hiçbir şeyi kapatmaz. `Burp Scan`, Burp'ün "Report issues" XML
dışa aktarımını okur.

Tarayıcı kataloğunun sakladığı biçimiyle (`unique_id_from_tool`) birkaç kimlik:

- `Snyk Scan`: `<Snyk id>|<package>@<version>|<target file>`. İki projedeki ya da bir paketin iki sürümündeki aynı
  Snyk duyurusu iki bulgudur; birden çok bağımlılık yoluyla ulaşılan aynı paket tek bulgudur.
- `CycloneDX SBOM` (JSON ve XML'de aynı): `<vulnerability id>|<component>@<version>`, etkilenen bileşen başına bir bulgu.
  `cve` yalnız bir CVE kimliği taşır (zafiyet kimliğinden; kimlik bir OSS Index UUID'si ya da GHSA ise `references`'tan).
- `Snyk Code Scan`: `snyk-identity:<id>`, `snyk-asset:<id>` ya da `fp0:<fingerprint>`; Snyk'in sonuç için yazdığı ilki (bu
  sırayla); hiçbirini yazmadıysa `loc:<rule>|<file>|<line>`. Yalnız bu son biçim satırı izler. Tek satırda tek parmak
  iziyle iki sonuç tek bulgudur.
- SARIF (`SARIF`, `Semgrep`): kendi `level`'ı olmayan bir sonuç, SARIF standardının dediği gibi kuralının
  `defaultConfiguration.level` değerini alır; `kind` değeri `pass` ya da `notApplicable` olan sonuçlar bulgu değildir.

**Özel tarayıcılar.** Yerleşik olmayan bir tarayıcı, raporlarından biriyle ayrıştırıcı oluşturucudan eklenebilir
(**Ayarlar › Ayrıştırıcılar › Özel ayrıştırıcı oluştur**; yöneticiler ve güvenlik ekibi için;
`docs/custom-parsers.md`'ye bakın). Etkinleştirmek katalog kaydını oluşturur; böylece `scan_type=<ayrıştırıcı adı>` ya da
orada verilen bir takma ad v3'te ve v2'de hemen içe aktarılır ve ön kontrol onu çözer. Özel bir ayrıştırıcı,
`close_old_findings` ve `scan_scope` ne derse desin hiçbir bulguyu kapatmaz: bitmiş bir koşuyu yarım kalmış olandan
ayıramaz. Bir tanımın okuyamadığı biçim (Fortify FPR gibi bir arşiv, ikili bir rapor, birbirine başvuran tablolara
dağılmış bulgular) kodla yazılmış bir ayrıştırıcı ister; oluşturucu bunun için bir istek dışa aktarır, istek raporun
yapısını taşır, raporun kendisini hiçbir zaman taşımaz.

### Trivy Kubernetes raporları (`trivy k8s`) {#trivy-kubernetes-reports-trivy-k8s}

`Trivy Scan`, bütün bir cluster'ın raporu olan `trivy k8s --format json` çıktısını da, Trivy'nin yazdığı üç biçimde
okur: `Resources` (0.42 ve sonrası, `--report all`, varsayılan), `Findings` (`--report summary`) ve 0.41'e kadar
`Vulnerabilities` ile `Misconfigurations`. Zafiyetler, gizli bilgiler ve yanlış yapılandırmalar bir imaj raporundaki
gibi okunur; RBAC bulguları (Role'ler, ClusterRole'ler) ve node denetimleri (`NodeInfo`) yanlış yapılandırmadır.

- **Bulgular nereye gider.** Cluster başına bir Proje, örn. `platform-<cluster>`, `environment` olarak cluster adı.
  Her bulgu kaynağını adlandırır: `file_path` `<namespace>/<kind>/<name>` biçimindedir (ClusterRole ya da node gibi
  cluster kapsamlı bir kaynak için `<kind>/<name>`), etiketlere `k8s`, `k8s-namespace:<namespace>` ve
  `k8s-kind:<kind>` eklenir; böylece bir namespace süzülebilir. Açıklama cluster'ı, taranan hedefi (imaj ya da
  içindeki dosya) ve imaj digest'ini adlandırır. Her namespace'i kendi uygulamasının Projesine göndermek henüz mümkün
  değil.
- **Kimlik.** `k8s|<namespace>/<kind>/<name>|` ve ardından bulguyu kaynak üzerinde tanımlayan şey: bir zafiyet ya da
  gizli bilgi için imaj raporunun kimliği (imaj, etiketi olmadan; böylece aynı imajın yeni bir etiketi aynı bulgudur),
  kaynağın manifestindeki bir yanlış yapılandırma için denetim kimliği. İki iş yükünün çalıştırdığı bir imaj her iş
  yüküne kendi bulgusunu verir. Cluster adı kimliğin parçası değildir: Ortam zaten cluster'dır ve yeniden adlandırılan
  bir kube context'i her bulguyu yeniden oluşturmaz. Bir iş yükünün iki kapsayıcısında başarısız olan tek denetim tek
  bulgudur.
- **Kapatma.** Yalnız Trivy'nin her kaynağı taradığı bir koşunun `--report all` raporu bulguları kapatır. Tarayamadığı
  bir kaynak (`Error`, örn. çekemediği bir imaj) yüklemenin hiçbir şeyi kapatmamasına yol açar; `diagnostics` bunlardan
  en çok beşini adlandırır. Özet raporu hiçbir şey bulmadığı her kaynağı dışarıda bırakır; bu yüzden okunur ama hiçbir
  zaman hiçbir şeyi kapatmaz. Hiç kaynak listelemeyen bir rapor da hiçbir şeyi kapatmaz. Neyi kapatabileceği
  gönderdiğiniz `scan_scope`'tur; böyle bir gereksinimi olmayan API v2 raporu kendisi okur ve bir cluster raporu
  zafiyetleri yalnız bir kaynağın imaj sonucu varsa üstlenir (`--skip-images` koşusu hiçbirini kapatmaz).
- **Kendi akışı.** Cluster taramasına kendi `test_title`'ını (ve `service`'ini) verin: bir imaj raporu ile bir cluster
  raporu aynı zafiyeti farklı tanımlar; tek akışta her biri diğerinin bulgularını kapatırdı. `scan_scope`'u koşunun
  `--scanners` değeri olarak gönderin: Trivy'nin varsayılanı için `vuln,misconfig,secret,rbac`.
- **Değişen adlar.** Trivy, bir iş yükünün sahip olduğu Pod'ları, ReplicaSet'leri ve Job'ları atlar; böylece bulgular
  iş yükünün kararlı adında kalır. `--include-kinds` ya da `--exclude-kinds` bunu kapatır: Pod'ların ve ReplicaSet'lerin
  üretilen adları o zaman her rollout'ta değişir ve bulguları her seferinde kapatılıp yeniden oluşturulur. Bir taramayı
  bunun yerine `--include-namespaces` ya da `--exclude-namespaces` ile daraltın.
- **Boyut.** Büyük bir cluster'ın raporu yüzlerce MB olabilir ve içe aktarma raporu `SCAN_IMPORT_MAX_BYTES`'a kadar
  bütün olarak okur. Böyle bir cluster'ı namespace'e göre bölün, her parça için bir `service`.

Bir GitLab CI taslağı: tarama job'ı cluster'ı, salt okunur bir servis hesabının kubeconfig'i üzerinden okur; kubeconfig,
`KUBECONFIG` adlı, File türünde, masked ve protected bir CI/CD değişkeninde tutulur; API token'ını yalnız yükleme job'ı
görür. `trivy k8s` için üretilmiş bir tarif yoktur.

```yaml
secops-trivy-k8s-scan:
  stage: test
  image:
    name: 'aquasec/trivy:0.74.0@sha256:62b1e65e8869bc4b4c6aa4fa2b21595256c7c2f6018a9d9ad61caf87187c1969'
    entrypoint: [""]
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  script:
    # --report all is the default; a summary report closes nothing. Keep --scanners and scan_scope the same.
    - trivy k8s --scanners vuln,misconfig,secret,rbac --report all --format json --output trivy-k8s.json
  artifacts:
    expire_in: 1 day
    paths:
      - 'trivy-k8s.json'

secops-trivy-k8s-upload:
  stage: test
  image:
    name: 'curlimages/curl:8.22.0@sha256:58adaa4e8dca9c988bae2aba4ab3434a0bb2da16bbe3f92dec39ec7785166777'
    entrypoint: [""]
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  needs:
    - job: secops-trivy-k8s-scan
      artifacts: true
  script:
    - |
      set -eu
      : "${SECOPS_API_TOKEN:?Set SECOPS_API_TOKEN to an API token with the import scope.}"
      printf 'Authorization: Token %s\n' "$SECOPS_API_TOKEN" | curl --fail-with-body -sS -H @- \
        --form-string 'product_name=platform' \
        --form-string 'project_name=platform-prod-eu' \
        --form-string 'environment=prod-eu' \
        --form-string 'scan_type=Trivy Scan' \
        --form-string 'test_title=Trivy Kubernetes Scan' \
        --form-string 'service=prod-eu' \
        --form-string 'close_old_findings=true' \
        --form-string 'scan_scope=vuln,misconfig,secret,rbac' \
        --form-string "build_id=${CI_PIPELINE_ID}" \
        --form-string "commit_hash=${CI_COMMIT_SHA}" \
        -F 'file=@trivy-k8s.json' \
        "${SECOPS_URL%/}/api/v3/import-scan/"
```

İlk yüklemeden önce aynı alanları ön kontrole gönderin (bkz. Herhangi bir kabuktan yükleme): `would_create.stream`
yalnız gerçekten yeni bir akış için `true` olmalıdır.

### Bilinen sınırlamalar {#known-limitations}

Bu girdiler bilerek reddedilir ya da kısmen okunur; her biri sonraki bir çalışmanın adayıdır.

| Girdi | Ne olur |
|---|---|
| `trivy k8s --format json` (cluster raporu) | Okunur (PARSE-12), üç biçimde de; yukarıda Trivy Kubernetes raporlarına bakın. Özet raporu (`--report summary`) ve Trivy'nin tarayamadığı bir kaynak içeren rapor hiçbir şeyi kapatmaz. Trivy'nin her zaman yazdığı `ClusterName` olmayan bir cluster raporu reddedilir (**422**). |
| Trivy `Status` (`not_affected`, `fixed`, `will_not_fix`, …) | Okunmaz: rapordaki her zafiyet açık olarak içe aktarılır. |
| Temiz bir koşu için `null` yazan 0.20 öncesi Trivy | Reddedilir (**422**). |
| Gitleaks 7 raporları (`rule`, `offender`, …) | Reddedilir (**422**); yalnız Gitleaks 8 JSON okunur. |
| CycloneDX 1.2/1.3 XML (zafiyetler `ext/vulnerability` uzantısında) | Reddedilir (**422**, "CycloneDX 1.2/1.3 vulnerability extension is not read; export CycloneDX 1.4 or later"). |
| CycloneDX `analysis` (VEX), bileşen içinde bileşenler, `metadata/component` | JSON'da da XML'de de okunmaz: BOM'un `not_affected` olarak işaretlediği bir zafiyet açık olarak içe aktarılır ve iç içe bir bileşeni adlandıran bir zafiyetin bileşeni olmaz. |
| SARIF `suppressions` | Okunur (PARSE-08). Kabul edilmiş bir bastırması olan sonuç (`inSource` ya da `external`, durum `accepted` ya da boş), "Scanner suppression" ile ve araç, tür, durum ve gerekçe açıklaması gerekçesi olarak, **yanlış pozitif** olarak içe aktarılır; bastırmanın olmadığı sonraki bir rapor onu yeniden açar. Bir kişinin yanlış pozitifi ya da risk kabulü hiçbir zaman değiştirilmez ve bir kişinin yeniden açtığı bulgu yeniden kapatılmaz. Eski bulguları kapatmanın giderildi olarak kapattığı ve bastırılmış olarak gelen bir bulgu yanlış pozitif olarak biter ve `reactivated` değil `untouched` sayılır: geri gelmemiştir. `underReview`, `rejected` ya da bilinmeyen bir durum: açık olarak, `suppression:*` etiketiyle içe aktarılır. İçe aktarmanın `diagnostics`'i bunları sayar. |
| Gosec `#nosec`, Semgrep JSON `is_ignored`, Checkov `skipped_checks` | Okunur (PARSE-08, parça 2), yukarıdaki SARIF satırıyla aynı kuralla: sonuç, araç, tür ve geliştiricinin gerekçesiyle (Checkov'un `suppress_comment`'i, gosec'in `justification`'ı) **yanlış pozitif** olarak içe aktarılır ve sonraki bir rapor bastırmayı artık taşımadığında yeniden açılır; kimlikler değişmez. Yalnız aracın yazdığı okunabilir. **Checkov** `skipped_checks`'i varsayılan olarak yazar (`--quiet` ile yazmaz). **gosec** bastırılmış bir sorunu yalnız `-track-suppressions` ile listeler (2.9.4 ve sonrası; `-show-ignored` tek başına `nosec: true` yazar, gerekçe yazmaz); varsayılan çıktısı bunu dışarıda bırakır. **Semgrep**'in varsayılan `--json` çıktısı `nosemgrep` eşleşmelerini dışarıda bırakır; `--disable-nosem` onları tutar ve Semgrep 1.95.0 bunları `is_ignored: true` ile işaretler, ama 1.178.0 böyle bir alan yazmaz; bu yüzden okunmalarını istiyorsanız Semgrep'in SARIF'ini yükleyin (`scan_type=Semgrep`). Sonuçları dışarıda bırakan bir rapor onları bastırmaz: açık olan bir bulgu, eskiden olduğu gibi, eski bulguları kapatmayla giderildi olarak kapatılır. İçe aktarmanın `diagnostics`'i bunları sayar. |
| Hiç önem derecesi olmayan OSV duyuruları | Orta olarak okunur. |
| OSV diğer kimlikleri (tek kusur için bir GHSA ve bir PYSEC) | İki bulgu, duyuru başına bir tane. |

## Yanıt {#response}

Kabul edilen bir yükleme için `201` (hiçbir şey kapatılmadığında da; `close`'u okuyun), dosya o tarayıcının raporu
değilse `422` (hiçbir şey yazılmaz).

```json
{
  "import_id": 812, "test_id": 3301,
  "product_id": 4, "project_id": 94, "environment_id": 163,
  "scanner": "Trivy Scan",
  "stream": {"label": "Trivy Container Scan / billing-api", "test_title": "Trivy Container Scan",
             "service": "billing-api", "branch_tag": "main"},
  "created": {"project": false, "environment": false, "stream": false,
              "first_stream_in_environment": false, "first_stream_of_scan_type": false},
  "scan_status": "ok",
  "diagnostics": null,
  "run_ordering": "build_id",
  "close": {"requested": true, "performed": true, "closed": 3, "skipped_reason": null},
  "statistics": {"new": 1, "reactivated": 0, "untouched": 40,
                 "before": {"total": 44, "critical": 2, "high": 9, "medium": 30, "low": 3, "info": 0},
                 "after":  {"total": 42, "critical": 2, "high": 8, "medium": 29, "low": 3, "info": 0}},
  "idempotent_replay": false,
  "warnings": [],
  "routing": {"applied": false}
}
```

| Alan | Nasıl okunmalı |
|---|---|
| `stream.label` | Gösterim için `title / service / branch`. Başlığı olmayan bir akış `(untitled)` olarak görünür; her API değeri gibi, token'ın kullanıcısı hangi dili seçmiş olursa olsun İngilizcedir. |
| `created.stream` | Bir akışın ilk yüklemesinde `true`. Sonraki herhangi bir yüklemede bir akış alanının değiştiği anlamına gelir. Bir tekrar (`idempotent_replay: true`) hiçbir şey oluşturmamıştır: her `created` bayrağı `false`'tur. |
| `created.first_stream_in_environment` | `true` yalnızca bu yükleme bir akış oluşturduysa ve Environment'ta ondan önce başka hiçbir akışın testi ya da yüklemesi yoksa. Yeni oluşan bir Environment'ın ilk akışı beklenen bir durumdur, kayma değildir; CI şablonu `created.stream` ile birlikte bunu `true` görünce sorun saymaz. Bir tekrarda `false`'tur. |
| `created.first_stream_of_scan_type` | `true` yalnızca bu yükleme bir akış oluşturduysa ve Environment'ta ondan önce aynı tarayıcının hiçbir akışı yoksa. CI şablonunun yeni eklediği bir tarayıcının ilk yüklemesi, var olan bir Environment'ta yeni bir akış oluşturur: bu beklenen bir durumdur, kayma değildir; şablon `created.stream` ile birlikte bunu `true` görünce sorun saymaz. Environment'ta zaten bulunan bir tarayıcının kaymış akışı (yeni `test_title`, `service` ya da dal) bunu `false` bırakır. `created.first_stream_in_environment` `true` ise bu da her zaman `true`'dur. Bir tekrarda `false`'tur. Eski bir sunucu bunu göndermez. |
| `scan_status` | `ok`: tam rapor. `incomplete` / `unknown`: saklanır, ama hiçbir şeyi kapatamaz. |
| `run_ordering` | `build_id` ya da `arrival`. Hiç `build_id` göndermeyen bir akış varışa göre sıralanır; böylece aynı gün yapılan yeniden tarama yine kapatır. İkisini karıştıran bir akış o gün kapatmayı reddeder. |
| `close.skipped_reason` | Neden hiçbir şeyin kapatılmadığı: `not_requested`, `report_format_invalid`, `report_incomplete: …`, `run_superseded: …` (daha yeni bir koşu çoktan geldi), `run_unknown: …` (sıra belirlenemiyor). |
| `statistics.before/after` | Projenin açık bulguları, panelin saydığı gibi sayılmış. |
| `idempotent_replay` | Aynı commit, derleme, dosya ve seçenekler daha önce yüklenmiş; önceki içe aktarma döndürülür (aynı `import_id`) ve hiçbir şey değişmez, bu yüzden `created`'ın tümü `false`'tur. Yeniden denenen bir CI job'ı buraya düşer. |
| `routing` | Ürün'ün DAST yönlendirme kuralları yoksa ya da tarayıcı bir DAST tarayıcısı değilse `{"applied": false}`; varsa bulguların nereye gittiği (bkz. DAST yönlendirmesi). Diğer her alan yalnız yüklenen Projenin içe aktarmasını anlatır. |

### Hatalar {#errors}

Hata gövdeleri `detail` ve `scan_status: "rejected"` taşır; yardımcı olduğu yerde `field`, `suggestions`,
`missing_fields`, `unknown_fields` ya da `accepted` da.

| Durum | Ne zaman |
|---|---|
| `400` | Bilinmeyen bir alan (en yakın geçerli alan adlandırılır), eksik bir zorunlu alan ya da dosya yüklemesi yerine metin olarak gönderilmiş rapor (curl'de `-F file=@report.json`, `@` ile); `visited_urls` ve `content_index` için de aynısı. |
| `401` | Token yok ya da geçerli değil. |
| `403` | Token'ın `import` scope'u yok ya da Proje politika gereği tarama alımının dışında. Lisans gerektiren ve geçerli lisansı olmayan bir kurulum her API çağrısına `{"error": "licence_not_valid", "reason": "<durum>", "message": "<cümle>"}` gövdesiyle `403` döner; o kurulumun ürettiği CI betikleri nedeni ve mesajı yazdırır ve işi başarısız bırakır. |
| `409` | Proje başka bir Ürün'e bağlı. Arayüzden taşıyın, sonra yeniden çalıştırın. |
| `422` | Hatalı biçimlendirilmiş bir değer (boolean, önem derecesi, `build_id`, `commit_hash`, `scan_scope`, `source_root`: `field` onu adlandırır), bilinmeyen bir Ürün ya da tarayıcı, içe aktarma sınırından (`SCAN_IMPORT_MAX_BYTES`, Ayarlar → Taramalar) büyük bir rapor ya da bir sınırı aşan ya da içerik dizini olarak okunamayan bir `content_index` (bkz. İçerik dizini; hiçbir şey içe aktarılmaz). Ayrıca o tarayıcının raporu olmayan bir dosya: o zaman gövde `detail` içeren içe aktarma yanıtıdır, hiçbir şey içe aktarılmamış ve hiçbir şey kapatılmamıştır. |
| `429` | Tek adresten çok sayıda başarısız kimlik doğrulama; bekleyip yeniden deneyin. |
| `500` | Beklenmeyen hata. Gövde, bir yöneticiye iletilecek bir `correlation_id` taşır. |

## Tekrarlanan yüklemeler (idempotency) {#idempotency}

`commit_hash` ve `build_id`'nin **ikisini de** gönderin; yeniden denenen bir yükleme tanınır: aynı Ortam, tarayıcı,
`test_title`, `service`, `branch_tag`, commit, derleme, dosya (SHA-256) ve seçenekler (`minimum_severity`,
`close_old_findings`, `do_not_reactivate`, `scan_scope`) önceki içe aktarmayı `idempotent_replay: true` ile döndürür
ve hiçbir şey değişmez. İkisinden yalnız biriyle ya da hiçbiri olmadan yeniden deneme, yeni bir koşu olarak yeniden içe
aktarılır. Gönderildiğinde `content_index` dosyası da bu kimliğin parçasıdır (gönderildiği haliyle SHA-256'sı): aynı
dosya yeniden gelirse tekrardır, başka bir dosya yeni bir içe aktarmadır. Dosya yoksa kimlik her zaman olduğu gibidir.
`source_root` da böyle çalışır: gönderildiğinde kimliğin parçasıdır (`/builds/app` ile `/builds/app/` tek bir köktür);
aynı yükleme başka bir kökle ya da kök olmadan yeni bir içe aktarmadır.

## DAST yönlendirmesi {#dast-routing}

Bir DAST taraması tek bir URL'ye karşı çalışır ve tek bir URL birden çok servisin önünde olabilir. Bir Ürün'ün
yönlendirme kuralları (ana makine + yol öneki → Proje), bir DAST yüklemesinin (`ZAP Scan`, `GitLab DAST Report`,
`Nuclei Scan`, `Burp Scan`) her bulgusunu URL'sinin sahibi olan Projeye gönderir. Yalnız ana makine temelli altyapı
tarayıcıları (`Tenable Scan`, `OpenVAS Parser`) yönlendirilmez. Kural yoksa hiçbir şey değişmez ve yanıt
`"routing": {"applied": false}` der.

- En uzun eşleşen önek kazanır. Bir önek yalnız kendi alt ağacını kapsar: `/api/billing`, `/api/billing/7`'yi alır,
  `/api/billingx`'i hiçbir zaman almaz. Ana makine küçük harfle ve 80/443 atılarak karşılaştırılır; sorgu ve parça yok
  sayılır.
- Yönlendirilen bir bulgu, hedef Projenin `environment` ile aynı adlı Ortam'ına (yoksa oluşturulur), bu yüklemenin
  `test_title`, `service` ve `branch_tag`'i altında içe aktarılır. Sonraki yükleme aynı akışlara düşer.
- Hiçbir kuralın almadığı bulgu `project_name`'de kalır ve `routing.unrouted`'da nedenine göre sayılır:
  `no_matching_rule`, `no_url` ya da `target_excluded` (hedef Proje tarama alımının dışında).
- Projelere ya da portföylere kapsamlanmış bir token yalnız içe aktarma yapabildiği Projelere yönlendirir. Kuralı
  başka bir Projeyi adlandıran bir bulgu `project_name`'de kalır ve `token_scope` olarak sayılır. Böyle bir token'a
  hangi Projelerin kapsamı dışında olduğu söylenmez: `targets`'tan çıkarılırlar (adları, kimlikleri ya da kuralları
  yoktur) ve içe aktarma yanıtında, önceki bir yüklemenin tekrarında ve ön kontrolde aynı şekilde `outside_token_scope`'ta
  sayılırlar. Bu alan yalnız kapsamlı bir token için vardır (kuralların gönderdiği her Proje kapsamındaysa `0`). Tüm
  projeler token'ları ve paylaşılan anahtar her kuralın Projesine yönlendirir, her hedefi listeler ve
  `outside_token_scope` taşımaz.
- **Temiz bir önek hiçbir şeyi kapatmaz.** Bir hedef Proje yalnız raporda kuralları altında bulgu varsa içe aktarılır;
  yoksa `"skipped": "no_findings_under_prefix"` ile listelenir ve içinde hiçbir şey kapatılmaz. Orada bulgusu olmayan
  bir rapor, tarayıcının öneki ziyaret ettiğini göstermemiştir.
- **Sonradan eklenen bir kural geçmişi taşımaz.** Önceki bir yüklemenin `project_name`'de bıraktığı bulgular,
  `close_old_findings=true` ile yapılan sonraki yüklemede orada kapanır (bu akış onları artık içermez) ve hedef Projede
  notları, triyajı ve tarihleri olmadan yeni bulgu olarak açılır.
- Bir yüklemenin tüm akışları tek transaction'da yazılır: bir hata hiçbirini yazmaz. Bir tekrar, ilk yüklemenin
  `routing`'ini döndürür ve hiçbir şey yazmaz.
- `skipped` yeni değerler kazanabilir: bilmediğiniz bir değeri "atlandı" olarak ele alın. Kapsamlı bir token orada
  hiçbir zaman `token_scope` okumaz (bkz. `outside_token_scope`); tüm projeler token'ı, kapsamlı bir token'ın
  yüklemesinin tekrarında okuyabilir.

```json
"routing": {
  "applied": true,
  "targets": [
    {"project": "shop-billing", "project_id": 12, "environment": "prod", "environment_id": 40,
     "import_id": 901, "test_id": 777, "rules": [{"host": "app.example.com", "path_prefix": "/api/billing"}],
     "new": 3, "reactivated": 0, "untouched": 5, "closed": 1, "close_skipped_reason": null,
     "created": {"environment": false, "stream": false}},
    {"project": "shop-users", "project_id": 9, "environment": "prod", "skipped": "no_findings_under_prefix"}
  ],
  "unrouted": {"count": 2, "reasons": {"no_matching_rule": 2}}
}
```

Bir hedefin `import_id`'si o Projenin ayrı bir içe aktarmasıdır; bulguları bu yanıtın `statistics`'inde değil, hedef
Projenin istatistiklerindedir.

Aynı yüklemenin, yalnız yüklenen Projeye (`project_name`) kapsamlanmış ve `shop-billing` ya da `shop-users` üzerinde
yetkisi olmayan bir token'la hali. Onların sayısını okur, onları tanımlayan hiçbir şeyi okumaz; kurallarının alacağı
bulgular `project_name`'de kalır ve `token_scope` altında sayılır:

```json
"routing": {
  "applied": true,
  "targets": [],
  "outside_token_scope": 2,
  "unrouted": {"count": 5, "reasons": {"no_matching_rule": 2, "token_scope": 3}}
}
```

### Ziyaret kanıtıyla kapatma {#closing-with-visit-evidence}

Kanıt olmadan, yönlendirilen bir Projenin akışı yalnız raporda kuralları altında bulgu varsa içe aktarılır ve o zaman,
her yükleme gibi, raporun orada artık listelemediği her şeyi kapatır. Bu yüzden bir önek altındaki tek bir bulgu,
taramanın hiç ulaşmadığı sayfalar dahil bütün önekin kapanmasına yol açar. Taramanın neyi ziyaret ettiğinin kanıtını
gönderin; yönlendirilen Proje yalnız onu kapatır:

- Bir bulgu yalnız tarama URL'sini ziyaret ettiyse ve rapor onu artık listelemiyorsa kapanır. Diğerleri açık kalır ve,
  kullanılabilir URL'si olmayan bir bulgu dahil, `kept_open.url_not_visited`'da sayılır.
- Bu raporda bulgusu olmayan bir Proje, tarama kuralları altındaki bir URL'yi ziyaret ettiyse ve Projede bu akış zaten
  varsa yine de, boş olarak, içe aktarılır; taramanın orada temiz bulduğu kapanır. Aksi halde atlanır:
  `prefix_not_visited` (kuralları altında hiçbir şey ziyaret edilmedi) ya da `nothing_to_close` (böyle bir akış henüz
  yok; hiçbir şey oluşturulmaz).
- URL'ler ana makine (küçük harf, varsayılan port olmadan) ve yola (sorgu, parça ya da sondaki `/` olmadan) göre
  karşılaştırılır. Yöntem fark etmez.
- Kanıt yalnız bitmiş bir koşunun raporundan, yalnız `close_old_findings=true` ile ve yalnız yönlendirilen Projeler için
  sayılır: `project_name` her zaman olduğu gibi kapatır. Farklı bir `visited_urls` dosyasıyla tekrar yeni bir yüklemedir.
- 100.000'den çok farklı URL: liste kesilir, `visit_evidence.truncated` `true` olur ve bir uyarı bunu söyler. Kesimin
  ötesindeki bir URL ziyaret edilmemiş sayılır; bulguları açık kalır.

Kanıt nereden gelir:

- **GitLab DAST:** raporun kendi `scan.scanned_resources`'ı. Gönderilecek başka bir şey yok.
- **ZAP:** raporları yalnız uyarıları (alert) listeler; bu yüzden Automation Framework'ünün ziyaret ettiği URL'leri
  ikinci bir dosya olarak gönderin. Tarama job'larından sonra bir `export` job'ı ekleyin:

  ```yaml
    - type: export
      parameters:
        type: url            # one URL a line
        source: history      # every request this ZAP session made
        fileName: /zap/wrk/zap-urls.txt
  ```

  ve raporla birlikte gönderin: `-F 'file=@zap.xml' -F 'visited_urls=@zap-urls.txt'`. `source: history` ZAP
  oturumunun her isteğini listeler; her taramayı yeni bir ZAP'ta çalıştırın (bir CI job'ının yaptığı gibi), yoksa
  önceki bir koşunun URL'leri de ziyaret edilmiş sayılır.

  Bu servisin ürettiği ZAP CI betiği, `export` job'ı çalıştıramayan `zap-baseline.py`'yi çalıştırır; bu yüzden ZAP'a,
  ZAP kapanmadan önce aynı listeyi raporun yanına `zap-urls.txt` olarak yazan bir tarama kancası (`--hook`) verir.
  Betikler dosyayı yalnız oradaysa gönderir: hiç yazmayan bir imaj ya da koşuyla yükleme, eskiden olduğu gibi kanıtsız
  gider.
- Burp ve Nuclei raporları, kanıtlı ya da kanıtsız, hiçbir zaman bulgu kapatmaz.

`routing.visit_evidence` kanıtın neyi kapsadığını söyler (`urls` = `targets` + `origin` + `unmatched`); içe aktarılan
her hedefin `visit_evidence.urls` ve `kept_open` değeri vardır. Kullanılmayan bir `visited_urls` dosyası (yönlendirme
yok, bitmemiş bir rapor ya da kendi listesi olan bir rapor) `warnings`'te adlandırılır.

## İçerik dizini {#content-index}

Güvenlik duyurusu içerik kontrolü (Ayarlar → Güvenlik duyurusu), işaretlenen bir yapıtın bir duyurunun adlandırdığı
kodu taşıyıp taşımadığını, yapıtların dosya listelerini karşılaştırarak söyler. İnternet erişimi olmayan bir panelin bu
listeleri yerelde bulması gerekir. Uygulamayı derleyen CI job'ının yapıtları elinin altındadır (Maven ya da Gradle
önbelleği, site-packages, `node_modules`) ve listelerini raporla birlikte gönderebilir:
`-F 'content_index=@content-index.jsonl.gz'`.

Dosya JSON Lines'tır, düz ya da gzip'li, her satırda bir yapıt sürümü:

```json
{"ecosystem": "maven", "package": "io.netty:netty-codec-http", "version": "4.1.132.Final", "entries": ["META-INF/MANIFEST.MF", "io/netty/handler/codec/http/HttpObjectDecoder.class"]}
```

| Anahtar | Anlamı |
|---|---|
| `ecosystem` | `maven`, `pypi` ya da `npm`. |
| `package` | Maven `group:artifact`; PyPI ya da npm adı. PyPI adları PEP 503'e göre normalleştirilerek karşılaştırılır. |
| `version` | Raporun adlandırdığı sürüm, aynen. |
| `sha256` | İsteğe bağlı: job bir arşiv okuduysa arşivin digest'i. |
| `entries` | Arşivin dosya adları, oldukları gibi: jar'ın `unzip -Z1` çıktısı, kurulu bir paketin `RECORD`'unun yol sütunu, bir npm tarball'ının adları (`package/index.js`; `package/` ile başlamayan bir ad paketin dizinine göreli okunur). Panel, kontrolün karşılaştırdığını tutar: `.class` dosyaları, Python modülleri, her npm dosyası. |

- **Ne listelenir.** Raporun adlandırdığı paketlerin yapıtları ve yalnız job'ın bulabildikleri: bulamadığı birini
  girdisiz göndermektense dışarıda bırakın. Bir satırdaki diğer anahtarlar yok sayılır.
- **Nasıl üretilir.** Scan-runner imajındaki `runner.py content-index --report <report> --output content-index.jsonl.gz`
  bu dosyayı, raporun adlandırdığı paketler için derlemenin önbelleklerinden yazar (Maven ve Gradle önbellekleri,
  kurulu bir paketin `RECORD`'u, `bundleDependencies`'iyle `node_modules`; bkz. `scan-runner/README.md`) ve hiçbirini
  bulamazsa dosya yazmaz. Üretilen CI pipeline'ları (`ci_generator.generate(runner_image=...)`) onu isteğe bağlı bir
  adımda çalıştırır ve yüklemeye `-F content_index=@content-index.jsonl.gz`'yi yalnız dosya varsa ekler; `visited_urls`
  da böyle eklenir. Derleme yapmamış bir job'ın önbelleği yoktur ve dosya göndermez; içerik kontrolü o zaman bulguları
  için `undecided` kalır.
- **Sınırlar.** En çok 5.000 yapıt sürümü, her birinde 200.000 girdi, en çok 32 MiB'lik bir satır, açılmış halde 512
  MiB ve dosya `SCAN_IMPORT_MAX_BYTES` içinde. Bir sınırı aşan ya da içerik dizini olmayan bir dosya (JSON nesnesi
  olmayan bir satır, bilinmeyen bir ekosistem, grubu olmayan bir Maven paketi, …) `content_index` ve satır adlandırılarak
  **422** ile reddedilir; hiçbir şey içe aktarılmaz. Ön kontrol de aynı şekilde reddeder.
- **Neye cevap verir.** Listeler bu yüklemeyle birlikte tutulur ve yalnız raporunun içerdiği bulgular için okunur.
  Akışın aynı bulguyu dosyasız bildiren sonraki bir yüklemesi onları yürürlükte bırakır; dosyalı bir yükleme önce gelir.
  Hiçbir zaman başka bir akış ya da Proje için cevap vermezler ve hiçbir zaman panelin Projeler arasında paylaştığı
  dizine girmezler.
- **Ne kadar saklanır.** Dosyası tutulan ve bulgu kapatabilecek bir yükleme (`close_old_findings=true`, koşusunun
  bittiğini gösteren bir rapor, akışın en yeni koşusu ve Trivy için `vuln` içeren bir `scan_scope`), akışın önceki
  koşularının listelerini, içe aktarmasıyla aynı transaction'da değiştirir; böylece bir akış yaklaşık bir koşunun
  listelerini tutar. Diğer her yükleme onları olduğu gibi bırakır.
- **Neyi kanıtlar.** İçerik kontrolü bu listeleri her kaynaktan önce okur. Panelin aynı yapıt sürümü için zaten elinde
  olan listeden (istihbarat beslemesinden, bir depo profilinden ya da herkese açık depodan) farklı bir liste hiçbir şeye
  cevap vermez: bulgu `undecided` kalır ve kanıtı `conflict`'i adlandırır. Kodu olmayan bir liste, yapıtta kod
  olmadığının kanıtı sayılmaz; paylaşılan dizinin de bunu söylemesi gerekir.
- **Yanlış görünen bir dosya bir kenara konur.** Yapıtlarının yarısından çoğu hiç kod listelemiyorsa job büyük
  olasılıkla yanlış dizini dizinlemiştir: dosya tutulmaz, bir uyarı bunu söyler ve rapor her zamanki gibi içe aktarılır.
  Farklı dosyalarla iki kez listelenen bir yapıt sürümü dışarıda bırakılır ve `warnings`'te adlandırılır.

## Ön kontrol (preflight) {#preflight}

Aynı alanlar; `file` isteğe bağlıdır (`scan_type=SARIF` dosyasız mümkün değildir; tarayıcının adını gönderin). `200`
döner:

```json
{
  "product_id": 8, "project_id": 99, "environment_id": 145,
  "scanner": "Trivy Scan", "closing_capability": "closes",
  "stream": {"test_title": "Trivy Container Scan", "service": "platform",
             "existing": {"last_import_at": "2026-09-23T06:55:05", "open_findings": 0}},
  "would_create": {"project": false, "environment": false, "stream": false,
                   "first_stream_in_environment": false, "first_stream_of_scan_type": false},
  "warnings": [],
  "routing": {"applied": false}
}
```

`would_create.first_stream_in_environment`, akış oluşturulacaksa ve Environment'ta henüz başka akış yoksa `true`'dur:
yeni oluşmuş bir Proje ve Environment'a ilk yükleme; kaymış bir akış alanı değil.
`would_create.first_stream_of_scan_type`, akış oluşturulacaksa ve Environment'ta aynı tarayıcının henüz akışı yoksa
`true`'dur (`first_stream_in_environment` `true` iken de): Environment için yeni bir tarayıcı.

DAST yönlendirmesi uygulanıyorsa `routing`, kuralların gönderdiği her Projeyi, kurallarıyla ve Ortam'ının oluşturulup
oluşturulmayacağıyla listeler. Projelere kapsamlanmış bir token yalnız içe aktarma yapabildiği Projeleri okur ve
`outside_token_scope`, içe aktarma yanıtındaki gibi diğerlerini sayar. Raporu `file` olarak ekleyin; her birinin alacağı
bulguları ve kalacak olanları da sayar (`"counted": true`). `visited_urls`'i de ekleyin (ya da bir GitLab DAST raporu);
her Projenin `visit_evidence`'ını ve yüklemenin vereceği `skipped` kararının aynısını verir. İki durumda da hiçbir şey
yazılmaz:

```json
"routing": {
  "applied": true, "counted": true,
  "targets": [
    {"project": "shop-billing", "project_id": 12, "environment": "prod", "environment_id": 40,
     "rules": [{"host": "app.example.com", "path_prefix": "/api/billing"}],
     "would_create": {"environment": false}, "findings": 3},
    {"project": "shop-users", "project_id": 9, "environment": "prod", "environment_id": null,
     "rules": [{"host": "app.example.com", "path_prefix": "/api/users"}],
     "would_create": {"environment": true}, "findings": 0, "skipped": "no_findings_under_prefix"}
  ],
  "unrouted": {"count": 2, "reasons": {"no_matching_rule": 2}}
}
```

## Herhangi bir kabuktan yükleme {#upload-from-any-shell}

Her metin alanını `curl --form-string` ile, yalnız raporu `-F` ile gönderin. `-F`, `@` ya da `<` ile başlayan bir
değeri eklenecek dosya olarak okur ve bir değerin içindeki `;type=`'ı seçenek sayar; bu yüzden bunlardan herhangi
birini içeren bir ad isteği sessizce değiştirirdi. `--form-string` değeri olduğu gibi gönderir.

```sh
printf 'Authorization: Token %s\n' "$SECOPS_API_TOKEN" | curl --fail-with-body -sS -H @- \
  --form-string 'product_name=northwind' \
  --form-string 'project_name=northwind-billing-api' \
  --form-string 'environment=Tag Release' \
  --form-string 'scan_type=Trivy Scan' \
  --form-string 'test_title=Trivy Container Scan' \
  --form-string 'service=billing-api' \
  --form-string 'close_old_findings=true' \
  --form-string 'scan_scope=vuln,secret' \
  --form-string "build_id=$BUILD_ID" \
  --form-string "commit_hash=$COMMIT_SHA" \
  -F 'file=@trivy.json' \
  "$SECOPS_URL/api/v3/import-scan/"
```

`-H @-` başlığı standart girdiden okur; böylece token curl'ün komut satırında (makinenin diğer kullanıcılarının süreç
listesinde görebileceği yerde) olmaz. `--fail-with-body`, reddedilen bir yüklemede curl'ün sıfırdan farklı bir kodla
çıkmasını ve nedeni yine de yazdırmasını sağlar.

`repository_url` alanını da aynı biçimde, deponun web adresi olarak gönderin. Önce kimlik bilgilerini
(`kullanıcı:parola@`) çıkarın: sunucu adresi aldığı gibi saklar. CI üreticisinin betikleri bunu yapar ve http(s)
olmayan hiçbir adresi göndermez.

`close_old_findings=true` ile bir akışın ilk yüklemesinden önce aynı alanları ön kontrole karşı çalıştırın:
`would_create.stream` `true` ise ve yeni bir akış başlatmak istemediyseniz, bir alan var olandan farklıdır.

## GitLab CI örneği {#gitlab-ci-example}

İki job: tarama job'ı tarayıcıyı kendi imajında çalıştırır ve raporu artifact olarak tutar; yükleme job'ı küçük bir
curl imajında (POSIX `sh`, bash yok, jq yok) çalışır, önce ön kontrolü, sonra raporu gönderir. Başarısız olan bir
tarayıcı (ne "temiz" ne "bir şey buldu" olan bir çıkış kodu) tarama job'ını başarısız kılar ve hiçbir şey yüklenmez.
Token, masked ve protected bir CI/CD değişkenidir (`SECOPS_API_TOKEN`) ve yalnız yükleme job'ında görünür. İki job da
yalnız varsayılan dalda çalışır: dallar akışları ayırmaz; bu yüzden bir merge request'in ya da özellik dalının taraması
varsayılan dalın bulgularını kapatırdı. CI üreticisi bu job'ları her tarayıcı için yazar; aşağıdaki, Trivy için ürettiği
çıktıdır.

```yaml
# Report: JSON (trivy --format json).
# Note: scan_scope is the --scanners list of this run; only those classes are closed.
# Note: For a container image, run trivy image with the same options instead of trivy fs.
#
# Add these jobs to .gitlab-ci.yml. CI/CD variables (Settings > CI/CD > Variables):
#   SECOPS_API_TOKEN    masked and protected: an API token with the import scope (Integrations > API tokens)
#   SECOPS_URL          optional: the dashboard address, default https://secops.example.com
#   SECOPS_NEW_STREAM   true allows the first upload of a new stream (skips the check)
# The build number, commit, branch and repository address come from GitLab ($CI_PIPELINE_ID, $CI_COMMIT_SHA,
# $CI_COMMIT_REF_NAME, $CI_PROJECT_URL).
# The jobs use the `test` stage. If your .gitlab-ci.yml lists its own `stages:` without `test`, add it or
# change the `stage:` lines: GitLab refuses a job whose stage is not listed.
# A second scanner in the same file: add only its jobs. Job names carry the scanner's name, so two
# scanners do not collide, and the CI/CD variables above are shared.

secops-trivy-scan-scan:
  stage: test
  image:
    name: 'aquasec/trivy:0.74.0@sha256:62b1e65e8869bc4b4c6aa4fa2b21595256c7c2f6018a9d9ad61caf87187c1969'
    entrypoint: [""]
  rules:
    # Your default branch only: a scan of another branch would close the default branch's findings.
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  script:
    - |
      set -eu
      REPORT='trivy.json'
      SCAN_SCOPE='vuln,secret'
      SCAN_TARGET='.'
      # Run the scanner. Exit 0: a clean run. Any other exit code is a failure, and a failed
      # run is not uploaded: a partial report must not close findings.
      set +e
      trivy fs --scanners "${SCAN_SCOPE}" --list-all-pkgs --format json --output "${REPORT}" "${SCAN_TARGET}"
      rc=$?
      set -e
      case "$rc" in
        0) ;;
        *) echo 'Trivy Scan failed'" (exit $rc); nothing was uploaded." >&2; exit "$rc" ;;
      esac
      if [ ! -f "$REPORT" ]; then
        echo "Report $REPORT not found; nothing was uploaded." >&2
        exit 1
      fi
  artifacts:
    when: always
    expire_in: 1 day
    paths:
      - 'trivy.json'

secops-trivy-scan-upload:
  stage: test
  image:
    name: 'curlimages/curl:8.22.0@sha256:58adaa4e8dca9c988bae2aba4ab3434a0bb2da16bbe3f92dec39ec7785166777'
    entrypoint: [""]
  rules:
    # Your default branch only: a scan of another branch would close the default branch's findings.
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  needs:
    - job: secops-trivy-scan-scan
      artifacts: true
  variables:
    SECOPS_BUILD_ID: $CI_PIPELINE_ID
    SECOPS_COMMIT: $CI_COMMIT_SHA
    SECOPS_BRANCH: $CI_COMMIT_REF_NAME
    SECOPS_REPOSITORY_URL: $CI_PROJECT_URL
  script:
    - |
      set -eu
      REPORT='trivy.json'
      SCAN_SCOPE='vuln,secret'
      SCAN_TARGET='.'
      : "${SECOPS_API_TOKEN:?Set SECOPS_API_TOKEN to an API token with the import scope (Integrations > API tokens).}"
      DEFAULT_SECOPS_URL='https://secops.example.com'
      SECOPS_URL="${SECOPS_URL:-$DEFAULT_SECOPS_URL}"
      secops_curl() {
        # The token goes to curl on stdin, not on its command line.
        printf 'Authorization: Token %s\n' "$SECOPS_API_TOKEN" | curl --fail-with-body -sS -H @- "$@"
      }
      if [ ! -f "$REPORT" ]; then
        echo "Report $REPORT not found; nothing was uploaded." >&2
        exit 1
      fi
      set -- \
        --form-string 'product_name=northwind' \
        --form-string 'project_name=northwind-billing-api' \
        --form-string 'environment=Tag Release' \
        --form-string 'scan_type=Trivy Scan' \
        --form-string 'test_title=Trivy Container Scan' \
        --form-string 'service=billing-api' \
        --form-string 'close_old_findings=true' \
        --form-string "scan_scope=${SCAN_SCOPE}" \
        --form-string 'scanner_version=0.74.0'
      if [ -n "${SECOPS_BRANCH:-}" ]; then set -- "$@" --form-string "branch_tag=${SECOPS_BRANCH}"; fi
      if [ -n "${SECOPS_BUILD_ID:-}" ]; then set -- "$@" --form-string "build_id=${SECOPS_BUILD_ID}"; fi
      if [ -n "${SECOPS_COMMIT:-}" ]; then set -- "$@" --form-string "commit_hash=${SECOPS_COMMIT}"; fi
      # The repository address, without credentials: only an http(s) address is sent.
      if [ -n "${SECOPS_REPOSITORY_URL:-}" ]; then
        secops_repository=$(printf '%s' "$SECOPS_REPOSITORY_URL" | tr -d '\r\n' | sed -e 's|^\([A-Za-z][A-Za-z0-9+.-]*://\)[^/]*@|\1|' -e '/@/d' -e 's/[?#].*$//' -e '\|^https\{0,1\}://[^/]|!d')
        if [ -n "$secops_repository" ]; then
          set -- "$@" --form-string "repository_url=${secops_repository}"
        else
          echo "SECOPS_REPOSITORY_URL is not a plain http(s) address; repository_url is not sent." >&2
        fi
      fi
      # close_old_findings=true: a changed test_title, service, scan_type or environment would start a
      # new stream, and the old stream's findings would never be closed. The preflight says so first.
      if [ "${SECOPS_NEW_STREAM:-}" != "true" ]; then
        if ! preflight=$(secops_curl "$@" "${SECOPS_URL%/}/api/v3/import-scan/preflight/"); then
          printf '%s\n' "$preflight" >&2
          echo "The preflight refused these fields; nothing was uploaded." >&2
          exit 1
        fi
        would_create=$(printf '%s' "$preflight" | tr -d ' \t\r\n' | sed -n 's/.*"would_create":{\([^}]*\)}.*/\1/p')
        case ",$would_create," in
          *',"stream":false,'*) ;;
          *',"stream":true,'*)
            echo "This upload would start a new stream. Check test_title, service, scan_type and environment," >&2
            echo "or set SECOPS_NEW_STREAM=true for a genuinely new scan." >&2
            exit 1 ;;
          *)
            echo "The preflight answer could not be read, so the new-stream check cannot pass." >&2
            echo "Set SECOPS_NEW_STREAM=true to upload without it." >&2
            exit 1 ;;
        esac
      fi
      if ! response=$(secops_curl "$@" -F "file=@${REPORT}" "${SECOPS_URL%/}/api/v3/import-scan/"); then
        printf '%s\n' "$response" >&2
        echo "The upload was refused; see the message above." >&2
        exit 1
      fi
      if command -v jq >/dev/null 2>&1; then
        printf '%s\n' "$response" | jq '{scanner, created, close, idempotent_replay, warnings}'
      else
        printf '%s\n' "$response"
      fi
```

## GitHub Actions örneği {#github-actions-example}

`ubuntu-latest` üzerinde tek job: tarayıcı, sabitlenmiş imajında `docker run` ile, runner'ın kullanıcısı olarak,
önbelleği checkout'un dışında (`$RUNNER_TEMP`) çalışır; yükleme runner'ın kabuğunda çalışır. Token, repository secret
`SECOPS_API_TOKEN`'dır; `SECOPS_URL` ve `SECOPS_NEW_STREAM` isteğe bağlı repository değişkenleridir (variables).
Workflow, varsayılan dala push'larda ve elle çalışır, pull request'lerde hiçbir zaman; nedeni yukarıdakiyle aynı.
Aşağıdaki, üreticinin Trivy için çıktısıdır. Üretici Azure DevOps pipeline'larını ve Jenkins bildirimsel
pipeline'larını aynı biçimde yazar: tarayıcı agent üzerinde `docker run` ile, yükleme agent'ın kabuğundan, yalnız
varsayılan dal. Bitbucket Pipelines dosyasını GitLab'ınkine benzer yazar: tarayıcı kendi imajında bir adımda, yükleme
curl imajında ikinci bir adımda, rapor bir adım artifact'ı olarak; Bitbucket Cloud `docker run -v` için yalnız clone
dizininin altındaki yollara izin verdiğinden Docker servisi kullanılmaz.

```yaml
# Report: JSON (trivy --format json).
# Note: scan_scope is the --scanners list of this run; only those classes are closed.
# Note: For a container image, run trivy image with the same options instead of trivy fs.
#
# Save as .github/workflows/secops-trivy-scan.yml. Repository settings > Secrets and variables > Actions:
#   secret SECOPS_API_TOKEN      an API token with the import scope (Integrations > API tokens)
#   variable SECOPS_URL          optional: the dashboard address, default https://secops.example.com
#   variable SECOPS_NEW_STREAM   true allows the first upload of a new stream (skips the check)
# The build number, commit, branch and repository address come from GitHub (GITHUB_RUN_ID, GITHUB_SHA,
# GITHUB_REF_NAME, GITHUB_SERVER_URL, GITHUB_REPOSITORY).
name: 'SecOps: Trivy Scan'
on:
  push:
    branches:
      # Your default branch only: branches do not separate streams, so a scan of another branch
      # would close the default branch's findings.
      - main
  workflow_dispatch: {}
permissions:
  contents: read
jobs:
  secops-trivy-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1  # v7.0.1
        with:
          persist-credentials: false
      - name: Scan
        shell: sh
        run: |
          set -eu
          REPORT='trivy.json'
          SCAN_SCOPE='vuln,secret'
          SCAN_TARGET='.'
          SECOPS_CACHE="${SECOPS_CACHE:-$RUNNER_TEMP/secops-cache}"
          mkdir -p "${SECOPS_CACHE}/tmp"
          # Run the scanner. Exit 0: a clean run. Any other exit code is a failure, and a failed
          # run is not uploaded: a partial report must not close findings.
          set +e
          docker run --rm --user "$(id -u):$(id -g)" -e HOME=/secops-cache -e TMPDIR=/secops-cache/tmp -v "$PWD:/src" -w /src -v "${SECOPS_CACHE}:/secops-cache" --entrypoint trivy 'aquasec/trivy:0.74.0@sha256:62b1e65e8869bc4b4c6aa4fa2b21595256c7c2f6018a9d9ad61caf87187c1969' fs --scanners "${SCAN_SCOPE}" --list-all-pkgs --format json --output "${REPORT}" "${SCAN_TARGET}"
          rc=$?
          set -e
          case "$rc" in
            0) ;;
            *) echo 'Trivy Scan failed'" (exit $rc); nothing was uploaded." >&2; exit "$rc" ;;
          esac
          if [ ! -f "$REPORT" ]; then
            echo "Report $REPORT not found; nothing was uploaded." >&2
            exit 1
          fi
      - name: Upload
        shell: sh
        env:
          SECOPS_API_TOKEN: ${{ secrets.SECOPS_API_TOKEN }}
          SECOPS_URL: ${{ vars.SECOPS_URL }}
          SECOPS_NEW_STREAM: ${{ vars.SECOPS_NEW_STREAM }}
        run: |
          set -eu
          : "${SECOPS_BUILD_ID:=$GITHUB_RUN_ID}"
          : "${SECOPS_COMMIT:=$GITHUB_SHA}"
          : "${SECOPS_BRANCH:=$GITHUB_REF_NAME}"
          if [ -n "${GITHUB_SERVER_URL:-}" ] && [ -n "${GITHUB_REPOSITORY:-}" ]; then : "${SECOPS_REPOSITORY_URL:=${GITHUB_SERVER_URL}/${GITHUB_REPOSITORY}}"; fi
          REPORT='trivy.json'
          SCAN_SCOPE='vuln,secret'
          SCAN_TARGET='.'
          : "${SECOPS_API_TOKEN:?Set SECOPS_API_TOKEN to an API token with the import scope (Integrations > API tokens).}"
          DEFAULT_SECOPS_URL='https://secops.example.com'
          SECOPS_URL="${SECOPS_URL:-$DEFAULT_SECOPS_URL}"
          secops_curl() {
            # The token goes to curl on stdin, not on its command line.
            printf 'Authorization: Token %s\n' "$SECOPS_API_TOKEN" | curl --fail-with-body -sS -H @- "$@"
          }
          if [ ! -f "$REPORT" ]; then
            echo "Report $REPORT not found; nothing was uploaded." >&2
            exit 1
          fi
          set -- \
            --form-string 'product_name=northwind' \
            --form-string 'project_name=northwind-billing-api' \
            --form-string 'environment=Tag Release' \
            --form-string 'scan_type=Trivy Scan' \
            --form-string 'test_title=Trivy Container Scan' \
            --form-string 'service=billing-api' \
            --form-string 'close_old_findings=true' \
            --form-string "scan_scope=${SCAN_SCOPE}" \
            --form-string 'scanner_version=0.74.0'
          if [ -n "${SECOPS_BRANCH:-}" ]; then set -- "$@" --form-string "branch_tag=${SECOPS_BRANCH}"; fi
          if [ -n "${SECOPS_BUILD_ID:-}" ]; then set -- "$@" --form-string "build_id=${SECOPS_BUILD_ID}"; fi
          if [ -n "${SECOPS_COMMIT:-}" ]; then set -- "$@" --form-string "commit_hash=${SECOPS_COMMIT}"; fi
          # The repository address, without credentials: only an http(s) address is sent.
          if [ -n "${SECOPS_REPOSITORY_URL:-}" ]; then
            secops_repository=$(printf '%s' "$SECOPS_REPOSITORY_URL" | tr -d '\r\n' | sed -e 's|^\([A-Za-z][A-Za-z0-9+.-]*://\)[^/]*@|\1|' -e '/@/d' -e 's/[?#].*$//' -e '\|^https\{0,1\}://[^/]|!d')
            if [ -n "$secops_repository" ]; then
              set -- "$@" --form-string "repository_url=${secops_repository}"
            else
              echo "SECOPS_REPOSITORY_URL is not a plain http(s) address; repository_url is not sent." >&2
            fi
          fi
          # close_old_findings=true: a changed test_title, service, scan_type or environment would start a
          # new stream, and the old stream's findings would never be closed. The preflight says so first.
          if [ "${SECOPS_NEW_STREAM:-}" != "true" ]; then
            if ! preflight=$(secops_curl "$@" "${SECOPS_URL%/}/api/v3/import-scan/preflight/"); then
              printf '%s\n' "$preflight" >&2
              echo "The preflight refused these fields; nothing was uploaded." >&2
              exit 1
            fi
            would_create=$(printf '%s' "$preflight" | tr -d ' \t\r\n' | sed -n 's/.*"would_create":{\([^}]*\)}.*/\1/p')
            case ",$would_create," in
              *',"stream":false,'*) ;;
              *',"stream":true,'*)
                echo "This upload would start a new stream. Check test_title, service, scan_type and environment," >&2
                echo "or set SECOPS_NEW_STREAM=true for a genuinely new scan." >&2
                exit 1 ;;
              *)
                echo "The preflight answer could not be read, so the new-stream check cannot pass." >&2
                echo "Set SECOPS_NEW_STREAM=true to upload without it." >&2
                exit 1 ;;
            esac
          fi
          if ! response=$(secops_curl "$@" -F "file=@${REPORT}" "${SECOPS_URL%/}/api/v3/import-scan/"); then
            printf '%s\n' "$response" >&2
            echo "The upload was refused; see the message above." >&2
            exit 1
          fi
          if command -v jq >/dev/null 2>&1; then
            printf '%s\n' "$response" | jq '{scanner, created, close, idempotent_replay, warnings}'
          else
            printf '%s\n' "$response"
          fi
```

## DAST yönlendirme kaynakları {#dast-routing-sources}

`POST /api/v3/dast-route-sources/`, bir cluster'ın yönlendirme manifest'lerini (Kubernetes Ingress ve Gateway API
HTTPRoute nesneleri) ya da bir OpenAPI belgesini CI'dan bir Ürün'ün DAST yönlendirme önerilerine gönderir. Ürün'ün DAST
yönlendirme sayfasında, Öneriler sekmesinde dosya yüklemenin CI hâlidir: aynı okuyucu, aynı sınırlar ve bir adın en
son dosyasının geçerli olduğu aynı kural. Yönlendirme kuralı yazmaz. Beslediği öneriler o sayfadadır, kural
yazabilenler içindir; yanıt yalnız sayılar taşır.

Token'ın `import` kapsamı olmalı ve Ürün'ü kapsamalıdır: tüm projeler, Ürün'ün kendisi ya da Projelerinden en az biri.
Aksi hâlde yanıt, Ürün var olsa da olmasa da `403 {"detail": "Token is not scoped to this product."}` olur.

| Alan | Anlamı |
|---|---|
| `product_name` | Zorunlu. Ürün (portföy), ör. `northwind`. Var olmalıdır. |
| `kind` | İsteğe bağlı: `ingress`, `httproute`, `k8s` ya da `openapi`; gönderilmezse dosya ne olduğunu kendisi söyler. Gönderilen türü taşımayan dosya 422'dir. `k8s` her Kubernetes yönlendirme listesini alır ve liste HTTPRoute taşısa da taşımasa da tek bir kaynak tutar; CI tarifi bu yüzden `kind=k8s` gönderir. |
| `file` | Zorunlu, dosya yüklemesi olarak: `kubectl get ingress,httproute -A -o json` çıktısı (JSON ya da YAML, birden çok belge de olur) ya da bir OpenAPI 3.x veya Swagger 2.0 belgesi, en çok 2 MiB. Adı kaynağın adıdır: aynı ad ve türde sonraki bir dosya onun yerini alır; bu yüzden her cluster'a kendi adını verin. |

Yalnız adlar, ad alanları, ana makineler, yollar ve backend'ler okunur. Dosyadaki bir Secret, bir ConfigMap ya da başka
her tür okunmadan atlanır; annotation'lar ve TLS secret adları da öyle. Dosyanın kendisi saklanmaz.

```json
{"stored": true, "kind": "k8s", "entries": 14, "warnings": 1, "superseded": 1}
```

| Durum | Ne zaman |
|---|---|
| `201` | Saklandı. `entries`: okunan yönlendirme satırları; `warnings`: atlananlar ve nedenleri (joker ana makine, ana makinesiz kural; okunmadan atlanan türler bir sayılır); `superseded`: yerini aldığı aynı ad ve türdeki önceki kaynaklar. |
| `200` | Aynı içerik zaten geçerli: hiçbir şey yazılmadı ve `stored` `false`'tur. Yeniden denenen bir iş buraya düşer. |
| `400` | Eksik ya da bilinmeyen bir alan, dosya yüklemesi yerine metin olarak gönderilen dosya (`-F file=@k8s-routes.json`, `@` ile) ya da okuyucunun reddettiği bir dosya: YAML ya da JSON değil, özel bir YAML etiketi, bir YAML takma adı (`*ad`), 500'den çok belge, 2.000'den çok satır ya da 5.000'den çok OpenAPI yolu, 2.048 karakterden uzun bir OpenAPI yolu, hiç Ingress, HTTPRoute ya da OpenAPI belgesi yok, ya da manifest'ler ve OpenAPI tek dosyada. Hangisi olduğunu `detail` söyler. |
| `401` | Token yok ya da geçerli değil. |
| `403` | Token'ın `import` kapsamı yok ya da Ürün'ü kapsamıyor (Ürün yoksa da). |
| `413` | Dosya ya da istek 2 MiB'den büyük (uzunluk bildirmeden, parça parça gönderilen istek de). |
| `422` | Bilinmeyen bir Ürün (tüm projeleri kapsayan bir token için; `suggestions` yakın adları verir) ya da dört değerden biri olmayan veya dosyanın taşımadığı bir `kind`. |
| `429` | Bir adresten çok fazla başarısız kimlik doğrulama ya da çok fazla yükleme; bekleyip yeniden deneyin. |
| `500` | Beklenmeyen hata. Gövde, bir yöneticiye iletilecek bir `correlation_id` taşır. |

### GitLab CI'dan yönlendirme manifest'leri {#routing-manifests-from-gitlab-ci}

CI üreticisi "Kubernetes routing manifests" tarifini bir kabuk, bir curl komutu, GitLab CI ve GitHub Actions için
yazar. GitLab'da iki iştir. İlki bir kubectl imajında `kubectl get ingress,httproute -A -o json` çalıştırır ve dosyayı
artifact olarak tutar; Gateway API olmayan bir cluster'da HTTPRoute yoktur ve iş yalnız Ingress'leri listeler. İkincisi
dosyayı curl imajından gönderir ve token'ı yalnız o kullanır. Cluster erişimini siz verirsiniz: dosya türünde bir
CI/CD değişkeni `KUBECONFIG` ya da `SECOPS_K8S_CONTEXT`'te GitLab agent'ının bağlamı. `-A`, Ingress ve HTTPRoute'ları
her ad alanında listeleme yetkisi ister; `SECOPS_K8S_NAMESPACE` bunun yerine tek bir ad alanını okur. Üreticinin
çıktısı şudur:

```yaml
# Sends the cluster's Ingress and HTTPRoute objects (kubectl get ingress,httproute -A -o json) to the DAST routing
# suggestions of the Product named in product_name below. It writes no routing rule: the suggestions
# are on the Product's DAST routing page, Suggestions tab, for the people who may write rules.
# Note: Reads Ingress and HTTPRoute objects only (names, hosts, paths, backends); no Secret is asked for.
# Note: -A needs the right to list them in every namespace; SECOPS_K8S_NAMESPACE reads one namespace instead.
# Note: The file name is the source's name: a later file of the same name replaces it; one name per cluster.
#
# Add these jobs to .gitlab-ci.yml, after the job that deploys. CI/CD variables (Settings > CI/CD >
# Variables):
#   SECOPS_API_TOKEN      masked and protected: an API token with the import scope (Integrations > API tokens)
#   SECOPS_URL            optional: the dashboard address, default https://secops.example.com
#   KUBECONFIG            a file variable with access to the cluster, unless the GitLab agent gives it
#   SECOPS_K8S_CONTEXT    optional: the kubectl context, e.g. the agent's <project path>:<agent name>
#   SECOPS_K8S_NAMESPACE  optional: read this namespace only; default: every namespace (-A)

secops-k8s-routes-read:
  stage: deploy
  image:
    name: 'alpine/k8s:1.34.1@sha256:ec714df3813b5405292860f8a1c55c5727bf8c33c88992f1e981efad8065547f'
    entrypoint: [""]
  rules:
    # The default branch only; give both jobs the rule of the job that deploys.
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  # Run it after the deploy: add `needs: [<the deploy job>]`, or put it in a later stage.
  script:
    - |
      set -eu
      ROUTES='k8s-routes.json'
      # Which namespaces: every one (-A), or SECOPS_K8S_NAMESPACE only. SECOPS_K8S_CONTEXT picks the kubectl
      # context (the GitLab agent's, for example); without it the current one is used.
      if [ -n "${SECOPS_K8S_NAMESPACE:-}" ]; then set -- -n "$SECOPS_K8S_NAMESPACE"; else set -- -A; fi
      if [ -n "${SECOPS_K8S_CONTEXT:-}" ]; then kubectl config use-context "$SECOPS_K8S_CONTEXT"; fi
      if ! kubectl get ingress,httproute "$@" -o json > "$ROUTES"; then
        # A cluster without the Gateway API has no HTTPRoute, and kubectl refuses the pair; anything else fails
        # again below and stops the job, so nothing is sent.
        echo "kubectl could not list HTTPRoutes; listing Ingresses only." >&2
        kubectl get ingress "$@" -o json > "$ROUTES"
      fi
  artifacts:
    expire_in: 1 day
    paths:
      - 'k8s-routes.json'

secops-k8s-routes-upload:
  stage: deploy
  image:
    name: 'curlimages/curl:8.22.0@sha256:58adaa4e8dca9c988bae2aba4ab3434a0bb2da16bbe3f92dec39ec7785166777'
    entrypoint: [""]
  rules:
    # The default branch only; give both jobs the rule of the job that deploys.
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  needs:
    - job: secops-k8s-routes-read
      artifacts: true
  script:
    - |
      set -eu
      ROUTES='k8s-routes.json'
      : "${SECOPS_API_TOKEN:?Set SECOPS_API_TOKEN to an API token with the import scope (Integrations > API tokens).}"
      DEFAULT_SECOPS_URL='https://secops.example.com'
      SECOPS_URL="${SECOPS_URL:-$DEFAULT_SECOPS_URL}"
      secops_curl() {
        # The token goes to curl on stdin, not on its command line.
        printf 'Authorization: Token %s\n' "$SECOPS_API_TOKEN" | curl --fail-with-body -sS -H @- "$@"
      }
      if [ ! -f "$ROUTES" ]; then
        echo "$ROUTES not found; nothing was sent." >&2
        exit 1
      fi
      # The file name is the source's name: a later file of the same name replaces it.
      if ! response=$(secops_curl --form-string 'product_name=northwind' --form-string 'kind=k8s' \
          -F "file=@${ROUTES}" "${SECOPS_URL%/}/api/v3/dast-route-sources/"); then
        printf '%s\n' "$response" >&2
        echo "The routing manifests were refused; see the message above." >&2
        exit 1
      fi
      printf '%s\n' "$response"
```

## Platform taramaları {#platform-scans}

Rapor yüklemek yerine bir token, platformdan bir Ortam'ın deposunu taramasını isteyebilir: platform depoyu yalıtılmış
bir runner'da bir dal ya da etiketten klonlar, tarar ve sonucu içe aktarır. O kodu tarayan kendi pipeline'ınız yoksa
kullanın. Beş çağrı:

| Çağrı | Token scope'u | Amaç |
|---|---|---|
| `POST /api/v3/scans/` | `scan` | Bir tarama kuyruğa alır. |
| `GET /api/v3/scans/readiness/` | `scan` | Bir taramanın başlayıp başlayamayacağı (`?environment_id=` o Ortam'ı da denetler). Hiçbir şey yazmaz. |
| `GET /api/v3/scans/definitions/` | `scan` | Token'ın `definition` ile başlatabileceği kayıtlı tarama tanımları ([Tarama tanımları](#scan-definitions)). |
| `GET /api/v3/scans/<job_id>/` | `read` | İş, tarayıcıları ve raporları. |
| `GET /api/v3/scans/<job_id>/logs/` | `scan_logs` | Runner'ın çıktısı. `?container=` ve `?attempt=` birini seçer. |

**Token.** `scan_logs`, `read` ya da `scan` ile asla örtük gelmez. Tarama başlatmak için belirli Projelerde ya da
Ürünlerde işlem yapan bir token gerekir (bir yönetici bunu **Entegrasyonlar › API token'ları** altında oluştururken
seçer); tüm projeler için bir token ve paylaşılan API anahtarı bir işi okuyabilir ama tarama başlatamaz ya da log
okuyamaz: nedeniyle birlikte `403`.

**CI yüklemesi değildir, ama yaşam döngüsü aynıdır.** Platform taraması kendi akışına yazar (`Manual Scan (<scanner>)`
adı ve `manual-scan` servisi) ve bu akışa bir CI yüklemesi gibi yeniden içe aktarır (RUNSCAN-01): tüm depoyu kapsayan
başarılı bir tarama, o akışta artık raporlamadığı bulguları kapatır ve yeniden raporladığı kapalı bulguyu yeniden açar.
Bazı yolları kapsayan, başarısız olan, iptal edilen ya da zaman aşımına uğrayan ve bağımlılıkların bir kısmını
denetleyemeyen taramalar hiçbir şeyi kapatmaz; daha yeni bir işten sonra gelen eski bir işin raporu da kapatmaz. Trivy
kapsam olarak `vuln` bildirir; bu yüzden lisans, secret ya da yanlış yapılandırma bulgusunu hiç kapatmaz. CI'ınızın
yüklediği akışı sürdürmez ve o akıştaki hiçbir bulguyu kapatmaz. Taramayı her dağıtımda bu yolla başlatmak akışını
güncel tutar.

Bir tarama başlatın (`environment_id`, bir içe aktarma yanıtında dönen Ortam kimliğidir):

```sh
# The token goes to curl on stdin, not on its command line.
printf 'Authorization: Token %s\n' "$SECOPS_API_TOKEN" | curl --fail-with-body -sS -H @- \
  -H 'Content-Type: application/json' \
  --data '{"environment_id": 42, "ref": "main", "scanner": "Trivy"}' \
  "${SECOPS_URL%/}/api/v3/scans/"
```

| Alan | Zorunlu | Anlamı |
|---|---|---|
| `environment_id` | evet | Taranacak Ortam, bir tam sayı. Bağlantısı etkin bir ana makinede depo adresi olmalıdır. |
| `ref` | evet | Dal ya da etiket. İş kuyruğa alınırken bir commit'e çözülür. DAST (ZAP) `definition` için gönderilmez: boş bırakın ya da boş metin gönderin; değeri olan bir `ref` **400** döndürür ([DAST tarama tanımları](#dast-scan-definitions)). |
| `scope` | hayır | Taranacak depo yolları, virgül ya da yeni satırla ayrılmış. Boşsa deponun kökü. |
| `scanner` | hayır | Tek bir tarayıcı, ör. `Trivy` ya da `Semgrep`. Boşsa kurulumun varsayılan tarayıcıları. |
| `semgrep_rulesets` | hayır | Birleştirilecek Semgrep kural paketlerinin dizisi. Yalnız `Semgrep` ile. Bir yönetici Semgrep Registry kurallarını açmadıkça Semgrep Registry paketi (`p/default`, bir URL) `409` ile reddedilir; varsayılan, tarama imajında gelen açık kurallardır. |
| `image_ref` | hayır | Özetle sabitlenmiş bir imaj (`<image>@sha256:...`), yalnız `Trivy Image` için. |
| `image_registry_id` | hayır | Yalnız `Trivy Image`: özel registry girişi; Ayarlar > Package Registries altındaki bir Container image registry (OCI) profilinin kimliği ya da girişsiz çekim için `"none"`. Profil etkin olmalı, imajın host'unda bulunmalı ve Ortam'ın Projesine açık olmalıdır; değilse **409**. Boş ya da null değer **400**'dür. Alan gönderilmezse imajın host'u karar verir: bu Projenin kullanabileceği tek giriş, hiç yoksa girişsiz; Proje birden çok girişi kullanabiliyorsa bu alanı adıyla anan **409**. Giriş saklayan bir tanım girişin kaynağıdır: yanında başka bir değer **409**'dur. |
| `definition` | hayır | Ortam'ın Projesine ait kayıtlı bir tarama tanımı, adıyla (ya da kimliğiyle): tanımın taşıdığı tarayıcı, kapsam ve seçenekler isteğin kendi değerleri yerine çalışır. `scanner`, `scope` ya da `semgrep_rulesets` ile birlikte olmaz (**400**). Bkz. [Tarama tanımları](#scan-definitions). |

`201` işi döndürür: `id`, `status`, `stage`, `commit_sha`, `scanners`, `trigger_source` (`API`) ve OpenAPI belgesinin
listelediği diğer alanlar; bir tanımdan başlatılan tarama ayrıca `definition` taşır
(`{"id": 7, "name": "semgrep-go", "version": 3, "source": "project"}`); `target` DAST taraması dışında null'dır; DAST taramasında yalnız ana makine adıdır ve `ref` ile `commit_sha` null olur. `GET /api/v3/scans/<id>/` ile yoklayın; `is_terminal` `true` olunca iş bitmiştir. `status`
`succeeded` her tarayıcının rapor teslim ettiği, `partial_success` bazılarının etmediği anlamına gelir
(`missing_scanners` onları adlandırır); `201` yalnız isteğin kaydedildiğini söyler. Raporlar Ortam'da içe aktarma
olur (`import_ids`).

**Bir görevdeki `error` her zaman hata değildir.** `status` değeri `succeeded` olan bir görev yine de boş olmayan bir
`error` taşıyabilir: bu, eksik bir sonuca dair bir nottur, hata değildir (bugün: Trivy bazı Maven bağımlılıklarının
sürümünü belirleyemedi, bu yüzden onları ve alt bağımlılıklarını kontrol etmedi). Rapor teslim edilmiştir ve bulguları
gerçektir. İstemciler başarıyı `status` değerinden belirler, `error` alanının dolu olmasından değil.
`GET /scans/<id>/status.json` yanıtının (panelin JSON'u, oturumla yetkilendirilir, bu API değil) görev girdisi ayrıca
`maven_missing_parents` taşır: `null` ya da `{"coordinates": [...], "total": n}`; eksik kalan bu Maven taramasının,
taramanın Maven deposunda bulunmayan parent POM'ları ve BOM'ları (en çok 20 `groupId:artifactId:version`; `total`
hepsini sayar). Bu, bir kişi için ipucudur, sonuç değildir.

**Kapılar**, uygulandıkları sırayla:

1. Token geçerlidir, scope'a sahiptir ve en az bir Proje ya da Ürün üzerinde işlem yapar (`401`, `403`); aşağıdaki
   sınırı aşan bir başlatma da burada reddedilir (`429`).
2. Gövde, doğru türlerde alanları, tam sayı bir `environment_id` ve bir `ref` taşıyan bir JSON nesnesidir (DAST tanımı `ref` almaz); `definition` boş olmayan bir ad ya da kimliktir ve `scanner`, `scope` ya da
   `semgrep_rulesets` ile birlikte gelmez (`400`).
3. Ortam vardır ve token'ın Projelerinin içindedir. Var olmayan Ortam ile token'ın dışındaki aynı okunur,
   `404 {"detail": "Environment <id> not found."}`; böylece token, üzerinde satırı olmayan bir Proje hakkında hiçbir
   şey öğrenmez. İş kimliği için de aynısı geçerlidir. `definition` yalnız o Ortam'ın Projesinde aranır:
   var olmayan, silinmiş ve başka bir Projeye ait olan aynı okunur, `404 {"detail": "Scan definition not found."}`.
4. Tarama kurulumda açıktır (`403`; hazırlık çağrısı hangi denetimin engelli olduğunu söyler).
5. `ref` geçerli bir addır, `scope` izinli yollar taşır ve Ortam'ın depo adresi bağlantısı etkin bir ana makineye
   çözülür (`422`); ana makine `ref`'i bir commit'e çözer (yanıt veremezse `502`).
6. Ortam'ın etkin bir taraması yoktur (`409`). Ortam başına bir anda bir tarama çalışır; `is_terminal`'i bekleyin.

Bir token dakikada 10 tarama başlatabilir. Bunun üstünde yanıt `Retry-After` ile `429` olur; hiçbir şey kuyruğa
alınmaz.

| Durum | Ne zaman |
|---|---|
| `201` | Kuyruğa alındı (başlatma). |
| `200` | İş, hazırlık denetimleri ya da loglar. |
| `400` | Gövde bir JSON nesnesi değil, bir alan yanlış türde ya da `environment_id` veya `ref` eksik (`environment_id` tam sayı değilse de); `definition` boş ya da `scanner`, `scope` veya `semgrep_rulesets` ile birlikte; bir DAST tanımı değeri olan bir `ref` ya da `image_ref` veya `image_registry_id` ile birlikte; tanım listesinin `limit`, `offset` ya da `environment_id` değeri tam sayı değil. |
| `401` | Token yok ya da geçerli değil. |
| `403` | Token'ın scope'u yok, tarama yapabileceği bir Proje ya da Ürün satırı yok ya da taramalar kapalı; ya da bir DAST taraması, Projenin maintainer'ı ya da sahibi olmayan birinin yaptığı token'la başlatılıyor. |
| `404` | Böyle bir Ortam ya da iş yok, ya da token'ın Projelerinin dışında (aynı yanıt); Ortam'ın Projesinde böyle bir tarama tanımı yok. |
| `409` | Ortam'ın etkin bir taraması var; seçenekler birbirine uymuyor (başka tarayıcıyla Semgrep kural paketleri, Semgrep Registry kuralları kapalıyken bir Semgrep Registry paketi, değişebilir bir imaj etiketi); aynı ana makinede başka bir DAST taraması koşuyor; ya da `container` bu taramanın değil. |
| `422` | Ortam'ın kullanılabilir bir depo adresi yok, `ref` geçerli bir dal ya da etiket adı değil, `scope` içindeki bir yola izin yok ya da tarama tanımı kapalı, Projenin başka bir Ortamı'na bağlı ya da tarayıcısının runner adaptörü yok; bir DAST tanımında ana makine Ürünün DAST ana makine listesinde yok ya da ZAP bu kurulumda hazır değil. |
| `429` | Bu token için dakikada 10'dan fazla başlatma; ya da tek adresten çok sayıda başarısız kimlik doğrulama. |
| `500` | Beklenmeyen hata. Gövde, bir yöneticiye iletilecek bir `correlation_id` taşır. |
| `502` | Depo ana makinesi `ref`'i çözemedi. |

Her hata gövdesi `{"detail": "..."}` biçimindedir.

### Tarama tanımları {#scan-definitions}

Bir Proje adlandırılmış, kayıtlı tarama yapılandırmaları tutar: bir tarayıcı, seçenekleri ve kapsamı, isteğe bağlı olarak
tek bir Ortam'a bağlı. Yalnız tanımın adını bilen bir pipeline taramayı `definition` ile başlatır; platform tarama
kuyruğa alınırken tanımın güncel sürümünü okur ve işe dondurur. Böylece seçenekler CI'dan hiç geçmez ve sonradan yapılan
bir düzenleme kuyruktaki bir taramayı değiştirmez.

```sh
# The token goes to curl on stdin, not on its command line.
printf 'Authorization: Token %s\n' "$SECOPS_API_TOKEN" | curl --fail-with-body -sS -H @- \
  -H 'Content-Type: application/json' \
  --data '{"environment_id": 42, "ref": "main", "definition": "semgrep-go"}' \
  "${SECOPS_URL%/}/api/v3/scans/"
```

```json
{"id": 118, "status": "queued", "scanners": ["Semgrep"], "trigger_source": "API", "...": "...",
 "definition": {"id": 7, "name": "semgrep-go", "version": 3, "source": "project"}}
```

- `definition`, tanımın adı (büyük/küçük harf fark etmez) ya da kimliğidir. Tanım; tarayıcının, kapsamın ve Semgrep kural
  paketlerinin tek kaynağıdır, bu yüzden aynı gövdede `scanner`, `scope` ya da `semgrep_rulesets` sabit bir gerekçeyle
  **400** döndürür. `image_ref` serbest kalır: bir `Trivy Image` tanımı sizin adlandırdığınız imajı tarar.
- Tanım Ortam'ın Projesine ait olmalıdır; bu yüzden token başka bir Projenin tanımları hakkında hiçbir şey öğrenmez
  (**404**). Kapalı olan ya da Projenin başka bir Ortamı'na bağlı bir tanım nedeniyle birlikte **422** döndürür.
- Ad şu sırayla çözülür: Projenin o addaki kendi tanımı (açık ya da kapalı), yoksa Ürününün o addaki ürün şablonu, yoksa
  **404**. Ürün şablonu Üründe bir kez yazılır ve Ürünün her Projesi onu kalıtır; Proje aynı adla kendi tanımını kaydederek
  üstüne yazar, aynı adlı kapalı bir tanımla da kendisi için kapatır (yukarıdaki gibi **422**). **201**'in `definition`
  nesnesi hangisinin çalıştığını söyler: `source` `project` ya da `product` (ürün şablonu). Tarama başladığı sürümü
  dondurur; bu yüzden bir şablon düzenlemesi Projenin sonraki taramasını değiştirir, kuyruktaki ya da koşan hiçbirini değil.
- Tarama, eylemcisi token olarak kaydedilir ve denetim satırı `definition=<ad> v<sürüm>` ile biter.

`GET /api/v3/scans/definitions/` token'ın başlatabileceklerini listeler: işlem yaptığı her Proje için canlı, açık
tanımlar; tarayıcısını bu kurulum çalıştırabiliyorsa: Projenin kendi tanımları (`source` `project`) ve Ürününden kalıttığı
ürün şablonları (`source` `product`). Projenin üstüne yazdığı ya da kapattığı bir şablon o Proje için listelenmez; yani liste,
`definition`'ın o Projede adlandırabileceği şeydir. Birden çok Projenin kalıttığı bir şablon Proje başına bir kez görünür
(aynı `id`, farklı `project_id`). `?environment_id=` listeyi o Ortam'ın çalıştırabileceği tanımlara
daraltır (Projesi; ona ya da hiçbir Ortam'a bağlı olanlar); token'ın dışındaki bir Ortam **404**'tür.

```sh
printf 'Authorization: Token %s\n' "$SECOPS_API_TOKEN" | curl --fail-with-body -sS -H @- \
  "${SECOPS_URL%/}/api/v3/scans/definitions/?environment_id=42&limit=100"
```

```json
{"count": 3, "total": 3, "limit": 100, "offset": 0, "next": null, "previous": null,
 "results": [
  {"id": 7, "name": "semgrep-go", "scanner": "Semgrep", "project_id": 12, "project": "northwind-api",
   "environment_id": null, "environment": null, "version": 3, "source": "project"},
  {"id": 9, "name": "trivy-strict", "scanner": "Trivy", "project_id": 12, "project": "northwind-api",
   "environment_id": 42, "environment": "Tag Release", "version": 1, "source": "project"},
  {"id": 21, "name": "gitleaks-default", "scanner": "Gitleaks", "project_id": 12, "project": "northwind-api",
   "environment_id": null, "environment": null, "version": 2, "source": "product"}]}
```

Bir satır tanımı, tarayıcısını, Projeyi, Ortam'ı (`null`: Projenin her Ortam'ı; şablonda her zaman `null`), güncel sürümü
ve `source`'u adlandırır. Seçenekleri,
ek argümanları ya da kapsamı listelemez: pipeline'ın yalnız ada ihtiyacı vardır, gerisini tanımın sayfası gösterir.
Liste `limit` (1 ile 1000 arası, varsayılan 1000) ve `offset` ile sayfalanır, kimlik sırasındadır (sonra Proje kimliği); `Link` başlığının
`rel="next"` değerini (gövdedeki `next` de) izleyin. `X-Total-Count` toplamı taşır.

### DAST tarama tanımları {#dast-scan-definitions}

Tarayıcısı `ZAP` olan bir tanım, kayıtlı bir web adresini platformun kendi tarama koşucusundan tarar: pipeline yalnız
tanımın adını gönderir, bu yüzden ne bir URL ne de bir oturum bilgisi taşır. `GET /api/v3/scans/definitions/`
listesinde görünür (`"scanner": "ZAP"`) ve diğerleri gibi başlatılır:

```sh
printf 'Authorization: Token %s\n' "$SECOPS_API_TOKEN" | curl --fail-with-body -sS -H @- \
  -H 'Content-Type: application/json' \
  --data '{"environment_id": 42, "definition": "dast-dev"}' \
  "${SECOPS_URL%/}/api/v3/scans/"
```

```json
{"id": 131, "status": "queued", "scanners": ["ZAP"], "trigger_source": "API", "ref": null, "commit_sha": null,
 "target": "shop.example.com", "...": "...",
 "definition": {"id": 31, "name": "dast-dev", "version": 2, "source": "project"}}
```

- **`ref` yok.** Bir DAST taramasının dalı yoktur. `ref` alanını çıkarın ya da `""` gönderin; değeri olan bir `ref`
  **400** döndürür ve alan adı `"field": "ref"` ile bildirilir; yok sayılmaz, böylece pipeline bir dalı taradığını
  sanmaz. `image_ref` ve `image_registry_id` de **400** döndürür. `scanner`, `scope` ve `semgrep_rulesets` her
  `definition` ile birlikte yine reddedilir.
- **`target` ana makine adıdır.** 201 yanıtı ve `GET /api/v3/scans/<id>/` kayıtlı adresin yalnız ana makine adını
  gösterir (şema, port ve yol yok); döndürdükleri dondurulmuş yapılandırma yol içeren hiçbir adres taşımaz.
- **Kimler başlatır.** Bir DAST taramasını Projenin maintainer'ları ve sahipleri ile admin ve güvenlik adminleri
  başlatır. Bir yöneticinin yaptığı token (Entegrasyonlar > API token'ları) personel adına çalışır. Bir kişinin kendisi
  için yaptığı token (self-service) her çağrıda o kişi olarak çalışır: bir developer'ın yaptığı token **403**
  döndürür, yapanı rolünü sonradan kaybetmiş token da öyle. Geri kalanı her tarama gibi `scan` scope'u ve Proje
  satırları belirler.
- **Ana makine listesi ve sınırlar.** Ürünün DAST ana makine listesi (şema, port ve etkin tarama için ana makinenin
  etkin izni) tarama kuyruğa alınırken denetlenir (ana makineye izin yoksa **422**) ve gönderilirken yeniden denetlenir;
  kurulum genelinde aynı anda ana makine başına bir DAST taraması koşar (**409**), her tarama gibi Ortam başına da bir.
  Etkin (saldırı) tarama yalnız tanımı o onayla, o ana makine için kaydedilmişse koşar; API adresi değiştiremez.

Varsayılan dalı projenin `semgrep-go` tanımıyla tarayan ve platform isteği reddederse pipeline'ı düşüren bir GitLab CI işi:

```yaml
secops-platform-scan:
  stage: test
  image:
    name: 'curlimages/curl:8.22.0@sha256:58adaa4e8dca9c988bae2aba4ab3434a0bb2da16bbe3f92dec39ec7785166777'
    entrypoint: [""]
  script:
    - |
      set -eu
      : "${SECOPS_API_TOKEN:?Set SECOPS_API_TOKEN to an API token with the scan scope on this project.}"
      : "${SECOPS_ENVIRONMENT_ID:?Set SECOPS_ENVIRONMENT_ID to the Environment's id.}"
      SECOPS_URL="${SECOPS_URL:-https://secops.example.com}"
      DEFINITION="${SECOPS_SCAN_DEFINITION:-semgrep-go}"
      if ! response=$(printf 'Authorization: Token %s\n' "$SECOPS_API_TOKEN" | curl --fail-with-body -sS -H @- \
          -H 'Content-Type: application/json' \
          --data "{\"environment_id\": ${SECOPS_ENVIRONMENT_ID}, \"ref\": \"${CI_COMMIT_REF_NAME}\", \"definition\": \"${DEFINITION}\"}" \
          "${SECOPS_URL%/}/api/v3/scans/"); then
        printf '%s\n' "$response" >&2
        echo "The platform did not queue the scan; see the message above." >&2
        exit 1
      fi
      printf '%s\n' "$response"
```
