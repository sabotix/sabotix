# Bulguları okuma (API v2) {#reading-findings-api-v2}

`GET /api/v2/findings/` (token scope'u `read`) bulguları sayfa sayfa listeler. Bu bir API v2 çağrısıdır ve eskisi gibi
sunulur; tek değişiklik: bir yanıt en fazla 1.000 bulgu taşır. `limit` göndermeyen bir istek eskiden tüm bulguları tek
yanıtta alırdı (büyük bir kurulumda onlarca megabayt); şimdi ilk 1.000'i ve `Deprecation: @1792195200` başlığını alır (RFC 9745: 17 Ekim 2026, 00:00 UTC).
Devamını okumak için `next` bağlantısını izleyin.

| Sorgu parametresi | Anlamı |
|---|---|
| `limit` | Sayfa başına bulgu, 1 ile 1000 arasında bir tam sayı. Varsayılan 1000. Başka bir değer `400` döndürür. |
| `offset` | Atlanacak bulgu sayısı, 0 ya da daha fazla. Bulgular `id`'ye göre sıralıdır, bu yüzden sayfalar çakışmaz. Varsayılan 0. |

Filtreler (`active`, `product_id`, `risk_level`, `min_priority`, `search`) sayfa kesilmeden önce uygulanır. Gövde `count`
(bu sayfadaki bulgular) ve `results` alanlarını korur; `total` (filtrelerle eşleşen tüm bulgular), `limit`, `offset`,
`next` ve `previous` (göreli bir adres ya da `null`) alanlarını ekler. Aynı bilgiler başlıklarda da vardır:
`X-Total-Count` ve `rel="next"` ile `rel="prev"` taşıyan `Link`. `limit` içermeyen bir istek ayrıca `Link` içinde
`rel="deprecation"` (bu sayfa) ve daha fazla bulgu kaldıysa bir `warnings` girdisi alır.

```sh
# Every active finding, 1000 at a time. The token goes to curl on stdin, not on its command line.
url="${SECOPS_URL%/}/api/v2/findings/?active=true&limit=1000&offset=0"
while [ -n "$url" ]; do
  page=$(printf 'Authorization: Token %s\n' "$SECOPS_API_TOKEN" | curl --fail-with-body -sS -H @- "$url")
  printf '%s\n' "$page" | jq -c '.results[]'
  next=$(printf '%s\n' "$page" | jq -r '.next // empty')
  url=${next:+"${SECOPS_URL%/}$next"}
done
```

## Proje bulgu listesini okuma (API v1) {#reading-the-project-findings-list-api-v1}

`GET /api/v1/products/<id>/findings` (token scope'u `read` ya da oturum açmış bir kullanıcı) bir projenin bulgularını,
her durumdaki bulguyla birlikte listeler. Bu bir API v1 çağrısıdır ve eskisi gibi sunulur; yukarıdaki bulgu listesindeki
değişikliğin aynısı geçerlidir: bir yanıt en fazla 1.000 bulgu taşır. `limit` göndermeyen bir istek eskiden projenin tüm
bulgularını tek yanıtta alırdı; şimdi ilk 1.000'i, `Deprecation: @1792195200` başlığını ve bu bölüme işaret eden bir
`rel="deprecation"` bağlantısını alır.

| Sorgu parametresi | Anlamı |
|---|---|
| `limit` | Sayfa başına bulgu, 1 ile 1000 arasında bir tam sayı. Varsayılan 1000. Başka bir değer `400` döndürür. |
| `offset` | Atlanacak bulgu sayısı, 0 ya da daha fazla. Varsayılan 0. |
| `start`, `end` | `start` tarihinde ya da sonrasında, `end` tarihinde ya da öncesinde bulunan bulgular (`YYYY-AA-GG` tarihleri). |

Sıralama listenin hep sahip olduğu sıradır (önce aktifler, sonra öncelik, sonra en yeni), son anahtar olarak bulgunun
`id`'si eklenir; bu yüzden iki sayfa asla çakışmaz. `start`, `end` ve token'ınızın okuyabildiği projeler sayfa kesilmeden
önce uygulanır. Gövde `count` (bu sayfadaki bulgular) ve `findings` alanlarını korur, `total`, `limit`, `offset`, `next`
ve `previous` ekler (`start` ve `end`'i koruyan göreli bir adres ya da `null`). Başlıklar aynı bilgiyi taşır:
`X-Total-Count` ve `rel="next"` ile `rel="prev"` içeren `Link`. `limit` göndermeyen bir istek, kalan bulgu varsa
ayrıca bir `warnings` girdisi alır. Hatalı bir `limit` ya da `offset`, `{"detail": ..., "field": ...}` ile `400` döndürür.

```sh
# 42 numaralı projenin tüm bulguları, 1000'er 1000'er. Token curl'e komut satırında değil, stdin'den verilir.
url="${SECOPS_URL%/}/api/v1/products/42/findings?limit=1000"
while [ -n "$url" ]; do
  page=$(printf 'Authorization: Token %s\n' "$SECOPS_API_TOKEN" | curl --fail-with-body -sS -H @- "$url")
  printf '%s\n' "$page" | jq -c '.findings[]'
  next=$(printf '%s\n' "$page" | jq -r '.next // empty')
  url=${next:+"${SECOPS_URL%/}$next"}
done
```

## Tarama listesini okuma (API v2) {#reading-the-scan-list-api-v2}

`GET /api/v2/tests/` (token scope'u `read`) taramaları (API bunlara test der) sayfa sayfa listeler ve aynı değişiklik
geçerlidir: bir yanıt en fazla 1.000 tarama taşır, `limit` göndermeyen bir istek ilk 1.000'i ve
`Deprecation: @1792195200` başlığını alır. `limit` ve `offset` sorgu parametreleri, yanıttaki `total`, `limit`, `offset`,
`next` ve `previous` alanları, `X-Total-Count` ve `Link` başlıkları, hatalı değer için `400` ve yukarıdaki döngü bulgu
listesindeki gibi çalışır; taramalar `id`'ye göre sıralıdır, `count` ve `results` değişmez. Yalnızca token'ınızın
okuyabildiği projelerin taramaları listelenir. Döngüde `.findings[]` yerine `.results[]` ve `.next` kullanın.

## İki v1 tanı listesi {#v1-diagnostic-lists}

`GET /api/v1/findings/orphaned-risk-accepted` ve `GET /api/v1/findings/inconsistent-flags` (token scope'u `read`) en
fazla `limit` satır bildirir. `limit` 1 ile 1000 arasında bir tam sayıdır ve varsayılanı 1000'dir. Başka bir değer (0,
negatif sayı, 1000'den büyük, metin) `{"detail": ..., "field": "limit"}` ile `400` döndürür; bu iki liste eskiden
`limit=0` değerini "sınırsız" diye kabul ederdi.
