# M. API ARCHITECTURE

## M.1 Versiyonlama

```
/api/v1/...
```

| Kural | Karşılık |
|---|---|
| Versiyon URL'de | Header tabanlı versiyonlama kullanılmaz — cache ve loglama zorlaşır |
| Kırıcı değişiklik = yeni versiyon | `/api/v2` açılır, v1 en az 6 ay yaşar |
| Kırıcı olmayan ekleme | Aynı versiyonda; istemci bilinmeyen alanı yok saymalı |
| Deprecation | `Deprecation: true` + `Sunset: <tarih>` + `Link: <docs>` header'ları |
| Versiyon dizini | `Routes/Api/V1/`, `Controllers/Api/V1/` — v2 geldiğinde v1 kodu **kopyalanır, ortak kod Service'te kalır** |

**Neden Service ortak:** İş kuralı versiyonlanmaz, **temsil** versiyonlanır. v1 ve v2 aynı `Page.Service`'i çağırır, farklı serializer kullanır.

## M.2 Kimlik Doğrulama

Üç yöntem, aynı `req.context`'e çözülür:

| Yöntem | Header | Kullanım | CSRF |
|---|---|---|---|
| Session cookie | `Cookie: sid=…` | Aynı origin'den fetch/AJAX | **Gerekli** |
| API Key | `Authorization: ApiKey <key_id>.<secret>` | Sunucudan sunucuya | Gerekmez |
| Bearer token | `Authorization: Bearer <token>` | (T-21'de karar bekliyor) | Gerekmez |

**API Key formatı**
```
key_id  : ak_live_8F31A2C4B7D9E1F0        (public, DB'de düz)
secret  : sk_live_<48 karakter rastgele>  (yalnız oluşturmada gösterilir)
gönderim: Authorization: ApiKey ak_live_8F31A2C4B7D9E1F0.sk_live_xxxxx
```

**Doğrulama akışı**
```
1. key_id ile kayıt bul                       (yoksa → 401, sabit süre)
2. status ACTIVE mi, expires_at geçmiş mi     (değilse → 401)
3. allowed_ips varsa istek IP'si listede mi   (değilse → 403 + security event)
4. secret_hash karşılaştır (timing-safe)      (değilse → 401 + security event)
5. Sahibin durumu ACTIVE mi                   (değilse → 401)
6. Efektif yetki = sahip yetkisi ∩ key scope
7. touchUsage (last_used_at, last_used_ip) — asenkron
```

> **Kritik:** Efektif yetki her istekte **yeniden hesaplanır**, key oluşturulurken snapshot alınmaz. Sahibi yetkisini kaybederse key de anında kaybeder.

## M.3 Yetkilendirme

API, web ile **aynı** `Permission.Service`'i kullanır. Ayrı bir API yetki sistemi yoktur.

| Katman | Kontrol |
|---|---|
| Route | `RequirePermission('users.view')` |
| Kaynak | `RequireResourcePermission('PAGE','VIEW','slug')` |
| Service | Nihai doğrulama (her zaman) |
| Serializer | Kullanıcının göremeyeceği alanlar **çıktıdan düşürülür** |

**Alan seviyesi filtreleme örneği** — `GET /api/v1/users/:uid`:

| Alan | Kendisi | `users.view` | `users.edit` |
|---|:--:|:--:|:--:|
| uid, displayName, avatar | ✔ | ✔ | ✔ |
| email | ✔ | ✔ | ✔ |
| phone | ✔ | ✘ | ✔ |
| status, roles | ✔ | ✔ | ✔ |
| lastLoginIp, failedLoginCount | ✘ | ✘ | ✔ |
| twoFactorEnabled | ✔ | ✘ | ✔ |

## M.4 Rate Limiting

Çok katmanlı, hepsi Settings'ten:

| Scope | Varsayılan | Header |
|---|---|---|
| IP (kimliksiz) | 30/dk | ✔ |
| API Key | 60/dk (key bazlı override edilebilir) | ✔ |
| Kullanıcı | 120/dk | ✔ |
| Endpoint özel (`/export`, `/tickets`) | ayrı ve daha sıkı | ✔ |

**Yanıt header'ları**
```
X-RateLimit-Limit: 60
X-RateLimit-Remaining: 42
X-RateLimit-Reset: 1755690000     (unix epoch)
Retry-After: 18                    (yalnız 429'da)
```

Limit aşımında `429` + standart error zarfı + `security.rate_limited` event.

## M.5 İstek Doğrulama

| Kontrol | Davranış |
|---|---|
| `Content-Type` | `application/json` değilse `415` |
| Body boyutu | `API.MAX_BODY_BYTES` aşımında `413` |
| JSON derinliği | Aşımda `400` (prototype pollution / DoS koruması) |
| Şema | Bilinmeyen alanlar **düşürülür** (`strip`), zorunlu eksikse `422` |
| Tip | Şema tipine dönüştürülemiyorsa `422` |
| `__proto__`, `constructor`, `prototype` anahtarları | **Reddedilir** (`400` + security event) |

## M.6 Standart Yanıt Formatı

**Başarılı — tekil**
```json
{
  "data": { "uid": "…", "name": "…" },
  "meta": { "requestId": "REQ-8F31A2" }
}
```

**Başarılı — liste**
```json
{
  "data": [ … ],
  "meta": {
    "requestId": "REQ-8F31A2",
    "pagination": {
      "page": 1, "perPage": 25, "total": 342,
      "totalPages": 14, "hasNext": true, "hasPrev": false
    }
  }
}
```

**Asenkron kabul (202)**
```json
{
  "data": { "jobUid": "…", "status": "PENDING",
            "statusUrl": "/api/v1/jobs/…" },
  "meta": { "requestId": "REQ-8F31A2" }
}
```

**Hata**
```json
{
  "error": {
    "code": "VALIDATION_FAILED",
    "message": "Gönderilen veriler geçersiz.",
    "errorId": "ERR-20260820-A81F42",
    "details": [
      { "field": "email", "code": "INVALID_FORMAT",
        "message": "Geçerli bir e-posta adresi giriniz." }
    ]
  },
  "meta": { "requestId": "REQ-8F31A2" }
}
```

**Kurallar**
- `error.message` **kullanıcıya gösterilebilir** metindir (dile duyarlı); teknik detay içermez.
- `errorId` yalnız `severity >= ERROR` durumlarda bulunur.
- `details` yalnız doğrulama hatalarında.
- Stack trace, SQL metni, dosya yolu, iç modül adı **hiçbir koşulda** yanıtta bulunmaz.

## M.7 HTTP Durum Kodları

| Kod | Kullanım |
|---|---|
| 200 | Başarılı okuma/güncelleme |
| 201 | Oluşturuldu (+ `Location` header) |
| 202 | Kabul edildi, asenkron işleniyor (job) |
| 204 | Başarılı, içerik yok (silme) |
| 400 | Bozuk istek (JSON parse, geçersiz parametre) |
| 401 | Kimlik doğrulanmadı / geçersiz |
| 403 | Kimlik var, yetki yok |
| **404** | Kaynak yok **veya** kullanıcı bu kaynağı görmemeli |
| 409 | Çakışma (slug mevcut, eşzamanlı düzenleme) |
| 410 | Kalıcı olarak gitti (purge edilmiş) |
| 413 | Body çok büyük |
| 415 | Desteklenmeyen içerik tipi |
| 422 | Doğrulama hatası |
| 423 | Kilitli (restore sürüyor) |
| 429 | Rate limit |
| 500 | Beklenmeyen hata |
| 503 | Bakım modu / bağımlılık down |

> **403 vs 404 politikası:** Kaynağın *varlığı* gizli bilgi ise `404` döner. Örneğin `PRIVATE` bir sayfaya yetkisiz erişimde `404` — böylece slug tahmini ile sayfa envanteri çıkarılamaz. Kaynağın varlığı zaten biliniyorsa (kendi ticket'ında yetkisiz işlem gibi) `403`.

## M.8 Hata Kodları Kataloğu

| `code` | HTTP | Anlam |
|---|:--:|---|
| `UNAUTHENTICATED` | 401 | Kimlik yok/geçersiz |
| `SESSION_EXPIRED` | 401 | Oturum süresi doldu |
| `REAUTH_REQUIRED` | 401 | Yeniden doğrulama gerekli |
| `TWO_FACTOR_REQUIRED` | 401 | 2FA bekleniyor |
| `FORBIDDEN` | 403 | Yetki yok |
| `IP_NOT_ALLOWED` | 403 | API Key IP kısıtı |
| `NOT_FOUND` | 404 | Kaynak yok veya görünmez |
| `CONFLICT` | 409 | Çakışma |
| `SLUG_TAKEN` | 409 | Slug kullanımda |
| `GONE` | 410 | Kalıcı silinmiş |
| `PAYLOAD_TOO_LARGE` | 413 | |
| `UNSUPPORTED_MEDIA_TYPE` | 415 | |
| `VALIDATION_FAILED` | 422 | |
| `RESOURCE_LOCKED` | 423 | Kilit altında |
| `RATE_LIMITED` | 429 | |
| `INTERNAL_ERROR` | 500 | |
| `SERVICE_UNAVAILABLE` | 503 | |
| `MAINTENANCE_MODE` | 503 | |

## M.9 Sayfalama, Filtreleme, Sıralama

```
GET /api/v1/pages?page=2&perPage=25&sort=-updatedAt&status=PUBLISHED&q=hakkinda
```

| Parametre | Kural |
|---|---|
| `page` | ≥1, varsayılan 1 |
| `perPage` | varsayılan 25, **clamp** `PERFORMANCE.PAGINATION_MAX` |
| `sort` | `-` önek = azalan. Yalnız **allowlist** alanlar (SQL injection ve index'siz sıralama koruması) |
| Filtreler | Her endpoint kendi allowlist'ini tanımlar; bilinmeyen parametre yok sayılır |
| `q` | Serbest metin; alan bazında `LIKE`, minimum uzunluk 2 |
| `fields` | (opsiyonel) sparse fieldset, yetki filtresi sonrası uygulanır |

## M.10 Idempotency

Yan etkili `POST` istekleri için:

```
Idempotency-Key: <istemci üretimi UID>
```

Aynı anahtarla gelen ikinci istek, ilkinin **kaydedilmiş yanıtını** döndürür (24 saat). Kullanım: ödeme benzeri işlemler, export tetikleme, ticket oluşturma. Ağ kopmasında çift kayıt oluşmaz.

## M.11 CORS

- **Varsayılan: CORS kapalı.** API aynı origin'den kullanılır.
- Dış origin gerekiyorsa: **allowlist** (`*` asla), `credentials: true` yalnız allowlist origin'lerde, `Vary: Origin` zorunlu.
- Preflight cache süresi Settings'ten.

## M.12 API Loglama ve İzleme

Her API isteği `api_requests`'e yazılır: `request_id`, key, kullanıcı, endpoint, status, süre, boyutlar, IP.

**Dashboard → API:** anahtar bazlı kullanım grafiği, en çok çağrılan endpoint'ler, hata oranı, p50/p95/p99 süre, rate limit isabet sayısı.

Retention: `RETENTION.API_LOG_DAYS` (varsayılan 30).
