# G. MIDDLEWARE MAP

## G.1 Global Zincir (sıra bağlayıcıdır)

| # | Middleware | Görev | Neden bu sırada |
|---|---|---|---|
| 1 | `TrustProxy` | `X-Forwarded-*` güvenilir proxy sayısı | IP tespiti sonraki her adımı etkiler |
| 2 | `RequestId` | `REQ-XXXXXXXX` üret, `req.context` başlat, `X-Request-Id` header'ı | Log/trace/error zincirinin kökü |
| 3 | `RequestTimer` | Başlangıç zamanı, `res.on('finish')` ölçümü | Süre ölçümü en dışta olmalı |
| 4 | `SecurityHeaders` | HSTS, CSP, X-CTO, Referrer-Policy, Permissions-Policy, X-Frame-Options | Hata yanıtları dahil **her** yanıtta olsun |
| 5 | `BodyLimit` | `express.json/urlencoded` + boyut limiti (Settings) | Parse öncesi boyut kesilmeli |
| 6 | `CookieParser` | Cookie ayrıştırma | Session için ön koşul |
| 7 | `SessionLoader` | Session cookie → `user_sessions` doğrulama → `req.user` | Auth'un ön koşulu |
| 8 | `LocaleResolver` | `?lang` → session → cookie → user.locale → default; `res.locals.t` | View ve hata mesajları dile bağlı |
| 9 | `ThemeResolver` | Sayfa teması → kullanıcı teması → varsayılan; `res.locals.theme` | View render öncesi |
| 10 | `Csrf` | Token üret/doğrula (state-changing) | Session yüklendikten sonra |
| 11 | `RateLimitGlobal` | IP bazlı kaba limit | Ağır işlemlerden önce |
| 12 | `ViewLocals` | `res.locals`: user, can(), csrfToken, requestId, flash, config | Controller'a girmeden önce hazır olmalı |
| 13 | *(routes)* | | |
| 14 | `NotFound` | 404 üretir | Tüm route'lardan sonra |
| 15 | `ErrorHandler` | Merkezî hata yakalayıcı | **En sonda** — Express kuralı (4 argümanlı) |

## G.2 Route Seviyesi Middleware

| Middleware | Kullanım | Davranış |
|---|---|---|
| `RequireAuth` | `[A]` | Oturum yoksa → HTML: `/auth/login?next=`, API: `401` |
| `RequireGuest` | login/register | Zaten girişliyse → `/` |
| `RequireVerifiedEmail` | hassas alanlar | Doğrulanmamışsa → uyarı ekranı |
| `RequireTwoFactor` | yarım oturum | 2FA bekliyorsa → `/auth/two-factor` |
| `RequirePermission(key)` | `[P:key]` | `Permission.Service.can()` → yoksa 403 |
| `RequireAnyPermission([...])` | çoklu | Herhangi biri yeterli |
| `RequireResourcePermission(type, perm, paramName)` | `[R:…]` | Kaynağı yükler, `canResource()`, `req.resource`'a koyar |
| `RequireReauth(maxAgeSeconds)` | `[RA]` | `session.reauth_at` eski/yoksa → `/auth/reauth?next=` |
| `RateLimit(action, scopes)` | `[RL]` | Limit aşımı → 429 + `Retry-After` + `security.rate_limited` |
| `Validate(schema)` | tüm POST | Şema dışı alanları **düşürür**, hataları toplar |
| `Upload(config)` | dosya | multipart parse + Upload.Service doğrulaması |
| `RequireApiAuth` | `/api/*` | Bearer / API Key doğrulama |
| `ApiVersion` | `/api/*` | Versiyon başlığı, deprecation uyarısı |
| `NoCache` | hassas sayfalar | `Cache-Control: no-store` |
| `RequireLock(key)` | backup/restore | Kilit yoksa 503 |
| `MaintenanceMode` | global (opsiyonel) | Bakım modunda `system.debug` hariç 503 |

## G.3 Zincir Örnekleri

**Public sayfa görüntüleme**
```
Global(1-12) → LoadPage(slug) → ResourcePermission(PAGE, VIEW) → PageController.view
```

**Sayfa tasarımı kaydetme**
```
Global(1-12) → RequireAuth → RequireVerifiedEmail
→ RequireResourcePermission(PAGE, DESIGN, 'slug')
→ Validate(PageDesignSchema) → RateLimit('page.design')
→ PageController.saveDesign
```

**Yedek geri yükleme (en sert zincir)**
```
Global(1-12) → RequireAuth → RequirePermission('backup.restore')
→ RequireReauth(300) → RequireTwoFactor
→ RequireLock('system.restore') → Validate(RestoreSchema)
→ BackupController.restore
```

**API isteği**
```
TrustProxy → RequestId → RequestTimer → SecurityHeaders → BodyLimit
→ RequireApiAuth → ApiVersion → RateLimit('api', ['API_KEY','IP'])
→ RequirePermission(...) → Validate(...) → ApiController.action
→ ApiErrorHandler (JSON format)
```

**Misafir ticket**
```
Global(1-12) → RateLimit('ticket.guest', ['IP','TOKEN'])
→ ResolveGuestToken → TicketController.guestView
```

## G.4 Socket Middleware Zinciri

Socket'ler HTTP middleware'inden geçmez; **ayrı ve eşdeğer** bir zincir gerekir:

| # | Middleware | Görev |
|---|---|---|
| 1 | `SocketRequestId` | Bağlantıya `REQ-` benzeri kimlik |
| 2 | `SocketOrigin` | `Origin` header doğrulama (CSWSH koruması) |
| 3 | `SocketAuth` | **Handshake cookie'sinden** session doğrulama |
| 4 | `SocketRateLimit` | Bağlantı/saniye + mesaj/saniye |
| 5 | `SocketPermission(event)` | Event bazlı yetki |
| 6 | `SocketValidate(schema)` | Payload şema doğrulaması |

> **Mevcut koddaki açık:** Şu an istemci `{type:'auth', userId: 5}` göndererek istediği kullanıcı olabiliyor. Yeni tasarımda kimlik **yalnızca handshake cookie'sinden** çözülür; istemciden gelen `userId` alanı **tamamen yok sayılır**.

## G.5 Job & Scheduler İçin Eşdeğer Katman

Job'lar da HTTP zincirinden geçmez. `Jobs/Worker.js` her job'ı şu sarmalayıcılarla çalıştırır:

```
JobContext (requestId taşınır, userId job'a yazılıdır)
  → JobTimeout (Settings'ten)
    → JobPermissionCheck (job içindeki iş Service'e gider, Service yetkiyi doğrular)
      → Handler
        → JobErrorCapture (Error.Service)
```

## G.6 `req.context` Sözleşmesi

Katmanlar arası taşınan tek nesne:

```
req.context = {
  requestId,        // REQ-8F31A2
  startedAt,
  ip,
  userAgent,
  user: { id, uid, email, displayName, roles[], permissions:Set } | null,
  session: { uid, isRemembered, twoFactorPassedAt, reauthAt } | null,
  locale,           // 'TR'
  theme,            // resolved theme object
  isApi,            // bool
  apiKeyId,         // null | id
  spans: []         // Trace.Service tarafından doldurulur
}
```

Service çağrıları bu nesnenin **kopyasını** alır (`req`/`res` değil). Job ve Socket katmanları da aynı şekilli bir `context` üretir; böylece Service tarafında tek bir sözleşme olur.

## G.7 Hata Yanıt Formatı Ayrımı

`ErrorHandler` istek tipine göre iki formata ayrılır:

| İstek | Yanıt |
|---|---|
| `Accept: text/html` | `Views/Errors/<code>.ejs` — Error ID görünür, stack trace **yok** |
| `Accept: application/json` veya `/api/*` | M bölümündeki standart JSON error zarfı |
| Socket | `{ event:'error', errorId, code, message }` |

Her üçünde de: `system.debug` yetkisi olmayan hiç kimse stack trace, SQL metni veya iç modül adı göremez.
