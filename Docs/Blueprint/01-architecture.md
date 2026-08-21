# A. FINAL ARCHITECTURE

## A.1 Katman Akışı

```
HTTP Request
    │
    ▼
[Routes/]              → sadece eşleme: URL + method → middleware zinciri + controller
    │
    ▼
[Middleware/]          → requestId, security, session, auth, permission, validation, ratelimit
    │
    ▼
[Controllers/]         → input alma, service çağırma, response/render
    │
    ▼
[Services/]            → iş kuralı, authorization re-check, transaction sınırı, event publish
    │
    ▼
[Repositories/]        → SQL, mapping, pagination, filtreleme
    │
    ▼
[Database Adapter]     → dialect farkları (SQLite / MSSQL)
    │
    ▼
SQLite  |  MSSQL
```

Yan akışlar (aynı Service katmanından tetiklenir, HTTP döngüsünü bloklamaz):

```
Service ──publish──► [Events/ EventBus] ──► NotificationHandler
                                        ──► AuditHandler
                                        ──► WebhookHandler ──► [Jobs/] webhook.deliver
                                        ──► CacheInvalidationHandler
                                        ──► JobDispatchHandler
```

## A.2 Klasör Yapısı ve Sorumluluklar

```
PROJECT
│
├── App.js                      Uygulama bootstrap: config yükle → logger → db → middleware
│                               → routes → error handler → http/socket server başlat.
│                               İçinde iş kuralı YOK.
├── Server.js                   (EK) Process seviyesi: port bind, graceful shutdown,
│                               uncaughtException / unhandledRejection köprüsü.
├── Package.json
├── .env                        Yalnızca sır ve ortam bilgisi (git'te yok)
├── .env.example                Tüm anahtarların boş şablonu (git'te var)
│
├── Config/
│   ├── Index.js                Tüm config'i tek noktadan toplayan facade
│   ├── App.js                  env, port, baseUrl, trustProxy, timezone
│   ├── Database.js             adapter seçimi, path/connection, pool, timeout
│   ├── Session.js              cookie adı, sameSite, secure, store
│   ├── Security.js             header politikaları, CSP kaynakları, CSRF
│   ├── Mail.js                 transport bilgisi
│   ├── OAuth.js                Google / Apple client bilgileri
│   ├── Storage.js              upload kökü, izinli mime/extension
│   ├── Limits.js               HER limitin { key, default, min, max, unit } tanımı
│   │                           → Dashboard bu tanımı okur, kod bu clamp'i uygular
│   └── Constants.js            enum'lar: status, severity, effect, resource_type…
│
├── Routes/
│   ├── Index.js                Tüm route grubunu monte eder (sıra önemlidir)
│   ├── Website.Routes.js
│   ├── Auth.Routes.js
│   ├── User.Routes.js
│   ├── Admin/                  Admin.Routes.js + alt route dosyaları (Users, Roles, …)
│   ├── Pages.Routes.js
│   ├── Reports.Routes.js
│   ├── Tickets.Routes.js
│   └── Api/V1/                 API v1 route dosyaları
│
├── Controllers/                Views/ ile birebir domain ayrımı
│   ├── Website/  Auth/  User/  Admin/  Pages/  Reports/  Tickets/  Api/V1/
│
├── Services/                   Bkz. E. Service Map
│
├── Repositories/               Bkz. F. Repository Map
│   └── Database/
│       ├── Adapter.js          Soyut arayüz (interface sözleşmesi)
│       ├── Sqlite.Adapter.js
│       ├── Mssql.Adapter.js
│       ├── QueryBuilder.js     pagination / where / order — dialect-aware
│       └── Types.js            portable tip → dialect tipi eşlemesi
│
├── Middleware/                 Bkz. G. Middleware Map
│
├── Functions/                  Saf yardımcı fonksiyonlar (I/O yok, state yok)
│   ├── String.js  Date.js  Crypto.js  Validation.js  Sanitize.js
│   ├── Pagination.js  Slug.js  Ip.js  Fingerprint.js  Redact.js
│
├── Sockets/
│   ├── Index.js                Socket server kurulumu + auth handshake
│   ├── Namespaces/             /support, /notifications
│   ├── Handlers/               Support.Handler.js, Notification.Handler.js
│   └── Middleware/             SocketAuth, SocketRateLimit, SocketPermission
│
├── Jobs/
│   ├── Queue.js                enqueue / claim / complete / fail
│   ├── Worker.js               job döngüsü, timeout, retry, backoff
│   ├── Registry.js             job adı → handler eşlemesi
│   └── Handlers/               Bkz. I. Job Map
│
├── Scheduler/
│   ├── Index.js                zamanlayıcı döngüsü
│   ├── Registry.js             task tanımları
│   └── Tasks/                  Bkz. J. Scheduler Map
│
├── Events/
│   ├── Bus.js                  publish / subscribe, hata izolasyonu
│   ├── Events.js               event adları sabit listesi (magic string yok)
│   └── Listeners/              Notification, Audit, Webhook, Cache, Job
│
├── Storage/
│   ├── Storage.js              soyut arayüz (put/get/delete/exists/stream)
│   ├── Local.Driver.js
│   └── Paths.js                güvenli path çözümleme (traversal koruması)
│
├── Views/                      Bkz. bölüm 6 — render edilen EJS'ler
│   ├── Website/  Admin/  Users/  Pages/  Reports/  Auth/  Errors/
│   └── Partials/               tekrar kullanılan küçük parçalar
│
├── Layouts/
│   ├── Layout.ejs              website + user layout
│   ├── Admin.Layout.ejs        dashboard layout
│   ├── Auth.Layout.ejs         login/register — chrome'suz
│   ├── Loading.ejs  Menu.ejs  Footer.ejs  Modal.ejs  Toast.ejs
│
├── Modules/
│   └── Stimulsoft/
│       ├── Stimulsoft.Service.js    designer/viewer bootstrap, .mrt okuma/yazma
│       ├── DataSource.Bridge.js     rapor veri kaynağı — izinli sorgu köprüsü
│       └── Export.Adapter.js        PDF/XLSX/HTML export (Job üzerinden)
│
├── Datas/                      ⚠ ASLA static olarak servis edilmez
│   ├── Databases/              Main.db, Main.db-wal, Main.db-shm
│   ├── Languages/              TR.json EN.json DE.json
│   ├── Uploads/                Pages/ Reports/ Tickets/ Users/
│   ├── Backups/
│   ├── Logs/
│   └── Cache/
│
├── Migrations/
│   ├── Runner.js               sıralı çalıştırma + migration_history + kilit
│   ├── 001_initial.js … 0NN_*.js
│   └── Seeds/                  roller, permission'lar, varsayılan tema/dil, ilk Super Admin
│
├── Tests/
│   ├── Unit/  Integration/  E2E/
│   └── Fixtures/
│
└── Public/                     ⚠ SADECE burası static
    ├── Css/  Js/  Img/  Fonts/  Vendor/
```

## A.3 Bootstrap Sırası (App.js)

Sıra güvenlik açısından bağlayıcıdır:

```
1.  Config yükle + doğrula (eksik zorunlu env → başlatma
    HATASI, sessiz default YOK)
2.  Logger başlat (redaction aktif)
3.  Process error köprüsü (uncaughtException / unhandledRejection → ErrorService)
4.  Database adapter bağlan + sağlık kontrolü
5.  Migration durumu kontrol (pending varsa: config'e göre otomatik çalıştır ya da uyar)
6.  Settings + Limits cache'e yükle
7.  Language + Theme cache'e yükle
8.  Permission registry yükle
9.  Express app + global middleware zinciri (G bölümündeki sıra)
10. Routes mount
11. 404 handler
12. Central error handler (EN SONDA)
13. HTTP server + Socket server
14. Job Worker başlat (ayrı process seçeneği ile)
15. Scheduler başlat (tek instance kilidi ile)
16. Graceful shutdown handler (SIGTERM/SIGINT)
```

## A.4 Dosya/İsim Konvansiyonları

| Tür | Kural | Örnek |
|---|---|---|
| Klasör | PascalCase | `Repositories/` |
| Controller | `<Domain>.Controller.js` | `Pages.Controller.js` |
| Service | `<Domain>.Service.js` | `Permission.Service.js` |
| Repository | `<Domain>.Repository.js` | `Page.Repository.js` |
| Middleware | `<Amaç>.Middleware.js` | `Csrf.Middleware.js` |
| Route | `<Grup>.Routes.js` | `Auth.Routes.js` |
| View | PascalCase `.ejs` | `Views/Admin/Users/List.ejs` |
| View asset | View ile aynı ad | `Public/Css/Admin/Users/List.css` |
| Migration | `NNN_snake_case.js` | `007_resource_permissions.js` |
| Event | `domain.action` (nokta, küçük harf) | `page.published` |
| Permission | `domain.action` | `users.create` |
| Job | `domain.action` | `report.export` |
| DB tablo | `snake_case`, çoğul | `resource_permissions` |
| DB kolon | `snake_case` | `created_at` |
| Setting key | `GROUP.SUBGROUP.KEY` | `SECURITY.LOGIN.MAX_ATTEMPTS` |

## A.5 Bağımlılık Yönü Kuralı

```
Routes → Controllers → Services → Repositories → Adapter
                ↘         ↓
                  Functions / Config / Logger
```

- **Aşağıdan yukarı çağrı yasak.** Repository, Service'i çağıramaz. Service, Controller'ı çağıramaz.
- **Service → Service çağrısı serbest** ancak döngüsel bağımlılık yasak. Döngü ihtiyacı doğarsa Event Bus kullanılır.
- **Controller → Repository doğrudan çağrısı yasak.** İstisna yok.
- **View → yalnızca kendisine verilen view-model.** `t()`, `theme()`, `can()` gibi helper'lar `res.locals` üzerinden gelir.

## A.6 Çalışma Modu (Process Topolojisi)

Başlangıç için tek process:

```
node App.js  →  HTTP + Socket + JobWorker + Scheduler
```

Ölçekleme gerektiğinde ayrıştırma noktaları hazır bırakılır:

```
node App.js            → HTTP + Socket
node Jobs/Worker.js    → yalnızca job
node Scheduler/Index.js→ yalnızca scheduler
```

Bu ayrım `system_locks` tablosu ve `jobs` tablosundaki atomic claim sayesinde kod değişikliği gerektirmez.

> **Uyarı:** Çok instance senaryosunda in-memory cache, in-memory rate limit ve in-memory socket registry yetersiz kalır. Bu karar T-11 ve T-12'de açıkça soruluyor; blueprint her iki durumda da arayüzü aynı tutacak şekilde tasarlandı (`CacheService`, `RateLimitService`, `LockService` sürücü değiştirilebilir).
