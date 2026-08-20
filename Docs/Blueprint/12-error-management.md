# L. ERROR MANAGEMENT ARCHITECTURE

## L.1 Hata Yaşam Döngüsü

```
Exception (herhangi bir katman)
   │
   ▼
CAPTURE      try/catch, asyncHandler, process.on(uncaughtException/unhandledRejection),
             socket error, job error → hepsi Error.Service'e girer
   │
   ▼
NORMALIZE    Bilinen tiplere çevir: ValidationError, PermissionError, NotFoundError,
             DatabaseError, ExternalServiceError, RateLimitError, InternalError
             → { type, code, severity, message, userMessage, context }
   │
   ▼
ERROR ID     ERR-YYYYMMDD-XXXXXX  (tarih + 6 hane hex)
   │
   ▼
REQUEST ID   req.context.requestId (REQ-XXXXXXXX) iliştirilir
   │
   ▼
FINGERPRINT  sha256(type + normalizedMessage + topFrames(3) + module + route)
   │
   ▼
STORE        fingerprint UNIQUE:
               - Yeni    → INSERT (occurrence_count = 1, status = OPEN)
               - Mevcut  → occurrence_count++, last_seen = now
                           status RESOLVED ise → RECURRING
             her oluşum ayrıca error_occurrences'a
   │
   ▼
NOTIFY       severity >= eşik (Settings) → bildirim + mail + webhook
   │
   ▼
RESOLVE      Admin Error Center'da: INVESTIGATING / IGNORED / RESOLVED
```

## L.2 Error ID ve Request ID

| Kimlik | Format | Üretim yeri | Yaşam süresi |
|---|---|---|---|
| Request ID | `REQ-8F31A2` | `RequestId.Middleware` (her istekte) | İstek boyunca |
| Error ID | `ERR-20260820-A81F42` | `Error.Service` (her hata grubunda **bir kez**) | Kalıcı |
| Job context | Job'ı yaratan isteğin Request ID'si | `Job.Service.enqueue` | Job boyunca |
| Socket bağlantı | `REQ-` benzeri, bağlantı ömrü boyunca | `SocketRequestId` | Bağlantı boyunca |
| Delivery ID | `UID` | `Webhook.Service` | Kalıcı |

**Önemli ayrım:** Error ID **hata grubunu** tanımlar, tekil oluşumu değil. Aynı hata 500 kez olsa da tek `ERR-…` vardır; 500 kayıt `error_occurrences`'ta ve her birinin kendi `request_id`'si vardır. Bu, "aynı hata 500 satır" gürültüsünü ortadan kaldırır.

## L.3 Request ID Zinciri

```
HTTP Request
   └─ REQ-8F31A2 üretildi, X-Request-Id header'ında döner
      ├─ Controller       → span (layer=CONTROLLER)
      ├─ Service          → span (layer=SERVICE)
      ├─ Repository       → span (layer=REPOSITORY)
      ├─ Database         → span (layer=DATABASE, statement redakte)
      ├─ Cache            → span (layer=CACHE, hit/miss)
      ├─ Job.enqueue      → jobs.request_id = REQ-8F31A2
      │     └─ Job çalışırken aynı REQ ile devam eder
      │         └─ Mail gönderimi  → mail_log
      │         └─ Webhook teslimi → webhook_deliveries
      ├─ Socket yayını    → span (layer=SOCKET)
      └─ Hata olursa      → system_errors.request_id = REQ-8F31A2
```

Sonuç: Debug Center'da tek bir `REQ-8F31A2` araması, o isteğin tetiklediği **her şeyi** — sorguları, job'ı, maili, webhook'u, hatayı — tek ekranda gösterir. Bu, O bölümündeki **Observability** gereksiniminin karşılığıdır.

## L.4 Fingerprint Kuralları

```
fingerprint = sha256(
    error.type
  + normalize(error.message)      // sayılar, UUID'ler, id'ler, tarihler → {N}, {UUID}
  + topStackFrames(3)             // yalnız proje içi frame'ler, node_modules atlanır
  + module
  + routePattern                  // '/pages/:slug' (gerçek slug değil)
)
```

**Normalizasyon örnekleri**

| Ham mesaj | Normalize |
|---|---|
| `User 4271 not found` | `User {N} not found` |
| `Page slug 'hakkimizda' not found` | `Page slug {STR} not found` |
| `SQLITE_BUSY: database is locked (attempt 7)` | `SQLITE_BUSY: database is locked (attempt {N})` |
| `Connection timeout after 30012ms` | `Connection timeout after {N}ms` |

Amaç: Aynı kök nedene sahip hatalar tek grupta toplansın; parametre farkı yeni grup açmasın.

## L.5 Severity Eşlemesi

| Severity | Ne zaman | Yanıt kodu | Bildirim | DB'ye yazılır |
|---|---|---|---|---|
| `DEBUG` | Geliştirme izi | — | ✘ | Yalnız development |
| `INFO` | Beklenen durum | 2xx/3xx | ✘ | Örnekleme ile |
| `WARNING` | Kullanıcı hatası, doğrulama, 404 | 4xx | ✘ | Toplu/sayaç |
| `ERROR` | Beklenmeyen ama izole | 500 | Eşik aşımında | ✔ |
| `CRITICAL` | Modül çalışmıyor (DB down, mail down) | 500/503 | **Her zaman** | ✔ |
| `FATAL` | Uygulama devam edemez | 503 | **Her zaman + acil** | ✔ + graceful shutdown |

**Otomatik severity atama**

| Hata tipi | Severity |
|---|---|
| `ValidationError` | WARNING |
| `NotFoundError` | WARNING |
| `PermissionError` | WARNING (+ security event) |
| `RateLimitError` | WARNING |
| `CsrfError` | WARNING (+ security event) |
| `DatabaseError` (query) | ERROR |
| `DatabaseError` (connection) | CRITICAL |
| `ExternalServiceError` | ERROR |
| `JobTimeoutError` | ERROR |
| `PathTraversalError` / `SsrfBlockedError` | CRITICAL (+ security event) |
| `PrivilegeEscalationError` | CRITICAL (+ security event) |
| `uncaughtException` | FATAL |

## L.6 Error Status Makinesi

```
        ┌──────────────────────────────────────┐
        ▼                                      │
     OPEN ──────► INVESTIGATING ──────► RESOLVED
        │              │                    │
        │              ▼                    │ (aynı fingerprint tekrar görülürse)
        └────────► IGNORED                  ▼
                                        RECURRING ──► INVESTIGATING …
```

| Durum | Anlamı | Bildirim üretir mi |
|---|---|---|
| `OPEN` | Yeni, incelenmedi | ✔ |
| `INVESTIGATING` | Biri üzerinde çalışıyor | ✘ (sessize alınmış) |
| `IGNORED` | Bilinçli göz ardı (3. parti gürültüsü) | ✘ |
| `RESOLVED` | Çözüldü, `resolved_by` + `resolved_at` + not | ✘ |
| `RECURRING` | **Çözüldü denmişti, tekrar oluştu** | ✔ **kritik bildirim** |

`RECURRING` geçişi otomatiktir ve `resolved_at` sonrası ilk oluşumda tetiklenir. Bu, "düzelttim" denip düzelmeyen hataları görünür kılar.

## L.7 Error Center (Admin → System → Error Center)

**Liste ekranı**

| Kolon | Not |
|---|---|
| Error ID | `ERR-20260820-A81F42` |
| Severity | Renk kodlu rozet |
| Message | Kısaltılmış, tam metin tooltip'te |
| Module | `Pages`, `Auth`, `Jobs` … |
| Occurrence | `1.284` — tıklanınca oluşum listesi |
| First Seen / Last Seen | Göreli + mutlak zaman |
| Status | Rozet |
| Assignee | (opsiyonel) |

**Filtreler:** severity, module, status, tarih aralığı, fingerprint, route, kullanıcı, environment
**Sıralama:** last_seen (varsayılan), occurrence_count, first_seen, severity

**Detay ekranı**
- Özet: tip, kod, severity, ilk/son görülme, toplam sayı, etkilenen kullanıcı sayısı
- **Stack trace** — yalnız `system.debug` yetkisi olana
- Bağlam (redakte edilmiş)
- Son N oluşum → her biri Request ID linki → Debug Center
- Zaman içinde oluşum grafiği (sparkline)
- İlgili job'lar / webhook teslimatları
- Aksiyonlar: durum değiştir, not ekle, ignore, benzer hataları grupla

## L.8 Debug Center

**Erişim:** Global Search alanına `#debug#` yazıp Enter.
**Yetki:** yalnız `system.debug`. Yetkisi olmayan için komut **hiç tanınmaz** — "yetkiniz yok" mesajı bile verilmez, normal arama sonucu döner (varlık sızdırmama).

**Gösterilenler**

| Grup | İçerik |
|---|---|
| Request | Request ID, method, route, URL, status, süre, boyut |
| Kimlik | User (uid, ad), Session uid, IP, User Agent, API Key |
| Katman | Controller, çağrılan Service'ler, Repository'ler |
| Database | Sorgu sayısı, toplam süre, **her sorgu**: metin (parametreler redakte), süre, satır sayısı |
| Cache | Hit/miss sayısı, anahtarlar |
| Job | Bu istekten doğan job'lar, durumları |
| WebSocket | Yayınlanan event'ler, alıcı sayısı |
| Events | Publish edilen event'ler, çalışan listener'lar, süreleri |
| Performans | Toplam süre, katman kırılımı, bellek |
| Hatalar | Error ID listesi + uyarılar |

**Kaynak:** `request_traces` + `trace_spans`. Bu tablolar **her istek için yazılmaz**:

| Koşul | Yazılır mı |
|---|---|
| Hata oluştu (severity >= ERROR) | ✔ her zaman |
| Süre > `OBSERVABILITY.SLOW_REQUEST_MS` | ✔ |
| Kullanıcı `system.debug` yetkili ve debug modu açık | ✔ |
| Sorgu sayısı > eşik (N+1 tespiti) | ✔ |
| Diğer | Örnekleme oranı kadar (`OBSERVABILITY.TRACE_SAMPLE_RATE`, varsayılan %1) |

> Bu koşullar olmadan trace yazmak, üretimde en büyük performans ve disk sorununu yaratır. Örnekleme bilinçli bir tasarım kararıdır.

## L.9 Global Search Komutları (Bölüm 37 karşılığı)

| Komut | Açar | Gereken yetki |
|---|---|---|
| `#debug#` | Debug Center | `system.debug` |
| `#request REQ-8F31A2` | O isteğin trace'i | `system.debug` |
| `#error ERR-20260820-A81F42` | Error detayı | `errors.view` |
| `#job 152` veya `#job <uid>` | Job detayı | `jobs.view` |
| `#ticket 1042` | Ticket | `tickets.view` ya da sahibi |
| `#user 42` | Kullanıcı detayı | `users.view` |
| `#report satis` | Rapor arama | `reports.view` + kaynak yetkisi |
| `#page hakkimizda` | Sayfa arama | `pages.view` + kaynak yetkisi |
| `#session <uid>` | Oturum detayı | `users.sessions.manage` |
| `#audit <resource>` | Audit kayıtları | `audit.view` |
| `#webhook <uid>` | Webhook teslimatları | `webhooks.view` |

**Kural:** Yetkisi olmayan kullanıcı için komut **tanınmamış gibi** davranılır. Normal arama sonucu döner. Amaç: komutun varlığını ve kaydın varlığını sızdırmamak.

## L.10 Central Logger

```
Logger.debug(message, context)
Logger.info(message, context)
Logger.warn(message, context)
Logger.error(message, context)
Logger.critical(message, context)
```

**Kurallar**
- `console.*` kullanımı yasaktır. Lint kuralı (`no-console`) ile CI'da engellenir.
- Her log otomatik olarak `requestId`, `userId`, `module`, `timestamp` (UTC) taşır.
- Production'da `debug` seviyesi kapalıdır.
- Çıktı hedefleri: dosya (`Datas/Logs/`, günlük rotasyon) her seviye · DB (`application_logs`) yalnız WARN+ · stdout yalnız development.
- Log dosyaları retention ile temizlenir (`cleanup.logs`).

## L.11 Sensitive Data Redaction

`Functions/Redact.js` — Logger, Error context, Event payload, Audit before/after, Debug Center ve API hata yanıtlarında **otomatik** uygulanır.

**Anahtar bazlı (case-insensitive, kısmi eşleşme):**
```
password, passwd, pass, currentPassword, newPassword, passwordConfirmation,
token, accessToken, refreshToken, idToken, sessionToken, csrfToken,
secret, clientSecret, oauthSecret, webhookSecret, appSecret,
apiKey, api_key, privateKey, publicKey,
authorization, cookie, setCookie,
smtpPassword, mailPassword,
totpSecret, recoveryCode, otp, pin,
creditCard, cardNumber, cvv, iban,
tckimlikno, nationalId, ssn
```
→ Değer `[REDACTED]` ile değiştirilir.

**Desen bazlı (değerin kendisinde):**
```
Bearer <token>                → Bearer [REDACTED]
eyJ… (JWT)                    → [REDACTED_JWT]
-----BEGIN … PRIVATE KEY----- → [REDACTED_KEY]
E-posta                       → k***@d***.com (tam gizleme değil, iz sürülebilirlik için)
16 haneli kart numarası       → **** **** **** 1234
IP (opsiyonel, KVKK modunda)  → 192.168.x.x
```

**Yapısal kurallar**
- İç içe nesnelerde **özyinelemeli** çalışır, derinlik sınırı vardır (döngüsel referans koruması).
- Diziler eleman eleman redakte edilir.
- SQL sorgu metinleri **parametresiz** loglanır: `SELECT … WHERE email = ?` — değer asla.
- HTTP header'ları allowlist ile loglanır; `authorization` ve `cookie` **hiç** loglanmaz.
- Redaction **kapatılamaz.** Development'ta bile açıktır; "geçici olarak kapatma" seçeneği bilinçli olarak yoktur.

## L.12 Katmanlar Arası Bağ (Observability — Bölüm 63)

```
        Request ID (REQ-8F31A2)
              │
    ┌─────────┼─────────┬──────────┬──────────┬───────────┐
    ▼         ▼         ▼          ▼          ▼           ▼
request_    system_   audit_    security_   jobs      webhook_
traces      errors    logs      events                deliveries
    │         │         │          │          │           │
    └────► trace_    error_       │          │      notifications
           spans   occurrences    │          │
                                  └──────────┴───► tek bir zaman çizelgesi
```

**Somut senaryo:** "Kullanıcı raporu indiremedi" şikâyeti geldi.

```
1. #user 42 → son aktivite → REQ-8F31A2
2. #request REQ-8F31A2 → Debug Center
   - Route: POST /reports/satis/export → 202 (başarılı)
   - Job kuyruğa alındı: job uid abc-123
3. #job abc-123 → FAILED, attempt 2/2, error_id ERR-20260820-A81F42
4. #error ERR-20260820-A81F42 → Error Center
   - Type: ExternalServiceError, Stimulsoft export timeout
   - Occurrence: 47, first_seen: 3 gün önce, status: OPEN
5. audit_logs (REQ-8F31A2) → kullanıcının yetkisi vardı, sorun yetki değil
6. Sonuç: Stimulsoft export timeout'u kök neden, 47 kullanıcı etkilenmiş.
```

Bu zincirin çalışabilmesi için Request ID'nin **her katmanda taşınması** bir tercih değil, zorunluluktur.
