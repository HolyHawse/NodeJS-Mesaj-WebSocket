# E. SERVICE MAP

Her Service için: **sorumluluk**, **bağımlılık**, **yaydığı event**, **transaction sınırı**.

Ortak kurallar:
- Service, HTTP nesnesi (`req`, `res`) almaz. Girdi olarak `context` (userId, sessionUid, requestId, ip, locale) + veri alır.
- Transaction sınırı **daima Service'tedir**. Repository transaction başlatmaz, verilen bağlantıyı kullanır.
- Event publish, transaction **commit sonrası** yapılır (yarım işlemin bildirimi gitmesin).
- Her Service kendi yetki kontrolünü yapar; middleware'e güvenmez.

---

## E.1 Kimlik & Oturum

### `Auth.Service`
Kayıt, giriş, çıkış, parola sıfırlama, e-posta doğrulama, OAuth bağlama.
- **Bağımlılık:** User.Repo, AuthToken.Repo, Session.Service, Password.Service, TwoFactor.Service, RateLimit.Service, Mail.Service, SecurityEvent.Service, Captcha.Service
- **Event:** `user.registered`, `user.logged_in`, `user.login_failed`, `user.logged_out`, `user.password_reset_requested`, `user.password_changed`, `user.email_verified`, `user.oauth_linked`
- **Kritik davranış:**
  - `forgotPassword` her koşulda **aynı yanıtı ve benzer süreyi** döndürür (timing + enumeration koruması).
  - Başarısız girişte parola karşılaştırması, kullanıcı bulunmasa bile **sahte hash** ile yapılır (timing).
  - Parola değişiminde `Session.Service.revokeAll(exceptCurrent)` çağrılır.

### `Session.Service`
Oturum yaşam döngüsü: oluştur, doğrula, rotate, revoke, temizle.
- **Bağımlılık:** Session.Repo, TrustedDevice.Repo, Device.Parser (Functions), Settings.Service
- **Event:** `session.created`, `session.rotated`, `session.revoked`
- **Kritik davranış:**
  - Token üretimi kriptografik rastgele; DB'ye **yalnız SHA-256 hash**.
  - Her yetki yükseltmesinde (login, 2FA geçişi, re-auth) **session rotation**.
  - Idle ve absolute timeout ayrı takip edilir, ikisi de Settings'ten gelir.
  - `validate()` her istekte: revoked mı, süresi doldu mu, IP/UA sert değişimi var mı (opsiyonel politika).

### `Password.Service`
Hash, doğrulama, policy kontrolü, geçmiş parola tekrarı engeli.
- Policy: min uzunluk, karakter sınıfı, yaygın parola listesi, kullanıcı adı/e-posta içermeme. Tümü Settings'ten.

### `TwoFactor.Service`
TOTP secret üretimi, doğrulama, kurtarma kodları, güvenilir cihaz.
- **Event:** `user.2fa_enabled`, `user.2fa_disabled`, `user.2fa_failed`

### `OAuth.Service`
Google / Apple akışı: state + PKCE üretimi, callback doğrulama, hesap eşleştirme.
- **Kritik:** provider e-postası doğrulanmamışsa mevcut hesapla **otomatik birleştirilmez** (hesap ele geçirme vektörü).

### `Captcha.Service`
reCAPTCHA doğrulaması. Eşiği ve zorunluluğu Settings'ten (örn. 3 başarısız denemeden sonra zorunlu).

---

## E.2 Yetkilendirme

### `Permission.Service` (PermissionEngine)
Tek karar noktası. C bölümündeki algoritmayı uygular.
- **API:** `can(ctx, permission)`, `canResource(ctx, type, id, permission)`, `filterAccessible(ctx, type, ids, permission)`, `effectivePermissions(userId)`
- **Bağımlılık:** Role.Repo, Permission.Repo, ResourcePermission.Repo, Cache.Service
- **Cache:** kullanıcı bazlı efektif yetki seti cache'lenir; `permission.changed`/`role.changed`/`user.roles_changed` event'lerinde invalidate.
- **Kritik:** `filterAccessible` **liste sorgularında zorunludur** — 100 kayıt için 100 `can()` çağrısı yapılmaz, tek sorguda erişilebilir id seti çekilir (N+1 önleme).

### `Role.Service`
Rol CRUD, rol-permission atama, priority kontrolü, son Super Admin koruması.
- **Event:** `role.created`, `role.updated`, `role.deleted`, `role.permissions_changed`

### `ResourcePermission.Service`
Kaynak yetkisi ver/al/listele, preset uygula, escalation kontrolü.
- **Event:** `resource.permission_granted`, `resource.permission_revoked`
- **Kritik:** `grant()` her çağrıda C.6'daki 7 kuralı doğrular; ihlalde `PrivilegeEscalationError` + `security_events` kaydı.

---

## E.3 İçerik

### `Page.Service`
Sayfa CRUD, slug üretimi, publish/unpublish, versiyon, render için veri hazırlama.
- **Bağımlılık:** Page.Repo, PageVersion.Repo, Storage.Service, ResourcePermission.Service, Theme.Service, Cache.Service, Sanitize (Functions)
- **Event:** `page.created`, `page.updated`, `page.published`, `page.unpublished`, `page.deleted`, `page.restored`, `page.purged`, `page.version_restored`
- **Transaction:** `create()` → pages INSERT + resource_permissions (FULL_ACCESS) + page_versions v1 → tek transaction. Dosya yazımı commit sonrası; başarısızsa telafi silme.
- **Kritik:** `custom_head`/`custom_body` ve page HTML **sanitize edilmez ama izole edilir** — bkz. S bölümü (Custom Page izolasyonu, T-03).

### `PageVersion.Service`
Versiyon oluşturma (her design kaydında), listeleme, restore.
- Restore = yeni versiyon oluşturur, eskiyi silmez (geri alınabilirlik).

### `Report.Service`
Rapor CRUD, .mrt yönetimi, publish, versiyon.
- **Event:** `report.created`, `report.updated`, `report.published`, `report.deleted`, `report.restored`, `report.purged`

### `ReportExport.Service`
Export isteğini doğrular, Job'a devreder, sonucu takip eder.
- **Event:** `report.export_requested`, `report.generated`, `report.export_failed`

### `Stimulsoft.Service`
Designer/Viewer için .mrt okuma-yazma, veri kaynağı köprüsü, export çağrısı.
- **Kritik:** Rapor içindeki veri kaynağı **serbest SQL çalıştıramaz**. Yalnızca `data_source_key` ile kayıtlı, önceden tanımlı ve parametreli sorgular çağrılabilir (bkz. T-04).

### `Theme.Service`
Tema CRUD, token birleştirme (base + component override), CSS üretimi, varsayılan tema, dependency check.
- **Event:** `theme.created`, `theme.updated`, `theme.deleted`, `theme.applied`

### `Language.Service`
Dil dosyası yükleme, `t()` çözümleme, fallback zinciri, eksik anahtar raporu.
- **Fallback:** `kullanıcı dili → varsayılan dil → anahtarın kendisi`. Eksik anahtar production'da sessiz, development'ta uyarı loglar.

---

## E.4 Destek

### `Ticket.Service`
Ticket oluşturma (üye + misafir), mesaj ekleme, atama, durum, kapatma, misafir devri.
- **Event:** `ticket.created`, `ticket.replied`, `ticket.assigned`, `ticket.status_changed`, `ticket.closed`, `ticket.claimed`
- **Kritik:** Misafir ticket'ında `guest_token` yalnız **oluşturma anında** e-postayla gönderilir; ekranda tekrar gösterilmez, DB'de hash'li.

### `Support.Service`
Canlı destek oturumu: talep, kuyruk, kabul, mesaj, kapatma, geçmiş.
- **Event:** `support.requested`, `support.accepted`, `support.message`, `support.closed`, `support.abandoned`
- **Kritik:** Ziyaretçiye giden her payload `agent_alias` ile serialize edilir. Ajanın gerçek adı/ID'si **hiçbir socket mesajında bulunmaz**.

---

## E.5 Bildirim & Mail

### `Notification.Service`
Bildirim oluştur, okundu işaretle, kullanıcı tercihlerine göre kanal seç, socket'e it.
- **Bağımlılık:** Notification.Repo, NotificationPreference.Repo, Socket.Service, Job.Service

### `Mail.Service`
Şablon çözümle (dil duyarlı), değişken doldur, Job'a kuyrukla, gönderim sonucunu logla.
- **Kritik:** Doğrudan senkron gönderim yok (test hariç); her mail `mail.send` job'ı olarak kuyruklanır.

---

## E.6 Altyapı Servisleri

### `Settings.Service`
Ayar oku/yaz, tip dönüştür, **clamp uygula**, cache'le, geçmiş yaz.
- **API:** `get(key)`, `getGroup(group)`, `set(key, value, ctx)`, `getLimit(key)`
- **Kritik:** `get()` her okumada `Config/Limits.js`'teki min/max clamp'i uygular. Clamp devreye girerse `SECURITY_SETTING_CLAMPED` güvenlik olayı üretilir.
- **Event:** `setting.changed`

### `Cache.Service`
Sürücü bağımsız cache (in-memory başlangıç). `get/set/delete/deleteByTag/flush`, TTL, tag tabanlı invalidation.

### `Lock.Service`
Merkezî kilit: `acquire(key, ttl, holder)`, `release`, `withLock(key, fn)`.
- Kullanım: backup, restore, migration, scheduler tekilliği, purge.

### `Storage.Service`
Dosya yaz/oku/sil/taşı, güvenli path çözümleme, checksum, `files` tablosuna kayıt.
- **Kritik:** Her path `Paths.resolveSafe(base, userInput)` üzerinden geçer; `..` normalize sonrası base dışına çıkıyorsa `PathTraversalError`.

### `Upload.Service`
Yükleme doğrulaması: boyut, mime, uzantı, **magic byte**, isim sanitizasyonu, rastgele depolama adı.
- **Event:** `file.uploaded`, `file.rejected`

### `Job.Service`
Job kuyruğa alma, durum sorgulama, retry, cancel.
- **Event:** `job.queued`, `job.started`, `job.completed`, `job.failed`, `job.retrying`

### `Scheduler.Service`
Task tanımı yönetimi, `next_run` hesabı, manuel tetikleme, geçmiş.
- **Event:** `scheduler.task_started`, `scheduler.task_completed`, `scheduler.task_failed`

### `Backup.Service`
Yedek alma, şifreleme, checksum, doğrulama, restore, retention.
- **Event:** `backup.started`, `backup.completed`, `backup.failed`, `backup.restored`
- **Kritik:** Restore öncesi **otomatik pre-restore yedeği** alınır. Restore `Lock.Service` altında çalışır; backup çalışırken restore reddedilir.

### `Audit.Service`
Denetim kaydı yaz. Yalnız INSERT. `before/after` verisi redaction'dan geçer.

### `SecurityEvent.Service`
Güvenlik olayı yaz, eşik aşımında bildirim/alarm üret.

### `Error.Service`
Hata yakala → normalize → fingerprint → kaydet/artır → bildir. Bkz. L bölümü.

### `Trace.Service`
Request ID üret, span topla, örneklemeye göre kalıcılaştır. Bkz. L bölümü.

### `RateLimit.Service`
Sayaç artır, pencere yönet, blok uygula. Scope: IP / EMAIL / USER / API_KEY / DEVICE.
- **Event:** `security.rate_limited`

### `Search.Service`
Global arama + komut ayrıştırma (`#debug#`, `#error ERR-…`).
- **Kritik:** Her sonuç kümesi `Permission.Service.filterAccessible` ile süzülür. Erişilemeyen kayıt **sonuçta sayı olarak bile** görünmez.

### `Health.Service`
Bileşen sağlık kontrolleri, yanıt süresi ölçümü, `health_checks` kaydı.

### `Webhook.Service`
Abonelik yönetimi, payload üretimi, imza, teslimat Job'ı, retry, otomatik devre dışı bırakma.
- **Event:** `webhook.delivered`, `webhook.failed`, `webhook.disabled`

### `ApiKey.Service`
Key üretimi (`key_id` + secret bir kez gösterilir), doğrulama, scope kesişimi, kullanım güncelleme, iptal.

### `Dependency.Service`
Silme öncesi kullanım ilişkisi sorgusu: "Bu tema 12 Page ve 4 Report tarafından kullanılıyor."
- **API:** `checkUsage(resourceType, resourceId)` → `[{type, count, samples[]}]`

### `Socket.Service`
Socket registry, kullanıcıya/odaya yayın, bağlantı sayısı, rate limit köprüsü.

---

## E.7 Service Bağımlılık Grafiği (özet)

```
Auth ──► Session ──► Settings
  │        └──► SecurityEvent
  ├──► Password, TwoFactor, OAuth, Captcha
  ├──► RateLimit ──► Settings
  └──► Mail ──► Job

Page/Report ──► ResourcePermission ──► Permission ──► Cache
     │              └──► Audit
     ├──► Storage ──► Upload
     └──► Theme

EventBus ◄── (tüm domain servisleri)
   └──► Notification ──► Socket
   └──► Audit
   └──► Webhook ──► Job
   └──► Cache (invalidation)

Error ◄── (her katman)
Trace ◄── (her katman)
Logger ◄── (her katman)
```

**Döngü yasağı:** `Permission.Service` hiçbir domain servisine bağımlı değildir (yalnız repo + cache). Bu, döngüsel bağımlılığı yapısal olarak imkânsız kılar.
