# K. SECURITY ARCHITECTURE

## K.1 Savunma Katmanları

```
┌─────────────────────────────────────────────────────────┐
│ 0. Ağ / Reverse Proxy   TLS, HSTS, gerçek IP, body cap  │
├─────────────────────────────────────────────────────────┤
│ 1. Transport & Headers  CSP, XFO, Referrer, Permissions │
├─────────────────────────────────────────────────────────┤
│ 2. Rate Limiting        IP / e-posta / kullanıcı / key   │
├─────────────────────────────────────────────────────────┤
│ 3. Session & CSRF       rotation, timeout, token         │
├─────────────────────────────────────────────────────────┤
│ 4. Authentication       parola, 2FA, OAuth, reCAPTCHA    │
├─────────────────────────────────────────────────────────┤
│ 5. Authorization        RBAC + resource permission       │
├─────────────────────────────────────────────────────────┤
│ 6. Input Validation     şema + allowlist + sanitizasyon  │
├─────────────────────────────────────────────────────────┤
│ 7. Business Rules       re-auth, son admin, escalation   │
├─────────────────────────────────────────────────────────┤
│ 8. Data Access          parameterized, mass assignment   │
├─────────────────────────────────────────────────────────┤
│ 9. Output Encoding      EJS escape, JSON, header         │
├─────────────────────────────────────────────────────────┤
│10. Audit & Monitoring   audit, security_events, alarm    │
└─────────────────────────────────────────────────────────┘
```

Her katman bağımsız çalışır. Bir katmanın atlanması diğerlerini geçersiz kılmaz.

## K.2 Security Headers

`SecurityHeaders.Middleware` tarafından **her yanıta** uygulanır (hata sayfaları dahil):

| Header | Değer | Not |
|---|---|---|
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` | Yalnız HTTPS'te; `preload` opsiyonel karar |
| `Content-Security-Policy` | K.3'e bakınız | Sayfa tipine göre değişir |
| `X-Content-Type-Options` | `nosniff` | |
| `X-Frame-Options` | `DENY` | CSP `frame-ancestors` ile birlikte (eski tarayıcı) |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=(), payment=(), usb=()` | |
| `Cross-Origin-Opener-Policy` | `same-origin` | |
| `Cross-Origin-Resource-Policy` | `same-origin` | |
| `X-Permitted-Cross-Domain-Policies` | `none` | |
| `Cache-Control` | hassas sayfalarda `no-store, private` | Oturum içeren her sayfa |
| `X-Powered-By` | **kaldırılır** | Bilgi sızıntısı |
| `Server` | mümkünse maskelenir | Reverse proxy seviyesinde |

## K.3 CSP Politikaları

Üç ayrı profil:

**Profil A — Dashboard ve normal sayfalar (en sıkı)**
```
default-src 'self';
script-src 'self' 'nonce-{RANDOM}';
style-src 'self' 'nonce-{RANDOM}';
img-src 'self' data:;
font-src 'self';
connect-src 'self' wss://{host};
frame-ancestors 'none';
form-action 'self';
base-uri 'self';
object-src 'none';
```
Her istekte kriptografik nonce üretilir, `res.locals.cspNonce` olarak view'a gider. **Inline script yasak, nonce'suz çalışmaz.**

**Profil B — Custom Page render (izole)**
Kullanıcı HTML/CSS/JS'i çalıştığı için ayrı ve daha kısıtlı:
```
default-src 'none';
script-src 'unsafe-inline' 'self';
style-src 'unsafe-inline' 'self';
img-src 'self' data:;
connect-src 'none';           ← sayfa JS'i sunucuya istek atamaz
frame-ancestors 'self';
form-action 'none';
sandbox allow-scripts;         ← iframe içinde, farklı origin
```
> Bu profil **`sandbox` iframe içinde ve ayrı bir origin/subdomain'de** servis edilmelidir. Aksi halde custom page JS'i ana oturum cookie'sine erişebilir. Bu, **T-03'te karar bekleyen kritik maddedir.**

**Profil C — Stimulsoft Designer**
Stimulsoft'un inline gereksinimleri nedeniyle nonce/hash listesi ayrı yönetilir; `unsafe-eval` gerekiyorsa yalnız bu route'ta ve yalnız `reports.design` yetkisi olanlara verilir.

## K.4 Session Güvenliği

**Cookie ayarları**

| Ayar | Değer |
|---|---|
| `httpOnly` | `true` |
| `secure` | `true` (production) |
| `sameSite` | `Lax` (OAuth dönüşü için; `Strict` OAuth callback'i kırar) |
| `path` | `/` |
| `domain` | açıkça belirtilmez (host-only) |
| Cookie adı | jenerik (`sid`) — teknoloji sızdırmaz |

**Yaşam döngüsü**

| Olay | Davranış |
|---|---|
| Login | Yeni session, eski anonim session **yok edilir** (session fixation) |
| 2FA geçildi | **Rotation** — yeni token, eskisi `ROTATED` |
| Re-auth | **Rotation** + `reauth_at` güncellenir |
| Parola değişti | Mevcut hariç **tüm** oturumlar revoke |
| 2FA kapatıldı | Tüm oturumlar revoke |
| E-posta değişti | Tüm oturumlar revoke + iki adrese de bildirim |
| Rol/yetki değişti | Permission cache invalidate (oturum revoke edilmez) |
| Idle timeout | `idle_expires_at` geçildi → geçersiz |
| Absolute timeout | `absolute_expires_at` geçildi → geçersiz (remember me dahil) |
| Logout | `revoked_at` set, cookie silinir |

**Remember Me:** Ayrı uzun ömürlü token değil, aynı session'ın `is_remembered = 1` ve daha uzun `absolute_expires_at` değeri. Remember'lı oturum **hassas işlem yapamaz** — re-auth zorunlu.

## K.5 Re-Authentication

Kritik işlemler `RequireReauth(maxAge)` ile korunur. `session.reauth_at` içinde `maxAge` saniyeden yeni bir doğrulama yoksa kullanıcı yeniden parola (ve 2FA açıksa kod) girer.

| İşlem | Max yaş | 2FA zorunlu |
|---|:--:|:--:|
| Parola değiştirme | 300s | ✘ |
| 2FA kapatma | 300s | ✔ |
| API Key oluşturma/iptal | 300s | ✘ |
| Yetki/rol atama | 300s | ✘ |
| FULL_ACCESS verme | 300s | ✔ |
| Kullanıcı silme/kalıcı silme | 300s | ✔ |
| Güvenlik ayarları / limit değişimi | 300s | ✔ |
| Webhook oluşturma/düzenleme | 300s | ✘ |
| Yedek indirme | 300s | ✔ |
| **Yedek geri yükleme** | **120s** | ✔ |
| Tüm oturumları sonlandırma | 600s | ✘ |

## K.6 Brute Force ve Hesap Koruması

Çok boyutlu sayaç — hepsi Settings'ten yönetilir:

| Scope | Varsayılan | Eylem |
|---|---|---|
| IP + `login` | 10 / 15 dk | 15 dk blok |
| E-posta + `login` | 5 / 15 dk | Hesap `locked_until` |
| Kullanıcı + `login` | 5 / 15 dk | Hesap kilidi + bildirim maili |
| Cihaz parmak izi + `login` | 10 / 1 sa | Blok |
| IP + `password_reset` | 3 / 1 sa | Blok |
| IP + `register` | 5 / 1 sa | Blok |
| IP + `ticket.guest` | 5 / 1 sa | Blok |
| IP + `api` | Settings | 429 |
| API Key + `api` | Settings | 429 |

**Kademeli yanıt:** 3 başarısız denemeden sonra reCAPTCHA zorunlu, 5'ten sonra kilit. Kilit süresi ardışık kilitlerde artar (`lockDuration * 2^lockCount`, tavan Settings'ten).

**Enumeration koruması:** Kilitli hesapta da başarısız girişte **aynı jenerik mesaj** verilir; "hesap kilitli" bilgisi yalnız e-posta ile sahibine gider.

## K.7 Account Enumeration

| Akış | Yanlış davranış | Doğru davranış |
|---|---|---|
| Login | "Kullanıcı bulunamadı" / "Parola hatalı" | Tek mesaj: "E-posta veya parola hatalı." |
| Forgot password | "Bu e-posta kayıtlı değil" | "Eğer bu e-posta kayıtlıysa, sıfırlama bağlantısı gönderildi." |
| Register | "Bu e-posta zaten kayıtlı" | "Kayıt işlemi alındı, e-postanızı kontrol edin." + mevcut hesaba "birisi bu adresle kaydolmaya çalıştı" maili |
| E-posta doğrulama | Farklı hata mesajları | Tek jenerik mesaj |
| API | 404 vs 403 farkı | Yetkisiz erişimde **404** (kaynağın varlığını sızdırma) |

**Timing:** Kullanıcı bulunamadığında da sabit bir sahte hash karşılaştırması yapılır; yanıt süresi ayırt edici olmaz.

## K.8 Son Super Admin Koruması

`Role.Service` ve `User.Service` içinde, **transaction içinde ve kilit altında** doğrulanır:

```
Engellenen işlemler (sistemde aktif Super Admin sayısı == 1 ise):
  - O kullanıcıyı silmek (soft veya kalıcı)
  - Status'unu ACTIVE dışına almak
  - SUPER_ADMIN rolünü kaldırmak
  - SUPER_ADMIN rolünü silmek
  - SUPER_ADMIN rolünden kritik yetkileri çıkarmak
```

**Yarış koşulu:** İki admin aynı anda birbirini silerse ikisi de "diğeri var" görüp geçebilir. Çözüm: bu işlemler `Lock.Service.withLock('superadmin.guard')` altında ve sayım `SELECT ... FOR UPDATE` eşdeğeriyle (SQLite: `BEGIN IMMEDIATE`) yapılır.

**Kendi kendini kilitleme:** Kullanıcı kendi Super Admin rolünü kaldıramaz (başka Super Admin olsa bile) — kaza koruması. Yalnız başka bir Super Admin yapabilir.

## K.9 Limit Yönetimi ve Clamp

```
Admin Dashboard değeri girer
        ↓
Settings.Service.set()
        ↓
1. Tip doğrulama       (INT / BOOL / JSON …)
2. DB min/max kontrolü (settings.min_value / max_value)
3. Config/Limits.js HARD CLAMP   ← nihai otorite
        ↓
    Değer değiştiyse:
      security_events: SECURITY_SETTING_CLAMPED
      Admin'e uyarı: "Girilen değer güvenli aralığa çekildi."
        ↓
DB'ye yaz + setting_history + cache invalidate
```

**Hard clamp örnekleri (`Config/Limits.js`):**

| Key | default | min | max | Neden |
|---|---|---|---|---|
| `SECURITY.LOGIN.MAX_ATTEMPTS` | 5 | 3 | 20 | 1 = kullanılamaz, 1000 = koruma yok |
| `SECURITY.LOGIN.LOCK_MINUTES` | 15 | 1 | 1440 | |
| `SESSION.IDLE_TIMEOUT_MINUTES` | 60 | 5 | 1440 | 1 dk = kullanılamaz |
| `SESSION.ABSOLUTE_TIMEOUT_HOURS` | 12 | 1 | 720 | 30 gün üstü risk |
| `SESSION.REMEMBER_DAYS` | 30 | 1 | 90 | |
| `API.RATE_LIMIT_PER_MINUTE` | 60 | 1 | 10000 | |
| `API.MAX_BODY_BYTES` | 1 MB | 1 KB | 10 MB | DoS |
| `UPLOAD.MAX_SIZE_BYTES` | 10 MB | 1 KB | 100 MB | Disk |
| `UPLOAD.MAX_FILES_PER_REQUEST` | 5 | 1 | 20 | |
| `TICKET.ATTACHMENT_MAX_BYTES` | 5 MB | 1 KB | 25 MB | |
| `TICKET.MAX_MESSAGES` | 200 | 10 | 1000 | |
| `SOCKET.MESSAGES_PER_MINUTE` | 60 | 5 | 600 | Spam |
| `SOCKET.CONNECTIONS_PER_IP` | 5 | 1 | 50 | |
| `WEBHOOK.MAX_ATTEMPTS` | 5 | 1 | 10 | |
| `WEBHOOK.TIMEOUT_SECONDS` | 10 | 1 | 30 | Uzun timeout = kaynak tüketimi |
| `JOBS.MAX_ATTEMPTS` | 3 | 1 | 10 | |
| `JOBS.DEFAULT_TIMEOUT_SECONDS` | 300 | 10 | 7200 | |
| `RETENTION.SOFT_DELETE_DAYS` | 10 | 1 | 365 | 0 = anında kalıcı silme, yasak |
| `PERFORMANCE.REQUEST_TIMEOUT_SECONDS` | 30 | 5 | 300 | |
| `PERFORMANCE.QUERY_TIMEOUT_SECONDS` | 10 | 1 | 60 | |
| `PERFORMANCE.PAGINATION_MAX` | 100 | 10 | 500 | Bellek |
| `PASSWORD.MIN_LENGTH` | 10 | 8 | 128 | **8 altına inilemez** |

> **Değişmez kural:** Clamp değerleri `settings` tablosundan **okunmaz**. Kodda sabittir. Böylece DB'ye erişen bir saldırgan `MAX_ATTEMPTS = 999999` yazarak brute force korumasını kapatamaz.

## K.10 Secret Yönetimi

| Secret | Nerede | Nasıl |
|---|---|---|
| Session secret | `.env` | Uygulama başlangıcında zorunlu; yoksa **başlatma hatası** |
| DB bağlantı bilgisi | `.env` | |
| OAuth client secret | `.env` | |
| SMTP parolası | `.env` veya `settings` (`is_secret`) | Settings'te ise şifreli |
| Webhook secret | DB (`secret_encrypted`) | Uygulama anahtarıyla şifreli; imzalama için geri okunmalı |
| API Key secret | DB (`secret_hash`) | Argon2/bcrypt, **geri okunamaz**, bir kez gösterilir |
| 2FA secret | DB (`secret_encrypted`) | |
| Backup şifreleme anahtarı | `.env` / KMS | **T-13'te karar bekliyor** |
| Parola | DB (`password_hash`) | Argon2id tercih, bcrypt kabul |

**Kurallar**
- `.env` git'te yoktur; `.env.example` tüm anahtarları **boş** içerir.
- Uygulama açılışında zorunlu secret eksikse **sessizce default üretmez, başlatmayı durdurur**. (Mevcut koddaki `secret: 'secret-key'` bu kuralın ihlalidir.)
- Hiçbir secret log'a, error context'e, event payload'ına, Debug Center'a, API yanıtına düşmez → Logger redaction (bkz. L bölümü).

## K.11 Güvenlik Olayları ve Alarm

`security_events` tablosuna yazılan olaylar ve eşikleri:

| Event | Severity | Alarm eşiği |
|---|---|---|
| `LOGIN_SUCCESS` | INFO | Yeni cihaz/konum → kullanıcıya mail |
| `LOGIN_FAILED` | WARNING | 5/15dk → hesap kilidi + mail |
| `LOGIN_BLOCKED` | WARNING | 20/saat aynı IP → admin bildirimi |
| `PASSWORD_CHANGED` | INFO | Her zaman → kullanıcıya mail |
| `PASSWORD_RESET` | INFO | 3/saat aynı IP → admin |
| `SESSION_REVOKED` | INFO | |
| `2FA_ENABLED` / `2FA_DISABLED` | WARNING | Her zaman → kullanıcıya mail |
| `2FA_FAILED` | WARNING | 5/15dk → kilit |
| `OAUTH_CONNECTED` / `OAUTH_DISCONNECTED` | INFO | |
| `PERMISSION_CHANGED` | WARNING | Her zaman audit |
| `ROLE_CHANGED` | WARNING | Super Admin ataması → **kritik bildirim** |
| `PRIVILEGE_ESCALATION_ATTEMPT` | CRITICAL | **Her oluşumda** admin bildirimi |
| `API_KEY_CREATED` / `API_KEY_REVOKED` | WARNING | |
| `SUSPICIOUS_REQUEST` | WARNING | 10/saat → admin |
| `RATE_LIMIT_TRIGGERED` | INFO | 50/saat → admin |
| `SETTING_CLAMPED` | WARNING | Her zaman |
| `BACKUP_RESTORED` | CRITICAL | Her zaman → tüm adminlere |
| `FILE_UPLOAD_REJECTED` | WARNING | 10/saat aynı kullanıcı → inceleme |
| `PATH_TRAVERSAL_ATTEMPT` | CRITICAL | Her oluşumda |
| `SSRF_BLOCKED` | CRITICAL | Her oluşumda |
| `CSRF_FAILED` | WARNING | 10/saat → inceleme |

## K.12 Bakım Modu

`MaintenanceMode` middleware: aktifken `system.debug` yetkisi olanlar hariç herkese 503 + bakım sayfası döner. Restore işlemi sırasında otomatik açılır, bitince kapanır.
