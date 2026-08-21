# D. ROUTE MAP

Notasyon: `[A]` auth zorunlu · `[P:key]` permission zorunlu · `[R:TYPE:PERM]` kaynak yetkisi ·
`[G]` misafir token ile erişilebilir · `[C]` CSRF korumalı · `[RL]` rate limit · `[RA]` re-authentication

Tüm `POST/PUT/PATCH/DELETE` session tabanlı istekler otomatik `[C]`'dir; ayrıca yazılmadı.

---

## D.1 Website (`Routes/Website.Routes.js`)

| Method | Path | Koruma | Controller |
|---|---|---|---|
| GET | `/` | — | `Website/Home.index` |
| GET | `/about` | — | `Website/Static.about` |
| GET | `/contact` | — | `Website/Contact.form` |
| POST | `/contact` | `[RL]` | `Website/Contact.submit` → ticket oluşturur |
| GET | `/information` | — | `Website/Static.information` |
| GET | `/language/:code` | — | `Website/Locale.switch` |
| GET | `/theme/:key` | — | `Website/Theme.switch` |
| GET | `/robots.txt` | — | `Website/Seo.robots` |
| GET | `/sitemap.xml` | — | `Website/Seo.sitemap` (yalnız PUBLIC pages) |
| GET | `/health` | — | `Website/Health.liveness` (sadece `{status:"ok"}`) |

## D.2 Auth (`Routes/Auth.Routes.js`)

| Method | Path | Koruma | Açıklama |
|---|---|---|---|
| GET | `/auth/login` | — | Login formu |
| POST | `/auth/login` | `[RL]` | E-posta+parola+reCAPTCHA |
| GET | `/auth/register` | — | Kayıt formu |
| POST | `/auth/register` | `[RL]` | Kayıt + doğrulama maili |
| POST | `/auth/logout` | `[A]` | Oturumu revoke eder |
| GET | `/auth/forgot-password` | — | Form |
| POST | `/auth/forgot-password` | `[RL]` | **Her zaman aynı yanıt** (enumeration yok) |
| GET | `/auth/reset-password/:token` | `[RL]` | Form (token geçerlilik kontrolü) |
| POST | `/auth/reset-password` | `[RL]` | Parola değiştir + **tüm oturumları revoke** |
| GET | `/auth/verify-email/:token` | `[RL]` | E-posta doğrulama |
| POST | `/auth/verify-email/resend` | `[A][RL]` | Yeniden gönder |
| GET | `/auth/two-factor` | — | 2FA kod ekranı (yarım oturum) |
| POST | `/auth/two-factor` | `[RL]` | Kod doğrula → tam oturum |
| POST | `/auth/two-factor/recovery` | `[RL]` | Kurtarma kodu |
| GET | `/auth/google` | `[RL]` | OAuth başlat (state + PKCE) |
| GET | `/auth/google/callback` | `[RL]` | OAuth dönüş |
| GET | `/auth/apple` | `[RL]` | OAuth başlat |
| POST | `/auth/apple/callback` | `[RL]` | Apple `form_post` ile döner |
| GET | `/auth/reauth` | `[A]` | Kritik işlem öncesi doğrulama ekranı |
| POST | `/auth/reauth` | `[A][RL]` | Parola/2FA doğrula → `session.reauth_at` |

## D.3 Kullanıcı Alanı (`Routes/User.Routes.js`)

| Method | Path | Koruma |
|---|---|---|
| GET | `/account` | `[A]` |
| GET | `/account/profile` | `[A]` |
| POST | `/account/profile` | `[A]` |
| POST | `/account/avatar` | `[A][RL]` |
| GET | `/account/security` | `[A]` |
| POST | `/account/password` | `[A][RA]` |
| GET | `/account/security/sessions` | `[A]` |
| POST | `/account/security/sessions/:uid/revoke` | `[A]` |
| POST | `/account/security/sessions/revoke-all` | `[A][RA]` |
| GET | `/account/security/devices` | `[A]` |
| POST | `/account/security/devices/:id/revoke` | `[A]` |
| GET | `/account/security/login-history` | `[A]` |
| GET | `/account/security/two-factor` | `[A]` |
| POST | `/account/security/two-factor/enable` | `[A][RA]` |
| POST | `/account/security/two-factor/confirm` | `[A]` |
| POST | `/account/security/two-factor/disable` | `[A][RA]` |
| POST | `/account/security/two-factor/recovery-codes` | `[A][RA]` |
| GET | `/account/connections` | `[A]` (Google/Apple bağlantıları) |
| POST | `/account/connections/:provider/disconnect` | `[A][RA]` |
| GET | `/account/preferences` | `[A]` (dil, tema, timezone, bildirim) |
| POST | `/account/preferences` | `[A]` |
| GET | `/account/notifications` | `[A]` |
| POST | `/account/notifications/:uid/read` | `[A]` |
| POST | `/account/notifications/read-all` | `[A]` |
| GET | `/account/tickets` | `[A]` |
| GET | `/account/tickets/new` | `[A]` |
| POST | `/account/tickets` | `[A][RL]` |
| GET | `/account/tickets/:no` | `[A]` |
| POST | `/account/tickets/:no/reply` | `[A][RL]` |
| POST | `/account/tickets/:no/close` | `[A]` |
| GET | `/account/api-keys` | `[A][P:apikeys.view]` |
| POST | `/account/api-keys` | `[A][P:apikeys.manage][RA]` |
| POST | `/account/api-keys/:id/revoke` | `[A][P:apikeys.manage][RA]` |

## D.4 Misafir Ticket

| Method | Path | Koruma |
|---|---|---|
| GET | `/ticket/:token` | `[G][RL]` — secure token ile erişim |
| POST | `/ticket/:token/reply` | `[G][RL]` |
| POST | `/ticket/:token/close` | `[G]` |

Token `auth_tokens` tablosundan (`type=TICKET_ACCESS`) doğrulanır; hash'li saklanır, süreli ve tek ticket'a bağlıdır.

## D.5 Pages (Public + Yönetim)

| Method | Path | Koruma |
|---|---|---|
| GET | `/pages/:slug` | `[R:PAGE:VIEW]` + visibility kuralı |
| GET | `/pages/view/:slug` | `[R:PAGE:VIEW]` (kanonik görüntüleme) |
| GET | `/pages/:slug/asset/:file` | `[R:PAGE:VIEW]` — page css/js/img servis noktası |
| GET | `/admin/pages` | `[A][P:pages.view]` |
| GET | `/admin/pages/create` | `[A][P:pages.create]` |
| POST | `/admin/pages` | `[A][P:pages.create]` |
| GET | `/admin/pages/:slug/edit` | `[A][R:PAGE:EDIT]` |
| POST | `/admin/pages/:slug` | `[A][R:PAGE:EDIT]` |
| GET | `/admin/pages/:slug/design` | `[A][R:PAGE:DESIGN]` |
| POST | `/admin/pages/:slug/design` | `[A][R:PAGE:DESIGN]` |
| POST | `/admin/pages/:slug/publish` | `[A][R:PAGE:PUBLISH]` |
| POST | `/admin/pages/:slug/unpublish` | `[A][R:PAGE:PUBLISH]` |
| GET | `/admin/pages/:slug/versions` | `[A][R:PAGE:EDIT]` |
| GET | `/admin/pages/:slug/versions/:v` | `[A][R:PAGE:EDIT]` |
| POST | `/admin/pages/:slug/versions/:v/restore` | `[A][R:PAGE:EDIT]` |
| GET | `/admin/pages/:slug/permissions` | `[A][R:PAGE:MANAGE]` |
| POST | `/admin/pages/:slug/permissions` | `[A][R:PAGE:MANAGE][RA]` |
| DELETE | `/admin/pages/:slug/permissions/:id` | `[A][R:PAGE:MANAGE]` |
| POST | `/admin/pages/:slug/delete` | `[A][R:PAGE:DELETE]` |
| GET | `/admin/pages/trash` | `[A][P:pages.view]` |
| POST | `/admin/pages/:id/restore` | `[A][P:pages.restore]` |
| POST | `/admin/pages/:id/purge` | `[A][P:pages.purge][RA]` |

## D.6 Reports

| Method | Path | Koruma |
|---|---|---|
| GET | `/reports` | `[A]` — erişilebilir raporlar listesi |
| GET | `/reports/view/:slug` | `[R:REPORT:VIEW]` |
| GET | `/reports/design/:slug` | `[A][R:REPORT:DESIGN]` |
| POST | `/reports/design/:slug` | `[A][R:REPORT:DESIGN]` — .mrt kaydet |
| GET | `/reports/edit/:slug` | `[A][R:REPORT:EDIT]` |
| POST | `/reports/edit/:slug` | `[A][R:REPORT:EDIT]` |
| POST | `/reports/:slug/export` | `[A][R:REPORT:EXPORT][RL]` → Job |
| GET | `/reports/exports/:uid` | `[A]` — kendi export'u veya EXPORT yetkisi |
| GET | `/reports/exports/:uid/download` | `[A]` |
| POST | `/reports/:slug/data` | `[A][R:REPORT:VIEW][RL]` — Stimulsoft veri köprüsü |
| GET | `/admin/reports` | `[A][P:reports.view]` |
| POST | `/admin/reports` | `[A][P:reports.create]` |
| POST | `/admin/reports/:slug/publish` | `[A][R:REPORT:PUBLISH]` |
| GET | `/admin/reports/:slug/versions` | `[A][R:REPORT:EDIT]` |
| POST | `/admin/reports/:slug/versions/:v/restore` | `[A][R:REPORT:EDIT]` |
| GET | `/admin/reports/:slug/permissions` | `[A][R:REPORT:MANAGE]` |
| POST | `/admin/reports/:slug/permissions` | `[A][R:REPORT:MANAGE][RA]` |
| POST | `/admin/reports/:slug/delete` | `[A][R:REPORT:DELETE]` |
| GET | `/admin/reports/trash` | `[A][P:reports.view]` |
| POST | `/admin/reports/:id/restore` | `[A][P:reports.restore]` |
| POST | `/admin/reports/:id/purge` | `[A][P:reports.purge][RA]` |

## D.7 Admin Dashboard

### Genel
| Method | Path | Koruma |
|---|---|---|
| GET | `/admin` | `[A][P:dashboard.view]` |
| GET | `/admin/search` | `[A][P:search.global]` |

### Users & Roles
| Method | Path | Koruma |
|---|---|---|
| GET | `/admin/users` | `[P:users.view]` |
| GET | `/admin/users/create` | `[P:users.create]` |
| POST | `/admin/users` | `[P:users.create]` |
| GET | `/admin/users/:uid` | `[P:users.view]` |
| POST | `/admin/users/:uid` | `[P:users.edit]` |
| POST | `/admin/users/:uid/status` | `[P:users.edit][RA]` |
| POST | `/admin/users/:uid/roles` | `[P:permissions.assign][RA]` |
| POST | `/admin/users/:uid/permissions` | `[P:permissions.assign][RA]` |
| GET | `/admin/users/:uid/sessions` | `[P:users.sessions.manage]` |
| POST | `/admin/users/:uid/sessions/revoke-all` | `[P:users.sessions.manage][RA]` |
| POST | `/admin/users/:uid/delete` | `[P:users.delete][RA]` |
| GET | `/admin/users/trash` | `[P:users.view]` |
| POST | `/admin/users/:id/restore` | `[P:users.restore]` |
| POST | `/admin/users/:id/purge` | `[P:users.purge][RA]` |
| GET | `/admin/roles` | `[P:roles.view]` |
| POST | `/admin/roles` | `[P:roles.manage]` |
| POST | `/admin/roles/:id` | `[P:roles.manage]` |
| POST | `/admin/roles/:id/permissions` | `[P:permissions.assign][RA]` |
| POST | `/admin/roles/:id/delete` | `[P:roles.manage][RA]` |
| GET | `/admin/permissions` | `[P:roles.view]` |

### Tickets & Support
| Method | Path | Koruma |
|---|---|---|
| GET | `/admin/tickets` | `[P:tickets.view]` |
| GET | `/admin/tickets/:no` | `[P:tickets.view]` |
| POST | `/admin/tickets/:no/reply` | `[P:tickets.reply]` |
| POST | `/admin/tickets/:no/note` | `[P:tickets.reply]` |
| POST | `/admin/tickets/:no/assign` | `[P:tickets.assign]` |
| POST | `/admin/tickets/:no/status` | `[P:tickets.close]` |
| GET | `/admin/support` | `[P:support.manage]` |
| GET | `/admin/support/queue` | `[P:support.agent]` |
| GET | `/admin/support/:uid` | `[P:support.agent]` |
| GET | `/admin/support/history` | `[P:support.manage]` |

### İçerik Yönetimi
| Method | Path | Koruma |
|---|---|---|
| GET | `/admin/themes` | `[P:themes.view]` |
| POST | `/admin/themes` | `[P:themes.manage]` |
| GET | `/admin/themes/:key/edit` | `[P:themes.manage]` |
| POST | `/admin/themes/:key` | `[P:themes.manage]` |
| POST | `/admin/themes/:key/default` | `[P:themes.manage]` |
| POST | `/admin/themes/:key/delete` | `[P:themes.manage]` (dependency check) |
| GET | `/admin/languages` | `[P:languages.view]` |
| POST | `/admin/languages` | `[P:languages.manage]` |
| GET | `/admin/languages/:code/translations` | `[P:languages.manage]` |
| POST | `/admin/languages/:code/translations` | `[P:languages.manage]` |
| GET | `/admin/notifications` | `[P:notifications.broadcast]` |
| POST | `/admin/notifications/broadcast` | `[P:notifications.broadcast][RA]` |

### Sistem
| Method | Path | Koruma |
|---|---|---|
| GET | `/admin/jobs` | `[P:jobs.view]` |
| GET | `/admin/jobs/:uid` | `[P:jobs.view]` |
| POST | `/admin/jobs/:uid/retry` | `[P:jobs.manage]` |
| POST | `/admin/jobs/:uid/cancel` | `[P:jobs.manage]` |
| POST | `/admin/jobs/:uid/delete` | `[P:jobs.manage]` |
| GET | `/admin/scheduler` | `[P:scheduler.view]` |
| POST | `/admin/scheduler/:key` | `[P:scheduler.manage]` |
| POST | `/admin/scheduler/:key/toggle` | `[P:scheduler.manage]` |
| POST | `/admin/scheduler/:key/run` | `[P:scheduler.manage]` |
| GET | `/admin/scheduler/:key/history` | `[P:scheduler.view]` |
| GET | `/admin/logs` | `[P:logs.view]` |
| GET | `/admin/logs/audit` | `[P:audit.view]` |
| GET | `/admin/errors` | `[P:errors.view]` |
| GET | `/admin/errors/:errorId` | `[P:errors.view]` |
| POST | `/admin/errors/:errorId/status` | `[P:errors.manage]` |
| GET | `/admin/debug` | `[P:system.debug]` |
| GET | `/admin/debug/request/:requestId` | `[P:system.debug]` |
| GET | `/admin/health` | `[P:system.health]` |
| GET | `/admin/backups` | `[P:backup.view]` |
| POST | `/admin/backups` | `[P:backup.create]` |
| GET | `/admin/backups/:uid/download` | `[P:backup.view][RA]` |
| POST | `/admin/backups/:uid/restore` | `[P:backup.restore][RA]` |
| POST | `/admin/backups/:uid/verify` | `[P:backup.view]` |
| POST | `/admin/backups/:uid/delete` | `[P:backup.delete][RA]` |

### Güvenlik & Ayarlar
| Method | Path | Koruma |
|---|---|---|
| GET | `/admin/security` | `[P:security.events.view]` |
| GET | `/admin/security/sessions` | `[P:users.sessions.manage]` |
| GET | `/admin/security/events` | `[P:security.events.view]` |
| GET | `/admin/security/limits` | `[P:settings.security.manage]` |
| POST | `/admin/security/limits` | `[P:settings.security.manage][RA]` |
| GET | `/admin/security/api-keys` | `[P:apikeys.view]` |
| POST | `/admin/security/api-keys/:id/revoke` | `[P:apikeys.manage][RA]` |
| GET | `/admin/security/webhooks` | `[P:webhooks.view]` |
| POST | `/admin/security/webhooks` | `[P:webhooks.manage][RA]` |
| POST | `/admin/security/webhooks/:uid` | `[P:webhooks.manage]` |
| POST | `/admin/security/webhooks/:uid/test` | `[P:webhooks.manage]` |
| GET | `/admin/security/webhooks/:uid/deliveries` | `[P:webhooks.view]` |
| POST | `/admin/security/webhooks/:uid/deliveries/:id/retry` | `[P:webhooks.manage]` |
| GET | `/admin/settings` | `[P:settings.view]` |
| GET | `/admin/settings/:group` | `[P:settings.view]` |
| POST | `/admin/settings/:group` | `[P:settings.manage]` |

## D.8 API v1 (`/api/v1`)

Tüm API route'ları: `[RL]` + API auth (Bearer session token veya API Key) + JSON error format.
CSRF **uygulanmaz** (cookie tabanlı olmayan kimlik doğrulama kullanıldığında); cookie ile gelen API isteği CSRF'e tabidir.

| Method | Path | Permission |
|---|---|---|
| GET | `/api/v1/me` | auth |
| GET | `/api/v1/users` | `users.view` |
| POST | `/api/v1/users` | `users.create` |
| GET | `/api/v1/users/:uid` | `users.view` |
| PATCH | `/api/v1/users/:uid` | `users.edit` |
| DELETE | `/api/v1/users/:uid` | `users.delete` |
| GET | `/api/v1/pages` | `pages.view` (permission-aware liste) |
| GET | `/api/v1/pages/:slug` | `R:PAGE:VIEW` |
| POST | `/api/v1/pages` | `pages.create` |
| PATCH | `/api/v1/pages/:slug` | `R:PAGE:EDIT` |
| DELETE | `/api/v1/pages/:slug` | `R:PAGE:DELETE` |
| GET | `/api/v1/reports` | `reports.view` |
| GET | `/api/v1/reports/:slug` | `R:REPORT:VIEW` |
| POST | `/api/v1/reports/:slug/export` | `R:REPORT:EXPORT` → 202 + job uid |
| GET | `/api/v1/jobs/:uid` | job sahibi veya `jobs.view` |
| GET | `/api/v1/tickets` | `tickets.view` ya da kendi ticketları |
| POST | `/api/v1/tickets` | auth |
| GET | `/api/v1/tickets/:no` | sahibi veya `tickets.view` |
| POST | `/api/v1/tickets/:no/messages` | sahibi veya `tickets.reply` |
| GET | `/api/v1/notifications` | auth |
| POST | `/api/v1/notifications/:uid/read` | auth |
| GET | `/api/v1/health` | `system.health` |

## D.9 Hata Route'ları

| Path | Görünüm |
|---|---|
| 400 | `Views/Errors/400.ejs` |
| 401 | → `/auth/login?next=` |
| 403 | `Views/Errors/403.ejs` |
| 404 | `Views/Errors/404.ejs` |
| 419 | `Views/Errors/419.ejs` (CSRF/oturum süresi doldu) |
| 429 | `Views/Errors/429.ejs` (+ `Retry-After`) |
| 500 | `Views/Errors/500.ejs` — **yalnız Error ID gösterilir**, stack trace asla |
| 503 | `Views/Errors/503.ejs` (bakım modu / kilit) |

## D.10 Route Kayıt Sırası

Sıra çakışmayı önler:

```
1.  /health, /robots.txt, /sitemap.xml   (statik, auth'suz)
2.  /api/v1/*                            (kendi middleware zinciri)
3.  /auth/*
4.  /account/*
5.  /admin/*
6.  /ticket/:token
7.  /reports/*
8.  /pages/*                             (slug catch-all olduğu için sona yakın)
9.  /                                    (website)
10. 404 handler
11. Central error handler
```
