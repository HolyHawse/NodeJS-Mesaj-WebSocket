# B. DATABASE SCHEMA

## B.0 Portable Tip Sözlüğü

Şema, dialect-bağımsız tiplerle tanımlanır. Adapter bunları çevirir. Bu tablo aynı zamanda **Q (SQLite → MSSQL)** stratejisinin temelidir.

| Portable | SQLite | MSSQL | Not |
|---|---|---|---|
| `ID` | `INTEGER PRIMARY KEY AUTOINCREMENT` | `BIGINT IDENTITY(1,1) PRIMARY KEY` | |
| `FK` | `INTEGER` | `BIGINT` | |
| `UID` | `TEXT(36)` | `CHAR(36)` | UUIDv4, dış dünyaya açılan kimlik |
| `STR(n)` | `TEXT` | `NVARCHAR(n)` | SQLite uzunluk zorlamaz → uygulama katmanı zorlar |
| `TEXT` | `TEXT` | `NVARCHAR(MAX)` | |
| `INT` | `INTEGER` | `INT` | |
| `BIGINT` | `INTEGER` | `BIGINT` | |
| `BOOL` | `INTEGER` (0/1) | `BIT` | Adapter iki yönlü çevirir; kod `true/false` görür |
| `DT` | `TEXT` ISO-8601 UTC | `DATETIME2(3)` | **Her zaman UTC saklanır** |
| `JSON` | `TEXT` | `NVARCHAR(MAX)` | Adapter parse/stringify eder |
| `DEC(p,s)` | `NUMERIC` | `DECIMAL(p,s)` | |
| `BLOB` | `BLOB` | `VARBINARY(MAX)` | Mümkünse kullanılmaz, dosya diske |

**Genel kurallar**

- Her tabloda `created_at DT NOT NULL`; değişebilen tablolarda `updated_at DT NULL`.
- Soft-delete kapsamındaki tablolarda `deleted_at DT NULL`, `purge_at DT NULL`.
- Kullanıcıya/dış dünyaya gösterilen kimlik `ID` değil `uid`/`slug`/`*_id` (örn. `ERR-…`, `REQ-…`) olur — enumeration azaltmak için.
- Token/secret alanları **daima** `*_hash` olarak, SHA-256 (token) veya bcrypt/argon2 (parola) ile saklanır.
- FK davranışları açıkça yazılır. Varsayılan: kullanıcı silinince ilişkili log **silinmez** (`ON DELETE SET NULL`), sahiplik verisi silinir (`ON DELETE CASCADE`).
- SQLite'ta `PRAGMA foreign_keys = ON` her bağlantıda zorunlu; adapter bunu garanti eder.

---

## B.1 KİMLİK VE OTURUM

### `users`

| Kolon | Tip | Kısıt |
|---|---|---|
| id | ID | PK |
| uid | UID | UNIQUE, NOT NULL |
| email | STR(255) | UNIQUE (normalize: lowercase+trim), NOT NULL |
| email_verified_at | DT | NULL |
| username | STR(64) | UNIQUE, NULL |
| password_hash | STR(255) | NULL (yalnız-OAuth kullanıcı olabilir) |
| password_changed_at | DT | NULL |
| password_must_change | BOOL | DEFAULT 0 |
| first_name | STR(100) | NULL |
| last_name | STR(100) | NULL |
| display_name | STR(150) | NULL |
| phone | STR(32) | NULL |
| avatar_path | STR(500) | NULL |
| locale | STR(10) | DEFAULT 'TR' |
| timezone | STR(64) | DEFAULT 'Europe/Istanbul' |
| theme_id | FK → themes.id | NULL, ON DELETE SET NULL |
| status | STR(20) | ACTIVE / INACTIVE / SUSPENDED / PENDING |
| two_factor_enabled | BOOL | DEFAULT 0 |
| failed_login_count | INT | DEFAULT 0 |
| locked_until | DT | NULL |
| last_login_at | DT | NULL |
| last_login_ip | STR(45) | NULL |
| created_by / updated_by | FK → users.id | NULL, ON DELETE SET NULL |
| created_at / updated_at | DT | |
| deleted_at / purge_at | DT | NULL |

**Index:** `UQ(email)`, `UQ(uid)`, `UQ(username)`, `IX(status)`, `IX(deleted_at)`, `IX(purge_at)`, `IX(locked_until)`

> **Not:** Mevcut şemadaki `tckimlikno` alanı buraya taşınmadı. Kimlik numarası özel nitelikli kişisel veridir; saklanacaksa ayrı tabloda ve şifreli tutulmalı — bkz. **T-25**.

### `user_oauth_accounts`

| Kolon | Tip | Kısıt |
|---|---|---|
| id | ID | PK |
| user_id | FK → users.id | NOT NULL, ON DELETE CASCADE |
| provider | STR(20) | GOOGLE / APPLE |
| provider_user_id | STR(255) | NOT NULL |
| email | STR(255) | NULL |
| linked_at | DT | NOT NULL |
| last_used_at | DT | NULL |

**Index:** `UQ(provider, provider_user_id)`, `IX(user_id)`

### `user_sessions`

| Kolon | Tip | Kısıt |
|---|---|---|
| id | ID | PK |
| uid | UID | UNIQUE |
| user_id | FK → users.id | NOT NULL, ON DELETE CASCADE |
| session_token_hash | STR(64) | UNIQUE, NOT NULL (SHA-256) |
| refresh_token_hash | STR(64) | UNIQUE, NULL |
| previous_session_uid | UID | NULL (rotation zinciri) |
| ip | STR(45) | |
| user_agent | STR(500) | |
| device_type | STR(30) | DESKTOP / MOBILE / TABLET / BOT |
| device_name | STR(150) | NULL |
| browser | STR(80) | NULL |
| os | STR(80) | NULL |
| trusted_device_id | FK → user_trusted_devices.id | NULL, ON DELETE SET NULL |
| is_remembered | BOOL | DEFAULT 0 |
| two_factor_passed_at | DT | NULL |
| reauth_at | DT | NULL (son re-authentication zamanı) |
| created_at | DT | |
| last_activity_at | DT | |
| absolute_expires_at | DT | NOT NULL |
| idle_expires_at | DT | NOT NULL |
| revoked_at | DT | NULL |
| revoked_reason | STR(50) | LOGOUT / PASSWORD_CHANGED / ADMIN_REVOKE / EXPIRED / ROTATED / SECURITY |

**Index:** `UQ(session_token_hash)`, `IX(user_id, revoked_at)`, `IX(idle_expires_at)`, `IX(absolute_expires_at)`

### `user_trusted_devices`

id, user_id (FK CASCADE), device_fingerprint STR(64), name STR(150), ip, user_agent,
trusted_until DT, created_at, revoked_at
**Index:** `UQ(user_id, device_fingerprint)`

### `user_two_factor`

id, user_id (FK CASCADE, UNIQUE), method STR(20) [TOTP/EMAIL], secret_encrypted STR(255),
confirmed_at DT, created_at, updated_at

### `user_recovery_codes`

id, user_id (FK CASCADE), code_hash STR(64), used_at DT NULL, created_at
**Index:** `IX(user_id, used_at)`

### `auth_tokens`

Tek tabloda: parola sıfırlama, e-posta doğrulama, davet, ticket erişim tokenı.

| Kolon | Tip | Kısıt |
|---|---|---|
| id | ID | PK |
| type | STR(30) | PASSWORD_RESET / EMAIL_VERIFY / INVITE / TICKET_ACCESS / MAGIC_LINK |
| token_hash | STR(64) | UNIQUE, NOT NULL |
| user_id | FK → users.id | NULL, ON DELETE CASCADE |
| subject_type | STR(30) | NULL (örn. TICKET) |
| subject_id | BIGINT | NULL |
| payload | JSON | NULL |
| ip / user_agent | STR | NULL |
| expires_at | DT | NOT NULL |
| used_at | DT | NULL |
| created_at | DT | |

**Index:** `UQ(token_hash)`, `IX(type, expires_at)`, `IX(user_id, type)`

---

## B.2 YETKİLENDİRME

### `roles`

id, key STR(50) UNIQUE (SUPER_ADMIN, ADMINISTRATOR, …), name STR(100),
description STR(500), is_system BOOL (silinemez), priority INT,
created_at, updated_at, deleted_at, purge_at

### `permissions`

id, key STR(100) UNIQUE (`users.create`), module STR(50), action STR(50),
description STR(255), is_dangerous BOOL, created_at
> Permission listesi seed ile gelir; kod içindeki registry ile senkron doğrulanır.

### `role_permissions`

id, role_id (FK CASCADE), permission_id (FK CASCADE), created_at
**Index:** `UQ(role_id, permission_id)`

### `user_roles`

id, user_id (FK CASCADE), role_id (FK CASCADE), assigned_by (FK SET NULL),
assigned_at, expires_at DT NULL
**Index:** `UQ(user_id, role_id)`, `IX(role_id)`

### `user_permissions` — kullanıcı bazlı override

id, user_id (FK CASCADE), permission_id (FK CASCADE), effect STR(10) [ALLOW/DENY],
granted_by (FK SET NULL), created_at, expires_at NULL
**Index:** `UQ(user_id, permission_id)`

### `resource_permissions` — merkezî kaynak yetkisi

| Kolon | Tip | Kısıt |
|---|---|---|
| id | ID | PK |
| resource_type | STR(30) | PAGE / REPORT (genişletilebilir) |
| resource_id | BIGINT | NOT NULL |
| subject_type | STR(10) | USER / ROLE |
| subject_id | BIGINT | NOT NULL |
| permission | STR(30) | VIEW/EDIT/DESIGN/PUBLISH/EXPORT/DELETE/MANAGE |
| effect | STR(10) | ALLOW / DENY / INHERIT |
| created_by | FK → users.id | SET NULL |
| created_at / updated_at | DT | |

**Index:** `UQ(resource_type, resource_id, subject_type, subject_id, permission)`,
`IX(resource_type, resource_id)`, `IX(subject_type, subject_id)`

> **Neden bu tasarım:** Yeni bir permission (`ARCHIVE`, `SHARE`, …) eklemek **tablo yapısını değiştirmez**; yalnızca `permission` alanına yeni değer ve registry'ye yeni sabit eklenir. Yeni bir kaynak türü (`DASHBOARD`, `FOLDER`) eklemek de yalnızca `resource_type` değeri eklemekle olur.
>
> **Owner kolonu bilinçli olarak yoktur.** `pages.created_by` yalnızca **denetim/iz** bilgisidir, yetki kaynağı değildir. Oluşturma anında oluşturan kullanıcıya `FULL ACCESS` preset'i `resource_permissions`'a yazılır ve bu kayıt sonradan silinebilir/devredilebilir.

### `permission_presets`

id, key STR(30) (VIEW_ONLY/EDITOR/DESIGNER/PUBLISHER/FULL_ACCESS),
resource_type STR(30), name STR(100), permissions JSON (`["VIEW","EDIT"]`),
is_system BOOL, created_at

---

## B.3 İÇERİK: PAGES & REPORTS

### `pages`

| Kolon | Tip | Kısıt |
|---|---|---|
| id | ID | PK |
| uid | UID | UNIQUE |
| name | STR(200) | NOT NULL |
| slug | STR(200) | UNIQUE (deleted_at NULL olanlar arasında) |
| description | STR(1000) | NULL |
| status | STR(20) | DRAFT / PUBLISHED / ARCHIVED |
| visibility | STR(20) | PUBLIC / PRIVATE / USERS / PERMISSIONS |
| html_file / css_file / js_file / image_file | STR(500) | NULL — Storage'a göreli path |
| layout | STR(100) | NULL |
| theme_id | FK → themes.id | NULL, SET NULL |
| meta_title | STR(255) | NULL |
| meta_description | STR(500) | NULL |
| meta_keywords | STR(500) | NULL |
| canonical_url | STR(500) | NULL |
| robots_index / robots_follow | BOOL | DEFAULT 1 |
| custom_head / custom_body | TEXT | NULL |
| cache_enabled | BOOL | DEFAULT 0 |
| cache_duration | INT | saniye, NULL |
| version | INT | DEFAULT 1 |
| created_by / updated_by | FK → users.id | SET NULL |
| created_at / updated_at / published_at | DT | |
| deleted_at / purge_at | DT | NULL |

**Index:** `UQ(slug)` (partial: `deleted_at IS NULL`), `IX(status, visibility)`, `IX(theme_id)`, `IX(purge_at)`, `IX(created_by)`

### `page_versions`

id, page_id (FK CASCADE), version INT, html_file, css_file, js_file,
snapshot JSON (meta alanlarının o anki hali), change_note STR(500),
created_by (FK SET NULL), created_at
**Index:** `UQ(page_id, version)`, `IX(page_id, created_at)`

### `reports`

id, uid, name STR(200), slug UNIQUE, description, status, visibility,
file_path STR(500) (.mrt), theme_id (FK SET NULL), version INT,
data_source_key STR(100) NULL, export_formats JSON,
created_by / updated_by, created_at / updated_at / published_at,
deleted_at / purge_at
**Index:** `UQ(slug)` (partial), `IX(status, visibility)`, `IX(purge_at)`

### `report_versions`

id, report_id (FK CASCADE), version INT, file_path, change_note,
created_by, created_at
**Index:** `UQ(report_id, version)`

### `report_exports`

id, report_id (FK CASCADE), job_id (FK SET NULL), format STR(10),
parameters JSON, file_path STR(500), file_size BIGINT,
status STR(20), requested_by (FK SET NULL), created_at, completed_at, expires_at
**Index:** `IX(report_id)`, `IX(requested_by)`, `IX(expires_at)`

---

## B.4 TEMA VE DİL

### `themes`

id, key STR(50) UNIQUE, name STR(100), description,
mode STR(10) [LIGHT/DARK/AUTO], is_default BOOL, is_system BOOL,
tokens JSON (bütün CSS custom property'leri), compiled_css_path STR(500) NULL,
created_by/updated_by, created_at/updated_at, deleted_at/purge_at
**Index:** `UQ(key)`, `IX(is_default)`

### `theme_components`

Component seviyesinde override (buttons, inputs, cards, tables, sidebar, modal):
id, theme_id (FK CASCADE), component STR(50), tokens JSON, updated_at
**Index:** `UQ(theme_id, component)`

### `languages`

id, code STR(10) UNIQUE (TR/EN/DE), name STR(100), native_name STR(100),
direction STR(3) [LTR/RTL], is_default BOOL, is_active BOOL,
file_path STR(500), completion_percent INT, created_at, updated_at

### `translation_overrides`

Dosya tabanlı çeviriyi Dashboard'dan ezmek için (bkz. **T-16**):
id, language_code STR(10), key STR(255), value TEXT, updated_by, updated_at
**Index:** `UQ(language_code, key)`

---

## B.5 TICKET & LIVE SUPPORT

### `tickets`

| Kolon | Tip | Kısıt |
|---|---|---|
| id | ID | PK |
| ticket_no | STR(20) | UNIQUE (`TKT-20260820-0042`) |
| subject | STR(255) | NOT NULL |
| category | STR(50) | NULL |
| priority | STR(20) | LOW / NORMAL / HIGH / URGENT |
| status | STR(20) | OPEN / PENDING / ANSWERED / CLOSED |
| user_id | FK → users.id | NULL, SET NULL (misafir olabilir) |
| guest_email | STR(255) | NULL |
| guest_name | STR(150) | NULL |
| guest_token_hash | STR(64) | NULL — `auth_tokens` yerine hızlı erişim için |
| assigned_to | FK → users.id | NULL, SET NULL |
| last_message_at | DT | |
| closed_at / closed_by | DT / FK | NULL |
| created_at / updated_at | DT | |
| deleted_at / purge_at | DT | NULL |

**Index:** `UQ(ticket_no)`, `IX(user_id)`, `IX(status, last_message_at)`, `IX(assigned_to)`, `IX(guest_email)`

> **Misafir → üye devri:** Kullanıcı sonradan `guest_email` ile kayıt olup e-postasını doğrularsa, `user_id` bu ticketlara atanır (`ticket.claimed` event). Doğrulanmamış e-posta ile devir yapılmaz.

### `ticket_messages`

id, ticket_id (FK CASCADE), sender_type STR(20) [USER/GUEST/AGENT/SYSTEM],
sender_user_id (FK SET NULL), body TEXT, body_format STR(10) [TEXT/HTML],
is_internal_note BOOL, ip, created_at, deleted_at
**Index:** `IX(ticket_id, created_at)`

### `ticket_attachments`

id, ticket_id (FK CASCADE), message_id (FK CASCADE), file_path STR(500),
original_name STR(255), stored_name STR(255), mime STR(120), size BIGINT,
checksum STR(64), uploaded_by (FK SET NULL), created_at
**Index:** `IX(ticket_id)`, `IX(message_id)`

### `support_sessions` — canlı destek

id, uid UID, user_id (FK SET NULL), guest_identifier STR(64),
agent_user_id (FK SET NULL), agent_alias STR(100) DEFAULT 'Destek Uzmanı',
status STR(20) [WAITING/ACTIVE/CLOSED/ABANDONED],
started_at, accepted_at, closed_at, closed_by STR(20), rating INT NULL,
ip, user_agent, created_at
**Index:** `IX(status, started_at)`, `IX(agent_user_id)`

### `support_messages`

id, support_session_id (FK CASCADE), sender_type STR(20) [VISITOR/AGENT/SYSTEM],
sender_user_id (FK SET NULL), body TEXT, read_at DT, created_at
**Index:** `IX(support_session_id, created_at)`

> **Gizlilik kuralı şemada:** Ziyaretçiye giden payload'da `agent_user_id` **asla** bulunmaz; yalnızca `agent_alias` gönderilir. Bu, Service katmanındaki serializer ile garanti altına alınır.

---

## B.6 NOTIFICATION & MAIL

### `notifications`

id, uid, user_id (FK CASCADE), type STR(50), category STR(30)
[TICKET/REPORT/SYSTEM/SECURITY/SUPPORT], title STR(255), body STR(1000),
data JSON, link STR(500), severity STR(20), read_at DT, created_at, expires_at
**Index:** `IX(user_id, read_at, created_at)`, `IX(category)`, `IX(expires_at)`

### `notification_preferences`

id, user_id (FK CASCADE), category STR(30), channel STR(20) [INAPP/EMAIL],
enabled BOOL, updated_at
**Index:** `UQ(user_id, category, channel)`

### `mail_templates`

id, key STR(50), language_code STR(10), subject STR(255),
body_html TEXT, body_text TEXT, variables JSON, is_system BOOL,
updated_by, created_at, updated_at
**Index:** `UQ(key, language_code)`

### `mail_log`

id, job_id (FK SET NULL), template_key STR(50), to_email STR(255),
subject STR(255), status STR(20) [QUEUED/SENT/FAILED/BOUNCED],
provider_message_id STR(255), error_message STR(1000),
sent_at, created_at
**Index:** `IX(to_email, created_at)`, `IX(status)`
> Mail gövdesi **saklanmaz** (kişisel veri minimizasyonu); yalnız meta.

---

## B.7 JOB & SCHEDULER

### `jobs`

| Kolon | Tip | Kısıt |
|---|---|---|
| id | ID | PK |
| uid | UID | UNIQUE |
| name | STR(100) | `report.export` |
| queue | STR(50) | DEFAULT 'default' |
| payload | JSON | |
| status | STR(20) | PENDING/RUNNING/COMPLETED/FAILED/CANCELLED |
| priority | INT | DEFAULT 0 |
| attempts | INT | DEFAULT 0 |
| max_attempts | INT | limit ayarından |
| timeout_seconds | INT | |
| available_at | DT | backoff için |
| reserved_at | DT | NULL — atomic claim |
| reserved_by | STR(100) | worker kimliği |
| started_at / finished_at | DT | NULL |
| result | JSON | NULL |
| error_message | STR(2000) | NULL |
| error_id | STR(40) | NULL → system_errors.error_id |
| request_id | STR(40) | NULL — trace zinciri |
| created_by | FK → users.id | SET NULL |
| created_at / updated_at | DT | |

**Index:** `IX(status, available_at, priority)`, `IX(name)`, `IX(request_id)`, `IX(reserved_at)`

### `job_attempts`

id, job_id (FK CASCADE), attempt INT, started_at, finished_at,
status STR(20), error_message STR(2000), error_id STR(40), duration_ms INT
**Index:** `IX(job_id, attempt)`

### `scheduled_tasks`

id, key STR(100) UNIQUE, name STR(150), description,
cron_expression STR(100), timezone STR(64), enabled BOOL,
job_name STR(100), payload JSON, timeout_seconds INT,
retry_policy JSON, overlap_policy STR(20) [SKIP/QUEUE],
last_run_at, last_status STR(20), next_run_at, is_system BOOL,
created_at, updated_at
**Index:** `UQ(key)`, `IX(enabled, next_run_at)`

### `scheduled_task_runs`

id, task_id (FK CASCADE), started_at, finished_at, status STR(20),
job_id (FK SET NULL), output STR(2000), error_id STR(40), duration_ms INT
**Index:** `IX(task_id, started_at)`

---

## B.8 OBSERVABILITY: ERROR / TRACE / AUDIT / LOG

### `system_errors`

| Kolon | Tip | Kısıt |
|---|---|---|
| id | ID | PK |
| error_id | STR(40) | UNIQUE (`ERR-20260820-A81F42`) |
| fingerprint | STR(64) | NOT NULL |
| request_id | STR(40) | NULL |
| type | STR(100) | ValidationError, DatabaseError… |
| code | STR(50) | NULL |
| severity | STR(20) | DEBUG/INFO/WARNING/ERROR/CRITICAL/FATAL |
| message | STR(2000) | teknik mesaj |
| user_message | STR(500) | kullanıcıya gösterilen güvenli mesaj |
| module / controller / service / repository | STR(100) | NULL |
| route | STR(255) | NULL |
| method | STR(10) | NULL |
| user_id | FK → users.id | NULL, SET NULL |
| session_id | STR(64) | NULL |
| ip | STR(45) | NULL |
| user_agent | STR(500) | NULL |
| stack_trace | TEXT | NULL |
| context | JSON | NULL (redaction uygulanmış) |
| environment | STR(20) | production/staging/development |
| database_error | STR(1000) | NULL |
| external_service | STR(100) | NULL |
| first_seen / last_seen | DT | |
| occurrence_count | INT | DEFAULT 1 |
| status | STR(20) | OPEN/INVESTIGATING/IGNORED/RESOLVED/RECURRING |
| resolved_by | FK → users.id | NULL |
| resolved_at | DT | NULL |
| resolution_note | STR(1000) | NULL |
| created_at / updated_at | DT | |

**Index:** `UQ(error_id)`, `UQ(fingerprint)`, `IX(status, last_seen)`, `IX(severity)`, `IX(module)`, `IX(request_id)`

> `fingerprint` UNIQUE'tir: aynı parmak izine sahip hata **yeni satır açmaz**, `occurrence_count` artar ve `last_seen` güncellenir. Bireysel oluşumlar `error_occurrences`'a yazılır.

### `error_occurrences`

id, error_id STR(40) (→ system_errors.error_id), request_id STR(40),
user_id (FK SET NULL), ip, route, method, context JSON, occurred_at DT
**Index:** `IX(error_id, occurred_at)`, `IX(request_id)`
> Retention limit ayarından (`OBSERVABILITY.ERROR_OCCURRENCE.RETENTION_DAYS`).

### `request_traces`

id, request_id STR(40) UNIQUE, method STR(10), route STR(255), url STR(1000),
status_code INT, user_id (FK SET NULL), session_uid UID, ip, user_agent,
controller STR(100), duration_ms INT, db_query_count INT, db_duration_ms INT,
cache_hits INT, cache_misses INT, memory_mb DEC(10,2),
error_count INT, warning_count INT, started_at, finished_at
**Index:** `UQ(request_id)`, `IX(started_at)`, `IX(user_id)`, `IX(status_code)`
> **Her request için yazılmaz.** Yazma koşulu ayardan: hata varsa / süre eşiği aşılırsa / debug modda / örnekleme oranı.

### `trace_spans`

id, request_id STR(40), sequence INT, layer STR(30)
[MIDDLEWARE/CONTROLLER/SERVICE/REPOSITORY/DATABASE/CACHE/JOB/SOCKET/EXTERNAL],
name STR(200), statement STR(2000) (parametreler redakte, değerler yok),
duration_ms INT, status STR(20), started_at
**Index:** `IX(request_id, sequence)`

### `audit_logs`

id, uid, request_id STR(40), actor_user_id (FK SET NULL), actor_ip,
action STR(100) (`page.deleted`), resource_type STR(50), resource_id BIGINT,
resource_label STR(255), before_data JSON, after_data JSON,
result STR(20) [SUCCESS/DENIED/FAILED], reason STR(500), created_at
**Index:** `IX(actor_user_id, created_at)`, `IX(resource_type, resource_id)`, `IX(action)`, `IX(request_id)`
> Audit kayıtları **değiştirilemez ve silinemez** (UPDATE/DELETE repository'de tanımlı değildir); yalnız retention ile arşivlenir.

### `security_events`

id, uid, event_type STR(50), severity STR(20), user_id (FK SET NULL),
target_user_id (FK SET NULL), ip, user_agent, request_id STR(40),
session_uid UID, details JSON, created_at
**Index:** `IX(event_type, created_at)`, `IX(user_id, created_at)`, `IX(ip, created_at)`

### `application_logs`

id, level STR(20), message STR(2000), context JSON, module STR(100),
request_id STR(40), user_id, created_at
**Index:** `IX(level, created_at)`, `IX(request_id)`
> Dosya logu birincil (`Datas/Logs/`), DB logu yalnız `WARN` ve üzeri (limit ayarından).

---

## B.9 API & WEBHOOK

### `api_keys`

id, uid, name STR(150), key_id STR(40) UNIQUE (public prefix),
secret_hash STR(255) NOT NULL, secret_last_four STR(4),
user_id (FK CASCADE), scopes JSON, allowed_ips JSON NULL,
rate_limit_override INT NULL, expires_at DT NULL, last_used_at DT NULL,
last_used_ip STR(45), status STR(20) [ACTIVE/REVOKED/EXPIRED],
revoked_at, revoked_by, created_by, created_at, updated_at
**Index:** `UQ(key_id)`, `IX(user_id, status)`, `IX(expires_at)`

### `api_key_permissions`

id, api_key_id (FK CASCADE), permission_id (FK CASCADE)
**Index:** `UQ(api_key_id, permission_id)`
> API Key'in efektif yetkisi = **sahibinin yetkisi ∩ key'e verilen yetki**. Key hiçbir zaman sahibinden fazlasını yapamaz.

### `api_requests`

id, request_id STR(40), api_key_id (FK SET NULL), user_id (FK SET NULL),
method, endpoint STR(255), status_code INT, duration_ms INT,
request_size INT, response_size INT, ip, created_at
**Index:** `IX(api_key_id, created_at)`, `IX(endpoint, created_at)`

### `webhooks`

id, uid, name STR(150), url STR(1000), secret_hash STR(255),
secret_encrypted STR(500) (imzalama için geri okunabilir olmalı),
events JSON (`["page.published"]`), status STR(20) [ACTIVE/PAUSED/DISABLED],
timeout_seconds INT, max_attempts INT, headers JSON NULL,
consecutive_failures INT DEFAULT 0, disabled_reason STR(255),
last_delivery_at, last_success_at, created_by, created_at, updated_at,
deleted_at, purge_at
**Index:** `IX(status)`, `IX(created_by)`

### `webhook_deliveries`

id, webhook_id (FK CASCADE), delivery_uid UID UNIQUE, event_name STR(100),
event_id UID, payload JSON, signature STR(128), attempt INT,
status STR(20) [PENDING/DELIVERED/FAILED/EXPIRED],
response_status INT, response_body STR(2000), response_time_ms INT,
error_message STR(1000), next_retry_at DT, delivered_at, created_at
**Index:** `IX(webhook_id, created_at)`, `IX(status, next_retry_at)`, `UQ(delivery_uid)`

---

## B.10 SİSTEM

### `settings`

| Kolon | Tip | Kısıt |
|---|---|---|
| id | ID | PK |
| key | STR(150) | UNIQUE (`SECURITY.LOGIN.MAX_ATTEMPTS`) |
| group_key | STR(50) | SECURITY / PERFORMANCE / JOBS / UPLOADS / API / SOCKET / SESSION / RETENTION / MAIL / GENERAL |
| value | TEXT | string olarak saklanır |
| value_type | STR(20) | STRING/INT/BOOL/JSON/DECIMAL |
| default_value | TEXT | |
| min_value / max_value | TEXT | NULL — **kod tarafındaki clamp ile birlikte** |
| unit | STR(20) | seconds/bytes/count/percent |
| is_secret | BOOL | true ise UI'da maskeli, log'da redakte |
| is_editable | BOOL | false ise yalnız env'den |
| requires_restart | BOOL | |
| description | STR(500) | |
| updated_by | FK → users.id | SET NULL |
| created_at / updated_at | DT | |

**Index:** `UQ(key)`, `IX(group_key)`

> **Güvenlik kuralı:** `min_value`/`max_value` DB'de bulunur **ama nihai otorite değildir**. `Config/Limits.js` içindeki hard-clamp her okuma sırasında uygulanır. DB'ye elle yazılmış güvensiz bir değer (örn. `MAX_ATTEMPTS = 999999`) çalışma zamanında clamp'lenir ve `SECURITY_SETTING_CLAMPED` güvenlik olayı üretir.

### `setting_history`

id, setting_key STR(150), old_value TEXT, new_value TEXT,
changed_by (FK SET NULL), request_id, ip, created_at
**Index:** `IX(setting_key, created_at)`

### `backups`

id, uid, filename STR(255), file_path STR(500), size BIGINT,
type STR(20) [FULL/DATABASE/FILES], trigger STR(20) [MANUAL/SCHEDULED],
status STR(20) [RUNNING/COMPLETED/FAILED],
checksum STR(64), is_encrypted BOOL, encryption_algo STR(30),
contents JSON, job_id (FK SET NULL), error_message STR(1000),
verified_at DT, retention_until DT,
created_by (FK SET NULL), started_at, completed_at, created_at
**Index:** `IX(status, created_at)`, `IX(retention_until)`

### `backup_restores`

id, backup_id (FK SET NULL), status STR(20), restored_by (FK SET NULL),
pre_restore_backup_id (FK SET NULL), started_at, completed_at,
error_message, request_id, created_at

### `system_locks`

id, lock_key STR(100) UNIQUE, holder STR(150), acquired_at DT,
expires_at DT, metadata JSON
**Index:** `UQ(lock_key)`, `IX(expires_at)`
> Atomic acquire: `INSERT` başarısı = kilit alındı. Süresi geçmiş kilit temizlenir.

### `files`

Merkezî dosya kaydı (upload edilen her şey):
id, uid, disk STR(30), path STR(500), original_name STR(255),
stored_name STR(255), mime STR(120), extension STR(20), size BIGINT,
checksum STR(64), owner_type STR(30), owner_id BIGINT,
uploaded_by (FK SET NULL), is_public BOOL, created_at, deleted_at, purge_at
**Index:** `IX(owner_type, owner_id)`, `IX(checksum)`, `IX(purge_at)`

### `migration_history`

id, name STR(150) UNIQUE, batch INT, checksum STR(64),
executed_at DT, duration_ms INT, success BOOL
**Index:** `UQ(name)`

### `rate_limit_counters`

Yalnızca kalıcı sayaç gereken durumlarda (login lockout gibi):
id, scope STR(30) [IP/EMAIL/USER/API_KEY/DEVICE], identifier STR(255),
action STR(50), count INT, window_start DT, expires_at DT, blocked_until DT
**Index:** `UQ(scope, identifier, action)`, `IX(expires_at)`

### `health_checks`

id, component STR(50), status STR(20) [UP/DEGRADED/DOWN],
response_time_ms INT, message STR(500), details JSON, checked_at DT
**Index:** `IX(component, checked_at)`

---

## B.11 Soft Delete Kapsamı

`deleted_at` + `purge_at` bulunan tablolar:

`users`, `roles`, `pages`, `reports`, `themes`, `tickets`, `webhooks`, `files`

Kural:

```
Sil          → deleted_at = now, purge_at = now + RETENTION.SOFT_DELETE_DAYS (varsayılan 10)
Geri al      → deleted_at = NULL, purge_at = NULL
Kalıcı sil   → fiziksel DELETE + Storage'daki dosyaların silinmesi (aynı transaction mantığı içinde,
               dosya silme en sonda ve idempotent)
Scheduler    → günlük: purge_at <= now olan kayıtları kalıcı siler
```

Her repository'de varsayılan sorgu `deleted_at IS NULL` filtresi içerir; çöp kutusu sorguları bunu **açıkça** kapatır (`withTrashed`).

---

## B.12 Şema Özeti

| Alan | Tablo Sayısı |
|---|---|
| Kimlik & Oturum | 8 |
| Yetkilendirme | 6 |
| İçerik (Pages/Reports) | 5 |
| Tema & Dil | 4 |
| Ticket & Support | 5 |
| Notification & Mail | 4 |
| Job & Scheduler | 4 |
| Observability | 7 |
| API & Webhook | 5 |
| Sistem | 9 |
| **Toplam** | **57** |
