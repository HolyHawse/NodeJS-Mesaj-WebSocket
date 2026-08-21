# H. EVENT MAP

## H.1 Event Bus Sözleşmesi

```
EventBus.publish(eventName, payload, context)
EventBus.subscribe(eventName, listener, options)
```

**Kurallar**

1. Event adları `Events/Events.js` içinde **sabit** olarak tanımlanır; string literal kullanılmaz.
2. `publish` **transaction commit sonrası** çağrılır.
3. Listener hatası publisher'ı **etkilemez** — her listener izole `try/catch`, hata `Error.Service`'e gider.
4. Listener'lar **asenkron** çalışır; HTTP yanıtını bekletmez. Uzun iş yapan listener doğrudan çalışmaz, `Job` kuyruklar.
5. Her payload'da `context.requestId` taşınır → uçtan uca izleme (bkz. L bölümü).
6. Event payload'ı **redaction'dan geçirilmiş** olmalıdır; ham parola/token event'e konmaz.

**Standart payload zarfı**

```
{
  eventId,        // UID — webhook idempotency anahtarı
  name,           // 'page.published'
  occurredAt,     // UTC ISO
  actor: { userId, uid, ip } | null,
  requestId,
  data: { ... }   // domaine özgü, redakte
}
```

## H.2 Event Kataloğu

Sütunlar: **Yayan** = event'i publish eden Service · **Dinleyen** = N(otification) A(udit) W(ebhook) C(ache) J(ob)

### Kullanıcı & Kimlik
| Event | Yayan | N | A | W | C | J |
|---|---|:-:|:-:|:-:|:-:|:-:|
| `user.registered` | Auth | ✔ | ✔ | ✔ | | ✔ (verify mail) |
| `user.logged_in` | Auth | | ✔ | | | ✔ (login alert) |
| `user.login_failed` | Auth | | ✔ | | | |
| `user.logged_out` | Auth | | ✔ | | | |
| `user.created` | User | ✔ | ✔ | ✔ | ✔ | ✔ (welcome mail) |
| `user.updated` | User | | ✔ | ✔ | ✔ | |
| `user.status_changed` | User | ✔ | ✔ | ✔ | ✔ | |
| `user.deleted` | User | ✔ | ✔ | ✔ | ✔ | |
| `user.restored` | User | | ✔ | ✔ | ✔ | |
| `user.purged` | User | | ✔ | ✔ | ✔ | ✔ (dosya temizliği) |
| `user.password_changed` | Auth | ✔ | ✔ | | ✔ | ✔ (mail) |
| `user.password_reset_requested` | Auth | | ✔ | | | ✔ (mail) |
| `user.email_verified` | Auth | | ✔ | ✔ | | ✔ (ticket claim) |
| `user.2fa_enabled` / `user.2fa_disabled` | TwoFactor | ✔ | ✔ | | | ✔ (mail) |
| `user.oauth_linked` / `user.oauth_unlinked` | OAuth | ✔ | ✔ | | | |
| `user.roles_changed` | Role | ✔ | ✔ | ✔ | ✔ | |

### Oturum & Güvenlik
| Event | Yayan | N | A | W | C | J |
|---|---|:-:|:-:|:-:|:-:|:-:|
| `session.created` | Session | | ✔ | | | |
| `session.rotated` | Session | | | | | |
| `session.revoked` | Session | ✔ | ✔ | | ✔ | |
| `security.rate_limited` | RateLimit | | ✔ | | | |
| `security.suspicious_request` | Security | ✔ | ✔ | ✔ | | ✔ (alert mail) |
| `security.setting_clamped` | Settings | ✔ | ✔ | | | |
| `security.escalation_attempt` | ResourcePermission | ✔ | ✔ | ✔ | | ✔ (alert) |

### Yetki
| Event | Yayan | N | A | W | C | J |
|---|---|:-:|:-:|:-:|:-:|:-:|
| `role.created` / `role.updated` / `role.deleted` | Role | | ✔ | ✔ | ✔ | |
| `role.permissions_changed` | Role | | ✔ | ✔ | ✔ | |
| `permission.changed` | Permission | | ✔ | ✔ | ✔ | |
| `resource.permission_granted` | ResourcePermission | ✔ | ✔ | ✔ | ✔ | |
| `resource.permission_revoked` | ResourcePermission | ✔ | ✔ | ✔ | ✔ | |

### Pages
| Event | Yayan | N | A | W | C | J |
|---|---|:-:|:-:|:-:|:-:|:-:|
| `page.created` | Page | | ✔ | ✔ | ✔ | |
| `page.updated` | Page | | ✔ | ✔ | ✔ | |
| `page.published` | Page | ✔ | ✔ | ✔ | ✔ | ✔ (sitemap) |
| `page.unpublished` | Page | ✔ | ✔ | ✔ | ✔ | ✔ (sitemap) |
| `page.deleted` / `page.restored` / `page.purged` | Page | ✔ | ✔ | ✔ | ✔ | ✔ (purge: dosya) |
| `page.version_restored` | PageVersion | | ✔ | ✔ | ✔ | |

### Reports
| Event | Yayan | N | A | W | C | J |
|---|---|:-:|:-:|:-:|:-:|:-:|
| `report.created` / `report.updated` | Report | | ✔ | ✔ | ✔ | |
| `report.published` | Report | ✔ | ✔ | ✔ | ✔ | |
| `report.export_requested` | ReportExport | | ✔ | | | ✔ (export) |
| `report.generated` | ReportExport | ✔ | ✔ | ✔ | | ✔ (mail) |
| `report.export_failed` | ReportExport | ✔ | ✔ | | | |
| `report.deleted` / `report.restored` / `report.purged` | Report | ✔ | ✔ | ✔ | ✔ | ✔ |

### Ticket & Support
| Event | Yayan | N | A | W | C | J |
|---|---|:-:|:-:|:-:|:-:|:-:|
| `ticket.created` | Ticket | ✔ | ✔ | ✔ | | ✔ (mail) |
| `ticket.replied` | Ticket | ✔ | ✔ | ✔ | | ✔ (mail) |
| `ticket.assigned` | Ticket | ✔ | ✔ | ✔ | | |
| `ticket.status_changed` | Ticket | ✔ | ✔ | ✔ | | |
| `ticket.closed` | Ticket | ✔ | ✔ | ✔ | | ✔ (mail) |
| `ticket.claimed` | Ticket | ✔ | ✔ | | | |
| `support.requested` | Support | ✔ | ✔ | ✔ | | |
| `support.accepted` | Support | ✔ | ✔ | | | |
| `support.message` | Support | | | | | |
| `support.closed` | Support | | ✔ | ✔ | | |
| `support.abandoned` | Support | ✔ | ✔ | | | |

### Sistem
| Event | Yayan | N | A | W | C | J |
|---|---|:-:|:-:|:-:|:-:|:-:|
| `theme.created` / `theme.updated` / `theme.deleted` | Theme | | ✔ | | ✔ | |
| `language.updated` | Language | | ✔ | | ✔ | |
| `setting.changed` | Settings | ✔ | ✔ | | ✔ | |
| `job.queued` / `job.started` | Job | | | | | |
| `job.completed` | Job | | | ✔ | | |
| `job.failed` | Job | ✔ | ✔ | ✔ | | |
| `scheduler.task_started` | Scheduler | | | | | |
| `scheduler.task_completed` | Scheduler | | ✔ | | | |
| `scheduler.task_failed` | Scheduler | ✔ | ✔ | ✔ | | |
| `backup.started` | Backup | | ✔ | | | |
| `backup.completed` | Backup | ✔ | ✔ | ✔ | | |
| `backup.failed` | Backup | ✔ | ✔ | ✔ | | ✔ (alert) |
| `backup.restored` | Backup | ✔ | ✔ | ✔ | ✔ | |
| `file.uploaded` / `file.rejected` | Upload | | ✔ | | | |
| `webhook.delivered` | Webhook | | | | | |
| `webhook.failed` | Webhook | | ✔ | | | ✔ (retry) |
| `webhook.disabled` | Webhook | ✔ | ✔ | | | |
| `system.error` | Error | ✔ | ✔ | ✔ | | ✔ (kritik ise alert) |
| `system.health_degraded` | Health | ✔ | ✔ | ✔ | | |

**Toplam: 71 event.**

## H.3 Listener'lar

| Listener | Abone olduğu | Yaptığı |
|---|---|---|
| `NotificationListener` | ✔ işaretli tüm eventler | Hedef kullanıcıları çözer, `notifications` yazar, socket'e iter |
| `AuditListener` | ✔ işaretli tüm eventler | `audit_logs` INSERT (before/after redakte) |
| `WebhookListener` | ✔ işaretli tüm eventler | `webhooks.findActiveForEvent` → her biri için `webhook.deliver` job'ı |
| `CacheInvalidationListener` | ✔ işaretli tüm eventler | Tag bazlı cache temizliği |
| `JobDispatchListener` | ✔ işaretli tüm eventler | İlgili job'ı kuyruklar |
| `SearchIndexListener` | page/report/user/ticket create-update-delete | Arama indeksini günceller (bkz. T-26) |

**Hedef kullanıcı çözümleme (NotificationListener):**

| Event tipi | Hedef |
|---|---|
| `ticket.*` | Ticket sahibi + atanan ajan + `tickets.view` yetkilileri (tercihlerine göre) |
| `report.generated` | Yalnız isteyen kullanıcı |
| `security.*` | İlgili kullanıcı + `security.events.view` yetkilileri |
| `system.error` (CRITICAL/FATAL) | `errors.view` yetkilileri |
| `backup.*` | `backup.view` yetkilileri |
| `resource.permission_granted` | Yetki verilen kullanıcı |

> Bildirim hedefi **her zaman** `Permission.Service` ile süzülür. Yetkisi olmayan kullanıcıya, içeriği ima eden bildirim gitmez.

## H.4 Neden Event Bus

Doğrudan çağrı yerine event kullanmanın somut karşılığı:

| Doğrudan çağrı olsaydı | Event Bus ile |
|---|---|
| `Page.Service` → `Notification.Service` + `Audit.Service` + `Webhook.Service` + `Cache.Service` | `Page.Service` → `publish('page.published')` |
| Yeni bir yan etki = `Page.Service` değişikliği | Yeni bir yan etki = yeni listener |
| Webhook hatası sayfa yayınlamayı bozar | Listener izole, sayfa yayınlanır |
| Test için 4 servis mock'lanır | Test için event yayıldı mı bakılır |

Bu, promptta belirtilen **"Modüller birbirine doğrudan bağımlı olmamalı"** kuralının teknik karşılığıdır.
