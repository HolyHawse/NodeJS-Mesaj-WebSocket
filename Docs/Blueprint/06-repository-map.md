# F. REPOSITORY MAP

## F.1 Repository Sözleşmesi

Her repository `BaseRepository`'den türer ve şu sözleşmeyi taşır:

```
findById(id, opts)          findByUid(uid, opts)
findOne(criteria, opts)     findMany(criteria, opts)
paginate(criteria, page, perPage, opts)
count(criteria, opts)       exists(criteria, opts)
insert(data, opts)          update(id, data, opts)
softDelete(id, purgeAt,opts) restore(id, opts)  purge(id, opts)
```

`opts` içinde: `tx` (transaction bağlantısı), `withTrashed`, `select`, `orderBy`, `lock`.

**Kurallar**

1. **Yalnızca parameterized query.** String birleştirme ile SQL kurmak yasak. Tablo/kolon adları yalnızca whitelist'ten gelir.
2. **Transaction başlatmaz.** `opts.tx` verilirse onu kullanır, verilmezse tek bağlantı.
3. **İş kuralı içermez.** "Son Super Admin silinemez" kuralı Service'te, repository'de değil.
4. **Varsayılan `deleted_at IS NULL`.** `withTrashed: true` olmadan silinmiş kayıt dönmez.
5. **Dialect farkı bilmez.** `LIMIT/OFFSET` vs `OFFSET/FETCH` farkını `QueryBuilder` çözer.
6. **Row → Entity mapping zorunlu.** `BOOL` 0/1 → `true/false`, `DT` string → Date, `JSON` string → object. Service ham satır görmez.
7. **Yazma allowlist'i repository'de tanımlıdır.** `insert`/`update` yalnızca `FILLABLE` listesindeki alanları yazar (Mass Assignment koruması — bkz. S bölümü).

## F.2 Repository Listesi

### Kimlik & Oturum
| Repository | Tablo(lar) | Özel metodlar |
|---|---|---|
| `User.Repository` | users | `findByEmail`, `findByUsername`, `incrementFailedLogin`, `resetFailedLogin`, `lockUntil`, `countActiveSuperAdmins` |
| `UserOAuth.Repository` | user_oauth_accounts | `findByProvider`, `linkAccount`, `unlink` |
| `Session.Repository` | user_sessions | `findByTokenHash`, `findActiveByUser`, `revoke`, `revokeAllForUser`, `touchActivity`, `deleteExpired` |
| `TrustedDevice.Repository` | user_trusted_devices | `findByFingerprint`, `revokeAllForUser` |
| `TwoFactor.Repository` | user_two_factor, user_recovery_codes | `findByUser`, `consumeRecoveryCode`, `replaceRecoveryCodes` |
| `AuthToken.Repository` | auth_tokens | `findValidByHash`, `consume`, `invalidateByUserAndType`, `deleteExpired` |

`FILLABLE` örneği — `User.Repository`:
`email, username, password_hash, first_name, last_name, display_name, phone, avatar_path, locale, timezone, theme_id, status`
> `id`, `uid`, `two_factor_enabled`, `failed_login_count`, `locked_until`, `created_by` **fillable değildir**; yalnız özel metodlarla değişir.

### Yetkilendirme
| Repository | Tablo(lar) | Özel metodlar |
|---|---|---|
| `Role.Repository` | roles | `findByKey`, `findWithPermissions`, `countUsers` |
| `Permission.Repository` | permissions, role_permissions, user_permissions | `allKeys`, `effectiveForUser(userId)` (tek sorguda rol+kullanıcı birleşimi), `syncRolePermissions` |
| `ResourcePermission.Repository` | resource_permissions | `findForResource`, `findForSubject`, `effectiveFor(ctx,type,id)`, `accessibleResourceIds(ctx,type,perm)`, `deleteForResource` |
| `PermissionPreset.Repository` | permission_presets | `findByKey` |

> `accessibleResourceIds` performans açısından kritiktir: liste ekranlarında **tek sorgu** ile erişilebilir id kümesini döndürür, `IN (...)` ile ana sorguya girer.

### İçerik
| Repository | Tablo(lar) | Özel metodlar |
|---|---|---|
| `Page.Repository` | pages | `findBySlug`, `slugExists`, `paginateAccessible`, `findPublished`, `findPurgeable`, `countByTheme` |
| `PageVersion.Repository` | page_versions | `findByPageAndVersion`, `nextVersion`, `listForPage`, `pruneOldVersions` |
| `Report.Repository` | reports | `findBySlug`, `paginateAccessible`, `findPurgeable`, `countByTheme` |
| `ReportVersion.Repository` | report_versions | `nextVersion`, `listForReport` |
| `ReportExport.Repository` | report_exports | `findByUid`, `findExpired` |

### Tema & Dil
| Repository | Tablo(lar) | Özel metodlar |
|---|---|---|
| `Theme.Repository` | themes, theme_components | `findByKey`, `findDefault`, `setDefault` (transaction: eskiyi 0'la), `withComponents` |
| `Language.Repository` | languages, translation_overrides | `findByCode`, `activeLanguages`, `overridesFor(code)`, `upsertOverride` |

### Destek
| Repository | Tablo(lar) | Özel metodlar |
|---|---|---|
| `Ticket.Repository` | tickets | `findByNo`, `findByGuestTokenHash`, `paginateForUser`, `paginateForAgent`, `nextTicketNo`, `claimGuestTickets(email,userId)` |
| `TicketMessage.Repository` | ticket_messages | `listForTicket(includeInternal)`, `countForTicket` |
| `TicketAttachment.Repository` | ticket_attachments | `listForTicket`, `totalSizeForTicket` |
| `SupportSession.Repository` | support_sessions | `findWaiting`, `findActiveForAgent`, `findByUid`, `closeStale` |
| `SupportMessage.Repository` | support_messages | `listForSession`, `markRead` |

> `nextTicketNo` yarış koşuluna açıktır. Çözüm: `TKT-YYYYMMDD-` + günlük sayaç, `UNIQUE(ticket_no)` + çakışmada tek retry. Sayaç uygulama belleğinde tutulmaz.

### Bildirim & Mail
| Repository | Tablo(lar) | Özel metodlar |
|---|---|---|
| `Notification.Repository` | notifications | `paginateForUser(category, unreadOnly)`, `countUnread`, `markRead`, `markAllRead`, `deleteExpired` |
| `NotificationPreference.Repository` | notification_preferences | `forUser`, `upsert` |
| `MailTemplate.Repository` | mail_templates | `findByKeyAndLanguage` (fallback zinciri ile) |
| `MailLog.Repository` | mail_log | `insertSent`, `insertFailed`, `paginate` |

### Job & Scheduler
| Repository | Tablo(lar) | Özel metodlar |
|---|---|---|
| `Job.Repository` | jobs, job_attempts | `enqueue`, **`claimNext(workerId)`**, `markCompleted`, `markFailed`, `scheduleRetry`, `cancel`, `statsByStatus`, `deleteOld` |
| `ScheduledTask.Repository` | scheduled_tasks | `findByKey`, `dueTasks(now)`, `updateRunState` |
| `ScheduledTaskRun.Repository` | scheduled_task_runs | `insertRun`, `listForTask`, `deleteOld` |

> **`claimNext` atomikliği** iki dialect'te farklı çözülür ve bu fark adapter'da izole edilir:
> - **SQLite:** `BEGIN IMMEDIATE` + `SELECT … LIMIT 1` + `UPDATE … WHERE id=? AND reserved_at IS NULL`, etkilenen satır 0 ise tekrar dene.
> - **MSSQL:** `UPDATE TOP(1) … WITH (READPAST, UPDLOCK, ROWLOCK) … OUTPUT INSERTED.*`
>
> Repository arayüzü aynı kalır; Service farkı görmez.

### Observability
| Repository | Tablo(lar) | Özel metodlar |
|---|---|---|
| `SystemError.Repository` | system_errors | `findByFingerprint`, `findByErrorId`, `upsertOccurrence` (INSERT ya da count++), `paginateFiltered`, `updateStatus`, `topErrors` |
| `ErrorOccurrence.Repository` | error_occurrences | `insert`, `listForError`, `deleteOld` |
| `RequestTrace.Repository` | request_traces | `insert`, `findByRequestId`, `paginateSlow`, `deleteOld` |
| `TraceSpan.Repository` | trace_spans | `insertMany` (batch), `listForRequest` |
| `AuditLog.Repository` | audit_logs | `insert` (**yalnız INSERT**), `paginateFiltered`, `listForResource` |
| `SecurityEvent.Repository` | security_events | `insert`, `paginateFiltered`, `countRecentByIp`, `countRecentByUser` |
| `ApplicationLog.Repository` | application_logs | `insert`, `insertMany`, `paginateFiltered`, `deleteOld` |

> `SystemError.Repository.upsertOccurrence` yarışa açıktır (aynı anda iki aynı hata). Çözüm: `UNIQUE(fingerprint)` + `INSERT` denemesi, unique ihlalinde `UPDATE … SET occurrence_count = occurrence_count + 1`. Uygulama seviyesinde read-then-write yapılmaz.

### API & Webhook
| Repository | Tablo(lar) | Özel metodlar |
|---|---|---|
| `ApiKey.Repository` | api_keys, api_key_permissions | `findByKeyId`, `touchUsage`, `revoke`, `listForUser`, `permissionsFor` |
| `ApiRequest.Repository` | api_requests | `insert`, `statsForKey`, `deleteOld` |
| `Webhook.Repository` | webhooks | `findActiveForEvent(eventName)`, `incrementFailure`, `resetFailure`, `disable` |
| `WebhookDelivery.Repository` | webhook_deliveries | `insert`, `findRetryable(now)`, `markDelivered`, `markFailed`, `listForWebhook`, `deleteOld` |

### Sistem
| Repository | Tablo(lar) | Özel metodlar |
|---|---|---|
| `Setting.Repository` | settings, setting_history | `all`, `byGroup`, `findByKey`, `upsert` (+history transaction) |
| `Backup.Repository` | backups, backup_restores | `findByUid`, `listRecent`, `findExpired`, `insertRestore` |
| `SystemLock.Repository` | system_locks | **`tryAcquire`** (INSERT, unique ihlali = alınamadı), `release`, `releaseExpired`, `isLocked` |
| `File.Repository` | files | `findByUid`, `listForOwner`, `findPurgeable`, `findByChecksum` |
| `Migration.Repository` | migration_history | `executed`, `insert`, `lastBatch` |
| `RateLimitCounter.Repository` | rate_limit_counters | `incrementAndGet`, `isBlocked`, `block`, `reset`, `deleteExpired` |
| `HealthCheck.Repository` | health_checks | `insert`, `latestByComponent`, `deleteOld` |

**Toplam: 40 repository.**

## F.3 Ortak Sorgu Yardımcıları (`QueryBuilder`)

| Yardımcı | SQLite | MSSQL |
|---|---|---|
| Sayfalama | `LIMIT ? OFFSET ?` | `ORDER BY … OFFSET ? ROWS FETCH NEXT ? ROWS ONLY` |
| Insert sonrası id | `this.lastID` | `OUTPUT INSERTED.id` |
| Etkilenen satır | `this.changes` | `@@ROWCOUNT` / `rowsAffected` |
| Şimdiki zaman | Uygulama üretir (UTC ISO) | Uygulama üretir (UTC ISO) |
| Büyük/küçük harf duyarsız arama | `LIKE` (NOCASE collation) | `LIKE` (CI collation) veya `LOWER()` |
| Üst-N | `LIMIT n` | `TOP (n)` |
| Upsert | `INSERT … ON CONFLICT … DO UPDATE` | `MERGE` ya da `UPDATE`+`IF @@ROWCOUNT=0 INSERT` |
| Boolean | 0/1 | `BIT` |
| Metin birleştirme | `\|\|` | `+` / `CONCAT` |

> **Zaman üretimi bilinçli olarak uygulamadadır.** `CURRENT_TIMESTAMP` yerine Node tarafında UTC üretilir; böylece iki dialect ve farklı sunucu saat dilimleri arasında sapma olmaz.

## F.4 Sayfalama Sözleşmesi

Tüm `paginate` çağrıları aynı yapıyı döndürür:

```
{
  data: [...],
  meta: { page, perPage, total, totalPages, hasNext, hasPrev }
}
```

`perPage` **daima** `Settings.getLimit('PERFORMANCE.PAGINATION.MAX')` ile clamp'lenir. İstemci `perPage=100000` gönderse bile limit uygulanır (DoS koruması).
