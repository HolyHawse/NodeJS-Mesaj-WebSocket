# I. JOB MAP

## I.1 Job Yaşam Döngüsü

```
enqueue → PENDING
   │  (worker claim: atomic UPDATE reserved_at)
   ▼
RUNNING ──başarı──► COMPLETED
   │
   ├──hata, attempts < max──► PENDING (available_at = now + backoff)
   ├──hata, attempts = max──► FAILED
   ├──timeout──────────────► FAILED (error_id ile)
   └──iptal────────────────► CANCELLED
```

**Backoff formülü:** `delay = min(base * 2^(attempt-1) * jitter, maxDelay)`
- `base`, `maxDelay`, `max_attempts` → **Settings'ten** (`JOBS.RETRY.*`)
- `jitter` = 0.8–1.2 arası rastgele (thundering herd önleme)

**Timeout:** Her job'ın kendi `timeout_seconds` değeri vardır; yoksa `JOBS.DEFAULT_TIMEOUT`. Aşımda job zorla sonlandırılır ve `JobTimeoutError` kaydedilir.

**Zombi job kurtarma:** `reserved_at` üzerinden `timeout + grace` geçmiş ve hâlâ `RUNNING` olan job'lar Scheduler tarafından `PENDING`'e döndürülür (worker çöktüyse).

**Idempotency:** Her handler yeniden çalıştırılmaya dayanıklı yazılır. Yan etkisi tekrarlanamaz olanlar (mail gönderimi gibi) `job.uid` ile dedupe edilir.

## I.2 Job Kataloğu

| Job adı | Kuyruk | Payload | Max deneme | Timeout | Öncelik | Idempotent |
|---|---|---|:--:|:--:|:--:|:--:|
| `mail.send` | mail | templateKey, to, locale, vars | 5 | 60s | 5 | ✔ (mail_log kontrolü) |
| `mail.bulk` | mail | templateKey, userIds[], vars | 3 | 600s | 1 | ✔ (parça parça) |
| `notification.dispatch` | default | userIds[], type, data | 3 | 30s | 5 | ✔ |
| `notification.broadcast` | default | filter, type, data | 2 | 600s | 1 | ✔ |
| `report.export` | report | reportId, format, params, userId | 2 | 900s | 3 | ✔ (exportUid) |
| `report.cleanup_exports` | maintenance | — | 1 | 300s | 0 | ✔ |
| `backup.create` | backup | type, encrypt, triggeredBy | 1 | 3600s | 8 | ✘ (kilit ile korunur) |
| `backup.verify` | backup | backupId | 2 | 600s | 2 | ✔ |
| `backup.restore` | backup | backupId, userId | **1** | 3600s | 9 | ✘ (kilit + reauth) |
| `backup.prune` | maintenance | — | 1 | 300s | 0 | ✔ |
| `webhook.deliver` | webhook | webhookId, eventId, payload | ayarlanabilir (vars. 5) | ayarlanabilir (vars. 10s) | 4 | ✔ (deliveryUid) |
| `file.process` | default | fileId, operations[] | 3 | 300s | 3 | ✔ |
| `file.purge` | maintenance | fileIds[] | 3 | 300s | 1 | ✔ |
| `softdelete.purge` | maintenance | resourceType | 2 | 1800s | 1 | ✔ |
| `cleanup.sessions` | maintenance | — | 2 | 300s | 0 | ✔ |
| `cleanup.tokens` | maintenance | — | 2 | 300s | 0 | ✔ |
| `cleanup.logs` | maintenance | scope | 2 | 900s | 0 | ✔ |
| `cleanup.traces` | maintenance | — | 2 | 900s | 0 | ✔ |
| `cleanup.jobs` | maintenance | — | 2 | 300s | 0 | ✔ |
| `cleanup.ratelimits` | maintenance | — | 2 | 120s | 0 | ✔ |
| `cleanup.locks` | maintenance | — | 2 | 60s | 0 | ✔ |
| `search.reindex` | maintenance | resourceType, ids[] | 3 | 600s | 1 | ✔ |
| `theme.compile` | default | themeId | 3 | 120s | 4 | ✔ |
| `health.check` | maintenance | — | 1 | 120s | 2 | ✔ |
| `support.close_stale` | maintenance | — | 2 | 120s | 1 | ✔ |
| `ticket.autoclose` | maintenance | — | 2 | 300s | 1 | ✔ |
| `db.optimize` | maintenance | — | 1 | 1800s | 0 | ✔ |

**Toplam: 27 job.**

## I.3 Kuyruk Ayrımı ve Gerekçesi

| Kuyruk | Neden ayrı | Eşzamanlılık (varsayılan) |
|---|---|---|
| `default` | Genel, hızlı işler | 3 |
| `mail` | Dış servise bağlı, yavaş, ayrı rate limit | 2 |
| `report` | CPU/bellek yoğun (Stimulsoft export) | 1 |
| `backup` | Disk yoğun, kilitli, tekil olmalı | 1 |
| `webhook` | Dış ağa bağlı, timeout riski yüksek | 3 |
| `maintenance` | Düşük öncelik, yoğun saatte beklemeli | 1 |

Kuyruk eşzamanlılığı Settings'ten yönetilir (`JOBS.CONCURRENCY.<QUEUE>`).

> **Gerekçe:** Tek kuyrukta 900 saniyelik bir rapor export'u, 5 saniyelik parola sıfırlama mailini bloklar. Ayrım bunu engeller.

## I.4 Retry Politikaları

| Politika | Kullanan job'lar | Davranış |
|---|---|---|
| `NO_RETRY` | `backup.create`, `backup.restore` | Tek deneme. Tekrar = veri riski. Başarısızlık kritik bildirim üretir. |
| `FAST` | `notification.dispatch`, `theme.compile` | 3 deneme, base 2s |
| `STANDARD` | `mail.send`, `file.process`, `search.reindex` | 5 deneme, base 5s, max 300s |
| `WEBHOOK` | `webhook.deliver` | Settings'ten (varsayılan 5), base 10s, max 1 saat. Ardışık başarısızlık eşiği aşılırsa webhook otomatik `DISABLED` |
| `MAINTENANCE` | tüm `cleanup.*` | 2 deneme, base 60s. Başarısızlık kritik değil, uyarı üretir |

**Kalıcı hatada retry yapılmaz.** Bu hatalarda job doğrudan `FAILED` olur:
- Doğrulama hatası (`ValidationError`)
- Yetki hatası (`PermissionError`)
- Kaynak bulunamadı (`NotFoundError`)
- Webhook 4xx (410 Gone → webhook otomatik disable; 401/403 → disable)

Retry yalnızca **geçici** hatalarda: ağ hatası, timeout, 5xx, DB kilidi, disk geçici doluluğu.

## I.5 Failed Job Yönetimi

Dashboard → Jobs → Failed:

| İşlem | Yetki | Davranış |
|---|---|---|
| **Retry** | `jobs.manage` | `attempts` sıfırlanmaz, `max_attempts` +1 yapılır, `PENDING`'e alınır. Neden: sonsuz retry döngüsü oluşmasın. |
| **Inspect** | `jobs.view` | Payload (redakte), her denemenin hatası, `error_id` → Error Center linki, `request_id` → Debug Center linki |
| **Cancel** | `jobs.manage` | `PENDING`/`RUNNING` → `CANCELLED` |
| **Delete** | `jobs.manage` | Kayıt silinir (audit'e yazılır) |
| **Retry All** | `jobs.manage` | Aynı `name` + `FAILED` olanlar toplu; **onay + limit** (tek seferde en fazla N) |

## I.6 Job Güvenliği

1. **Payload'da secret bulunmaz.** Parola, token, API secret job payload'ına yazılmaz; referans (id) yazılır, handler DB'den okur.
2. **Job kullanıcı yetkisini taşımaz, doğrular.** `report.export` job'ı `userId` içerir; handler `Permission.Service.canResource()` çağırır. Kullanıcı yetkisini kaybettiyse job **FAILED** olur.
3. **Payload boyutu sınırlı.** `JOBS.MAX_PAYLOAD_BYTES`. Büyük veri dosyaya yazılır, job path taşır.
4. **Job çıktısı yetkiye tabidir.** Export dosyası `report_exports.requested_by` ile bağlıdır; başkası indiremez.
5. **Job payload'ı Debug Center'da redakte gösterilir.**

## I.7 Worker Davranışı

```
loop:
  1. Kuyruk önceliğine göre claimNext(workerId)
  2. Job yoksa → poll aralığı kadar bekle (Settings: JOBS.POLL_INTERVAL_MS)
  3. Job varsa:
     - context oluştur (requestId job'dan devralınır)
     - timeout timer kur
     - handler çalıştır
     - sonuç yaz, job_attempts kaydet
     - event publish
  4. SIGTERM alındıysa: mevcut job'u bitir, yenisini alma, çık (graceful)
```

**Graceful shutdown:** Worker kapanırken çalışan job'a `JOBS.SHUTDOWN_GRACE` kadar süre tanır; bitmezse `reserved_at` temizlenir ve job bir sonraki worker tarafından alınır (idempotent olduğu için güvenli).
