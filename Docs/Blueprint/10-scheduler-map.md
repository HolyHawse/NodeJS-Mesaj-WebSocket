# J. SCHEDULER MAP

## J.1 Scheduler Mimarisi

```
Scheduler döngüsü (her dakika)
   │
   ├─ Lock.acquire('scheduler.tick')   ← çok instance'ta tekillik
   │
   ├─ ScheduledTask.dueTasks(now)      ← enabled = 1 AND next_run_at <= now
   │
   └─ her task için:
        ├─ overlap_policy kontrolü (önceki koşu hâlâ RUNNING mi?)
        ├─ scheduled_task_runs kaydı aç
        ├─ Job.enqueue(task.job_name, task.payload)   ← doğrudan çalıştırmaz
        ├─ next_run_at hesapla (cron + timezone)
        └─ Lock.release
```

**Kritik tasarım kararı: Scheduler iş yapmaz, Job kuyruklar.**
Gerekçe: Scheduler tek instance'tır ve gecikmesi tüm zamanlamayı bozar. Job kuyruğu paralel çalışabilir, retry'ı ve timeout'u zaten vardır. Böylece scheduler ile job sistemi arasında iş mantığı tekrarı olmaz.

**Timezone:** Cron ifadeleri `scheduled_tasks.timezone` alanına göre değerlendirilir (varsayılan `Europe/Istanbul`); iç zaman hesabı UTC'dir. Yaz saati geçişlerinde atlanan/tekrarlanan saat için: atlanan saat → bir sonraki geçerli zaman, tekrarlanan saat → yalnız ilk oluşum.

## J.2 Task Kataloğu

| Key | Ad | Varsayılan cron | Job | Overlap | Timeout |
|---|---|---|---|---|---|
| `softdelete.purge` | Çöp kutusu temizliği | `0 3 * * *` | `softdelete.purge` | SKIP | 1800s |
| `backup.daily` | Günlük yedek | `0 2 * * *` | `backup.create` | SKIP | 3600s |
| `backup.weekly.full` | Haftalık tam yedek | `0 1 * * 0` | `backup.create` | SKIP | 3600s |
| `backup.prune` | Yedek retention | `30 3 * * *` | `backup.prune` | SKIP | 300s |
| `backup.verify` | Yedek doğrulama | `0 4 * * *` | `backup.verify` | SKIP | 600s |
| `cleanup.sessions` | Süresi dolmuş oturumlar | `*/30 * * * *` | `cleanup.sessions` | SKIP | 300s |
| `cleanup.tokens` | Süresi dolmuş tokenlar | `0 * * * *` | `cleanup.tokens` | SKIP | 300s |
| `cleanup.ratelimits` | Rate limit sayaçları | `*/15 * * * *` | `cleanup.ratelimits` | SKIP | 120s |
| `cleanup.locks` | Süresi geçmiş kilitler | `*/5 * * * *` | `cleanup.locks` | SKIP | 60s |
| `cleanup.jobs` | Eski job kayıtları | `0 4 * * *` | `cleanup.jobs` | SKIP | 300s |
| `cleanup.logs` | Log retention | `15 4 * * *` | `cleanup.logs` | SKIP | 900s |
| `cleanup.traces` | Trace retention | `30 4 * * *` | `cleanup.traces` | SKIP | 900s |
| `cleanup.notifications` | Süresi dolmuş bildirimler | `45 4 * * *` | `cleanup.logs` (scope) | SKIP | 300s |
| `report.cleanup_exports` | Eski export dosyaları | `0 5 * * *` | `report.cleanup_exports` | SKIP | 300s |
| `webhook.retry` | Bekleyen webhook retry | `*/5 * * * *` | `webhook.deliver` (toplu) | SKIP | 300s |
| `job.recover_zombies` | Çökmüş worker kurtarma | `*/10 * * * *` | *(inline)* | SKIP | 60s |
| `health.check` | Sistem sağlık kontrolü | `*/5 * * * *` | `health.check` | SKIP | 120s |
| `support.close_stale` | Terk edilmiş destek oturumları | `*/10 * * * *` | `support.close_stale` | SKIP | 120s |
| `ticket.autoclose` | Yanıtsız ticket kapatma | `0 6 * * *` | `ticket.autoclose` | SKIP | 300s |
| `search.reindex` | Arama indeksi tazeleme | `0 5 * * 0` | `search.reindex` | SKIP | 600s |
| `db.optimize` | VACUUM / index bakımı | `0 5 * * 0` | `db.optimize` | SKIP | 1800s |
| `mail.retry_failed` | Başarısız mail retry | `0 * * * *` | `mail.send` (toplu) | SKIP | 300s |

**Toplam: 22 zamanlanmış görev.**

## J.3 Overlap Politikası

| Politika | Davranış | Kullanım |
|---|---|---|
| `SKIP` | Önceki koşu bitmediyse bu tetiklemeyi atla, `SKIPPED` olarak kaydet | Varsayılan — tüm temizlik ve yedek işleri |
| `QUEUE` | Önceki bitmese de kuyruğa ekle | Yalnız kısa ve idempotent işler |

> `backup.daily` kesinlikle `SKIP` olmalıdır; iki paralel yedek disk ve kilit çakışması üretir.

## J.4 Dashboard'dan Yönetim

Her task için Dashboard'da düzenlenebilir alanlar:

| Alan | Düzenlenebilir | Kısıt |
|---|---|---|
| `enabled` | ✔ | `is_system` olanlar kapatılabilir ama silinemez |
| `cron_expression` | ✔ | Geçerli cron doğrulaması + **minimum aralık** kontrolü (örn. 1 dk altına inilemez) |
| `timezone` | ✔ | IANA listesi |
| `payload` | ✔ | Şema doğrulaması |
| `timeout_seconds` | ✔ | Settings clamp (min 10, max 7200) |
| `retry_policy` | ✔ | Tanımlı politikalardan seçim |
| `overlap_policy` | ✔ | SKIP / QUEUE |
| `key`, `job_name` | ✘ | Kod tarafından sabit |

**Manuel çalıştırma:** "Şimdi Çalıştır" → `scheduler.manage` yetkisi + `next_run_at`'i etkilemez, ayrı bir koşu kaydı açar.

## J.5 Scheduler History

`scheduled_task_runs` her koşu için: başlangıç, bitiş, süre, durum (`SUCCESS/FAILED/SKIPPED/TIMEOUT`), üretilen `job_id`, hata varsa `error_id`.

Dashboard'da her task için son N koşu, başarı oranı ve ortalama süre gösterilir. Ardışık başarısızlık eşiği aşılırsa `scheduler.task_failed` event'i kritik bildirim üretir.

Retention: `RETENTION.SCHEDULER_HISTORY_DAYS` (varsayılan 90).

## J.6 Scheduler Güvenliği ve Dayanıklılığı

1. **Tek instance garantisi** — `Lock.Service` ile. İki sunucuda scheduler açık olsa da tick tek yerde çalışır.
2. **Kaçırılan koşu (missed run) davranışı** — Sunucu kapalıyken kaçan koşular **toplu telafi edilmez** (catch-up yok). Yalnız bir sonraki normal zamanda çalışır. Gerekçe: 3 gün kapalı kalan sistemde 72 adet `backup.daily` kuyruğa girmesin. Kaçırılan koşu `scheduled_task_runs`'a `MISSED` olarak not edilir.
3. **Sistem task'ları silinemez** (`is_system = 1`); yalnız devre dışı bırakılabilir ve bu işlem audit'e yazılır.
4. **Cron değişikliği audit'e yazılır** (`setting_history` benzeri kayıt).
5. **Yıkıcı task'lar ek koruma altındadır** — `softdelete.purge` ve `backup.prune` yalnız `purge_at`/`retention_until` geçmiş kayıtlara dokunur; tarih filtresi handler'da sabittir, payload'dan gelmez.
