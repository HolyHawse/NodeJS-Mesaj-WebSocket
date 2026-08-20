# R. PERFORMANCE STRATEGY

## R.1 Cache Katmanları

| Katman | Ne | TTL | Invalidation |
|---|---|---|---|
| **L1 — Uygulama belleği** | Settings, Limits, Languages, Themes, Permission registry | Süresiz | Event ile |
| **L2 — CacheService** | Efektif kullanıcı yetkileri, sayfa/rapor metadata, dependency sayıları, health durumu | 5–60 dk | Tag ile |
| **L3 — HTTP** | Statik asset, public sayfa çıktısı | Uzun (hash'li isim) | Dosya adı değişimi |
| **L4 — Client** | ETag / Last-Modified | — | Doğrulama |

**Cache anahtar deseni**
```
settings:all
lang:TR
theme:kurumsal-mavi
perm:user:42                  tag: user:42, permissions
page:meta:hakkimizda          tag: page:17, pages
page:render:hakkimizda:TR     tag: page:17, pages
report:meta:satis             tag: report:9, reports
accessible:PAGE:VIEW:user:42  tag: user:42, pages
```

**Invalidation kuralları**

| Event | Temizlenen tag |
|---|---|
| `setting.changed` | `settings` (+ ilgili L1) |
| `language.updated` | `lang:*` |
| `theme.updated` | `theme:<key>`, `pages` (tema sayfalara basılıyor) |
| `page.*` | `page:<id>`, `pages` |
| `report.*` | `report:<id>`, `reports` |
| `user.roles_changed`, `permission.changed`, `role.permissions_changed` | `permissions`, ilgili `user:<id>` |
| `resource.permission_*` | `user:<subjectId>`, `<type>s` |

> **Kural:** Cache invalidation event listener'ında yapılır, Service içinde dağınık `cache.delete()` çağrılarıyla değil. Tek nokta = unutulan invalidation olmaz.

**Cache edilmeyecekler:** oturuma özgü veri, yetki kararının kendisi (yalnız yetki *seti* cache'lenir), sayaçlar, para/stok benzeri kritik anlık veri.

## R.2 Database Indexing

**İndeks stratejisi**

| Kural | Gerekçe |
|---|---|
| Her FK'ye indeks | JOIN ve `ON DELETE` taraması |
| `WHERE`'de sık kullanılan kolonlara indeks | Tam tablo taraması önleme |
| `ORDER BY` + `WHERE` birlikte → **bileşik indeks** | Sıralama için ek geçiş olmasın |
| Bileşik indeks sırası: eşitlik → aralık → sıralama | İndeks kullanılabilirliği |
| Soft delete'li tablolarda `deleted_at` indekste | Varsayılan filtre |
| Düşük seçicilikli tek kolon (`status`) tek başına indekslenmez | Faydasız |

**Kritik bileşik indeksler**

```
user_sessions      (user_id, revoked_at, idle_expires_at)
notifications      (user_id, read_at, created_at DESC)
jobs               (status, available_at, priority DESC)
system_errors      (status, last_seen DESC)
audit_logs         (resource_type, resource_id, created_at DESC)
security_events    (event_type, created_at DESC)
security_events    (ip, created_at DESC)
tickets            (status, last_message_at DESC)
tickets            (user_id, status)
resource_permissions (resource_type, resource_id)
resource_permissions (subject_type, subject_id, permission)
pages              (status, visibility)
webhook_deliveries (status, next_retry_at)
rate_limit_counters (scope, identifier, action)
```

**İndeks maliyeti:** Her indeks yazma maliyetidir. `audit_logs` ve `request_traces` yazma yoğun tablolardır; orada indeks sayısı bilinçli olarak azdır ve sorgular tarih aralığıyla sınırlandırılır.

## R.3 N+1 Sorgu Önleme

Bu, bu mimarinin en büyük performans riskidir — yetki kontrolü doğası gereği kayıt başına çalışır.

| Risk | Yanlış | Doğru |
|---|---|---|
| Liste + yetki | Her sayfa için `can()` → 100 sorgu | `accessibleResourceIds()` → 1 sorgu → `WHERE id IN (…)` |
| Liste + kullanıcı adı | Her kayıt için `findById(created_by)` | Tek `IN` sorgusu + map |
| Liste + sayaç | Her ticket için `countMessages()` | `GROUP BY` ile tek sorgu |
| Liste + tema | Her sayfa için tema | Tema cache'te, bellekten |

**Zorlayıcı mekanizma:** `Trace.Service` bir istekte sorgu sayısı `OBSERVABILITY.N_PLUS_ONE_THRESHOLD`'u (varsayılan 20) aşarsa trace **her koşulda** kaydedilir ve `WARNING` loglanır. Böylece N+1 üretimde sessizce yaşayamaz.

## R.4 Sorgu Disiplini

| Kural | |
|---|---|
| `SELECT *` yasak | Yalnız gereken kolonlar; `TEXT` kolonlar (stack_trace, payload, custom_head) liste sorgularına girmez |
| Sayfalama zorunlu | Sınırsız liste dönen endpoint yok |
| `COUNT(*)` maliyeti | Büyük tablolarda yaklaşık sayım veya "1000+" gösterimi |
| Query timeout | Her sorguda (`PERFORMANCE.QUERY_TIMEOUT_SECONDS`) |
| Transaction kısa | İçinde ağ çağrısı, dosya I/O, uzun hesap **yasak** |
| Batch yazma | `insertMany` ile toplu (trace span'ları, bildirimler) |
| Cursor pagination | Çok büyük tablolarda (audit, traces) offset yerine `id < lastId` |

## R.5 Lazy Loading

| Ne | Nasıl |
|---|---|
| Sekmeler | Detay sayfasında yalnız aktif sekmenin verisi çekilir; sekme değişince fetch |
| Uzun listeler | Sayfalama; sonsuz kaydırma yalnız mesaj akışlarında |
| Görseller | `loading="lazy"` + boyut belirtimi (layout shift yok) |
| Ağır bileşenler | Stimulsoft, kod editörü → yalnız o ekranda, gerektiğinde dinamik `<script>` |
| Modal içerikleri | Açılınca yüklenir |
| Bildirim listesi | Çan tıklanınca |
| Audit/versiyon geçmişi | Sekme açılınca |

## R.6 Asset Stratejisi

| Konu | Kural |
|---|---|
| Bölünme | `Core` (her sayfa) + `<ekran>` (yalnız o sayfa) |
| Sıkıştırma | gzip/brotli (reverse proxy) |
| Önbellek | Hash'li dosya adı + `Cache-Control: max-age=31536000, immutable` |
| Kritik CSS | Layout'a inline (nonce ile), gerisi ertelenmiş |
| JS | `defer`; senkron script yok |
| Font | `font-display: swap`, WOFF2, yalnız kullanılan ağırlıklar, self-hosted |
| İkon | SVG sprite; ikon fontu yok |
| Vendor | Yalnız gerçekten kullanılan; CDN yerine self-host (CSP + gizlilik) |
| Bütçe | İlk yük: JS < 100 KB, CSS < 50 KB (sıkıştırılmış) |

## R.7 Job Sistemine Devredilecekler

Bir HTTP isteği **200 ms**'i aşacaksa job'a taşınır:

| İşlem | Süre | Job |
|---|---|---|
| Rapor export | 5–300 s | ✔ |
| Yedek alma | 30–600 s | ✔ |
| Toplu mail | 10–600 s | ✔ |
| Toplu bildirim | 5–60 s | ✔ |
| Dosya işleme | 1–30 s | ✔ |
| Webhook teslimi | 0.1–10 s | ✔ |
| Temizlik işleri | değişken | ✔ |
| Arama indeksleme | 1–60 s | ✔ |

**Kullanıcı deneyimi:** İstek `202` + job uid döner → UI "arka planda işleniyor" gösterir → tamamlanınca socket bildirimi + indirme bağlantısı. Kullanıcı ekranda beklemez.

## R.8 WebSocket Performansı

| Konu | Kural |
|---|---|
| Bağlantı | Kullanıcı başına tek bağlantı; sekmeler `BroadcastChannel` ile paylaşır |
| Kimlik | Handshake'te bir kez; her mesajda doğrulama yok (bağlantı zaten kimlikli) |
| Mesaj boyutu | `SOCKET.MAX_MESSAGE_BYTES` |
| Rate limit | `SOCKET.MESSAGES_PER_MINUTE` |
| Heartbeat | Ping/pong; ölü bağlantı temizliği |
| Yeniden bağlanma | Üstel backoff + jitter (sunucu restart'ında hepsi aynı anda dönmesin) |
| Oda yapısı | `user:<id>`, `support:<uid>`, `role:<key>` — gereksiz broadcast yok |
| Payload | Minimal; detay gerekiyorsa istemci HTTP ile çeker |
| Bildirim | Tekil `emit`, tüm bağlantılara broadcast **değil** |

> **Mevcut koddaki risk:** `wsClients` global bir nesnedir ve bağlantı sayısı arttıkça bellekte büyür; kopan bağlantılar yalnız `close` olayında temizlenir. Yeni tasarımda heartbeat + TTL ile registry temizliği zorunludur.

## R.9 Rapor (Stimulsoft) Performansı

| Risk | Önlem |
|---|---|
| Büyük veri seti | Rapor sorguları sayfalanmış/parametreli; sınırsız veri çekilmez |
| Export CPU'yu doldurur | `report` kuyruğu eşzamanlılığı 1 |
| Bellek şişmesi | Export ayrı process seçeneği; job timeout |
| Aynı raporun tekrar export'u | Parametre hash'i ile kısa süreli sonuç cache'i |
| Export dosyaları disk doldurur | `expires_at` + `report.cleanup_exports` |

## R.10 Ölçüm ve İzleme

| Ölçüt | Kaynak | Eşik |
|---|---|---|
| İstek süresi p50/p95/p99 | `request_traces` | p95 < 500 ms |
| Yavaş istek sayısı | trace | eşik aşımında uyarı |
| Sorgu sayısı / istek | trace | > 20 → uyarı |
| Cache hit oranı | CacheService sayaçları | > %80 |
| Job kuyruk derinliği | `jobs` | > 100 pending → uyarı |
| Job ortalama bekleme | `jobs` | > 60 s → uyarı |
| Socket bağlantı sayısı | Socket registry | kapasite uyarısı |
| DB dosya boyutu | Storage | eşik uyarısı |
| Bellek kullanımı | process | eşik uyarısı |
| Hata oranı | `system_errors` | ani artışta uyarı |

Bunlar System Health ekranında ve `health_checks` tablosunda tutulur; eşik aşımı `system.health_degraded` event'i üretir.

## R.11 Performans Bütçesi — Reddedilen Şeyler

Bilinçli olarak **yapılmayacaklar** (performans ve sadelik gerekçesiyle):

| Yapılmayacak | Neden |
|---|---|
| SPA / ağır frontend framework | EJS + hafif JS yeterli; bundle maliyeti ve karmaşıklık gereksiz |
| Her istekte trace yazma | Disk ve yazma maliyeti; örnekleme yeterli |
| Her sayfada tüm CSS/JS | Ekran bazlı yükleme |
| ORM | Sorgu kontrolü kaybı, N+1 üretme eğilimi, iki dialect'te öngörülemezlik |
| Dekoratif animasyon/grafik | Ana iş parçacığını meşgul eder, değer üretmez |
| Client-side rapor render (büyük veri) | Tarayıcı belleği; server-side export tercih |
