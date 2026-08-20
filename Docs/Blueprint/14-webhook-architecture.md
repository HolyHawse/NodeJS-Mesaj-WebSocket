# N. WEBHOOK ARCHITECTURE

## N.1 Akış

```
Service ──publish──► EventBus
                        │
                        ▼
                 WebhookListener
                        │
              webhooks.findActiveForEvent(name)
                        │
              her webhook için:
                        │
              webhook_deliveries INSERT (PENDING)
                        │
              Job.enqueue('webhook.deliver', {deliveryId})
                        │
                        ▼
                 Webhook Worker
                        │
              SSRF doğrulaması ──► başarısız ──► FAILED (retry yok)
                        │
              HMAC imzala + POST
                        │
         ┌──────────────┼──────────────┐
         ▼              ▼              ▼
      2xx           4xx (kalıcı)   5xx / timeout
   DELIVERED         FAILED         retry (backoff)
                   (401/403/410     attempts < max ?
                    → disable)      hayır → FAILED
```

## N.2 Abonelik Modeli

Bir webhook birden çok event'e abone olur (`webhooks.events` JSON dizisi).

**Desteklenen desenler**
```
"page.published"     → tam eşleşme
"page.*"             → o domainin tüm eventleri
"*"                  → tüm eventler (uyarı ile, önerilmez)
```

Abone olunabilir eventler H bölümündeki **W ✔** işaretli olanlarla sınırlıdır. İç sistem eventleri (`session.rotated`, `job.started`) webhook'a açılmaz.

## N.3 Payload

```json
{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "event": "page.published",
  "occurredAt": "2026-08-20T14:32:11.482Z",
  "apiVersion": "v1",
  "data": {
    "page": {
      "uid": "…", "slug": "hakkimizda", "name": "Hakkımızda",
      "status": "PUBLISHED", "publishedAt": "2026-08-20T14:32:11.400Z"
    }
  },
  "actor": { "uid": "…", "displayName": "…" }
}
```

**Kurallar**
- `id` teslimat başına **sabittir**; retry'da değişmez → alıcı idempotency anahtarı olarak kullanır.
- Payload **redaction'dan geçer**: parola, token, secret, iç id'ler yoktur.
- Payload **API serializer'ının aynısıdır** — webhook'a özel farklı bir şema yoktur (tutarlılık).
- Kişisel veri minimumda tutulur; alıcı detay isterse API'yi çağırır (thin payload ilkesi).

## N.4 İmzalama (HMAC-SHA256)

**Header'lar**
```
X-Webhook-ID:        550e8400-e29b-41d4-a716-446655440000
X-Webhook-Event:     page.published
X-Webhook-Timestamp: 1755693131
X-Webhook-Signature: v1=<hex hmac>
X-Webhook-Attempt:   1
Content-Type:        application/json
User-Agent:          Platform-Webhook/1.0
```

**İmza tabanı**
```
signaturePayload = timestamp + "." + rawBody
signature        = HMAC_SHA256(webhookSecret, signaturePayload)
```

Timestamp'in imzaya dahil edilmesi replay saldırısını engeller.

**Alıcı tarafında doğrulama (dokümante edilecek)**
```
1. |now - timestamp| <= 300 saniye mi?     → değilse reddet
2. HMAC'i yeniden hesapla
3. Sabit zamanlı karşılaştırma (timingSafeEqual)
4. X-Webhook-ID daha önce işlendi mi?      → işlendiyse 200 dön, tekrar işleme
```

**Secret yönetimi**
- Oluşturmada üretilir, **bir kez** gösterilir.
- Rotasyon desteklenir: eski ve yeni secret bir süre birlikte geçerli (`v1=` iki imza gönderilir).
- DB'de şifreli (`secret_encrypted`) — imzalama için geri okunması gerekir, hash yeterli değildir.

## N.5 Replay Koruması

| Katman | Mekanizma |
|---|---|
| Timestamp | 5 dakikalık pencere (Settings) |
| Delivery ID | Alıcının idempotency anahtarı |
| İmza | Timestamp imzaya dahil → değiştirilemez |
| HTTPS zorunlu | `http://` endpoint **kabul edilmez** (localhost geliştirme istisnası hariç) |

## N.6 SSRF Koruması

**Her teslimat denemesinde**, kayıt anında değil çalışma anında doğrulanır (DNS rebinding koruması):

```
1. URL ayrıştır → şema https mi?           (http reddedilir)
2. Port izinli mi?                          (yalnız 443, 80 opsiyonel)
3. Hostname DNS çözümle → IP listesi
4. Her IP kontrol:
     127.0.0.0/8      ✘ loopback
     10.0.0.0/8       ✘ private
     172.16.0.0/12    ✘ private
     192.168.0.0/16   ✘ private
     169.254.0.0/16   ✘ link-local (AWS/GCP metadata: 169.254.169.254)
     100.64.0.0/10    ✘ CGNAT
     ::1, fc00::/7, fe80::/10  ✘ IPv6 karşılıkları
     0.0.0.0/8        ✘
5. Bağlantı **çözülmüş IP'ye** kurulur (yeniden DNS sorgusu yapılmaz)
6. Redirect takip edilirse → her adımda 1-5 tekrarlanır (maks 3 redirect)
7. İhlalde: SsrfBlockedError + security_events(SSRF_BLOCKED) + retry YOK
```

> **DNS rebinding:** Kayıt anında `example.com` → `1.2.3.4`, teslimat anında `→ 127.0.0.1` dönebilir. Bu yüzden doğrulama teslimat anında ve bağlantı çözülmüş IP'ye yapılır.

**Ek koruma:** Yanıt gövdesi ilk N KB'tan sonra kesilir (`webhook_deliveries.response_body` şişmesin ve büyük yanıt DoS'u olmasın).

## N.7 Retry Politikası

| Deneme | Gecikme (jitter'lı) |
|:--:|---|
| 1 | anında |
| 2 | 10 sn |
| 3 | 60 sn |
| 4 | 5 dk |
| 5 | 30 dk |
| 6+ | 2 saat (max_attempts'e kadar) |

`max_attempts` ve `timeout_seconds` webhook başına ve Settings clamp'i içinde.

**Retry yapılmayan durumlar**
| Durum | Neden |
|---|---|
| 400, 422 | Payload alıcı tarafından reddedildi, tekrar aynı sonucu verir |
| 401, 403 | Kimlik sorunu → webhook **otomatik disable** + bildirim |
| 410 Gone | Endpoint kalıcı kapandı → **otomatik disable** |
| SSRF bloğu | Güvenlik ihlali |
| Geçersiz URL | Yapılandırma hatası |

**Otomatik devre dışı bırakma:** `consecutive_failures >= WEBHOOK.AUTO_DISABLE_THRESHOLD` (varsayılan 20) → `status = DISABLED`, `disabled_reason` yazılır, sahibine bildirim + mail. Başarılı teslimatta sayaç sıfırlanır.

## N.8 Teslimat Kaydı

`webhook_deliveries` her deneme için: event adı, payload, imza, deneme no, HTTP durumu, yanıt gövdesi (kırpılmış), süre, hata, sonraki retry zamanı.

**Dashboard → Security → Webhooks → Deliveries**

| Kolon | |
|---|---|
| Delivery ID | |
| Event | |
| Durum | PENDING / DELIVERED / FAILED / EXPIRED |
| HTTP kodu | |
| Deneme | 2/5 |
| Süre | 342ms |
| Zaman | |
| Aksiyon | **Yeniden gönder** (`webhooks.manage`) |

**Test butonu:** Gerçek event beklemeden örnek payload gönderir (`event: "webhook.test"`). Alıcının imza doğrulamasını kurmasını kolaylaştırır.

Retention: `RETENTION.WEBHOOK_DELIVERY_DAYS` (varsayılan 30). Payload'lar tabloyu şişirir; agresif retention gerekir.

## N.9 Webhook Güvenlik Özeti

| Tehdit | Koruma |
|---|---|
| Sahte webhook gönderimi | HMAC imza |
| Replay | Timestamp penceresi + delivery ID |
| İç ağa erişim (SSRF) | N.6 |
| DNS rebinding | Teslimat anında çözümleme + IP'ye bağlanma |
| Sonsuz redirect | Maks 3, her adımda doğrulama |
| Yavaş endpoint ile kaynak tüketimi | Timeout (max 30s) + ayrı kuyruk |
| Secret sızıntısı | Bir kez gösterim + şifreli saklama + rotasyon |
| Payload'da hassas veri | Redaction + thin payload |
| Büyük yanıt DoS | Yanıt gövdesi kırpma |
| Kötü niyetli abonelik | `webhooks.manage` yetkisi + re-auth + audit |
