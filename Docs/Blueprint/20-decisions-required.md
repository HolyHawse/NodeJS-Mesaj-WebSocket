# T. KARAR GEREKTİREN NOKTALAR

Bu maddeler blueprint'te **kasten** karara bağlanmadı. Her biri mimariyi ya da güvenliği doğrudan etkilediği için kendi başıma karar vermedim.

Her madde: **soru → neden önemli → seçenekler → önerim**.

Öncelik: 🔴 kodlamadan önce mutlaka · 🟡 ilk faz içinde · 🟢 sonraya bırakılabilir

---

## 🔴 T-01 — Hangi repo? Mevcut mu, yeni mi?

`HolyHawse/NodeJS-Mesaj-WebSocket` mevcut uygulamayı barındırıyor; `HolyHawse/fictional-chainsaw` tamamen boş (hiç commit yok).

| Seçenek | Sonuç |
|---|---|
| A. Mevcut repoda devam, `app.js` kademeli parçalanır | Geçmiş korunur, geçiş dönemi karmaşık |
| B. Mevcut repoda `v2/` dizininde temiz başlangıç | Yan yana yaşar, sonra eski silinir |
| C. `fictional-chainsaw`'da sıfırdan | En temiz; mevcut koddan taşınacaklar elle alınır |

**Önerim: C** — mimari eski koddan tamamen farklı; kademeli dönüşüm iki dünyayı da bozar. Mevcut repo referans olarak kalır.
Blueprint şu an mevcut repoya yazıldı; karar C olursa dokümanlar yeni repoya taşınır.

## 🔴 T-02 — Çok instance (multi-instance) çalışacak mı?

**Neden kritik:** Bu tek karar şu bileşenlerin tasarımını kökten değiştirir: cache, rate limit, session store, socket registry, job worker, scheduler, lock.

| Seçenek | Gerektirdiği |
|---|---|
| A. Tek instance (dikey ölçekleme) | In-memory cache/rate limit yeterli, Redis yok |
| B. Çok instance | Ortak store zorunlu (Redis veya DB), socket adapter, dağıtık kilit |

**Önerim: A ile başla, B'ye hazır arayüz bırak.** Blueprint bunu zaten yapıyor (`CacheService`, `RateLimitService`, `LockService` sürücü değiştirilebilir). Ama B seçilirse T-12 (Redis) de açılır.

## 🔴 T-03 — Custom Page JavaScript izolasyonu

S.19'daki senaryo gerçek bir veri sızdırma yoludur.

| Seçenek | Güvenlik | Maliyet |
|---|---|---|
| A. Ayrı subdomain + sandbox iframe | En yüksek | DNS + wildcard sertifika + ek route |
| B. Aynı origin + sandbox iframe + katı CSP | Orta-yüksek | Düşük |
| C. Custom JS tamamen kapalı, yalnız HTML+CSS | En yüksek | Özellik kaybı |
| D. Custom JS serbest, izolasyon yok | **Kabul edilemez** | — |

**Önerim: A.** Bütçe/altyapı elvermiyorsa B, ama o zaman `pages.design` yetkisi yalnız tam güvenilen kişilere verilmeli ve bu risk yazılı olarak kabul edilmeli.

## 🔴 T-04 — Stimulsoft lisansı ve veri kaynağı modeli

| Soru | Netleşmesi gereken |
|---|---|
| Lisans | Reports.JS lisansı var mı? Server-side export (Node.js) lisansa dahil mi? |
| Veri kaynağı | Rapor verisi nereden gelecek? |

Veri kaynağı seçenekleri:
| Seçenek | Risk |
|---|---|
| A. Rapor içinde serbest SQL | **Çok yüksek** — rapor tasarımcısı = DB yöneticisi olur |
| B. Önceden tanımlı, parametreli sorgular (`data_source_key`) | Düşük |
| C. Rapor yalnız API endpoint'inden JSON çeker | Düşük, esnek |

**Önerim: B (+ C).** Blueprint B'yi varsayıyor. A seçilirse S.3 (SQL Injection) koruması anlamsızlaşır.

## 🔴 T-05 — Rapor export nerede çalışacak?

| Seçenek | |
|---|---|
| A. Server-side (Node.js, job içinde) | Büyük veride güvenli, lisans gerekebilir |
| B. Client-side (tarayıcı) | Sunucu yükü yok, büyük veride tarayıcı çöker, dosya sunucuda saklanamaz |
| C. İkisi (küçük → client, büyük → server) | Karmaşık |

**Önerim: A.** Blueprint `report.export` job'ını buna göre tasarladı. B seçilirse `report_exports` tablosu ve export job'ı gereksizleşir.

## 🔴 T-06 — 2FA yöntemi

| Seçenek | |
|---|---|
| A. TOTP (Google Authenticator vb.) | Bağımlılıksız, offline, standart |
| B. E-posta OTP | Kolay ama e-posta ele geçirilirse kırılır |
| C. SMS | Maliyetli, SIM swap riski |
| D. WebAuthn / Passkey | En güvenli, en modern, ek geliştirme |

**Önerim: A (birincil) + B (yedek).** D ileriki faz. Şema her ikisini de destekliyor (`user_two_factor.method`).

## 🔴 T-07 — Apple OAuth gerçekten gerekli mi?

Apple Sign In için: Apple Developer Program üyeliği (yıllık ücretli), Team ID, Key ID, private key, domain doğrulaması, `form_post` callback ve **e-posta gizleme (private relay)** desteği gerekir. Private relay adresleri hesap birleştirmeyi zorlaştırır.

**Önerim:** Hedef kitlede iOS ağırlığı yoksa **ilk fazda çıkarılsın**, Google ile başlanılsın. Mimari hazır kalır (`user_oauth_accounts.provider`), sonradan eklemek küçük iştir.

## 🔴 T-08 — Bot koruması: reCAPTCHA mı, alternatif mi?

| Seçenek | |
|---|---|
| A. reCAPTCHA v2 (checkbox) | Görünür, kullanıcıyı yorar |
| B. reCAPTCHA v3 (skor) | Görünmez, eşik ayarı gerekir, Google'a veri gider |
| C. Cloudflare Turnstile | Gizlilik dostu, ücretsiz |
| D. hCaptcha | Gizlilik dostu |

**Önerim: C (Turnstile)** — KVKK/GDPR açısından daha rahat ve UX daha iyi. Promptta reCAPTCHA yazdığı için karar sizin; mimaride `Captcha.Service` sağlayıcıdan bağımsız.

## 🔴 T-09 — Mail gönderim yöntemi

| Seçenek | |
|---|---|
| A. SMTP (nodemailer) | Basit, her sağlayıcıyla çalışır |
| B. Sağlayıcı API'si (SES/Postmark/Resend) | Teslimat raporu, bounce yönetimi daha iyi |

**Önerim: A ile başla** (`MailService` sürücü soyutlamasıyla), teslimat sorunu çıkarsa B'ye geç. Bu bir dependency kararıdır: `nodemailer` eklenmesini onaylıyor musunuz?

## 🔴 T-10 — Realtime: `ws` mi, Socket.IO mu?

Mevcut kod `ws` kullanıyor; prompt canlı destek için Socket.IO'dan söz ediyor. **İkisi birden kullanılmamalı.**

| Seçenek | |
|---|---|
| A. Yalnız `ws` | Hafif, bağımlılık az; oda/yeniden bağlanma/fallback elle yazılır |
| B. Yalnız Socket.IO | Oda, yeniden bağlanma, namespace, ack hazır; daha ağır, protokol kendine özgü |

**Önerim: B.** Canlı destek + bildirim + oda yapısı + otomatik yeniden bağlanma gerekiyor; bunları `ws` üzerine yazmak Socket.IO'yu yeniden yazmak olur. Mevcut chat kodu taşınırken uyarlanır.

## 🟡 T-11 — Rate limit ve cache nerede tutulacak?

T-02'ye bağlı. Tek instance'ta in-memory yeterli; **ancak login lockout gibi güvenlik sayaçları restart'ta sıfırlanmamalı** — bunlar `rate_limit_counters` tablosunda kalıcı tutulmalı.

**Önerim:** Hız gerektiren sayaçlar (API rate limit) bellekte, güvenlik sayaçları (login, reset) DB'de. Blueprint bunu varsayıyor.

## 🟡 T-12 — Redis eklenecek mi?

Prompt "gereksiz dependency ekleme" diyor. Redis tek instance'ta gereksiz, çok instance'ta neredeyse zorunlu.

**Önerim:** T-02 = A ise **hayır**. T-02 = B ise **evet** (cache + rate limit + socket adapter + kilit + session store için tek çözüm).

## 🔴 T-13 — Yedek şifreleme anahtarı nerede saklanacak?

| Seçenek | |
|---|---|
| A. `.env` | Basit; sunucu ele geçerse yedekler de açılır |
| B. Harici KMS / Vault | Güvenli; altyapı gerektirir |
| C. Yönetici parolasından türetilmiş | Anahtar sunucuda durmaz; **parola unutulursa yedek açılamaz** |

**Önerim: A** (başlangıç) + yedeklerin **sunucu dışında** ayrı bir konuma kopyalanması. C çok risklidir; B ideal ama altyapıya bağlı.

Ek soru: Yedekler dış konuma (S3, ağ paylaşımı, harici disk) kopyalanacak mı? Sunucu tamamen kaybolursa aynı sunucudaki yedek işe yaramaz.

## 🟡 T-14 — Soft delete süresi ve min/max

Blueprint 10 gün varsayılan, 1–365 gün clamp önerdi.

**Sorular:** 1 gün minimum kabul mü? Kaynak türüne göre farklı süre gerekir mi (kullanıcı 30 gün, sayfa 10 gün)? Kalıcı silme tamamen kapatılabilmeli mi (yalnız arşiv)?

**Önerim:** Tek süre, 10 gün, 1–365 clamp. Tür bazlı süre şemayı ve UI'ı gereksiz karmaşıklaştırır.

## 🟡 T-15 — Zaman dilimi politikası

**Önerim:** DB'de **her zaman UTC**; görüntülemede kullanıcının `timezone` tercihi; varsayılan `Europe/Istanbul`. Scheduler cron'ları task bazlı timezone ile. Onaylıyor musunuz?

## 🟡 T-16 — Dil dosyaları: dosya mı, DB mi?

Prompt `Datas/Languages/*.json` diyor; Dashboard'dan düzenleme isteniyor. İkisi çelişebilir (dosya deploy'da ezilir).

| Seçenek | |
|---|---|
| A. Yalnız dosya | Basit; Dashboard'dan düzenleme dosyayı yazar, deploy'da çakışır |
| B. Yalnız DB | Düzenleme kolay; versiyon kontrolünde çeviri geçmişi olmaz |
| C. Dosya = temel, DB = override | Her ikisinin faydası; blueprint bunu varsayıyor (`translation_overrides`) |

**Önerim: C.**

## 🟡 T-17 — Tema: kullanıcı bazlı seçim var mı?

**Sorular:** Kullanıcı kendi temasını seçebilecek mi (şemada `users.theme_id` var), yoksa tema yalnız sistem/sayfa seviyesinde mi? Koyu mod ayrı bir tema mı, her temanın bir varyantı mı?

**Önerim:** Kullanıcı **açık/koyu** seçer (aynı temanın varyantı); **tema seçimi** yöneticide. Kullanıcıya 10 tema sunmak marka tutarlılığını bozar.

## 🔴 T-18 — Mevcut modüller ne olacak?

Mevcut `app.js` içindeki modüller:

| Modül | Öneri |
|---|---|
| `/sql` — serbest SQL çalıştırma ekranı | **Kaldırılmalı.** Tek bir yetki hatası tüm veritabanını verir; S.3'teki tüm korumaları anlamsızlaştırır. Gerekiyorsa yerine: salt-okunur, önceden tanımlı sorgular |
| Chat (kullanıcılar arası mesajlaşma) | Kapsamda mı? Prompt bundan söz etmiyor. Taşınacaksa şemaya `messages` tablosu ve yetki modeli eklenmeli |
| Friends (arkadaşlık) | Aynı soru — kapsamda mı? |
| `contact` | Ticket sistemine dönüşüyor ✔ |
| `information` | Website statik sayfası ✔ |
| `tckimlikno` alanı | Bkz. T-25 |

**Karar gerekli:** Chat ve Friends yeni platforma taşınacak mı? Taşınacaksa şema ve route haritası genişlemeli.

## 🟡 T-19 — Mevcut veri taşınacak mı?

Mevcut `data/sql.db` içindeki kullanıcı/mesaj verisi yeni şemaya aktarılacak mı? Aktarılacaksa parola hash'leri bcrypt (uyumlu, taşınabilir), ama `isAdmin` boolean'ı → rol eşlemesi gerekir.

**Önerim:** Kullanıcılar taşınsın (`isAdmin=1` → `ADMINISTRATOR`), gerisi T-18'e bağlı.

## 🟡 T-20 — Test altyapısı

| Seçenek | |
|---|---|
| A. `node:test` (yerleşik) | Sıfır dependency |
| B. Jest | Yaygın, zengin; ağır |
| C. Vitest | Hızlı, modern |

E2E için Playwright (ortamda kurulu).

**Önerim: A + Playwright.** "Gereksiz dependency ekleme" kuralıyla en tutarlı olan. Karmaşık mock ihtiyacı doğarsa C'ye geçilir.

## 🟡 T-21 — API kimlik doğrulama kapsamı

Blueprint session + API Key tasarladı. Ek olarak JWT / OAuth client credentials gerekli mi?

**Önerim:** İlk fazda **hayır**. JWT'nin iptal edilememesi ek altyapı (blocklist) gerektirir; API Key zaten iptal edilebilir ve yeterli.

## 🟢 T-22 — Ticket'a e-posta ile yanıt (mail-in)

Prompt "mail ile yanıt desteği olabilir" diyor. Bu, IMAP polling veya inbound webhook, mail ayrıştırma, alıntı temizleme, ek işleme ve **spoofing koruması** gerektirir — küçük bir iş değildir.

**Önerim:** İlk fazda **çıkarılsın**. Giden mailde "yanıtlamak için bağlantıya tıklayın" yeterli.

## 🟡 T-23 — Dosya depolama: yalnız disk mi?

**Önerim:** `Storage.Service` sürücü soyutlamalı, ilk faz `Local.Driver`. S3/Azure gerekiyorsa sonradan sürücü eklenir. Şu an gerekli mi?

## 🟡 T-24 — Bildirim kanalları

Blueprint in-app + e-posta tasarladı. Push (web push), SMS, Slack/Teams gerekli mi?

**Önerim:** İlk fazda in-app + e-posta. `notification_preferences.channel` genişlemeye açık.

## 🔴 T-25 — KVKK / kişisel veri

Mevcut şemada `tckimlikno` düz metin duruyor. Kimlik numarası **özel nitelikli kişisel veridir**.

**Sorular**
1. Kimlik numarası gerçekten gerekli mi? Gerekli değilse **toplanmasın**.
2. Gerekliyse: şifreli saklama + erişim audit'i + ayrı yetki gerekir.
3. Kullanıcı verilerini **dışa aktarma** (veri taşınabilirliği) gerekecek mi?
4. Hesap silme talebinde veriler **tamamen** mi silinecek, anonimleştirilecek mi? (Audit kayıtları silinemez — anonimleştirme gerekir.)
5. IP adresleri loglarda ne kadar tutulacak?
6. Aydınlatma metni / açık rıza akışı olacak mı?

**Önerim:** Kimlik numarası toplanmasın. Zorunluysa ayrı tabloda şifreli + `users.pii.view` yetkisi + her okuma audit'e.

## 🟡 T-26 — Global arama nasıl çalışacak?

| Seçenek | |
|---|---|
| A. `LIKE` sorguları | Basit; yavaş, alaka sıralaması yok |
| B. SQLite FTS5 / MSSQL Full-Text | Hızlı; dialect farkı, index bakımı |
| C. Ayrı arama indeksi tablosu | Dialect bağımsız; ek yazma maliyeti |

**Önerim: C** (blueprint `search.reindex` job'ıyla bunu varsayıyor) — dialect bağımsız kalır. Veri hacmi küçükse A ile başlanıp sonra geçilebilir.

## 🟡 T-27 — Migration yaklaşımı

| Seçenek | |
|---|---|
| A. Her migration'da iki dialect için ham SQL | Basit, açık; tekrar var, tutarsızlık riski |
| B. Portable şema DSL, SQL'i adapter üretir | Tek kaynak; DSL'i yazmak ~1-2 günlük iş |
| C. Hazır kütüphane (Knex) | Hazır; "gereksiz dependency" kuralına takılır, sorgu kontrolünü zayıflatır |

**Önerim: B.** 57 tablo için A'daki tekrar hataya çok açık.

---

## Ek: Cevaplanması Beklenmeyen Ama Not Edilen Varsayımlar

Bunlar için karar beklemiyorum; **itiraz gelmezse böyle uygulanacak**:

| # | Varsayım |
|---|---|
| V-1 | Parola hash: Argon2id (yoksa bcrypt cost 12) |
| V-2 | Tüm zaman damgaları UTC, ISO-8601 |
| V-3 | Birincil anahtarlar tamsayı; dış dünyaya `uid` (UUIDv4) açılır |
| V-4 | Slug'lar Türkçe karakter dönüşümlü, küçük harf, tire ayraçlı |
| V-5 | Varsayılan dil TR, varsayılan tema açık mod |
| V-6 | HTTPS zorunlu (production), HTTP → HTTPS yönlendirme |
| V-7 | `Views/` ve `Datas/` static kök dışında |
| V-8 | Session store: `user_sessions` tablosu (MemoryStore kullanılmaz) |
| V-9 | Node.js LTS sürümü (22.x) |
| V-10 | TypeScript kullanılmaz (prompt kuralı), JSDoc ile tip ipuçları |
| V-11 | ESLint + `no-console` kuralı CI'da zorunlu |
| V-12 | Migration'lar production'da otomatik değil, açık komutla çalışır |
| V-13 | İlk Super Admin seed ile oluşturulur, ilk girişte parola değiştirme zorunlu |
| V-14 | Audit kayıtları hiçbir arayüzden silinemez |
| V-15 | Redaction kapatılamaz (development dahil) |

---

## Özet: Kodlama Öncesi Mutlaka Cevaplanması Gerekenler

🔴 **13 madde:** T-01, T-02, T-03, T-04, T-05, T-06, T-07, T-08, T-09, T-10, T-13, T-18, T-25

Bunlar cevaplanmadan yazılan kod, cevap geldiğinde yeniden yazılır. Diğer maddeler (🟡/🟢) ilk faz sırasında netleşebilir.
