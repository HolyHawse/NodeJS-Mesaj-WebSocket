# O. DASHBOARD ARCHITECTURE

## O.1 Navigasyon Yapısı

Menü **yetkiye göre** üretilir. Yetkisi olmayan başlık hiç render edilmez (ama tek savunma bu değildir — C.7).

```
◆ Dashboard                       dashboard.view
◆ Kullanıcılar
    ├ Kullanıcılar                users.view
    ├ Roller                      roles.view
    ├ Yetkiler                    roles.view
    └ Çöp Kutusu                  users.view
◆ İçerik
    ├ Sayfalar                    pages.view
    ├ Raporlar                    reports.view
    ├ Temalar                     themes.view
    └ Diller                      languages.view
◆ Destek
    ├ Ticketlar                   tickets.view
    ├ Canlı Destek                support.agent
    └ Destek Geçmişi              support.manage
◆ Bildirimler                     notifications.broadcast
◆ Sistem
    ├ Job Monitor                 jobs.view
    ├ Scheduler                   scheduler.view
    ├ Error Center                errors.view
    ├ Loglar                      logs.view
    ├ Audit Log                   audit.view
    ├ Yedekler                    backup.view
    └ System Health               system.health
◆ Güvenlik
    ├ Oturumlar                   users.sessions.manage
    ├ Güvenlik Olayları           security.events.view
    ├ Limitler                    settings.security.manage
    ├ API Keys                    apikeys.view
    ├ Webhooks                    webhooks.view
    └ Güvenlik Ayarları           settings.security.manage
◆ Ayarlar                         settings.view
```

**Üst bar:** Global Search · Bildirim çanı (okunmamış sayısı) · Dil · Tema (açık/koyu) · Kullanıcı menüsü
**Alt bar (opsiyonel, `system.debug`):** Request ID · süre · sorgu sayısı — tıklanınca Debug Center

## O.2 Ekran Kataloğu

### Dashboard (`/admin`)
**Amaç:** 5 saniyede sistemin durumunu anlamak.

| Bileşen | İçerik |
|---|---|
| Durum şeridi | Uygulama / DB / Storage / Mail / Socket / Scheduler / Jobs — renk noktası |
| Sayaçlar | Aktif kullanıcı, açık ticket, bekleyen job, açık hata, bekleyen destek |
| Aktivite | Son audit kayıtları (yetkiye göre) |
| Uyarılar | Başarısız job, disable olmuş webhook, RECURRING hata, başarısız yedek |
| Hızlı erişim | Sık kullanılan 4-6 aksiyon |

> Dekoratif grafik yoktur. Her bileşen tıklanabilir ve bir aksiyona götürür. Bu, "yapay zekâ dashboard görünümü"nden kaçınmanın somut kuralıdır: **bilgi yoksa bileşen yoktur.**

### Kullanıcılar (`/admin/users`)
Liste: ad, e-posta, roller, durum, son giriş, 2FA. Filtre: durum, rol, 2FA, tarih, arama.
Detay sekmeleri: Profil · Roller & Yetkiler · Oturumlar · Giriş Geçmişi · Ticketlar · Audit
Aksiyonlar: düzenle, durum değiştir, oturumları sonlandır, parola sıfırlama gönder, sil.
**Kilitler:** Son Super Admin'e ait tehlikeli aksiyonlar UI'da devre dışı **ve** sunucuda reddedilir.

### Roller (`/admin/roles`)
Liste: rol, kullanıcı sayısı, yetki sayısı, sistem rolü mü.
Detay: yetki matrisi (modül × aksiyon, toplu seç/kaldır).
**Kritik UX:** Kendi sahip olmadığın yetkiler matriste **görünür ama seçilemez**, üzerine gelince "Bu yetkiye sahip olmadığınız için atayamazsınız" açıklaması gösterilir. Gizlemek yerine açıklamak, kullanıcıyı destek talebine yönlendirmez.

### Sayfalar (`/admin/pages`)
Liste: ad, slug, durum, görünürlük, tema, güncelleyen, güncelleme zamanı.
Detay sekmeleri: Genel · SEO · Tasarım · Versiyonlar · Yetkiler · Önizleme
Aksiyonlar: yayınla, geri çek, versiyon geri yükle, yetki ver, sil.
**Tasarım ekranı:** HTML/CSS/JS için üç sekmeli editör, canlı önizleme (sandbox iframe), kaydet = yeni versiyon.

### Raporlar (`/admin/reports`)
Liste + Stimulsoft Designer/Viewer gömülü ekranlar. Export geçmişi, yetki yönetimi, versiyonlar.
**Not:** Designer ekranı Profil C CSP'si ile ve yalnız `reports.design` yetkisiyle açılır.

### Temalar (`/admin/themes`)
Token editörü (renk/tipografi/aralık/köşe/gölge) + component bazlı override + canlı önizleme.
**Silme öncesi:** `Dependency.Service` → "Bu tema 12 Page ve 4 Report tarafından kullanılıyor" + devir seçeneği.

### Diller (`/admin/languages`)
Dil listesi, tamamlanma yüzdesi, çeviri editörü (anahtar/değer, eksikleri filtrele), yeni dil ekleme.

### Ticketlar (`/admin/tickets`)
Liste: no, konu, kullanıcı/misafir, durum, öncelik, atanan, son mesaj.
Detay: mesaj akışı, iç notlar (kullanıcıya görünmez, görsel olarak net ayrılmış), atama, durum, ekler.

### Canlı Destek (`/admin/support`)
Bekleyen talepler kuyruğu · aktif oturumlar · geçmiş. Ajan talebi kabul eder, sohbet paneli açılır.
**Kural:** Ajanın gerçek adı ziyaretçiye gitmez; panelde ajan kendi adını görür, ziyaretçi "Destek Uzmanı" görür.

### Job Monitor (`/admin/jobs`)
Durum sekmeleri (Pending / Running / Completed / Failed / Cancelled), kuyruk filtresi.
Detay: payload (redakte), denemeler, hata → Error Center linki, Request ID → Debug Center linki.
Aksiyon: retry, cancel, delete, toplu retry (limitli + onaylı).

### Scheduler (`/admin/scheduler`)
Task listesi: ad, cron, sonraki koşu, son koşu, durum, aktif/pasif.
Detay: cron düzenleme (insan okunur önizleme: "Her gün 03:00'te"), timeout, retry, overlap, geçmiş, "Şimdi Çalıştır".

### Error Center (`/admin/errors`)
L.7'de detaylandırıldı.

### Loglar (`/admin/logs`) ve Audit Log (`/admin/logs/audit`)
Log: seviye, modül, tarih, request ID, arama.
Audit: kim, ne zaman, ne yaptı, hangi kaynak, öncesi/sonrası farkı (diff görünümü), sonuç.

### Yedekler (`/admin/backups`)
Liste: ad, tip, boyut, tarih, durum, şifreli mi, doğrulandı mı, saklama süresi.
Aksiyonlar: yedek al, doğrula, indir (re-auth), **geri yükle** (re-auth + 2FA + yazılı onay), sil.
**Restore ekranı** en sert onay akışını kullanır (O.5).

### System Health (`/admin/health`)
Bileşen kartları: Application · Database · Storage · Mail · WebSocket · Scheduler · Jobs · Stimulsoft · Cache.
Her kart: durum, son kontrol, yanıt süresi, mesaj, 24 saatlik geçmiş şeridi.

### Güvenlik → Oturumlar (`/admin/security/sessions`)
Sistemdeki tüm aktif oturumlar. Filtre: kullanıcı, IP, cihaz, tarih. Aksiyon: tekil/toplu revoke.

### Güvenlik → Olaylar (`/admin/security/events`)
K.11 tablosundaki olaylar, severity ve tip filtresi, IP/kullanıcı kırılımı.

### Güvenlik → Limitler (`/admin/security/limits`)
Bölüm O.4.

### Güvenlik → API Keys / Webhooks
M ve N bölümlerindeki ekranlar.

### Ayarlar (`/admin/settings`)
Sekmeler: Genel · Görünüm · Mail · Kimlik Doğrulama · OAuth · Yükleme · Bildirim · SEO · Bakım.

## O.3 Ortak Ekran Deseni

Tüm liste ekranları aynı iskelete sahiptir — öğrenme maliyeti bir kez ödenir:

```
┌────────────────────────────────────────────────────┐
│ Başlık                        [Birincil Aksiyon]   │
├────────────────────────────────────────────────────┤
│ [Arama] [Filtre ▾] [Filtre ▾]     [Kaydedilmiş ▾] │
├────────────────────────────────────────────────────┤
│ □ | Kolon ▲ | Kolon | Kolon | Durum |         ⋯   │
│ □ | …                                              │
├────────────────────────────────────────────────────┤
│ N kayıt · Sayfa 1/14        [‹ 1 2 3 … 14 ›] [25▾] │
└────────────────────────────────────────────────────┘
```

Tüm detay ekranları: başlık + durum rozeti + sekmeler + sağda meta panel (oluşturan, güncelleyen, versiyon, ilgili kayıtlar).

**Boş durum (empty state):** Her listede "kayıt yok" değil, **ne yapılacağını söyleyen** bir metin + birincil aksiyon butonu.

## O.4 Dashboard Configuration (Bölüm 66 karşılığı)

Ayar grupları ve içerdikleri limitler:

| Grup | Ekran | Yönetilen limitler |
|---|---|---|
| **Security → Limits** | `/admin/security/limits` | Login attempts, login rate, password reset rate, register rate, lockout süresi, reCAPTCHA eşiği |
| **Sessions → Policies** | `/admin/security/limits#session` | Idle timeout, absolute timeout, remember me süresi, eşzamanlı oturum sayısı, rotation politikası |
| **API → Limits** | `/admin/security/limits#api` | Rate limit (dk), body boyutu, pagination max, CORS allowlist, idempotency TTL |
| **WebSocket → Socket Limits** | `/admin/security/limits#socket` | Mesaj/dk, bağlantı/IP, mesaj boyutu, idle disconnect |
| **Uploads → Upload Limits** | `/admin/settings/uploads` | Dosya boyutu, dosya sayısı, izinli mime/uzantı, ticket ek boyutu, toplam kota |
| **Jobs → Job Policies** | `/admin/settings/jobs` | Max retry, timeout, kuyruk eşzamanlılığı, payload boyutu, poll aralığı |
| **Scheduler → Policies** | `/admin/scheduler` | Task bazlı cron/timeout/retry/overlap |
| **Soft Delete → Retention** | `/admin/settings/retention` | Soft delete gün, log/trace/audit/api log/webhook delivery retention |
| **Application → Performance** | `/admin/settings/performance` | Request timeout, query timeout, cache TTL, trace örnekleme oranı, slow request eşiği |
| **Webhooks** | `/admin/security/webhooks` | Retry sayısı, timeout, auto-disable eşiği, timestamp penceresi |
| **Tickets** | `/admin/settings/tickets` | Max mesaj, ek boyutu, auto-close süresi, misafir token ömrü |

**Her limit alanının UI davranışı**

```
┌──────────────────────────────────────────────────────┐
│ Maksimum Giriş Denemesi                              │
│ [    5    ]  deneme                                  │
│ İzin verilen aralık: 3 – 20 · Varsayılan: 5          │
│ Bu sayıda başarısız denemeden sonra hesap kilitlenir.│
│ ⚠ Değeri düşürmek meşru kullanıcıları etkileyebilir. │
└──────────────────────────────────────────────────────┘
```

- Aralık **her zaman görünür** — kullanıcı denemeden önce bilir.
- Aralık dışı değer girildiğinde: form gönderilmeden uyarı; yine de gönderilirse sunucu clamp'ler ve **ne yaptığını söyler**.
- Varsayılana dönüş butonu her alanda.
- `requires_restart` olan ayarlar açıkça işaretlenir.
- Kaydetme: `settings.security.manage` + **re-auth + 2FA**.
- Her değişiklik `setting_history`'ye ve audit'e yazılır; ekranda "son değiştiren / ne zaman" gösterilir.

## O.5 Tehlikeli İşlem Onay Deseni

Tek tip, tahmin edilebilir bir akış:

```
┌─────────────────────────────────────────────────────┐
│ ⚠ Yedeği Geri Yükle                                 │
│                                                     │
│ Bu işlem mevcut veritabanının ÜZERİNE yazar.        │
│                                                     │
│ Etkilenecekler:                                     │
│   • 1.284 kullanıcı  • 47 sayfa  • 12 rapor         │
│   • 20.08.2026 02:00 sonrası tüm veri kaybolacak    │
│                                                     │
│ ✓ İşlem öncesi otomatik yedek alınacak              │
│                                                     │
│ Onaylamak için yazın:  GERİ YÜKLE                   │
│ [                                    ]              │
│                                                     │
│ Parolanız:     [                    ]               │
│ 2FA kodunuz:   [        ]                           │
│                                                     │
│              [ İptal ]  [ Geri Yükle ]              │
└─────────────────────────────────────────────────────┘
```

Bu desen şu işlemlerde kullanılır: yedek geri yükleme, kalıcı silme, tüm oturumları sonlandırma, Super Admin rolü atama, güvenlik limiti değiştirme, webhook secret rotasyonu.

**Neden yazılı onay:** Modal'da "Emin misiniz? [Evet]" refleksle tıklanır. Kelime yazmak bilinçli eylem gerektirir.

## O.6 Dependency Check Deseni (Bölüm 60)

Silme/devre dışı bırakma öncesi:

```
┌─────────────────────────────────────────────────────┐
│ "Kurumsal Mavi" temasını sil                        │
│                                                     │
│ Bu tema şu anda kullanılıyor:                       │
│   • 12 Sayfa      [listeyi gör]                     │
│   • 4 Rapor       [listeyi gör]                     │
│   • 38 Kullanıcı  (kişisel tercih)                  │
│                                                     │
│ Silinirse bunlar varsayılan temaya döner.           │
│                                                     │
│ ○ Varsayılan temaya taşı                            │
│ ○ Şu temaya taşı:  [ Seçiniz ▾ ]                    │
│                                                     │
│              [ İptal ]  [ Devam ]                   │
└─────────────────────────────────────────────────────┘
```

Aynı desen: rol silme (kullanıcılar), dil silme (kullanıcı tercihleri), kullanıcı silme (sahip olduğu kaynaklar, kaynak yetkileri, açık ticketlar).

## O.7 Bildirim Merkezi

Sekmeler: **Tümü · Okunmamış · Ticketlar · Raporlar · Sistem · Güvenlik**
Her bildirim: ikon (kategoriye göre), başlık, özet, göreli zaman, okundu noktası, tıklanınca ilgili kayda gider.
Aksiyonlar: tekil okundu, tümünü okundu, kategori bazlı sessize alma (tercihler).
**Gerçek zamanlı:** Socket ile anlık; sekme başlığında sayaç.

## O.8 Erişilebilirlik ve Responsive

| Konu | Kural |
|---|---|
| Klavye | Tüm aksiyonlar klavyeyle erişilebilir; görünür focus halkası |
| Kısayollar | `/` arama, `Esc` modal kapat, `g+u` kullanıcılar, `?` kısayol listesi |
| Kontrast | WCAG AA (metin 4.5:1, büyük metin 3:1) — tema token'ları bu kontrolden geçer |
| Ekran okuyucu | Semantik HTML, `aria-label`, tablo başlıkları, form etiketleri |
| Renk | Durum **asla yalnız renkle** anlatılmaz; ikon veya metin eşlik eder |
| Mobil (< 768px) | Sidebar → alt/hamburger menü; tablolar → kart görünümü; kritik kolonlar öncelikli |
| Tablet | İki kolon düzen, sidebar daraltılmış |
| Dokunma hedefi | Minimum 44×44px |
| Hareket | `prefers-reduced-motion` desteklenir |

## O.9 Asset Yükleme Stratejisi

```
Layouts/Admin.Layout.ejs
  → Public/Css/Core.css        (reset + token + layout)      HER SAYFA
  → Public/Css/Components.css  (buton, form, tablo, modal)   HER SAYFA
  → Public/Js/Core.js          (toast, modal, fetch sarmalı) HER SAYFA
  → <ekran özel css/js>        yalnız o ekranda
```

**Kural:** Stimulsoft, kod editörü, grafik kütüphanesi gibi ağır bağımlılıklar **yalnız ihtiyaç duyan ekranda** yüklenir. Kullanıcı listesi ekranı rapor tasarımcısının JS'ini indirmez.

Bu, promptun "Assetler gereksiz yere bütün sayfalarda yüklenmemeli" kuralının uygulama biçimidir ve `Views/` altındaki her ekranın kendi `Public/Css/<domain>/<ekran>.css` eşleniği ile takip edilir.
