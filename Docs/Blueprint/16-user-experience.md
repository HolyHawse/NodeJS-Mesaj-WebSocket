# P. USER EXPERIENCE

## P.1 Tasarım Prensipleri (Bölüm 64 karşılığı)

| İlke | Somut kural |
|---|---|
| **Sadelik** | Bir ekranda tek birincil aksiyon. İkincil aksiyonlar görsel olarak geride. |
| **Hız** | İlk anlamlı boyama hedefi < 1.5s. Her ekran kendi asset'ini yükler. |
| **Tutarlılık** | Aynı iş her yerde aynı görünür: liste deseni, form deseni, onay deseni tek. |
| **Az adım** | Sık işlemler ≤ 3 tıklama. Sayfa oluşturma: Sayfalar → Yeni → Kaydet. |
| **Dürüstlük** | Yükleniyor gösteriliyorsa gerçekten yükleniyordur. Sahte progress bar yok. |
| **Geri alınabilirlik** | Silme = soft delete + "Geri Al" toast'ı. Onay modalı yerine geri alma tercih edilir (yıkıcı olmayan işlemlerde). |

**Kaçınılanlar — ve yerine ne konduğu**

| Kaçınılan | Yerine |
|---|---|
| Gereksiz gradient / glow | Düz yüzey + ince kenarlık + tek seviye gölge |
| Aşırı glassmorphism | Opak yüzey, okunabilir kontrast |
| Büyük dekoratif kartlar | Yoğun ama nefes alan tablo/liste |
| Gereksiz animasyon | Yalnız durum değişimi geri bildirimi (150–200ms) |
| Fazla ikon | Yalnız anlamı hızlandıran ikon; ikon + metin birlikte |
| Bilgi kalabalığı | Kademeli açığa çıkarma (progressive disclosure) |
| "AI dashboard" görünümü | **Veri yoksa bileşen yok.** Dolgu grafik, örnek veri, dekoratif sayaç yok. |

## P.2 Tema Sistemi (Bölüm 7 karşılığı)

Token tabanlı, üç katmanlı:

```
1. PRIMITIVE      --blue-500, --gray-100, --space-4      (ham değerler)
2. SEMANTIC       --color-primary, --color-danger        (anlam)
3. COMPONENT      --button-primary-bg, --card-padding    (kullanım)
```

**Semantic token seti**
```
--color-background      --color-surface        --color-card
--color-primary         --color-primary-hover  --color-primary-contrast
--color-secondary       --color-success        --color-warning
--color-danger          --color-info
--color-text            --color-text-muted     --color-text-inverse
--border-color          --border-color-strong
--radius-sm  --radius-md  --radius-lg  --radius-full
--shadow-sm  --shadow-md  --shadow-lg
--spacing-xs --spacing-sm --spacing-md --spacing-lg --spacing-xl
--font-family-base --font-family-mono
--font-size-xs … --font-size-2xl
--line-height-tight --line-height-base --line-height-relaxed
--transition-fast --transition-base
--z-dropdown --z-modal --z-toast --z-tooltip
```

**Component katmanı** (Dashboard'dan yönetilir): `buttons`, `inputs`, `cards`, `tables`, `sidebar`, `modal`, `toast`, `badge`, `tabs`.

**Uygulama biçimi**
- Tema `:root` üzerine CSS custom property olarak basılır (inline `<style>` — CSP nonce ile).
- Açık/koyu: aynı temanın iki token seti (`mode` alanı). Sistem tercihi (`prefers-color-scheme`) varsayılan, kullanıcı seçimi üstün.
- Tema değişimi **sayfa yenilemeden** uygulanır (custom property güncellemesi).
- Kontrast doğrulaması tema kaydedilirken yapılır; AA altındaki kombinasyon uyarı üretir.

## P.3 Çok Dillilik (Bölüm 8 karşılığı)

```
t('common.save')          → "Kaydet"
t('login.title')          → "Giriş Yap"
t('ticket.count', {n:3})  → "3 ticket"
```

**Anahtar konvansiyonu:** `<alan>.<bağlam>.<anahtar>` — `admin.users.list.title`

**Çözümleme sırası**
```
1. ?lang=EN  (yalnız o istek için, oturuma yazmaz)
2. session.locale
3. cookie (lang)
4. user.locale
5. Accept-Language header (aktif diller arasında en iyi eşleşme)
6. Varsayılan dil
```

**Fallback:** `kullanıcı dili → varsayılan dil → anahtarın kendisi`. Eksik anahtar development'ta uyarı loglar, production'da sessizdir (kullanıcıya ham anahtar görünmez, varsayılan dil değeri görünür).

**Yeni dil ekleme:** `Datas/Languages/XX.json` + `languages` tablosuna kayıt. Kod değişikliği gerekmez.
**Çoğul ve biçimlendirme:** Sayı/tarih/para `Intl` API'si ile locale duyarlı biçimlendirilir; elle string birleştirme yapılmaz.

## P.4 Website Akışları

### Ana Sayfa
Net değer önerisi + tek birincil aksiyon + gerekliyse ikincil. Ağır görsel yok, ilk boyama hızlı.

### İletişim / Ticket (misafir)
```
Form doldur (ad, e-posta, konu, mesaj, reCAPTCHA)
   ↓
Ticket oluşur → TKT-20260820-0042
   ↓
Ekranda: "Talebiniz alındı. Takip numarası: TKT-…"
E-postada: takip bağlantısı (secure token)
   ↓
Kullanıcı bağlantı ile ticket'ını görür, yanıtlar, kapatır
   ↓
(Sonradan kayıt olup e-postasını doğrularsa ticket hesabına bağlanır)
```
**Kural:** Takip bağlantısı yalnız e-postayla gider, ekranda gösterilmez. E-postaya erişimi olmayan biri ticket'ı göremez.

### Canlı Destek Widget'ı
- Sağ altta, **her sayfada**; sayfa geçişlerinde kapanmaz.
- Kapalıyken küçük buton; açıkken panel. Durum `sessionStorage`'da, sayfa geçişinde korunur.
- Mesajlaşma socket üzerinden; bağlantı koparsa otomatik yeniden bağlanma + "yeniden bağlanılıyor" göstergesi.
- Ajan **"Destek Uzmanı"** olarak görünür. Gerçek ad, unvan, avatar gösterilmez.
- Ajan yoksa: "Şu anda çevrimiçi uzmanımız yok, ticket oluşturabilirsiniz" → ticket formuna yönlendirme.
- Mobilde tam ekran, klavye açılınca içerik kaymaz.

> **Teknik not:** "Sayfa değişiminde kaybolmama" gereksinimi SPA gerektirmez. Widget durumu `sessionStorage`'da tutulur, her sayfa yüklendiğinde geri kurulur, socket bağlantısı yeniden kurulur ve devam eden oturum `support_sessions.uid` ile eşleştirilir.

### Sayfa Görüntüleme (`/pages/:slug`)
Görünürlük ve yetkiye göre: PUBLIC → herkes · USERS → giriş yapmış · PRIVATE/PERMISSIONS → yetkili.
Yetkisiz erişimde **404** (varlık sızdırmama). Giriş yapmamış kullanıcı `USERS` sayfasına giderse → login + `next` parametresi.

## P.5 Kullanıcı Alanı Akışları

### Giriş
```
E-posta + parola  (+3 başarısızlıktan sonra reCAPTCHA)
   ↓ 2FA açıksa
6 haneli kod  ·  "Bu cihaza güven" seçeneği
   ↓
Hedef sayfa (next) veya ana sayfa
```
**Hata mesajı tek tiptir:** "E-posta veya parola hatalı." — hangisinin yanlış olduğu söylenmez.

### Parola Sıfırlama
```
E-posta gir → "Eğer bu e-posta kayıtlıysa, sıfırlama bağlantısı gönderildi."
   ↓ (e-postadaki bağlantı, tek kullanımlık, süreli)
Yeni parola (güç göstergesi + politika listesi canlı işaretlenir)
   ↓
Tüm oturumlar sonlandırılır → yeni giriş
```

### Hesap → Güvenlik
Tek ekranda: parola değiştir · 2FA · aktif oturumlar · güvenilir cihazlar · giriş geçmişi · bağlı hesaplar.

**Aktif Oturumlar listesi**
```
● Bu cihaz — Chrome / Windows · İstanbul · 192.168.1.x
  Son etkinlik: az önce
                                          [Bu oturum]
─────────────────────────────────────────────────────
○ Safari / iPhone · İzmir · 88.x.x.x
  Son etkinlik: 2 saat önce                [Sonlandır]
─────────────────────────────────────────────────────
                          [Diğer tüm oturumları sonlandır]
```
Mevcut oturum açıkça işaretlenir ve kazara sonlandırılamaz (ayrı "çıkış yap" akışı vardır).

### Bildirimler
Çan ikonunda okunmamış sayısı, açılır listede son 10, "tümünü gör" → bildirim merkezi. Anlık socket güncellemesi.

### Ticketlarım
Liste + detay + yanıt. Durum rozetleri renk **ve** metin ile. Yanıt geldiğinde bildirim + e-posta (tercihe göre).

## P.6 Form Deseni

| Konu | Kural |
|---|---|
| Doğrulama | Alan bazlı, `blur`'da; gönderimde tümü |
| Hata gösterimi | Alanın **altında**, kırmızı + ikon + açıklayıcı metin. Sadece "geçersiz" denmez, ne yapılacağı söylenir |
| Sunucu hatası | Aynı görsel dille alanlara dağıtılır; formun tepesinde özet |
| Kaydetme | Buton disable + spinner; çift gönderim engellenir (client + sunucu idempotency) |
| Başarı | Toast + ilgili ekrana dönüş (form sıfırlanmaz, "yeni ekle" ayrı aksiyon) |
| Kaybolan veri | Uzun formlarda taslak `sessionStorage`'da; sekme kapanırsa uyarı |
| Zorunlu alan | `*` yerine "isteğe bağlı" etiketi (zorunlu olan çoğunluksa) |
| Otomatik doldurma | `autocomplete` doğru değerlerle (parola yöneticileri çalışsın) |

## P.7 Geri Bildirim Deseni

| Durum | Gösterim |
|---|---|
| Yükleniyor (< 300ms) | Gösterme (titreme yaratır) |
| Yükleniyor (> 300ms) | Skeleton (liste/kart) veya inline spinner |
| Uzun işlem | İlerleme + "arka planda çalışıyor, bildirim alacaksınız" |
| Başarı | Toast, 4 sn, kapatılabilir |
| Geri alınabilir işlem | Toast + **"Geri Al"** butonu, 10 sn |
| Hata (kullanıcı kaynaklı) | Inline, ne yapılacağını söyleyen metin |
| Hata (sistem) | Toast + **Error ID** + "Destek ile paylaşın" |
| Boş liste | Açıklama + birincil aksiyon |
| Bağlantı koptu | Üst şerit: "Bağlantı kesildi, yeniden bağlanılıyor…" |
| Yetki yok | Butonu gizlemek yerine **devre dışı + açıklama** (yönetim ekranlarında) |

## P.8 Performans Hedefleri (UX tarafı)

| Ölçüt | Hedef |
|---|---|
| İlk anlamlı boyama | < 1.5 s |
| Etkileşime hazır | < 2.5 s |
| Sayfa geçişi | < 500 ms |
| Liste sorgusu (server) | < 200 ms (p95) |
| Arama yanıtı | < 300 ms |
| Socket mesaj gecikmesi | < 100 ms |
| Toplam JS (ilk yük) | < 100 KB (sıkıştırılmış) |
| Toplam CSS (ilk yük) | < 50 KB (sıkıştırılmış) |

## P.9 Mobil Öncelikli Yaklaşım

- Taban stil mobil içindir; `min-width` medya sorgularıyla büyütülür.
- Kritik ekranlar (login, ticket, canlı destek, sayfa görüntüleme) mobilde **birincil** deneyimdir.
- Tablolar mobilde kart listesine dönüşür; her kartta yalnız karar için gereken alanlar.
- Sabit alt aksiyon çubuğu (mobil formlarda kaydet butonu her zaman erişilebilir).
- Dokunma hedefi ≥ 44px, form alanları ≥ 16px font (iOS zoom engelleme).
