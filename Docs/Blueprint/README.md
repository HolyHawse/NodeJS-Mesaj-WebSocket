# ENTERPRISE NODE.JS EJS WEB PLATFORM — TEKNİK BLUEPRINT

**Durum:** ONAY BEKLİYOR
**Aşama:** Blueprint (kod yazılmadı)
**Hedef:** Node.js + Express + EJS tabanlı kurumsal web platformu

---

## Bu Doküman Ne Değildir

Bu blueprint bir **tasarım sözleşmesidir**, implementasyon değildir. Bu aşamada:

- Hiçbir kaynak dosya oluşturulmadı
- Hiçbir package kurulmadı
- Hiçbir database/migration çalıştırılmadı
- Hiçbir route, controller, service, EJS, CSS, JS yazılmadı

Kodlama, bu blueprint onaylandıktan sonra başlar.

---

## Mevcut Durum Analizi (Baseline)

Repoda hâlihazırda çalışan bir uygulama var. Blueprint bunu görmezden gelmiyor:

| Konu | Mevcut Durum | Blueprint Karşılığı |
|---|---|---|
| Yapı | Tek dosya `app.js` (~470 satır, tüm route/logic/SQL iç içe) | Route → Controller → Service → Repository → Adapter |
| DB | `sqlite3` doğrudan, callback API, string SQL | Repository + Database Adapter, parameterized, transaction destekli |
| DB konumu | `./data/sql.db` — proje kökünde | `Datas/Databases/` — public servis dışında |
| Session | `express-session`, `secret: 'secret-key'` hardcoded, MemoryStore | `Config` + env secret, persistent store, `user_sessions` tablosu |
| Yetki | `req.session.user.isAdmin` boolean | RBAC + resource_permissions |
| Realtime | `ws`, `wsClients` in-memory map, auth mesajla geliyor (spoofable) | Socket katmanı, session-bound auth, rate limit |
| Admin SQL | `/sql` — serbest SQL çalıştırma ekranı | **Kaldırılması öneriliyor** (bkz. Karar T-18) |
| View | `public/html/*.ejs` — static klasörün İÇİNDE | `Views/` + `Layouts/`, static'ten ayrı |
| Log | `console` / sessiz `catch (e) {}` | Central Logger + Error Management |
| Hata | `catch (e) {}` ile yutulan hatalar | Capture → Normalize → Fingerprint → Store |

> **Kritik bulgu:** `public/html/` altındaki EJS dosyaları `express.static(public)` ile servis ediliyor. Yani `/html/layout.ejs` gibi bir istek şablon kaynak kodunu düz metin döndürüyor. Yeni yapıda `Views/` static kök dışına alınıyor.
>
> **Kritik bulgu:** `data/sql.db` şu an static kökün dışında ama proje kökünde; IIS/`web.config` yapılandırmasına bağlı olarak indirilebilir olması riski var. Yeni yapıda `Datas/` hiçbir koşulda static servis edilmiyor.

---

## Doküman Haritası

| # | Bölüm | Dosya |
|---|---|---|
| A | Final Architecture | [01-architecture.md](01-architecture.md) |
| B | Database Schema | [02-database-schema.md](02-database-schema.md) |
| C | Permission Matrix | [03-permission-matrix.md](03-permission-matrix.md) |
| D | Route Map | [04-route-map.md](04-route-map.md) |
| E | Service Map | [05-service-map.md](05-service-map.md) |
| F | Repository Map | [06-repository-map.md](06-repository-map.md) |
| G | Middleware Map | [07-middleware-map.md](07-middleware-map.md) |
| H | Event Map | [08-event-map.md](08-event-map.md) |
| I | Job Map | [09-job-map.md](09-job-map.md) |
| J | Scheduler Map | [10-scheduler-map.md](10-scheduler-map.md) |
| K | Security Architecture | [11-security-architecture.md](11-security-architecture.md) |
| L | Error Management Architecture | [12-error-management.md](12-error-management.md) |
| M | API Architecture | [13-api-architecture.md](13-api-architecture.md) |
| N | Webhook Architecture | [14-webhook-architecture.md](14-webhook-architecture.md) |
| O | Dashboard Architecture | [15-dashboard-architecture.md](15-dashboard-architecture.md) |
| P | User Experience | [16-user-experience.md](16-user-experience.md) |
| Q | SQLite → MSSQL Strategy | [17-sqlite-to-mssql.md](17-sqlite-to-mssql.md) |
| R | Performance Strategy | [18-performance-strategy.md](18-performance-strategy.md) |
| S | Security Threat Model | [19-threat-model.md](19-threat-model.md) |
| T | **Karar Gerektiren Noktalar** | [20-decisions-required.md](20-decisions-required.md) |

---

## Blueprint'in Dayandığı 10 Değişmez Kural

1. **Controller business logic içermez.** Controller sadece: input al → validate et → service çağır → response şekillendir.
2. **EJS database sorgusu yapmaz.** View'a giden her şey controller tarafından hazırlanmış plain object'tir.
3. **Service database driver detayı bilmez.** Service `db.run` / `sql.query` görmez, Repository çağırır.
4. **Repository SQL'i yönetir, iş kuralı yönetmez.**
5. **Authorization asla yalnızca frontend'de olmaz.** Menüde gizlemek yetki değildir; Service katmanında tekrar doğrulanır.
6. **Sabit limit koda gömülmez.** Limitler `settings` tablosundan gelir, kodda yalnızca güvenli min/max clamp bulunur.
7. **`console.*` kullanılmaz.** Yalnızca `Logger.*`.
8. **Secret loglanmaz.** Logger redaction zorunlu ve merkezîdir.
9. **Request body doğrudan modele yazılmaz.** Her yazma işlemi allowlist'ten geçer.
10. **Aynı işlev iki yerde yazılmaz.** Merkezî config / logger / validation / permission / error / storage / cache / job / event bus.

---

## Onay Süreci

Blueprint'i şu üç seviyede değerlendirmenizi öneriyorum:

1. **Kapsam onayı** — Modül listesi doğru mu, eksik/fazla modül var mı?
2. **Şema onayı** — [02-database-schema.md](02-database-schema.md) tablo/kolon yapısı kabul mü? (Şema onayı en pahalı geri dönüştür; migration yazılmadan netleşmeli.)
3. **Karar onayı** — [20-decisions-required.md](20-decisions-required.md) içindeki 27 açık maddenin cevaplanması.

Bu üçü netleşmeden kodlama aşamasına geçilmemesi öneriliyor.
