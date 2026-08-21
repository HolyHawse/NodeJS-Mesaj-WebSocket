# Q. SQLite → MSSQL STRATEGY

## Q.1 Değişen ve Değişmeyen Katmanlar

```
┌──────────────────────────────────────┬──────────────┐
│ Routes                               │ DEĞİŞMEZ     │
│ Controllers                          │ DEĞİŞMEZ     │
│ Services                             │ DEĞİŞMEZ     │
│ Views / EJS / CSS / JS               │ DEĞİŞMEZ     │
│ Middleware                           │ DEĞİŞMEZ     │
│ Events / Jobs / Scheduler            │ DEĞİŞMEZ     │
│ Functions                            │ DEĞİŞMEZ     │
├──────────────────────────────────────┼──────────────┤
│ Repositories                         │ %95 DEĞİŞMEZ │
│   └ yalnız claimNext gibi 3-4 metod  │              │
├──────────────────────────────────────┼──────────────┤
│ QueryBuilder                         │ DIALECT-AWARE│
│ Database Adapter                     │ DEĞİŞİR      │
│ Migrations                           │ DIALECT-AWARE│
│ Config/Database.js                   │ DEĞİŞİR      │
└──────────────────────────────────────┴──────────────┘
```

**Hedef:** MSSQL'e geçişte Service ve üstü katmanlarda **sıfır satır** değişiklik.

Bu hedefin sınandığı yer testlerdir: Integration testleri her iki adapter'a karşı da çalıştırılabilir olmalıdır (`DB_DRIVER=sqlite npm test` / `DB_DRIVER=mssql npm test`). Aynı testin iki dialect'te geçmesi, soyutlamanın gerçekten tuttuğunun tek kanıtıdır.

## Q.2 Adapter Sözleşmesi

```
Adapter {
  connect()  disconnect()  ping()
  query(sql, params, opts)          → { rows, rowCount }
  execute(sql, params, opts)        → { rowCount, insertId }
  transaction(fn, opts)             → fn(tx) ; commit/rollback
  dialect                           → 'sqlite' | 'mssql'
  features                          → { returning, upsert, readpast, … }
}
```

Repository yalnız bu sözleşmeyi bilir. `features` bayrakları, dialect'e özgü optimizasyonun **kontrollü** kullanımını sağlar (`if (adapter.features.readpast) …`).

## Q.3 Dialect Farkları ve Çözümleri

| Konu | SQLite | MSSQL | Çözüm nerede |
|---|---|---|---|
| Sayfalama | `LIMIT ? OFFSET ?` | `OFFSET ? ROWS FETCH NEXT ? ROWS ONLY` | QueryBuilder |
| Insert id | `lastID` | `OUTPUT INSERTED.id` | Adapter |
| Etkilenen satır | `changes` | `rowsAffected` | Adapter |
| Boolean | `0/1` | `BIT` | Adapter (map) |
| Tarih | ISO metin | `DATETIME2` | Adapter (map) + uygulama UTC üretir |
| JSON | metin | `NVARCHAR(MAX)` | Adapter (parse/stringify) |
| Auto increment | `AUTOINCREMENT` | `IDENTITY(1,1)` | Migration |
| Upsert | `ON CONFLICT DO UPDATE` | `MERGE` / `UPDATE`+`IF @@ROWCOUNT=0` | QueryBuilder |
| Üst-N | `LIMIT n` | `TOP (n)` | QueryBuilder |
| Metin birleştirme | `\|\|` | `+` | QueryBuilder |
| Büyük/küçük harf | `NOCASE` collation | CI collation | Migration (kolon tanımı) |
| Kilit modeli | Dosya kilidi, tek yazar | Satır kilidi, MVCC | Repository (claim stratejisi) |
| Transaction | `BEGIN IMMEDIATE` | `BEGIN TRAN` + isolation | Adapter |
| Kuyruk claim | `BEGIN IMMEDIATE` + koşullu UPDATE | `UPDATE TOP(1) WITH (READPAST, UPDLOCK)` | Job.Repository (feature flag) |
| Foreign key | `PRAGMA foreign_keys=ON` gerekli | Varsayılan açık | Adapter (connect) |
| Şema değişikliği | `ALTER TABLE` çok kısıtlı | Zengin | Migration (tablo yeniden oluşturma deseni) |
| Eşzamanlı yazma | Tek yazar (WAL ile iyileşir) | Çok yazar | Mimari (bkz. Q.6) |
| Parametre stili | `?` | `@p1` (isimli) | Adapter (dönüştürür) |

**Parametre dönüşümü:** Repository her zaman `?` yazar. MSSQL adapter'ı bunu sırayla `@p1, @p2 …`'ye çevirir. Böylece repository kodu tek biçimdir.

## Q.4 SQLite'a Özgü Ayarlar (izole)

Yalnız `Sqlite.Adapter.js` içinde, bağlantı açılışında:

```
PRAGMA journal_mode = WAL;        -- eşzamanlı okuma
PRAGMA foreign_keys = ON;         -- FK zorlaması (varsayılan KAPALI!)
PRAGMA busy_timeout = 5000;       -- kilit bekleme
PRAGMA synchronous = NORMAL;      -- WAL ile güvenli
PRAGMA cache_size = -64000;       -- 64 MB
PRAGMA temp_store = MEMORY;
```

> `foreign_keys` PRAGMA'sı SQLite'ta **varsayılan olarak kapalıdır** ve bağlantı başınadır. Adapter bunu her bağlantıda garanti etmezse FK kısıtları sessizce çalışmaz — mevcut kod bu durumdadır.

## Q.5 Migration Stratejisi

**Migration dosyası iki dialect'i de tanımlar**

```
// Migrations/003_pages.js
module.exports = {
  name: '003_pages',
  up: {
    sqlite: [ 'CREATE TABLE pages (...)' , 'CREATE INDEX ...' ],
    mssql:  [ 'CREATE TABLE pages (...)' , 'CREATE INDEX ...' ]
  },
  down: { sqlite: [...], mssql: [...] }
};
```

**Alternatif (tercih edilen):** Şema tanımı **portable DSL** ile yazılır, SQL'i adapter üretir:

```
table('pages', t => {
  t.id();
  t.uid();
  t.string('name', 200).notNull();
  t.string('slug', 200).notNull();
  t.enum('status', ['DRAFT','PUBLISHED','ARCHIVED']).default('DRAFT');
  t.fk('theme_id', 'themes.id').nullable().onDelete('SET NULL');
  t.timestamps();
  t.softDeletes();
  t.unique(['slug']).where('deleted_at IS NULL');
  t.index(['status','visibility']);
});
```
Bu, iki dialect için SQL'i tek kaynaktan üretir ve tutarsızlık riskini ortadan kaldırır. **Karar T-27'de.**

**Runner davranışı**
- Sıralı çalıştırma, `migration_history` kaydı, batch numarası, checksum.
- `Lock.Service` altında (iki instance aynı anda migrate etmesin).
- Her migration kendi transaction'ında (MSSQL'de DDL transaction'a girer; SQLite'ta da destekli).
- Checksum uyuşmazlığı = migration dosyası sonradan değiştirilmiş → **hata verir**, sessizce geçmez.

## Q.6 Geçiş Planı

```
FAZ 0 — Hazırlık (kodlama sırasında)
  • Tüm SQL repository'de, hiçbir yerde ham sorgu yok
  • Adapter sözleşmesi baştan iki dialect düşünülerek yazıldı
  • Integration testleri adapter-bağımsız çalışacak şekilde kuruldu
  • Zaman/boolean/JSON dönüşümleri adapter'da merkezî

FAZ 1 — MSSQL Adapter
  • Mssql.Adapter.js yazılır (mssql/tedious paketi)
  • QueryBuilder'a mssql dalı eklenir
  • Migration'ların mssql karşılıkları üretilir
  • Test paketi MSSQL'e karşı koşulur → geçmeyen her test bir soyutlama kaçağıdır

FAZ 2 — Veri Taşıma
  • Şema MSSQL'de oluşturulur (migration ile)
  • Veri aktarımı: FK sırasına göre tablo tablo, batch'ler hâlinde
  • Dönüşümler: 0/1 → BIT, ISO metin → DATETIME2, JSON metin → NVARCHAR(MAX)
  • IDENTITY_INSERT ON ile id'ler korunur (FK bütünlüğü)
  • Doğrulama: satır sayıları, checksum örneklemesi, FK bütünlük sorguları

FAZ 3 — Geçiş
  • Bakım moduna al
  • Son artımlı aktarım
  • DB_DRIVER=mssql
  • Duman testleri (login, sayfa görüntüleme, rapor, ticket, job)
  • Bakım modundan çık
  • SQLite dosyası salt-okunur arşiv olarak saklanır (geri dönüş için)
```

## Q.7 Eşzamanlılık Farkı — Mimari Sonuç

SQLite'ta **tek yazar** vardır. Bu, mimariyi şu noktalarda etkiler:

| Konu | SQLite'ta | MSSQL'e geçince |
|---|---|---|
| Job worker sayısı | 1 önerilir (claim çakışması) | N artırılabilir |
| Yazma yoğun endpoint | Kuyruğa alınmalı | Doğrudan yazılabilir |
| Uzun transaction | **Yasak** (tüm yazmaları bloklar) | Dikkatli kullanılabilir |
| Rapor sorgusu | WAL ile okuma bloklamaz | Snapshot isolation |
| Toplu import | Batch + kısa transaction | Bulk insert |

**Blueprint kararı:** Kod, **SQLite kısıtlarına göre** yazılır (kısa transaction, batch yazma, tek worker varsayımı). Bu kısıtlar MSSQL'de zararsızdır ama tersi doğru değildir — MSSQL varsayımıyla yazılmış kod SQLite'ta kilitlenir.

## Q.8 Geçiş Sonrası Fırsatlar (opsiyonel)

MSSQL'e geçildikten sonra, **soyutlamayı bozmadan** açılabilecek özellikler:

| Özellik | Nasıl |
|---|---|
| Çok worker | `JOBS.CONCURRENCY` artırılır — kod değişmez |
| Full-text search | `Search.Service` içinde feature flag ile CONTAINS/FREETEXT |
| Okuma replikası | Adapter'a read/write ayrımı |
| Tablo bölümleme | Migration seviyesinde (audit_logs, request_traces) |
| Kolon şifreleme | Always Encrypted — adapter seviyesinde |

Bunların hiçbiri Service katmanını değiştirmez.
