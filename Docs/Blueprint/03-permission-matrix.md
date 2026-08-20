# C. PERMISSION MATRIX

## C.1 Yetki Değerlendirme Motoru (PermissionEngine)

Tek bir merkezî motor vardır. Hem HTTP, hem Socket, hem Job, hem API aynı motoru kullanır.

```
can(subject, permission, resource?) → boolean
```

**Değerlendirme sırası (ilk kesin sonuç kazanır):**

```
1.  Kullanıcı pasif / silinmiş / kilitli mi?            → DENY (kesin)
2.  Oturum geçerli mi (revoked/expired)?                → DENY (kesin)
3.  SUPER_ADMIN mi?                                     → ALLOW (kaynak DENY'ı hariç, bkz. C.6)
4.  user_permissions'ta DENY var mı?                    → DENY (kesin)
5.  Kaynak yetkisi isteniyorsa:
    5a. resource_permissions USER + DENY                → DENY (kesin)
    5b. resource_permissions ROLE + DENY                → DENY (kesin)
    5c. resource_permissions USER + ALLOW               → ALLOW
    5d. resource_permissions ROLE + ALLOW               → ALLOW
    5e. INHERIT                                         → 6. adıma düş
6.  user_permissions'ta ALLOW var mı?                   → ALLOW
7.  role_permissions'ta var mı?                         → ALLOW
8.  Kaynak visibility kuralı (yalnız VIEW için)         → C.5
9.  Hiçbiri                                             → DENY (varsayılan reddet)
```

**Değişmez kurallar**

- **DENY her zaman ALLOW'u yener.** Aynı seviyede çakışma olduğunda DENY kazanır.
- **Varsayılan DENY.** Yetki tanımlı değilse reddedilir; "tanımsız = serbest" davranışı yoktur.
- **Kaynak yetkisi global yetkiyi ezmez, tamamlar.** `pages.edit` global yetkisi olmayan biri, kaynak üzerinde `EDIT` alarak o sayfayı düzenleyebilir — ama sayfa oluşturamaz.

## C.2 Global Permission Listesi

| Key | Modül | Açıklama | Tehlikeli |
|---|---|---|---|
| `dashboard.view` | dashboard | Admin paneline erişim | |
| `users.view` | users | Kullanıcı listesi/detay | |
| `users.create` | users | Kullanıcı oluştur | |
| `users.edit` | users | Kullanıcı düzenle | |
| `users.delete` | users | Kullanıcı sil (soft) | ✔ |
| `users.purge` | users | Kalıcı sil | ✔ |
| `users.restore` | users | Çöp kutusundan geri al | |
| `users.impersonate` | users | Kullanıcı adına oturum aç | ✔ |
| `users.sessions.manage` | users | Başkasının oturumlarını sonlandır | ✔ |
| `roles.view` | roles | Rol listesi | |
| `roles.manage` | roles | Rol oluştur/düzenle/sil | ✔ |
| `permissions.assign` | roles | Rol/kullanıcıya yetki ata | ✔ |
| `pages.view` | pages | Sayfa listesi (yönetim) | |
| `pages.create` | pages | Sayfa oluştur | |
| `pages.edit` | pages | Herhangi bir sayfayı düzenle | |
| `pages.design` | pages | HTML/CSS/JS düzenle | ✔ |
| `pages.publish` | pages | Yayınla / yayından kaldır | |
| `pages.delete` | pages | Sil | |
| `pages.purge` | pages | Kalıcı sil | ✔ |
| `pages.permissions.manage` | pages | Sayfa yetkilerini yönet | ✔ |
| `reports.view` | reports | Rapor listesi | |
| `reports.create` | reports | Rapor oluştur | |
| `reports.edit` | reports | Rapor meta düzenle | |
| `reports.design` | reports | Stimulsoft Designer | ✔ |
| `reports.publish` | reports | Yayınla | |
| `reports.export` | reports | Dışa aktar | |
| `reports.delete` | reports | Sil | |
| `reports.purge` | reports | Kalıcı sil | ✔ |
| `reports.permissions.manage` | reports | Rapor yetkilerini yönet | ✔ |
| `tickets.view` | tickets | Tüm ticketları gör | |
| `tickets.reply` | tickets | Yanıtla | |
| `tickets.assign` | tickets | Atama yap | |
| `tickets.close` | tickets | Kapat | |
| `tickets.delete` | tickets | Sil | |
| `support.agent` | support | Canlı destek talebi karşıla | |
| `support.manage` | support | Destek kuyruğunu yönet | |
| `notifications.broadcast` | notifications | Toplu bildirim gönder | ✔ |
| `themes.view` | themes | Tema listesi | |
| `themes.manage` | themes | Tema oluştur/düzenle/sil | |
| `languages.view` | languages | Dil listesi | |
| `languages.manage` | languages | Dil/çeviri yönet | |
| `jobs.view` | jobs | Job monitor | |
| `jobs.manage` | jobs | Retry/cancel/delete | ✔ |
| `scheduler.view` | scheduler | Scheduler listesi | |
| `scheduler.manage` | scheduler | Task düzenle/enable | ✔ |
| `logs.view` | logs | Uygulama logları | |
| `audit.view` | logs | Audit log | |
| `errors.view` | errors | Error Center | |
| `errors.manage` | errors | Durum değiştir/çöz | |
| `system.debug` | system | **Debug Center + stack trace** | ✔ |
| `system.health` | system | System Health | |
| `settings.view` | settings | Ayarları gör | |
| `settings.manage` | settings | Ayarları değiştir | ✔ |
| `settings.security.manage` | settings | Güvenlik ayarları + limitler | ✔ |
| `backup.view` | backup | Yedek listesi | |
| `backup.create` | backup | Yedek al | |
| `backup.restore` | backup | **Geri yükle** | ✔ |
| `backup.delete` | backup | Yedek sil | ✔ |
| `apikeys.view` | security | API key listesi | |
| `apikeys.manage` | security | Oluştur/iptal et | ✔ |
| `webhooks.view` | security | Webhook listesi | |
| `webhooks.manage` | security | Oluştur/düzenle/sil | ✔ |
| `security.events.view` | security | Güvenlik olayları | |
| `search.global` | search | Global arama | |

**Toplam: 60 global permission.**

`is_dangerous = true` işaretli yetkiler **re-authentication** gerektirir (bkz. K bölümü).

## C.3 Rol → Permission Matrisi

Legend: `●` tam · `○` kısıtlı/salt-okunur · `—` yok

| Permission grubu | Super Admin | Administrator | Support Manager | Support Agent | Report Manager | Content Manager | User |
|---|:--:|:--:|:--:|:--:|:--:|:--:|:--:|
| dashboard.view | ● | ● | ● | ● | ● | ● | — |
| users.* | ● | ● (impersonate hariç) | ○ view | ○ view | — | — | — |
| roles.* / permissions.assign | ● | ○ (kendi seviyesi altı) | — | — | — | — | — |
| pages.* | ● | ● | — | — | — | ● | — |
| reports.* | ● | ● | — | — | ● | ○ view | — |
| tickets.* | ● | ● | ● | ○ view/reply | — | — | — |
| support.* | ● | ● | ● manage+agent | ● agent | — | — | — |
| notifications.broadcast | ● | ● | ○ | — | — | — | — |
| themes.* / languages.* | ● | ● | — | — | — | ○ view | — |
| jobs.* / scheduler.* | ● | ● | — | — | ○ view | — | — |
| logs.view / audit.view | ● | ● | ○ | — | — | — | — |
| errors.* | ● | ● | — | — | — | — | — |
| system.debug | ● | ○ (opsiyonel) | — | — | — | — | — |
| system.health | ● | ● | ○ | — | — | — | — |
| settings.* | ● | ○ (security hariç) | — | — | — | — | — |
| settings.security.manage | ● | — | — | — | — | — | — |
| backup.view/create | ● | ● | — | — | — | — | — |
| backup.restore/delete | ● | — | — | — | — | — | — |
| apikeys.* / webhooks.* | ● | ○ kendi key'leri | — | — | — | — | — |
| security.events.view | ● | ● | — | — | — | — | — |
| search.global | ● | ● | ● | ● | ● | ● | ○ |

Standart kullanıcı (`User`) admin paneline giremez; kendi profili, kendi ticketları, kendi bildirimleri ve **kendisine yetki verilmiş** Page/Report'lara erişir.

## C.4 Resource Permission Matrisi

| Permission | PAGE | REPORT | Anlamı |
|---|:--:|:--:|---|
| `VIEW` | ✔ | ✔ | Görüntüleme |
| `EDIT` | ✔ | ✔ | Meta/içerik düzenleme |
| `DESIGN` | ✔ | ✔ | HTML/CSS/JS ya da .mrt tasarımı |
| `PUBLISH` | ✔ | ✔ | Yayına alma / geri çekme |
| `EXPORT` | — | ✔ | PDF/XLSX çıktı |
| `DELETE` | ✔ | ✔ | Soft delete |
| `MANAGE` | ✔ | ✔ | Bu kaynağın yetkilerini yönetme |

**Preset → Permission eşlemesi**

| Preset | VIEW | EDIT | DESIGN | PUBLISH | EXPORT | DELETE | MANAGE |
|---|:--:|:--:|:--:|:--:|:--:|:--:|:--:|
| VIEW_ONLY | ✔ | | | | | | |
| EDITOR | ✔ | ✔ | | | ✔* | | |
| DESIGNER | ✔ | ✔ | ✔ | | ✔* | | |
| PUBLISHER | ✔ | ✔ | ✔ | ✔ | ✔* | | |
| FULL_ACCESS | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ |

`*` yalnız REPORT için geçerli.

Preset seçilebildiği gibi **özel kombinasyon** da seçilebilir; preset yalnızca UI kolaylığıdır, DB'ye tek tek permission satırı yazılır.

## C.5 Visibility → Erişim Kuralı (yalnız VIEW)

| visibility | Anonim | Giriş yapmış | Yetki verilmiş | Global `pages.view`/`reports.view` |
|---|:--:|:--:|:--:|:--:|
| `PUBLIC` | ✔ | ✔ | ✔ | ✔ |
| `USERS` | ✘ | ✔ | ✔ | ✔ |
| `PRIVATE` | ✘ | ✘ | ✔ | ✔ |
| `PERMISSIONS` | ✘ | ✘ | ✔ | ✔ |

`PRIVATE` ile `PERMISSIONS` farkı: `PRIVATE` yalnız açık ALLOW kaydı olanlara açıktır ve global `pages.view` yetkisiyle **listelenmez**, yalnız yönetim ekranında görünür. `PERMISSIONS` ise yetkisi olan herkesin listesinde görünür.

> **VIEW ve EDIT tamamen bağımsızdır.** `EDIT` yetkisi olan biri otomatik olarak `VIEW` almaz; ikisi de açıkça verilir. Preset'ler bu yüzden `EDIT` içerdiğinde `VIEW`'ı da içerir.

## C.6 Yetki Yükseltme (Privilege Escalation) Koruması

Bunlar Service katmanında zorlanır, UI'da gizlemek yeterli sayılmaz:

1. **Sahip olmadığını veremezsin.** `A` kullanıcısı `B`'ye `X` yetkisini veremez, eğer `A`'nın kendisinde efektif `X` yoksa.
2. **Kendine yetki veremezsin.** Kullanıcı kendi `user_permissions` / `user_roles` kaydını değiştiremez. Yalnız üst yetkili başkası yapabilir.
3. **Üstündeki rolü yönetemezsin.** `roles.priority` küçük olan (daha güçlü) bir rolü, daha zayıf rolde olan kullanıcı düzenleyemez/atayamaz.
4. **MANAGE, MANAGE doğurur ama sınırlıdır.** Kaynak üzerinde `MANAGE` yetkisi olan kişi başkasına ancak **kendi sahip olduğu** kaynak yetkilerini verebilir.
5. **SUPER_ADMIN kaynak DENY'ından muaf değildir** — ancak `pages.permissions.manage` ile o DENY'ı kaldırabilir. Bu bilinçli bir tasarım: kilitlenme (lockout) mümkün olmasın, ama sessiz atlatma da olmasın; DENY kaldırma işlemi audit'e yazılır.
6. **Son Super Admin korunur** (bkz. K bölümü): sistemdeki son aktif Super Admin silinemez, pasifleştirilemez, rolü alınamaz.
7. **API Key sahibinden fazlasını yapamaz.** Efektif yetki = `owner_permissions ∩ key_scopes`. Sahip yetkisini kaybederse key de kaybeder (çalışma zamanında kesişim alınır, snapshot alınmaz).

## C.7 Yetki Kontrol Noktaları

Aynı yetki üç yerde kontrol edilir; bu tekrar **bilinçlidir**:

| Katman | Amaç | Yetersiz kalırsa |
|---|---|---|
| View (`can()` helper) | Menü/buton gizleme — sadece UX | Kullanıcı olmayan butonu görür, tıklayınca 403 alır |
| Middleware (`RequirePermission`) | Route seviyesinde erken kesme | İstek controller'a girer |
| Service | **Nihai otorite** | **Yetkisiz işlem gerçekleşir — kabul edilemez** |

Socket event'leri ve Job'lar middleware'den geçmez; onlarda Service kontrolü tek savunma hattıdır.
