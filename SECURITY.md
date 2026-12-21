# SECURITY.md — Zero-Knowledge E2EE (Model A) & Security Re-analysis

> **Scope:** Spesifikasi kriptografi sisi-klien, hirarki kunci, penyimpanan server ciphertext-only, model ancaman, dan invarian perilaku untuk **Vault** (single-user credential manager).  
> **Model:** Zero-Knowledge End-to-End Encryption (**Model A**). Server tidak pernah melihat plaintext credential, Master Key (`MK`), Generated 256-bit Recovery Key, WebAuthn PRF output, atau PIN.

---

## 1. Prinsip Zero-Knowledge Model A & Batas Trust

- **Trust boundary:** Browser / future Capacitor APK runtime = trusted execution context selama tidak terinfeksi XSS/malware. Server + PostgreSQL + network = **untrusted storage & transport**.
- **Server role:** Hanya simpan ciphertext blobs + sync metadata (`sync_version`, `version`, `is_deleted`, `identity_blind_index`). Server tidak bisa decrypt data, tidak bisa verify PIN, tidak tahu isi email/password/PIN user.
- **Single-user invariant:** Satu instance backend melayani satu `vault_meta`. Auth server pakai verifier terpisah (`auth_key`) agar kompromi DB server tidak bocorkan kunci dekripsi (`KEK_recovery` / `MK`).

---

## 2. Hirarki Kunci (Model A Key Hierarchy)

```text
Generated 256-bit Recovery Key (Base32 / 24-word) + recovery_salt (16B random)
   │
   ▼  Argon2id (m=65536 KiB [64 MiB], t=3, p=1, out=32B)
KEK_recovery (256-bit, RAM-only, ephemeral)
   ├──► HKDF-SHA256(ikm=KEK_recovery, salt=recovery_salt, info="vault-server-auth-v1", len=32)
   │       └─► auth_key ──► SHA-256(auth_key) ──► auth_verifier_hash (stored in vault_meta)
   │
   └──► AES-256-GCM(nonce=12B CSPRNG, AAD="v1:meta:<vault_id>:mk_recovery")
           └─► wraps MK ──► wrapped_mk_recovery (stored in vault_meta, returned ONLY post-auth)

[WebAuthn PRF Passkey Branch — Checkpoint #1 Option B]
prf_output (32B from authenticator, userVerification="required") + prf_salt (32B CSPRNG)
   ├──► HKDF-SHA256(ikm=prf_output, salt=prf_salt, info="vault-webauthn-prf-auth-v1", len=32)
   │       └─► prf_auth_key ──► SHA-256(prf_auth_key) ──► prf_auth_verifier_hash (stored in passkey_credentials)
   │
   └──► HKDF-SHA256(ikm=prf_output, salt=prf_salt, info="vault-webauthn-prf-kek-v1", len=32)
           └─► KEK_prf (RAM-only, ephemeral)
           └─► AES-256-GCM(nonce=12B CSPRNG, AAD="v1:prf:<vault_id>:<credential_id_b64url>")
                   └─► wraps MK ──► wrapped_mk_prf (stored in passkey_credentials, returned ONLY post-auth)

MK (256-bit CSPRNG, client-generated, RAM-only in Web / Hardware-wrapped in APK)
   ├──► HKDF-SHA256(ikm=MK, salt=raw_uuid_bytes(vault_id, 16B), info="vault-record-aes256gcm-v1", len=32)
   │       └─► K_enc (encrypt/decrypt semua record vault)
   │
   ├──► HKDF-SHA256(ikm=MK, salt=raw_uuid_bytes(vault_id, 16B), info="vault-blind-index-hmac-v1", len=32)
   │       └─► K_idx ──► HMAC-SHA256(K_idx, normalize(identity)) ──► identity_blind_index (32B)
   │
   └──► [In-Session Web Lock] Wrapped by KEK_pin_ram
           6-digit PIN + ram_pin_salt (16B CSPRNG)
              └─► Argon2id (m=16384 KiB [16 MiB], t=2, p=1, out=32B) ──► KEK_pin_ram
              └─► AES-256-GCM(nonce=12B CSPRNG, AAD="v1:ram_pin:<vault_id>") ──► ram_wrapped_mk (RAM only)
```

### Detail Parameter Kriptografi

1. **Master Key (`MK`)**
   - 256-bit random (`crypto.getRandomValues(new Uint8Array(32))`) dibuat di klien saat bootstrap pertama.
   - Tidak pernah dikirim plaintext ke server; tidak pernah ditulis plaintext ke disk/storage.
2. **Domain-Separated Subkeys (`HKDF-SHA256`)**
   - `salt = raw_uuid_bytes(vault_id)` (**16-byte raw UUID bytes**, BUKAN 36-byte ASCII hyphenated string) → wajib agar derivasi di Web TypeScript (`Uint8Array(16)`) dan Capacitor Android Kotlin (`ByteArray(16)`) 100% identik bit-for-bit.
   - `K_enc = HKDF-SHA256(ikm=MK, salt=raw_uuid_bytes(vault_id), info="vault-record-aes256gcm-v1", len=32)` → enkripsi/dekripsi seluruh record (`IDENTITY_GROUP`, `APPLICATION`, `CHANGE_HISTORY`).
   - `K_idx = HKDF-SHA256(ikm=MK, salt=raw_uuid_bytes(vault_id), info="vault-blind-index-hmac-v1", len=32)` → hitung `identity_blind_index = HMAC-SHA256(K_idx, normalize(identity))` untuk selective sync per email/username di server tanpa ekspos plaintext email.
   - Domain separation cegah cross-protocol reuse antara cipher key dan MAC index key.
3. **Generated 256-bit Recovery Key & KDF (`Argon2id`)**
   - **Format (Checkpoint #2 Option B):** Sistem membangkitkan kunci acak 256-bit (`crypto.getRandomValues(new Uint8Array(32))`) yang dirender sebagai **RFC 4648 uppercase Base32 tanpa padding dalam blok 4 karakter** (52 karakter total; opsional representasi 24-word BIP39). Satu slot `vault_meta` tetap utuh.
   - **Primary KDF:** Tetap dilewatkan melalui **Argon2id** (RFC 9106) sebagai defense-in-depth dengan parameter deterministik lintas platform: `m = 65536` KiB (64 MiB), `t = 3` iterations, `p = 1` parallelism, 128-bit random `recovery_salt` (`16` bytes), output 256-bit `KEK_recovery`.
   - `p = 1` wajib → hasil derivasi identik di browser WebAssembly single-threaded dan Capacitor Android APK.
   - **Mengapa PBKDF2 ditolak sebagai primary:** `PBKDF2-HMAC-SHA256` (>= `600,000` iterations) hanya memory-light dan rentan brute-force GPU/ASIC paralel; hanya dibahas sebagai fallback teoritis bila WASM tidak tersedia, dan **tidak dipakai** pada arsitektur target karena modern browser + Android mendukung Argon2id WASM/native.
4. **WebAuthn PRF Passkey Branch (Checkpoint #1 Option B)**
   - Saat mendaftarkan passkey (autentikasi WebAuthn dengan `userVerification: "required"` dan ekstensi `prf`), klien membuat `prf_salt` acak 32-byte CSPRNG lalu mengevaluasi `prf_output` (32 byte) dari authenticator.
   - Klien menurunkan dua subkey terpisah via `HKDF-SHA256`:
     - `KEK_prf = HKDF-SHA256(ikm=prf_output, salt=prf_salt, info="vault-webauthn-prf-kek-v1", len=32)` → membungkus `MK` dengan `AES-256-GCM` (`nonce=12B CSPRNG`, `AAD="v1:prf:<vault_id>:<credential_id_b64url>"`) menjadi `wrapped_mk_prf`.
     - `prf_auth_key = HKDF-SHA256(ikm=prf_output, salt=prf_salt, info="vault-webauthn-prf-auth-v1", len=32)` → dikirim ke server untuk di-hash (`prf_auth_verifier_hash = SHA-256(prf_auth_key)`) dan diverifikasi via `subtle.ConstantTimeCompare`.
   - `wrapped_mk_prf` dan `prf_auth_verifier_hash` disimpan di tabel `passkey_credentials` PostgreSQL. `GET /api/v1/vault/meta` **HANYA** mempublikasikan `passkey_hints` (`credential_id`, `prf_salt`) — **TIDAK PERNAH** `wrapped_mk_prf` atau `prf_auth_verifier_hash`.
   - Penyimpanan browser (`localStorage`/`IndexedDB`) **tetap nol rahasia** (`vault_theme` saja). Jika browser/perangkat tidak mendukung ekstensi WebAuthn `prf`, sistem fallback mulus ke `Recovery Key`.
5. **Pemisahan Kunci Auth vs Kunci Enkripsi (`auth_key` vs `KEK_recovery` / `prf_auth_key` vs `KEK_prf`)**
   - Klien derivasi `auth_key = HKDF-SHA256(ikm=KEK_recovery, salt=recovery_salt, info="vault-server-auth-v1", len=32)`.
   - Klien **TIDAK PERNAH** kirim `KEK_recovery`, `KEK_prf`, atau `MK` ke server.
   - Server simpan `auth_verifier_hash = SHA-256(auth_key)` di `vault_meta` (dan `prf_auth_verifier_hash` di `passkey_credentials`).
   - Saat login (`POST /api/v1/auth/session` atau `POST /api/v1/auth/session/prf`), klien kirim `auth_key` / `prf_auth_key` (over HTTPS/TLS), server hitung `SHA-256(...)` dan bandingkan memakai `subtle.ConstantTimeCompare` di bawah rate limit ketat.
   - **Dampak keamanan:** Jika DB PostgreSQL bocor, penyerang hanya dapat verifier hash satu arah dan ciphertext wrapped `MK`; penyerang tidak bisa login ulang memakai hash mentah dan tidak bisa turunkan `KEK_recovery` / `KEK_prf`.
   - **Catatan Transport TLS (`auth_key` / `prf_auth_key`):** Karena auth key bersifat static verifier per secret, kompromi pada TLS-termination atau log proxy HTTP di tengah jalur jaringan dapat membuka celah *session replay* serta mutasi destruktif ke server (meskipun penyerang tetap tidak dapat mendekripsi `MK` maupun isi record). Oleh karena itu, koneksi produksi wajib menggunakan end-to-end HTTPS/TLS tanpa proxy log body/header sensitif.
   - `wrapped_mk_recovery` dan `wrapped_mk_prf` **HANYA** dikembalikan server dalam response `POST /api/v1/auth/session` / `POST /api/v1/auth/session/prf` setelah autentikasi sukses — **TIDAK PERNAH** diekspos pada `GET /api/v1/vault/meta`.
6. **6-Digit Numeric PIN (`KEK_pin_ram`)**
   - Ruang kunci 6 digit hanya $10^6$ (`000000`–`999999`).
   - Di Web, `KEK_pin_ram` pakai **Argon2id (`m = 16384` KiB [16 MiB], `t = 2`, `p = 1`)** dengan ephemeral 128-bit `ram_pin_salt` dan membungkus `MK` via AES-256-GCM + `AAD = "v1:ram_pin:<vault_id>"` di JS heap (`ram_wrapped_mk`).
   - Menggunakan modul Argon2id WASM yang sudah dimuat memberi UX unlock cepat (`<150 ms`) sekaligus mempertahankan memory-hardness selain pembatas 5 kali percobaan gagal.

---

## 3. Alur Kriptografi End-to-End (Multi-Step Sequences)

> **Peringatan:** Kesalahan urutan derivasi kunci, pemakaian ulang nonce `(K_enc, nonce)`, atau hilangnya Recovery Key (bila tidak ada passkey PRF aktif) akan menyebabkan kegagalan integritas data atau kehilangan akses vault secara permanen. Ikuti seluruh urutan langkah bernomor berikut secara ketat tanpa melompati validasi AAD atau pembersihan buffer.

### 3.1 Alur Onboarding & Bootstrap Vault (Pertama Kali)

1. Klien memanggil `GET /api/v1/vault/meta` dan memastikan `is_bootstrapped == false`.
2. Klien membangkitkan **256-bit Recovery Key** (RFC 4648 uppercase Base32 blok 4 karakter; opsional 24-word BIP39), menampilkannya kepada pengguna, dan mewajibkan konfirmasi penyimpanan offline beserta one-time `VAULT_BOOTSTRAP_TOKEN`.
3. Klien menghasilkan `vault_id` (UUIDv4/UUIDv7), `MK` (32 byte CSPRNG), dan `recovery_salt` (16 byte CSPRNG) menggunakan `crypto.getRandomValues`.
4. Klien menjalankan `Argon2id(recovery_key, recovery_salt, m=65536, t=3, p=1)` untuk menurunkan 32-byte `KEK_recovery`.
5. Klien menurunkan `auth_key = HKDF-SHA256(KEK_recovery, recovery_salt, "vault-server-auth-v1", 32)`.
6. Klien menghasilkan 12-byte CSPRNG nonce (`wrap_nonce`), lalu mengenkripsi `MK` dengan `KEK_recovery` menggunakan `AES-256-GCM` dan canonical AAD `v1:meta:<vault_id>:mk_recovery` untuk menghasilkan `wrapped_mk_recovery` (payload `wrap_nonce || ciphertext || tag`).
7. Klien langsung membersihkan (`fill(0)`) buffer `KEK_recovery` setelah `auth_key` dan `wrapped_mk_recovery` selesai dibuat.
8. Klien menurunkan `K_enc` dan `K_idx` dari `MK` menggunakan `HKDF-SHA256` dengan `salt = raw_uuid_bytes(vault_id)` (16 byte).
9. Klien mengirim `{ vault_id, kdf_algo: "argon2id", kdf_params, recovery_salt, wrapped_mk_recovery, auth_key }` ke `POST /api/v1/vault/bootstrap` (dengan `VAULT_BOOTSTRAP_TOKEN`). Server menghitung `auth_verifier_hash = SHA-256(auth_key)`, menyimpan ke `vault_meta` (gagal dengan `409 Conflict` jika sudah ter-bootstrap), dan langsung menerbitkan `session_token` awal.
10. Opsional (bila browser mendukung WebAuthn PRF): klien mendaftarkan Passkey via `POST /api/v1/auth/passkey/enroll` (`userVerification: "required"`, simpan `credential_id`, `prf_salt`, `wrapped_mk_prf`, `SHA-256(prf_auth_key)` di `passkey_credentials`).
11. Klien mengarahkan pengguna ke setup **6-digit PIN** in-session (`PinSetupModal.vue`: `Create Security PIN (1/2)` → `(2/2)`) untuk membungkus `MK` ke `ram_wrapped_mk` (Web) atau hardware keystore (APK).

### 3.2 Alur Cold-Start Unlock (WebAuthn PRF Passkey + Fallback Recovery Key)

1. Klien memanggil `GET /api/v1/vault/meta` dan hanya menerima `{ vault_id, is_bootstrapped, kdf_params, recovery_salt, schema_version, passkey_hints[] }` (tanpa `wrapped_mk_recovery` maupun `wrapped_mk_prf`).
2. **Jalur Utama (Passkey PRF, bila `passkey_hints.length > 0` dan WebAuthn PRF didukung):**
   - Pengguna menekan `Unlock with Passkey` di `RecoveryUnlockView.vue`.
   - Browser memanggil `navigator.credentials.get` (`userVerification: "required"`, `extensions: { prf: { evalByCredential: ... } }`) untuk memperoleh `prf_output` (32 byte).
   - Klien menurunkan `KEK_prf` dan `prf_auth_key` via `HKDF-SHA256`, mengirim `{ credential_id, prf_auth_key }` ke `POST /api/v1/auth/session/prf`.
   - Server memverifikasi `subtle.ConstantTimeCompare(SHA-256(prf_auth_key), prf_auth_verifier_hash)` dan hanya jika cocok mengembalikan `{ session_token, expires_at_unix, wrapped_mk_prf }`.
   - Klien membuka `wrapped_mk_prf` (`AES-256-GCM`, `AAD="v1:prf:<vault_id>:<credential_id_b64url>"`) untuk memulihkan `MK` ke RAM lalu men-zero-kan `prf_output`, `KEK_prf`, dan `prf_auth_key`.
3. **Jalur Fallback (Generated 256-bit Recovery Key):**
   - Pengguna memasukkan **Recovery Key** melalui `RecoveryUnlockView.vue`.
   - Klien menurunkan `KEK_recovery` menggunakan `Argon2id` dengan `kdf_params` dan `recovery_salt` dari server, lalu menurunkan `auth_key = HKDF-SHA256(KEK_recovery, recovery_salt, "vault-server-auth-v1", 32)`.
   - Klien mengirim `auth_key` ke `POST /api/v1/auth/session`. Server memverifikasi `subtle.ConstantTimeCompare(SHA-256(auth_key), auth_verifier_hash)` dan hanya jika cocok mengembalikan `{ session_token, expires_at_unix, wrapped_mk_recovery }`.
   - Klien membuka `wrapped_mk_recovery` dengan `KEK_recovery` (`AES-256-GCM`, AAD `v1:meta:<vault_id>:mk_recovery`) untuk memulihkan `MK` ke dalam `Uint8Array` di RAM, lalu langsung men-zero-kan `KEK_recovery` dan `auth_key`.
4. Klien menurunkan `K_enc` dan `K_idx` di RAM (memakai 16-byte raw `vault_id`), menjalankan `POST /api/v1/sync/pull`, mendekripsi record ke state Pinia di memori, lalu **langsung memicu `PinSetupModal.vue` (`Create Security PIN (1/2)` → `(2/2)`)** untuk mempersenjatai `ram_wrapped_mk` di RAM bagi quick lock/unlock selama sesi berlangsung.

### 3.3 Alur Enkripsi & Dekripsi Record (`AES-256-GCM` + Canonical AAD)

Setiap record (`IDENTITY_GROUP`, `APPLICATION`, `CHANGE_HISTORY`) dienkripsi sebelum dikirim ke server:

1. Klien memformat payload Protobuf/JSON terstruktur di memori. Untuk integritas relasional, urutan, dan status penghapusan, **`parent_id`** (pada `APPLICATION`), fractional **`sort_order`** (pada `IDENTITY_GROUP` dan `APPLICATION`), serta **`is_deleted`** **WAJIB** ikut diserialisasi di dalam plaintext payload sebelum dienkripsi. Saat membuat tombstone (`is_deleted = true`), klien wajib mengenkripsi ulang record dengan payload `is_deleted: true` dan nonce baru.
2. Klien menghasilkan **96-bit (12-byte) CSPRNG nonce baru** (`crypto.getRandomValues(new Uint8Array(12))`) untuk setiap operasi create, update, maupun tombstone. Penggunaan ulang pasangan `(K_enc, nonce)` dilarang keras karena menghancurkan kerahasiaan GCM dan membocorkan kunci autentikasi GHASH.
3. Klien menyusun canonical AAD UTF-8:
   ```text
   v1:<record_type>:<uuid>:<aad_version>:<active|deleted>
   ```
   Contoh: `v1:APPLICATION:01950f3c-4e1a-7b88-9c10-2a44f1234567:1:active` (atau `:deleted` untuk tombstone). Mengikat status `active|deleted` ke AAD dan payload mencegah server berkompromi membalik flag `is_deleted` (`false <-> true`) tanpa memicu kegagalan tag AES-256-GCM.
4. Klien mengenkripsi payload dengan `AES-256-GCM(key=K_enc, iv=nonce, aad=canonical_aad)` menghasilkan `ciphertext` (termasuk 128-bit authentication tag).
5. Untuk record bertipe `IDENTITY_GROUP` dan `APPLICATION`, klien menghitung:
   ```text
   identity_blind_index = HMAC-SHA256(K_idx, normalize(identity))
   ```
   dengan normalisasi kanonik `normalize(identity) = identity.trim().toLowerCase().normalize("NFKC")`.
6. Saat dekripsi, klien merekonstruksi `canonical_aad` dari metadata row yang diterima (termasuk status `is_deleted ? "deleted" : "active"`), memverifikasi tag GCM (gagal keras jika server memodifikasi `ciphertext`, `record_type`, `id`, `aad_version`, atau `is_deleted`), lalu memverifikasi bahwa `payload.is_deleted === record.is_deleted` serta `parent_id` kolom luar identik dengan `parent_id` di dalam payload terdekripsi.

### 3.4 Invarian `identity_blind_index` Saat Rename / Move

- Baik `IDENTITY_GROUP` maupun seluruh child `APPLICATION` menyimpan `identity_blind_index` identik milik grup identitas induknya agar future selective sync per email/username di server mengembalikan satu paket grup + semua aplikasinya secara utuh.
- **Aturan atomik rename / move:**
  1. Jika pengguna mengubah nama email/username pada `IDENTITY_GROUP` (*Edit Email / Username*), klien wajib menghitung `new_blind_index = HMAC-SHA256(K_idx, normalize(new_identity))`, mengenkripsi ulang `IDENTITY_GROUP` **dan seluruh child `APPLICATION`** dengan nonce baru, lalu mengirim seluruhnya dalam **satu batch atomik `PushMutations`**.
  2. Jika pengguna memindahkan `APPLICATION` ke grup identitas lain, klien wajib memperbarui `parent_id` di dalam ciphertext payload + kolom `parent_id` + `identity_blind_index` sesuai grup tujuan, lalu mengirim mutasi dengan OCC `base_version` yang valid.

### 3.5 Alur Lock & Unlock 6-Digit PIN In-Session (Web RAM-Only)

1. Saat cold-start selesai (`RecoveryUnlockView.vue`), klien langsung memicu `PinSetupModal.vue` untuk membentuk `ram_wrapped_mk` (`ram_pin_salt` 16B CSPRNG → `KEK_pin_ram` via `Argon2id(pin, ram_pin_salt, m=16384, t=2, p=1)` → `AES-256-GCM(MK, nonce=12B, AAD="v1:ram_pin:<vault_id>")`) lalu men-zero-kan `KEK_pin_ram`.
2. **Defensive fallback jika `hasActivePinWrapper() == false`** (misalnya pengguna belum menyelesaikan `PinSetupModal` sebelum idle/lock atau mengganti PIN): saat lock manual (`Lock`) maupun inactivity lock (`300_000 ms`) terpicu, klien wajib men-zero-kan `MK`, `K_enc`, `K_idx`, memanggil `POST /api/v1/auth/logout`, dan langsung mengarahkan ke `RecoveryUnlockView.vue` (sementara tombol `key` di header saat unlocked dapat membuka `PinSetupModal` bila wrapper PIN belum aktif, atau `ChangePinSheet` bila sudah aktif).
3. Saat pengguna mengaktifkan lock manual (`Lock`) atau inactivity timer `300_000 ms` tercapai dengan `hasActivePinWrapper() == true`:
   - Klien segera men-zero-kan `MK`, `K_enc`, `K_idx`, dan seluruh state Pinia yang berisi plaintext credential (`credentials = []`, `history = []`), hanya menyisakan `{ ram_wrapped_mk, ram_pin_salt, ram_pin_nonce, pin_attempts: 0 }` di closure non-reactive.
4. Saat pengguna mengetik 6-digit PIN di `PinLockOverlay`:
   - Klien menurunkan `KEK_pin_ram` via `Argon2id(pin_input, ram_pin_salt, m=16384, t=2, p=1)` dan mencoba mendekripsi `ram_wrapped_mk` dengan `AAD="v1:ram_pin:<vault_id>"`.
   - Jika tag GCM gagal: naikkan `pin_attempts`, terapkan exponential backoff di RAM, tampilkan animasi shake merah (`Incorrect PIN. Try again`).
   - Jika `pin_attempts >= 5`: hapus & zero-kan `ram_wrapped_mk`, `ram_pin_salt`, `ram_pin_nonce`, dan `session_token` (`POST /api/v1/auth/logout`), lalu paksa pengguna masuk ke `RecoveryUnlockView` dengan Passkey PRF atau Recovery Key.
   - Jika tag GCM valid: pulihkan `MK` → turunkan ulang `K_enc` & `K_idx` → zero-kan `KEK_pin_ram` → reset `pin_attempts = 0` → dekripsi / tarik delta sync terbaru.

---

## 4. Web RAM-Only vs Future Capacitor Android Keystore (TEE / StrongBox)

> **Peringatan:** Pada aplikasi Web browser, dilarang keras menyimpan `MK`, `K_enc`, `K_idx`, atau `MK` yang hanya dibungkus dengan 6-digit PIN ke dalam `localStorage`, `sessionStorage`, `IndexedDB`, Cache Storage, ataupun Cookie. Karena 6-digit PIN hanya memiliki 1.000.000 kemungkinan ($10^6$), siapa pun yang berhasil membaca penyimpanan lokal browser melalui XSS atau akses fisik file profil browser dapat melakukan offline brute-force atas seluruh $10^6$ kombinasi PIN dalam hitungan detik hingga menit di GPU tanpa menyentuh rate limit aplikasi.

| Aspek | Web App (Target Sekarang) | Future Capacitor Android APK |
|---|---|---|
| **Cold-Start Unlock** | **WebAuthn PRF Passkey** (`POST /api/v1/auth/session/prf`) + fallback **Recovery Key** (`Argon2id` + `POST /api/v1/auth/session`). | **6-digit PIN** (atau BiometricPrompt) offline karena kunci diikat hardware. |
| **In-Session Quick Lock** | **RAM-only** (`ram_wrapped_mk` di JS heap closure non-reactive). | **Android Keystore (TEE / StrongBox)** unexportable AES-256-GCM key (`K_hw`). |
| **Persistent Storage Kunci** | **NONE.** Zero persistence untuk `MK` / `PIN`-wrapped-`MK` / `prf_output` di disk/browser storage (`localStorage` hanya `vault_theme`). | Double-wrapped `MK` (oleh `K_hw` + PIN-derived KEK, atau `K_hw` + hardware auth/counter) di app-private encrypted storage. |
| **Tab Close / Refresh (`pagehide`/`beforeunload`)** | Zero buffer `MK`/`K_enc`/`K_idx`/`ram_wrapped_mk`, clear store, best-effort `POST /api/v1/auth/logout` via `fetch(..., { method: 'POST', keepalive: true, headers: { Authorization: ... } })` → wajib Passkey PRF atau Recovery Key saat buka lagi. | App `pause`/background lock → `MK` di-clear dari RAM, tetapi unlock cepat tetap bisa pakai 6-digit PIN via Android Keystore saat resume. |
| **Offline Brute-Force Resistance** | Tidak ada blob PIN di disk → mustahil offline brute-force setelah tab ditutup. | Hardware-bound `K_hw` tidak bisa diekstrak dari chip TEE/StrongBox → brute-force offline di luar perangkat gagal; counter hardware/app wipe setelah 5x salah. |

---

## 5. Jaminan Penyimpanan Server (Ciphertext-Only)

Server PostgreSQL **HANYA** menyimpan:
- `vault_meta`: `id`, `kdf_algo`, `kdf_params`, `recovery_salt`, `wrapped_mk_recovery`, `auth_verifier_hash`, `schema_version`, `latest_sync_version`, `tombstone_floor`, `updated_at`.
- `passkey_credentials`: `credential_id`, `prf_salt` (32B), `wrapped_mk_prf`, `prf_auth_verifier_hash` (32B), `label`, `created_at`.
- `auth_sessions`: `token_hash` (hash opaque session token), `expires_at`, `revoked_at`, `created_at`.
- `vault_records`: `id`, `record_type`, `parent_id`, `identity_blind_index` (32-byte keyed HMAC), `ciphertext`, `nonce`, `aad_version`, `version`, `sync_version`, `is_deleted`, `deleted_at`, `created_at`, `updated_at`.

Server **TIDAK PERNAH** menyimpan atau menerima:
- Plaintext `MK`, `KEK_recovery`, `KEK_prf`, `prf_output`, `K_enc`, `K_idx`, `KEK_pin_ram`.
- Plaintext email/username, nama aplikasi, password, label/nilai PIN, catatan `CHANGE_HISTORY`, atau `sort_order`.
- 6-digit PIN dalam bentuk apa pun (baik plaintext maupun hash).

---

## 6. Threat Model & Mitigasi

> **Peringatan (Batas Memori JavaScript & Risiko Shoulder-Surfing):**
> 1. **JavaScript String Immutability & RAM Dump:** Di mesin JavaScript (V8 / JavaScriptCore), tipe primitif `string` bersifat *immutable* dan dikelola oleh Garbage Collector, sehingga aplikasi Web **tidak dapat** menimpa (*zero-out*) karakter plaintext password, Recovery Key, atau PIN yang pernah diubah menjadi `string` secara deterministik dari RAM sampai GC berjalan. Penyerang dengan akses root/memory-dump OS saat vault terbuka berpotensi membaca fragmen string tersebut. Oleh karena itu, kunci kriptografi (`MK`, `K_enc`, `K_idx`, `KEK_recovery`, `KEK_prf`) **wajib** disimpan dalam `Uint8Array` dan di-zero-kan dengan `.fill(0)`, umur `string` plaintext di input UI dibuat sesingkat mungkin, dan seluruh array reaktif Pinia wajib dikosongkan segera saat lock.
> 2. **Zero Masking Once Unlocked (Shoulder-Surfing):** Sesuai spesifikasi desain, saat vault berada dalam kondisi *unlocked*, seluruh password dan custom PIN ditampilkan langsung dalam plaintext tanpa masking (`••••`) dan tanpa tombol eye-reveal. Hal ini secara sadar meningkatkan risiko pengintipan layar (*shoulder-surfing*) di ruang publik; pengguna bertanggung jawab menjaga privasi layar saat vault terbuka.
> 3. **Irreversible Risks:** Kehilangan Generated 256-bit Recovery Key (dan tidak memiliki passkey PRF aktif) berarti kehilangan akses terhadap seluruh data vault secara **permanen dan tidak dapat dipulihkan** oleh server maupun pengembang. Kegagalan memasukkan 6-digit PIN sebanyak **5 kali berturut-turut** akan memusnahkan kunci PIN lokal/RAM secara permanen untuk sesi/perangkat tersebut dan mewajibkan autentikasi ulang dengan Passkey PRF atau Recovery Key. Penghapusan `IDENTITY_GROUP` bersifat permanen melalui cascading tombstones ke seluruh aplikasi di bawahnya.

| Threat Vector | Dampak Potensial | Mitigasi Teknis & Kontrol Operasional |
|---|---|---|
| **XSS / Supply-Chain Script Injection** | Script jahat di origin membaca RAM (`MK` / DOM plaintext) atau menyadap input Recovery Key / PIN. | 1. **Self-hosted assets:** Manrope fonts & Material Symbols Outlined di-bundle lokal (zero runtime CDN eksternal di production).<br>2. **Strict CSP header:** `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`.<br>3. Larangan keras `v-html`, `innerHTML`, `eval`, `new Function`.<br>4. Kunci disimpan dalam closure non-reactive (tidak diekspos ke `window` / Vue DevTools). |
| **Memory Dump / Residual JS Heap** | Ekstraksi kunci atau plaintext credential dari proses browser setelah lock/close. | 1. Kunci biner selalu dalam `Uint8Array`, panggil `.fill(0)` segera saat lock/close/derive selesai.<br>2. Purge state Pinia + `history` array saat lock & `pagehide`/`beforeunload`.<br>3. Dokumentasikan batas GC untuk JS `string` (immutability caveat). |
| **6-Digit PIN Offline & Online Brute-Force** | Tebak $10^6$ kombinasi PIN untuk buka vault. | 1. **Web:** Nol penyimpanan PIN/MK di `localStorage`/`IndexedDB` (tutup tab = PIN blob lenyap).<br>2. **In-session / APK:** Exponential backoff setelah gagal (`1s`, `2s`, `4s`, `8s`) + **wipe total setelah 5 gagal** → wajib Passkey PRF atau Recovery Key.<br>3. **Server API:** Strict IP/session rate limiting pada `/api/v1/auth/*` dan `/api/v1/sync/*`. |
| **Unattended Unlocked Session / Tab Left Open** | Akses fisik saat user tinggal laptop/HP. | 1. **Fixed 5-minute inactivity auto-lock:** `AUTO_LOCK_MS = 300_000` (konstan, tidak bisa dimatikan/diubah dari UI).<br>2. **Wall-clock drift check:** Jalankan `setInterval(..., 15_000)` + listener `visibilitychange` + listener `window` `focus` untuk cek `Date.now() - lastActivityAt >= 300_000` → memastikan desktop OS sleep dengan tab tetap foreground langsung lock saat bangun.<br>3. **Lock on website close:** Listener `pagehide` + `beforeunload` memicu lock instan, zero buffers, dan best-effort `POST /api/v1/auth/logout` via `fetch(..., { method: 'POST', keepalive: true, headers: { Authorization: ... } })` (bukan `navigator.sendBeacon` karena `sendBeacon` tidak bisa menyisipkan header `Authorization: Bearer`). |
| **Shoulder-Surfing (Zero Masking Once Unlocked)** | Orang di sekitar melihat plaintext password/PIN di layar. | 1. Desain monochrome high-discipline tanpa clutter mengurangi glare berlebih.<br>2. Tombol `Lock` cepat di toolbar `Edit Mode` (`HomeView`).<br>3. Fixed 5-minute auto-lock membatasi jendela eksposur.<br>4. (APK future) `FLAG_SECURE` blokir screenshot & app-switcher preview. |
| **Server DB Compromise / Malicious Server** | Penyerang curi PostgreSQL dump atau coba swap/reparent ciphertext. | 1. `auth_verifier_hash = SHA-256(auth_key)` pisah dari `KEK_recovery`.<br>2. `wrapped_mk_recovery` hanya dikirim setelah auth sukses.<br>3. Canonical AAD mengikat `record_type`, `uuid`, `aad_version`, dan status `active|deleted`; `parent_id`, `sort_order`, dan `is_deleted` ikut terenkripsi di dalam payload → tamper/flip flag oleh server terdeteksi gagal tag GCM / mismatch check. |
| **Cross-Origin / CSRF / Session Hijack** | Pemanggilan API sync tidak sah. | 1. `session_token` dikirim via `Authorization: Bearer <token>` (disimpan di RAM saja, bukan cookie otomatis).<br>2. Strict CORS allowlist + TLS 1.3 wajib di production.<br>3. Revokasi server-side di tabel `auth_sessions` saat `POST /api/v1/auth/logout`. |

---

## 7. Invarian Perilaku Non-Negotiable

1. **Fixed 5-Minute Inactivity Auto-Lock & Lock on Close:**
   - Konstanta keras: `AUTO_LOCK_MS = 300_000`.
   - Event reset timer: `pointerdown`, `keydown`, `input`, `scroll`, `touchstart` (saat unlocked).
   - Timer throttling & OS sleep defense: `setInterval(..., 15_000)`, `visibilitychange`, dan `window` `focus` wajib evaluasi `Date.now() - lastActivityAt >= 300_000`; jika ya, lock sebelum render frame baru (mengatasi sleep desktop OS ketika tab tetap foreground).
   - Website close: `pagehide` + `beforeunload` wajib zero buffers (`MK`, `K_enc`, `K_idx`, `ram_wrapped_mk`), clear stores, dan kirim best-effort logout via `fetch(..., { method: 'POST', keepalive: true, headers: { Authorization: ... } })`.
   - **Dilarang ada UI setting** untuk mengubah atau menonaktifkan durasi 5 menit.
2. **Zero Masking Once Unlocked:**
   - Setelah vault terbuka, seluruh nilai Password dan custom PIN dirender sebagai teks plaintext (`type="text"` di form edit, teks terbaca langsung di daftar).
   - **Dilarang ada masking (`••••`) dan dilarang ada tombol eye/reveal toggle** di tampilan unlocked.
3. **Strict Web Storage Prohibition:**
   - `localStorage` hanya boleh menyimpan preferensi non-sensitif (`vault_theme`: `'light' | 'dark'`). Zero key material, zero ciphertext token, zero PIN hash di browser storage.
