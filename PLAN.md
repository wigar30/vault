# PLAN.md — Master Implementation `/plan` & `/grill-me` Decision Checkpoints

Dokumen ini jadi indeks utama perencanaan **Vault** (R4): daftar paket dokumentasi, kesiapan host environment, roadmap implementasi bertahap **Phase 0..5**, serta **7 `/grill-me` decision checkpoints** yang wajib diputuskan sebelum kode Phase 1 ditulis.

> **Status Ruang Lingkup:**
> Seluruh **7 checkpoint `/grill-me`** (#1..#7) sudah diputuskan dan dikunci (lihat §4). **Phase 0–5** telah selesai diimplementasikan: backend sudah di-upgrade ke **Fiber v3 (`v3.8.0`)** dengan default port **`8080`**, ikon `3.4 MB` font diganti **22 file `.svg` lokal** (`frontend/src/assets/icons/*.svg` via `VaultIcon.vue`), dan **Phase 5 (Capacitor Android + SQLite offline-first per-email sync + `VaultNativeSecurityPlugin` Android Keystore / `FLAG_SECURE` / `EXTRA_IS_SENSITIVE`)** sudah tersinkron di `frontend/android/`. Kompilasi APK akhir (`./gradlew assembleDebug`) membutuhkan Android Studio / Android SDK (`ANDROID_HOME`) di host.

---

## 1. Indeks Dokumen Arsitektur

| Dokumen | Scope Utama | Referensi Kunci |
|---|---|---|
| [`./SECURITY.md`](./SECURITY.md) | **R1 — Zero-Knowledge E2EE (Model A)** | `MK` 256-bit, `HKDF-SHA256` (`K_enc`, `K_idx`), Generated 256-bit Recovery Key (Base32 / 24-word) + `Argon2id` (`m=65536, t=3, p=1`), `auth_key` vs `KEK_recovery`, **WebAuthn PRF Passkey** (`KEK_prf`, `prf_auth_key`), `AES-256-GCM` + AAD, 6-digit PIN Web RAM-only (`m=16384, t=2, p=1`, `ram_wrapped_mk`) vs Android Keystore, threat model (XSS, JS string zeroing limits, $10^6$ PIN brute-force, `AUTO_LOCK_MS = 300_000`, `pagehide`, zero masking). |
| [`./ARCHITECTURE.md`](./ARCHITECTURE.md) | **R2 — Backend Go/Fiber, Protobuf & APK Gap** | Clean Architecture (`domain`, `usecase`, `adapter/http`, `adapter/repo/postgres`, `infra`), PostgreSQL (`vault_meta`, `passkey_credentials`, `auth_sessions`, `vault_records`, `vault_sync_seq`, `tombstone_floor`, `identity_blind_index`), Protobuf biner `application/x-protobuf` (`buf` v2, `google.golang.org/protobuf`, `@bufbuild/protobuf` v2), matriks **Must-Build Now vs Missing for APK**. |
| [`./FRONTEND_SPEC.md`](./FRONTEND_SPEC.md) | **R3 — Vue 3.5+ & Stitch Parity (`15148398976193082903`)** | Vue `3.5+` + Vite `6+` + TS `5+` + Pinia + `@vueuse/core` + Tailwind v4 `@theme` (self-hosted Manrope `400/500/600` `tabular-nums` + Material Symbols Outlined), `max-w-[480px] mx-auto` (`>430px`), pemetaan 22 screen Stitch (11 Light + 11 Dark), 3-level hierarchy, Change History (`50` + `Clear`), Recovery Key + WebAuthn PRF Bridge views, standard OS clipboard, negative constraints. |
| [`./PLAN.md`](./PLAN.md) | **R4 — Roadmap Phase 0..5 & `/grill-me`** | Host readiness, dependency graph antar fase, gate verifikasi per fase, 7 keputusan final terkunci. |

---

## 2. Snapshot Kesiapan Host Saat Ini

Hasil verifikasi toolchain Phase 0 (`/Users/wigar/Learns/vault`):
- **Tersedia & Terverifikasi:**
  - `go` `1.25.7` (`darwin/arm64`)
  - `node` `v24.11.0`, `pnpm` `12.21.0`
  - `docker` (`29.8.2`) + `postgres:16-alpine` (`PostgreSQL 16.16`, healthy di host port `5433` karena port `5432` dipakai layanan lokal host)
  - `buf` `1.76.0` (dipasang via `go install github.com/bufbuild/buf/cmd/buf@latest`; sudah memiliki compiler Protobuf bawaan sehingga `protoc` tidak wajib)
  - `protoc-gen-go` `v1.36.12` (via `go install`)
  - `@bufbuild/protoc-gen-es` (`frontend/node_modules/.bin/protoc-gen-es`)
- **Catatan Environment:** `Makefile` `be-build` memakai `go build -buildvcs=false ./...` karena parent `/Users/wigar/.git` ada di atas workspace yang belum di-`git init`. Target `proto-lint` dan `proto-gen` mem-prepend `$(go env GOPATH)/bin` ke `PATH`.

---

## 3. Phased Implementation `/plan` (Phase 0..5)

```text
[/grill-me Checkpoints #1..#7]
             │ (semua diputuskan)
             ▼
[Phase 0: Toolchain, Repo & Fonts]
             │
             ▼
[Phase 1: Proto Contract + Client Crypto Core]
       ┌─────┴──────┐
       ▼            ▼
[Phase 2: Go/Fiber] [Phase 3: Vue + Stitch UI]
       └─────┬──────┘
             ▼
[Phase 4: E2E Integration & Security Verification]
             │
             ▼ (milestone terpisah di masa depan)
[Phase 5: Capacitor Android APK + SQLite Offline Sync]
```

### Phase 0 — Toolchain Provisioning & Workspace Scaffold
- **Tujuan:** Siapkan env dev deterministik, DB lokal, toolchain Protobuf, dan font self-hosted.
- **Task:**
  1. Provision `buf` v2 CLI + `protoc` + `protoc-gen-go` + `@bufbuild/protoc-gen-es` (Homebrew / `go install` / pnpm devDeps).
  2. Buat `docker-compose.yml` PostgreSQL `16+` + volume persisten lokal + test `psql` connectivity.
  3. Init struktur monorepo: `proto/`, `backend/` (`go.mod` Go `1.25+`), `frontend/` (`package.json` Vue `3.5+`, Vite `6+`, Tailwind v4, Pinia, `@vueuse/core`, `@bufbuild/protobuf` v2, Argon2id WASM).
  4. Bundle self-hosted **Manrope** (`400`, `500`, `600`) + **Material Symbols Outlined** (`WOFF2`) ke `frontend/src/assets/fonts/` (verifikasi zero request ke `fonts.googleapis.com` / `fonts.gstatic.com`).
  5. Konfigurasi env template (`.env.example`) termasuk `VAULT_BOOTSTRAP_TOKEN` untuk single-user bootstrap gate.
- **Exit Gate:** `buf --version`, `protoc --version`, `go version`, `node -v`, `pnpm -v`, dan koneksi PostgreSQL `16+` via `docker compose` hijau.

### Phase 1 — Shared Protobuf Contract & Client Crypto Engine
- **Dependensi:** Keputusan `/grill-me` #1..#7 + Phase 0 selesai.
- **Tujuan:** Kontrak wire tunggal (`application/x-protobuf`) + engine kriptografi Model A teruji sebelum API/UI dibangun.
- **Task:**
  1. Tulis `proto/vault/v1/vault.proto`, `proto/vault/v1/sync.proto`, `proto/vault/v1/error.proto` beserta `buf.yaml` & `buf.gen.yaml`.
  2. Generate stub Go (`backend/internal/infra/gen/proto/vault/v1`) dan TypeScript (`frontend/src/gen/proto/vault/v1`) via `buf generate`.
  3. Implementasi `CryptoEngine` TypeScript (`frontend/src/services/crypto/`):
     - Generator **256-bit Recovery Key** (RFC 4648 uppercase Base32 grouped 4-char blocks, 52 chars no-pad; opsional representasi 24-word BIP39).
     - `Argon2id` (`m=65536, t=3, p=1`) untuk `KEK_recovery`, `Argon2id` (`m=16384, t=2, p=1`) untuk `ram_wrapped_mk`.
     - `HKDF-SHA256` subkey separation (`K_enc`, `K_idx`, `auth_key`, `KEK_prf`, `prf_auth_key`).
     - WebAuthn PRF helper (`isWebAuthnPrfSupported`, `enrollPasskeyPrf`, `unlockWithPasskeyPrf`, `userVerification: "required"`).
     - `AES-256-GCM` encrypt/decrypt dengan CSPRNG nonce 96-bit dan canonical AAD (`v1:<record_type>:<uuid>:<aad_version>:<active|deleted>`, `v1:meta:<vault_id>:mk_recovery`, `v1:prf:<vault_id>:<credential_id_b64url>`, `v1:ram_pin:<vault_id>`).
     - Payload serializer memvalidasi & mengikat `parent_id` + `sort_order` + `is_deleted` di dalam ciphertext.
  4. Definisikan interface `StorageAdapter` & `CryptoKeyProvider` + implementasi `WebRamCryptoProvider` & `WebRamStorageAdapter`.
  5. Buat deterministic crypto test vectors (Argon2id cross-check, HKDF separation, AAD tamper failure, nonce uniqueness, `wipeAll()` zeroing `Uint8Array`).
- **Exit Gate:** `buf lint`, `buf breaking`, `pnpm test:unit` (crypto vectors 100% pass).

### Phase 2 — Go + Fiber Clean Architecture Backend & PostgreSQL
- **Dependensi:** Phase 1 selesai.
- **Tujuan:** Server zero-knowledge menyimpan ciphertext + metadata sync tanpa pernah tahu plaintext atau PIN.
- **Task:**
  1. Migrasi SQL (`vault_meta`, `passkey_credentials`, `auth_sessions`, `vault_records`, `vault_sync_seq`, index `(sync_version)`, `(identity_blind_index, sync_version)`, `(is_deleted, deleted_at)`).
  2. Layer `internal/domain/` (entities, error domain, repo interfaces — zero import Fiber/pgx).
  3. Layer `internal/usecase/`:
     - `GetMeta` (proyeksi metadata publik termasuk `passkey_hints` — tanpa `wrapped_mk_recovery`, `wrapped_mk_prf`, atau verifier hash).
     - `BootstrapVault` (validasi `VAULT_BOOTSTRAP_TOKEN`, fail-closed `409 Conflict` jika sudah bootstrap).
     - `Authenticate` (`subtle.ConstantTimeCompare` atas `SHA-256(auth_key)` + strict rate limit -> keluarkan `session_token` + `wrapped_mk_recovery` hanya setelah sukses).
     - `EnrollPasskey` (authenticated Bearer: simpan `credential_id`, `prf_salt`, `wrapped_mk_prf`, `SHA-256(prf_auth_key)` ke `passkey_credentials`).
     - `AuthenticatePrf` (public + rate-limited: `subtle.ConstantTimeCompare` atas `SHA-256(prf_auth_key)` -> keluarkan `session_token` + `wrapped_mk_prf` hanya setelah sukses).
     - `Logout` (revokasi `token_hash` di `auth_sessions`).
     - `PullDelta` (paginated `page_cursor_sync_version`, filter `identity_blind_indexes`, cek `since_sync_version < tombstone_floor` -> `SYNC_RESET_REQUIRED`).
     - `PushMutations` (transaksi tunggal, OCC check `base_version == current.version`, atomic cascading tombstone hapus grup + anak, atomic re-index saat rename/move).
  4. Layer `internal/adapter/http/` Fiber: codec middleware `application/x-protobuf` (`ErrorResponse`), auth middleware, rate-limiter, strict security headers (CSP `default-src 'self'; script-src 'self'; object-src 'none'`).
  5. Unit test usecase + integration test against real PostgreSQL container.
- **Exit Gate:** `go test ./...` pass, payload server terverifikasi pure ciphertext, `GET /api/v1/vault/meta` tidak membocorkan `wrapped_mk_recovery` maupun `wrapped_mk_prf`.

### Phase 3 — Vue 3.5+ Frontend & Exact Stitch Design Parity
- **Dependensi:** Phase 1 selesai (dapat jalan paralel dengan Phase 2 menggunakan mock/contract tests, lalu sambung ke Fiber API).
- **Tujuan:** Paritas visual 1:1 terhadap seluruh **22 screen Stitch** pada `max-w-[480px] mx-auto` + alur Recovery Bridge Model A.
- **Task:**
  1. Setup Tailwind CSS v4 `@theme` sesuai palet Light (`#FFFFFF`/`#141414`) & Dark (`#131313`/`#FFFFFF`), `#B83B3B`/`#E06C6C` eksklusif destruktif/error, typography scale Manrope + `tnum`.
  2. Shell terpusat `max-w-[480px] mx-auto min-h-screen` dengan constrained `+` FAB, bottom sheet (`max-h-[85vh]`, `rounded-t-sheet`), modal `Delete {Name}?`, dan toast pill `✓ Copied` (`1500ms`).
  3. Implementasi alur auth & bridge: `RecoveryBootstrapView.vue` (generate & konfirmasi 256-bit Recovery Key + opsional enroll Passkey PRF), `RecoveryUnlockView.vue` (primary Passkey PRF unlock bila tersedia + fallback Recovery Key), `PinSetupModal.vue`, `PinLockOverlay.vue` (idle + wrong PIN shake `320ms` + 5-attempt wipe -> redirect `RecoveryUnlockView`), `ChangePinSheet.vue` (3 steps).
  4. Implementasi View Mode & Edit Mode (`HomeView.vue`), 3-level hierarchy always-expanded (`IdentityGroupList` -> `ApplicationItem` -> plaintext Password + `0..N` custom PINs), Search real-time (`SearchBar`), `EmptyVaultState.vue`, `CredentialFormSheet.vue`, `EditIdentitySheet.vue`, `HistorySheet.vue` (50 entri + `Clear`), `DeleteConfirmSheet.vue`, `useVaultClipboard.ts` (standard OS clipboard, toast `✓ Copied` `1500ms`, tanpa auto-clear 30s).
  5. Implementasi Auto-Lock tetap (`AUTO_LOCK_MS = 300_000`, `visibilitychange` wall-clock check, `pagehide`/`beforeunload` `wipeAll()` + best-effort logout) tanpa UI timer setting.
- **Exit Gate:** Seluruh 22 screen Light/Dark diverifikasi visual + unit/component test Vitest pass + audit negatif constraints (zero masking, zero reveal toggle, zero `localStorage` key persistence).

### Phase 4 — End-to-End Integration & Security Verification
- **Dependensi:** Phase 2 + Phase 3 selesai.
- **Tujuan:** Validasi full-stack Web <-> Go <-> PostgreSQL + verifikasi keamanan Model A.
- **Task:**
  1. E2E Playwright: Bootstrap -> PIN Setup -> Add Group/App/Multiple PINs -> Copy toast -> Search -> Edit Identity (atomic re-encrypt + blind index update) -> Reorder Groups -> Change PIN -> Delete Group cascading tombstone -> History (`50` cap + `Clear`).
  2. Security E2E assertions:
     - Query langsung PostgreSQL `vault_records`: nol kemunculan plaintext email, app name, password, atau PIN.
     - Cek `localStorage` / `sessionStorage` / `IndexedDB`: nol `MK`, `K_enc`, `K_idx`, `ram_wrapped_mk`.
     - Simulasi 5x salah PIN -> verifikasi wipe + redirect paksa ke `RecoveryUnlockView`.
     - Simulasi time-jump `>300_000 ms` + `visibilitychange` -> verifikasi lock otomatis; simulasi `pagehide` -> verifikasi buffer wipe + session revoke.
     - Network audit: nol request font eksternal saat runtime; semua request/response `/api/v1/*` ber-header `application/x-protobuf`.
  3. Visual audit checklist terhadap 22 screen Stitch (Light & Dark, mobile `390px` dan desktop `1280px` terpusat `480px`).
- **Exit Gate:** Semua suite unit, integrasi Go, dan E2E Playwright hijau tanpa regression.

### Phase 5 — Future Capacitor Android APK Milestone (Terpisah)
- **Dependensi:** Phase 4 stabil.
- **Tujuan:** Jembatani semua item "Missing for APK" dari `./ARCHITECTURE.md` tanpa ubah UI/kontrak backend.
- **Task:**
  1. Init Capacitor 6/7 Android shell (`capacitor.config.ts`, `android/`).
  2. Native plugin **Android Keystore (TEE/StrongBox)** + `BiometricPrompt` mengimplementasikan `CryptoKeyProvider` untuk cold-start 6-digit PIN unlock offline dengan hardware counter 5x salah.
  3. Implementasi `StorageAdapter` berbasis `@capacitor-community/sqlite` + SQLCipher (atau enkripsi baris AES-256-GCM) dengan tabel lokal `outbox_mutations` & `sync_checkpoints`.
  4. Offline-first sync worker (`@capacitor/network`, WorkManager, exponential backoff) + `identity_blind_index` selective sync per email/username.
  5. UI resolusi konflik (`ConflictItem`) + hook lifecycle Android (`@capacitor/app` lock saat `pause`/background, `FLAG_SECURE` anti-screenshot, flag sensitive clipboard).

---

## 4. `/grill-me` Decision Checkpoints (Terkunci)

Seluruh 7 keputusan di bawah sudah dikonfirmasi user sebelum Phase 0 dimulai.

### Keputusan Final `/grill-me` (Terkunci)

| # | Checkpoint | Keputusan Final | Status |
|---|---|---|---|
| **1** | Cold-Start Unlock di Web vs Quick PIN Scope | **Option B — WebAuthn PRF (Passkey lintas reload) + fallback Recovery Key** (+ RAM-only 6-digit PIN untuk lock/idle dalam sesi) | **DECIDED** |
| **2** | Format Recovery Secret | **Option B — Generated 256-bit Recovery Key** (RFC 4648 uppercase Base32 4-char blocks / opsional 24-word BIP39, 1 slot `vault_meta`) | **DECIDED** |
| **3** | Change History (50 Entri) | **Option A — `record_type = 3` terenkripsi E2EE & sync** (auto-tombstone > 50 + `Clear` sinkron) | **DECIDED** |
| **4** | Resolusi Konflik Sync | **Option B / Strict OCC** (`base_version` check + `ConflictResolutionSheet` `Keep Mine`/`Use Server` + siap outbox APK) | **DECIDED** |
| **5** | Retensi Clipboard Copy | **Option A — Standard OS Clipboard** (tanpa auto-clear 30 detik) | **DECIDED** |
| **6** | Perilaku Pindah Tab (`visibilitychange`) | **Option A — Timer 5 menit tetap jalan** (wall-clock check saat kembali) + lock instan saat tab ditutup | **DECIDED** |
| **7** | Proteksi Bootstrap Single-User | **Option A — Wajib `VAULT_BOOTSTRAP_TOKEN` sekali pakai** lalu mati permanen (`409 Conflict`) | **DECIDED** |

### Checkpoint 1 — Cold-Start Unlock di Web vs Quick PIN Scope
**STATUS: DECIDED — Option B (WebAuthn PRF Passkey + Fallback Recovery Key + RAM-Only 6-Digit PIN)**
- **Konteks:** Browser Web tidak memiliki hardware Keystore tepercaya. Menyimpan PIN-wrapped `MK` di `localStorage`/`IndexedDB` memungkinkan penyerang melakukan brute-force offline terhadap $10^6$ kemungkinan PIN jika penyimpanan browser bocor.
- **Opsi:**
  - **Option A (RAM-Only PIN saja):** Saat tab baru dibuka atau browser di-reload, pengguna memasukkan `Recovery Key` untuk mengambil `wrapped_mk_recovery` setelah autentikasi dan membuka `MK` di RAM. PIN 6 digit bekerja penuh di dalam RAM untuk penguncian cepat selama sesi berjalan (manual `Lock` atau 5 menit idle) dan dibuang saat tab ditutup.
  - **Option B (DIPILIH — WebAuthn PRF + Fallback Recovery Key):** Mendukung unlock cepat lintas reload memakai passkey perangkat dengan ekstensi WebAuthn `prf` (`userVerification: "required"`), server menyimpan `wrapped_mk_prf` + `SHA-256(prf_auth_key)` di tabel `passkey_credentials` (dikembalikan hanya pasca-auth), sambil tetap menyediakan `Recovery Key` sebagai fallback dan PIN 6 digit RAM-only selama sesi aktif.
  - **Option C (Server-Assisted PIN Rate-Limited):** Server menyimpan `wrapped_mk_pin` dan membatasi 5 kali salah per vault.
- **Konsekuensi Keamanan & UX (Auto-Clarity):** Option B mempertahankan prinsip Zero-Knowledge Model A (`localStorage` tetap hanya `vault_theme`, nol blob PIN di disk) sekaligus memberi UX unlock harian lintas reload memakai biometrik/PIN OS via Passkey. Untuk browser tanpa dukungan ekstensi WebAuthn `prf`, sistem otomatis fallback ke `Recovery Key`.
- **Dampak Blocking:** Mengunci tabel `passkey_credentials`, endpoint `/api/v1/auth/passkey/enroll` & `/api/v1/auth/session/prf`, `passkey_hints` di `GetVaultMetaResponse`, dan alur `RecoveryUnlockView.vue`.

### Checkpoint 2 — Format Recovery Secret (Passphrase vs 24-Word/Base32 Key)
**STATUS: DECIDED — Option B (Generated 256-bit Recovery Key — Base32 / 24-Word)**
- **Konteks:** Kehilangan recovery secret berarti kehilangan akses permanen terhadap seluruh data terenkripsi karena server tidak menyimpan plaintext `MK`.
- **Opsi:**
  - **Option A (User-Chosen Strong Passphrase):** Pengguna memilih passphrase 12–16 karakter saat bootstrap (1 slot `vault_meta`).
  - **Option B (DIPILIH — Generated 24-Word / Base32 Recovery Key):** Aplikasi membangkitkan kunci acak 256-bit (canonical RFC 4648 uppercase Base32 tanpa padding dalam blok 4 karakter, 52 karakter; opsional representasi 24-word BIP39) dan memaksa konfirmasi bahwa pengguna sudah menyimpannya; tetap cocok dengan `vault_meta` 1 slot dan tetap melewati `Argon2id m=65536, t=3, p=1` sebagai defense-in-depth.
  - **Option C (Passphrase Utama + Optional Exportable 256-bit Backup Recovery Key):** Membutuhkan perluasan skema `vault_meta` ganda.
- **Konsekuensi Keamanan & UX (Auto-Clarity):** Option B menjamin entropi penuh 256-bit (menghilangkan risiko passphrase lemah) dan sangat cocok dipasangkan dengan WebAuthn PRF (Checkpoint 1) karena hanya diketik ulang saat pairing perangkat baru atau browser tanpa dukungan PRF.
- **Dampak Blocking:** Mengunci UX generate + confirm copy pada `RecoveryBootstrapView.vue` dengan skema `vault_meta` 1 slot tetap utuh.

### Checkpoint 3 — Penyimpanan & Sinkronisasi Change History (50 Entri)
**STATUS: DECIDED — Option A (`record_type = 3` Terenkripsi & Sync)**
- **Konteks:** Stitch memiliki sheet `Change History` (`50 recent changes` + tombol `Clear`).
- **Opsi:**
  - **Option A (DIPILIH — `record_type = 3` Terenkripsi di Server):** Setiap aksi (`ADD`, `EDIT`, `DELETE`, `REORDER`, `PIN_CHANGE`) dienkripsi dengan `K_enc` sebagai `CHANGE_HISTORY` (`record_type = 3`) dan ikut tersinkronisasi antar perangkat (Web & APK masa depan). Untuk menjaga batas tampilan 50 entri, saat client mengirim push riwayat baru (atau pruning berkala), entri ke-51 ke atas di luar 50 entri terbaru wajib memancarkan tombstone (`is_deleted = true`) dalam batch `PushMutations` agar jumlah riwayat aktif tetap <= 50 di seluruh perangkat.
  - **Option B (RAM-Only / Client-Local Only):** Riwayat hanya hidup di memori sesi (Web) atau SQLite lokal (APK) dan hilang setiap tab ditutup.
- **Konsekuensi Keamanan & UX (Auto-Clarity):** Option A menjaga konsistensi riwayat perubahan lintas browser dan APK masa depan tanpa membocorkan aktivitas apa pun ke server karena seluruh payload dienkripsi End-to-End dengan `K_enc`, serta membuat tombol `Clear` maupun pemangkasan batas 50 entri benar-benar konsisten di semua perangkat melalui tombstone atomik.
- **Dampak Blocking:** Mengunci `record_type = 3` dan tombstone pemangkasan 50 entri pada `PushMutations`/`PullDelta` di Phase 1 dan Phase 2.

### Checkpoint 4 — Strategi Resolusi Konflik Sync (OCC vs LWW)
**STATUS: DECIDED — Option B / Strict OCC (`base_version` + `ConflictResolutionSheet`)**
- **Konteks:** Saat aplikasi Web dan (nantinya) Capacitor APK offline mengedit record `APPLICATION` yang sama sebelum sync, versi server bisa berbeda.
- **Opsi:**
  - **Option A (Strict Optimistic Concurrency / OCC):** `PushMutations` membandingkan `base_version == current.version`. Jika tidak cocok, server mengembalikan `ConflictItem` berisi ciphertext terbaru server agar client mendekripsi dan meminta pengguna memilih versi lokal atau server.
  - **Option B (DIPILIH — Strict OCC di Web -> Upgradeable ke Outbox APK):** Web selalu bekerja online sehingga mengaktifkan Strict OCC (`base_version` check) sejak hari pertama; jika terjadi konflik di Web (mis. 2 tab terbuka) atau saat sync APK, client menampilkan `ConflictResolutionSheet.vue` (lihat `./FRONTEND_SPEC.md` `§5.2` & `§5.1`) dengan pilihan eksplisit **`Keep Mine`** atau **`Use Server`** serta aturan merge duplikat `IdentityGroup` berdasarkan email/username ternormalisasi, sedangkan pada Phase 5 APK ditambahkan antrean konflik terstruktur di `outbox_mutations`.
  - **Option C (Blind Last-Write-Wins / LWW via Timestamp):** Client menang jika `updated_at` lebih baru.
- **Konsekuensi Keamanan & UX (Auto-Clarity):** Option A/B dengan pemeriksaan `base_version` menjamin tidak ada mutasi kredensial yang tertimpa secara senyap.
- **Dampak Blocking:** Mengunci struktur `ConflictItem` di `sync.proto` dan logika transaksi `PushMutations` di Phase 2.

### Checkpoint 5 — Retensi Clipboard Setelah One-Tap Copy (`✓ Copied`)
**STATUS: DECIDED — Option A (Standard OS Clipboard Tanpa Auto-Clear 30s)**
- **Konteks:** Fitur utama Vault adalah tap-to-copy email, password, dan PIN.
- **Opsi:**
  - **Option A (DIPILIH — Standard OS Clipboard):** Panggil `navigator.clipboard.writeText(value)` dan biarkan di clipboard OS sampai user menyalin hal lain, tanpa timer auto-clear 30 detik.
  - **Option B (Best-Effort Auto-Clear 30 Detik saat Tab Aktif):** Timpa clipboard setelah 30 detik jika tab masih aktif.
- **Konsekuensi Keamanan & UX (Auto-Clarity):** Option A memberikan perilaku copy standar sistem operasi yang stabil di semua browser dan tidak rentan kegagalan izin clipboard di background. Pengguna perlu sadar bahwa password/PIN yang disalin tetap berada di clipboard OS (serta riwayat clipboard OS bila aktif) sampai tertimpa oleh copy berikutnya.
- **Dampak Blocking:** Mengunci implementasi composable `useVaultClipboard.ts` di Phase 3.

### Checkpoint 6 — Perilaku Penguncian Saat Pindah Tab (`visibilitychange`)
**STATUS: DECIDED — Option A (Timer 5 Menit Wall-Clock + Lock Instan Saat Tab Ditutup)**
- **Konteks:** `ORIGINAL_REQUEST.md` mewajibkan fixed 5-minute inactivity auto-lock dan lock on website close (tanpa UI setting).
- **Opsi:**
  - **Option A (DIPILIH — 5-Min Inactivity + Lock on Website Close):** Timer `AUTO_LOCK_MS = 300_000` tetap berjalan di latar belakang via timestamp `lastActivityAt`. Pindah tab sebentar (mis. untuk paste password ke halaman login Gmail/bank) **tidak** langsung mengunci vault, namun ketika tab kembali aktif (`visibilitychange`), vault langsung memeriksa `Date.now() - lastActivityAt >= 300_000` dan mengunci seketika jika sudah lewat 5 menit. Penutupan tab/browser (`pagehide` / `beforeunload`) langsung mengunci dan membersihkan seluruh RAM.
  - **Option B (Immediate Lock on `visibilitychange` Hidden):** Mengunci segera setiap kali user pindah tab.
- **Konsekuensi Keamanan & UX (Auto-Clarity):** Option A menjaga keseimbangan antara kegunaan nyata saat menyalin kredensial lintas tab dan kepastian bahwa penutupan situs atau tidur perangkat melebihi 5 menit selalu mengunci serta membersihkan memori.
- **Dampak Blocking:** Mengunci logika `useAutoLock.ts` di Phase 3 dan skenario test E2E di Phase 4.

### Checkpoint 7 — Mekanisme Autentikasi & Proteksi Bootstrap Single-User
**STATUS: DECIDED — Option A (One-Time `VAULT_BOOTSTRAP_TOKEN` + `409 Conflict` Permanen)**
- **Konteks:** Vault adalah aplikasi single-user yang di-self-host, tetapi endpoint HTTP publik tetap berisiko diserang pihak ketiga jika terbuka di internet.
- **Opsi:**
  - **Option A (DIPILIH — Env `VAULT_BOOTSTRAP_TOKEN` Satu Kali + `auth_key`):** Endpoint `POST /api/v1/vault/bootstrap` mewajibkan token rahasia dari environment server (`VAULT_BOOTSTRAP_TOKEN`) dan otomatis mati permanen (`409 Conflict`) begitu `vault_meta` terbentuk. Login selanjutnya hanya via `POST /api/v1/auth/session` (Recovery Key) atau `POST /api/v1/auth/session/prf` (WebAuthn PRF Passkey) dengan rate limiter ketat.
  - **Option B (Bootstrap Terbuka Tanpa Token):** Siapa pun yang mengakses URL pertama kali sebelum pemilik sempat membuka web dapat mengambil alih inisialisasi `vault_meta`.
- **Konsekuensi Keamanan & UX (Auto-Clarity):** Option A mencegah perampasan instance baru secara penuh tanpa menambah layar login terpisah di luar alur `RecoveryBootstrapView` dan `RecoveryUnlockView`.
- **Dampak Blocking:** Mengunci `BootstrapVaultRequest` di `vault.proto`, env config Phase 0, dan handler `BootstrapVault` di Phase 2.
