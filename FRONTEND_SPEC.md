# FRONTEND_SPEC.md — Spesifikasi Frontend Vue 3.5+ & Paritas Desain Stitch (`15148398976193082903`)

Dokumen ini rancang arsitektur frontend **Vault** (R3): stack Vue modern, token visual presisi dari Stitch project `15148398976193082903` ("Vault — Minimalist Credential Manager"), pemetaan lengkap **22 screen Stitch (11 Light + 11 Dark)**, struktur komponen 3-level, alur Recovery Bridge Model A, dan batasan negatif wajib.  
Referensi lintas dokumen: `./SECURITY.md` (Model A E2EE, key hierarchy, auto-lock) · `./ARCHITECTURE.md` (kontrak Protobuf HTTP & `StorageAdapter` APK) · `./PLAN.md` (roadmap & `/grill-me`).

---

## 1. Tech Stack & Keputusan UI Library

| Layer | Pilihan Final | Alasan Teknis |
|---|---|---|
| **Framework** | **Vue `3.5+`** (`<script setup lang="ts">`, Composition API) | Reaktivitas ringan (`shallowRef` untuk key state non-reaktif, `defineModel`, reactive destructure). |
| **Build & Bundler** | **Vite `6+`**, **TypeScript `5+`** (strict mode) | HMR cepat, bundling `@bufbuild/protobuf` & WASM Argon2id bersih, CSP-friendly asset hashing. |
| **State & Utilities** | **Pinia `3+`** (atau `2.3+`), **`@vueuse/core`** | Store terpisah (`useVaultStore`, `useSessionStore`, `useThemeStore`, `useToastStore`); `@vueuse/core` untuk event listener pasif/clipboard/media query. |
| **Styling & UI** | **Tailwind CSS v4** (`@theme` custom tokens) + komponen monochrome custom | **Zero visual drift** dari Stitch. **Tolak** UI kit beropini (Vuetify, PrimeVue, NaiveUI, Element Plus) karena bawa shadow/radius/typography sendiri yang tabrak desain flat Stitch. |
| **Headless A11y (Opsional)** | **`reka-ui`** (opsional khusus `Dialog` / focus trap / `AlertDialog`) | Jika dipakai, hanya primitive headless tanpa CSS bawaan; fallback `<dialog>` native HTML + focus-trap ringan tetap sah. |
| **Protobuf & Crypto** | **`@bufbuild/protobuf` v2** + WebCrypto AES-256-GCM + Argon2id WASM | Payload biner `application/x-protobuf` sinkron 1:1 dengan Go backend (`./ARCHITECTURE.md`). |
| **Fonts & Icons** | **Manrope** (`400`, `500`, `600`) + **Material Symbols Outlined** (`100..700`) | **Self-hosted** di `public/fonts/` atau di-import via Vite (`@fontsource/manrope` + subset WOFF2 Material Symbols) — **dilarang** CDN runtime di production (`script-src 'self'`). |

### Abstraksi Platform (Web RAM-Only vs Future Capacitor APK)
UI dan Pinia store **dilarang** akses `window.localStorage`, WebCrypto mentah, atau SQLite langsung. Semua operasi lewat 2 interface TypeScript agar shell APK Phase 5 tinggal swap provider:

```ts
export interface CryptoKeyProvider {
  deriveRecoveryKeyKEK(recoveryKey: string, salt: Uint8Array): Promise<Uint8Array>;
  unwrapMasterKeyWithRecoveryKey(wrappedMk: Uint8Array, kek: Uint8Array, vaultId: string): Promise<Uint8Array>;
  isWebAuthnPrfSupported(): Promise<boolean>;
  enrollPasskeyPrf(mk: Uint8Array, vaultId: string, label?: string): Promise<PasskeyEnrollPayload>;
  unlockWithPasskeyPrf(passkeyHints: PasskeyHint[], vaultId: string): Promise<{ mk: Uint8Array; sessionToken: string }>;
  lockSessionWithPin(pin: string, mk: Uint8Array, vaultId: string): Promise<void>;
  unlockSessionWithPin(pin: string, vaultId: string): Promise<Uint8Array>;
  hasActivePinWrapper(): boolean;
  wipeAll(): void; // Zero Uint8Array (.fill(0)) + buang wrapper RAM
}

export interface StorageAdapter {
  readonly mode: 'web-ram' | 'capacitor-sqlite';
  getThemePreference(): 'light' | 'dark' | null; // Satu-satunya preference UI non-sensitif
  setThemePreference(theme: 'light' | 'dark'): void;
  loadEncryptedCache?(identityBlindIndex?: Uint8Array): Promise<EncryptedRecord[]>;
  saveEncryptedRecords?(records: EncryptedRecord[]): Promise<void>;
  getSyncCursor?(): Promise<bigint>;
  setSyncCursor?(syncVersion: bigint): Promise<void>;
  clearAllLocal(): Promise<void>;
}
```

> **Peringatan:**
> Pada implementasi Web (`web-ram`), `StorageAdapter` hanya diizinkan menyimpan preferensi tema (`light`/`dark`) yang bersifat non-sensitif. Semua key kriptografi (`MK`, `K_enc`, `K_idx`, `ram_wrapped_mk`), credential hasil dekripsi, dan riwayat perubahan wajib berada hanya di RAM (`Uint8Array` dan state memori) dan harus dibersihkan saat sesi terkunci atau tab ditutup. Menyimpan `MK` atau `MK` yang dibungkus PIN 6 digit ke `localStorage`, `sessionStorage`, atau `IndexedDB` di browser dilarang keras karena membuka celah brute-force offline ($10^6$ kombinasi) apabila penyimpanan lokal terekspos melalui XSS atau akses perangkat.

---

## 2. Stitch Design System Tokens (1:1 Parity)

Sumber: Stitch Design System `assets/canvas_node_node_4726700202121240759` ("Vault — Design System"). Polaritas strict monochrome; **muted red (`#B83B3B` Light / `#E06C6C` Dark) hanya untuk aksi destruktif dan error PIN**.

### 2.1 Palet Warna (Light & Dark)

| Token | Light Mode | Dark Mode | Penggunaan |
|---|---|---|---|
| `background` / `surface` | `#FFFFFF` | `#131313` | Kanvas utama halaman & sheet |
| `on-background` / `on-surface` | `#141414` | `#FFFFFF` | Teks utama, judul, nilai credential |
| `primary` | `#141414` | `#FFFFFF` | Primary button, `+` FAB, focus border, dot aktif |
| `on-primary` | `#FFFFFF` | `#131313` | Teks/ikon di atas `primary` |
| `primary-container` | `#F2F2F2` | `#242424` | Container highlight netral |
| `on-primary-container` | `#141414` | `#FFFFFF` | Konten di `primary-container` |
| `secondary` / `on-surface-variant` | `#666666` | `#9E9E9E` / `#9A9A9A` | Label field, email subtitle, timestamp |
| `secondary-container` | `#F5F5F5` | `#1E1E1E` | Surface pill/button sekunder |
| `on-secondary-container` | `#4A4A4A` | `#D4D4D4` | Teks pada `secondary-container` |
| `surface-container-lowest` | `#FFFFFF` | `#0E0E0E` | Lapisan terdalam |
| `surface-container-low` | `#F9F9F9` | `#1A1A1A` | Background input search / text field |
| `surface-container` | `#F2F2F2` | `#222222` | Hover button icon / numpad press |
| `surface-container-high` | `#EAEAEA` | `#2C2C2C` | Active state / drag highlight |
| `outline` | `#8A8A8A` | `#737373` | Border dot PIN kosong |
| `outline-variant` | `#E6E6E6` | `#262626` | Hairline divider `1px` & border input |
| `inverse-surface` | `#141414` | `#FFFFFF` | Background toast pill (`✓ Copied`) |
| `inverse-on-surface` | `#FFFFFF` | `#131313` | Teks toast pill |
| `error` | `#B83B3B` | `#E06C6C` | **Hanya** delete icon/button, `Clear` history, wrong-PIN dots/text |
| `on-error` | `#FFFFFF` | `#1A0505` | Teks di atas `error` solid (`Delete ...` modal button) |
| `error-container` | `#FDF2F2` | `#2E1515` | Hover subtle tombol destruktif |
| `on-error-container` | `#8F2626` | `#F5B8B8` | Teks di atas `error-container` |
| `scrim` | `#000000` | `#000000` | Backdrop modal/sheet (`40%` Light / `60%` Dark) |

### 2.2 Typography Scale, Spacing, Radii & Motion

- **Font Family:** `Manrope` (weights `400`, `500`, `600`) untuk seluruh teks; ikon **Material Symbols Outlined** (`font-variation-settings: 'FILL' 0, 'wght' 400, 'GRAD' 0, 'opsz' 24`).
- **Numeric Features:** `font-variant-numeric: tabular-nums` (`font-feature-settings: "tnum"`) **wajib** pada `credential-value`, `pin-value`, `numpad-key`, dan timestamp Change History.

| Role Token | Size / Line | Weight | Tracking | Feature | Target UI |
|---|---|---|---|---|---|
| `headline-lg` | `24px / 32px` | `600` | `-0.02em` | — | Wordmark `Vault` |
| `headline-md` | `20px / 28px` | `500` | `-0.01em` | — | `Enter PIN`, `Create Security PIN (1/2)`, `Edit Mode` |
| `title-md` | `16px / 24px` | `500` | `0em` | — | Judul sheet (`Add Credential`, `Change History`, `Delete {Name}?`) |
| `body-lg` | `15px / 22px` | `400` | `0em` | — | Nama aplikasi (`Gmail`, `GitHub`) |
| `body-md` | `14px / 20px` | `400` | `0em` | — | Input text, pesan konfirmasi, search |
| `label-md` | `13px / 18px` | `400` | `0.01em` | — | Email/username header grup, label field, button text |
| `label-sm` | `12px / 16px` | `400` | `0.01em` | — | Counter (`3 apps`, `24 recent changes`), timestamp, catatan auto-lock |
| `credential-value` | `14px / 20px` | `500` | `0.03em` | `tnum` | Nilai Password plaintext |
| `pin-value` | `14px / 20px` | `600` | `0.03em` | `tnum` | Nilai custom PIN (`123456`) |
| `numpad-key` | `24px / 32px` | `400` | `0em` | `tnum` | Tombol angka `0-9` pada PIN Lock / Setup |

**Spacing & Radii:** `xs: 4px`, `sm: 8px`, `md: 12px`, `lg: 16px`, `xl: 20px`, `2xl: 24px`, `group-gap: 36px`, `section-gap: 40px`, `page-margin: 20px` · Radii `sm: 6px`, `DEFAULT: 10px`, `md: 12px`, `lg: 16px`, `sheet: 20px` (top corners bottom sheet), `full: 9999px`.  
**Motion:** `tap-feedback: 100ms ease-out` · `sheet-enter: 250ms cubic-bezier(0.2, 0, 0, 1)` · `sheet-exit: 180ms cubic-bezier(0.3, 0, 1, 1)` · `shake-error: 320ms cubic-bezier(0.36, 0.07, 0.19, 0.97)` (dot error clear `400ms`) · toast fade `1500ms`.

### 2.3 Tailwind CSS v4 `@theme` Specification

```css
@import "tailwindcss";

@custom-variant dark (&:where(.dark, .dark *));

@theme {
  --font-sans: "Manrope", system-ui, -apple-system, sans-serif;

  /* Light defaults (override in .dark via CSS custom properties) */
  --color-surface: var(--v-surface);
  --color-on-surface: var(--v-on-surface);
  --color-on-surface-variant: var(--v-on-surface-variant);
  --color-primary: var(--v-primary);
  --color-on-primary: var(--v-on-primary);
  --color-primary-container: var(--v-primary-container);
  --color-secondary-container: var(--v-secondary-container);
  --color-on-secondary-container: var(--v-on-secondary-container);
  --color-surface-container-lowest: var(--v-surface-container-lowest);
  --color-surface-container-low: var(--v-surface-container-low);
  --color-surface-container: var(--v-surface-container);
  --color-surface-container-high: var(--v-surface-container-high);
  --color-outline: var(--v-outline);
  --color-outline-variant: var(--v-outline-variant);
  --color-inverse-surface: var(--v-inverse-surface);
  --color-inverse-on-surface: var(--v-inverse-on-surface);
  --color-error: var(--v-error);
  --color-on-error: var(--v-on-error);
  --color-error-container: var(--v-error-container);
  --color-on-error-container: var(--v-on-error-container);
  --color-scrim: #000000;

  --spacing-page-margin: 20px;
  --spacing-group-gap: 36px;
  --spacing-section-gap: 40px;

  --radius-sm: 6px;
  --radius-DEFAULT: 10px;
  --radius-md: 12px;
  --radius-lg: 16px;
  --radius-sheet: 20px;
}
```

---

## 3. Aturan Layout Override (`>430px` Centered Column)

Mockup Stitch digambar pada frame `390px` / `max-w-[375px]`. Spesifikasi produksi **wajib override** ke kolom terpusat sedikit lebih lebar dari `430px`:

- **Shell utama:** `<div class="min-h-screen bg-surface text-on-surface"><main class="max-w-[480px] mx-auto min-h-screen px-page-margin relative flex flex-col">...</main></div>` — **bukan** fixed `375px` atau `430px`.
- **Constrained `+` FAB:** Anchor di kanan-bawah dalam kolom `480px` (`sticky` atau wrapper `fixed inset-x-0 bottom-6 pointer-events-none` berisi `<div class="max-w-[480px] mx-auto px-page-margin flex justify-end">` + button `pointer-events-auto w-14 h-14 rounded-full`). Pada desktop lebar, FAB tidak melayang ke pojok kanan monitor.
- **Constrained Bottom Sheets & Modals:** Wrapper overlay `fixed inset-0 flex items-end justify-center` (bottom sheet `w-full max-w-[480px] max-h-[85vh] rounded-t-sheet`) atau `items-center` (alert dialog `w-full max-w-[440px] mx-4`).
- **Toast Pill (`✓ Copied`, `1500ms`):** Centered bottom `fixed bottom-20 left-1/2 -translate-x-1/2` (atau `bottom-6` saat FAB tertutup sheet), `rounded-full bg-inverse-surface text-inverse-on-surface px-4 py-2`.

---

## 4. Pemetaan Lengkap 22 Screen Stitch + Recovery Bridge

### 4.1 Tabel Inventaris 22 Screen (11 Light + 11 Dark)

| # | Alur / State | Stitch Light (`title` & `node_*`) | Stitch Dark (`title` & `node_*`) | Komponen Vue & State |
|---|---|---|---|---|
| 1 | Home (View Mode) | `Vault — Credential Manager` (`node_3364642600009227817`) | `Vault — Credential Manager (Dark)` (`node_16794304655038213631`) | `HomeView.vue` (`mode='view'`): Header (`Vault`, theme toggle `light_mode`/`dark_mode`, `history`, `key`, `Edit`), Search bar, daftar 3-level always-expanded, tap-to-copy row, toast `✓ Copied`, `+` FAB. |
| 2 | PIN Lock Screen | `Vault — PIN Lock Screen` (`node_11747568606029541576`) | `Vault — PIN Lock Screen (Dark)` (`node_5764301078776701013`) | `PinLockOverlay.vue` (`state='idle'`): Theme toggle kanan-atas, heading `Enter PIN` / subtitle `Unlock Vault`, 6 dot indikator, numpad borderless thumb-zone (`0-9`, `backspace`) + link fallback `Use Passkey / Recovery Key`. |
| 3 | Wrong PIN Error | `Vault — Wrong PIN Error` (`node_2396034647387328361`) | `Vault — Wrong PIN Error (Dark)` (`node_6442315558167751203`) | `PinLockOverlay.vue` (`state='error'`): 6 dot warna `error` (`#B83B3B`/`#E06C6C`), teks `Incorrect PIN. Try again`, animasi `animate-shake` (`320ms`), auto-clear dot `400ms`, counter gagal RAM (maks 5x). |
| 4 | First-Time PIN Setup | `Vault — First-Time PIN Setup` (`node_7486389619722991266`) | `Vault — First-Time PIN Setup (Dark)` (`node_3139256096733503255`) | `PinSetupModal.vue`: Step 1 `Create Security PIN (1/2)` -> Step 2 `Confirm Security PIN (2/2)`, 6-dot numpad, note `"Auto-locks automatically after 5 minutes of inactivity."` |
| 5 | Add / Edit Credential | `Vault — Bottom Sheet Add Credential` (`node_16075047248465789699`) | `Vault — Bottom Sheet Add Credential (Dark)` (`node_4462719307208655944`) | `CredentialFormSheet.vue`: `Email / Username` combobox + saran grup existing, `Application Name`, `Password (Optional)` plaintext `type="text"`, daftar dinamis `PINs` (`label` + `value`) + `+ Add PIN`, tombol `Save`, dan saat edit tombol muted-red `Delete Application`. |
| 6 | Edit Mode & Reorder | `Vault — Edit Mode` (`node_2368254794886652244`) | `Vault — Edit Mode (Dark)` (`node_972169064322023170`) | `HomeView.vue` (`mode='edit'`) + `EditIdentitySheet.vue`: Header `Edit Mode` + `Done`, toolbar `Reorder Groups` + `Lock`, ikon grup (`drag_handle`, `edit` -> buka `Edit Email / Username`, `close` -> konfirmasi hapus grup), ikon app (`edit`, `close`), serta mode auto-collapse Reorder Groups (`drag_handle`, `arrow_upward`, `arrow_downward`). |
| 7 | Change PIN Sheet | `Vault — Bottom Sheet Change PIN` (`node_18340660173844106298`) | `Vault — Bottom Sheet Change PIN (Dark)` (`node_3139256096733500783`) | `ChangePinSheet.vue`: `Step 1 of 3` (`Enter Current PIN`) -> `Step 2 of 3` (`New PIN`) -> `Step 3 of 3` (`Confirm New PIN`), footer `"5-minute inactivity auto-lock remains unchanged."`, toast `✓ PIN updated`. |
| 8 | Empty State | `Vault — Empty State` (`node_16612814561323353318`) | `Vault — Empty State (Dark)` (`node_12796047661696505676`) | `EmptyVaultState.vue`: Judul `No credentials saved yet`, subtitle `"Group your apps, passwords, and PINs by email or username."`, primary button `+ Add First Credential`. |
| 9 | Search Results | `Vault — Search Results` (`node_7746019126762706893`) | `Vault — Search Results (Dark)` (`node_13378773021441835913`) | `HomeView.vue` (`searchQuery.length > 0`): Filter real-time lintas identity, nama app, password, label PIN, dan nilai PIN; label status `N matching apps across M groups`, tombol clear `close` di kanan input, plus state kosong `No matching credentials found`. |
| 10 | Change History Sheet | `Vault — Change History` (`node_18182919355013824928`) | `Vault — Change History (Dark)` (`node_14991769002625748419`) | `HistorySheet.vue`: Maksimal 50 entri terbaru, subheader `N recent changes` + tombol muted-red `Clear`, list 2-baris (`action`, `title`, `detail`, `time` `tabular-nums`), empty state `No changes recorded yet`. |
| 11 | Delete Confirmation | `Vault — Delete Confirmation` (`node_14419931482550115999`) | `Vault — Delete Confirmation (Dark)` (`node_10509631322534337331`) | `DeleteConfirmSheet.vue` (`role="alertdialog"`): Judul `Delete {Name}?`, peringatan permanen, tombol full-width `bg-error text-on-error` (`Delete Application` / `Delete Group` / `Clear History`) + tombol `Cancel`. |

### 4.2 Komponen Recovery Bridge Model A (WebAuthn PRF Passkey + Recovery Key)
Karena browser **tidak** menyimpan `MK` atau PIN-wrapped `MK` setelah tab/browser ditutup (`./SECURITY.md`), 3 view/state bridge berikut wajib memakai token Stitch identik (`max-w-[480px]`, `#FFFFFF`/`#131313`, `Manrope`, `#B83B3B`/`#E06C6C` hanya untuk error):

1. **`RecoveryBootstrapView.vue`** (saat `GET /api/v1/vault/meta` mengembalikan `is_bootstrapped == false`):
   - Generate & tampilkan **256-bit Recovery Key** (RFC 4648 uppercase Base32 blok 4 karakter, 52 chars no-pad; tombol Copy + checkbox wajib `"I have saved my Recovery Key"`), input `Setup Bootstrap Token` (`VAULT_BOOTSTRAP_TOKEN`), serta langkah opsional langsung **`Enable Passkey Unlock`** (WebAuthn PRF) setelah bootstrap sukses.
   - Footer warning jelas: `"Recovery Key cannot be reset. Losing it means permanent data loss."`
   - Primary button `Create Vault` -> memicu alur kripto Model A -> opsional `Enable Passkey Unlock` -> masuk `PinSetupModal.vue` (`Create Security PIN (1/2)`).
2. **`RecoveryUnlockView.vue`** (saat Web cold-start / setelah tab reload / setelah 5x salah PIN):
   - Heading `Unlock Vault` (`headline-md`), wordmark `Vault`, toggle theme kanan-atas.
   - Primary button **`Unlock with Passkey`** (ditampilkan saat `passkey_hints.length > 0` & browser mendukung WebAuthn `prf`).
   - Fallback input **`Unlock with Recovery Key`** (Base32 / 24-word) + tombol `Unlock`.
   - Error autentikasi/dekripsi memakai warna `error` (`#B83B3B` / `#E06C6C`) + teks singkat `"Invalid Recovery Key"` / `"Passkey unlock failed"`.
   - Setelah `MK` berhasil di-unwrap ke RAM dan `PullDelta` selesai, client otomatis mengarahkan pengguna ke `PinSetupModal.vue` (`Create Security PIN (1/2) -> (2/2)`) untuk mempersenjatai PIN sesi ephemeral (`ram_wrapped_mk`) agar auto-lock 5 menit dan tombol `Lock` dapat dibuka kembali dengan PIN 6 digit selama sesi berjalan.
   - **Defensive Fallback (`hasActivePinWrapper() == false`):** Jika user membatalkan setup PIN sementara atau wrapper PIN belum terbentuk saat auto-lock 5 menit / tombol `Lock` dipicu, sistem wajib memanggil `wipeAll()` pada `MK` di RAM dan mengarahkan ke `RecoveryUnlockView.vue`; sementara tombol `key` di header `HomeView.vue` membuka `PinSetupModal.vue` (jika belum ada PIN sesi) atau `ChangePinSheet.vue` (jika PIN sesi sudah aktif).
3. **Escape & 5-Attempt Wipe di `PinLockOverlay.vue`**:
   - Tautan subtle di bawah numpad: `Use Passkey / Recovery Key` (`label-md`, `text-on-surface-variant`) untuk berpindah manual ke `RecoveryUnlockView.vue` (memanggil `wipeAll()` dan `POST /api/v1/auth/logout`).
   - Pada kegagalan PIN ke-5 berturut-turut, UI menampilkan pesan error dan memaksa redirect ke `RecoveryUnlockView.vue` (detail penuh pada bagian Auto-Clarity Section 6).

---

## 5. Hierarki 3-Level, Arsitektur Komponen & State Flow

### 5.1 Pohon Komponen (`src/`)

```text
src/
├── App.vue                         # Root shell max-w-[480px] mx-auto + Toast + Auto-Lock watcher
├── components/
│   ├── layout/
│   │   ├── VaultHeader.vue         # View Mode vs Edit Mode header bar
│   │   └── FloatingAddButton.vue   # Constrained '+' FAB di kolom 480px
│   ├── vault/
│   │   ├── SearchBar.vue           # Input search + clear 'close' + match summary
│   │   ├── IdentityGroupList.vue   # Level 1 loop (gap-group-gap = 36px) + drag reorder mode
│   │   ├── ApplicationItem.vue     # Level 2 app title + Level 3 rows (Password + 0..N PINs)
│   │   └── EmptyVaultState.vue     # Empty state + '+ Add First Credential'
│   ├── auth/
│   │   ├── RecoveryBootstrapView.vue
│   │   ├── RecoveryUnlockView.vue
│   │   ├── PinLockOverlay.vue      # Lock Screen + Wrong PIN + 5-attempt wipe
│   │   ├── PinSetupModal.vue       # Create Security PIN (1/2) -> (2/2)
│   │   └── PinNumpad.vue           # Shared borderless 0-9 + backspace (tabular-nums)
│   └── sheets/
│       ├── CredentialFormSheet.vue    # Add / Edit Application + dynamic PIN rows
│       ├── EditIdentitySheet.vue      # Edit Email / Username bottom sheet
│       ├── HistorySheet.vue           # Change History (max 50 + Clear)
│       ├── ChangePinSheet.vue         # 3-step Change PIN sheet
│       ├── ConflictResolutionSheet.vue # OCC conflict ('Keep Mine' / 'Use Server') + duplicate group merge
│       └── DeleteConfirmSheet.vue     # AlertDialog Delete {Name}?
├── stores/                         # Pinia: session, vault, history, theme, toast
└── services/                       # cryptoEngine, protoClient, storageAdapter, syncEngine
```

### 5.2 Model Data 3-Level di Memori (Unlocked State)

1. **Level 1 — `IdentityGroup`** (`record_type = 1`): `id` (UUID), `identity` (email/username string), `sortOrder` (fractional string/number terautentikasi di dalam ciphertext), `version` (OCC).
2. **Level 2 — `ApplicationEntry`** (`record_type = 2`): `id` (UUID), `parentId` (`IdentityGroup.id`, ikut diautentikasi di dalam ciphertext), `appName` (`string`), `sortOrder`, `version`.
3. **Level 3 — Secrets di dalam `ApplicationEntry`**:
   - `password?: string` (opsional, **ditampilkan plaintext tanpa masking**).
   - `pins: Array<{ id: string; label: string; value: string }>` (`0..N` custom PIN per aplikasi, mis. `"PIN ATM"`, `"PIN M-Banking"`, `"PIN Gmail"`, seluruh `value` tampil dengan `font-pin text-pin-value tabular-nums`).
4. **Always-Expanded & Tap-to-Copy (`useVaultClipboard.ts` — Checkpoint #5 Option A):**
   - Pada View Mode, semua grup dan aplikasi selalu terbuka (zero accordion click untuk melihat credential).
   - Tap pada **email/username**, **password**, atau **nilai PIN** menyalin string memakai **Standard OS Clipboard** (`navigator.clipboard.writeText(value)`) dan memicu `Toast` pill `✓ Copied` selama `1500ms`. **Tanpa** timer auto-clear 30 detik.
5. **Change History (`record_type = 3` atau log lokal sesuai keputusan `/grill-me`):**
   - Maksimal `50` entri terbaru (`ADD`, `EDIT`, `DELETE`, `REORDER`, `PIN_CHANGE`) dengan timestamp `tabular-nums`.
   - Tombol `Clear` (muted red) membuka `DeleteConfirmSheet.vue` terlebih dahulu sebelum menghapus seluruh riwayat.
6. **Sync Conflict & Duplicate Group Resolution (`ConflictResolutionSheet.vue`):**
   - Menggunakan token bottom sheet Stitch identik (`max-w-[480px]`, `max-h-[85vh]`, `rounded-t-sheet`, `bg-surface`, `text-on-surface`, border `outline-variant`) tanpa menambah warna aksen baru.
   - Saat `PushMutations` mengembalikan `ConflictItem` (OCC `base_version != current.version`), client mendekripsi versi server dan menampilkan perbandingan per record dengan aksi **`Keep Mine`** (re-push dengan `base_version` server terbaru) atau **`Use Server`** (terapkan state server).
   - **Duplicate `IdentityGroup` Merge Rule:** Jika sync multi-perangkat/multi-tab menghasilkan dua `IdentityGroup` aktif dengan `normalize(identity)` identik, sheet/engine menggabungkan seluruh `ApplicationEntry` anak ke grup induk kanonik berdasarkan `normalize(identity)` dan memicu re-encrypt + tombstone atomik pada grup duplikat dalam satu batch `PushMutations`.

---

## 6. Bagian Kritis (Auto-Clarity — Bahasa Indonesia Penuh)

### 6.1 Invarian Keamanan UI (Wajib Dipatuhi Tanpa Pengecualian)

> **Peringatan:**
> Seluruh invarian keamanan antarmuka di bawah ini bersifat mutlak. Pengembang dilarang keras menambahkan tombol toggle, menu pengaturan, atau penyimpanan lokal yang melanggar aturan ini demi kenyamanan UX sementara.

1. **Zero Masking Saat Vault Terbuka:** Setelah pengguna berhasil membuka kunci Vault, semua nilai password dan PIN custom harus ditampilkan dalam bentuk teks terang (plaintext). Form input password pada `CredentialFormSheet.vue` harus menggunakan `type="text"` dengan atribut keamanan `autocomplete="off"`, `autocorrect="off"`, `autocapitalize="off"`, dan `spellcheck="false"`. Tidak boleh ada titik masking (`••••`) ataupun tombol ikon mata untuk menyembunyikan/menampilkan teks di mana pun dalam aplikasi. Sebagai mitigasi risiko shoulder-surfing, antarmuka tetap menjaga kontras monokrom yang tenang, menyediakan tombol `Lock` cepat pada Edit Mode, serta mengandalkan penguncian otomatis 5 menit.
2. **Timer Penguncian Otomatis Tetap 5 Menit dan Penguncian Saat Penutupan Halaman:** Konstanta `AUTO_LOCK_MS = 300_000` (5 menit) dikunci langsung di dalam kode dan tidak memiliki opsi pengaturan atau toggle di antarmuka pengguna. Pelacakan aktivitas mendengarkan event `pointerdown`, `keydown`, `input`, `scroll`, dan `touchstart`. Untuk menangkal timer yang di-throttle maupun kondisi desktop OS sleep saat tab masih berada di foreground, sistem menjalankan pemeriksaan wall-clock drift (`Date.now() - lastActivityAt >= 300_000`) melalui `setInterval(..., 15_000)`, listener `visibilitychange`, dan listener `window` `focus` sehingga vault langsung terkunci seketika saat perangkat bangun dari sleep. Selain itu, event `pagehide` dan `beforeunload` wajib langsung memanggil `wipeAll()`, mengosongkan seluruh buffer `Uint8Array` dan state Pinia di memori, serta mengirim sinyal logout terbaik menggunakan `fetch('/api/v1/auth/logout', { method: 'POST', keepalive: true, headers: { Authorization: `Bearer ${sessionToken}` } })` (karena `navigator.sendBeacon` tidak mendukung custom header `Authorization: Bearer`).
3. **Perlindungan XSS & Kebersihan DOM:** Seluruh nilai rahasia yang telah didekripsi hanya boleh dirender melalui interpolasi teks standar Vue (`{{ value }}`). Penggunaan `v-html`, `innerHTML`, atau injeksi template dinamis dengan data vault dilarang keras.

### 6.2 Alur Multi-Langkah Kritis (Onboarding, Cold-Start PIN, Change PIN, & Atomic Rename/Move)

#### 6.2.1 Alur Onboarding Model A (`RecoveryBootstrapView` -> `Passkey PRF (Opsional)` -> `PinSetupModal` -> `Sync`)
1. Client memanggil `GET /api/v1/vault/meta` dan mendeteksi `is_bootstrapped == false`.
2. Client membangkitkan **256-bit Recovery Key** (Base32 blok 4 karakter / opsional 24-word), menampilkannya di `RecoveryBootstrapView.vue` dengan checkbox konfirmasi wajib `"I have saved my Recovery Key"`, lalu membangkitkan `MK` 256-bit acak (`crypto.getRandomValues`) dan `recovery_salt` 128-bit acak.
3. Client menurunkan `KEK_recovery` menggunakan Argon2id WASM (`m=65536`, `t=3`, `p=1`), menurunkan `auth_key` melalui HKDF-SHA256, membungkus `MK` dengan AES-256-GCM (AAD `v1:meta:<vault_id>:mk_recovery`) menjadi `wrapped_mk_recovery`, dan mengirimnya ke `POST /api/v1/vault/bootstrap` bersama token bootstrap satu kali pakai.
4. Server merespons dengan `BootstrapVaultResponse` berisi `{ vault_id, latest_sync_version, session_token, expires_at_unix }`. Seluruh record `vault_records` yang dienkripsi dan didekripsi memakai AAD kanonik `v1:<record_type>:<uuid>:<aad_version>:<active|deleted>` serta payload terenkripsi untuk memverifikasi status `is_deleted` agar server tidak dapat memanipulasi flag hapus tanpa gagal tag GCM.
5. Setelah `BootstrapVaultResponse` diterima, bila browser mendukung WebAuthn `prf`, UI menawarkan langkah opsional `Enable Passkey Unlock` (`POST /api/v1/auth/passkey/enroll`).
6. Aplikasi langsung membuka `PinSetupModal.vue` (`Create Security PIN (1/2)` -> `Confirm Security PIN (2/2)`).
7. Setelah PIN 6 digit dikonfirmasi, client membungkus `MK` di dalam RAM saja (`ram_wrapped_mk` via Argon2id `m=16384, t=2, p=1` + AES-256-GCM, AAD `v1:ram_pin:<vault_id>`), membuka `HomeView.vue` (atau `EmptyVaultState.vue`), dan memulai siklus `AUTO_LOCK_MS = 300_000`.

#### 6.2.2 Alur Cold-Start Unlock (Passkey PRF / Recovery Key) -> Session PIN Arming & Fallback
1. Saat browser dibuka baru atau di-reload (`hasActivePinWrapper() == false`), pengguna masuk ke `RecoveryUnlockView.vue`: memilih **`Unlock with Passkey`** (bila `passkey_hints.length > 0` & browser mendukung WebAuthn PRF -> `POST /api/v1/auth/session/prf`) atau fallback **`Unlock with Recovery Key`** (`POST /api/v1/auth/session`), lalu melakukan unwrap `MK` ke RAM.
2. Client menarik dan mendekripsi delta record (`PullDelta`, memverifikasi AAD `v1:<record_type>:<uuid>:<aad_version>:<active|deleted>` dan status `is_deleted`), lalu otomatis mengarahkan pengguna ke `PinSetupModal.vue` (`Create Security PIN (1/2)` -> `Confirm Security PIN (2/2)`) untuk membentuk `ram_wrapped_mk` sesi berjalan.
3. **Fallback Defensif:** Apabila `hasActivePinWrapper()` masih bernilai `false` (misalnya setup PIN sesi dibatalkan) ketika timer auto-lock 5 menit habis atau tombol `Lock` ditekan, aplikasi wajib langsung memanggil `wipeAll()` untuk menghapus `MK` dari RAM dan mengarahkan pengguna kembali ke `RecoveryUnlockView.vue`. Di sisi lain, ikon `key` pada header `HomeView.vue` secara adaptif membuka `PinSetupModal.vue` jika `hasActivePinWrapper() == false`, atau membuka `ChangePinSheet.vue` jika PIN sesi sudah aktif.

#### 6.2.3 Alur 3 Langkah Ganti PIN Sesi (`ChangePinSheet.vue`)
1. **Step 1 of 3 (`Enter Current PIN`):** Client memverifikasi PIN saat ini terhadap `ram_wrapped_mk` di memori (dengan backoff eksponensial yang sama jika salah).
2. **Step 2 of 3 (`New PIN`):** Pengguna mengetik 6 digit PIN baru pada numpad tanpa meninggalkan sheet.
3. **Step 3 of 3 (`Confirm New PIN`):** Jika cocok dengan Step 2, client membangkitkan `ram_pin_salt` baru, menurunkan `KEK_pin_ram` baru, membungkus ulang `MK` menjadi `ram_wrapped_mk` baru di RAM, menghapus buffer PIN lama, menutup sheet, dan menampilkan toast `✓ PIN updated`. Jika Step 3 tidak cocok, dot berkedip merah (`error`) dengan animasi `shake` 320ms dan kembali ke Step 2.

#### 6.2.4 Alur Atomik Rename Identity Group atau Pindah Aplikasi Antar Grup
1. Pengguna mengubah email/username di `EditIdentitySheet.vue` atau memindahkan `ApplicationEntry` ke `IdentityGroup` lain di `CredentialFormSheet.vue`.
2. Client menghitung `identity_blind_index` baru (`HMAC-SHA256(K_idx, normalize(identity))`), memperbarui `parent_id` serta `identity` di dalam payload plaintext, lalu mengenkripsi ulang `IDENTITY_GROUP` yang diubah beserta **seluruh** `APPLICATION` anak menggunakan nonce 96-bit baru (`K_enc`) dan AAD `v1:<record_type>:<uuid>:<aad_version>:active`.
3. Client mengirimkan seluruh record yang diperbarui dalam satu batch `PushMutations` agar `identity_blind_index` di server tetap konsisten antara grup induk dan aplikasi anaknya.

### 6.3 Alur Destruktif Irreversibel

> **Peringatan:**
> Semua operasi penghapusan data maupun reset kunci di bawah ini bersifat permanen dan tidak dapat dibatalkan setelah dieksekusi.

1. **Hapus Aplikasi atau Grup (`DeleteConfirmSheet.vue` -> `Delete {Name}?`):**
   1. Pengguna menekan `Delete Application` di `CredentialFormSheet.vue` atau ikon `close` pada baris di Edit Mode.
   2. `DeleteConfirmSheet.vue` (`role="alertdialog"`) muncul dan menjelaskan bahwa aplikasi (atau grup beserta **seluruh** aplikasi di dalamnya) akan dihapus permanen.
   3. Jika pengguna menekan tombol destruktif (`bg-error text-on-error`), client mengirim mutasi tombstone (`is_deleted = true`) untuk aplikasi tersebut — atau secara atomik untuk grup induk **beserta seluruh aplikasi anaknya** dalam satu batch `PushMutations` — lalu mencatat entri di Change History dan memperbarui UI.
2. **Bersihkan Riwayat (`HistorySheet.vue` -> `Clear`):**
   1. Menekan tombol `Clear` membuka `DeleteConfirmSheet.vue` dengan konfirmasi eksplisit agar riwayat tidak terhapus karena salah sentuh.
   2. Setelah dikonfirmasi, seluruh catatan riwayat (maksimal 50 entri) dihapus permanen dan layar beralih ke `No changes recorded yet`.
3. **Kegagalan PIN 5 Kali Berturut-turut (`PinLockOverlay.vue`):**
   1. Setiap percobaan PIN salah di sesi berjalan menambah penghitung RAM (`failedAttempts`) dan menerapkan jeda backoff eksponensial (mis. `0s -> 1s -> 2s -> 5s -> wipe`).
   2. Pada kegagalan ke-5, sistem langsung menampilkan pesan error merah (`"Too many failed attempts. Unlock with Passkey or Recovery Key."`), memanggil `wipeAll()` untuk menghancurkan `ram_wrapped_mk`, `MK`, `K_enc`, `K_idx`, dan seluruh state Pinia di memori, memanggil `POST /api/v1/auth/logout`, lalu mengarahkan pengguna secara paksa ke `RecoveryUnlockView.vue`.

---

## 7. Negative Constraints (Larangan Eksplisit)

Implementor **wajib menolak** penambahan fitur atau pola berikut di fase mana pun:
- **DILARANG** menampilkan masking `••••` pada password atau PIN custom ketika Vault dalam keadaan terbuka (unlocked).
- **DILARANG** menambahkan tombol eye / mask / reveal toggle pada baris credential maupun form input password.
- **DILARANG** menambahkan pengaturan durasi auto-lock (dropdown, slider, atau toggle `Never lock`) di UI.
- **DILARANG** menyimpan `MK`, `K_enc`, `K_idx`, `ram_wrapped_mk`, atau PIN di `localStorage`, `sessionStorage`, `IndexedDB`, atau cookie pada build Web.
- **DILARANG** menggunakan warna aksen selain palet monochrome Stitch (kecuali `#B83B3B` / `#E06C6C` khusus destruktif & error PIN).
- **DILARANG** mengunci lebar viewport Web di `375px` atau `430px` (wajib `max-w-[480px] mx-auto`).
- **DILARANG** memuat font Manrope atau Material Symbols dari Google Fonts CDN saat runtime di production build (wajib self-hosted).
