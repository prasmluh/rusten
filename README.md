# Rust Vault (Enkripsi Folder & Restore Aman)

Proyek ini berisi:
- **Core Library (`src/lib.rs`)**: Enkripsi folder per-file secara *streaming* menggunakan **XChaCha20-Poly1305** + **Argon2id** + `VaultManifest` terenkripsi + proteksi *path traversal*.
- **CLI (`src/main.rs`)**: Untuk otomatisasi via terminal Linux/CLI.
- **GitHub Actions (`.github/workflows/build-apk.yml`)**: Otomatis membungkus *source* menjadi `.zip`, mengekstraknya, mengecek *core* Rust, lalu membangun native `.so` / APK Android.

## Penggunaan CLI
```bash
# Build
cargo build --release

# Enkripsi folder
./target/release/rust-vault encrypt ./folder_asli ./vault_output "passphrase-kuat"

# Restore folder
./target/release/rust-vault restore ./vault_output ./folder_restore "passphrase-kuat"
```

## GitHub Actions
Cukup *extract* zip ini ke root repository GitHub Anda, lalu *push* ke branch `main`/`master` atau jalankan lewat tab **Actions -> workflow_dispatch**.
