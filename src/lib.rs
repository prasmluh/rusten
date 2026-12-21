use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{
        stream::{DecryptorBE32, EncryptorBE32},
        KeyInit, OsRng,
    },
    XChaCha20Poly1305,
};
use generic_array::{typenum::U19, GenericArray};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};
use thiserror::Error;
use zeroize::Zeroize;

const MAGIC: &[u8; 8] = b"RKVAULT1";
const CHUNK_SIZE: usize = 64 * 1024;

fn stream_nonce(bytes: &[u8]) -> &GenericArray<u8, U19> {
    GenericArray::<u8, U19>::from_slice(&bytes[..19])
}

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Format vault tidak valid")]
    InvalidFormat,
    #[error("Passphrase salah atau data rusak/terubah")]
    AuthFailed,
    #[error("Kripto error")]
    Crypto,
    #[error("Serialisasi error")]
    Codec,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct VaultManifest {
    pub entries: Vec<ManifestEntry>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct ManifestEntry {
    pub relative_path: String,
    pub blob_name: String,
    pub original_size: u64,
}

fn derive_kek(passphrase: &str, salt: &[u8; 16]) -> Result<[u8; 32], VaultError> {
    let params = Params::new(64 * 1024, 3, 1, Some(32)).map_err(|_| VaultError::Crypto)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut kek = [0u8; 32];
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut kek)
        .map_err(|_| VaultError::Crypto)?;
    Ok(kek)
}

fn collect_files(
    root: &Path,
    current: &Path,
    out: &mut Vec<(PathBuf, String)>,
) -> Result<(), VaultError> {
    for entry in fs::read_dir(current)? {
        let entry = entry?;
        let path = entry.path();
        let rel = path
            .strip_prefix(root)
            .map_err(|_| VaultError::InvalidFormat)?;
        let rel_path = rel.to_string_lossy().replace('\\', "/");
        if path.is_dir() {
            collect_files(root, &path, out)?;
        } else if path.is_file() {
            out.push((path, rel_path));
        }
    }
    Ok(())
}

pub fn encrypt_folder(src_dir: &Path, vault_dir: &Path, passphrase: &str) -> Result<usize, VaultError> {
    fs::create_dir_all(vault_dir)?;
    let blobs_dir = vault_dir.join("blobs");
    fs::create_dir_all(&blobs_dir)?;

    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let mut kek = derive_kek(passphrase, &salt)?;

    let mut files = Vec::new();
    collect_files(src_dir, src_dir, &mut files)?;

    let mut manifest = VaultManifest {
        entries: Vec::new(),
    };

    for (idx, (src_path, rel_path)) in files.iter().enumerate() {
        let blob_name = format!("blob_{idx:06}.bin");
        let dst_path = blobs_dir.join(&blob_name);

        let mut file_key = [0u8; 32];
        OsRng.fill_bytes(&mut file_key);
        let mut nonce_bytes = [0u8; 24];
        OsRng.fill_bytes(&mut nonce_bytes);

        let cipher = XChaCha20Poly1305::new((&file_key).into());
        let mut encryptor = EncryptorBE32::from_aead(cipher, stream_nonce(&nonce_bytes));

        let input = File::open(src_path)?;
        let meta_len = input.metadata()?.len();
        let mut reader = BufReader::new(input);

        let output = File::create(&dst_path)?;
        let mut writer = BufWriter::new(output);
        writer.write_all(&nonce_bytes)?;

        let mut buf = vec![0u8; CHUNK_SIZE];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            let ct = encryptor
                .encrypt_next(&buf[..n])
                .map_err(|_| VaultError::Crypto)?;
            writer.write_all(&(ct.len() as u32).to_le_bytes())?;
            writer.write_all(&ct)?;
        }
        let last_ct = encryptor
            .encrypt_last(&[][..])
            .map_err(|_| VaultError::Crypto)?;
        writer.write_all(&(last_ct.len() as u32).to_le_bytes())?;
        writer.write_all(&last_ct)?;
        writer.flush()?;

        // Bungkus file_key dengan KEK (AEAD terpisah untuk produksi)
        let mut k_nonce = [0u8; 24];
        OsRng.fill_bytes(&mut k_nonce);
        let k_cipher = XChaCha20Poly1305::new((&kek).into());
        let k_enc = EncryptorBE32::from_aead(k_cipher, stream_nonce(&k_nonce));
        let wrapped_key = k_enc
            .encrypt_last(&file_key[..])
            .map_err(|_| VaultError::Crypto)?;
        file_key.zeroize();

        let mut key_file = File::create(blobs_dir.join(format!("{blob_name}.key")))?;
        key_file.write_all(&k_nonce)?;
        key_file.write_all(&wrapped_key)?;

        manifest.entries.push(ManifestEntry {
            relative_path: rel_path.clone(),
            blob_name,
            original_size: meta_len,
        });
    }

    let manifest_bytes = bincode::serialize(&manifest).map_err(|_| VaultError::Codec)?;
    let mut m_nonce = [0u8; 24];
    OsRng.fill_bytes(&mut m_nonce);

    let m_cipher = XChaCha20Poly1305::new((&kek).into());
    let m_enc = EncryptorBE32::from_aead(m_cipher, stream_nonce(&m_nonce));
    let m_ct = m_enc
        .encrypt_last(manifest_bytes.as_slice())
        .map_err(|_| VaultError::Crypto)?;

    let mut header_file = BufWriter::new(File::create(vault_dir.join("vault.meta"))?);
    header_file.write_all(MAGIC)?;
    header_file.write_all(&salt)?;
    header_file.write_all(&m_nonce)?;
    header_file.write_all(&(m_ct.len() as u32).to_le_bytes())?;
    header_file.write_all(&m_ct)?;
    header_file.flush()?;

    kek.zeroize();
    Ok(files.len())
}

pub fn restore_folder(vault_dir: &Path, restore_dir: &Path, passphrase: &str) -> Result<usize, VaultError> {
    let mut meta_file = BufReader::new(File::open(vault_dir.join("vault.meta"))?);
    let mut magic = [0u8; 8];
    meta_file.read_exact(&mut magic)?;
    if &magic != MAGIC {
        return Err(VaultError::InvalidFormat);
    }

    let mut salt = [0u8; 16];
    meta_file.read_exact(&mut salt)?;
    let mut m_nonce = [0u8; 24];
    meta_file.read_exact(&mut m_nonce)?;

    let mut len_buf = [0u8; 4];
    meta_file.read_exact(&mut len_buf)?;
    let m_len = u32::from_le_bytes(len_buf) as usize;
    let mut m_ct = vec![0u8; m_len];
    meta_file.read_exact(&mut m_ct)?;

    let mut kek = derive_kek(passphrase, &salt)?;
    let m_cipher = XChaCha20Poly1305::new((&kek).into());
    let m_dec = DecryptorBE32::from_aead(m_cipher, stream_nonce(&m_nonce));
    let manifest_plain = m_dec
        .decrypt_last(m_ct.as_slice())
        .map_err(|_| VaultError::AuthFailed)?;
    let manifest: VaultManifest =
        bincode::deserialize(&manifest_plain).map_err(|_| VaultError::Codec)?;

    let blobs_dir = vault_dir.join("blobs");
    fs::create_dir_all(restore_dir)?;
    let count = manifest.entries.len();

    for entry in manifest.entries {
        let rel = Path::new(&entry.relative_path);
        if rel
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::RootDir))
        {
            return Err(VaultError::InvalidFormat);
        }

        let target_path = restore_dir.join(rel);
        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let wrapped_raw = fs::read(blobs_dir.join(format!("{}.key", entry.blob_name)))?;
        if wrapped_raw.len() <= 24 {
            return Err(VaultError::InvalidFormat);
        }
        let (k_nonce, k_ct) = wrapped_raw.split_at(24);
        let k_cipher = XChaCha20Poly1305::new((&kek).into());
        let k_dec = DecryptorBE32::from_aead(k_cipher, stream_nonce(k_nonce));
        let mut file_key_vec = k_dec.decrypt_last(k_ct).map_err(|_| VaultError::AuthFailed)?;
        if file_key_vec.len() != 32 {
            return Err(VaultError::InvalidFormat);
        }
        let mut file_key = [0u8; 32];
        file_key.copy_from_slice(&file_key_vec);
        file_key_vec.zeroize();

        let blob_file = File::open(blobs_dir.join(&entry.blob_name))?;
        let mut reader = BufReader::new(blob_file);
        let mut nonce_bytes = [0u8; 24];
        reader.read_exact(&mut nonce_bytes)?;

        let cipher = XChaCha20Poly1305::new((&file_key).into());
        let mut decryptor = DecryptorBE32::from_aead(cipher, stream_nonce(&nonce_bytes));

        let tmp_path = target_path.with_extension("restore_tmp");
        {
            let mut writer = BufWriter::new(File::create(&tmp_path)?);
            loop {
                let mut sz_buf = [0u8; 4];
                match reader.read_exact(&mut sz_buf) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                    Err(e) => return Err(VaultError::Io(e)),
                }
                let chunk_len = u32::from_le_bytes(sz_buf) as usize;
                let mut chunk = vec![0u8; chunk_len];
                reader.read_exact(&mut chunk)?;

                if reader.fill_buf()?.is_empty() {
                    let pt = decryptor
                        .decrypt_last(chunk.as_slice())
                        .map_err(|_| VaultError::AuthFailed)?;
                    writer.write_all(&pt)?;
                    break;
                } else {
                    let pt = decryptor
                        .decrypt_next(chunk.as_slice())
                        .map_err(|_| VaultError::AuthFailed)?;
                    writer.write_all(&pt)?;
                }
            }
            writer.flush()?;
        }

        file_key.zeroize();
        fs::rename(&tmp_path, &target_path)?;
    }

    kek.zeroize();
    Ok(count)
}
