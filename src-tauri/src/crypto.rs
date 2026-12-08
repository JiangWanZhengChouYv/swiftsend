//! 端到端加密：X25519 密钥交换 + AES-256-GCM。
//! 消息在中继设备上始终是密文，中继无法解密。

use aes_gcm::{aead::{Aead, KeyInit, OsRng, rand_core::RngCore}, Aes256Gcm, Nonce};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Serialize, Deserialize, Default)]
pub struct Keys {
    /// 本机长期私钥（base64）
    pub secret: String,
    /// 本机公钥（base64）
    pub public: String,
    /// 已配对设备的公钥
    pub peers: HashMap<String, String>,
}


fn keys_path() -> PathBuf { crate::settings::base_dir().join("keys.json") }

pub fn load_keys() -> Keys {
    let mut k: Keys = fs::read_to_string(keys_path())
        .ok()
        .and_then(|v| serde_json::from_str(&v).ok())
        .unwrap_or_default();
    if k.secret.is_empty() || k.public.is_empty() {
        let mut raw = [0u8; 32];
        OsRng.fill_bytes(&mut raw);
        let secret = StaticSecret::from(raw);
        let public = PublicKey::from(&secret);
        k.secret = B64.encode(raw);
        k.public = B64.encode(public.as_bytes());
        let _ = save_keys(&k);
    }
    k
}

fn save_keys(k: &Keys) -> Result<(), String> {
    let p = keys_path();
    if let Some(d) = p.parent() { fs::create_dir_all(d).map_err(|e| e.to_string())?; }
    fs::write(&p, serde_json::to_string_pretty(k).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())
}

/// 本机公钥（配对时交换给对方）。
pub fn my_public() -> String { load_keys().public }

/// 记录对方公钥。
pub fn remember_peer(peer_id: &str, public_b64: &str) {
    if public_b64.is_empty() { return; }
    let mut k = load_keys();
    k.peers.insert(peer_id.to_string(), public_b64.to_string());
    let _ = save_keys(&k);
}

/// 计算与某设备的共享密钥。
fn shared_key(peer_id: &str) -> Option<[u8; 32]> {
    let k = load_keys();
    let peer_pub = k.peers.get(peer_id)?;
    let mut raw = [0u8; 32];
    let sec_raw = B64.decode(&k.secret).ok()?;
    let pub_raw = B64.decode(peer_pub).ok()?;
    if sec_raw.len() != 32 || pub_raw.len() != 32 { return None; }
    raw.copy_from_slice(&sec_raw);
    let secret = StaticSecret::from(raw);
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&pub_raw);
    let shared = secret.diffie_hellman(&PublicKey::from(pk));
    Some(*shared.as_bytes())
}

/// 加密：返回 (base64 密文, base64 nonce)。
pub fn encrypt(peer_id: &str, plaintext: &str) -> Option<(String, String)> {
    let key = shared_key(peer_id)?;
    let cipher = Aes256Gcm::new_from_slice(&key).ok()?;
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher.encrypt(nonce, plaintext.as_bytes()).ok()?;
    Some((B64.encode(ct), B64.encode(nonce_bytes)))
}

/// 解密。
pub fn decrypt(peer_id: &str, cipher_b64: &str, nonce_b64: &str) -> Option<String> {
    let key = shared_key(peer_id)?;
    let cipher = Aes256Gcm::new_from_slice(&key).ok()?;
    let ct = B64.decode(cipher_b64).ok()?;
    let nb = B64.decode(nonce_b64).ok()?;
    if nb.len() != 12 { return None; }
    let nonce = Nonce::from_slice(&nb);
    let pt = cipher.decrypt(nonce, ct.as_ref()).ok()?;
    String::from_utf8(pt).ok()
}

/// 是否已与某设备建立加密通道。
pub fn has_key(peer_id: &str) -> bool {
    load_keys().peers.contains_key(peer_id)
}


// ---------- 对称密钥加解密（群消息） ----------

/// 用给定 base64 密钥加密。
pub fn encrypt_with_key(key_b64: &str, plaintext: &str) -> Option<(String, String)> {
    let key = B64.decode(key_b64).ok()?;
    if key.len() != 32 { return None; }
    let cipher = Aes256Gcm::new_from_slice(&key).ok()?;
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher.encrypt(nonce, plaintext.as_bytes()).ok()?;
    Some((B64.encode(ct), B64.encode(nonce_bytes)))
}

/// 用给定 base64 密钥解密。
pub fn decrypt_with_key(key_b64: &str, cipher_b64: &str, nonce_b64: &str) -> Option<String> {
    let key = B64.decode(key_b64).ok()?;
    if key.len() != 32 { return None; }
    let cipher = Aes256Gcm::new_from_slice(&key).ok()?;
    let ct = B64.decode(cipher_b64).ok()?;
    let nb = B64.decode(nonce_b64).ok()?;
    if nb.len() != 12 { return None; }
    let nonce = Nonce::from_slice(&nb);
    let pt = cipher.decrypt(nonce, ct.as_ref()).ok()?;
    String::from_utf8(pt).ok()
}
