//! 设置与持久化状态：永久设备 ID、已配对设备、聊天记录。

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerRecord {
    pub id: String,
    pub nick: String,
    pub ip: String,
    pub port: u16,
    pub trusted: bool,
    pub last_seen: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settings {
    #[serde(default)]
    pub device_id: String,
    pub nick: String,
    pub port_group: usize,
    pub save_dir: String,
    pub broadcast_ms: u64,
    #[serde(default)]
    pub peers: Vec<PeerRecord>,
    /// 加入序号：首次启动生成，最小者为域管理员
    #[serde(default)]
    pub rank: u64,
    /// 已确认的域管理员（持久化，换网络不丢）
    #[serde(default)]
    pub domain_owner_id: String,
    #[serde(default)]
    pub domain_owner_nick: String,
    /// 域自定义名称：网段 -> 名字
    #[serde(default)]
    pub domains: std::collections::HashMap<String, String>,
    /// 联系人元数据：设备 id -> 最后见到的域与时间
    #[serde(default)]
    pub contacts_meta: std::collections::HashMap<String, ContactMeta>,
    /// 域历史：网段 -> 见过的设备与时间
    #[serde(default)]
    pub domain_history: std::collections::HashMap<String, DomainRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DomainRecord {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub peers: Vec<String>,
    #[serde(default)]
    pub first_seen: u64,
    #[serde(default)]
    pub last_seen: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ContactMeta {
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub last_seen: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            device_id: String::new(),
            nick: String::new(),
            port_group: 0,
            save_dir: String::new(),
            broadcast_ms: 1500,
            peers: Vec::new(),
            rank: 0,
            domain_owner_id: String::new(),
            domain_owner_nick: String::new(),
            domains: std::collections::HashMap::new(),
            contacts_meta: std::collections::HashMap::new(),
            domain_history: std::collections::HashMap::new(),
        }
    }
}

pub fn base_dir() -> PathBuf {
    // iOS 由 Swift 指定沙盒内目录
    if let Ok(d) = std::env::var("SWIFTCHAT_DATA_DIR") {
        if !d.trim().is_empty() { return PathBuf::from(d); }
    }
    let base = std::env::var("APPDATA")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_else(|_| ".".to_string());
    let name = match instance_key() {
        Some(k) => format!(".swiftchat-{}", k),
        None => ".swiftchat".to_string(),
    };
    PathBuf::from(base).join(name)
}

/// 实例标识：环境变量优先，否则从可执行文件路径推断。
/// 复制一份 app/exe 并改名，即可得到数据完全隔离的独立实例。
fn instance_key() -> Option<String> {
    if let Ok(v) = std::env::var("SWIFTSEND_INSTANCE") {
        let t = v.trim();
        if !t.is_empty() { return Some(sanitize(t)); }
    }
    let exe = std::env::current_exe().ok()?;
    let s = exe.to_string_lossy();
    // macOS: /Applications/NAME.app/Contents/MacOS/binary
    if let Some(idx) = s.find(".app/Contents/MacOS/") {
        let name = s[..idx].rsplit('/').next()?;
        if name != "SwiftChat" && name != "SWIFTSEND" { return Some(sanitize(name)); }
        return None;
    }
    // Windows / Linux: 按可执行文件名区分
    let name = exe.file_stem()?.to_string_lossy().to_string();
    let lower = name.to_lowercase();
    if lower != "swiftchat" && lower != "swiftsend" { return Some(sanitize(&name)); }
    None
}

/// 只保留安全字符，避免路径注入。
fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect()
}

fn settings_path() -> PathBuf { base_dir().join("settings.json") }

pub fn now_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

fn gen_device_id() -> String {
    use rand::Rng;
    let a: u64 = rand::thread_rng().gen();
    format!("dev-{:016x}", a)
}

pub fn load() -> Settings {
    let p = settings_path();
    // 从旧版 .swiftsend 迁移一次
    if !p.exists() {
        if let Some(dir) = p.parent() {
            let old = dir.with_file_name(dir.file_name().and_then(|n| n.to_str())
                .map(|n| n.replacen(".swiftchat", ".swiftsend", 1))
                .unwrap_or_default());
            if old.exists() && old != *dir {
                let _ = fs::create_dir_all(dir);
                let _ = fs::copy(old.join("settings.json"), &p);
                let _ = fs::create_dir_all(dir.join("chats"));
                if let Ok(entries) = fs::read_dir(old.join("chats")) {
                    for e in entries.flatten() {
                        let _ = fs::copy(e.path(), dir.join("chats").join(e.file_name()));
                    }
                }
            }
        }
    }
    let mut s: Settings = fs::read_to_string(&p)
        .ok()
        .and_then(|v| serde_json::from_str(&v).ok())
        .unwrap_or_default();
    if s.device_id.is_empty() {
        s.device_id = gen_device_id();
        let _ = save(&s);
    }
    if s.rank == 0 {
        // 首次加入：用当前时间作为序号，越早越小
        s.rank = now_ms();
        let _ = save(&s);
    }
    s
}

pub fn save(s: &Settings) -> Result<(), String> {
    let p = settings_path();
    if let Some(dir) = p.parent() {
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    fs::write(&p, serde_json::to_string_pretty(s).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())
}

pub fn upsert_peer(s: &mut Settings, peer: PeerRecord) {
    if let Some(pos) = s.peers.iter().position(|p| p.id == peer.id) {
        s.peers[pos] = peer;
    } else {
        s.peers.push(peer);
    }
}

fn chat_path(peer_id: &str) -> PathBuf {
    base_dir().join("chats").join(format!("{}.json", peer_id))
}

pub fn load_chat(peer_id: &str) -> Vec<serde_json::Value> {
    fs::read_to_string(chat_path(peer_id))
        .ok()
        .and_then(|v| serde_json::from_str(&v).ok())
        .unwrap_or_default()
}

pub fn append_chat(peer_id: &str, items: Vec<serde_json::Value>) -> Result<(), String> {
    let mut all = load_chat(peer_id);
    // 按 msg_id（群消息）或 id（本地消息）去重，避免重复同步产生副本
    for it in items {
        let key = it["msg_id"].as_str().filter(|s| !s.is_empty())
            .or_else(|| it["id"].as_str())
            .unwrap_or("")
            .to_string();
        if !key.is_empty() {
            let exists = all.iter().any(|m| {
                let k = m["msg_id"].as_str().filter(|s| !s.is_empty())
                    .or_else(|| m["id"].as_str())
                    .unwrap_or("");
                k == key
            });
            if exists { continue; }
        }
        all.push(it);
    }
    // 每会话最多保留 1000 条，超出丢弃最旧的
    const MAX_HISTORY: usize = 1000;
    if all.len() > MAX_HISTORY {
        let drop_n = all.len() - MAX_HISTORY;
        all.drain(0..drop_n);
    }
    let p = chat_path(peer_id);
    if let Some(dir) = p.parent() { fs::create_dir_all(dir).map_err(|e| e.to_string())?; }
    fs::write(&p, serde_json::to_string(&all).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}

pub fn remove_peer(s: &mut Settings, peer_id: &str) {
    s.peers.retain(|p| p.id != peer_id);
    let _ = fs::remove_file(chat_path(peer_id));
}
