//! 群组数据模型与持久化。

use crate::settings;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Member {
    pub id: String,
    pub nick: String,
    pub ip: String,
    pub port: u16,
    pub role: String, // owner | member
    pub last_seen: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Group {
    pub id: String,
    pub name: String,
    pub owner_id: String,
    pub owner_nick: String,
    pub members: Vec<Member>,
    /// public：同网可见可申请；invite：仅群主邀请
    pub visibility: String,
    /// 是否限制仅群成员可私聊
    pub restrict_dm: bool,
    pub created_at: u64,
}

fn base_dir() -> PathBuf {
    let base = std::env::var("APPDATA")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_else(|_| ".".to_string());
    let name = match std::env::var("SWIFTSEND_INSTANCE").ok().filter(|s| !s.trim().is_empty()) {
        Some(s) => format!(".swiftchat-{}", s.trim()),
        None => ".swiftchat".to_string(),
    };
    PathBuf::from(base).join(name)
}

fn groups_path() -> PathBuf { base_dir().join("groups.json") }

pub fn load_groups() -> Vec<Group> {
    fs::read_to_string(groups_path())
        .ok()
        .and_then(|v| serde_json::from_str(&v).ok())
        .unwrap_or_default()
}

pub fn save_groups(groups: &[Group]) -> Result<(), String> {
    let p = groups_path();
    if let Some(dir) = p.parent() { fs::create_dir_all(dir).map_err(|e| e.to_string())?; }
    fs::write(&p, serde_json::to_string_pretty(groups).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())
}

fn gen_group_id() -> String {
    use rand::Rng;
    let a: u64 = rand::thread_rng().gen();
    format!("grp-{:012x}", a & 0xffffffffffff)
}

pub fn create(name: String, owner_id: String, owner_nick: String,
              owner_ip: String, owner_port: u16,
              visibility: String, restrict_dm: bool) -> Result<Group, String> {
    let g = Group {
        id: gen_group_id(),
        name,
        owner_id: owner_id.clone(),
        owner_nick: owner_nick.clone(),
        members: vec![Member {
            id: owner_id, nick: owner_nick, ip: owner_ip, port: owner_port,
            role: "owner".into(), last_seen: settings::now_ms(),
        }],
        visibility,
        restrict_dm,
        created_at: settings::now_ms(),
    };
    let mut all = load_groups();
    all.push(g.clone());
    save_groups(&all)?;
    Ok(g)
}

pub fn get(group_id: &str) -> Option<Group> {
    load_groups().into_iter().find(|g| g.id == group_id)
}

pub fn upsert(group: Group) -> Result<(), String> {
    let mut all = load_groups();
    if let Some(pos) = all.iter().position(|g| g.id == group.id) {
        all[pos] = group;
    } else {
        all.push(group);
    }
    save_groups(&all)
}

pub fn remove(group_id: &str) -> Result<(), String> {
    let mut all = load_groups();
    all.retain(|g| g.id != group_id);
    save_groups(&all)?;
    // 清理群消息
    let chat = base_dir().join("chats").join(format!("{}.json", group_id));
    let _ = fs::remove_file(chat);
    Ok(())
}

pub fn add_member(group_id: &str, m: Member) -> Result<Group, String> {
    let mut g = get(group_id).ok_or("群不存在")?;
    if !g.members.iter().any(|x| x.id == m.id) {
        g.members.push(m);
        upsert(g.clone())?;
    }
    Ok(g)
}

pub fn remove_member(group_id: &str, member_id: &str) -> Result<Group, String> {
    let mut g = get(group_id).ok_or("群不存在")?;
    g.members.retain(|x| x.id != member_id);
    upsert(g.clone())?;
    Ok(g)
}

/// 判断某设备是否与我在同一群（用于「仅群内可私聊」）。
pub fn shares_group_with(peer_id: &str) -> bool {
    load_groups().iter().any(|g| g.members.iter().any(|m| m.id == peer_id))
}
