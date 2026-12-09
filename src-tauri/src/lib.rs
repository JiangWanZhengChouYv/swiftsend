mod config;
mod crypto;
mod runtime;
mod discovery;
mod groups;
mod settings;
mod transfer;

use discovery::{DiscoveryState, Peer};
use serde::Serialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use tauri::Manager;

use runtime::{DISCOVERY, SELF, STOP};

#[derive(Debug, Serialize)]
pub struct GroupInfo {
    pub index: usize,
    pub ports: Vec<u16>,
    pub free: usize,
}

#[derive(Debug, Serialize)]
pub struct Bootstrap {
    pub device_id: String,
    pub nick: String,
    pub peers: Vec<settings::PeerRecord>,
    pub save_dir: String,
}

#[tauri::command]
fn list_groups() -> Vec<GroupInfo> {
    config::PORT_RANGES.iter().enumerate().map(|(i, _)| {
        let ports = config::group_ports(i + 1).unwrap_or_default();
        let free = ports.iter().filter(|&&p| discovery::port_free(p)).count();
        GroupInfo { index: i + 1, ports, free }
    }).collect()
}

#[tauri::command]
async fn pick_group(prefer: Option<usize>) -> Result<GroupInfo, String> {
    tokio::task::spawn_blocking(move || {
        let (g, ports) = match prefer {
            Some(n) => {
                let usable = discovery::manual_group(n)
                    .ok_or_else(|| format!("第 {} 组端口全部被占用，请换一组", n))?;
                (n, usable)
            }
            None => discovery::auto_pick_group()
                .ok_or_else(|| "10 组端口段全部被占用，无法自动配置".to_string())?,
        };
        let free = ports.iter().filter(|&&p| discovery::port_free(p)).count();
        Ok(GroupInfo { index: g, ports, free })
    }).await.map_err(|e| e.to_string())?
}

#[tauri::command]
fn bootstrap() -> Bootstrap {
    let s = settings::load();
    Bootstrap {
        device_id: s.device_id.clone(),
        nick: s.nick.clone(),
        peers: s.peers.clone(),
        save_dir: s.save_dir.clone(),
    }
}

#[tauri::command]
fn get_settings() -> settings::Settings { settings::load() }

#[tauri::command]
fn save_settings(s: settings::Settings) -> Result<(), String> { settings::save(&s) }

#[tauri::command]
fn set_nick(nick: String) -> Result<(), String> {
    let mut s = settings::load();
    s.nick = nick;
    settings::save(&s)
}

#[tauri::command]
fn remove_peer(peer_id: String) -> Result<(), String> {
    let mut s = settings::load();
    settings::remove_peer(&mut s, &peer_id);
    settings::save(&s)
}

#[tauri::command]
fn trust_peer(peer_id: String, nick: String, ip: String, port: u16, trusted: bool) -> Result<(), String> {
    let mut s = settings::load();
    settings::upsert_peer(&mut s, settings::PeerRecord {
        id: peer_id, nick, ip, port, trusted, last_seen: settings::now_ms(),
    });
    settings::save(&s)
}

#[tauri::command]
async fn start_discovery(id: String, nick: String, group: usize, port: u16, interval_ms: Option<u64>) -> Result<(), String> {
    // 幂等：相同配置已启动则直接返回，避免重复调用停掉广播线程
    if let Some((_, _, g, p)) = SELF.get() {
        if *g == group && *p == port {
            return Ok(());
        }
    }
    if let Some(stop) = STOP.get() {
        stop.store(true, Ordering::Relaxed);
    }
    let rank = settings::load().rank;
    let _ = runtime::start_discovery(id.clone(), nick.clone(), group, port, interval_ms.unwrap_or(1500), rank)
        .map_err(|e| format!("启动发现失败：{}", e))?;
    Ok(())
}

#[tauri::command]
fn stop_discovery() -> Result<(), String> {
    if let Some(stop) = STOP.get() {
        stop.store(true, Ordering::Relaxed);
    }
    Ok(())
}

#[tauri::command]
fn peers() -> Vec<Peer> {
    let mut out = Vec::new();
    if let Some(s) = DISCOVERY.get() {
        if let Ok(state) = s.lock() {
            out = state.peers.values().cloned().collect();
        }
    }
    out.sort_by(|a, b| b.seen.cmp(&a.seen));
    out
}

#[tauri::command]
fn myself() -> Option<(String, String, usize, u16)> { SELF.get().cloned() }

#[tauri::command]
fn local_ip() -> String {
    use std::net::UdpSocket;
    if let Ok(s) = UdpSocket::bind("0.0.0.0:0") {
        if s.connect("8.8.8.8:80").is_ok() {
            if let Ok(a) = s.local_addr() {
                if let std::net::IpAddr::V4(v) = a.ip() { return v.to_string(); }
            }
        }
    }
    "127.0.0.1".to_string()
}

#[tauri::command]
fn download_dir() -> String {
    std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME"))
        .map(|h| format!("{}/Downloads", h))
        .unwrap_or_else(|_| "downloads".to_string())
}

#[tauri::command]
fn start_receive(port: u16, save_dir: String, nick: String, device_id: String) -> Result<String, String> {
    transfer::start_receiver(port, save_dir, nick, device_id)
}

#[tauri::command]
async fn pair_request(peer_ip: String, peer_port: u16, peer_id: String, peer_nick: String)
    -> Result<String, String>
{
    tokio::task::spawn_blocking(move || transfer::pair_request(peer_ip, peer_port, peer_id, peer_nick))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
fn send_files(peer_ip: String, peer_port: u16, peer_id: String, peer_nick: String,
              paths: Vec<String>, text: Option<String>) -> Result<(), String> {
    transfer::send(peer_ip, peer_port, peer_id, peer_nick, paths, text)
}

#[tauri::command]
fn respond_request(key: String, accept: bool, remember: bool) -> Result<(), String> {
    transfer::decide(key, accept, remember)
}

#[derive(Serialize)]
struct Feed {
    items: Vec<transfer::Item>,
    pending: Vec<transfer::Pending>,
    inbox: Vec<transfer::ChatMsg>,
    pair_results: Vec<transfer::PairResult>,
}

#[tauri::command]
fn feed() -> Feed {
    let s = transfer::state();
    let g = match s.lock() {
        Ok(v) => v,
        Err(_) => return Feed {
            items: Vec::new(), pending: Vec::new(), inbox: Vec::new(), pair_results: Vec::new()
        },
    };
    Feed {
        items: g.items.clone(),
        pending: g.pending.clone(),
        inbox: g.inbox.clone(),
        pair_results: g.pair_results.clone(),
    }
}

/// 取走配对结果（消费型，避免重复处理）。
#[tauri::command]
fn take_pair_results() -> Vec<transfer::PairResult> {
    let s = transfer::state();
    let mut g = match s.lock() { Ok(v) => v, Err(_) => return Vec::new() };
    let out = g.pair_results.clone();
    g.pair_results.clear();
    out
}

#[tauri::command]
fn take_inbox() -> Vec<transfer::ChatMsg> {
    let s = transfer::state();
    let mut g = match s.lock() { Ok(v) => v, Err(_) => return Vec::new() };
    let out = g.inbox.clone();
    g.inbox.clear();
    out
}

#[tauri::command]
fn chat_history(peer_id: String) -> Vec<serde_json::Value> {
    settings::load_chat(&peer_id)
}

#[tauri::command]
fn clear_items() -> Result<(), String> {
    let s = transfer::state();
    let mut g = s.lock().map_err(|e| e.to_string())?;
    g.items.clear();
    Ok(())
}

/// 打开系统文件选择器，返回真实路径（WebView 的 File 对象拿不到路径）。
#[tauri::command]
async fn pick_files(app: tauri::AppHandle) -> Vec<String> {
    use tauri_plugin_dialog::DialogExt;
    tokio::task::spawn_blocking(move || {
        // 不设扩展名过滤器：macOS 上 "*" 不是合法扩展名，会把所有文件置灰
        app.dialog()
            .file()
            .blocking_pick_files()
            .map(|list| list.into_iter()
                .filter_map(|f| f.into_path().ok())
                .map(|p| p.to_string_lossy().to_string())
                .collect())
            .unwrap_or_default()
    })
    .await
    .unwrap_or_default()
}

/// 会话摘要：每个已配对设备的最后一条消息，供左侧列表使用。
#[derive(Serialize)]
struct Conv {
    peer_id: String,
    nick: String,
    last_text: String,
    last_ts: u64,
    last_kind: String,
}

#[tauri::command]
fn conversations() -> Vec<Conv> {
    let s = settings::load();
    let mut out: Vec<Conv> = s.peers.iter().map(|p| {
        let hist = settings::load_chat(&p.id);
        let last = hist.last();
        let (text, ts, kind) = match last {
            Some(m) => {
                let k = m["type"].as_str().unwrap_or("msg").to_string();
                let t = if k == "file" {
                    format!("[文件] {}", m["name"].as_str().unwrap_or(""))
                } else {
                    m["text"].as_str().unwrap_or("").to_string()
                };
                (t, m["ts"].as_u64().unwrap_or(0), k)
            }
            None => (String::new(), 0, String::new()),
        };
        Conv { peer_id: p.id.clone(), nick: p.nick.clone(), last_text: text, last_ts: ts, last_kind: kind }
    }).collect();
    out.sort_by(|a, b| b.last_ts.cmp(&a.last_ts));
    out
}

/// 发送系统通知（窗口不在前台时由前端调用）。
#[tauri::command]
fn notify(app: tauri::AppHandle, title: String, body: String) {
    use tauri_plugin_notification::NotificationExt;
    let _ = app.notification().builder().title(title).body(body).show();
}

/// 全局 AppHandle，供后台线程发通知使用。
static APP: OnceLock<tauri::AppHandle> = OnceLock::new();

/// 当前打开的会话，避免给正在看的会话发通知。
static ACTIVE_PEER: OnceLock<Mutex<String>> = OnceLock::new();

#[tauri::command]
fn set_active_peer(peer_id: String) {
    let m = ACTIVE_PEER.get_or_init(|| Mutex::new(String::new()));
    if let Ok(mut g) = m.lock() { *g = peer_id; }
}

/// 后台收到消息时直接发通知，不依赖前端轮询（窗口隐藏后前端定时器会被节流）。
/// 诊断日志
fn nlog(msg: &str) {
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true).append(true).open("/tmp/swiftchat-notify.log")
    {
        let _ = writeln!(f, "{} {}", settings::now_ms(), msg);
    }
}

/// 窗口是否在前台，由 WindowEvent::Focused 维护（比 is_focused() 可靠）。
static WINDOW_FOCUSED: AtomicBool = AtomicBool::new(true);

/// 提供给 transfer 模块的入口：统一走平台注册的实现。
pub fn notify_background(peer_id: &str, title: &str, body: &str) {
    runtime::notify(peer_id, title, body);
}

/// 桌面端通知实现（由 setup 注册到 runtime）。
fn tauri_notify_impl(peer_id: &str, title: &str, body: &str) {
    let app = match APP.get() { Some(a) => a, None => { nlog("APP 未初始化"); return } };
    let focused = WINDOW_FOCUSED.load(Ordering::Relaxed);
    let visible = app
        .get_webview_window("main")
        .and_then(|w| w.is_visible().ok())
        .unwrap_or(false);
    let active = ACTIVE_PEER.get()
        .and_then(|m| m.lock().ok().map(|g| g.clone()))
        .unwrap_or_default();
    nlog(&format!("收到消息 peer={} focused={} visible={} active={:?}", peer_id, focused, visible, active));

    // 窗口在前台且正在看这个会话：只显示未读红点，不打扰
    if focused && visible && active == peer_id {
        nlog("跳过：正在查看该会话");
        return;
    }
    use tauri_plugin_notification::NotificationExt;
    nlog(&format!("通知内容 title={:?} body={:?}", title, body));
    match app.notification().builder().title(title).body(body).show() {
        Ok(_) => nlog("已发送通知"),
        Err(e) => nlog(&format!("通知发送失败: {}", e)),
    }
}

/// 当前平台标识，供前端做平台相关提示。
#[tauri::command]
fn platform() -> String {
    std::env::consts::OS.to_string()
}

/// 打开系统隐私设置中的「本地网络」面板（仅 macOS 有意义）。
#[tauri::command]
fn open_privacy_settings() -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg("x-apple.systempreferences:com.apple.preference.security?Privacy_LocalNetwork")
            .spawn()
            .map_err(|e| e.to_string())?;
        return Ok(());
    }
    #[cfg(not(target_os = "macos"))]
    { Err("仅 macOS 支持".to_string()) }
}

/// 通知权限是否已授予。
#[tauri::command]
fn notification_granted(app: tauri::AppHandle) -> bool {
    use tauri_plugin_notification::NotificationExt;
    app.notification()
        .permission_state()
        .map(|s| matches!(s, tauri_plugin_notification::PermissionState::Granted))
        .unwrap_or(false)
}

/// 请求通知权限；系统未弹过会弹授权框，已拒绝过则打开系统设置。
#[tauri::command]
fn request_notification(app: tauri::AppHandle) -> Result<bool, String> {
    use tauri_plugin_notification::NotificationExt;
    let state = app.notification().request_permission().map_err(|e| e.to_string())?;
    let granted = matches!(state, tauri_plugin_notification::PermissionState::Granted);
    if !granted {
        #[cfg(target_os = "macos")]
        {
            let _ = std::process::Command::new("open")
                .arg("x-apple.systempreferences:com.apple.Notifications-Settings.extension")
                .spawn();
        }
    }
    Ok(granted)
}


// ==================== 群组命令 ====================

#[tauri::command]
fn group_list() -> Vec<groups::Group> {
    let mut list = groups::load_groups();
    let my_id = settings::load().device_id;
    let mut changed = false;
    // 旧群补生成密钥
    for g in list.iter_mut() {
        if g.key.is_empty() && g.owner_id == my_id {
            g.key = groups::gen_group_key();
            changed = true;
        }
    }
    if changed { let _ = groups::save_groups(&list); }
    list
}

#[tauri::command]
fn group_create(name: String, visibility: String, restrict_dm: bool) -> Result<groups::Group, String> {
    let s = settings::load();
    let my_port = SELF.get().map(|x| x.3).unwrap_or(0);
    let my_ip = local_ip();
    groups::create(name, s.device_id, s.nick, my_ip, my_port, visibility, restrict_dm)
}

#[tauri::command]
async fn group_invite(group_id: String, peer_ip: String, peer_port: u16, peer_id: String, peer_nick: String)
    -> Result<bool, String>
{
    let r = tokio::task::spawn_blocking(move || {
        transfer::invite_to_group(group_id, peer_ip, peer_port)
    }).await.map_err(|e| e.to_string())??;
    if r["ok"].as_bool().unwrap_or(false) {
        // 邀请成功，把对方记入成员
        let gid = r["group_id"].as_str().map(|s| s.to_string()).unwrap_or_default();
        let _ = gid;
        Ok(true)
    } else { Ok(false) }
}

#[tauri::command]
async fn group_add_member(group_id: String, id: String, nick: String, ip: String, port: u16) -> Result<(), String> {
    let gid = group_id.clone();
    transfer::add_group_member(group_id, id, nick, ip, port)?;
    // 通知其他成员更新成员表
    let _ = tokio::task::spawn_blocking(move || transfer::broadcast_members(gid)).await;
    Ok(())
}

#[tauri::command]
fn group_send(group_id: String, text: String) -> Result<(), String> {
    transfer::send_group_msg(group_id, text)
}

#[tauri::command]
async fn group_sync(group_id: String) -> Result<usize, String> {
    tokio::task::spawn_blocking(move || transfer::sync_group(group_id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
fn group_history(group_id: String) -> Vec<serde_json::Value> {
    settings::load_chat(&group_id)
}

#[tauri::command]
fn group_remove_member(group_id: String, member_id: String) -> Result<(), String> {
    groups::remove_member(&group_id, &member_id)?;
    Ok(())
}

#[tauri::command]
fn group_dissolve(group_id: String) -> Result<(), String> {
    groups::remove(&group_id)
}

#[tauri::command]
async fn flush_outbox(peer_id: String, ip: String, port: u16) -> Result<usize, String> {
    tokio::task::spawn_blocking(move || transfer::flush_outbox(peer_id, ip, port))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
fn outbox_count() -> usize { transfer::outbox_count() }

#[tauri::command]
fn has_key(peer_id: String) -> bool { crypto::has_key(&peer_id) }

/// 前端错误落盘，便于排查界面问题。
#[tauri::command]
fn log_error(msg: String) {
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true).append(true)
        .open(settings::base_dir().join("frontend_error.log"))
    {
        let _ = writeln!(f, "{} {}", settings::now_ms(), msg);
    }
}

#[tauri::command]
fn files_size(paths: Vec<String>) -> u64 {
    paths.iter()
        .filter_map(|p| std::fs::metadata(p).ok().map(|m| m.len()))
        .sum()
}

#[tauri::command]
fn group_shares(group_id: String, peer_id: String) -> bool {
    groups::get(&group_id)
        .map(|g| g.members.iter().any(|m| m.id == peer_id))
        .unwrap_or(false)
}


#[derive(Serialize)]
struct Contact {
    id: String,
    nick: String,
    online: bool,
    ip: String,
    port: u16,
    domain: String,
    domain_name: String,
    last_seen: u64,
}

/// 当前所在域的标识（本地 IP 前三段）。
fn current_domain() -> String {
    let ip = local_ip();
    let parts: Vec<&str> = ip.split('.').collect();
    if parts.len() == 4 { format!("{}.{}.{}", parts[0], parts[1], parts[2]) } else { String::new() }
}

/// 记录某联系人出现在当前域（供「活跃域」展示）。
fn touch_contact_domain(peer_id: &str) {
    if peer_id.is_empty() { return; }
    let dom = current_domain();
    if dom.is_empty() { return; }
    let mut s = settings::load();
    let meta = s.contacts_meta.entry(peer_id.to_string()).or_default();
    if meta.domain != dom { meta.domain = dom; }
    meta.last_seen = settings::now_ms();
    let _ = settings::save(&s);
}

/// 把当前在线设备记入当前域的档案（发现即记账）。
fn touch_domain_history() {
    let online = peers();
    let dom = current_domain();
    if dom.is_empty() || online.is_empty() { return; }
    let mut st = settings::load();
    let now = settings::now_ms();
    for p in &online {
        let meta = st.contacts_meta.entry(p.id.clone()).or_default();
        if meta.domain != dom { meta.domain = dom.clone(); }
        meta.last_seen = now;
    }
    let rec = st.domain_history.entry(dom.clone()).or_default();
    if rec.first_seen == 0 { rec.first_seen = now; }
    rec.last_seen = now;
    for p in &online {
        if !rec.peers.contains(&p.id) { rec.peers.push(p.id.clone()); }
    }
    let _ = settings::save(&st);
}

#[tauri::command]
fn contacts() -> Vec<Contact> {
    touch_domain_history();
    let online = peers();
    let s = settings::load();
    let mut out: Vec<Contact> = s.peers.iter().map(|p| {
        let on = online.iter().find(|x| x.id == p.id);
        let meta = s.contacts_meta.get(&p.id).cloned().unwrap_or_default();
        let dom = if let Some(o) = on { current_domain() } else { meta.domain.clone() };
        Contact {
            id: p.id.clone(),
            nick: p.nick.clone(),
            online: on.is_some(),
            ip: on.map(|x| x.ip.clone()).unwrap_or_default(),
            port: on.map(|x| x.port).unwrap_or(0),
            domain_name: s.domains.get(&dom).cloned().unwrap_or_default(),
            domain: dom,
            last_seen: meta.last_seen,
        }
    }).collect();
    out.sort_by(|a, b| b.online.cmp(&a.online).then(b.last_seen.cmp(&a.last_seen)));
    out
}

#[derive(Serialize)]
struct DomainPeer {
    id: String,
    nick: String,
    online: bool,
    last_seen: u64,
}

#[derive(Serialize)]
struct DomainView {
    id: String,
    name: String,
    custom: bool,
    peers: Vec<DomainPeer>,
    first_seen: u64,
    last_seen: u64,
    is_current: bool,
}

/// 所有进过的域及其中见过的人。
#[tauri::command]
fn domains() -> Vec<DomainView> {
    touch_domain_history();
    let s = settings::load();
    let online = peers();
    let cur = current_domain();
    let my_id = s.device_id.clone();
    let my_nick = s.nick.clone();
    let now = settings::now_ms();
    // 返回前把当前在线设备合并进当前域，避免记账时机导致人数偏少
    let mut hist = s.domain_history.clone();
    if !cur.is_empty() && !online.is_empty() {
        let rec = hist.entry(cur.clone()).or_default();
        if rec.last_seen == 0 { rec.last_seen = now; }
        for p in &online {
            if !rec.peers.contains(&p.id) { rec.peers.push(p.id.clone()); }
        }
    }
    let mut out: Vec<DomainView> = hist.iter().map(|(id, rec)| {
        // 域成员包含自己；昵称优先取发现列表（未配对也能显示）
        let mut ps: Vec<DomainPeer> = Vec::new();
        ps.push(DomainPeer {
            id: my_id.clone(), nick: my_nick.clone(), online: true, last_seen: now,
        });
        for pid in rec.peers.iter().filter(|p| **p != my_id) {
            let on = online.iter().find(|x| &x.id == pid);
            let nick = on.map(|x| x.nick.clone())
                .or_else(|| s.peers.iter().find(|p| &p.id == pid).map(|p| p.nick.clone()))
                .unwrap_or_else(|| {
                    if pid.len() > 10 { format!("{}…", &pid[..10]) } else { pid.clone() }
                });
            ps.push(DomainPeer {
                id: pid.clone(),
                nick,
                online: on.is_some(),
                last_seen: s.contacts_meta.get(pid).map(|m| m.last_seen).unwrap_or(0),
            });
        }
        ps.sort_by(|a, b| b.online.cmp(&a.online).then(b.last_seen.cmp(&a.last_seen)));
        let custom = s.domains.get(id).cloned().unwrap_or_default();
        DomainView {
            id: id.clone(),
            name: if custom.is_empty() { id.clone() } else { custom.clone() },
            custom: !custom.is_empty(),
            peers: ps,
            first_seen: rec.first_seen,
            last_seen: rec.last_seen,
            is_current: *id == cur,
        }
    }).collect();
    out.sort_by(|a, b| b.is_current.cmp(&a.is_current).then(b.last_seen.cmp(&a.last_seen)));
    out
}

#[tauri::command]
fn rename_domain(domain: String, name: String) -> Result<(), String> {
    let mut s = settings::load();
    if name.trim().is_empty() { s.domains.remove(&domain); } else { s.domains.insert(domain, name.trim().to_string()); }
    settings::save(&s)
}

/// 在线设备 (id, ip, port)，供全量同步使用。
pub fn peers_for_sync() -> Vec<(String, String, u16)> {
    runtime::peers_for_sync()
}

#[tauri::command]
async fn full_sync() -> Result<usize, String> {
    tokio::task::spawn_blocking(transfer::full_sync)
        .await
        .map_err(|e| e.to_string())?
}


// ==================== 存储明细 ====================

#[derive(Serialize)]
struct StorageItem {
    kind: String,   // dm | group | relay
    id: String,
    name: String,
    size: u64,
    count: usize,
    detail: String,
}

#[derive(Serialize)]
struct StorageInfo {
    total: u64,
    items: Vec<StorageItem>,
}

#[tauri::command]
fn storage_info() -> StorageInfo {
    let base = settings::base_dir();
    let chats = base.join("chats");
    let groups = groups::load_groups();
    let s = settings::load();
    let mut items = Vec::new();
    let mut total = 0u64;

    let nick_of = |id: &str| -> String {
        s.peers.iter().find(|p| p.id == id).map(|p| p.nick.clone())
            .unwrap_or_else(|| {
                if id.len() > 10 { format!("{}…", &id[..10]) } else { id.to_string() }
            })
    };

    // 聊天记录
    if let Ok(rd) = std::fs::read_dir(&chats) {
        for e in rd.flatten() {
            let path = e.path();
            if path.extension().and_then(|x| x.to_str()) != Some("json") { continue; }
            let id = path.file_stem().and_then(|x| x.to_str()).unwrap_or("").to_string();
            let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            let count = settings::load_chat(&id).len();
            let (kind, name, detail) = if let Some(g) = groups.iter().find(|g| g.id == id) {
                ("group".to_string(), g.name.clone(),
                 format!("群聊 · {} 人", g.members.len()))
            } else {
                ("dm".to_string(), nick_of(&id),
                 format!("私聊 · {}", &id[..id.len().min(12)]))
            };
            total += size;
            items.push(StorageItem { kind, id, name, size, count, detail });
        }
    }

    // 中继缓存：按「发送者 → 接收者」分组
    let relay_path = base.join("relay_store.json");
    if let Ok(raw) = std::fs::read_to_string(&relay_path) {
        if let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(&raw) {
            let mut map: std::collections::HashMap<(String, String), (usize, u64)> =
                std::collections::HashMap::new();
            for it in &arr {
                let from = it["from_id"].as_str().unwrap_or("").to_string();
                let to = it["to"].as_str().unwrap_or("").to_string();
                let sz = it["cipher"].as_str().map(|c| c.len() as u64).unwrap_or(0);
                let ent = map.entry((from, to)).or_insert((0, 0));
                ent.0 += 1;
                ent.1 += sz;
            }
            for ((from, to), (cnt, sz)) in map {
                let name = format!("{} → {}", nick_of(&from), nick_of(&to));
                total += sz;
                items.push(StorageItem {
                    kind: "relay".into(),
                    id: format!("{}>{}", from, to),
                    name,
                    size: sz,
                    count: cnt,
                    detail: format!("{} 发给 {}", nick_of(&from), nick_of(&to)),
                });
            }
        }
    }

    items.sort_by(|a, b| b.size.cmp(&a.size));
    StorageInfo { total, items }
}

#[derive(Serialize)]
struct GraphNode {
    id: String,
    nick: String,
    kind: String,   // self | peer | online
    online: bool,
}

#[derive(Serialize)]
struct GraphEdge {
    from: String,
    to: String,
    kind: String,   // friend | domain | relay
    count: usize,
}

/// 关系图：节点 + 边，用于展示域内的连接与消息流向。
#[tauri::command]
fn graph_data() -> serde_json::Value {
    let s = settings::load();
    let online = peers();
    let mut nodes: Vec<GraphNode> = Vec::new();
    let mut edges: Vec<GraphEdge> = Vec::new();

    nodes.push(GraphNode {
        id: s.device_id.clone(), nick: s.nick.clone(), kind: "self".into(), online: true,
    });

    // 好友（已配对）
    for p in &s.peers {
        if p.id == s.device_id { continue; }
        let on = online.iter().any(|x| x.id == p.id);
        nodes.push(GraphNode { id: p.id.clone(), nick: p.nick.clone(), kind: "peer".into(), online: on });
        edges.push(GraphEdge {
            from: s.device_id.clone(), to: p.id.clone(),
            kind: "friend".into(), count: 0,
        });
    }

    // 同域但未配对（只出现在发现列表里）
    for p in &online {
        if p.id == s.device_id || s.peers.iter().any(|x| x.id == p.id) { continue; }
        nodes.push(GraphNode { id: p.id.clone(), nick: p.nick.clone(), kind: "online".into(), online: true });
        edges.push(GraphEdge {
            from: s.device_id.clone(), to: p.id.clone(),
            kind: "domain".into(), count: 0,
        });
    }

    // 别人之间的好友关系：来自各设备广播的好友列表
    for p in &online {
        for f in &p.friends {
            if f == &p.id || f.is_empty() { continue; }
            edges.push(GraphEdge {
                from: p.id.clone(), to: f.clone(), kind: "friend".into(), count: 0,
            });
        }
    }

    // 去重：无向边只保留一条，friend 优先于 domain
    let mut seen: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();
    let mut kept: Vec<GraphEdge> = Vec::new();
    edges.sort_by(|a, b| {
        let rank = |k: &str| match k { "friend" => 0, "relay" => 1, _ => 2 };
        rank(&a.kind).cmp(&rank(&b.kind))
    });
    for e in edges {
        let key = if e.from <= e.to { (e.from.clone(), e.to.clone()) } else { (e.to.clone(), e.from.clone()) };
        if seen.insert(key) { kept.push(e); }
    }
    let mut edges = kept;

    // 中继持有关系：谁缓存了「谁发给谁」的消息
    let base = settings::base_dir();
    if let Ok(raw) = std::fs::read_to_string(base.join("relay_store.json")) {
        if let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(&raw) {
            let mut agg: std::collections::HashMap<(String, String), usize> = std::collections::HashMap::new();
            for it in &arr {
                let from = it["from_id"].as_str().unwrap_or("").to_string();
                let to = it["to"].as_str().unwrap_or("").to_string();
                if from.is_empty() || to.is_empty() { continue; }
                // 记录「发送者 -> 持有者」这条流转边
                if let Some(hs) = it["holders"].as_array() {
                    for h in hs {
                        let hid = h.as_str().unwrap_or("");
                        if hid.is_empty() || hid == &from || hid == to { continue; }
                        *agg.entry((from.clone(), hid.to_string())).or_insert(0) += 1;
                    }
                }
            }
            for ((from, to), cnt) in agg {
                edges.push(GraphEdge { from, to, kind: "relay".into(), count: cnt });
            }
        }
    }

    serde_json::json!({"nodes": nodes, "edges": edges})
}

/// 清理某个会话的历史（保留会话本身）。
#[tauri::command]
fn clear_chat_history(id: String) -> Result<(), String> {
    let p = settings::base_dir().join("chats").join(format!("{}.json", id));
    std::fs::write(p, "[]").map_err(|e| e.to_string())
}

/// 清空中继缓存。
#[tauri::command]
fn clear_relay_cache() -> Result<(), String> {
    let p = settings::base_dir().join("relay_store.json");
    std::fs::write(p, "[]").map_err(|e| e.to_string())
}

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .setup(|app| {
            let _ = APP.set(app.handle().clone());
            // 首次启动生成长期密钥对
            let _ = crypto::load_keys();
            // 注册桌面端通知实现
            runtime::set_notify(Box::new(|peer_id, title, body| {
                tauri_notify_impl(peer_id, title, body);
            }));
            // 后台巡检：补公钥 + 定期全量对账（每人都是数据节点）
            std::thread::spawn(|| {
                std::thread::sleep(std::time::Duration::from_secs(10));
                loop {
                    for p in peers() {
                        if p.rank == 0 { continue; }
                        if crypto::has_key(&p.id) { continue; }
                        let _ = transfer::flush_outbox(p.id.clone(), p.ip.clone(), p.port);
                    }
                    // 全量同步：群消息 + 中继密文
                    let _ = transfer::full_sync();
                    // 群主定期广播成员表，让新成员尽快被所有成员知晓
                    let my_id = settings::load().device_id;
                    for g in groups::load_groups() {
                        if g.owner_id == my_id {
                            let _ = transfer::broadcast_members(g.id.clone());
                        }
                    }
                    std::thread::sleep(std::time::Duration::from_secs(300));
                }
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            // 维护窗口焦点状态，供通知判断使用
            if let tauri::WindowEvent::Focused(f) = event {
                WINDOW_FOCUSED.store(*f, Ordering::Relaxed);
            }
            // macOS：点关闭只隐藏窗口，应用留在后台继续收消息
            #[cfg(target_os = "macos")]
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                // 隐藏成功才阻止关闭；失败则按正常关闭处理，避免窗口关不掉
                if window.hide().is_ok() {
                    api.prevent_close();
                }
            }
            #[cfg(not(target_os = "macos"))]
            let _ = window;
        })
        .invoke_handler(tauri::generate_handler![
            list_groups,
            pick_group,
            bootstrap,
            get_settings,
            save_settings,
            set_nick,
            remove_peer,
            trust_peer,
            start_discovery,
            stop_discovery,
            peers,
            myself,
            local_ip,
            download_dir,
            start_receive,
            pair_request,
            send_files,
            pick_files,
            respond_request,
            feed,
            take_pair_results,
            take_inbox,
            chat_history,
            conversations,
            notify,
            platform,
            open_privacy_settings,
            group_list,
            group_create,
            group_invite,
            group_add_member,
            group_send,
            group_history,
            group_sync,
            group_remove_member,
            group_dissolve,
            group_shares,
            flush_outbox,
            outbox_count,
            files_size,
            has_key,
            log_error,
            full_sync,
            contacts,
            rename_domain,
            domains,
            storage_info,
            graph_data,
            clear_chat_history,
            clear_relay_cache,
            full_sync,
            contacts,
            rename_domain,
            domains,
            storage_info,
            graph_data,
            clear_chat_history,
            clear_relay_cache,
            notification_granted,
            request_notification,
            set_active_peer,
            clear_items,
        ])
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(|_app_handle, _event| {
            // macOS：点击 Dock 图标重新显示窗口
            #[cfg(target_os = "macos")]
            if let tauri::RunEvent::Reopen { .. } = _event {
                if let Some(w) = _app_handle.get_webview_window("main") {
                    let _ = w.show();
                    let _ = w.set_focus();
                }
            }
            #[cfg(not(target_os = "macos"))]
            let _ = (_app_handle, _event);
        });
}