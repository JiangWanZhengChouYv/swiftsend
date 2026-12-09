//! 平台无关的运行时：发现服务状态、通知回调、在线设备查询。
//! 桌面端（tauri）与 iOS（Swift FFI）都复用这一层。

use crate::discovery::Peer;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

pub static DISCOVERY: OnceLock<Arc<Mutex<crate::discovery::DiscoveryState>>> = OnceLock::new();
pub static STOP: OnceLock<Arc<AtomicBool>> = OnceLock::new();
pub static SELF: OnceLock<(String, String, usize, u16)> = OnceLock::new();

/// 启动发现服务并注册全局状态。
pub fn start_discovery(
    id: String, nick: String, group: usize, port: u16, interval_ms: u64, rank: u64,
) -> std::io::Result<(Arc<Mutex<crate::discovery::DiscoveryState>>, Arc<AtomicBool>)> {
    let (state, stop) = crate::discovery::start(id.clone(), nick.clone(), group, port, interval_ms, rank)?;
    let _ = DISCOVERY.set(Arc::clone(&state));
    let _ = STOP.set(Arc::clone(&stop));
    let _ = SELF.set((id, nick, group, port));
    Ok((state, stop))
}

pub fn stop_discovery() {
    if let Some(s) = STOP.get() { s.store(true, Ordering::Relaxed); }
}

pub fn myself() -> Option<(String, String, usize, u16)> { SELF.get().cloned() }

/// 当前在线设备。
pub fn peers() -> Vec<Peer> {
    match DISCOVERY.get() {
        Some(s) => s.lock().map(|g| g.peers.values().cloned().collect()).unwrap_or_default(),
        None => Vec::new(),
    }
}

/// (id, ip, port)，供同步与中继使用。
pub fn peers_for_sync() -> Vec<(String, String, u16)> {
    peers().into_iter().map(|p| (p.id, p.ip, p.port)).collect()
}

// ---------- 通知回调 ----------

type NotifyFn = Box<dyn Fn(&str, &str, &str) + Send + Sync>;
static NOTIFY: OnceLock<NotifyFn> = OnceLock::new();

/// 平台注册通知实现（桌面弹系统通知，iOS 发本地通知）。
pub fn set_notify(f: NotifyFn) { let _ = NOTIFY.set(f); }

pub fn notify(peer_id: &str, title: &str, body: &str) {
    if let Some(f) = NOTIFY.get() { f(peer_id, title, body); }
}
