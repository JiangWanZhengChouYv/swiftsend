//! UDP 广播发现：设备广播自己，同网段设备主动应答。
//! 不逐 IP 扫描，不受固定网段限制——有啥设备扫啥设备。

use crate::config::{group_ports, PORT_RANGES};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAGIC: &str = "SWIFTSEND1";
const MSG_HELLO: u8 = 1;
const MSG_HERE: u8 = 2;

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Peer {
    pub id: String,
    pub nick: String,
    pub ip: String,
    pub port: u16,
    pub seen: u64,
    /// 加入序号，最小者为域管理员
    #[serde(default)]
    pub rank: u64,
    /// 对方的好友 id 列表（用于画关系图）
    #[serde(default)]
    pub friends: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Packet {
    pub m: String,
    pub k: u8,
    pub id: String,
    pub nick: String,
    pub port: u16,
    /// 加入序号，最小者为域管理员
    #[serde(default)]
    pub rank: u64,
    /// 对方的好友 id 列表（用于画关系图）
    #[serde(default)]
    pub friends: Vec<String>,
}

/// 检查某端口是否被占用（尝试独占绑定）。
pub fn port_free(port: u16) -> bool {
    UdpSocket::bind(("0.0.0.0", port)).is_ok()
}

/// 端口段自动配：选第一组 8 个端口全空闲的；都不空则选占用最少的；全满返回 None。
pub fn auto_pick_group() -> Option<(usize, Vec<u16>)> {
    let mut best: Option<(usize, usize, Vec<u16>)> = None;
    for (idx, _) in PORT_RANGES.iter().enumerate() {
        let ports = group_ports(idx + 1)?;
        let free = ports.iter().filter(|&&p| port_free(p)).count();
        if free == ports.len() {
            return Some((idx + 1, ports)); // 全空闲，直接选
        }
        if best.as_ref().map_or(true, |(_, bf, _)| free > *bf) {
            best = Some((idx + 1, free, ports));
        }
    }
    best.filter(|(_, free, _)| *free > 0).map(|(g, _, p)| (g, p))
}

/// 手动指定组，检查组内可用端口；全占用返回 None。
pub fn manual_group(group: usize) -> Option<Vec<u16>> {
    let ports = group_ports(group)?;
    let usable: Vec<u16> = ports.into_iter().filter(|&p| port_free(p)).collect();
    if usable.is_empty() { None } else { Some(usable) }
}

/// 发现服务状态，供前端轮询。
#[derive(Debug, Default)]
pub struct DiscoveryState {
    pub peers: HashMap<String, Peer>,
}

/// 启动发现服务：广播 HELLO + 监听 HERE/HELLO。
/// 返回 (共享状态, 关闭句柄)。
/// 枚举本机各网卡的广播地址。
/// iOS 上 255.255.255.255 会返回 No route to host，必须用子网广播地址。
fn local_broadcasts() -> Vec<String> {
    let mut out: Vec<String> = vec!["127.0.0.1".to_string()];
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) == 0 {
            let mut cur = ifap;
            while !cur.is_null() {
                let ifa = &*cur;
                if !ifa.ifa_dstaddr.is_null() && !ifa.ifa_addr.is_null() {
                    let sa = &*ifa.ifa_addr;
                    if sa.sa_family as i32 == libc::AF_INET {
                        let b = &*(ifa.ifa_dstaddr as *const libc::sockaddr_in);
                        let ip = std::net::Ipv4Addr::from(u32::from_be(b.sin_addr.s_addr));
                        // 跳过自分配地址段（169.254.x.x），该网段没有真实路由
                        if ip.octets()[0] == 169 && ip.octets()[1] == 254 { }
                        else {
                            let s = ip.to_string();
                            if !out.contains(&s) { out.push(s); }
                        }
                    }
                }
                cur = ifa.ifa_next;
            }
            libc::freeifaddrs(ifap);
        }
    }
    out
}

pub fn start(
    id: String,
    nick: String,
    _group: usize,
    port: u16,
    interval_ms: u64,
    rank: u64,
) -> std::io::Result<(Arc<Mutex<DiscoveryState>>, Arc<AtomicBool>)> {
    let sock = UdpSocket::bind(("0.0.0.0", port))?;
    sock.set_broadcast(true)?;
    sock.set_read_timeout(Some(Duration::from_millis(200)))?;

    let state = Arc::new(Mutex::new(DiscoveryState::default()));
    let stop = Arc::new(AtomicBool::new(false));

    // 广播线程：每 1.5s 向所有网卡的广播地址发 HELLO。
    {
        let sock = sock.try_clone()?;
        let stop = Arc::clone(&stop);
        let hello = Packet {
            m: MAGIC.to_string(),
            k: MSG_HELLO,
            id: id.clone(),
            nick: nick.clone(),
            port,
            rank,
            friends: Vec::new(),
        };
        std::thread::spawn(move || {
            // 目标端口：10 组首端口 + 自己的端口，覆盖同机多实例与不同组的情况
            let mut targets: Vec<u16> = crate::config::PORT_RANGES.iter().map(|&(lo, _)| lo).collect();
            if !targets.contains(&port) { targets.push(port); }
            while !stop.load(Ordering::Relaxed) {
                // 广播前刷新好友列表，让同域设备能拼出全局关系
                let mut pkt = hello.clone();
                pkt.friends = crate::settings::load().peers.iter().map(|p| p.id.clone()).collect();
                let bytes = serde_json::to_vec(&pkt).unwrap_or_default();
                let mut errs = 0;
                let mut last = String::new();
                let bcasts = local_broadcasts();
                for p in &targets {
                    for b in &bcasts {
                        if let Err(e) = sock.send_to(&bytes, (b.as_str(), *p)) {
                            errs += 1;
                            last = format!("{}:{} -> {}", b, p, e);
                        }
                    }
                }
                if errs > 0 {
                    eprintln!("[broadcast] {}/{} 失败，最后错误 {}", errs, targets.len() * bcasts.len(), last);
                }
                // 定向广播地址，覆盖多网卡与跨网段
                for b in ["192.168.0.255", "192.168.1.255", "192.168.6.255", "192.168.8.255", "192.168.9.255"] {
                    let _ = sock.send_to(&bytes, (b, port));
                }
                std::thread::sleep(Duration::from_millis(interval_ms));
            }
        });
    }

    // 清理线程：移除 8 秒未见的设备。
    {
        let state = Arc::clone(&state);
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_secs(2));
                let mut s = state.lock().unwrap();
                let t = now_ms();
                s.peers.retain(|_, p| t - p.seen < 8000);
            }
        });
    }

    // 接收线程。
    {
        let state = Arc::clone(&state);
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut last_hello = Instant::now();
            while !stop.load(Ordering::Relaxed) {
                let mut buf = vec![0u8; 2048];
                let (len, addr) = match sock.recv_from(&mut buf) {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                buf.truncate(len);
                let pkt: Packet = match serde_json::from_slice(&buf) {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                if pkt.m != MAGIC || pkt.id == id {
                    continue;
                }
                let ip = match addr.ip() {
                    IpAddr::V4(v) => v,
                    IpAddr::V6(_) => continue,
                };
                if ip == Ipv4Addr::UNSPECIFIED {
                    continue;
                }
                {
                    let mut s = state.lock().unwrap();
                    s.peers.insert(pkt.id.clone(), Peer {
                        id: pkt.id.clone(),
                        nick: pkt.nick.clone(),
                        ip: ip.to_string(),
                        port: pkt.port,
                        seen: now_ms(),
                        rank: pkt.rank,
                        friends: pkt.friends.clone(),
                    });
                }
                // 收到 HELLO 就回一个 HERE（避免互相刷屏：限频 500ms）
                if pkt.k == MSG_HELLO && last_hello.elapsed() > Duration::from_millis(500) {
                    last_hello = Instant::now();
                    let here = Packet {
                        m: MAGIC.to_string(),
                        k: MSG_HERE,
                        id: id.clone(),
                        nick: nick.clone(),
                        port,
                        rank,
                        friends: crate::settings::load().peers.iter().map(|p| p.id.clone()).collect(),
                    };
                    if let Ok(b) = serde_json::to_vec(&here) {
                        let _ = sock.send_to(&b, SocketAddr::new(IpAddr::V4(ip), pkt.port));
                    }
                }
            }
        });
    }

    Ok((state, stop))
}
