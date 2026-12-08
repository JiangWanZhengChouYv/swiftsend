//! 配对与传输：先配对（配对码 + 对方同意），配对成功后才可发消息与文件。

use crate::settings;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Item {
    pub id: String,
    pub peer_id: String,
    pub peer_nick: String,
    pub name: String,
    pub size: u64,
    pub sent: u64,
    pub dir: String,
    pub done: bool,
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pending {
    pub key: String,
    pub peer_id: String,
    pub peer_nick: String,
    pub ip: String,
    pub code: String,
    pub kind: String, // "pair" 或 "send"
    pub files: Vec<String>,
    pub preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMsg {
    pub id: String,
    pub peer_id: String,
    pub dir: String,
    pub text: String,
    pub ts: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairResult {
    pub peer_id: String,
    pub peer_nick: String,
    pub ok: bool,
    pub code: String,
    pub error: String,
}

pub struct Inner {
    pub items: Vec<Item>,
    pub pending: Vec<Pending>,
    pub inbox: Vec<ChatMsg>,
    pub decisions: VecDeque<(String, bool, bool)>,
    pub pair_results: Vec<PairResult>,
    pub save_dir: String,
    pub nick: String,
    pub device_id: String,
}

pub type Shared = Arc<Mutex<Inner>>;

fn shared() -> &'static Shared {
    static S: OnceLock<Shared> = OnceLock::new();
    S.get_or_init(|| Arc::new(Mutex::new(Inner {
        items: Vec::new(),
        pending: Vec::new(),
        inbox: Vec::new(),
        decisions: VecDeque::new(),
        pair_results: Vec::new(),
        save_dir: String::new(),
        nick: String::new(),
        device_id: String::new(),
    })))
}

pub fn state() -> Shared { Arc::clone(shared()) }

fn new_id() -> String { format!("{}", settings::now_ms()) }

/// 生成 6 位配对码。
fn gen_code() -> String {
    use rand::Rng;
    format!("{:06}", rand::thread_rng().gen_range(0..1_000_000u32))
}

pub fn start_receiver(port: u16, save_dir: String, nick: String, device_id: String) -> Result<String, String> {
    let listener = TcpListener::bind(("0.0.0.0", port))
        .map_err(|e| format!("监听端口 {} 失败：{}", port, e))?;
    {
        let s = shared();
        let mut g = s.lock().map_err(|e| e.to_string())?;
        g.save_dir = save_dir.clone();
        g.nick = nick;
        g.device_id = device_id;
    }
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            if let Ok(stream) = conn {
                std::thread::spawn(move || handle_incoming(stream));
            }
        }
    });
    Ok(format!("0.0.0.0:{}", port))
}

fn is_trusted(peer_id: &str) -> bool {
    settings::load().peers.iter().any(|p| p.id == peer_id && p.trusted)
}

fn mark_trusted(peer_id: &str, nick: &str, ip: &str, port: u16) {
    let mut s = settings::load();
    settings::upsert_peer(&mut s, settings::PeerRecord {
        id: peer_id.to_string(),
        nick: nick.to_string(),
        ip: ip.to_string(),
        port,
        trusted: true,
        last_seen: settings::now_ms(),
    });
    let _ = settings::save(&s);
}

/// 等待前端对某个 pending 做决定，最多等 60 秒。
fn wait_decision(key: &str) -> Option<bool> {
    let mut waited = 0u32;
    loop {
        std::thread::sleep(Duration::from_millis(150));
        waited += 150;
        let sh = shared();
        let mut g = match sh.lock() { Ok(v) => v, Err(_) => return None };
        if let Some(pos) = g.decisions.iter().position(|(k, _, _)| k == key) {
            let d = g.decisions.remove(pos)?;
            g.pending.retain(|p| p.key != key);
            return Some(d.1);
        }
        if waited > 60000 {
            g.pending.retain(|p| p.key != key);
            return None;
        }
    }
}

fn handle_incoming(mut stream: TcpStream) {
    stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
    let mut reader = BufReader::new(match stream.try_clone() { Ok(v) => v, Err(_) => return });
    let mut line = String::new();
    if reader.read_line(&mut line).unwrap_or(0) == 0 { return; }
    let head: serde_json::Value = match serde_json::from_str(line.trim()) {
        Ok(v) => v,
        Err(_) => return,
    };

    let peer_id = head["id"].as_str().unwrap_or("").to_string();
    let peer_nick = head["nick"].as_str().unwrap_or("未知设备").to_string();
    let peer_ip = stream.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default();
    let kind = head["t"].as_str().unwrap_or("");

    // ---------- 配对请求 ----------
    if kind == "pair" {
        if peer_id.is_empty() { return; }
        if is_trusted(&peer_id) {
            let _ = stream.write_all(b"{\"ok\":true,\"already\":true}\n");
            let _ = stream.flush();
            return;
        }
        let code = head["code"].as_str().unwrap_or("------").to_string();
        let key = new_id();
        {
            let sh = shared();
            let mut g = match sh.lock() { Ok(v) => v, Err(_) => return };
            g.pending.push(Pending {
                key: key.clone(),
                peer_id: peer_id.clone(),
                peer_nick: peer_nick.clone(),
                ip: peer_ip.clone(),
                code: code.clone(),
                kind: "pair".into(),
                files: Vec::new(),
                preview: String::new(),
            });
        }
        match wait_decision(&key) {
            Some(true) => {
                mark_trusted(&peer_id, &peer_nick, &peer_ip, 0);
                let _ = stream.write_all(b"{\"ok\":true}\n");
                let _ = stream.flush();
            }
            _ => {
                let _ = stream.write_all(b"{\"ok\":false}\n");
                let _ = stream.flush();
            }
        }
        return;
    }

    // ---------- 收发消息/文件（必须已配对） ----------
    if !is_trusted(&peer_id) {
        let _ = stream.write_all(b"{\"ok\":false,\"reason\":\"not_paired\"}\n");
        let _ = stream.flush();
        return;
    }
    let _ = stream.write_all(b"{\"ok\":true}\n");
    let _ = stream.flush();

    let save_dir = shared().lock().map(|g| g.save_dir.clone()).unwrap_or_default();
    loop {
        let mut h = String::new();
        match reader.read_line(&mut h) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let v: serde_json::Value = match serde_json::from_str(h.trim()) {
            Ok(v) => v, Err(_) => break,
        };
        match v["t"].as_str().unwrap_or("") {
            "file" => {
                let name = v["name"].as_str().unwrap_or("file").to_string();
                let size = v["size"].as_u64().unwrap_or(0);
                let id = new_id();
                {
                    let sh = shared();
                    let mut g = match sh.lock() { Ok(v) => v, Err(_) => return };
                    g.items.push(Item {
                        id: id.clone(), peer_id: peer_id.clone(), peer_nick: peer_nick.clone(),
                        name: name.clone(), size, sent: 0, dir: "in".into(), done: false, error: String::new(),
                    });
                }
                let path = Path::new(&save_dir).join(&name);
                let mut f = match File::create(&path) { Ok(v) => v, Err(_) => return };
                let mut left = size;
                let mut buf = [0u8; 65536];
                while left > 0 {
                    let n = match reader.read(&mut buf) { Ok(0) | Err(_) => break, Ok(n) => n };
                    let take = std::cmp::min(n as u64, left) as usize;
                    if f.write_all(&buf[..take]).is_err() { break; }
                    left -= take as u64;
                    let got = size - left;
                    if let Ok(mut g) = shared().lock() {
                        if let Some(it) = g.items.iter_mut().find(|x| x.id == id) { it.sent = got; }
                    }
                }
                let _ = f.flush();
                if let Ok(mut g) = shared().lock() {
                    if let Some(it) = g.items.iter_mut().find(|x| x.id == id) { it.done = true; }
                }
                let _ = settings::append_chat(&peer_id, vec![serde_json::json!({
                    "id": id, "peer_id": peer_id, "dir": "in", "type": "file",
                    "name": name, "size": size, "ts": settings::now_ms()
                })]);
            }
            "msg" => {
                let text = v["text"].as_str().unwrap_or("").to_string();
                if let Ok(mut g) = shared().lock() {
                    g.inbox.push(ChatMsg {
                        id: new_id(), peer_id: peer_id.clone(), dir: "in".into(),
                        text: text.clone(), ts: settings::now_ms(),
                    });
                }
                let _ = settings::append_chat(&peer_id, vec![serde_json::json!({
                    "id": new_id(), "peer_id": peer_id, "dir": "in", "type": "msg",
                    "text": text, "ts": settings::now_ms()
                })]);
                // 后台直接发通知，不依赖前端轮询
                crate::notify_background(&peer_id, &peer_nick, &text);
            }
            "bye" => break,
            _ => {}
        }
    }
}

/// 发起配对：立即返回配对码，结果通过 pair_results 异步通知前端。
pub fn pair_request(peer_ip: String, peer_port: u16, peer_id: String, peer_nick: String)
    -> Result<String, String>
{
    let (my_id, my_nick) = {
        let g = shared().lock().map_err(|e| e.to_string())?;
        (g.device_id.clone(), g.nick.clone())
    };
    let code = gen_code();
    let code2 = code.clone();
    std::thread::spawn(move || {
        let (ok, err) = do_pair(&peer_ip, peer_port, &peer_id, &peer_nick, &my_id, &my_nick, &code2);
        if ok {
            mark_trusted(&peer_id, &peer_nick, &peer_ip, peer_port);
        }
        if let Ok(mut g) = shared().lock() {
            g.pair_results.push(PairResult {
                peer_id: peer_id.clone(),
                peer_nick: peer_nick.clone(),
                ok,
                code: code2.clone(),
                error: err,
            });
        }
    });
    Ok(code)
}

/// 实际执行配对握手，返回 (是否成功, 错误信息)。
fn do_pair(peer_ip: &str, peer_port: u16, _peer_id: &str, _peer_nick: &str,
           my_id: &str, my_nick: &str, code: &str) -> (bool, String) {
    let mut stream = match TcpStream::connect((peer_ip, peer_port)) {
        Ok(s) => s,
        Err(e) => return (false, format!("连接失败：{}", e)),
    };
    stream.set_nodelay(true).ok();
    stream.set_read_timeout(Some(Duration::from_secs(75))).ok();

    let hello = serde_json::json!({
        "t": "pair", "id": my_id, "nick": my_nick, "code": code
    });
    if stream.write_all(format!("{}\n", hello).as_bytes()).is_err() {
        return (false, "发送失败".to_string());
    }
    let _ = stream.flush();

    let mut reader = BufReader::new(match stream.try_clone() { Ok(v) => v, Err(_) => return (false, "连接异常".into()) });
    let mut resp = String::new();
    if reader.read_line(&mut resp).unwrap_or(0) == 0 {
        return (false, "对方未响应".to_string());
    }
    if resp.contains("\"ok\":true") {
        (true, String::new())
    } else {
        (false, "对方拒绝配对".to_string())
    }
}

/// 发送消息/文件：立即返回，实际传输在后台线程。
pub fn send(peer_ip: String, peer_port: u16, peer_id: String, peer_nick: String,
            paths: Vec<String>, text: Option<String>) -> Result<(), String> {
    if !is_trusted(&peer_id) {
        return Err("尚未配对，请先配对".to_string());
    }
    let items = state();
    let mut pending: Vec<(String, String, u64, String)> = Vec::new();
    for p in &paths {
        let name = Path::new(p).file_name().and_then(|x| x.to_str()).unwrap_or("file").to_string();
        let size = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
        let id = new_id();
        if let Ok(mut g) = items.lock() {
            g.items.push(Item {
                id: id.clone(), peer_id: peer_id.clone(), peer_nick: peer_nick.clone(),
                name: name.clone(), size, sent: 0, dir: "out".into(), done: false, error: String::new(),
            });
        }
        pending.push((id, p.clone(), size, name));
    }

    // 本地先记录文字消息，界面立即显示
    if let Some(ref t) = text {
        let _ = settings::append_chat(&peer_id, vec![serde_json::json!({
            "id": new_id(), "peer_id": peer_id, "dir": "out", "type": "msg",
            "text": t, "ts": settings::now_ms()
        })]);
    }

    std::thread::spawn(move || {
        let mut stream = match TcpStream::connect((peer_ip.clone(), peer_port)) {
            Ok(s) => s,
            Err(e) => {
                if let Ok(mut g) = items.lock() {
                    for (id, _, _, _) in &pending {
                        if let Some(it) = g.items.iter_mut().find(|x| &x.id == id) {
                            it.done = true; it.error = format!("连接失败：{}", e);
                        }
                    }
                }
                return;
            }
        };
        stream.set_nodelay(true).ok();
        stream.set_read_timeout(Some(Duration::from_secs(15))).ok();

        let (my_id, my_nick) = {
            let g = match items.lock() { Ok(v) => v, Err(_) => return };
            (g.device_id.clone(), g.nick.clone())
        };
        let hello = serde_json::json!({
            "t": "send", "id": my_id, "nick": my_nick,
            "files": pending.iter().map(|x| x.3.clone()).collect::<Vec<_>>(),
        });
        if stream.write_all(format!("{}\n", hello).as_bytes()).is_err() { return; }
        let _ = stream.flush();

        let mut reader = BufReader::new(match stream.try_clone() { Ok(v) => v, Err(_) => return });
        let mut resp = String::new();
        let accepted = reader.read_line(&mut resp).map(|n| n > 0).unwrap_or(false)
            && resp.contains("\"ok\":true");
        if !accepted {
            if let Ok(mut g) = items.lock() {
                for (id, _, _, _) in &pending {
                    if let Some(it) = g.items.iter_mut().find(|x| &x.id == id) {
                        it.done = true;
                        it.error = "对方未配对或已拒绝".to_string();
                    }
                }
            }
            return;
        }

        if let Some(t) = text {
            let frame = serde_json::json!({"t": "msg", "text": t});
            let _ = stream.write_all(format!("{}\n", frame).as_bytes());
        }

        for (id, path, size, name) in pending {
            let head = serde_json::json!({"t": "file", "name": name, "size": size});
            if stream.write_all(format!("{}\n", head).as_bytes()).is_err() {
                if let Ok(mut g) = items.lock() {
                    if let Some(it) = g.items.iter_mut().find(|x| x.id == id) {
                        it.done = true; it.error = "写入失败".to_string();
                    }
                }
                continue;
            }
            let mut f = match File::open(&path) { Ok(v) => v, Err(_) => continue };
            let mut buf = [0u8; 65536];
            let mut sent = 0u64;
            loop {
                match f.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if stream.write_all(&buf[..n]).is_err() { break; }
                        sent += n as u64;
                        if let Ok(mut g) = items.lock() {
                            if let Some(it) = g.items.iter_mut().find(|x| x.id == id) { it.sent = sent; }
                        }
                    }
                    Err(_) => break,
                }
            }
            if let Ok(mut g) = items.lock() {
                if let Some(it) = g.items.iter_mut().find(|x| x.id == id) { it.done = true; }
            }
            let _ = settings::append_chat(&peer_id, vec![serde_json::json!({
                "id": id, "peer_id": peer_id, "dir": "out", "type": "file",
                "name": name, "size": size, "ts": settings::now_ms()
            })]);
        }
        let _ = stream.write_all(b"{\"t\":\"bye\"}\n");
        let _ = stream.flush();
    });

    Ok(())
}

pub fn decide(key: String, accept: bool, remember: bool) -> Result<(), String> {
    let sh = shared();
    let mut g = sh.lock().map_err(|e| e.to_string())?;
    g.decisions.push_back((key, accept, remember));
    Ok(())
}
