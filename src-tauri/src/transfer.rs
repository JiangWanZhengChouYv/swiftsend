//! 会话传输：先握手（可要求接收方确认），再传文件或文本消息。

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
    pub files: Vec<String>,
    pub is_msg: bool,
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

pub struct Inner {
    pub items: Vec<Item>,
    pub pending: Vec<Pending>,
    pub inbox: Vec<ChatMsg>,
    pub decisions: VecDeque<(String, bool, bool)>,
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
        save_dir: String::new(),
        nick: String::new(),
        device_id: String::new(),
    })))
}

pub fn state() -> Shared { Arc::clone(shared()) }

fn new_id() -> String { format!("{}", settings::now_ms()) }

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

fn handle_incoming(mut stream: TcpStream) {
    stream.set_read_timeout(Some(Duration::from_secs(120))).ok();
    let mut reader = BufReader::new(match stream.try_clone() { Ok(v) => v, Err(_) => return });
    let mut line = String::new();
    if reader.read_line(&mut line).unwrap_or(0) == 0 { return; }
    let hello: serde_json::Value = match serde_json::from_str(line.trim()) {
        Ok(v) => v,
        Err(_) => return,
    };
    let peer_id = hello["id"].as_str().unwrap_or("").to_string();
    let peer_nick = hello["nick"].as_str().unwrap_or("未知设备").to_string();
    let files: Vec<String> = hello["files"].as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();
    let preview = hello["preview"].as_str().unwrap_or("").to_string();
    let is_msg = files.is_empty();

    let trusted = {
        let s = settings::load();
        s.peers.iter().any(|p| p.id == peer_id && p.trusted)
    };
    if !trusted {
        let key = new_id();
        {
            let sh = shared();
            let mut g = match sh.lock() { Ok(v) => v, Err(_) => return };
            g.pending.push(Pending {
                key: key.clone(),
                peer_id: peer_id.clone(),
                peer_nick: peer_nick.clone(),
                ip: stream.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default(),
                files: files.clone(),
                is_msg,
                preview: preview.clone(),
            });
        }
        let mut waited = 0u32;
        let decision = loop {
            std::thread::sleep(Duration::from_millis(200));
            waited += 200;
            let sh = shared();
            let mut g = match sh.lock() { Ok(v) => v, Err(_) => return };
            if let Some(pos) = g.decisions.iter().position(|(k, _, _)| *k == key) {
                let d = g.decisions.remove(pos).unwrap();
                g.pending.retain(|p| p.key != key);
                break Some(d);
            }
            if waited > 60000 { g.pending.retain(|p| p.key != key); break None; }
        };
        match decision {
            Some((_, true, remember)) => {
                if remember {
                    let mut s = settings::load();
                    settings::upsert_peer(&mut s, settings::PeerRecord {
                        id: peer_id.clone(), nick: peer_nick.clone(),
                        ip: stream.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default(),
                        port: 0, trusted: true, last_seen: settings::now_ms(),
                    });
                    let _ = settings::save(&s);
                }
                let _ = stream.write_all(b"{\"ok\":true}\n");
            }
            _ => { let _ = stream.write_all(b"{\"ok\":false}\n"); return; }
        }
    } else {
        let _ = stream.write_all(b"{\"ok\":true}\n");
    }
    let _ = stream.flush();

    let save_dir = shared().lock().map(|g| g.save_dir.clone()).unwrap_or_default();
    loop {
        let mut head = String::new();
        match reader.read_line(&mut head) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let v: serde_json::Value = match serde_json::from_str(head.trim()) {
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
                let m = ChatMsg {
                    id: new_id(), peer_id: peer_id.clone(), dir: "in".into(),
                    text: text.clone(), ts: settings::now_ms(),
                };
                if let Ok(mut g) = shared().lock() { g.inbox.push(m); }
                let _ = settings::append_chat(&peer_id, vec![serde_json::json!({
                    "id": new_id(), "peer_id": peer_id, "dir": "in", "type": "msg",
                    "text": text, "ts": settings::now_ms()
                })]);
            }
            "bye" => break,
            _ => {}
        }
    }
}

pub fn send(peer_ip: String, peer_port: u16, peer_id: String, peer_nick: String,
            paths: Vec<String>, text: Option<String>) -> Result<(), String> {
    let mut stream = TcpStream::connect((peer_ip.clone(), peer_port))
        .map_err(|e| format!("连接 {} 失败：{}", peer_ip, e))?;
    stream.set_nodelay(true).ok();

    let (nick, my_id) = {
        let g = shared().lock().map_err(|e| e.to_string())?;
        (g.nick.clone(), g.device_id.clone())
    };
    let names: Vec<String> = paths.iter()
        .map(|p| Path::new(p).file_name().and_then(|x| x.to_str()).unwrap_or("file").to_string())
        .collect();
    let preview = text.clone().unwrap_or_else(|| names.join(", "));
    let hello = serde_json::json!({
        "t": "hello", "id": my_id, "nick": nick,
        "files": names, "preview": preview
    });
    stream.write_all(format!("{}\n", hello).as_bytes()).map_err(|e| e.to_string())?;
    stream.flush().ok();

    let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
    let mut resp = String::new();
    reader.read_line(&mut resp).map_err(|e| e.to_string())?;
    if !resp.contains("\"ok\":true") {
        return Err("对方拒绝接收".to_string());
    }

    if let Some(t) = text {
        let frame = serde_json::json!({"t": "msg", "text": t});
        stream.write_all(format!("{}\n", frame).as_bytes()).map_err(|e| e.to_string())?;
        let _ = settings::append_chat(&peer_id, vec![serde_json::json!({
            "id": new_id(), "peer_id": peer_id, "dir": "out", "type": "msg",
            "text": t, "ts": settings::now_ms()
        })]);
    }

    if !paths.is_empty() {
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
        std::thread::spawn(move || {
            for (id, path, size, name) in pending {
                let head = serde_json::json!({"t": "file", "name": name, "size": size});
                if stream.write_all(format!("{}\n", head).as_bytes()).is_err() { break; }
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
    } else {
        let _ = stream.write_all(b"{\"t\":\"bye\"}\n");
        let _ = stream.flush();
    }
    Ok(())
}

pub fn decide(key: String, accept: bool, remember: bool) -> Result<(), String> {
    let sh = shared();
    let mut g = sh.lock().map_err(|e| e.to_string())?;
    g.decisions.push_back((key, accept, remember));
    Ok(())
}
