mod rules;
mod tree;

use rules::{Alert, Engine};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tree::{basename, ProcessTree};
use windows::core::w;
use windows::Win32::Foundation::GENERIC_READ;
use windows::Win32::Storage::FileSystem::*;
use windows::Win32::System::IO::DeviceIoControl;

#[repr(C)]
struct SentinelEvent {
    kind: u32,
    pid: u32,
    ppid: u32,
    image: [u16; 260],
    cmdline: [u16; 512],
    data: [u16; 260],
}

const IOCTL_SENTINEL_GET_EVENT: u32 = (0x22 << 16) | (1 << 14) | (0x800 << 2);
const DEFAULT_RULES: &str = include_str!("../rules.toml");

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn wstr(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

fn clean(path: &str) -> String {
    path.strip_prefix(r"\??\").unwrap_or(path).to_string()
}

fn emit(alert: &Alert, log: &mut File) {
    println!(
        "!! ALERT [{}] {} chain={}",
        alert.severity,
        alert.rule,
        alert.chain.join(" <- ")
    );
    if !alert.detail.is_empty() {
        println!("      {}", alert.detail);
    }
    if let Ok(line) = serde_json::to_string(alert) {
        let _ = writeln!(log, "{line}");
    }
}

fn main() -> windows::core::Result<()> {
    
    let text = std::fs::read_to_string("rules.toml").unwrap_or_else(|_| DEFAULT_RULES.to_string());
    let engine = match Engine::from_toml(&text) {
        Ok(e) => e,
        Err(err) => {
            eprintln!("Blad w rules.toml: {err}");
            return Ok(());
        }
    };

    let mut log = OpenOptions::new()
        .create(true)
        .append(true)
        .open("alerts.jsonl")
        .expect("alerts.jsonl");

    let handle = unsafe {
        CreateFileW(
            w!("\\\\.\\Sentinel"),
            GENERIC_READ.0,
            FILE_SHARE_MODE(0),
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )?
    };
    println!(
        "Sentinel: {} regul, alerty -> alerts.jsonl. Ctrl+C konczy.",
        engine.len()
    );

    let mut tree = ProcessTree::default();
    loop {
        let mut ev: SentinelEvent = unsafe { std::mem::zeroed() };
        let mut returned = 0u32;
        let r = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_SENTINEL_GET_EVENT,
                None,
                0,
                Some(&mut ev as *mut _ as *mut _),
                std::mem::size_of::<SentinelEvent>() as u32,
                Some(&mut returned),
                None,
            )
        };
        if r.is_err() {
            thread::sleep(Duration::from_millis(50)); 
            continue;
        }

        match ev.kind {
            1 => {
                let image = clean(&wstr(&ev.image));
                let cmd = wstr(&ev.cmdline);
                println!("START pid={} ppid={} {}", ev.pid, ev.ppid, basename(&image));
                println!("      cmd: {}", cmd);
                tree.start(ev.pid, ev.ppid, image, cmd);
                for alert in engine.evaluate(&tree, ev.pid, now()) {
                    emit(&alert, &mut log);
                }
            }
            2 => {
                let name = tree
                    .exit(ev.pid)
                    .map(|p| basename(&p.image))
                    .unwrap_or_else(|| "?".into());
                println!("EXIT  pid={} {}", ev.pid, name);
            }
            3 => {
                let key = wstr(&ev.cmdline);
                let value = wstr(&ev.image);
                let data = wstr(&ev.data);
                let who = tree
                    .get(ev.pid)
                    .map(|p| basename(&p.image))
                    .unwrap_or_else(|| format!("pid {}", ev.pid));
                println!("REG   {who} set {key}\\{value} = {data}");
                for alert in engine.evaluate_registry(&tree, ev.pid, &key, &value, &data, now()) {
                    emit(&alert, &mut log);
                }
            }
            _ => {}
        }
    }
}