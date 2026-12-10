mod rules;
mod tree;

use rules::{Alert, Engine};
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tree::{basename, ProcessTree};
use windows::core::w;
use windows::Win32::Foundation::{CloseHandle, GENERIC_READ};
use windows::Win32::Storage::FileSystem::*;
use windows::Win32::System::IO::DeviceIoControl;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
    ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

const SERVICE_NAME: &str = "SentinelSvc";

#[repr(C)]
struct SentinelEvent {
    kind: u32,
    pid: u32,
    ppid: u32,
    image: [u16; 260],
    cmdline: [u16; 512],
    data: [u16; 260],
}

// CTL_CODE(FILE_DEVICE_UNKNOWN=0x22, 0x800, METHOD_BUFFERED=0, FILE_READ_ACCESS=1)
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

fn data_dir() -> PathBuf {
    let base = std::env::var("PROGRAMDATA").unwrap_or_else(|_| r"C:\ProgramData".to_string());
    let dir = PathBuf::from(base).join("Sentinel");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

/// Komunikaty statusu: zawsze do sentinel.log, w trybie konsoli tez na ekran.
struct Out {
    console: bool,
    status: File,
    alerts: File,
}

impl Out {
    fn status(&mut self, msg: &str) {
        if self.console {
            println!("{msg}");
        }
        let _ = writeln!(self.status, "[{}] {msg}", now());
    }

    /// Szczegoly zdarzen: tylko w konsoli (w usludze byloby ich za duzo).
    fn event(&self, msg: &str) {
        if self.console {
            println!("{msg}");
        }
    }

    fn alert(&mut self, a: &Alert) {
        self.event(&format!(
            "!! ALERT [{}] {} chain={}",
            a.severity,
            a.rule,
            a.chain.join(" <- ")
        ));
        if !a.detail.is_empty() {
            self.event(&format!("      {}", a.detail));
        }
        if let Ok(line) = serde_json::to_string(a) {
            let _ = writeln!(self.alerts, "{line}");
            let _ = self.alerts.flush();
        }
        let _ = writeln!(
            self.status,
            "[{}] ALERT [{}] {}",
            now(),
            a.severity,
            a.rule
        );
    }
}

fn open_append(path: PathBuf) -> File {
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .expect("nie moge otworzyc pliku logu")
}

fn run(stop: Arc<AtomicBool>, console: bool) -> windows::core::Result<()> {
    let dir = data_dir();
    let mut out = Out {
        console,
        status: open_append(dir.join("sentinel.log")),
        alerts: open_append(dir.join("alerts.jsonl")),
    };

    // reguly: C:\ProgramData\Sentinel\rules.toml ma pierwszenstwo, inaczej wbudowane
    let text = std::fs::read_to_string(dir.join("rules.toml"))
        .unwrap_or_else(|_| DEFAULT_RULES.to_string());
    let engine = match Engine::from_toml(&text) {
        Ok(e) => e,
        Err(err) => {
            out.status(&format!("Blad w rules.toml: {err}"));
            return Ok(());
        }
    };

    // sterownik moze jeszcze nie dzialac: ponawiamy co 2 s
    let handle = loop {
        if stop.load(Ordering::SeqCst) {
            return Ok(());
        }
        let h = unsafe {
            CreateFileW(
                w!("\\\\.\\Sentinel"),
                GENERIC_READ.0,
                FILE_SHARE_MODE(0),
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        };
        match h {
            Ok(h) => break h,
            Err(_) => {
                out.status("Sterownik niedostepny, ponawiam za 2 s...");
                for _ in 0..40 {
                    if stop.load(Ordering::SeqCst) {
                        return Ok(());
                    }
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }
    };

    out.status(&format!(
        "Sentinel uruchomiony: {} regul, dane w {}",
        engine.len(),
        dir.display()
    ));

    let mut tree = ProcessTree::default();
    while !stop.load(Ordering::SeqCst) {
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
            thread::sleep(Duration::from_millis(50)); // pusta kolejka
            continue;
        }

        match ev.kind {
            1 => {
                let image = clean(&wstr(&ev.image));
                let cmd = wstr(&ev.cmdline);
                out.event(&format!(
                    "START pid={} ppid={} {}",
                    ev.pid,
                    ev.ppid,
                    basename(&image)
                ));
                out.event(&format!("      cmd: {cmd}"));
                tree.start(ev.pid, ev.ppid, image, cmd);
                for alert in engine.evaluate(&tree, ev.pid, now()) {
                    out.alert(&alert);
                }
            }
            2 => {
                let name = tree
                    .exit(ev.pid)
                    .map(|p| basename(&p.image))
                    .unwrap_or_else(|| "?".into());
                out.event(&format!("EXIT  pid={} {}", ev.pid, name));
            }
            3 => {
                let key = wstr(&ev.cmdline);
                let value = wstr(&ev.image);
                let data = wstr(&ev.data);
                let who = tree
                    .get(ev.pid)
                    .map(|p| basename(&p.image))
                    .unwrap_or_else(|| format!("pid {}", ev.pid));
                out.event(&format!("REG   {who} set {key}\\{value} = {data}"));
                for alert in engine.evaluate_registry(&tree, ev.pid, &key, &value, &data, now()) {
                    out.alert(&alert);
                }
            }
            _ => {}
        }
    }

    // zamykamy uchwyt, zeby `sc stop sentinel` mogl wyladowac sterownik
    unsafe {
        let _ = CloseHandle(handle);
    }
    out.status("Sentinel zatrzymany");
    Ok(())
}

// ---------- usluga Windows ----------

define_windows_service!(ffi_service_main, service_main);

fn service_main(_args: Vec<OsString>) {
    let _ = run_service();
}

fn status(state: ServiceState, accept: ServiceControlAccept) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accept,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    }
}

fn run_service() -> windows_service::Result<()> {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_handler = stop.clone();

    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            stop_handler.store(true, Ordering::SeqCst);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };

    let handle = service_control_handler::register(SERVICE_NAME, handler)?;
    handle.set_service_status(status(
        ServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
    ))?;

    let _ = run(stop, false);

    handle.set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty()))?;
    Ok(())
}

fn main() {
    if std::env::args().any(|a| a == "--console") {
        // tryb testowy: dziala na pierwszym planie, Ctrl+C konczy
        let stop = Arc::new(AtomicBool::new(false));
        let _ = run(stop, true);
    } else if let Err(e) = service_dispatcher::start(SERVICE_NAME, ffi_service_main) {
        eprintln!("Uruchom jako usluge (sc start {SERVICE_NAME}) albo z flaga --console. Blad: {e}");
    }
}