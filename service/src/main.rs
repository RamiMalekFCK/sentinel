use std::{thread, time::Duration};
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
}

// CTL_CODE(FILE_DEVICE_UNKNOWN=0x22, 0x800, METHOD_BUFFERED=0, FILE_READ_ACCESS=1)
const IOCTL_SENTINEL_GET_EVENT: u32 = (0x22 << 16) | (1 << 14) | (0x800 << 2);

fn main() -> windows::core::Result<()> {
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
    println!("Sentinel client running. Ctrl+C to quit.");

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
        match r {
            Ok(()) => {
                let len = ev.image.iter().position(|&c| c == 0).unwrap_or(260);
                let img = String::from_utf16_lossy(&ev.image[..len]);
                let kind = if ev.kind == 1 { "START" } else { "EXIT " };
                println!("{kind} pid={} ppid={} {img}", ev.pid, ev.ppid);
            }
            Err(_) => thread::sleep(Duration::from_millis(50)), // pusta kolejka
        }
    }
}