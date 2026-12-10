use windows::core::w;
use windows::Win32::Foundation::GENERIC_READ;
use windows::Win32::Storage::FileSystem::*;
use windows::Win32::System::IO::DeviceIoControl;

#[repr(C)]
#[derive(Default, Debug)]
struct SentinelEvent {
    kind: u32,
    pid: u32,
    ppid: u32,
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

    let mut ev = SentinelEvent::default();
    let mut returned = 0u32;
    unsafe {
        DeviceIoControl(
            handle,
            IOCTL_SENTINEL_GET_EVENT,
            None,
            0,
            Some(&mut ev as *mut _ as *mut _),
            std::mem::size_of::<SentinelEvent>() as u32,
            Some(&mut returned),
            None,
        )?;
    }
    println!("got {} bytes: {:?}", returned, ev);
    Ok(())
}
