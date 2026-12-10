# Sentinel

A small EDR-style tool I built to learn how Windows works at the kernel level.
A driver I wrote in C++ watches process creation and autostart registry writes
inside the kernel and passes the events to a Rust program, which matches them
against rules and writes alerts to a JSON file.

I only run it in a VM with test-signing on. Not recommended to load it on a real machine.

![alert demo](docs/demo-alert.png)

## How it works

```
kernel driver (C++)                         Rust program
 PsSetCreateProcessNotifyRoutineEx           reads events with DeviceIoControl
 CmRegisterCallbackEx (registry)             keeps a process tree
   -> queue (non-paged pool, spinlock) -->   checks rules.toml
   -> \\.\Sentinel device + IOCTL            writes alerts.jsonl
```

The driver does as little as possible: it copies the event into a queue and
that's it. Process events carry PID, parent PID, image path and command line.
Registry events carry the writing process, key path, value name and data.
All detection is in Rust, so a wrong rule can't blue-screen the VM.

The queue is limited to 4096 events. If the Rust side is too slow, the driver
drops new events instead of eating all the memory.

The registry callback filters in the kernel: only `CurrentVersion\Run*`,
`Winlogon` and `Image File Execution Options` keys are reported, because the
registry is written thousands of times per minute and would flood the queue.

## Rules

Rules are in `service/rules.toml`. Every field in a rule has to match (AND).
Process rules use: `image`, `parent`, `ancestor`, `path_contains`,
`cmdline_contains`. Registry rules (`event = "registry"`) use: `image`
(the writing process), `key_contains`, `data_contains`.

| Rule | Level | What it catches | MITRE |
|---|---|---|---|
| office-spawns-shell | HIGH | Word/Excel/etc. starting cmd or PowerShell | T1204, T1059 |
| powershell-encoded | HIGH | PowerShell with `-EncodedCommand` | T1059.001 |
| powershell-download-cradle | HIGH | PowerShell downloading something | T1105 |
| certutil-download | MEDIUM | `certutil -urlcache` | T1105 |
| exec-from-temp | MEDIUM | program started from a Temp folder | T1204 |
| shell-under-browser | LOW | shell with a browser as an ancestor | T1189 |
| registry-run-key | MEDIUM | value written to a Run/RunOnce key | T1547.001 |
| registry-run-suspicious-target | HIGH | autostart pointing at Temp/AppData or a script host | T1547.001 |
| ifeo-debugger | HIGH | Image File Execution Options modified | T1546.012 |
| winlogon-modified | MEDIUM | Winlogon value written | T1547.004 |

Example alerts:

```json
{"rule":"powershell-encoded","severity":"HIGH",
 "pid":7032,"ppid":6132,
 "cmdline":"powershell  -NoProfile -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIABoAGkA",
 "chain":["powershell.exe","cmd.exe"]}

{"rule":"registry-run-suspicious-target","severity":"HIGH",
 "image":"C:\\Windows\\system32\\reg.exe",
 "detail":"...\\CurrentVersion\\Run\\SentinelTest = C:\\Users\\Public\\AppData\\Local\\Temp\\u.exe",
 "chain":["reg.exe","cmd.exe"]}
```

## Progress

- [x] driver loads and unloads in a VM
- [x] process start/exit monitor
- [x] device + IOCTL, Rust client
- [x] event queue with spinlock
- [x] process tree, rule engine, JSON alerts, unit tests
- [x] command line in events + rules on it
- [x] registry monitoring (autostart keys) + registry rules
- [ ] run the client as a Windows service
- [ ] file minifilter (ransomware-like behaviour)

## Known limitations

- Processes started before the client are not in the process tree, so their
  image path is empty in some alerts.
- `winlogon-modified` can fire on normal system activity (no allowlist yet).
- No log rotation.
- Only tested in a VM with test-signing, not meant for a real machine.

## Build and run

You need Visual Studio 2022 with C++, the Windows SDK + WDK, and Rust (MSVC).

Driver: open `Sentinel.sln`, Debug/x64, build. The linker needs
`/INTEGRITYCHECK`, otherwise `PsSetCreateProcessNotifyRoutineEx` fails with
access denied. Then sign it with a self-signed cert:

```
signtool sign /fd SHA256 /sha1 <thumbprint> Sentinel.sys
```

Rust part:

```
cd service
cargo test
cargo build --release
```

In the test VM (`bcdedit /set testsigning on`, Secure Boot off):

```
certutil -addstore Root SentinelTest.cer
certutil -addstore TrustedPublisher SentinelTest.cer
sc create sentinel type= kernel binPath= C:\Sentinel.sys
sc start sentinel
sentinel-cli.exe
```

Stop the client with Ctrl+C before `sc stop sentinel`, otherwise the driver
can't unload. Kernel messages show up in DebugView (Capture Kernel).

To trigger a process alert without anything malicious, copy cmd.exe as
`winword.exe` and start PowerShell from it:

```
copy C:\Windows\System32\cmd.exe C:\test\winword.exe
C:\test\winword.exe /c powershell -NoProfile -Command exit
```

To trigger a registry alert (and clean up right after):

```
reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v SentinelTest /t REG_SZ /d "C:\Users\Public\AppData\Local\Temp\u.exe" /f
reg delete HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v SentinelTest /f
```

## Things that went wrong (and what I learned)

- Visual Studio's "new test certificate" button kept failing, so I made the
  certificate with PowerShell and sign the .sys by hand with signtool. Every
  rebuild overwrites the signature, so I have to sign again each time.
- The driver wouldn't start with error 577 until I trusted my cert in both the
  Root and TrustedPublisher stores inside the VM.
- Process callbacks can run at raised IRQL, so the queue uses non-paged pool
  and a spinlock instead of normal paged memory.
- The client needs the driver running first (otherwise error 2, device not found).
- The registry callback sees a pointer to the value data that can come from user
  mode, so it is copied inside `__try/__except`, because an invalid pointer in
  the kernel means a blue screen.
- My `.gitignore` was saved as `.gitignore.txt` at first, so build output ended
  up in the repo and I had to untrack it.
- Setting up the VM took a lot longer than writing the driver.
