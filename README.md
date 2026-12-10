# Sentinel
A small EDR-style tool. A driver I wrote in
C++ watches process creation inside the kernel and passes the events to a Rust
program, which matches them against rules and writes alerts to a JSON file.
Not RECOMENDED loading it on a real machine.

![alert demo](docs/demo-alert.png)

## How it works

```
kernel driver (C++)                        Rust program
 PsSetCreateProcessNotifyRoutineEx          reads events with DeviceIoControl
   -> queue (non-paged pool, spinlock) -->  keeps a process tree
   -> \\.\Sentinel device + IOCTL           checks rules.toml
                                            writes alerts.jsonl
```

The driver does as little as possible: it copies the event (PID, parent PID,
image path, command line) into a queue and that's it. All detection is in Rust,
so a wrong rule can't blue-screen the VM.

The queue is limited to 4096 events. If the Rust side is too slow, the driver
drops new events instead of eating all the memory.

## Rules

Rules are in `service/rules.toml`. Every field in a rule has to match
(AND). Fields: `image`, `parent`, `ancestor`, `path_contains`, `cmdline_contains`.

| Rule | Level | What it catches | MITRE |
|---|---|---|---|
| office-spawns-shell | HIGH | Word/Excel/etc. starting cmd or PowerShell | T1204, T1059 |
| powershell-encoded | HIGH | PowerShell with `-EncodedCommand` | T1059.001 |
| powershell-download-cradle | HIGH | PowerShell downloading something | T1105 |
| certutil-download | MEDIUM | `certutil -urlcache` | T1105 |
| exec-from-temp | MEDIUM | program started from a Temp folder | T1204 |
| shell-under-browser | LOW | shell with a browser as an ancestor | T1189 |

Example alert:

```json
{"rule":"powershell-encoded","severity":"HIGH",
 "pid":7032,"ppid":6132,
 "cmdline":"powershell  -NoProfile -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIABoAGkA",
 "chain":["powershell.exe","cmd.exe"]}
```

## Progress

- [x] driver loads and unloads in a VM
- [x] process start/exit monitor
- [x] device + IOCTL, Rust client
- [x] event queue with spinlock
- [x] process tree, rule engine, JSON alerts, unit tests
- [x] command line in events + rules on it
- [ ] registry monitoring (autostart keys)
- [ ] file minifilter (ransomware-like behaviour)
- [ ] run the client as a Windows service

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

To trigger an alert without anything malicious, copy cmd.exe as `winword.exe`
and start PowerShell from it:

```
copy C:\Windows\System32\cmd.exe C:\test\winword.exe
C:\test\winword.exe /c powershell -NoProfile -Command exit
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
- Setting up the VM took a lot longer than writing the driver.
