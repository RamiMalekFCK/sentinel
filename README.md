# Sentinel

A small EDR-style tool. A driver I wrote in C++ watches process creation and registry writes inside the kernel and passes the events to a Rust program, which matches them against rules and writes alerts to a JSON file. Not recommended loading it on a real machine.

![alert demo](docs/demo-alert.png)

## How it works

```
kernel driver (C++)                        Rust program (service)
 PsSetCreateProcessNotifyRoutineEx          reads events with DeviceIoControl
 CmRegisterCallbackEx (registry)            keeps a process tree
   -> queue (non-paged pool, spinlock) -->  checks rules.toml
   -> \\.\Sentinel device + IOCTL           writes alerts.jsonl
```

The driver does as little as possible: it copies the event (PID, parent PID, image path, command line, or registry key/value/data) into a queue and that's it. All detection is in Rust, so a wrong rule can't blue-screen the VM.

The queue is limited to 4096 events. If the Rust side is too slow, the driver drops new events instead of eating all the memory.

The registry callback only forwards writes to a few interesting keys (Run/RunOnce, Winlogon, Image File Execution Options), because the registry is written thousands of times per minute.

## Rules

Rules are in `service/rules.toml`. Every field in a rule has to match (AND). Process rules use: `image`, `parent`, `ancestor`, `path_contains`, `cmdline_contains`. Registry rules (`event = "registry"`) use: `key_contains`, `data_contains`.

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
| winlogon-shell-or-userinit | MEDIUM | Winlogon value written with an executable/script as data | T1547.004 |

Example alert:

```json
{"rule":"powershell-encoded","severity":"HIGH",
 "pid":7032,"ppid":6132,
 "cmdline":"powershell  -NoProfile -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIABoAGkA",
 "chain":["powershell.exe","cmd.exe"]}
```

Registry alerts also have a `detail` field with `key\value = data`.

## Progress

- [x] driver loads and unloads in a VM
- [x] process start/exit monitor
- [x] device + IOCTL, Rust client
- [x] event queue with spinlock
- [x] process tree, rule engine, JSON alerts, unit tests
- [x] command line in events + rules on it
- [x] registry monitoring (autostart keys)
- [x] run the client as a Windows service
- [x] file minifilter (ransomware-like behaviour)

## Build and run

You need Visual Studio 2022 with C++, the Windows SDK + WDK, and Rust (MSVC).

Driver: open `Sentinel.sln`, Debug/x64, build. The linker needs `/INTEGRITYCHECK`, otherwise `PsSetCreateProcessNotifyRoutineEx` fails with access denied. Then sign it with a self-signed cert:

```
signtool sign /fd SHA256 /sha1 <thumbprint> Sentinel.sys
```

Rust part:

```
cd service
cargo test
cargo build --release
```

In the test VM (`bcdedit /set testsigning on`, Secure Boot off), **never on the host**:

```
certutil -addstore Root SentinelTest.cer
certutil -addstore TrustedPublisher SentinelTest.cer
sc create sentinel type= kernel binPath= C:\Sentinel.sys
sc start sentinel
sentinel-cli.exe --console
```

`--console` runs it in the foreground and prints every event. To run it as a Windows service instead (also inside the test VM):

```
sc create SentinelSvc binPath= "C:\sentinel-cli.exe" start= auto depend= sentinel DisplayName= "Sentinel EDR"
sc start SentinelSvc
```

Logs and alerts go to `C:\ProgramData\Sentinel\` (`sentinel.log`, `alerts.jsonl`). A `rules.toml` placed in that folder overrides the built-in rules. To stop: `sc stop SentinelSvc` first, then `sc stop sentinel`, otherwise the driver can't unload. Kernel messages show up in DebugView (Capture Kernel).

To trigger an alert without anything malicious, copy cmd.exe as `winword.exe` and start PowerShell from it:

```
copy C:\Windows\System32\cmd.exe C:\test\winword.exe
C:\test\winword.exe /c powershell -NoProfile -Command exit
```

A harmless registry test (then delete the value):

```
reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v SentinelTest /t REG_SZ /d "C:\Users\Public\AppData\Local\Temp\u.exe" /f
reg delete HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v SentinelTest /f
```

## Known limitations

- Processes that were already running before the service started are not in the process tree, so their parent shows up empty.
- Registry rules don't look at the value name yet, so `winlogon-shell-or-userinit` can still fire on normal Windows writes that contain a file path (for example during boot). There is no allowlist.
- Registry data is only captured for REG_SZ and REG_EXPAND_SZ.
- No log rotation.
- The driver only observes, it never blocks anything.
- Only tested in a VM with test-signing on.

## Things that went wrong (and what I learned)

- Visual Studio's "new test certificate" button kept failing, so I made the certificate with PowerShell and sign the .sys by hand with signtool. Every rebuild overwrites the signature, so I have to sign again each time.
- The driver wouldn't start with error 577 until I trusted my cert in both the Root and TrustedPublisher stores inside the VM.
- Process callbacks can run at raised IRQL, so the queue uses non-paged pool and a spinlock instead of normal paged memory.
- The client needs the driver running first (otherwise error 2, device not found).
- Registry callbacks get a pointer to the data that can come from user mode, so copying it has to be wrapped in `__try/__except`, otherwise a bad pointer is a blue screen.
- My first `.gitignore` was saved as `.gitignore.txt` and did nothing, so build files ended up in the repo and I had to untrack them.
- Setting up the VM took a lot longer than writing the driver.
