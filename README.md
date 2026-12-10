# Sentinel

A mini-EDR (Endpoint Detection & Response) for Windows: a kernel-mode driver
(C++/WDK) that collects system telemetry, paired with a user-mode service
(Rust) that runs a rule engine and raises alerts.

> **Educational project.** Tested exclusively inside a virtual machine
> with Windows test-signing mode enabled. Do not load on a production system.

## Architecture (planned)

    Kernel (C++, WDK)                       User mode (Rust)
    - process creation/exit callbacks  -->  - event receiver
    - image/DLL load monitoring             - rule engine (TOML)
    - registry and file minifilter          - JSON logs + alerts

## Status

- [x] Stage 0: environment set up, driver loads and unloads cleanly in a VM
- [x] Stage 1: process monitor (`PsSetCreateProcessNotifyRoutineEx`)
- [x] Stage 2a: kernel-to-user communication (device + IOCTL, Rust client)
- [X] Stage 2b: real event queue (non-paged pool + spinlock), Rust event loop
- [x] Stage 3: rule engine and alerting
- [ ] Stage 4: file and registry monitoring

## Building

Requirements: Visual Studio 2022, Windows SDK + WDK, Rust (MSVC toolchain).

1. Open `Sentinel.sln`, select **Debug / x64**, build.
2. Sign the driver with a test certificate (`signtool sign`).
3. In a test VM with `bcdedit /set testsigning on`:
   `sc create sentinel type= kernel binPath= C:\Sentinel.sys`, then `sc start sentinel`.
4. View output with Sysinternals DebugView (Capture Kernel enabled).

## Disclaimer

Defensive/educational tool. No offensive functionality.
