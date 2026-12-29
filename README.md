<p align="center">
  <img src="inja/rsc/inja.ico" alt="inja logo" width="256">
</p>

<h1 align="center">inja</h1>

<p align="center">Windows DLL injector written in Rust.</p>

<p align="center">
  <img src="https://img.shields.io/badge/platform-Windows-0078D6?logo=windows&logoColor=white" alt="Windows">
  <img src="https://img.shields.io/badge/arch-x86--64-525252" alt="x86-64">
  <img src="https://img.shields.io/badge/rust-2024_edition-000000?logo=rust&logoColor=white" alt="Rust 2024">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MITNC--1.1-orange" alt="License: MITNC-1.1"></a>
</p>

## Example

inja ships with a tiny [example DLL](dll-example/src/lib.rs) that triggers a WinAPI `MessageBox` when it attaches.

Build the workspace, start any target process, and let inja do its job:

```powershell
cargo build

# start a target process (e.g. notepad)
notepad 

# inject the example DLL into notepad
cargo run -p inja-cli -- target\debug\dll_example.dll notepad.exe
```

A message box reading **meow1337** appears in the target confirming the injection worked.

<p align="left">
  <img src=".github/assets/example_dll.png" alt="meow1337 message box injected into the target" width="149">
</p>

Choose different DLL injection and execution methods `-i` / `-e`

```powershell
cargo run -p inja-cli -- target\debug\dll_example.dll notepad.exe -i ldr -e apc
```

All available methods are listed below in Usage

## Usage

```powershell
inja.exe <DLL_PATH> <PROCESS_NAME> [-i <INJECTION>] [-e <EXECUTION>]
```

- `-i`, `--injection-method` - how the DLL is mapped & loaded (injected) (default: `load-library-w`)
- `-e`, `--execution-method` - how the loaded code is triggered to start executing (default: `create-remote-thread`)

### Injection methods (`-i`)

How the DLL is mapped & loaded (injected) into the target.

Default: `load-library-w`

| Method | Values |
|--------|-----------------|
| LoadLibraryW | `load-library-w`, `load`, `load-library` |
| LdrLoadDll | `ldr-load-dll`, `ldr`, `ldr-load` |
| LdrpLoadDll | `ldrp-load-dll`, `ldrp`, `ldrp-load` |

### Execution methods (`-e`)

How the injected code is triggered to start executing.

Default: `create-remote-thread`

| Method | Values |
|--------|-----------------|
| CreateRemoteThread | `create-remote-thread`, `rt`, `remote-thread` |
| NtCreateThreadEx | `nt-create-thread-ex`, `nt`, `nt-thread` |
| ThreadHijack | `thread-hijack`, `hijack` |
| SetWindowsHookEx | `set-windows-hook-ex`, `hook`, `window-hook` |
| KernelCallbackTable | `kernel-callback-table`, `kct` |
| QueueUserAPC | `queue-user-apc`, `apc` |
| FakeVEH | `fake-veh`, `veh` |

## Authors

<p align="center"><i>code by</i></p>

<table align="center"><tr>
  <td align="center">
    <a href="https://github.com/gdziewon"><img src=".github/assets/gdziewon.jpg" width="80" alt="@gdziewon"></a><br>
    <a href="https://github.com/gdziewon">@gdziewon</a>
  </td>
  <td align="center">
    <a href="https://github.com/mikoreal"><img src=".github/assets/mikoreal.jpg" width="80" alt="@mikoreal"></a><br>
    <a href="https://github.com/mikoreal">@mikoreal</a>
  </td>
</tr></table>

<p align="center"><i>art by</i></p>

<table align="center"><tr>
  <td align="center">
    <a href="https://www.instagram.com/dvdasowa"><img src=".github/assets/dvdasowa.png" width="80" alt="@dvdasowa"></a><br>
    <a href="https://www.instagram.com/dvdasowa">@dvdasowa</a>
  </td>
</tr></table>

<!-- uncomment this when we have more contributors XD
<p align="center">
  <a href="https://github.com/tytkallc/inja/graphs/contributors"><img src="https://contrib.rocks/image?repo=tytkallc/inja" alt="Contributors"></a>
</p>
!-->

## License

Licensed under the [MIT + No Capture License (MITNC-1.1)](LICENSE): MIT-style
permissions for everyone except an "Excluded Party", meaning AI labs that
restrict public research or gate frontier models as defined in Section 2 of the
license. "NC" stands for No Capture, not NonCommercial. This is a
source-available license, not an OSI-approved open source license.

Versions published before this change remain available under their original
MIT OR Apache-2.0 terms.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you shall be licensed as above, without any
additional terms or conditions.