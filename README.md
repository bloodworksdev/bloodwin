# bloodwin

[![Written in Blood](https://img.shields.io/badge/Blood-0.0.28-dc2626)](https://github.com/anomalyco/blood)
[![CI](https://github.com/bloodworksdev/bloodwin/actions/workflows/ci.yml/badge.svg)](https://github.com/bloodworksdev/bloodwin/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/bloodworksdev/bloodwin)](https://github.com/bloodworksdev/bloodwin/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![BloodPkg](https://bloodpkg.org/badge/bloodworksdev/bloodwin.svg)](https://bloodpkg.org/pkg/bloodworksdev/bloodwin/)

Cross-platform (Windows-first) **toolchain manager, SHA-256 verified updater, migration assistant, environment doctor, and reusable OS-native Windows packages** written in [Blood](https://github.com/anomalyco/blood) (`v0.0.28`, MIT).

*(Note: GitHub's language bar displays `C` because GitHub Linguist does not yet classify `.blood` source files; the CLI, core engine, and package APIs are written in Blood with tiny OS-native Windows SDK C11 shims.)*

## What's Inside

1. **Toolchain Manager & Doctor CLI (`bloodwin`):** Side-by-side Blood toolchain installs, per-project `toolchain:` pinning, SHA-256 verification, zero-admin NTFS junctions (Windows) / atomic symlinks (Linux & macOS), and full environment diagnostics.
2. **Cross-Platform Migration Assistant (`bloodwin rewrite`):** Parses official `to-*.blood` migration rules with `--dry-run` diff previews, `--apply`, and clean-Git guards (bridging POSIX-only `blood rewrite --to` on Windows).
3. **Reusable Windows OS Packages (`bloodwin_http`, `bloodwin_bcrypt`):** Zero-third-party-dep Windows `WinHTTP` HTTPS client (system certs + corporate proxy, `caps: [.Net]`) and Windows CNG `BCrypt` crypto/hashing/CSPRNG (`caps: [.Fs, .Random]`).
4. **Windows/NTFS Regression Test Kit (`bloodwin_ntfs`):** Reusable test fixtures covering open-file sharing locks, `\\?\` long paths (`>260`), Unicode/surrogate paths, `CRLF`/`LF`/BOM handling, reserved device names, and 100-ns `SetFileTime`.

## Quick Start (Prebuilt Binaries)

Download verified binaries from [GitHub Releases](https://github.com/bloodworksdev/bloodwin/releases/latest) (no Blood/MSVC/LLVM toolchain needed to run `bloodwin`):

**Windows (PowerShell):**
```powershell
Invoke-WebRequest -Uri "https://github.com/bloodworksdev/bloodwin/releases/download/v0.2.0/bloodwin-v0.2.0-windows-x86_64.zip" -OutFile bloodwin.zip
Expand-Archive bloodwin.zip -DestinationPath "$env:LOCALAPPDATA\Programs\bloodwin" -Force
& "$env:LOCALAPPDATA\Programs\bloodwin\bloodwin.exe" doctor
```

**Linux x86_64 / macOS arm64:**
```sh
# Use bloodwin-v0.2.0-macos-arm64.tar.gz on Apple Silicon
curl -fsSLO "https://github.com/bloodworksdev/bloodwin/releases/download/v0.2.0/bloodwin-v0.2.0-linux-x86_64.tar.gz"
curl -fsSLO "https://github.com/bloodworksdev/bloodwin/releases/download/v0.2.0/SHA256SUMS.txt"
grep "bloodwin-v0.2.0-linux-x86_64.tar.gz" SHA256SUMS.txt | sha256sum -c -
tar -xzf bloodwin-v0.2.0-linux-x86_64.tar.gz
./bloodwin doctor
```

### Example: `bloodwin doctor`

```text
bloodwin doctor (0.2.0)
------------------------------------------------------------
[OK]   Platform: windows-x86_64 (native WinHTTP + BCrypt + NTFS junctions)
[OK]   blood on PATH: blood 0.0.28 (#905363dd, store vintage #b6a0044a)
[INFO] Blood root: C:\Users\<user>\AppData\Local\Programs\Blood (1 managed toolchain(s))
[OK]   Project pin: 0.0.28 (workspace.blood) -> installed
[OK]   clang available (LLVM 16+)
[OK]   lld-link available
[OK]   wasm-ld available (WebAssembly builds ready)
[OK]   Windows LongPathsEnabled = 1
------------------------------------------------------------
Summary: 0 failures, 0 warning(s)
```

## Compatibility

| `bloodwin` Release | Tested Blood Toolchain | Platforms |
|---|---|---|
| `v0.2.0` | `0.0.28` | Windows x86_64 (primary), Linux x86_64, macOS arm64 |
| `v0.1.0` | `0.0.28` | Windows x86_64 (primary), Linux x86_64, macOS arm64 |

> **Pre-alpha notice:** Blood is in `0.x` pre-alpha and breaks frequently before `1.0`. Every `bloodwin` release pins and tests against a specific Blood toolchain tag.

## Commands

| Command | Description |
|---|---|
| `bloodwin doctor` | Inspects `blood`, `clang` (LLVM 16+), `lld-link`, `wasm-ld`, MSVC Build Tools, Windows SDK, `PATH`, project `toolchain:` pin, and `LongPathsEnabled` |
| `bloodwin list` | Lists managed Blood toolchains installed under `%LOCALAPPDATA%\Programs\Blood\toolchains\` (or `~/.blood/toolchains/`) |
| `bloodwin which` | Shows the exact `blood` binary resolved for the current directory (`BLOOD_TOOLCHAIN` > project `toolchain:` pin > `current` link > default install) |
| `bloodwin install <X.Y.Z\|latest>` | Downloads the official release archive (`WinHTTP` on Windows, `curl` on POSIX), verifies SHA-256 (`BCrypt` / `sha256sum`), guards against Zip-Slip & symlinks, restores `.blood-proof-mtimes`, smoke-checks `blood --version`, and installs side-by-side (`--repo owner/repo`, `--force`) |
| `bloodwin use <X.Y.Z> [--global]` | Updates `toolchain: "X.Y.Z"` in the nearest `workspace.blood`/`package.blood`, or switches the zero-admin NTFS `current` junction / POSIX symlink with `--global` |
| `bloodwin update [--check]` | Checks for or installs the latest Blood release (`--check` exits `0` if up to date, `1` if a newer release is available) |
| `bloodwin run [-- <args>...]` | Runs the resolved project-pinned Blood compiler with forwarded arguments and exit code |
| `bloodwin rewrite <mode>` | Cross-platform migration assistant: `--list`, `--to X.Y.Z [--from A.B.C]`, `--pass NAME`, or `RULES.blood` with `--dry-run` diff preview, `--apply`, clean-Git guard (`--allow-dirty`), and `--in DIR` |

## Reusing OS-Native Windows Packages in Other Blood Projects

Each Windows OS package isolates its own minimal capabilities and tiny Windows SDK C11 shim (`allow_ffi: true`, zero `std.Unsafe`, zero third-party deps), with deterministic `.Memory` / `.Unsupported` layers for cross-OS CI:

```sh
# OS-native Windows CNG hashing / HMAC / CSPRNG (zero .Net capability)
blood pkg add github:bloodworksdev/bloodwin@v0.2.0 --path packages/bloodwin_bcrypt --caps Fs,Random --allow-ffi

# OS-native Windows WinHTTP HTTPS-only client (system certs + corporate proxy, caps: [.Net] only)
blood pkg add github:bloodworksdev/bloodwin@v0.2.0 --path packages/bloodwin_http --caps Net --allow-ffi

# Reusable Windows/NTFS regression test fixtures & contracts (add to test_deps)
blood pkg add github:bloodworksdev/bloodwin@v0.2.0 --path packages/bloodwin_ntfs --test --caps Fs --allow-ffi
```

## Workspace Architecture & Capabilities

| Package | Role | `caps` | FFI |
|---|---|---|---|
| `packages/bloodwin_core` | Pure parsing, SemVer, manifest pin editor, `SHA256SUMS.txt`, GitHub JSON, Zip-Slip & reserved-name guards, `.blood-proof-mtimes`, `Migration` (`to-*.blood`) parser, lossless token-safe Blood rewriter & diff engine, CLI args | `[]` | None (`blood test --engine vm`) |
| `packages/bloodwin_bcrypt` | Reusable Windows CNG (`BCrypt`) `Crypto` service (`.Live`, `.Memory`, `.Unsupported`): SHA-256, SHA-512, HMAC-SHA256/512, `\\?\`-safe streaming file hashing, CSPRNG, constant-time compare (zero `.Net` cap, zero `std.Unsafe`) | `[.Fs, .Random]` | Yes (`c/bloodwin_bcrypt.c` -> `bcrypt`, `kernel32`) |
| `packages/bloodwin_http` | Reusable Windows `WinHTTP` HTTPS-only `Client` service (`.Live`, `.Memory`, `.Unsupported`): Windows cert store, automatic system proxy, downgrade-redirect block, linear `StreamHandle`, streaming `download_to_file` over caller's `std.sys.Fs` (zero `.Fs` cap in C, zero `std.Unsafe`) | `[.Net]` | Yes (`c/bloodwin_http.c` -> `winhttp`, `kernel32`) |
| `packages/bloodwin_ntfs` | Reusable Windows/NTFS regression test kit & `Ntfs` service (`.Live`, `.Memory`, `.Unsupported`): open-file sharing locks (`ERROR_SHARING_VIOLATION`), `\\?\` long paths (`>260`), non-ASCII + UTF-16 surrogate Unicode paths, `CRLF`/`LF`/BOM preservation, reserved Windows device names, case-insensitive collision checks, junctions, 100-ns `SetFileTime`, `LongPathsEnabled` | `[.Fs]` | Yes (`c/bloodwin_ntfs.c` -> `advapi32`, `kernel32`) |
| `packages/bloodwin_win` | Composed `WinPlatform` facade delegating cleanly to `bloodwin_http`, `bloodwin_bcrypt`, and `bloodwin_ntfs` (zero duplicate C code) | `[.Fs, .Net, .Random]` | Via workspace deps |
| `apps/bloodwin` | Executable CLI (`bloodwin.exe`) combining `bloodwin_core`, `bloodwin_win` (and underlying OS packages), and official Blood `zip` | `[.Env, .Fs, .Net, .Process, .Random, .Stdio]` | Via OS packages |

## Environment Variables

- `BLOODWIN_HOME`: Override the managed root directory (defaults to `%LOCALAPPDATA%\Programs\Blood` on Windows or `~/.blood` on POSIX).
- `BLOOD_TOOLCHAIN`: Force a specific managed version (`X.Y.Z`) or `local` to bypass project pinning.

## Building from Source

Requires Blood `0.0.28` (and on Windows: LLVM 16+ `clang`/`lld-link` plus Visual Studio C++ Build Tools + Windows SDK loaded in the shell):

```powershell
blood check
blood test
blood test --engine vm bloodwin_core
blood lint
blood build bloodwin.main --release -o dist\bloodwin.exe
```

## Roadmap

Tracked publicly on the [bloodworksdev Roadmap](https://github.com/orgs/bloodworksdev/projects/1):

- `[WIN-01]` (`v0.1.0`, shipped): Cross-platform (Windows-first) toolchain manager, project pinning, verified updater, and `doctor` CLI
- `[WIN-02]` (`v0.1.0`, shipped): Cross-platform `bloodwin rewrite` migration assistant reading official `to-*.blood` rules
- `[WIN-04]` (`v0.1.0`, shipped): Backfilled `macos-arm64` archive and enabled 3-platform tag releases
- `[WIN-03]` (`v0.2.0`, shipped): Reusable Windows/NTFS regression test suite (`bloodwin_ntfs`) and standalone OS-native `bloodwin_bcrypt` + `bloodwin_http` packages

## License

[MIT](LICENSE)
