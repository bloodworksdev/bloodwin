# bloodwin

Cross-platform (Windows-first) toolchain manager, verified updater, and environment doctor for the [Blood](https://github.com/anomalyco/blood) programming language (MIT).

`bloodwin` makes Windows a first-class Blood environment — where `blood update` and `blood toolchain install/default` are not yet supported natively — while working seamlessly on **Windows x86_64**, **Linux (x86_64 / arm64)**, and **macOS (arm64)** with zero third-party runtime dependencies:
- **Windows (first-class priority):** OS-native `WinHTTP` (HTTPS + system certificates + proxy), `BCrypt` (SHA-256), official Blood `zip` extraction with Zip-Slip/symlink guards, exact 100-ns `.blood-proof-mtimes` restoration (`SetFileTime`), and zero-admin NTFS junctions.
- **Linux & macOS (POSIX):** OS-native `curl` (HTTPS), `sha256sum`/`shasum` SHA-256 verification, pax-preserving `tar` extraction (sealed `std-store`), and atomic POSIX symlinks under `~/.blood`.

## Compatibility

| `bloodwin` Release | Tested Blood Toolchain | Platforms |
|---|---|---|
| `v0.1.0` | `0.0.28` | Windows x86_64 (primary), Linux x86_64 / arm64, macOS arm64 |

> **Pre-alpha notice:** Blood is in `0.x` pre-alpha and breaks frequently before `1.0`. Every `bloodwin` release pins and tests against a specific Blood toolchain tag.

## Commands

| Command | Description |
|---|---|
| `bloodwin doctor` | Inspects `blood`, `clang` (LLVM 16+), `lld-link`, `wasm-ld`, MSVC Build Tools, Windows SDK, `PATH`, project `toolchain:` pin, and `LongPathsEnabled` |
| `bloodwin list` | Lists managed Blood toolchains installed under `%LOCALAPPDATA%\Programs\Blood\toolchains\` |
| `bloodwin which` | Shows the exact `blood.exe` resolved for the current directory (`BLOOD_TOOLCHAIN` > project `toolchain:` pin > `current` junction > default install) |
| `bloodwin install <X.Y.Z\|latest>` | Downloads the official Windows release ZIP via `WinHTTP`, verifies SHA-256 via Windows `BCrypt`, guards against Zip-Slip & symlinks, restores `.blood-proof-mtimes`, smoke-checks `blood.exe --version`, and installs side-by-side (`--repo owner/repo`, `--force`) |
| `bloodwin use <X.Y.Z> [--global]` | Updates `toolchain: "X.Y.Z"` in the nearest `workspace.blood`/`package.blood`, or switches the zero-admin NTFS `current` junction with `--global` |
| `bloodwin update [--check]` | Checks for or installs the latest Blood release (`--check` exits `0` if up to date, `1` if a newer release is available) |
| `bloodwin run [-- <args>...]` | Runs the resolved project-pinned Blood compiler with forwarded arguments and exit code |
| `bloodwin rewrite <mode>` | Cross-platform migration assistant (bridges POSIX-only `blood rewrite --to` on Windows): `--list`, `--to X.Y.Z [--from A.B.C]`, `--pass NAME`, or `RULES.blood` with `--dry-run` diff preview, `--apply`, clean-Git guard (`--allow-dirty`), and `--in DIR` |

## Environment Variables

- `BLOODWIN_HOME`: Override the managed root directory (defaults to `%LOCALAPPDATA%\Programs\Blood`).
- `BLOOD_TOOLCHAIN`: Force a specific managed version (`X.Y.Z`) or `local` to bypass project pinning.

## Workspace Architecture & Capabilities

| Package | Role | `caps` | FFI |
|---|---|---|---|
| `packages/bloodwin_core` | Pure parsing, SemVer, manifest pin editor, `SHA256SUMS.txt`, GitHub JSON, Zip-Slip & reserved-name guards, `.blood-proof-mtimes`, `Migration` (`to-*.blood`) parser, lossless token-safe Blood rewriter & diff engine, CLI args | `[]` | None (`blood test --engine vm`) |
| `packages/bloodwin_win` | Safe `WinPlatform` `service` (`.Live` + `.FakeUnsupported` layers) over tiny auditable C11 Windows SDK shims (`winhttp`, `bcrypt`, `advapi32`, `kernel32`; zero `std.Unsafe`) | `[.Fs, .Net]` | Yes (`c/bloodwin_win.c`) |
| `apps/bloodwin` | Executable CLI (`bloodwin.exe`) combining `bloodwin_core`, `bloodwin_win`, and official Blood `zip` | `[.Env, .Fs, .Net, .Process, .Stdio]` | Via `bloodwin_win` |

## Building from Source (Windows)

Requires Blood `0.0.28`, LLVM 16+ (`clang`, `lld-link`), and Visual Studio C++ Build Tools + Windows SDK loaded in the shell:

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
- `[WIN-04]` (`v0.1.0` follow-up): Backfill `macos-arm64` release archive and re-enable macOS tag releases once GitHub Actions macOS runner incident resolves
- `[WIN-03]` (upcoming): Windows/NTFS regression test suite and reusable OS-native packages

## License

[MIT](LICENSE)
