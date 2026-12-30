# Changelog

## v0.2.0 (2026-12-30)

Tested with **Blood `v0.0.28`**.

### Added
- `packages/bloodwin_bcrypt` (`caps: [.Fs, .Random]`, zero `.Net`): standalone Windows CNG (`BCrypt`) `Crypto` service with `.Live`, `.Memory` (deterministic test double), and `.Unsupported` layers covering SHA-256, SHA-512, HMAC-SHA256/512, `\\?\`-safe streaming file hashing, CSPRNG (`BCryptGenRandom`), and constant-time digest comparison.
- `packages/bloodwin_http` (`caps: [.Net]` only, zero C filesystem I/O): standalone Windows `WinHTTP` HTTPS-only `Client` service with `.Live`, `.Memory`, and `.Unsupported` layers featuring Windows system root certificates, automatic corporate proxy, HTTPS-to-HTTP downgrade blocking, header CRLF injection guards, compiler-checked linear `StreamHandle`, and streaming `download_to_file` over caller's `std.sys.Fs` with automatic partial-file cleanup.
- `packages/bloodwin_ntfs` (`caps: [.Fs]`): reusable Windows/NTFS regression test suite and `Ntfs` service (`.Live`, `.Memory`, `.Unsupported`) covering open-file sharing locks (`ERROR_SHARING_VIOLATION`), `\\?\` extended-length (>260 char) paths, non-ASCII + UTF-16 surrogate Unicode paths, `CRLF`/`LF`/UTF-8 BOM preservation & canonicalization, reserved Windows device names (`CON`, `NUL`, `AUX`, `PRN`, `COM1..9`, `LPT1..9`), case-insensitive collision detection, NTFS junctions, 100-ns `SetFileTime`, and `LongPathsEnabled`.

### Changed
- Refactored `packages/bloodwin_win` into a thin facade composing `bloodwin_bcrypt`, `bloodwin_http`, and `bloodwin_ntfs`, eliminating duplicate C shim code and enabling 100% in-memory testing of `WinPlatform.Live`.

## v0.1.0 (2026-12-30)

Tested with **Blood `v0.0.28`**.

### Added
- `bloodwin_core` (`caps: []`, zero FFI, deterministic VM-tested): SemVer parser/comparator, comment-safe `toolchain:` manifest parser & updater, `SHA256SUMS.txt` validator, GitHub release JSON parser, Zip-Slip/symlink/Windows-reserved-name archive guards, `.blood-proof-mtimes` parser, and CLI parser.
- `bloodwin_win`: thin OS-native C11 Windows SDK shim (`WinHTTP` HTTPS-only client with system certs & proxy, `BCrypt` streaming SHA-256, `SetFileTime`, read-only `LongPathsEnabled` check, and zero-admin NTFS junction create/read) behind a swappable `WinPlatform` service (`.Live` + `.FakeUnsupported`) with zero `std.Unsafe` in Blood.
- `bloodwin` CLI: `doctor`, `list`, `which`, `install <X.Y.Z|latest>`, `use <X.Y.Z> [--global]`, `update [--check]`, `run [-- <args>...]`, and `rewrite` (`--list`, `--to`, `--from`, `--pass`, `RULES.blood`, `--dry-run`, `--apply`, `--allow-dirty`, `--in`).
- Multi-OS GitHub Actions CI (`ubuntu-latest`, `macos-15`, `windows-latest`, including VM tests and real binary smoke runs), multi-platform release workflow (`Windows`, `Linux`, `macOS` + unified `SHA256SUMS.txt`), and upstream Blood compatibility watch.
