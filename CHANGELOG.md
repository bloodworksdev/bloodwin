# Changelog

## v0.1.0 (2026-12-30)

Tested with **Blood `v0.0.28`**.

### Added
- `bloodwin_core` (`caps: []`, zero FFI, deterministic VM-tested): SemVer parser/comparator, comment-safe `toolchain:` manifest parser & updater, `SHA256SUMS.txt` validator, GitHub release JSON parser, Zip-Slip/symlink/Windows-reserved-name archive guards, `.blood-proof-mtimes` parser, and CLI parser.
- `bloodwin_win`: thin OS-native C11 Windows SDK shim (`WinHTTP` HTTPS-only client with system certs & proxy, `BCrypt` streaming SHA-256, `SetFileTime`, read-only `LongPathsEnabled` check, and zero-admin NTFS junction create/read) behind a swappable `WinPlatform` service (`.Live` + `.FakeUnsupported`) with zero `std.Unsafe` in Blood.
- `bloodwin` CLI: `doctor`, `list`, `which`, `install <X.Y.Z|latest>`, `use <X.Y.Z> [--global]`, `update [--check]`, `run [-- <args>...]`, and `rewrite` (`--list`, `--to`, `--from`, `--pass`, `RULES.blood`, `--dry-run`, `--apply`, `--allow-dirty`, `--in`).
- Multi-OS GitHub Actions CI (`ubuntu-latest`, `macos-15`, `windows-latest`, including VM tests and real binary smoke runs), multi-platform release workflow (`Windows`, `Linux`, `macOS` + unified `SHA256SUMS.txt`), and upstream Blood compatibility watch.
