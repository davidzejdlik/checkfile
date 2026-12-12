# Changelog

## v1.1.1 — 2026-12-12

### Fixes
- **Live-resize & narrow-terminal progress bar fix**: Anchors the cursor at column 0 (`\r`) between draws, clears overflow rows with `\r\033[J` (Erase in Display) instead of single-row `\033[2K`, brackets writes with `DECAWM` auto-wrap disable/enable (`\033[?7l` ... `\033[?7h`) inside one atomic syscall/buffer, and hides/restores the cursor cleanly on completion or `SIGINT`/`SIGTERM`/Ctrl-C. Eliminates stacked lines and visual debris when dragging a terminal window narrower/wider mid-run.

## v1.1.0 — 2026-12-12

### Fixes & Improvements
- **Responsive non-wrapping progress bar**: Dynamically adapts bar width (`8–24` cells) and drops lower-priority segments (`ETA`, file count, bar, byte count) to fit within `terminal_width - 1` on `stderr`, and clears the entire row with `\r\033[2K` so narrow terminals and window resizes never leave stacked or diagonal progress-bar lines.
- **Smooth live file-count progress (`N/M files`)**: Switched the worker pool from strict largest-first scheduling to a hybrid double-ended queue (even workers take largest-first to prevent tail stragglers; odd workers take smallest-first so file counts increment continuously alongside large media clips).
- **Built-in self-updater (`--update` / `-U` / `update`)**: Checks GitHub Releases, downloads the platform binary + `.sha256`, verifies the SHA-256 digest natively, and atomically replaces the running executable (with WinHTTP + `.old` cleanup on Windows and `curl` + `realpath` on macOS/Linux).
- **Windows installer (`scripts/install.ps1`) improvements**: Verifies `.sha256` checksums on download and broadcasts `WM_SETTINGCHANGE` after updating User `PATH` so newly opened terminals pick up `checkfile` immediately.

## v1.0.0 — 2026-12-12

Initial cross-platform release of `checkfile`.

### Features
- **Hardware-accelerated SHA-256** on macOS (`CommonCrypto`), Windows (`BCrypt` CNG), and Linux (`OpenSSL EVP`) with multi-core thread-pool hashing.
- **File & folder verification**: compare two files, a file into a destination directory, two folders recursively (including symlinks), or a file/folder against a raw 64-char SHA-256 hash.
- **Instant metadata short-circuiting**: skips reading bytes when file sizes or directory entries already differ (override with `-f` / `--full`).
- **Live progress bar & speed telemetry**: 20 FPS progress bar on `stderr` showing percentage, bytes processed, throughput (`MB/s` / `GB/s`), file counter, and ETA (`-q` / `--quiet` to disable).
- **Checksum file generation & verification**: `-g` / `--generate` creates `<file>.sha256` or `<folder>/checksums.sha256` compatible with `shasum -a 256 -c` and `sha256sum -c`; `-c` / `--check` verifies them in parallel.
- **Automatic OS metadata junk filtering**: ignores `.DS_Store`, `._*` AppleDouble files, `.Spotlight-V100`, `.Trashes`, `Thumbs.db`, `desktop.ini`, etc. by default (`-a` / `--all` for strict mode).
- **Full Unicode & Windows long-path (`\\?\`) support** on Windows 10/11 (x64 & ARM64).
