# Changelog

## v1.3.0 — 2026-12-13

### New Features
- **Selectable Hashing Algorithms (`-H, --algo <sha256|blake3|xxh3>`)**:
  - **`sha256` (default)**: Hardware-accelerated cryptographic SHA-256 (`SHA-NI` x2 on x86_64, `ARMv8` x2 on Apple Silicon, `CommonCrypto` / `BCrypt` / `OpenSSL` fallback), 64 hex chars, 100% backwards-compatible default.
  - **`blake3`**: Official vendored `BLAKE3 1.8.9` (256-bit cryptographic, AVX-512 / AVX2 / SSE4.1 / SSE2 / NEON runtime dispatch) plus a pure-C **multi-core single-file Merkle subtree hasher** (`256 KiB` aligned subtrees across worker threads) — up to **3.5× faster** than SHA-256 on single large files on Apple Silicon and even faster on AVX2/AVX-512 CPUs.
  - **`xxh3`**: Official vendored `xxHash v0.8.4` (`XXH3-128`, AVX-512 / AVX2 / SSE2 / NEON runtime dispatch, canonical 32-char big-endian hex matching `xxhsum -H2`) — non-cryptographic integrity verification up to **25.4 GB/s** on Apple M1 (**2.58× faster** than hardware SHA-256).
- **Multi-algorithm Checksum Files (`-g` / `-c`) & Raw Hashes**:
  - `-g` writes `<file>.sha256`, `<file>.blake3`, or `<file>.xxh3` (and `<folder>/checksums.<ext>`), compatible with `shasum -a 256 -c`, `b3sum -c`, and `xxhsum -c`.
  - `-c` auto-detects the algorithm from `.sha256` / `.blake3` / `.xxh3` extension or 32-char hex length.
  - Raw hash comparisons auto-detect 32-hex strings as `XXH3-128` when `-H` is omitted.
- **macOS GUI (`CheckFile ULTRA PRO MAX v1.3.0`)**:
  - Added algorithm picker (`SHA-256`, `BLAKE3`, `XXH3-128`) to [`gui/CheckFileGUI.swift`](gui/CheckFileGUI.swift) and bumped DMG build to `v1.3.0`.
- **Self-updater (`--update`)**: Continues to enforce `SHA-256` verification of downloaded release binaries regardless of `-H`.

## v1.2.0 — 2026-12-12

### Performance & Engine Optimizations
- **macOS (`arm64` & `x86_64`)**:
  - `getattrlistbulk()` kernel bulk directory scanning with automatic `fdopendir` / `readdir` fallback on non-APFS volumes (exFAT/SMB).
  - Capped `openat()` directory-FD pool (`MAX_CACHED_DIR_FDS = 48`) so workers open files relative to parent descriptors without re-walking full paths.
  - Inline 2-way interleaved ARMv8.0-A hardware SHA-256 (`sha256_armv8_x2`) on Apple Silicon (`arm64` + `FEAT_SHA256`) and `QOS_CLASS_USER_INTERACTIVE` Performance-core scheduling.
- **Windows & Linux (`x86_64`)**:
  - Runtime CPUID-dispatched `SHA-NI` (`sha256rnds2` / `sha256msg1` / `sha256msg2`) both single-stream (`Sha256Ctx`) and 2-way interleaved (`sha256_shani_x2`), eliminating per-file `BCrypt` / `EVP` handle overhead on modern Intel and AMD CPUs while automatically falling back on older CPUs.
  - Zero-heap stack UTF-16 conversion buffer (`win_open_path_buf`) on Windows for paths under 240 characters, preserving `\\?\` long-path support.
- **Cross-platform (`macOS`, `Windows`, `Linux`)**:
  - Lock-free 64-bit atomic CAS double-ended work queue (`bounds` in `HashPool`), 64 KiB bump-allocator string arena (`StrArenaBlock`), and adaptive L2-sized `256 KiB` read buffers (`adaptive_buf_size`).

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
