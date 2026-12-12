# Changelog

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
