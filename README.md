<p align="center">
  <img src="assets/banner.png" alt="checkfile banner" width="760">
</p>

<h1 align="center">checkfile</h1>

<p align="center">
  <strong>Ultra-fast, hardware-accelerated SHA-256, multi-core BLAKE3, and SIMD XXH3-128 file &amp; folder verification CLI for macOS, Windows, and Linux.</strong>
</p>

<p align="center">
  <a href="https://github.com/davidzejdlik/checkfile/actions/workflows/ci.yml"><img src="https://github.com/davidzejdlik/checkfile/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/davidzejdlik/checkfile/releases"><img src="https://img.shields.io/github/v/release/davidzejdlik/checkfile?label=release" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%7C%20Linux-lightgrey" alt="Platforms">
</p>

---

`checkfile` verifies files, folders, and checksum manifests (`.sha256`, `.blake3`, `.xxh3`) at multi-gigabyte-per-second speeds using hardware crypto acceleration (`ARMv8 SHA2`, `SHA-NI`, `AVX-512`, `AVX2`, `NEON`) with **zero external runtime dependencies** on macOS and Windows.

```text
██████████████░░░░░░░░░░  58% · 1.16 GB / 2.00 GB · 6.77 GB/s · 8/16 files · ETA 0.12s
```

```text
Source: ba9654a37c60a79bb15c6938808d12e89b787a793c74264d01951ef64a3b9778  (ShootDay1, 8 items)
Copy:   ba9654a37c60a79bb15c6938808d12e89b787a793c74264d01951ef64a3b9778  (/Volumes/SSD/ShootDay1, 8 items)
✓ MATCH — All 8 items match. (2.00 GB in 0.29s · 6.93 GB/s)
```

## Features

- **Three Speed/Security Tiers (`-H, --algo`)**:
  - `sha256` *(default)* — Cryptographic SHA-256 with dual-stream `ARMv8` (`M1+`) & `x86_64 SHA-NI` acceleration (`CommonCrypto` / `BCrypt` / `OpenSSL` fallback).
  - `blake3` — Cryptographic `BLAKE3` with runtime `AVX-512` / `AVX2` / `SSE4.1` / `NEON` SIMD + **multi-core parallel hashing even on a single large file**.
  - `xxh3` — Non-cryptographic `XXH3-128` for extreme SSD/backup verification throughput (saturated memory bandwidth).
- **Files, folders & raw hashes** — Compare two files, a file against a destination folder, two folders recursively (including symlinks), or against a 64-char (`sha256`/`blake3`) or 32-char (`xxh3`) hex digest.
- **Live progress bar & speed telemetry** — 20 FPS progress bar on `stderr` with percentage, bytes processed, live throughput (`MB/s` / `GB/s`), file counter, and ETA (automatically hidden when piped or with `-q`).
- **Instant metadata short-circuiting** — Skips reading disk bytes when file sizes or folder entries already differ (`-f` forces full hashing anyway).
- **Generate & check checksum files** — Create `<file>.sha256` / `.blake3` / `.xxh3` or `<folder>/checksums.<ext>` files (`-g`) and verify them in parallel (`-c`, auto-detects algorithm). Compatible with `shasum`, `sha256sum`, `b3sum`, and `xxhsum -H2`.
- **Smart OS metadata filtering** — Automatically ignores macOS/Windows junk files (`.DS_Store`, `._*` AppleDouble files on exFAT drives, `.Spotlight-V100`, `.Trashes`, `Thumbs.db`, `desktop.ini`, etc.) by default (`-a` to include everything).
- **Full Unicode & long-path support** — Native UTF-16 Win32 APIs (`FindFirstFileExW`, `CreateFileW`, `\\?\` long paths) on Windows and cross-platform `/` manifest paths.

---

## Performance

### macOS (Apple Silicon M1, 8 cores — v1.3.0 warm-cache median of 5 runs)

| Workload | `sha256` (default) | `blake3` (multi-core) | `xxh3` (XXH3-128) |
| --- | ---: | ---: | ---: |
| 16 × 64 MB folder compare (2 GB) | `218.1 ms` (**9.85 GB/s**) | `300.3 ms` (**7.15 GB/s**) | **`84.4 ms` (`25.44 GB/s`)** |
| 2 × 256 MB file compare (512 MB) | `142.9 ms` (**3.76 GB/s**) | `79.2 ms` (**6.78 GB/s**) | **`42.4 ms` (`12.68 GB/s`)** |
| 1 × 512 MB `-g` single file | `271.5 ms` (**1.98 GB/s**) | `78.4 ms` (**6.85 GB/s**) | **`75.5 ms` (`7.11 GB/s`)** |
| 2,000 small files (4 KB × 2) | **`40.9 ms`** (syscall bound) | `41.6 ms` | `44.3 ms` |

### Windows 11 (AMD Ryzen 7 9800X3D, 8 cores / 16 threads — v1.3.0 warm-cache median of 5 runs)

Verified directly on Windows 11 with `checkfile 1.3.0` (`Passed: 26, Failed: 0` in [`tests/test.ps1`](tests/test.ps1)):

| Workload | `sha256` (SHA-NI) | `blake3` (AVX-512 + multi-core) | `xxh3` (XXH3-128 AVX-512) |
| --- | ---: | ---: | ---: |
| 16 × 64 MB folder compare (2 GB) | `96.7 ms` (**22.21 GB/s**) | `64.0 ms` (**33.55 GB/s**) | **`59.4 ms` (`36.16 GB/s`)** |
| 2 × 256 MB file compare (512 MB) | `143.1 ms` (**3.75 GB/s**) | **`27.3 ms` (`19.65 GB/s`)** | `51.3 ms` (**10.46 GB/s**) |
| 1 × 512 MB `-g` single file | `272.9 ms` (**1.97 GB/s**) | **`32.1 ms` (`16.74 GB/s`)** | `84.5 ms` (**6.36 GB/s**) |
| 2,000 small files (4 KB × 2) | `21.9 ms` | `21.3 ms` | **`20.9 ms`** |

*(Baseline comparison vs built-in PowerShell `Get-FileHash` on the same PC: `0.947s` for 1 GB folder read, `1.774s` for 2,000 small files — **15×–85× speedup** depending on workload and algorithm.)*

> **Tip for external USB drives / HDDs:** `checkfile` defaults to all CPU cores (`-j 8` etc.), which saturates NVMe SSDs. When verifying against a slower external USB SSD or spinning drive, passing `-j 2` can reduce head/bus contention.

---

## Installation

### macOS & Linux (one-line install)

```bash
curl -fsSL https://raw.githubusercontent.com/davidzejdlik/checkfile/main/scripts/install.sh | bash
```

Installs the universal binary to `~/.local/bin/checkfile` (ensure `~/.local/bin` is in your `PATH`).

### Windows (PowerShell one-line install)

```powershell
irm https://raw.githubusercontent.com/davidzejdlik/checkfile/main/scripts/install.ps1 | iex
```

Downloads `checkfile-windows-x64.exe` (or `arm64`) to `%LOCALAPPDATA%\checkfile\checkfile.exe` and adds it to your user `PATH`.

### Manual Download

Download pre-built binaries for macOS (Universal), Windows (x64 & ARM64), and Linux (x64) from the [Releases page](https://github.com/davidzejdlik/checkfile/releases).

### macOS GUI (`.dmg`)

Prefer a point-and-click, drag-and-drop macOS app over the terminal? Build the universal (`arm64` + `x86_64`) **CheckFile ULTRA PRO MAX** `.app` and `.dmg` installer:

```bash
./gui/build_dmg.sh
# Outputs: gui/dist/CheckFile-ULTRA-PRO-MAX-v1.3.0.dmg
```

### Updating

Update to the latest GitHub release in place (with automatic SHA-256 verification) on macOS, Windows, and Linux:

```bash
checkfile --update
```

(`checkfile -U` and `checkfile update` also work.)

### Build from Source

<details>
<summary><strong>macOS</strong> (Xcode Command Line Tools)</summary>

```bash
git clone https://github.com/davidzejdlik/checkfile.git
cd checkfile
make
make install   # symlinks to ~/.local/bin/checkfile
make test
```

</details>

<details>
<summary><strong>Windows</strong> (MSVC, Clang, or MinGW-w64)</summary>

```powershell
git clone https://github.com/davidzejdlik/checkfile.git
cd checkfile
.\build.ps1
.\tests\test.ps1 -Bin .\checkfile.exe
```

Or using CMake:

```powershell
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
```

</details>

<details>
<summary><strong>Linux</strong> (GCC/Clang + OpenSSL)</summary>

```bash
sudo apt install -y build-essential libssl-dev   # Debian/Ubuntu
git clone https://github.com/davidzejdlik/checkfile.git
cd checkfile
make
make install
make test
```

</details>

---

## Usage

### 1. Compare two files

```bash
checkfile movie.mov /Volumes/Backup/movie.mov
```

### 2. Compare a file against a folder containing the same filename

```bash
checkfile movie.mov /Volumes/Backup/
```

### 3. Compare two folders recursively

```bash
checkfile ~/Projects/ShootDay1 /Volumes/SSD/ShootDay1
```

On mismatch, `checkfile` reports an exact breakdown of **Mismatched**, **Missing in copy**, and **Extra in copy** items.

### 4. Choose hashing algorithm (`-H, --algo`)

```bash
# Multi-core cryptographic BLAKE3 (great for huge single files & modern x86 CPUs)
checkfile -H blake3 movie.mov /Volumes/Backup/movie.mov

# Non-cryptographic XXH3-128 (fastest possible integrity check / backup compare)
checkfile -H xxh3 ~/Projects/ShootDay1 /Volumes/SSD/ShootDay1
```

### 5. Compare against a known hash

```bash
checkfile ubuntu.iso e240e4b801f7bb68c20d1356f60968ad32476429090ff02628e6a8a4b2584a30
checkfile -H blake3 archive.tar <64-char-blake3-hex>
checkfile movie.mov <32-char-xxh3-hex>   # 32-hex auto-detects XXH3-128
```

### 6. Generate checksum files (`-g`)

```bash
# Single file -> creates movie.mov.sha256 (or .blake3 / .xxh3 with -H)
checkfile -g movie.mov
checkfile -H blake3 -g movie.mov

# Multiple files -> creates <file>.sha256 beside each file
checkfile -g *.mov

# Folder -> creates ShootDay1/checksums.sha256 (or checksums.blake3 / checksums.xxh3)
checkfile -g ~/Projects/ShootDay1
```

### 7. Verify from a checksum file (`-c`)

```bash
# Automatically detects algorithm from extension (.sha256, .blake3, .xxh3)
checkfile -c movie.mov.sha256
checkfile -c ~/Projects/ShootDay1/checksums.blake3
checkfile -c ~/Projects/ShootDay1/checksums.xxh3
```

Generated files use the standard `<hex>  <filename>` format, so they also work with `shasum -a 256 -c`, `sha256sum -c`, `b3sum -c`, and `xxhsum -c`.

---

## Options & Exit Codes

```text
Options:
  -H, --algo <name>       Hash algorithm: sha256 (default), blake3, or xxh3
  -g, --generate          Generate <file>.<ext> (or <folder>/checksums.<ext>)
  -c, --check             Verify checksums from a checksum file (auto-detects extension)
  -a, --all               Include OS metadata junk files (.DS_Store, ._*, Thumbs.db, etc.)
  -f, --full              Always hash every file even when sizes/entries differ
  -j, --jobs <N>          Number of parallel hashing threads (default: CPU count)
  -q, --quiet             Disable live progress bar
  -U, --update            Update checkfile to the latest release from GitHub
  -V, --version           Show version
  -h, --help              Show help message

Exit codes:
  0  Checksums match (or generated / updated successfully)
  1  Checksums do not match
  2  Invalid usage or unreadable file/folder
```

## License

[MIT](LICENSE) © 2026 davidzejdlik — includes vendored [BLAKE3](third_party/blake3/LICENSE_CC0) and [xxHash](third_party/xxhash/LICENSE).
