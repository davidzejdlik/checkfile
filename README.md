<p align="center">
  <img src="assets/banner.png" alt="checkfile banner" width="760">
</p>

<h1 align="center">checkfile</h1>

<p align="center">
  <strong>Ultra-fast, hardware-accelerated SHA-256 file &amp; folder verification CLI for macOS, Windows, and Linux.</strong>
</p>

<p align="center">
  <a href="https://github.com/davidzejdlik/checkfile/actions/workflows/ci.yml"><img src="https://github.com/davidzejdlik/checkfile/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/davidzejdlik/checkfile/releases"><img src="https://img.shields.io/github/v/release/davidzejdlik/checkfile?label=release" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%7C%20Linux-lightgrey" alt="Platforms">
</p>

---

`checkfile` verifies files, folders, and `.sha256` checksum manifests at multi-gigabyte-per-second speeds using native OS hardware SHA-256 acceleration (`CommonCrypto` on macOS, Windows CNG `BCrypt` on Windows, `OpenSSL EVP` on Linux) with zero runtime dependencies on macOS and Windows.

```text
██████████████░░░░░░░░░░  58% · 1.16 GB / 2.00 GB · 6.77 GB/s · 8/16 files · ETA 0.12s
```

```text
Source: ba9654a37c60a79bb15c6938808d12e89b787a793c74264d01951ef64a3b9778  (ShootDay1, 8 items)
Copy:   ba9654a37c60a79bb15c6938808d12e89b787a793c74264d01951ef64a3b9778  (/Volumes/SSD/ShootDay1, 8 items)
✓ MATCH — All 8 items match. (2.00 GB in 0.29s · 6.93 GB/s)
```

## Features

- **Hardware-accelerated & multithreaded** — Uses `CC_SHA256` (macOS), reusable `BCrypt` CNG handles (Windows), and `EVP_sha256` (Linux) across all CPU cores with 1 MiB sequential read buffers (`F_RDAHEAD` / `FILE_FLAG_SEQUENTIAL_SCAN`).
- **Files, folders & raw hashes** — Compare two files, a file against a destination folder, two folders recursively (including symlinks), or against a 64-char SHA-256 hex digest.
- **Live progress bar & speed telemetry** — 20 FPS progress bar on `stderr` with percentage, bytes processed, live throughput (`MB/s` / `GB/s`), file counter, and ETA (automatically hidden when piped or with `-q`).
- **Instant metadata short-circuiting** — Skips reading disk bytes when file sizes or folder entries already differ (`-f` forces full hashing anyway).
- **Generate & check `.sha256` files** — Create standard `<file>.sha256` or `<folder>/checksums.sha256` files (`-g`) and verify them in parallel (`-c`). Fully compatible with `shasum -a 256 -c` and `sha256sum -c`.
- **Smart OS metadata filtering** — Automatically ignores macOS/Windows junk files (`.DS_Store`, `._*` AppleDouble files on exFAT drives, `.Spotlight-V100`, `.Trashes`, `Thumbs.db`, `desktop.ini`, etc.) by default (`-a` to include everything).
- **Full Unicode & long-path support** — Native UTF-16 Win32 APIs (`FindFirstFileExW`, `CreateFileW`, `\\?\` long paths) on Windows and cross-platform `/` manifest paths.

---

## Performance

### macOS (Apple Silicon M1, 8 cores)

| Workload | Standard `shasum` / shell | `checkfile` | Speedup |
| --- | ---: | ---: | ---: |
| 2,000 small files + 50 symlinks (2 folders) | `0.98s` | **`0.03s`** | **~33× faster** |
| 8 × 64 MB files across 2 folders (1 GB read) | `0.83s` | **`0.11s`** (~9.1 GB/s) | **~7.5× faster** |
| Two 256 MB identical files | `0.44s` | **`0.13s`** | **~3.4× faster** |
| Two 256 MB files differing by 1 byte | `0.34s` | **`<0.01s`** | **>100× faster** |

### Windows 11 (AMD Ryzen 7 9800X3D, 8 cores / 16 threads, 31.2 GB RAM)

Verified directly on Windows 11 Home (Build 26300, 64-bit) with all 23 tests in [`tests/test.ps1`](tests/test.ps1) passing (`Passed: 23, Failed: 0`):

| Workload | PowerShell `Get-FileHash` | `checkfile.exe` | Speedup |
| --- | ---: | ---: | ---: |
| 2,000 small files across 2 folders | `1.774s` | **`0.031s`** (`16 ms` hash) | **~57× faster** |
| 8 × 64 MB files across 2 folders (1 GB read) | `0.947s` | **`0.075s`** (**21.40 GB/s**) | **~12.6× faster** |
| Two 256 MB identical files (512 MB read) | `0.464s` | **`0.148s`** (**3.74 GB/s**) | **~3.1× faster** |
| Two 256 MB files differing by 1 byte | `0.460s` | **`0.008s`** (size shortcut) | **~57× faster** |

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
# Outputs: gui/dist/CheckFile-ULTRA-PRO-MAX-v1.2.0.dmg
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

### 4. Compare against a known SHA-256 hash

```bash
checkfile ubuntu.iso e240e4b801f7bb68c20d1356f60968ad32476429090ff02628e6a8a4b2584a30
```

### 5. Generate `.sha256` checksum files (`-g`)

```bash
# Single file -> creates movie.mov.sha256 beside the file
checkfile -g movie.mov

# Multiple files -> creates <file>.sha256 beside each file
checkfile -g *.mov

# Folder -> creates ShootDay1/checksums.sha256 with relative paths
checkfile -g ~/Projects/ShootDay1
```

### 6. Verify from a `.sha256` file (`-c`)

```bash
checkfile -c movie.mov.sha256
checkfile -c ~/Projects/ShootDay1/checksums.sha256
```

Generated files use the standard `<sha256>  <filename>` format, so they also work with `shasum -a 256 -c` (macOS) and `sha256sum -c` (Linux).

---

## Options & Exit Codes

```text
Options:
  -g, --generate          Generate <file>.sha256 (or <folder>/checksums.sha256)
  -c, --check             Verify checksums from a .sha256 file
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

[MIT](LICENSE) © 2026 davidzejdlik
