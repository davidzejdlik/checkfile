# Contributing to checkfile

Contributions, bug reports, and performance improvements are welcome!

## Building Locally

### macOS
Requires Xcode Command Line Tools (`xcode-select --install`):
```bash
make
make test
```

### Windows
Requires Visual Studio Build Tools (`cl.exe`), LLVM (`clang`), or MinGW (`gcc`):
```powershell
.\build.ps1
.\tests\test.ps1 -Bin .\checkfile.exe
```

Or with CMake:
```powershell
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
```

### Linux
Requires `gcc`/`clang` and OpenSSL development headers (`libssl-dev` / `openssl-devel`):
```bash
make
make test
```

## Guidelines
- Keep zero external runtime dependencies on macOS and Windows (`CommonCrypto` on macOS, `bcrypt.dll` Windows CNG on Windows).
- Ensure both `tests/test.sh` and `tests/test.ps1` pass and the code compiles cleanly with `-Wall -Wextra` (GCC/Clang) and `/W4` (MSVC).
- Preserve cross-platform manifest compatibility (`/` path separators, lowercase 64-char SHA-256 hex, `shasum -a 256` / `sha256sum` line format).
