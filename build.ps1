$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Src  = Join-Path $Root "src\checkfile.c"
$Out  = Join-Path $Root "checkfile.exe"

if (Get-Command cl.exe -ErrorAction SilentlyContinue) {
    Write-Host "Building with MSVC (cl.exe)..." -ForegroundColor Cyan
    & cl.exe /nologo /O2 /W4 /utf-8 $Src /Fe:$Out /link bcrypt.lib shell32.lib winhttp.lib
    Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $Root "checkfile.obj"), "checkfile.obj"
} elseif (Get-Command clang -ErrorAction SilentlyContinue) {
    Write-Host "Building with Clang..." -ForegroundColor Cyan
    & clang -O3 -Wall -Wextra $Src -o $Out -lbcrypt -lshell32 -lwinhttp
} elseif (Get-Command gcc -ErrorAction SilentlyContinue) {
    Write-Host "Building with GCC (MinGW)..." -ForegroundColor Cyan
    & gcc -O3 -Wall -Wextra $Src -o $Out -lbcrypt -lshell32 -lwinhttp
} else {
    throw "No C compiler found (install Visual Studio Build Tools, LLVM/Clang, or MinGW-w64)."
}

if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host "Built: $Out" -ForegroundColor Green
