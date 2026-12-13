param(
    [string]$Out = ""
)

$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $Out) {
    $Out = Join-Path $Root "checkfile.exe"
}
$OutParent = Split-Path -Parent $Out
if ($OutParent -and -not (Test-Path $OutParent)) {
    New-Item -ItemType Directory -Force -Path $OutParent | Out-Null
}

$Src    = Join-Path $Root "src\checkfile.c"
$B3Par  = Join-Path $Root "src\blake3_par.c"
$B3Dir  = Join-Path $Root "third_party\blake3"
$XxhDir = Join-Path $Root "third_party\xxhash"
$ObjDir = Join-Path $Root ("build_obj_" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $ObjDir | Out-Null

$TargetArch = if ($env:VSCMD_ARG_TGT_ARCH) {
    $env:VSCMD_ARG_TGT_ARCH.ToLower()
} elseif ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") {
    "arm64"
} else {
    "x64"
}

try {
    $Objs = New-Object System.Collections.Generic.List[string]

    if (Get-Command cl.exe -ErrorAction SilentlyContinue) {
        Write-Host "Building with MSVC ($TargetArch)..." -ForegroundColor Cyan

        function Invoke-CL([string]$File, [string[]]$ExtraArgs) {
            $name = [System.IO.Path]::GetFileNameWithoutExtension($File)
            $obj = Join-Path $ObjDir "$name.obj"
            $argsList = @("/nologo", "/O2", "/utf-8", "/c") + $ExtraArgs + @($File, "/Fo:$obj")
            & cl.exe @argsList
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            $Objs.Add($obj)
        }

        Invoke-CL $Src @("/W4")
        Invoke-CL (Join-Path $XxhDir "xxhash.c") @("/W0")
        Invoke-CL (Join-Path $XxhDir "xxhash_dispatch_wrap.c") @("/W0")

        if ($TargetArch -eq "arm64") {
            Invoke-CL $B3Par @("/W0", "/DBLAKE3_USE_NEON=1")
            Invoke-CL (Join-Path $B3Dir "blake3.c") @("/W0", "/DBLAKE3_USE_NEON=1")
            Invoke-CL (Join-Path $B3Dir "blake3_dispatch.c") @("/W0", "/DBLAKE3_USE_NEON=1")
            Invoke-CL (Join-Path $B3Dir "blake3_portable.c") @("/W0", "/DBLAKE3_USE_NEON=1")
            Invoke-CL (Join-Path $B3Dir "blake3_neon.c") @("/W0", "/DBLAKE3_USE_NEON=1")
        } else {
            Invoke-CL $B3Par @("/W0")
            Invoke-CL (Join-Path $B3Dir "blake3.c") @("/W0")
            Invoke-CL (Join-Path $B3Dir "blake3_dispatch.c") @("/W0")
            Invoke-CL (Join-Path $B3Dir "blake3_portable.c") @("/W0")
            Invoke-CL (Join-Path $B3Dir "blake3_sse2.c") @("/W0")
            Invoke-CL (Join-Path $B3Dir "blake3_sse41.c") @("/W0")
            Invoke-CL (Join-Path $B3Dir "blake3_avx2.c") @("/W0", "/arch:AVX2")
            Invoke-CL (Join-Path $B3Dir "blake3_avx512.c") @("/W0", "/arch:AVX512")
        }

        $linkArgs = @("/nologo") + $Objs.ToArray() + @("/Fe:$Out", "/link", "bcrypt.lib", "shell32.lib", "winhttp.lib")
        & cl.exe @linkArgs
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    } elseif ((Get-Command clang -ErrorAction SilentlyContinue) -or (Get-Command gcc -ErrorAction SilentlyContinue)) {
        $cc = if (Get-Command clang -ErrorAction SilentlyContinue) { "clang" } else { "gcc" }
        Write-Host "Building with $cc ($TargetArch)..." -ForegroundColor Cyan

        function Invoke-GCC([string]$File, [string[]]$ExtraArgs) {
            $name = [System.IO.Path]::GetFileNameWithoutExtension($File)
            $obj = Join-Path $ObjDir "$name.o"
            $argsList = @("-O3", "-c") + $ExtraArgs + @($File, "-o", $obj)
            & $cc @argsList
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            $Objs.Add($obj)
        }

        Invoke-GCC $Src @("-Wall", "-Wextra")
        Invoke-GCC (Join-Path $XxhDir "xxhash.c") @("-w")
        Invoke-GCC (Join-Path $XxhDir "xxhash_dispatch_wrap.c") @("-w")

        if ($TargetArch -eq "arm64") {
            Invoke-GCC $B3Par @("-w", "-DBLAKE3_USE_NEON=1")
            Invoke-GCC (Join-Path $B3Dir "blake3.c") @("-w", "-DBLAKE3_USE_NEON=1")
            Invoke-GCC (Join-Path $B3Dir "blake3_dispatch.c") @("-w", "-DBLAKE3_USE_NEON=1")
            Invoke-GCC (Join-Path $B3Dir "blake3_portable.c") @("-w", "-DBLAKE3_USE_NEON=1")
            Invoke-GCC (Join-Path $B3Dir "blake3_neon.c") @("-w", "-DBLAKE3_USE_NEON=1")
        } else {
            Invoke-GCC $B3Par @("-w")
            Invoke-GCC (Join-Path $B3Dir "blake3.c") @("-w")
            Invoke-GCC (Join-Path $B3Dir "blake3_dispatch.c") @("-w")
            Invoke-GCC (Join-Path $B3Dir "blake3_portable.c") @("-w")
            Invoke-GCC (Join-Path $B3Dir "blake3_sse2.c") @("-w", "-msse2")
            Invoke-GCC (Join-Path $B3Dir "blake3_sse41.c") @("-w", "-msse4.1")
            Invoke-GCC (Join-Path $B3Dir "blake3_avx2.c") @("-w", "-mavx2")
            Invoke-GCC (Join-Path $B3Dir "blake3_avx512.c") @("-w", "-mavx512f", "-mavx512vl")
        }

        $linkArgs = @("-O3") + $Objs.ToArray() + @("-o", $Out, "-lbcrypt", "-lshell32", "-lwinhttp")
        & $cc @linkArgs
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    } else {
        throw "No C compiler found (install Visual Studio Build Tools, LLVM/Clang, or MinGW-w64)."
    }
} finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $ObjDir
}

Write-Host "Built: $Out" -ForegroundColor Green
