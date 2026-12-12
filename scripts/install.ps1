$ErrorActionPreference = "Stop"

$Repo = "davidzejdlik/checkfile"
$InstallDir = if ($env:CHECKFILE_INSTALL_DIR) { $env:CHECKFILE_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "checkfile" }
$BinPath = Join-Path $InstallDir "checkfile.exe"
$TmpPath = "$BinPath.new"

$Arch = $env:PROCESSOR_ARCHITECTURE
$Asset = if ($Arch -eq "ARM64") { "checkfile-windows-arm64.exe" } else { "checkfile-windows-x64.exe" }
$BaseUrl = "https://github.com/$Repo/releases/latest/download"
$Url = "$BaseUrl/$Asset"

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

Write-Host "Downloading $Asset..." -ForegroundColor Cyan
try {
    Invoke-WebRequest -Uri $Url -OutFile $TmpPath -UseBasicParsing
} catch {
    if ($Asset -ne "checkfile-windows-x64.exe") {
        $Asset = "checkfile-windows-x64.exe"
        $Url = "$BaseUrl/$Asset"
        Write-Host "ARM64 asset unavailable, falling back to $Asset..." -ForegroundColor Yellow
        Invoke-WebRequest -Uri $Url -OutFile $TmpPath -UseBasicParsing
    } else {
        Remove-Item -Force -ErrorAction SilentlyContinue $TmpPath
        throw
    }
}

$ShaUrl = "$Url.sha256"
try {
    $ShaResp = (Invoke-WebRequest -Uri $ShaUrl -UseBasicParsing).Content
    if ($ShaResp -is [byte[]]) {
        $ShaText = [System.Text.Encoding]::UTF8.GetString($ShaResp)
    } else {
        $ShaText = [string]$ShaResp
    }
    $ExpectedHash = ($ShaText.Trim() -split '\s+')[0].ToLower()
    if ($ExpectedHash -match '^[0-9a-f]{64}$') {
        $ActualHash = (Get-FileHash -Algorithm SHA256 -Path $TmpPath).Hash.ToLower()
        if ($ActualHash -ne $ExpectedHash) {
            Remove-Item -Force -ErrorAction SilentlyContinue $TmpPath
            throw "SHA-256 checksum mismatch for $Asset! expected=$ExpectedHash actual=$ActualHash"
        }
    }
} catch {
    if ($_.Exception.Message -like "*SHA-256 checksum mismatch*") {
        throw
    }
    Write-Host "Warning: Could not verify .sha256 checksum ($($_.Exception.Message))" -ForegroundColor Yellow
}

if (Test-Path $BinPath) {
    $OldPath = "$BinPath.old"
    Remove-Item -Force -ErrorAction SilentlyContinue $OldPath
    Move-Item -Force -Path $BinPath -Destination $OldPath
}
Move-Item -Force -Path $TmpPath -Destination $BinPath
Remove-Item -Force -ErrorAction SilentlyContinue "$BinPath.old"

$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not $UserPath) { $UserPath = "" }
$Parts = $UserPath -split ";" | Where-Object { $_ -ne "" }
if ($Parts -notcontains $InstallDir) {
    $NewPath = ($Parts + $InstallDir) -join ";"
    [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
    $env:Path = "$env:Path;$InstallDir"
    Write-Host "Added $InstallDir to your user PATH." -ForegroundColor Yellow
} else {
    $ProcParts = $env:Path -split ";" | Where-Object { $_ -ne "" }
    if ($ProcParts -notcontains $InstallDir) {
        $env:Path = "$env:Path;$InstallDir"
    }
}

# Broadcast WM_SETTINGCHANGE so Explorer & newly launched terminals pick up PATH immediately
try {
    Add-Type -Namespace CheckfileWin32 -Name NativeMethods -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("user32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Auto)]
public static extern System.IntPtr SendMessageTimeout(
    System.IntPtr hWnd, uint Msg, System.UIntPtr wParam, string lParam,
    uint fuFlags, uint uTimeout, out System.UIntPtr lpdwResult);
'@ -ErrorAction SilentlyContinue
    $res = [System.UIntPtr]::Zero
    [void][CheckfileWin32.NativeMethods]::SendMessageTimeout(
        [System.IntPtr]0xffff, 0x001A, [System.UIntPtr]::Zero, "Environment", 0x0002, 5000, [ref]$res)
} catch {
}

Write-Host "Installed checkfile to $BinPath" -ForegroundColor Green
Write-Host "You can update anytime later by running: checkfile --update" -ForegroundColor Cyan
& $BinPath --version
