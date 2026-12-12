$ErrorActionPreference = "Stop"

$Repo = "Asuna-Yuuki69/checkfile"
$InstallDir = if ($env:CHECKFILE_INSTALL_DIR) { $env:CHECKFILE_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "checkfile" }
$BinPath = Join-Path $InstallDir "checkfile.exe"

$Arch = $env:PROCESSOR_ARCHITECTURE
$Asset = if ($Arch -eq "ARM64") { "checkfile-windows-arm64.exe" } else { "checkfile-windows-x64.exe" }
$Url = "https://github.com/$Repo/releases/latest/download/$Asset"

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

Write-Host "Downloading $Asset..." -ForegroundColor Cyan
try {
    Invoke-WebRequest -Uri $Url -OutFile $BinPath -UseBasicParsing
} catch {
    if ($Asset -ne "checkfile-windows-x64.exe") {
        Write-Host "ARM64 asset unavailable, falling back to checkfile-windows-x64.exe..." -ForegroundColor Yellow
        Invoke-WebRequest -Uri "https://github.com/$Repo/releases/latest/download/checkfile-windows-x64.exe" -OutFile $BinPath -UseBasicParsing
    } else {
        throw
    }
}

$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not $UserPath) { $UserPath = "" }
$Parts = $UserPath -split ";" | Where-Object { $_ -ne "" }
if ($Parts -notcontains $InstallDir) {
    $NewPath = ($Parts + $InstallDir) -join ";"
    [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
    $env:Path = "$env:Path;$InstallDir"
    Write-Host "Added $InstallDir to your user PATH (restart open terminals to pick it up)." -ForegroundColor Yellow
}

Write-Host "Installed checkfile to $BinPath" -ForegroundColor Green
& $BinPath --version
