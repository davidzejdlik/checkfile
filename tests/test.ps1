param(
    [string]$Bin = ".\checkfile.exe"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $Bin)) {
    throw "Binary not found: $Bin"
}
$Bin = (Resolve-Path $Bin).Path

$Tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("checkfile_test_" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $Tmp | Out-Null

$script:Pass = 0
$script:Fail = 0

function Expect-Exit {
    param(
        [int]$Expected,
        [string]$Label,
        [string[]]$CliArgs
    )
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $out = & $Bin @CliArgs 2>&1
    $rc = $LASTEXITCODE
    $ErrorActionPreference = $prev

    if ($rc -eq $Expected) {
        Write-Host "PASS: $Label (exit=$rc)"
        $script:Pass++
    } else {
        Write-Host "FAIL: $Label (expected exit=$Expected, got exit=$rc)" -ForegroundColor Red
        $out | ForEach-Object { Write-Host $_ }
        $script:Fail++
    }
}

try {
    $Src = Join-Path $Tmp "src"
    $Dst = Join-Path $Tmp "dst"
    $SubSrc = Join-Path $Src "sub dir"
    $SubDst = Join-Path $Dst "sub dir"
    $Empty1 = Join-Path $Tmp "empty1"
    $Empty2 = Join-Path $Tmp "empty2"
    $DirTarget = Join-Path $Tmp "dir_target"
    $Shoot = Join-Path $Tmp "shoot\Mavic"

    New-Item -ItemType Directory -Force -Path $SubSrc, $SubDst, $Empty1, $Empty2, $DirTarget, $Shoot | Out-Null

    [System.IO.File]::WriteAllText((Join-Path $Src "a.txt"), "alpha`n")
    [System.IO.File]::WriteAllText((Join-Path $SubSrc "my file.txt"), "beta`n")
    [System.IO.File]::WriteAllText((Join-Path $Src "z_same_size.txt"), "gamma`n")
    [System.IO.File]::WriteAllText((Join-Path $Src "český_soubor.txt"), "unicode ok`n")

    Copy-Item -Path (Join-Path $Src "*") -Destination $Dst -Recurse -Force
    Copy-Item -Path (Join-Path $Src "a.txt") -Destination (Join-Path $DirTarget "a.txt") -Force

    # Version & help
    Expect-Exit 0 "version flag" @("--version")
    Expect-Exit 0 "help flag" @("--help")
    $HelpOut = (& $Bin --help) -join "`n"
    if ($HelpOut -match "--update") {
        Write-Host "PASS: help includes --update"
        $script:Pass++
    } else {
        Write-Host "FAIL: help does not mention --update" -ForegroundColor Red
        $script:Fail++
    }
    Expect-Exit 2 "update rejects conflicting -g flag" @("-g", "--update")
    Expect-Exit 2 "update rejects positional args" @("--update", (Join-Path $Src "a.txt"))
    Expect-Exit 2 "missing args" @()
    Expect-Exit 2 "nonexistent source" @((Join-Path $Tmp "nope.bin"), (Join-Path $Src "a.txt"))

    # Single-file mode
    Expect-Exit 0 "file match" @((Join-Path $Src "a.txt"), (Join-Path $Dst "a.txt"))
    Expect-Exit 0 "unicode file match" @((Join-Path $Src "český_soubor.txt"), (Join-Path $Dst "český_soubor.txt"))
    Expect-Exit 0 "file vs directory target" @((Join-Path $Src "a.txt"), $DirTarget)
    Expect-Exit 0 "same file warning matches" @((Join-Path $Src "a.txt"), (Join-Path $Src "a.txt"))

    $AHash = (Get-FileHash -Algorithm SHA256 -Path (Join-Path $Src "a.txt")).Hash.ToUpper()
    Expect-Exit 0 "file vs raw uppercase sha256" @((Join-Path $Src "a.txt"), $AHash)

    [System.IO.File]::WriteAllText((Join-Path $DirTarget "a.txt"), "different length`n")
    Expect-Exit 1 "file size mismatch shortcut" @((Join-Path $Src "a.txt"), (Join-Path $DirTarget "a.txt"))
    Expect-Exit 1 "file mismatch with --full" @("-f", (Join-Path $Src "a.txt"), (Join-Path $DirTarget "a.txt"))

    # Folder mode
    Expect-Exit 0 "folder match" @($Src, $Dst)
    Expect-Exit 0 "empty folders match" @($Empty1, $Empty2)

    $FolderOut = & $Bin "-q" $Src $Dst
    $FolderHash = (($FolderOut | Where-Object { $_ -match "^Source:\s+([0-9a-f]{64})" }) | ForEach-Object { $Matches[1] })
    Expect-Exit 0 "folder vs folder sha256" @($Src, $FolderHash)

    # OS junk ignored by default, caught with -a
    [System.IO.File]::WriteAllText((Join-Path $Dst ".DS_Store"), "ds")
    [System.IO.File]::WriteAllText((Join-Path $SubDst "._my file.txt"), "appledouble")
    [System.IO.File]::WriteAllText((Join-Path $Dst "Thumbs.db"), "thumbs")
    Expect-Exit 0 "folder ignores OS junk by default" @($Src, $Dst)
    Expect-Exit 1 "folder catches OS junk with -a" @("-a", $Src, $Dst)
    Remove-Item -Force (Join-Path $Dst ".DS_Store"), (Join-Path $SubDst "._my file.txt"), (Join-Path $Dst "Thumbs.db")

    # Folder mismatches
    [System.IO.File]::WriteAllText((Join-Path $SubDst "my file.txt"), "BETAAA`n")
    [System.IO.File]::WriteAllText((Join-Path $Dst "z_same_size.txt"), "GAMMA`n")
    Remove-Item -Force (Join-Path $Dst "a.txt")
    [System.IO.File]::WriteAllText((Join-Path $Dst "extra.txt"), "extra`n")
    Expect-Exit 1 "folder mismatch (size, hash, missing, extra)" @($Src, $Dst)
    Expect-Exit 1 "folder mismatch with -f" @("-f", $Src, $Dst)

    # Generate (-g) & Check (-c)
    Expect-Exit 0 "generate single file .sha256" @("-g", (Join-Path $Src "a.txt"))
    Expect-Exit 0 "verify single file .sha256" @("-c", (Join-Path $Src "a.txt.sha256"))

    [System.IO.File]::WriteAllText((Join-Path $Shoot "DJI_0001.mov"), "clip1")
    [System.IO.File]::WriteAllText((Join-Path $Shoot "DJI_0002.mov"), "clip2")
    [System.IO.File]::WriteAllText((Join-Path $Shoot "._DJI_0001.mov"), "junk")
    $ShootRoot = Split-Path -Parent $Shoot
    Expect-Exit 0 "generate folder checksums.sha256" @("-g", $ShootRoot)
    Expect-Exit 0 "verify folder checksums.sha256" @("-c", (Join-Path $ShootRoot "checksums.sha256"))

    [System.IO.File]::WriteAllText((Join-Path $Shoot "DJI_0001.mov"), "corrupt")
    Expect-Exit 1 "verify detects corrupted file in checksums.sha256" @("-c", (Join-Path $ShootRoot "checksums.sha256"))

    Write-Host "---"
    Write-Host "Passed: $($script:Pass), Failed: $($script:Fail)"
    if ($script:Fail -ne 0) { exit 1 }
    exit 0
} finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $Tmp
}
