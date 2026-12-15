[CmdletBinding()]
param(
    [string]$Root = (Join-Path $env:LOCALAPPDATA 'com.doctorwindoze.windozetrust\analyzers'),
    [string]$Python = '',
    [string]$ClamAVDirectory = '',
    [string]$ApkidDexWheel = '',
    [switch]$UpdateOnly,
    [switch]$SkipClamDatabase
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if (-not $IsWindows -and $env:OS -ne 'Windows_NT') { throw 'Windows required.' }
$Root = [IO.Path]::GetFullPath($Root)
New-Item -ItemType Directory -Force -Path $Root | Out-Null
function Invoke-Checked {
    param([string]$Exe,[string[]]$Arguments)
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Exe failed with code $LASTEXITCODE" }
}
function Ensure-Environment {
    param([string]$Name,[string[]]$Packages)
    $venv = Join-Path $Root $Name
    $exe = Join-Path $venv 'Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $exe)) {
        if ($UpdateOnly) { Write-Warning "$Name is not installed."; return }
        if ($Python) { Invoke-Checked $Python @('-m','venv',$venv) }
        else { Invoke-Checked 'py' @('-3.11','-m','venv',$venv) }
    }
    if (-not $UpdateOnly) {
        Invoke-Checked $exe (@('-m','pip','install','--disable-pip-version-check') + $Packages)
        Invoke-Checked $exe @('-m','pip','check')
    }
    Invoke-Checked $exe @('-m','pip','freeze')
}
Ensure-Environment 'quark' @('quark-engine==26.10.1')
Ensure-Environment 'exodus' @('androguard==4.1.4')
$rules = Join-Path $Root 'quark-rules'
$ruleUrl = 'https://github.com/quark-engine/quark-rules.git'
if (-not (Test-Path -LiteralPath $rules)) {
    Invoke-Checked 'git' @('clone','--depth','1',$ruleUrl,$rules)
} else {
    $origin = & git -C $rules remote get-url origin
    if ($LASTEXITCODE -ne 0 -or $origin -ne $ruleUrl) { throw 'Unexpected rules repository origin.' }
    Invoke-Checked 'git' @('-C',$rules,'pull','--ff-only')
}
if (-not (Get-ChildItem -LiteralPath (Join-Path $rules 'rules') -Filter '*.json' -File | Select-Object -First 1)) {
    throw 'No Quark rules downloaded.'
}
Invoke-Checked 'git' @('-C',$rules,'rev-parse','HEAD')
$quark = Join-Path $Root 'quark\Scripts\quark.exe'
if (Test-Path -LiteralPath $quark) { Invoke-Checked $quark @('--version') }

# Retrieve only the public signature database, not device information.
$trackerTmp = Join-Path $Root 'trackers.json.download'
try {
    Invoke-WebRequest -UseBasicParsing -Uri 'https://reports.exodus-privacy.eu.org/api/trackers' -OutFile $trackerTmp -TimeoutSec 60
    $db = Get-Content -LiteralPath $trackerTmp -Raw | ConvertFrom-Json
    if (-not $db.trackers -or -not @($db.trackers.PSObject.Properties).Count) { throw 'Invalid tracker database.' }
    Move-Item -LiteralPath $trackerTmp -Destination (Join-Path $Root 'trackers.json') -Force
} finally {
    if (Test-Path -LiteralPath $trackerTmp) { Remove-Item -LiteralPath $trackerTmp -Force }
}
Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $Root 'trackers.json')

# Use the upstream PyPI Windows CPython 3.11 x64 wheel, verified against
# the published SHA-256. A custom wheel remains an explicit operator override.
if (-not $UpdateOnly) {
    if (-not $ApkidDexWheel) {
        $wheelDir = Join-Path $Root 'wheel-cache'
        New-Item -ItemType Directory -Force -Path $wheelDir | Out-Null
        $ApkidDexWheel = Join-Path $wheelDir 'yara_python_dex-1.1.0-cp311-cp311-win_amd64.whl'
        if (-not (Test-Path -LiteralPath $ApkidDexWheel)) {
            Invoke-WebRequest -UseBasicParsing -Uri 'https://files.pythonhosted.org/packages/30/99/ff21bd18287c9f63a9c626a75cedf5f04751ba953b7a6fe394f01a809005/yara_python_dex-1.1.0-cp311-cp311-win_amd64.whl' -OutFile $ApkidDexWheel -TimeoutSec 120
        }
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $ApkidDexWheel).Hash.ToLowerInvariant() -ne '7d7902ba045e9fd1cc6d8693cb377c18f6767b7bc062bc51bbb754cf46dcc365') {
            Remove-Item -LiteralPath $ApkidDexWheel -Force
            throw 'APKiD wheel integrity mismatch.'
        }
    }
    $wheel = (Resolve-Path -LiteralPath $ApkidDexWheel).Path
    Ensure-Environment 'apkid' @($wheel,'apkid==3.1.0')
    Invoke-Checked (Join-Path $Root 'apkid\Scripts\apkid.exe') @('--help')
}
# Fetch the pinned official portable ZIP unless an operator supplies a verified copy.
# The pinned release digest is published in the Cisco-Talos GitHub release API.
if (-not $ClamAVDirectory -and -not $UpdateOnly -and -not (Test-Path -LiteralPath (Join-Path $Root 'clamav\clamscan.exe'))) {
    $archive = Join-Path $Root 'clamav-1.5.5.win.x64.zip'
    $stage = Join-Path $Root 'clamav-extract'
    try {
        Invoke-WebRequest -UseBasicParsing -Uri 'https://github.com/Cisco-Talos/clamav/releases/download/clamav-1.5.5/clamav-1.5.5.win.x64.zip' -OutFile $archive -TimeoutSec 180
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $archive).Hash.ToLowerInvariant() -ne '90169f5e551010bfbd0208b50d9b2fa8988ef396cccbd46b0cc8cae03e22a4a4') { throw 'ClamAV archive integrity mismatch.' }
        Expand-Archive -LiteralPath $archive -DestinationPath $stage -Force
        $exe = Get-ChildItem -LiteralPath $stage -Filter clamscan.exe -File -Recurse | Select-Object -First 1
        if (-not $exe) { throw 'ClamAV executable not found.' }
        $dest = Join-Path $Root 'clamav'
        New-Item -ItemType Directory -Force -Path $dest | Out-Null
        Get-ChildItem -LiteralPath $exe.Directory.FullName -Force | Copy-Item -Destination $dest -Recurse -Force
    } finally {
        if (Test-Path -LiteralPath $archive) { Remove-Item -LiteralPath $archive -Force }
        if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
    }
}
# Accept an official ZIP already extracted and verified by the operator.
$clam = Join-Path $Root 'clamav'
if ($ClamAVDirectory -and -not $UpdateOnly) {
    $src = (Resolve-Path -LiteralPath $ClamAVDirectory).Path
    if (-not (Test-Path -LiteralPath (Join-Path $src 'clamscan.exe')) -or
        -not (Test-Path -LiteralPath (Join-Path $src 'freshclam.exe'))) { throw 'Invalid ClamAV directory.' }
    if ($src -ne $clam) {
        New-Item -ItemType Directory -Force -Path $clam | Out-Null
        Get-ChildItem -LiteralPath $src -Force | Copy-Item -Destination $clam -Recurse -Force
    }
}
if (Test-Path -LiteralPath (Join-Path $clam 'freshclam.exe')) {
    $dbDir = Join-Path $Root 'clamav-db'
    New-Item -ItemType Directory -Force -Path $dbDir | Out-Null
    $conf = Join-Path $Root 'freshclam.conf'
    Set-Content -LiteralPath $conf -Value 'DatabaseMirror database.clamav.net' -Encoding ascii
    Invoke-Checked (Join-Path $clam 'clamscan.exe') @('--version')
    if (-not $SkipClamDatabase) { Invoke-Checked (Join-Path $clam 'freshclam.exe') @("--config-file=$conf","--datadir=$dbDir") }
} else { Write-Warning 'ClamAV not installed: provide the official Windows ZIP directory.' }
Write-Host "Analyzer directory: $Root"
