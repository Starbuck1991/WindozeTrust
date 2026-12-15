[CmdletBinding()]
param(
    [string]$Root = (Join-Path $env:LOCALAPPDATA 'com.doctorwindoze.windozetrust\analyzers'),
    [string]$Python = '',
    [string]$ClamAVDirectory = '',
    [string]$ApkidDexWheel = '',
    [switch]$UpdateOnly
)
$ErrorActionPreference = 'Stop'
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
Ensure-Environment 'exodus' @('exodus-core==1.3.15')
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
    Invoke-WebRequest -Uri 'https://reports.exodus-privacy.eu.org/api/trackers' -OutFile $trackerTmp -TimeoutSec 60
    $db = Get-Content -LiteralPath $trackerTmp -Raw | ConvertFrom-Json
    if (-not $db.trackers -or -not @($db.trackers.PSObject.Properties).Count) { throw 'Invalid tracker database.' }
    Move-Item -LiteralPath $trackerTmp -Destination (Join-Path $Root 'trackers.json') -Force
} finally {
    if (Test-Path -LiteralPath $trackerTmp) { Remove-Item -LiteralPath $trackerTmp -Force }
}
Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $Root 'trackers.json')

# APKiD needs a compatible yara-python-dex wheel. Do not fetch an unofficial binary.
if ($ApkidDexWheel -and -not $UpdateOnly) {
    $wheel = (Resolve-Path -LiteralPath $ApkidDexWheel).Path
    Ensure-Environment 'apkid' @($wheel,'apkid==3.1.0')
    Invoke-Checked (Join-Path $Root 'apkid\Scripts\apkid.exe') @('--help')
} elseif (-not (Test-Path -LiteralPath (Join-Path $Root 'apkid\Scripts\apkid.exe'))) {
    Write-Warning 'APKiD is not installed: a compatible trusted yara-python-dex wheel is required.'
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
    Invoke-Checked (Join-Path $clam 'freshclam.exe') @("--config-file=$conf","--datadir=$dbDir")
} else { Write-Warning 'ClamAV not installed: provide the official Windows ZIP directory.' }
Write-Host "Analyzer directory: $Root"
