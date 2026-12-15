[CmdletBinding()]
param(
    [string]$Root = (Join-Path $env:LOCALAPPDATA 'com.doctorwindoze.windozetrust\analyzers'),
    [string]$Python = '',
    [string]$ApkidDexWheel = '',
    [switch]$UpdateOnly
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
if (-not $IsWindows -and $env:OS -ne 'Windows_NT') { throw 'Windows required.' }
$Root = [IO.Path]::GetFullPath($Root)
New-Item -ItemType Directory -Force -Path $Root | Out-Null
function Detail([string]$Message) { Write-Host "WT_DETAIL|$Message" }
function Invoke-Checked {
    param([string]$Exe,[string[]]$Arguments)
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Exe failed with code $LASTEXITCODE" }
}
function Install-Rules([string]$Destination) {
    Detail 'Checking Quark rule revision'
    $headers=@{'User-Agent'='WindozeTrust';'Accept'='application/vnd.github+json'}
    $meta=Invoke-RestMethod -UseBasicParsing -Uri 'https://api.github.com/repos/ev-flow/quark-rules/commits/master' -Headers $headers -TimeoutSec 60
    $sha=[string]$meta.sha
    if ($sha -notmatch '^[a-f0-9]{40}$') { throw 'Invalid Quark revision' }
    $stage=Join-Path ([IO.Path]::GetDirectoryName($Destination)) ('rules-download-'+[Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $stage | Out-Null
    try {
        $zip=Join-Path $stage 'rules.zip'
        Invoke-WebRequest -UseBasicParsing -Uri "https://codeload.github.com/ev-flow/quark-rules/zip/$sha" -OutFile $zip -TimeoutSec 120
        if ((Get-Item -LiteralPath $zip).Length -gt 67108864) { throw 'Rules ZIP too large' }
        Expand-Archive -LiteralPath $zip -DestinationPath $stage
        $dir=Join-Path $stage "quark-rules-$sha"
        $list=@(Get-ChildItem -LiteralPath (Join-Path $dir 'rules') -Filter '*.json' -File)
        if ($list.Count -lt 10) { throw 'Missing Quark rules' }
        foreach ($rule in $list) {
            $v=Get-Content -LiteralPath $rule.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
            if (-not $v.PSObject.Properties['crime'] -or -not $v.PSObject.Properties['api'] -or -not $v.PSObject.Properties['score']) { throw "Invalid rule $($rule.Name)" }
        }
        if (Test-Path -LiteralPath $Destination) { throw 'Destination already exists' }
        Move-Item -LiteralPath $dir -Destination $Destination
        Set-Content -LiteralPath (Join-Path $Destination 'revision.txt') -Value $sha -Encoding ascii
        return $sha
    } finally { Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue }
}
# Application-private CPython; no installer, admin elevation or global PATH changes.
if (-not $Python -and -not $UpdateOnly) {
    $runtime=Join-Path $Root 'runtime'
    $Python=Join-Path $runtime 'python\python.exe'
    if (-not (Test-Path -LiteralPath $Python)) {
        $archive=Join-Path $Root 'python-runtime.tar.gz'
        $tmp=Join-Path $Root ('runtime-stage-'+[Guid]::NewGuid().ToString('N'))
        try {
            Detail 'Downloading private Python runtime'
            Invoke-WebRequest -UseBasicParsing -Uri 'https://github.com/astral-sh/python-build-standalone/releases/download/20261211/cpython-3.11.18%2B20261211-x86_64-pc-windows-msvc-install_only.tar.gz' -OutFile $archive -TimeoutSec 180
            if ((Get-FileHash -Algorithm SHA256 -LiteralPath $archive).Hash.ToLowerInvariant() -ne '8b5c2975a210b47741382af0ed9d9308e7bb019600132b9eb6486d261f3fdd13') { throw 'Python runtime SHA-256 mismatch.' }
            New-Item -ItemType Directory -Force -Path $tmp | Out-Null
            Detail 'Verifying and extracting Python runtime'
            Invoke-Checked (Join-Path $env:SystemRoot 'System32\tar.exe') @('-xzf',$archive,'-C',$tmp)
            $candidate=Join-Path $tmp 'python\python.exe'
            if (-not (Test-Path -LiteralPath $candidate)) { throw 'Python executable missing from runtime.' }
            Invoke-Checked $candidate @('--version')
            if (Test-Path -LiteralPath $runtime) { throw 'Incomplete runtime already exists.' }
            Move-Item -LiteralPath $tmp -Destination $runtime
        } finally {
            if (Test-Path -LiteralPath $archive) { Remove-Item -LiteralPath $archive -Force }
            if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force }
        }
    }
    Invoke-Checked $Python @('--version')
}
function Ensure-Environment {
    param([string]$Name,[string[]]$Packages)
    Detail "Preparing $Name environment"
    $venv = Join-Path $Root $Name
    $exe = Join-Path $venv 'Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $exe)) {
        if ($UpdateOnly) { Write-Warning "$Name is not installed."; return }
        if ($Python) { Invoke-Checked $Python @('-m','venv',$venv) }
        else { throw 'Python runtime unavailable.' }
    }
    if (-not $UpdateOnly) {
        Detail "Installing $Name dependencies"
        Invoke-Checked $exe (@('-m','pip','install','--disable-pip-version-check') + $Packages)
        Invoke-Checked $exe @('-m','pip','check')
    }
    Invoke-Checked $exe @('-m','pip','freeze')
}
Ensure-Environment 'quark' @('quark-engine==26.10.1','dextrace==26.9.1')
Ensure-Environment 'exodus' @('androguard==4.1.4')
$rules=Join-Path $Root 'quark-rules'
if (-not (Test-Path -LiteralPath $rules)) { $null=Install-Rules $rules }
elseif ($UpdateOnly) { Write-Warning 'Use the managed updater to refresh the immutable rules snapshot.' }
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
Write-Host "Analyzer directory: $Root"
