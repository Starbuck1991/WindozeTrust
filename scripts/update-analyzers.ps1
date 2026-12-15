[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Root,
    [Parameter(Mandatory=$true)][string]$SetupScript,
    [Parameter(Mandatory=$true)][string]$Profile,
    [switch]$Force,
    [switch]$Prepare,
    [switch]$SelfTest
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Root = [IO.Path]::GetFullPath($Root)
New-Item -ItemType Directory -Force -Path $Root | Out-Null
$statePath = Join-Path $Root 'update-state.json'
function Now { [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }
function Invoke-Checked {
    param([string]$Exe,[string[]]$Arguments)
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Exe failed with code $LASTEXITCODE" }
}
function Save-State {
    param($State)
    $tmp = Join-Path $Root ('state-' + [Guid]::NewGuid().ToString('N') + '.tmp')
    try {
        $json = $State | ConvertTo-Json -Depth 12
        [IO.File]::WriteAllText($tmp,$json,(New-Object Text.UTF8Encoding($false)))
        if ([IO.File]::Exists($statePath)) { [IO.File]::Replace($tmp,$statePath,$null) }
        else { [IO.File]::Move($tmp,$statePath) }
    } finally { if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force } }
}
function New-Source { @{last_success=0;last_attempt=0;revision='';error=''} }
function New-State {
    @{schema=1;profile='';engine_dir='';quark_rules='';trackers_file='';clam_db='';last_attempt=0;sources=@{engines=(New-Source);quark=(New-Source);exodus=(New-Source);clamav=(New-Source)}}
}
# PowerShell 5.1 lacks ConvertFrom-Json -AsHashtable.
function Convert-Map($value) {
    if ($value -is [Management.Automation.PSCustomObject]) {
        $out=@{}; foreach ($p in $value.PSObject.Properties) { $out[$p.Name]=Convert-Map $p.Value }; return $out
    }
    return $value
}
function New-Slot([string]$Kind) {
    $relative = "$Kind/" + [Guid]::NewGuid().ToString('N')
    New-Item -ItemType Directory -Force -Path (Join-Path $Root $relative) | Out-Null
    return $relative
}
function Full([string]$Relative) {
    if (-not $Relative) { throw 'No active local data' }
    if ($Relative -notmatch '^(engines|data)/[a-f0-9]{32}(/(quark-rules|rules|trackers\.json|clamav-db))?$' -and
        $Relative -notmatch '^engines/[a-f0-9]{32}/quark-rules/rules$') { throw 'Invalid managed relative path' }
    return (Join-Path $Root $Relative)
}
function Validate-Rules([string]$Dir) {
    $rules = @(Get-ChildItem -LiteralPath $Dir -Filter '*.json' -File)
    if ($rules.Count -lt 10) { throw 'Quark catalog unexpectedly small' }
    foreach ($rule in $rules) {
        $v = Get-Content -LiteralPath $rule.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
        if (-not $v.PSObject.Properties['crime'] -or -not $v.PSObject.Properties['api'] -or -not $v.PSObject.Properties['score']) { throw "Invalid rule $($rule.Name)" }
    }
    return $rules.Count
}
function Validate-Trackers([string]$File) {
    $v = Get-Content -LiteralPath $File -Raw -Encoding UTF8 | ConvertFrom-Json
    if (-not $v.trackers) { throw 'No tracker catalog' }
    $entries = @($v.trackers.PSObject.Properties)
    if ($entries.Count -lt 10) { throw 'Tracker catalog unexpectedly small' }
    foreach ($entry in $entries) {
        $t = $entry.Value
        if (-not $t.PSObject.Properties['id'] -or -not $t.PSObject.Properties['name'] -or -not $t.PSObject.Properties['code_signature']) { throw 'Invalid tracker entry' }
    }
}
function Source-Success($State,[string]$Name,[string]$Revision) {
    $State.sources[$Name].last_success = Now
    $State.sources[$Name].revision = $Revision
    $State.sources[$Name].error = ''
}
function Source-Failure($State,[string]$Name,$Failure) {
    $State.sources[$Name].error = [string]$Failure
    Write-Warning "$Name : $Failure"
}
if ($SelfTest) {
    # Never run against the user's store; CI supplies a new empty directory.
    if (Test-Path -LiteralPath $statePath) { throw 'Self-test requires an empty state' }
    $t=New-State; $t.profile='fixture'; $t.quark_rules=New-Slot 'data'
    Save-State $t
    $before=Get-Content -LiteralPath $statePath -Raw
    try {
        $candidate=New-Slot 'data'
        Validate-Rules (Full $candidate)
        throw 'Expected validation failure was not raised'
    } catch { if ($_ -match 'Expected validation') { throw } }
    if ((Get-Content -LiteralPath $statePath -Raw) -ne $before) { throw 'Failed candidate changed active state' }
    $t.sources.quark.last_attempt=Now
    Source-Failure $t 'quark' 'simulated failure'
    Save-State $t
    $after=Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
    if ($after.quark_rules -ne $t.quark_rules -or $after.sources.quark.error -ne 'simulated failure') { throw 'Rollback metadata test failed' }
    Write-Output 'Transaction self-test passed'
    exit 0
}
$state=New-State
if (Test-Path -LiteralPath $statePath) {
    $state=Convert-Map (Get-Content -LiteralPath $statePath -Raw -Encoding UTF8 | ConvertFrom-Json)
    if ($state.schema -ne 1 -or -not $state.sources) { throw 'Unknown updater state schema' }
}
if (-not $Force -and $state.last_attempt -gt ((Now)-86400) -and $state.last_attempt -le (Now)) { Write-Output 'Already checked within 24 hours'; exit 0 }
if (-not $state.engine_dir -and -not $Prepare) { Write-Output 'Initial preparation requires explicit action'; exit 0 }
$state.last_attempt=Now
Save-State $state
# Engine slots stay at their original absolute path; Python venv launchers are not relocatable.
if ($state.profile -ne $Profile -or -not $state.engine_dir) {
    $state.sources.engines.last_attempt=Now
    $slot=New-Slot 'engines'
    try {
        $target=Full $slot
        # The bundled setup script contains the exact CI-tested version pins.
        & $SetupScript -Root $target -SkipClamDatabase
        $null=Validate-Rules (Join-Path $target 'quark-rules/rules')
        Validate-Trackers (Join-Path $target 'trackers.json')
        foreach ($file in @('quark/Scripts/quark.exe','exodus/Scripts/python.exe','apkid/Scripts/apkid.exe','clamav/clamscan.exe','clamav/freshclam.exe')) {
            if (-not (Test-Path -LiteralPath (Join-Path $target $file) -PathType Leaf)) { throw "Engine missing: $file" }
        }
        # Only activate after all engines and initial catalogs pass setup checks.
        $state.engine_dir=$slot
        $state.profile=$Profile
        $state.quark_rules="$slot/quark-rules/rules"
        $state.trackers_file="$slot/trackers.json"
        Source-Success $state 'engines' $Profile
        Source-Success $state 'quark' ((& git -C (Join-Path $target 'quark-rules') rev-parse HEAD) -join '')
        Source-Success $state 'exodus' ((Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $target 'trackers.json')).Hash.ToLowerInvariant())
        Save-State $state
    } catch {
        Source-Failure $state 'engines' $_
        Save-State $state
        # Incomplete slot was never activated. Preserve any previous working version.
        if ($state.engine_dir -ne $slot) { Remove-Item -LiteralPath (Full $slot) -Recurse -Force -ErrorAction SilentlyContinue }
    }
}
if (-not $state.engine_dir) { exit 1 }
$active=Full $state.engine_dir

# Each catalog is updated independently. No updater writes into the active catalog.
# The state file is the atomic publication point.
foreach ($source in @('quark','exodus','clamav')) {
    $state.sources[$source].last_attempt=Now
    $candidate=New-Slot 'data'
    $stage=Full $candidate
    $oldKey=@{quark='quark_rules';exodus='trackers_file';clamav='clam_db'}[$source]
    $old=$state[$oldKey]
    try {
        switch ($source) {
            'quark' {
                $checkout=Join-Path $stage 'quark-rules'
                Invoke-Checked 'git' @('-c','http.lowSpeedLimit=1000','-c','http.lowSpeedTime=45','clone','--depth','1','https://github.com/quark-engine/quark-rules.git',$checkout)
                $null=Validate-Rules (Join-Path $checkout 'rules')
                $revision=(& git -C $checkout rev-parse HEAD) -join ''
                if ($LASTEXITCODE -ne 0 -or $revision -notmatch '^[a-f0-9]{40,64}$') { throw 'Invalid Quark revision' }
                # Keep the actual data path simple and immutable.
                Move-Item -LiteralPath (Join-Path $checkout 'rules') -Destination (Join-Path $stage 'rules')
                Remove-Item -LiteralPath $checkout -Recurse -Force
                $new="$candidate/rules"
            }
            'exodus' {
                $file=Join-Path $stage 'trackers.json'
                Invoke-WebRequest -UseBasicParsing -Uri 'https://reports.exodus-privacy.eu.org/api/trackers' -OutFile $file -TimeoutSec 60
                if ((Get-Item -LiteralPath $file).Length -gt 16777216) { throw 'Tracker catalog too large' }
                Validate-Trackers $file
                # Check that every usable regex compiles in the active runtime.
                Invoke-Checked (Join-Path $active 'exodus/Scripts/python.exe') @('-I','-c','import json,re,sys; d=json.load(open(sys.argv[1],encoding="utf-8-sig"))["trackers"]; [re.compile(t["code_signature"]) for t in d.values() if len(t["code_signature"])>3]',$file)
                $revision=(Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash.ToLowerInvariant()
                $new="$candidate/trackers.json"
            }
            'clamav' {
                $db=Join-Path $stage 'clamav-db'
                New-Item -ItemType Directory -Force -Path $db | Out-Null
                if ($old -and (Test-Path -LiteralPath (Full $old))) {
                    Get-ChildItem -LiteralPath (Full $old) -File | Copy-Item -Destination $db
                }
                $conf=Join-Path $stage 'freshclam.conf'
                Set-Content -LiteralPath $conf -Value @('DatabaseMirror database.clamav.net','ConnectTimeout 30','ReceiveTimeout 90') -Encoding ascii
                Invoke-Checked (Join-Path $active 'clamav/freshclam.exe') @("--config-file=$conf","--datadir=$db")
                $probe=Join-Path $stage 'probe.txt'
                Set-Content -LiteralPath $probe -Value 'WindozeTrust signature database validation' -Encoding ascii
                Invoke-Checked (Join-Path $active 'clamav/clamscan.exe') @('--database',$db,'--official-db-only=yes','--fail-if-cvd-older-than=7','--no-summary',$probe)
                Remove-Item -LiteralPath $probe -Force
                $revision=(& (Join-Path $active 'clamav/clamscan.exe') --database $db --version) -join ' '
                if ($LASTEXITCODE -ne 0) { throw 'ClamAV database version query failed' }
                $new="$candidate/clamav-db"
            }
        }
        $state[$oldKey]=$new
        Source-Success $state $source $revision
        Save-State $state
        # Old snapshots are retained intentionally; never delete active or last-good data.
        Write-Output "$source updated"
    } catch {
        $state[$oldKey]=$old
        Source-Failure $state $source $_
        Save-State $state
        Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
    }
}
if (@($state.sources.Values | Where-Object { $_.error }).Count -gt 0) { exit 1 }
