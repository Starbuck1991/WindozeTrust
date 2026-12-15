[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Root,
    [Parameter(Mandatory=$true)][string]$SetupScript,
    [Parameter(Mandatory=$true)][string]$Profile,
    [switch]$Force,
    [switch]$Prepare,
    [switch]$SelfTest,
    [switch]$SkipClamDatabase,
    [string]$CveScript='',
    [string]$Python=''
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$Root = [IO.Path]::GetFullPath($Root)
New-Item -ItemType Directory -Force -Path $Root | Out-Null
$statePath = Join-Path $Root 'update-state.json'
function Stage([string]$Name,[int]$Done,[string]$Message) { Write-Host "WT_STAGE|$Name|$Done|6|$Message" }
function Now { [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }
function Invoke-Checked {
    param([string]$Exe,[string[]]$Arguments)
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Exe failed with code $LASTEXITCODE" }
}
function Save-State {
    param($State)
    $tmp = Join-Path $Root ('state-' + [Guid]::NewGuid().ToString('N') + '.tmp')
    $backup = "$tmp.bak"
    try {
        $json = $State | ConvertTo-Json -Depth 12
        [IO.File]::WriteAllText($tmp,$json,(New-Object Text.UTF8Encoding($false)))
        if ([IO.File]::Exists($statePath)) { [IO.File]::Replace($tmp,$statePath,$backup) }
        else { [IO.File]::Move($tmp,$statePath) }
    } finally { foreach ($file in @($tmp,$backup)) { if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue } } }
}
function New-Source { @{last_success=0;last_attempt=0;revision='';error=''} }
function New-State {
    @{schema=1;profile='';engine_dir='';quark_rules='';trackers_file='';clam_db='';last_attempt=0;previous=@{};cve_file='';nvd_file='';sources=@{engines=(New-Source);quark=(New-Source);exodus=(New-Source);clamav=(New-Source);cve=(New-Source);nvd=(New-Source)}}
}
# PowerShell 5.1 lacks ConvertFrom-Json -AsHashtable.
function Convert-Map($value) {
    if ($value -is [System.Management.Automation.PSCustomObject]) {
        $out=@{}; foreach ($p in $value.PSObject.Properties) { $out[$p.Name]=Convert-Map $p.Value }; return $out
    }
    return $value
}
function Clone-State($State) { Convert-Map ($State | ConvertTo-Json -Depth 12 | ConvertFrom-Json) }
function New-Slot([string]$Kind) {
    $relative = "$Kind/" + [Guid]::NewGuid().ToString('N')
    New-Item -ItemType Directory -Force -Path (Join-Path $Root $relative) | Out-Null
    return $relative
}
function Full([string]$Relative) {
    if (-not $Relative) { throw 'No active local data' }
    if ($Relative -notmatch '^(engines|data)/[a-f0-9]{32}(/(quark-rules|rules|trackers\.json|clamav-db|cve\.json|nvd\.json))?$' -and
        $Relative -notmatch '^engines/[a-f0-9]{32}/quark-rules/rules$') { throw 'Invalid managed relative path' }
    return (Join-Path $Root $Relative)
}
function Install-Rules([string]$Destination) {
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
if (-not $state.previous) { $state.previous=@{} }
if (-not $state.sources.cve) { $state.sources.cve=New-Source }
if (-not $state.ContainsKey('cve_file')) { $state.cve_file='' }
if (-not $state.ContainsKey('nvd_file')) { $state.nvd_file='' }
if (-not $state.sources.nvd) { $state.sources.nvd=New-Source }
if (-not $Force -and $state.last_attempt -gt ((Now)-86400) -and $state.last_attempt -le (Now)) { Write-Output 'Already checked within 24 hours'; exit 0 }
if (-not $state.engine_dir -and -not $Prepare) { Write-Output 'Initial preparation requires explicit action'; exit 0 }
$state.last_attempt=Now
Save-State $state
Stage 'engines' 0 'Checking engine versions'
# Engine slots stay at their original absolute path; Python venv launchers are not relocatable.
if ($state.profile -ne $Profile -or -not $state.engine_dir) {
    Stage 'engines' 0 'Preparing private runtime and engines'
    $state.sources.engines.last_attempt=Now
    $slot=New-Slot 'engines'
    try {
        $target=Full $slot
        # The bundled setup script contains the exact CI-tested version pins.
        & $SetupScript -Root $target -Python $Python -SkipClamDatabase
        $null=Validate-Rules (Join-Path $target 'quark-rules/rules')
        Validate-Trackers (Join-Path $target 'trackers.json')
        foreach ($file in @('quark/Scripts/quark.exe','exodus/Scripts/python.exe','apkid/Scripts/apkid.exe','clamav/clamscan.exe','clamav/freshclam.exe')) {
            if (-not (Test-Path -LiteralPath (Join-Path $target $file) -PathType Leaf)) { throw "Engine missing: $file" }
        }
        $next=Clone-State $state
        $next.previous.quark_rules=$state.quark_rules
        $next.previous.trackers_file=$state.trackers_file
        $next.engine_dir=$slot
        $next.profile=$Profile
        $next.quark_rules="$slot/quark-rules/rules"
        $next.trackers_file="$slot/trackers.json"
        Source-Success $next 'engines' $Profile
        $revision=(Get-Content -LiteralPath (Join-Path $target 'quark-rules/revision.txt') -Raw).Trim()
        if ($revision -notmatch '^[a-f0-9]{40}$') { throw 'Invalid Quark revision' }
        Source-Success $next 'quark' $revision
        Source-Success $next 'exodus' ((Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $target 'trackers.json')).Hash.ToLowerInvariant())
        Save-State $next
        $state=$next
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
$done=1
foreach ($source in @('quark','exodus','clamav','cve','nvd')) {
    Stage $source $done "Checking $source"
    $done++
    if ($source -eq 'clamav' -and $SkipClamDatabase) { continue }
    # Respect CDN rate limiting even on repeated manual clicks. The failure
    # time is persisted in the state independently of the active database.
    if ($source -eq 'clamav' -and $state.sources.clamav.error -and
        $state.sources.clamav.last_attempt -gt ((Now)-86400) -and $state.sources.clamav.last_attempt -le (Now)) {
        Write-Warning 'ClamAV retry is deferred for 24 hours after a failed update.'
        continue
    }
    $state.sources[$source].last_attempt=Now
    $candidate=New-Slot 'data'
    $stage=Full $candidate
    $oldKey=@{quark='quark_rules';exodus='trackers_file';clamav='clam_db';cve='cve_file';nvd='nvd_file'}[$source]
    $old=$state[$oldKey]
    try {
        switch ($source) {
            'quark' {
                $checkout=Join-Path $stage 'quark-rules'
                $revision=Install-Rules $checkout
                $null=Validate-Rules (Join-Path $checkout 'rules')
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
                $validator=Join-Path $stage 'validate.py'
                Set-Content -LiteralPath $validator -Encoding ascii -Value 'import json,re,sys; d=json.load(open(sys.argv[1],encoding="utf-8-sig"))["trackers"]; [re.compile(t["code_signature"]) for t in d.values() if len(t["code_signature"])>3]'
                Invoke-Checked (Join-Path $active 'exodus/Scripts/python.exe') @('-I',$validator,$file)
                Remove-Item -LiteralPath $validator -Force
                $revision=(Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash.ToLowerInvariant()
                $new="$candidate/trackers.json"
            }
            'nvd' {
                if (-not $CveScript) { throw 'CVE importer missing' }
                $file=Join-Path $stage 'nvd.json'
                if (-not $state.cve_file) { throw 'Android OSV catalog unavailable for NVD enrichment' }
                $argsNvd=@('-I',$CveScript,'--nvd',$file,(Full $state.cve_file))
                if ($old -and (Test-Path -LiteralPath (Full $old))) { $argsNvd+=(Full $old) }
                Invoke-Checked (Join-Path $active 'exodus/Scripts/python.exe') $argsNvd
                if ((Get-Item -LiteralPath $file).Length -gt 67108864) { throw 'NVD catalog too large' }
                $v=Get-Content -LiteralPath $file -Raw -Encoding UTF8 | ConvertFrom-Json
                if ($v.schema -ne 1 -or @($v.entries.PSObject.Properties).Count -lt 100) { throw 'NVD catalog validation failed' }
                $revision=(Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash.ToLowerInvariant()
                $new="$candidate/nvd.json"
            }
            'cve' {
                if (-not $CveScript) { throw 'CVE importer missing' }
                $file=Join-Path $stage 'cve.json'
                Invoke-Checked (Join-Path $active 'exodus/Scripts/python.exe') @('-I',$CveScript,$file)
                $v=Get-Content -LiteralPath $file -Raw -Encoding UTF8 | ConvertFrom-Json
                if ($v.schema -ne 1 -or @($v.entries).Count -lt 100) { throw 'CVE catalog validation failed' }
                $revision=(Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash.ToLowerInvariant()
                $new="$candidate/cve.json"
            }
            'clamav' {
                $db=Join-Path $stage 'clamav-db'
                New-Item -ItemType Directory -Force -Path $db | Out-Null
                if ($old -and (Test-Path -LiteralPath (Full $old))) {
                    Get-ChildItem -LiteralPath (Full $old) -File | Copy-Item -Destination $db
                }
                $conf=Join-Path $stage 'freshclam.conf'
                Set-Content -LiteralPath $conf -Value @('DatabaseMirror database.clamav.net','ConnectTimeout 30','ReceiveTimeout 90') -Encoding ascii
                # Preserve FreshClam's cooldown metadata even if the staged
                # candidate fails. Never delete or bypass its retry state.
                $cooldown=Join-Path $Root 'freshclam.dat'
                if (Test-Path -LiteralPath $cooldown) { Copy-Item -LiteralPath $cooldown -Destination (Join-Path $db 'freshclam.dat') -Force }
                try {
                    Invoke-Checked (Join-Path $active 'clamav/freshclam.exe') @("--config-file=$conf","--datadir=$db")
                } finally {
                    $dat=Join-Path $db 'freshclam.dat'
                    if (Test-Path -LiteralPath $dat) { Copy-Item -LiteralPath $dat -Destination $cooldown -Force }
                }
                $probe=Join-Path $stage 'probe.txt'
                Set-Content -LiteralPath $probe -Value 'WindozeTrust signature database validation' -Encoding ascii
                Invoke-Checked (Join-Path $active 'clamav/clamscan.exe') @('--database',$db,'--official-db-only=yes','--fail-if-cvd-older-than=7','--no-summary',$probe)
                Remove-Item -LiteralPath $probe -Force
                $revision=(& (Join-Path $active 'clamav/clamscan.exe') --database $db --version) -join ' '
                if ($LASTEXITCODE -ne 0) { throw 'ClamAV database version query failed' }
                $new="$candidate/clamav-db"
            }
        }
        $next=Clone-State $state
        $next.previous[$oldKey]=$old
        $next[$oldKey]=$new
        Source-Success $next $source $revision
        Save-State $next
        $state=$next
        Write-Output "$source updated"
    } catch {
        $state[$oldKey]=$old
        Source-Failure $state $source $_
        Save-State $state
        Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
    }
}
Stage 'cleanup' 6 'Finalizing local snapshots'
# Preserve current and previous data snapshots, clean only our old unreferenced GUID directories.
$keep=@()
foreach ($path in @($state.quark_rules,$state.trackers_file,$state.clam_db,$state.cve_file,$state.nvd_file)+@($state.previous.Values)) {
    if ($path -match '^data/([a-f0-9]{32})/') { $keep+=$Matches[1] }
}
$dataRoot=Join-Path $Root 'data'
if (Test-Path -LiteralPath $dataRoot) {
    Get-ChildItem -LiteralPath $dataRoot -Directory | Where-Object {
        $_.Name -match '^[a-f0-9]{32}$' -and $_.Name -notin $keep -and
        $_.LastWriteTimeUtc -lt [DateTime]::UtcNow.AddDays(-1) -and
        -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)
    } | ForEach-Object { Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue }
}
if (@($state.sources.Values | Where-Object { $_.error }).Count -gt 0) { exit 1 }
