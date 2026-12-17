$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$sdk=$env:ANDROID_HOME
if (-not $sdk) { $sdk=$env:ANDROID_SDK_ROOT }
if (-not $sdk) { throw 'Android SDK not found' }
$platform=Join-Path $sdk 'platforms/android-35/android.jar'
$tools=Join-Path $sdk 'build-tools/35.0.0'
if (-not (Test-Path $platform) -or -not (Test-Path $tools)) { throw 'Install Android SDK platform 35 and build-tools 35.0.0' }
$source=Join-Path $root 'battery-helper'
$video=Join-Path $source 'res/raw/workload.mp4'
if ((Get-FileHash $video -Algorithm SHA256).Hash.ToLowerInvariant() -ne '3e36cae32e27449f75d5af92c4e46e8448270251e0ad9679157d9d751e365505') { throw 'Battery workload hash mismatch' }
$build=Join-Path ([IO.Path]::GetTempPath()) ('wt-battery-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force $build | Out-Null
function Exec([string]$exe,[string[]]$arguments) { & $exe @arguments; if ($LASTEXITCODE -ne 0) { throw "$exe failed: $LASTEXITCODE" } }
try {
    $gen=Join-Path $build 'gen';$classes=Join-Path $build 'classes';$dex=Join-Path $build 'dex'
    New-Item -ItemType Directory -Force $gen,$classes,$dex | Out-Null
    $compiled=Join-Path $build 'compiled.zip';$unsigned=Join-Path $build 'unsigned.apk';$aligned=Join-Path $build 'aligned.apk'
    Exec (Join-Path $tools 'aapt2.exe') @('compile','--dir',(Join-Path $source 'res'),'-o',$compiled)
    Exec (Join-Path $tools 'aapt2.exe') @('link','-I',$platform,'--manifest',(Join-Path $source 'AndroidManifest.xml'),'--java',$gen,'-o',$unsigned,$compiled)
    $java=@(Get-ChildItem -Path (Join-Path $source 'src'),$gen -Recurse -Filter '*.java' | ForEach-Object {$_.FullName})
    Exec 'javac' (@('-encoding','UTF-8','-source','8','-target','8','-classpath',$platform,'-d',$classes)+$java)
    $jar=Join-Path $build 'classes.jar'
    Exec 'jar' @('cf',$jar,'-C',$classes,'.')
    Exec (Join-Path $tools 'd8.bat') @('--min-api','23','--lib',$platform,'--output',$dex,$jar)
    Exec 'jar' @('uf',$unsigned,'-C',$dex,'classes.dex')
    Exec (Join-Path $tools 'zipalign.exe') @('-f','4',$unsigned,$aligned)
    $key=Join-Path $build 'key.jks'
    Exec 'keytool' @('-genkeypair','-keystore',$key,'-storepass','android','-keypass','android','-alias','battery','-keyalg','RSA','-keysize','2048','-validity','10000','-dname','CN=WindozeTrust Battery Helper')
    $output=Join-Path $root 'src-tauri/battery-helper.apk'
    Exec (Join-Path $tools 'apksigner.bat') @('sign','--ks',$key,'--ks-pass','pass:android','--key-pass','pass:android','--out',$output,$aligned)
    Exec (Join-Path $tools 'apksigner.bat') @('verify',$output)
} finally { Remove-Item -LiteralPath $build -Recurse -Force -ErrorAction SilentlyContinue }
