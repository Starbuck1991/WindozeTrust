$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$sdk=$env:ANDROID_HOME
if (-not $sdk) { $sdk=$env:ANDROID_SDK_ROOT }
if (-not $sdk) { throw 'Android SDK not found' }
$version='27.2.12479018'
$ndk=Join-Path $sdk "ndk/$version"
$clang=Join-Path $ndk 'toolchains/llvm/prebuilt/windows-x86_64/bin/clang.exe'
if (-not (Test-Path $clang)) {
    $manager=Get-ChildItem (Join-Path $sdk 'cmdline-tools') -Filter sdkmanager.bat -Recurse | Select-Object -First 1
    if (-not $manager) { throw 'sdkmanager missing' }
    & $manager.FullName --install "ndk;$version"
    if ($LASTEXITCODE -ne 0) { throw 'NDK installation failed' }
}
if (-not (Test-Path $clang)) { throw 'NDK clang missing' }
$source=Join-Path $root 'storage-bench/storage_bench.c'
$out=Join-Path $root 'src-tauri/storage-binaries'
New-Item -ItemType Directory -Force $out | Out-Null
$targets=@{
    'arm64-v8a'='aarch64-linux-android23'
    'armeabi-v7a'='armv7a-linux-androideabi23'
    'x86_64'='x86_64-linux-android23'
    'x86'='i686-linux-android23'
}
foreach($abi in $targets.Keys) {
    $binary=Join-Path $out "storage-$abi"
    & $clang "--target=$($targets[$abi])" '-std=c11' '-O2' '-Wall' '-Wextra' '-Werror' '-fPIE' '-pie' '-Wl,-z,max-page-size=16384' $source '-o' $binary
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $binary)) { throw "Storage benchmark failed for $abi" }
}
