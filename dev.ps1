[CmdletBinding()]
param([switch]$Test, [switch]$Clean, [switch]$Deep, [switch]$Installer)

$ErrorActionPreference = 'Stop'

# Workspace housekeeping: keeps the newest installer, drops incremental caches and generated output.
# -Deep also runs cargo clean (the next build recompiles every dependency).
if ($Clean) {
    $before = (Get-ChildItem -LiteralPath $PSScriptRoot -Recurse -File -Force -ErrorAction SilentlyContinue |
        Measure-Object Length -Sum).Sum
    $installers = Join-Path $PSScriptRoot 'src-tauri/target/debug/bundle/nsis'
    Get-ChildItem -LiteralPath $installers -Filter 'VPNMosaic_*_x64-setup.exe' -ErrorAction SilentlyContinue |
        Sort-Object { [version]($_.Name -replace '^VPNMosaic_([\d.]+)_.*$', '$1') } -Descending |
        Select-Object -Skip 1 | ForEach-Object { Write-Output "Removing $($_.Name)"; Remove-Item -LiteralPath $_.FullName -Force }
    # Installers from before the rename.
    Get-ChildItem -LiteralPath $installers -Filter 'VPNRelay_*_x64-setup.exe' -ErrorAction SilentlyContinue |
        ForEach-Object { Write-Output "Removing $($_.Name)"; Remove-Item -LiteralPath $_.FullName -Force }
    $incremental = Join-Path $PSScriptRoot 'src-tauri/target/debug/incremental'
    if (Test-Path -LiteralPath $incremental) { Write-Output 'Removing incremental cache'; Remove-Item -LiteralPath $incremental -Recurse -Force }
    # dist/ is Vite output; the newest installer copy at its top level stays.
    Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'dist') -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notlike 'VPNMosaic_*_x64-setup.exe' -and $_.Name -notlike 'VPNRelay_*_x64-setup.exe' } | Remove-Item -Recurse -Force
    Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'dist') -Filter 'VPNMosaic_*_x64-setup.exe' -ErrorAction SilentlyContinue |
        Sort-Object { [version]($_.Name -replace '^VPNMosaic_([\d.]+)_.*$', '$1') } -Descending |
        Select-Object -Skip 1 | Remove-Item -Force
    Get-ChildItem -LiteralPath $PSScriptRoot -Recurse -Directory -Force -Filter '__pycache__' -ErrorAction SilentlyContinue |
        Where-Object FullName -notmatch '\\node_modules\\' | Remove-Item -Recurse -Force
    if ($Deep) {
        $bin = Join-Path ([Environment]::GetFolderPath('UserProfile')) '.cargo\bin'
        $env:Path = "$bin;$env:Path"
        & cargo.exe clean --manifest-path (Join-Path $PSScriptRoot 'src-tauri/Cargo.toml')
    }
    $after = (Get-ChildItem -LiteralPath $PSScriptRoot -Recurse -File -Force -ErrorAction SilentlyContinue |
        Measure-Object Length -Sum).Sum
    Write-Output ('Freed {0:N1} GB.' -f (($before - $after) / 1GB))
    exit 0
}
$cargo = Get-Command cargo.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $cargo) {
    $bin = Join-Path ([Environment]::GetFolderPath('UserProfile')) '.cargo\bin'
    if (-not (Test-Path -LiteralPath (Join-Path $bin 'cargo.exe'))) {
        throw 'Install the stable Rust MSVC toolchain before running the workspace.'
    }
    $env:Path = "$bin;$env:Path"
}

$npm = (Get-Command npm.cmd -CommandType Application | Select-Object -First 1).Source
Push-Location -LiteralPath $PSScriptRoot
try {
    if (-not (Test-Path -LiteralPath 'node_modules/.bin/tauri.cmd')) {
        & $npm ci
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
    # Builds the NSIS installer and copies it to the top of dist/ (Vite empties dist/ on every build,
    # so the copy is made afterwards).
    if ($Installer) {
        & $npm run tauri build -- --debug --bundles nsis
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        $version = (Get-Content -LiteralPath 'package.json' -Raw | ConvertFrom-Json).version
        $setup = "src-tauri/target/debug/bundle/nsis/VPNMosaic_${version}_x64-setup.exe"
        Copy-Item -LiteralPath $setup -Destination 'dist' -Force
        Write-Output "Installer: $(Resolve-Path -LiteralPath (Join-Path 'dist' (Split-Path -Leaf $setup)))"
        exit 0
    }
    if (-not $Test) {
        & $npm run dev:workspace
        exit $LASTEXITCODE
    }

    & node.exe tools/check-project.mjs
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    foreach ($script in Get-ChildItem -LiteralPath 'src-tauri/helpers' -Filter '*.ps1') {
        $errors = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile($script.FullName, [ref]$null, [ref]$errors)
        if ($errors) { throw "$($script.Name): $($errors[0].Message)" }
    }
    & $npm run build
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & cargo.exe test --locked --manifest-path src-tauri/Cargo.toml --lib
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & wsl.exe --exec python3 -B -m unittest discover -s src-tauri/tests -v
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & wsl.exe --user root --exec unshare --mount --net --propagation private bash tools/test-managed-wsl.sh
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & wsl.exe --user root --exec python3 -B tools/test-openvpn.py
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
