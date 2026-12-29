$ErrorActionPreference = 'Stop'
$env:MSBuildEnableWorkloadResolver = 'false'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
Push-Location $PSScriptRoot
try {
    python tools/fetch-cores.py
    if ($LASTEXITCODE -ne 0) { throw 'Core download/verification failed.' }
    $outDir = 'release/NetLink-v2.0.0'
    dotnet publish src/NetLink.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:DebugType=None -o $outDir
    if ($LASTEXITCODE -ne 0) { throw 'Build failed.' }
    Copy-Item -LiteralPath README.md -Destination (Join-Path $outDir '使用说明.md') -Force
    $runtimePath = Join-Path $env:USERPROFILE '.nuget/packages/microsoft.netcore.app.runtime.win-x64/8.0.28'
    if (Test-Path $runtimePath) {
        New-Item -ItemType Directory -Force -Path (Join-Path $outDir 'licenses') | Out-Null
        Copy-Item -LiteralPath (Join-Path $runtimePath 'LICENSE.TXT') -Destination (Join-Path $outDir 'licenses/DOTNET-LICENSE') -Force
        Copy-Item -LiteralPath (Join-Path $runtimePath 'THIRD-PARTY-NOTICES.TXT') -Destination (Join-Path $outDir 'licenses/DOTNET-THIRD-PARTY-NOTICES') -Force
    }
} finally { Pop-Location }
