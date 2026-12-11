$ErrorActionPreference = 'Stop'
$env:MSBuildEnableWorkloadResolver = 'false'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
Push-Location $PSScriptRoot
try {
    python tools/fetch-cores.py
    if ($LASTEXITCODE -ne 0) { throw 'Core download/verification failed.' }
    dotnet publish src/PhoneVpn.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:DebugType=None -o release/PhoneVpn-v1.0.3
    if ($LASTEXITCODE -ne 0) { throw 'Build failed.' }
    Copy-Item -LiteralPath README.md -Destination release/PhoneVpn-v1.0.3/使用说明.md -Force
    $runtimePath = Join-Path $env:USERPROFILE '.nuget/packages/microsoft.netcore.app.runtime.win-x64/8.0.28'
    Copy-Item -LiteralPath (Join-Path $runtimePath 'LICENSE.TXT') -Destination release/PhoneVpn-v1.0.3/licenses/DOTNET-LICENSE -Force
    Copy-Item -LiteralPath (Join-Path $runtimePath 'THIRD-PARTY-NOTICES.TXT') -Destination release/PhoneVpn-v1.0.3/licenses/DOTNET-THIRD-PARTY-NOTICES -Force
} finally { Pop-Location }
