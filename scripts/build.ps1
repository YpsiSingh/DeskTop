<#
.SYNOPSIS
  Builds, tests, publishes, signs and packages PowerGuard.

.EXAMPLE
  ./scripts/build.ps1                                   # unsigned build + MSI
  ./scripts/build.ps1 -CertThumbprint 0123ABCD...       # sign with a cert from the user/machine store
  ./scripts/build.ps1 -PfxPath .\codesign.pfx -PfxPassword (Read-Host -AsSecureString)
#>
[CmdletBinding()]
param(
    [string]$Configuration = 'Release',
    [string]$Version = '0.1.0',
    [string]$CertThumbprint,
    [string]$PfxPath,
    [securestring]$PfxPassword,
    [string]$TimestampUrl = 'http://timestamp.digicert.com',
    [switch]$SkipTests,
    [switch]$FrameworkDependent   # smaller MSI; needs the .NET 8 Desktop Runtime on the target
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$artifacts = Join-Path $root 'artifacts'
$publish = Join-Path $artifacts 'publish'
Remove-Item $publish -Recurse -Force -ErrorAction SilentlyContinue

Push-Location $root
try {
    dotnet build PowerGuard.sln -c $Configuration -p:Version=$Version
    if ($LASTEXITCODE) { throw 'Build failed.' }

    if (-not $SkipTests) {
        dotnet test PowerGuard.sln -c $Configuration --no-build --logger 'trx;LogFileName=results.trx' --results-directory (Join-Path $artifacts 'tests')
        if ($LASTEXITCODE) { throw 'Tests failed.' }
    }

    $selfContained = if ($FrameworkDependent) { 'false' } else { 'true' }
    $apps = @(
        @{ Project = 'src/PowerGuard.Service/PowerGuard.Service.csproj'; Out = 'service' },
        @{ Project = 'src/PowerGuard.Cli/PowerGuard.Cli.csproj';         Out = 'cli' },
        @{ Project = 'src/PowerGuard.Tray/PowerGuard.Tray.csproj';       Out = 'tray' }
    )
    foreach ($app in $apps) {
        dotnet publish $app.Project -c $Configuration -r win-x64 --self-contained $selfContained `
            -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=$selfContained `
            -p:DebugType=none -p:Version=$Version -o (Join-Path $publish $app.Out)
        if ($LASTEXITCODE) { throw "Publish failed: $($app.Project)" }
    }

    function Invoke-Sign([string[]]$Files) {
        if (-not $CertThumbprint -and -not $PfxPath) { Write-Warning 'No certificate given: binaries are NOT signed.'; return }
        $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
            Sort-Object FullName -Descending | Select-Object -First 1
        if (-not $signtool) { throw 'signtool.exe not found (install the Windows SDK).' }
        $signArgs = @('sign', '/fd', 'SHA256', '/tr', $TimestampUrl, '/td', 'SHA256', '/d', 'PowerGuard')
        if ($CertThumbprint) { $signArgs += @('/sha1', $CertThumbprint) }
        else {
            $plain = [Runtime.InteropServices.Marshal]::PtrToStringUni([Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($PfxPassword))
            $signArgs += @('/f', $PfxPath, '/p', $plain)
        }
        & $signtool.FullName @signArgs @Files
        if ($LASTEXITCODE) { throw 'Signing failed.' }
        & $signtool.FullName verify /pa /q @Files
        if ($LASTEXITCODE) { throw 'Signature verification failed.' }
    }

    Invoke-Sign (Get-ChildItem $publish -Recurse -Include *.exe | ForEach-Object FullName)

    dotnet build installer/PowerGuard.Installer.wixproj -c $Configuration -p:PublishDir="$publish\" -p:ProductVersion=$Version -o (Join-Path $artifacts 'msi')
    if ($LASTEXITCODE) { throw 'MSI build failed.' }
    $msi = Join-Path $artifacts 'msi\PowerGuard.msi'
    Invoke-Sign @($msi)

    Get-FileHash $msi -Algorithm SHA256 | ForEach-Object { "$($_.Hash)  PowerGuard.msi" } | Set-Content (Join-Path $artifacts 'msi\PowerGuard.msi.sha256')
    Write-Host "Done: $msi"
}
finally { Pop-Location }
