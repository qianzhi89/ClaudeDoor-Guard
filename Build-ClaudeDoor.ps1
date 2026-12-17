param([string]$OutputPath)
$ErrorActionPreference = 'Stop'
$framework = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319'
$wpf = Join-Path $framework 'WPF'
$defaultOut = if ((Split-Path -Leaf $PSScriptRoot) -eq '源码') {
    Join-Path (Split-Path -Parent $PSScriptRoot) 'Claude进入.exe'
} else {
    Join-Path $PSScriptRoot 'ClaudeDoor.exe'
}
$binary = if ($OutputPath) { $OutputPath } else { $defaultOut }

$sources = @(
    (Join-Path $PSScriptRoot 'ClaudeDoor.cs'),
    (Join-Path $PSScriptRoot 'DesktopEnvironment.cs'),
    (Join-Path $PSScriptRoot 'RegionMatcher.cs'),
    (Join-Path $PSScriptRoot 'ProxyDetector.cs'),
    (Join-Path $PSScriptRoot 'SecurityChecks.cs'),
    (Join-Path $PSScriptRoot 'SecurityHardener.cs')
)
$markup = Join-Path $PSScriptRoot 'ClaudeDoor.xaml'
$icon = Join-Path $PSScriptRoot 'ClaudeDoor.ico'

& (Join-Path $framework 'csc.exe') /nologo /target:winexe /optimize+ /codepage:65001 `
    "/out:$binary" "/win32icon:$icon" "/resource:$icon,ClaudeDoor.ico" "/resource:$markup,ClaudeDoor.xaml" `
    "/reference:$(Join-Path $wpf 'WindowsBase.dll')" `
    "/reference:$(Join-Path $wpf 'PresentationCore.dll')" `
    "/reference:$(Join-Path $wpf 'PresentationFramework.dll')" `
    "/reference:$(Join-Path $framework 'System.Xaml.dll')" `
    "/reference:$(Join-Path $framework 'System.ServiceProcess.dll')" `
    @sources
if ($LASTEXITCODE -ne 0) { throw "Could not compile $binary." }
Write-Output "Built successfully: $binary"
