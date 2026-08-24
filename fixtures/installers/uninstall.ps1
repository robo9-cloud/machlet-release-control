[CmdletBinding()]
param(
    [ValidateSet('preview', 'stable')]
    [string] $Channel = 'preview',
    [string] $InstallRoot = (Join-Path $env:LOCALAPPDATA 'Machlet\Installer'),
    [string] $BinDirectory = (Join-Path $env:LOCALAPPDATA 'Programs\Machlet\bin')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-Condition {
    param([bool] $Condition, [string] $Message)
    if (-not $Condition) { throw "machlet uninstaller: $Message" }
}

$MetadataPath = Join-Path $InstallRoot "channels\$Channel.json"
Assert-Condition (Test-Path -LiteralPath $MetadataPath -PathType Leaf) "the $Channel channel is not installed"
$Metadata = Get-Content -LiteralPath $MetadataPath -Raw -Encoding utf8 | ConvertFrom-Json
Assert-Condition (
    $Metadata.schema_version -eq 1 -and
    $Metadata.product -ceq 'machlet' -and
    $Metadata.channel -ceq $Channel
) 'channel metadata does not prove ownership'

$ResolvedRoot = [IO.Path]::GetFullPath($InstallRoot).TrimEnd('\')
$HomePath = [IO.Path]::GetFullPath($HOME).TrimEnd('\')
$DriveRoot = [IO.Path]::GetPathRoot($ResolvedRoot).TrimEnd('\')
Assert-Condition ($ResolvedRoot -cne $HomePath -and $ResolvedRoot -cne $DriveRoot) 'refusing unsafe install root'
$ChannelDirectory = Join-Path $ResolvedRoot "installations\$Channel"
Assert-Condition ([IO.Path]::GetFullPath($ChannelDirectory).StartsWith("$ResolvedRoot\installations\", [StringComparison]::OrdinalIgnoreCase)) 'channel path escapes the install root'

$ChannelBinary = Join-Path $BinDirectory "machlet-$Channel.exe"
if (Test-Path -LiteralPath $ChannelBinary) { Remove-Item -LiteralPath $ChannelBinary -Force }
$ActivePath = Join-Path $InstallRoot 'active-channel'
if ((Test-Path -LiteralPath $ActivePath -PathType Leaf) -and ((Get-Content -LiteralPath $ActivePath -Raw).Trim() -ceq $Channel)) {
    $ActiveBinary = Join-Path $BinDirectory 'machlet.exe'
    if (Test-Path -LiteralPath $ActiveBinary) { Remove-Item -LiteralPath $ActiveBinary -Force }
    Remove-Item -LiteralPath $ActivePath -Force
}
Remove-Item -LiteralPath $MetadataPath -Force
if (Test-Path -LiteralPath $ChannelDirectory) {
    Remove-Item -LiteralPath $ChannelDirectory -Recurse -Force
}

$RemainingMetadata = @(Get-ChildItem -LiteralPath (Join-Path $InstallRoot 'channels') -Filter '*.json' -File -ErrorAction SilentlyContinue)
if ($RemainingMetadata.Count -eq 0) {
    $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $Entries = @($UserPath -split ';' | Where-Object { $_ -and $_.TrimEnd('\') -ine $BinDirectory.TrimEnd('\') })
    [Environment]::SetEnvironmentVariable('Path', ($Entries -join ';'), 'User')
}
foreach ($Directory in @((Join-Path $InstallRoot 'installations'), (Join-Path $InstallRoot 'channels'), $InstallRoot, $BinDirectory)) {
    if ((Test-Path -LiteralPath $Directory -PathType Container) -and -not (Get-ChildItem -LiteralPath $Directory -Force | Select-Object -First 1)) {
        Remove-Item -LiteralPath $Directory -Force
    }
}

Write-Host "Removed Machlet $Channel channel product files."
Write-Host 'VM state, images, configuration, credentials, and logs were preserved.'
