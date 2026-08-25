[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('amd64', 'arm64')]
    [string]$Architecture,

    [Parameter(Mandatory = $true)]
    [string]$Executable,

    [Parameter(Mandatory = $true)]
    [string]$Output
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$resolvedExecutable = (Resolve-Path -LiteralPath $Executable).Path
$signature = Get-AuthenticodeSignature -LiteralPath $resolvedExecutable
if ($signature.Status -ne [System.Management.Automation.SignatureStatus]::Valid) {
    throw "Get-AuthenticodeSignature did not report Valid."
}
if ($null -eq $signature.SignerCertificate -or $null -eq $signature.TimeStamperCertificate) {
    throw "The signature or trusted timestamp certificate is missing."
}

$signTool = Get-ChildItem -LiteralPath "$env:LOCALAPPDATA\ArtifactSigning" `
    -Filter 'signtool.exe' -File -Recurse |
    Sort-Object -Property FullName -Descending |
    Select-Object -First 1
if ($null -eq $signTool) {
    throw "The pinned Artifact Signing action did not install SignTool."
}

$null = & $signTool.FullName verify /pa /all /v $resolvedExecutable 2>&1
if ($LASTEXITCODE -ne 0) {
    throw "signtool verify /pa /all /v failed."
}

function Convert-Certificate {
    param([Parameter(Mandatory = $true)]$Certificate)
    return [ordered]@{
        thumbprint = $Certificate.Thumbprint
        subject = $Certificate.Subject
        issuer = $Certificate.Issuer
        not_before = $Certificate.NotBefore.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        not_after = $Certificate.NotAfter.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    }
}

$evidence = [ordered]@{
    schema_version = 1
    architecture = $Architecture
    authenticode_status = $signature.Status.ToString()
    signtool_valid = $true
    certificate = Convert-Certificate -Certificate $signature.SignerCertificate
    timestamp = Convert-Certificate -Certificate $signature.TimeStamperCertificate
}

$json = $evidence | ConvertTo-Json -Depth 4 -Compress
[System.IO.File]::WriteAllText($Output, $json + "`n", [System.Text.UTF8Encoding]::new($false))
