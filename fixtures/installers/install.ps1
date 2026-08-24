[CmdletBinding()]
param(
    [ValidateSet('preview', 'stable')]
    [string] $Channel = 'preview',
    [uri] $Origin = 'https://downloads.example.invalid',
    [string] $InstallRoot = (Join-Path $env:LOCALAPPDATA 'Machlet\Installer'),
    [string] $BinDirectory = (Join-Path $env:LOCALAPPDATA 'Programs\Machlet\bin'),
    [switch] $AllowDowngrade,
    [switch] $NoActivate
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$SigstoreIssuer = 'https://token.actions.githubusercontent.com'
$SigstoreIdentity = 'https://github.com/robo9-cloud/machlet-release-control/.github/workflows/sign-release.yml@refs/heads/main'

function Assert-Condition {
    param([bool] $Condition, [string] $Message)
    if (-not $Condition) {
        throw "machlet installer: $Message"
    }
}

function Get-RequiredProperty {
    param([object] $Object, [string] $Name)
    $property = $Object.PSObject.Properties[$Name]
    Assert-Condition ($null -ne $property) "required metadata field '$Name' is absent"
    return $property.Value
}

function Get-StringProperty {
    param([object] $Object, [string] $Name, [int] $Maximum = 2048)
    $value = Get-RequiredProperty $Object $Name
    Assert-Condition ($value -is [string] -and $value.Length -ge 1 -and $value.Length -le $Maximum) "metadata field '$Name' is invalid"
    Assert-Condition (-not ($value.ToCharArray() | Where-Object { [int] $_ -lt 32 })) "metadata field '$Name' contains control characters"
    return $value
}

function Assert-HttpsUrl {
    param([string] $Value, [string] $Description)
    $parsed = $null
    Assert-Condition ([uri]::TryCreate($Value, [UriKind]::Absolute, [ref] $parsed)) "$Description is not an absolute URL"
    Assert-Condition ($parsed.Scheme -eq 'https' -and [string]::IsNullOrEmpty($parsed.UserInfo) -and [string]::IsNullOrEmpty($parsed.Query) -and [string]::IsNullOrEmpty($parsed.Fragment)) "$Description must be a canonical HTTPS URL"
}

function Save-HttpsFile {
    param([string] $Url, [string] $Destination)
    Assert-HttpsUrl $Url 'download URL'
    Invoke-WebRequest -Uri $Url -OutFile $Destination -UseBasicParsing -MaximumRedirection 0
    $item = Get-Item -LiteralPath $Destination -Force
    Assert-Condition (-not $item.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) 'download did not produce a regular file'
}

function Assert-FileDigest {
    param([string] $Path, [string] $Sha256, [long] $Size)
    $item = Get-Item -LiteralPath $Path
    Assert-Condition ($item.Length -eq $Size) "download size mismatch for $($item.Name)"
    $actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    Assert-Condition ($actual -ceq $Sha256) "SHA-256 mismatch for $($item.Name)"
}

function Assert-SigstoreBlob {
    param([string] $Path, [string] $Bundle)
    & cosign verify-blob `
        --bundle $Bundle `
        --certificate-identity $SigstoreIdentity `
        --certificate-oidc-issuer $SigstoreIssuer `
        $Path | Out-Null
    Assert-Condition ($LASTEXITCODE -eq 0) "Sigstore verification failed for $(Split-Path -Leaf $Path)"
}

function Write-JsonAtomically {
    param([object] $Document, [string] $Destination)
    $temporary = "$Destination.new.$([guid]::NewGuid().ToString('N'))"
    $Document | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $temporary -Encoding utf8
    Move-Item -LiteralPath $temporary -Destination $Destination -Force
}

function Copy-FileAtomically {
    param([string] $Source, [string] $Destination)
    $temporary = "$Destination.new.$([guid]::NewGuid().ToString('N'))"
    Copy-Item -LiteralPath $Source -Destination $temporary
    Move-Item -LiteralPath $temporary -Destination $Destination -Force
}

Assert-Condition ($null -ne $env:LOCALAPPDATA) 'LOCALAPPDATA is required'
Assert-Condition ([IO.Path]::IsPathRooted($InstallRoot) -and [IO.Path]::IsPathRooted($BinDirectory)) 'install root and bin directory must be absolute paths'
Assert-Condition ($Origin.Scheme -eq 'https' -and [string]::IsNullOrEmpty($Origin.UserInfo) -and $Origin.AbsolutePath -eq '/' -and [string]::IsNullOrEmpty($Origin.Query) -and [string]::IsNullOrEmpty($Origin.Fragment)) 'origin must be a canonical HTTPS origin'
Assert-Condition ($null -ne (Get-Command cosign -ErrorAction SilentlyContinue)) 'required command cosign was not found'

$Architecture = switch ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()) {
    'X64' { 'amd64' }
    'Arm64' { 'arm64' }
    default { throw "machlet installer: unsupported Windows architecture $_" }
}
$OriginText = $Origin.AbsoluteUri.TrimEnd('/')
$Staging = Join-Path ([IO.Path]::GetTempPath()) "machlet-install-$([guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $Staging | Out-Null

try {
    $ChannelPath = Join-Path $Staging 'channel.json'
    Save-HttpsFile "$OriginText/channels/$Channel.json" $ChannelPath
    $ChannelDocument = Get-Content -LiteralPath $ChannelPath -Raw -Encoding utf8 | ConvertFrom-Json
    Assert-Condition ((Get-RequiredProperty $ChannelDocument 'schema_version') -eq 1 -and (Get-StringProperty $ChannelDocument 'product') -eq 'machlet') 'channel schema or product is unsupported'
    Assert-Condition ((Get-StringProperty $ChannelDocument 'channel') -ceq $Channel) 'channel selection does not match'
    Assert-Condition ((Get-StringProperty $ChannelDocument 'signing_scheme') -ceq 'sigstore-keyless-v1') 'channel signing scheme is unsupported'
    $Version = Get-StringProperty $ChannelDocument 'version' 64
    $Commit = Get-StringProperty $ChannelDocument 'commit' 40
    Assert-Condition ($Version -match '^[0-9]{4}\.[0-9]{2}\.[0-9]{2}-[0-9a-f]{12}$') 'channel release ID is invalid'
    Assert-Condition ($Commit -match '^[0-9a-f]{40}$' -and $Version.EndsWith($Commit.Substring(0, 12))) 'channel commit does not match its release ID'

    $Update = Get-RequiredProperty $ChannelDocument 'update_manifest'
    $ExpectedBase = "$OriginText/releases/$Version"
    $ManifestUrl = Get-StringProperty $Update 'url'
    Assert-Condition ($ManifestUrl -ceq "$ExpectedBase/update-manifest.json") 'channel manifest URL is not immutable or canonical'
    $ManifestDigest = Get-StringProperty $Update 'sha256' 64
    Assert-Condition ($ManifestDigest -match '^[0-9a-f]{64}$') 'channel manifest digest is invalid'
    $ManifestSize = [long](Get-RequiredProperty $Update 'size')
    Assert-Condition ($ManifestSize -ge 1 -and $ManifestSize -le 4MB) 'channel manifest size is invalid'
    $ManifestVerification = Get-RequiredProperty $Update 'verification'
    $ManifestBundleUrl = Get-StringProperty $ManifestVerification 'bundle_url'
    Assert-Condition (
        (Get-StringProperty $ManifestVerification 'scheme') -ceq 'sigstore-keyless-v1' -and
        (Get-StringProperty $ManifestVerification 'issuer') -ceq $SigstoreIssuer -and
        (Get-StringProperty $ManifestVerification 'identity') -ceq $SigstoreIdentity -and
        $ManifestBundleUrl -ceq "$ExpectedBase/update-manifest.json.sigstore.json"
    ) 'manifest verification identity is not trusted'

    $ManifestPath = Join-Path $Staging 'update-manifest.json'
    $ManifestBundle = Join-Path $Staging 'update-manifest.json.sigstore.json'
    Save-HttpsFile $ManifestUrl $ManifestPath
    Save-HttpsFile $ManifestBundleUrl $ManifestBundle
    Assert-FileDigest $ManifestPath $ManifestDigest $ManifestSize
    Assert-SigstoreBlob $ManifestPath $ManifestBundle

    $Manifest = Get-Content -LiteralPath $ManifestPath -Raw -Encoding utf8 | ConvertFrom-Json
    Assert-Condition (
        (Get-RequiredProperty $Manifest 'schema_version') -eq 1 -and
        (Get-StringProperty $Manifest 'product') -ceq 'machlet' -and
        (Get-StringProperty $Manifest 'channel') -ceq $Channel
    ) 'signed manifest schema, product, or channel does not match'
    $Release = Get-RequiredProperty $Manifest 'release'
    Assert-Condition (
        (Get-StringProperty $Release 'id') -ceq $Version -and
        (Get-StringProperty $Release 'commit') -ceq $Commit -and
        (Get-StringProperty $Release 'immutable_base_url') -ceq $ExpectedBase
    ) 'signed manifest release does not match the channel'
    $PublishedAt = Get-StringProperty $Release 'published_at' 32

    $SignedVerification = Get-RequiredProperty $Manifest 'manifest_verification'
    Assert-Condition (
        (Get-StringProperty $SignedVerification 'scheme') -ceq 'sigstore-keyless-v1' -and
        (Get-StringProperty $SignedVerification 'issuer') -ceq $SigstoreIssuer -and
        (Get-StringProperty $SignedVerification 'identity') -ceq $SigstoreIdentity -and
        (Get-StringProperty $SignedVerification 'bundle_url') -ceq $ManifestBundleUrl
    ) 'signed manifest publisher identity does not match'

    $Terms = Get-RequiredProperty $Manifest 'binary_terms'
    $TermsVersion = Get-StringProperty $Terms 'version' 64
    $TermsUrl = Get-StringProperty $Terms 'url'
    $ProductMetadata = Get-RequiredProperty $Manifest 'product_metadata'
    $HomepageUrl = Get-StringProperty $ProductMetadata 'homepage_url'
    $SupportUrl = Get-StringProperty $ProductMetadata 'support_url'
    Assert-HttpsUrl $TermsUrl 'binary terms URL'
    Assert-HttpsUrl $HomepageUrl 'homepage URL'
    Assert-HttpsUrl $SupportUrl 'support URL'

    $Platforms = @(Get-RequiredProperty $Manifest 'platforms')
    $Matches = @($Platforms | Where-Object { $_.os -ceq 'windows' -and $_.arch -ceq $Architecture })
    Assert-Condition ($Matches.Count -eq 1) 'manifest platform selection is absent or duplicated'
    $Platform = $Matches[0]
    $SupportTier = Get-StringProperty $Platform 'support_tier' 32
    Assert-Condition ($SupportTier -in @('tier-1', 'preview')) 'platform support tier is invalid'
    $MinimumOS = Get-RequiredProperty $Platform 'minimum_os'
    $MinimumOSName = Get-StringProperty $MinimumOS 'name' 64
    $MinimumOSVersion = Get-StringProperty $MinimumOS 'version' 64
    $Archive = Get-RequiredProperty $Platform 'archive'
    $ArchiveName = "machlet_${Version}_windows_${Architecture}.zip"
    $ArchiveUrl = "$ExpectedBase/$ArchiveName"
    Assert-Condition ((Get-StringProperty $Archive 'url') -ceq $ArchiveUrl -and (Get-StringProperty $Archive 'format') -ceq 'zip') 'archive URL or format is invalid'
    $ArchiveDigest = Get-StringProperty $Archive 'sha256' 64
    Assert-Condition ($ArchiveDigest -match '^[0-9a-f]{64}$') 'archive digest is invalid'
    $ArchiveSize = [long](Get-RequiredProperty $Archive 'size')
    Assert-Condition ($ArchiveSize -ge 1 -and $ArchiveSize -le 2GB) 'archive size is invalid'
    $Signatures = @(Get-RequiredProperty $Platform 'signatures')
    $Sigstore = @($Signatures | Where-Object { $_.scheme -ceq 'sigstore-keyless-v1' })
    $Authenticode = @($Signatures | Where-Object { $_.scheme -ceq 'authenticode-v1' })
    Assert-Condition ($Sigstore.Count -eq 1 -and $Authenticode.Count -eq 1) 'platform signature metadata is incomplete'
    $ArchiveBundleUrl = Get-StringProperty $Sigstore[0] 'url'
    Assert-Condition (
        (Get-StringProperty $Sigstore[0] 'issuer') -ceq $SigstoreIssuer -and
        (Get-StringProperty $Sigstore[0] 'identity') -ceq $SigstoreIdentity -and
        $ArchiveBundleUrl -ceq "$ArchiveUrl.sigstore.json"
    ) 'archive Sigstore identity is not trusted'
    $AuthenticodeSubject = Get-StringProperty $Authenticode[0] 'identity'

    $MetadataPath = Join-Path $InstallRoot "channels\$Channel.json"
    if (Test-Path -LiteralPath $MetadataPath -PathType Leaf) {
        $Current = Get-Content -LiteralPath $MetadataPath -Raw -Encoding utf8 | ConvertFrom-Json
        $CurrentPublishedAt = Get-StringProperty $Current 'published_at' 32
        $CurrentVersion = Get-StringProperty $Current 'version' 64
        $PublicationOrder = [string]::CompareOrdinal($PublishedAt, $CurrentPublishedAt)
        if (($PublicationOrder -lt 0 -or ($PublicationOrder -eq 0 -and $Version -cne $CurrentVersion)) -and -not $AllowDowngrade) {
            throw 'machlet installer: refusing to downgrade this channel without -AllowDowngrade'
        }
    }

    $ArchivePath = Join-Path $Staging $ArchiveName
    $ArchiveBundle = "$ArchivePath.sigstore.json"
    Save-HttpsFile $ArchiveUrl $ArchivePath
    Save-HttpsFile $ArchiveBundleUrl $ArchiveBundle
    Assert-FileDigest $ArchivePath $ArchiveDigest $ArchiveSize
    Assert-SigstoreBlob $ArchivePath $ArchiveBundle

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $Zip = [IO.Compression.ZipFile]::OpenRead($ArchivePath)
    try {
        Assert-Condition ($Zip.Entries.Count -eq 1 -and $Zip.Entries[0].FullName -ceq 'machlet.exe') 'archive must contain exactly machlet.exe'
    }
    finally {
        $Zip.Dispose()
    }
    $Extracted = Join-Path $Staging 'extracted'
    [IO.Compression.ZipFile]::ExtractToDirectory($ArchivePath, $Extracted)
    $StagedBinary = Join-Path $Extracted 'machlet.exe'
    $BinaryItem = Get-Item -LiteralPath $StagedBinary -Force
    Assert-Condition (-not $BinaryItem.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) 'archive executable is not a regular file'

    $NativeSignature = Get-AuthenticodeSignature -LiteralPath $StagedBinary
    Assert-Condition ($NativeSignature.Status -eq [System.Management.Automation.SignatureStatus]::Valid) 'machlet.exe does not have a valid Authenticode signature'
    Assert-Condition ($null -ne $NativeSignature.SignerCertificate -and $NativeSignature.SignerCertificate.Subject -ceq $AuthenticodeSubject) 'machlet.exe signer does not match signed metadata'

    $BinaryVersion = (& $StagedBinary version --output json | ConvertFrom-Json).version
    Assert-Condition ($LASTEXITCODE -eq 0 -and $BinaryVersion -ceq $Version) 'binary version does not match signed metadata'
    & $StagedBinary --help | Out-Null
    Assert-Condition ($LASTEXITCODE -eq 0) 'binary help smoke test failed'

    $CompletionDirectory = Join-Path $Staging 'completions'
    New-Item -ItemType Directory -Path $CompletionDirectory | Out-Null
    foreach ($Shell in @('bash', 'zsh', 'fish', 'powershell')) {
        $Name = switch ($Shell) { 'bash' { 'machlet.bash' }; 'zsh' { '_machlet' }; 'fish' { 'machlet.fish' }; default { 'machlet.ps1' } }
        & $StagedBinary completion $Shell | Set-Content -LiteralPath (Join-Path $CompletionDirectory $Name) -Encoding utf8
        Assert-Condition ($LASTEXITCODE -eq 0) "completion generation failed for $Shell"
    }

    $InstallationParent = Join-Path $InstallRoot "installations\$Channel"
    $ChannelDirectory = Join-Path $InstallRoot 'channels'
    New-Item -ItemType Directory -Force -Path $InstallationParent, $ChannelDirectory, $BinDirectory | Out-Null
    $VersionDirectory = Join-Path $InstallationParent $Version
    $NewVersionDirectory = Join-Path $InstallationParent ".$Version.new.$([guid]::NewGuid().ToString('N'))"
    New-Item -ItemType Directory -Path $NewVersionDirectory | Out-Null
    Copy-Item -LiteralPath $StagedBinary -Destination (Join-Path $NewVersionDirectory 'machlet.exe')
    Copy-Item -LiteralPath $CompletionDirectory -Destination (Join-Path $NewVersionDirectory 'completions') -Recurse
    $InstallMetadata = [ordered]@{
        schema_version = 1; product = 'machlet'; channel = $Channel; version = $Version; published_at = $PublishedAt
        origin = $OriginText; os = 'windows'; arch = $Architecture; archive_sha256 = $ArchiveDigest
        terms_version = $TermsVersion; terms_url = $TermsUrl; homepage_url = $HomepageUrl; support_url = $SupportUrl
        support_tier = $SupportTier; minimum_os_name = $MinimumOSName; minimum_os_version = $MinimumOSVersion
        authenticode_subject = $AuthenticodeSubject
    }
    $InstallMetadata | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $NewVersionDirectory 'install-metadata.json') -Encoding utf8

    if (Test-Path -LiteralPath $VersionDirectory) {
        $ExistingBinary = Join-Path $VersionDirectory 'machlet.exe'
        if (-not ((Test-Path -LiteralPath $ExistingBinary -PathType Leaf) -and ((Get-FileHash $ExistingBinary -Algorithm SHA256).Hash -ceq (Get-FileHash $StagedBinary -Algorithm SHA256).Hash))) {
            Remove-Item -LiteralPath $NewVersionDirectory -Recurse -Force
            throw 'machlet installer: existing immutable installation is incomplete or corrupt; uninstall it explicitly before retrying'
        }
        Remove-Item -LiteralPath $NewVersionDirectory -Recurse -Force
    }
    else {
        Move-Item -LiteralPath $NewVersionDirectory -Destination $VersionDirectory
    }

    Write-JsonAtomically $InstallMetadata $MetadataPath
    Copy-FileAtomically (Join-Path $VersionDirectory 'machlet.exe') (Join-Path $BinDirectory "machlet-$Channel.exe")
    if (-not $NoActivate) {
        Copy-FileAtomically (Join-Path $VersionDirectory 'machlet.exe') (Join-Path $BinDirectory 'machlet.exe')
        Set-Content -LiteralPath (Join-Path $InstallRoot 'active-channel') -Value $Channel -Encoding ascii
    }

    $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $PathEntries = @($UserPath -split ';' | Where-Object { $_ })
    if (-not ($PathEntries | Where-Object { $_.TrimEnd('\') -ieq $BinDirectory.TrimEnd('\') })) {
        [Environment]::SetEnvironmentVariable('Path', (($PathEntries + $BinDirectory) -join ';'), 'User')
    }

    Write-Host "Installed Machlet $Version (windows/$Architecture) from the $Channel channel."
    Write-Host "Channel command: $(Join-Path $BinDirectory "machlet-$Channel.exe")"
    if (-not $NoActivate) { Write-Host "Active command:  $(Join-Path $BinDirectory 'machlet.exe')" }
    Write-Host "Completion files: $(Join-Path $VersionDirectory 'completions')"
    Write-Host 'Open a new terminal to use the updated user PATH.'
}
finally {
    if (Test-Path -LiteralPath $Staging) {
        Remove-Item -LiteralPath $Staging -Recurse -Force
    }
}
