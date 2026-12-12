# Requires an activated, dedicated Windows ARM64 VM and an elevated native shell.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $Bundle,
    [Parameter(Mandatory = $true)] [ValidatePattern('^[0-9a-fA-F]{64}$')] [string] $ManifestSha256,
    [Parameter(Mandatory = $true)] [string] $ToolsRoot,
    [Parameter(Mandatory = $true)] [string] $WorkRoot,
    [Parameter(Mandatory = $true)] [string] $WorkspaceRoot,
    [string] $VisualStudioLayout,
    [switch] $UseInstalledBuildTools
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-LocalPath([string] $Path) {
    if ($Path -notmatch '^[A-Za-z]:\\' -or $Path.Substring(2) -match '[<>:"|?*\x00-\x1f]') {
        throw 'Use absolute, local Windows drive paths.'
    }
    $full = [IO.Path]::GetFullPath($Path)
    $volume = [IO.Path]::GetPathRoot($full)
    if ($full.Length -gt $volume.Length) {
        $full = $full.TrimEnd('\')
    }
    for ($current = $full; $current; $current = [IO.Path]::GetDirectoryName($current)) {
        $item = Get-Item -LiteralPath $current -Force -ErrorAction SilentlyContinue
        if ($null -ne $item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Path must not contain reparse points: $current"
        }
    }
    return $full
}

function Test-Within([string] $Path, [string] $Root) {
    return $Path.Equals($Root, [StringComparison]::OrdinalIgnoreCase) -or
        $Path.StartsWith($Root.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)
}

function Assert-EmptyRoot([string] $Path) {
    if ($Path -eq [IO.Path]::GetPathRoot($Path)) {
        throw 'An installation or workspace root cannot be a volume root.'
    }
    if (Test-Path -LiteralPath $Path) {
        if (-not (Test-Path -LiteralPath $Path -PathType Container) -or
            @(Get-ChildItem -LiteralPath $Path -Force).Count -ne 0) {
            throw "Use an empty or new directory: $Path"
        }
    }
}

function Assert-FileHash([string] $Path, [string] $Algorithm, [string] $Expected) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf) -or
        (Get-FileHash -LiteralPath $Path -Algorithm $Algorithm).Hash -ne $Expected) {
        throw "Missing file or checksum mismatch: $Path"
    }
}

function Assert-ExecutableMachine(
    [string] $Path,
    [ValidateSet('arm64', 'x64')] [string] $Architecture = 'arm64'
) {
    $file = Get-LocalPath $Path
    $machines = @{ arm64 = 0xaa64; x64 = 0x8664 }
    $reader = [IO.BinaryReader]::new([IO.File]::OpenRead($file))
    try {
        if ($reader.BaseStream.Length -lt 64 -or $reader.ReadUInt16() -ne 0x5a4d) {
            throw "Not a PE executable: $file"
        }
        $reader.BaseStream.Position = 0x3c
        $offset = $reader.ReadUInt32()
        if ($offset -gt $reader.BaseStream.Length - 6) {
            throw "Invalid PE header: $file"
        }
        $reader.BaseStream.Position = $offset
        if ($reader.ReadUInt32() -ne 0x4550 -or $reader.ReadUInt16() -ne $machines[$Architecture]) {
            throw "Not an $Architecture executable: $file"
        }
    } finally {
        $reader.Dispose()
    }
}

function Invoke-Installer([string] $File, [string[]] $ArgumentList) {
    $process = Start-Process -FilePath $File -ArgumentList $ArgumentList -Wait -PassThru
    if ($process.ExitCode -eq 3010 -or $process.ExitCode -eq 1641) {
        throw "$([IO.Path]::GetFileName($File)) requires a restart. Restart before continuing."
    }
    if ($process.ExitCode -ne 0) {
        throw "$([IO.Path]::GetFileName($File)) returned exit code $($process.ExitCode)."
    }
}

function Read-NativeOutput([string] $File, [string[]] $ArgumentList) {
    $output = & $File @ArgumentList
    if ($LASTEXITCODE -ne 0) {
        throw "$([IO.Path]::GetFileName($File)) returned exit code $LASTEXITCODE."
    }
    return ($output -join "`n").Trim()
}

function Assert-ExactProperties($Object, [string[]] $Names) {
    if ($null -eq $Object -or
        (@($Object.PSObject.Properties.Name | Sort-Object) -join ',') -cne
        (($Names | Sort-Object) -join ',')) {
        throw 'Unexpected bundle schema.'
    }
}

function Find-DeveloperFile([string] $SearchPath, [string] $Name) {
    foreach ($directory in $SearchPath.Split(';')) {
        if ($directory) {
            $file = Join-Path $directory $Name
            if (Test-Path -LiteralPath $file -PathType Leaf) {
                return Get-LocalPath $file
            }
        }
    }
}

function Assert-DeveloperTools([hashtable] $Values, $Expected, [string] $Target) {
    $msvcVersion = $Values['VCToolsVersion']
    $sdkVersion = $Values['WindowsSDKVersion'] -replace '\\+$', ''
    if ($Values['VSCMD_ARG_HOST_ARCH'] -ne 'arm64' -or $Values['VSCMD_ARG_TGT_ARCH'] -ne $Target -or
        $msvcVersion -ne $Expected.msvc -or $sdkVersion -ne $Expected.sdk) {
        throw ("Expected ARM64-hosted {0} MSVC {1} and SDK {2}. Observed {3}/{4}, MSVC {5}, SDK {6}." -f
            $Target, $Expected.msvc, $Expected.sdk, $Values['VSCMD_ARG_HOST_ARCH'],
            $Values['VSCMD_ARG_TGT_ARCH'], $msvcVersion, $sdkVersion)
    }
    $vcRoot = Get-LocalPath $Values['VCToolsInstallDir']
    $sdkRoot = Get-LocalPath $Values['WindowsSdkDir']
    $compiler = Join-Path $vcRoot "bin\HostARM64\$Target"
    foreach ($name in 'cl.exe', 'link.exe', 'dumpbin.exe') {
        $expectedFile = Join-Path $compiler $name
        if ((Find-DeveloperFile $Values['Path'] $name) -ne $expectedFile) {
            throw "The $Target developer shell does not select $expectedFile."
        }
        Assert-ExecutableMachine $expectedFile
    }
    $sdkLib = Join-Path $sdkRoot ("Lib\" + $Expected.sdk)
    $libraries = [ordered]@{
        'libcmt.lib' = Join-Path $vcRoot "lib\$Target\libcmt.lib"
        'libvcruntime.lib' = Join-Path $vcRoot "lib\$Target\libvcruntime.lib"
        'libucrt.lib' = Join-Path $sdkLib "ucrt\$Target\libucrt.lib"
        'kernel32.lib' = Join-Path $sdkLib "um\$Target\kernel32.lib"
    }
    foreach ($name in $libraries.Keys) {
        if ((Find-DeveloperFile $Values['Lib'] $name) -ne $libraries[$name]) {
            throw "The $Target developer shell does not select $($libraries[$name])."
        }
    }
    # Microsoft's ARM64 toolchain can use an emulated resource compiler.
    $sdkBin = Join-Path $sdkRoot ("bin\" + $Expected.sdk)
    $rc = Find-DeveloperFile $Values['Path'] 'rc.exe'
    if (-not $rc -or -not (Test-Within $rc $sdkBin)) {
        throw "The $Target developer shell does not select a resource compiler from the pinned Windows SDK."
    }
    $packager = Get-LocalPath (Join-Path ([IO.Path]::GetDirectoryName($rc)) 'makeappx.exe')
    if (-not (Test-Path -LiteralPath $packager -PathType Leaf)) {
        throw 'The pinned resource compiler directory must contain MakeAppx.exe for MSIX packaging.'
    }
}

function Assert-DeveloperShell([string] $Dev, $Expected, [ValidateSet('arm64', 'x64')] [string] $Target) {
    $cmd = [Diagnostics.ProcessStartInfo]::new()
    $cmd.FileName = Join-Path $env:SystemRoot 'System32\cmd.exe'
    $cmd.Arguments = '/d /u /s /c "call "' + $Dev + '" -no_logo -arch=' + $Target + ' -host_arch=arm64 >nul && set"'
    $cmd.UseShellExecute = $false
    $cmd.CreateNoWindow = $true
    $cmd.RedirectStandardOutput = $true
    $cmd.StandardOutputEncoding = [Text.Encoding]::Unicode
    $process = [Diagnostics.Process]::Start($cmd)
    try {
        $lines = $process.StandardOutput.ReadToEnd() -split '\r?\n'
        $process.WaitForExit()
        if ($process.ExitCode -ne 0) {
            throw "Could not initialize the ARM64-hosted $Target Visual Studio developer shell."
        }
    } finally {
        $process.Dispose()
    }
    $values = @{}
    foreach ($line in $lines) {
        if ($line -match '^(VSCMD_ARG_(HOST|TGT)_ARCH|VCToolsVersion|WindowsSDKVersion|VCToolsInstallDir|WindowsSdkDir|Path|Lib)=(.*)$') {
            $values[$Matches[1]] = $Matches[3]
        }
    }
    Assert-DeveloperTools $values $Expected $Target
    return @{
        path = $values['Path']
        lib = $values['Lib']
        linker = Join-Path (Get-LocalPath $values['VCToolsInstallDir']) "bin\HostARM64\$Target\link.exe"
    }
}

function Get-VisualStudio($Expected) {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path -LiteralPath $vswhere -PathType Leaf)) {
        throw 'Visual Studio Build Tools were not found.'
    }
    $json = Read-NativeOutput $vswhere @(
        '-latest', '-products', '*', '-requires',
        'Microsoft.VisualStudio.Component.VC.Tools.ARM64',
        'Microsoft.VisualStudio.Component.VC.Tools.x86.x64', '-format', 'json'
    )
    $vs = ConvertFrom-Json -InputObject $json
    if ($null -eq $vs -or $vs.productId -ne 'Microsoft.VisualStudio.Product.BuildTools' -or
        $vs.catalog.productDisplayVersion -ne $Expected.visualStudio) {
        throw "Require Build Tools $($Expected.visualStudio) with both ARM64 and x64 MSVC components."
    }
    $dev = Get-LocalPath (Join-Path $vs.installationPath 'Common7\Tools\VsDevCmd.bat')
    if ($dev -match '[%!]') {
        throw 'Use a Build Tools installation path without shell expansion characters.'
    }
    return @{
        path = $vs.installationPath
        arm64 = Assert-DeveloperShell $dev $Expected 'arm64'
        x64 = Assert-DeveloperShell $dev $Expected 'x64'
    }
}

$Bundle = Get-LocalPath $Bundle
$ToolsRoot = Get-LocalPath $ToolsRoot
$WorkRoot = Get-LocalPath $WorkRoot
$WorkspaceRoot = Get-LocalPath $WorkspaceRoot
$roots = @($ToolsRoot, $WorkRoot, $WorkspaceRoot)
for ($i = 0; $i -lt $roots.Count; ++$i) {
    Assert-EmptyRoot $roots[$i]
    if ((Test-Within $roots[$i] $Bundle) -or (Test-Within $Bundle $roots[$i])) {
        throw 'The bundle must be separate from the installation and workspace roots.'
    }
    for ($j = 0; $j -lt $i; ++$j) {
        if ((Test-Within $roots[$i] $roots[$j]) -or (Test-Within $roots[$j] $roots[$i])) {
            throw 'Installation and workspace roots must be distinct and non-overlapping.'
        }
    }
}
if ($VisualStudioLayout) {
    if ($UseInstalledBuildTools) {
        throw 'Choose either an offline Build Tools layout or an already installed toolchain.'
    }
    $VisualStudioLayout = Get-LocalPath $VisualStudioLayout
    foreach ($root in $roots) {
        if ((Test-Within $VisualStudioLayout $root) -or (Test-Within $root $VisualStudioLayout)) {
            throw 'The Visual Studio layout must be separate from the installation and workspace roots.'
        }
    }
}

$manifestPath = Get-LocalPath (Join-Path $Bundle 'bundle.json')
Assert-FileHash $manifestPath SHA256 $ManifestSha256
$manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
Assert-ExactProperties $manifest @('schema', 'windows', 'assets', 'recipe')
if ($manifest.schema -ne 1) {
    throw 'Expected a version 1 bundle.'
}
$windows = $manifest.windows
Assert-ExactProperties $windows @(
    'build', 'visualStudio', 'msvc', 'sdk', 'rustHost',
    'rustVersion', 'gitVersion', 'pythonVersion', 'dotnetVersion', 'rustupVersion'
)
if ($windows.rustHost -ne 'aarch64-pc-windows-msvc' -or $windows.rustVersion -notmatch '^\d+\.\d+\.\d+$') {
    throw 'Expected a pinned stable Windows ARM64 Rust toolchain.'
}
$roles = @(
    'python', 'git', 'dotnet', 'rustup', 'build-tools', 'rust-manifest',
    'rust-manifest-checksum', 'rustc', 'cargo', 'rust-std-arm64', 'rust-std-x64', 'clippy', 'rustfmt'
)
if ($manifest.assets.PSObject.Properties.Name -ccontains 'dotnet-x64') {
    $roles += 'dotnet-x64'
}
Assert-ExactProperties $manifest.assets $roles
$files = @{}
foreach ($name in $roles) {
    $entry = $manifest.assets.PSObject.Properties[$name].Value
    Assert-ExactProperties $entry @('path', 'url', 'algorithm', 'digest')
    if ($entry.path -notmatch '^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$' -or
        $entry.path.Split('/') -match '^\.{1,2}$' -or $entry.algorithm -notin @('sha256', 'sha512')) {
        throw "Unsafe file entry for $name."
    }
    $file = Get-LocalPath (Join-Path $Bundle ($entry.path.Replace('/', '\')))
    if ($files.Values -contains $file) {
        throw 'A bundle path is assigned to multiple inputs.'
    }
    Assert-FileHash $file $entry.algorithm $entry.digest
    $files[$name] = $file
}

Assert-ExactProperties $manifest.recipe @('bootstrap.ps1', 'build-tools.vsconfig', 'verify_build_target.py')
Assert-FileHash (Get-LocalPath $PSCommandPath) SHA256 $manifest.recipe.'bootstrap.ps1'
$vsConfig = Get-LocalPath (Join-Path $Bundle 'build-tools.vsconfig')
Assert-FileHash $vsConfig SHA256 $manifest.recipe.'build-tools.vsconfig'
$buildProbe = Get-LocalPath (Join-Path $Bundle 'verify_build_target.py')
Assert-FileHash $buildProbe SHA256 $manifest.recipe.'verify_build_target.py'

$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run from an elevated native Windows PowerShell session.'
}
if ([Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne 'Arm64' -or
    [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne 'Arm64' -or
    (Get-CimInstance Win32_OperatingSystem).BuildNumber -ne $windows.build) {
    throw "Require native Windows ARM64 build $($windows.build)."
}
$activated = [bool](Get-CimInstance SoftwareLicensingProduct -Filter (
    "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f' AND LicenseStatus=1"
) | Where-Object { $_.Name -like 'Windows*' -and $_.PartialProductKey } | Select-Object -First 1)
if (-not $activated) {
    throw 'Activate Windows before provisioning the VM.'
}
$tpm = Get-CimInstance -Namespace 'root\CIMV2\Security\MicrosoftTpm' -ClassName Win32_Tpm
if (-not (Confirm-SecureBootUEFI) -or $null -eq $tpm -or
    ($tpm.SpecVersion -split ',', 2)[0].Trim() -ne '2.0' -or -not $tpm.IsEnabled_InitialValue) {
    throw 'Require Secure Boot and a ready TPM 2.0. No device or activation settings were changed.'
}
# The convenience Get-Tpm cmdlet can fail on this virtual TPM even when ready.
$tpmState = Invoke-CimMethod -InputObject $tpm -MethodName IsReadyInformation
if ($tpmState.ReturnValue -ne 0 -or -not $tpmState.IsReady) {
    throw 'The TPM 2.0 device is not ready. No device or activation settings were changed.'
}

if (-not $UseInstalledBuildTools) {
    $vsSetup = $files['build-tools']
    $arguments = @('--quiet', '--wait', '--norestart', '--config', ('"' + $vsConfig + '"'))
    if ($VisualStudioLayout) {
        $vsSetup = Get-LocalPath (Join-Path $VisualStudioLayout 'vs_BuildTools.exe')
        Assert-FileHash $vsSetup SHA256 $manifest.assets.'build-tools'.digest
        $arguments += '--noWeb'
    }
    Invoke-Installer $vsSetup $arguments
}
$visualStudio = Get-VisualStudio $windows

[void][IO.Directory]::CreateDirectory($ToolsRoot)
[void][IO.Directory]::CreateDirectory($WorkRoot)
$python = Join-Path $ToolsRoot 'python'
$git = Join-Path $ToolsRoot 'git'
$dotnet = Join-Path $ToolsRoot 'dotnet'
$cargo = Join-Path $ToolsRoot 'cargo'
$cargoHome = Join-Path $ToolsRoot 'cargo-home'
$rustup = Join-Path $ToolsRoot 'rustup'
Invoke-Installer $files['python'] @(
    '/quiet', '/norestart', 'InstallAllUsers=1', 'PrependPath=0', 'Include_launcher=0',
    'Include_test=0', 'AssociateFiles=0', 'Shortcuts=0', ('TargetDir="' + $python + '"')
)
Invoke-Installer $files['git'] @('-y', ('-o"' + $git + '"'))
Expand-Archive -LiteralPath $files['dotnet'] -DestinationPath $dotnet

$pythonExe = Join-Path $python 'python.exe'
$gitExe = Join-Path $git 'cmd\git.exe'
$dotnetExe = Join-Path $dotnet 'dotnet.exe'
foreach ($file in $pythonExe, $gitExe, $dotnetExe) {
    Assert-ExecutableMachine $file
}
if ((Read-NativeOutput $pythonExe @('-I', '-c', 'import platform; print(platform.python_version())')) -ne $windows.pythonVersion -or
    (Read-NativeOutput $gitExe @('--version')) -ne ('git version ' + $windows.gitVersion) -or
    (Read-NativeOutput $dotnetExe @('--list-sdks')) -notmatch ('^' + [regex]::Escape($windows.dotnetVersion) + ' \[')) {
    throw 'Installed Python, Git or .NET does not match the bundle.'
}
if ($files.ContainsKey('dotnet-x64')) {
    $dotnetX64 = Join-Path $ToolsRoot 'dotnet-x64'
    Expand-Archive -LiteralPath $files['dotnet-x64'] -DestinationPath $dotnetX64
    $dotnetX64Exe = Join-Path $dotnetX64 'dotnet.exe'
    Assert-ExecutableMachine $dotnetX64Exe 'x64'
    $listed = Read-NativeOutput $dotnetX64Exe @('--list-sdks')
    if ($listed -ne ($windows.dotnetVersion + ' [' + (Join-Path $dotnetX64 'sdk') + ']')) {
        throw 'Installed x64 .NET SDK does not match the bundle.'
    }
}

$environment = @{
    CARGO_HOME = $cargo
    RUSTUP_HOME = $rustup
    RUSTUP_TOOLCHAIN = $null
    RUSTUP_AUTO_INSTALL = '0'
    RUSTUP_DIST_SERVER = ([Uri]::new((Join-Path $Bundle 'rust-dist'))).AbsoluteUri
}
$buildTargets = [ordered]@{ arm64 = $windows.rustHost; x64 = 'x86_64-pc-windows-msvc' }
$prior = @{}
try {
    foreach ($key in $environment.Keys) {
        $prior[$key] = [Environment]::GetEnvironmentVariable($key, 'Process')
        [Environment]::SetEnvironmentVariable($key, $environment[$key], 'Process')
    }
    Invoke-Installer $files['rustup'] @(
        '-y', '--no-modify-path', '--default-host', $windows.rustHost, '--default-toolchain', 'none'
    )
    $rustupExe = Join-Path $cargo 'bin\rustup.exe'
    Assert-ExecutableMachine $rustupExe
    $toolchain = $windows.rustVersion + '-' + $windows.rustHost
    Invoke-Installer $rustupExe @(
        'toolchain', 'install', $toolchain, '--profile', 'minimal', '--no-self-update',
        '--component', 'clippy', '--component', 'rustfmt', '--target', $buildTargets['x64']
    )
    [void](Read-NativeOutput $rustupExe @('default', $toolchain))
    [void][IO.Directory]::CreateDirectory($cargoHome)
    $env:CARGO_HOME = $cargoHome
    $env:RUSTUP_TOOLCHAIN = $toolchain
    $nativeRust = Join-Path $rustup ('toolchains\' + $toolchain + '\bin')
    foreach ($name in 'rustc.exe', 'cargo.exe', 'clippy-driver.exe', 'rustfmt.exe') {
        Assert-ExecutableMachine (Join-Path $nativeRust $name)
    }
    $rustInfo = Read-NativeOutput (Join-Path $cargo 'bin\rustc.exe') @('-vV')
    $cargoVersion = Read-NativeOutput (Join-Path $cargo 'bin\cargo.exe') @('-V')
    $rustupVersion = Read-NativeOutput $rustupExe @('--version')
    $targets = (Read-NativeOutput $rustupExe @('target', 'list', '--installed', '--toolchain', $toolchain)) -split '\r?\n'
    if ($rustInfo -notmatch ('(?m)^release: ' + [regex]::Escape($windows.rustVersion) + '\r?$') -or
        $rustInfo -notmatch ('(?m)^host: ' + [regex]::Escape($windows.rustHost) + '\r?$') -or
        $cargoVersion -notmatch ('^cargo ' + [regex]::Escape($windows.rustVersion) + '( |$)') -or
        $rustupVersion -notmatch ('^rustup ' + [regex]::Escape($windows.rustupVersion) + '( |$)') -or
        $targets -notcontains $windows.rustHost -or $targets -notcontains $buildTargets['x64']) {
        throw 'Installed Rust toolchain does not match the bundle.'
    }
    $prior['PATH'] = [Environment]::GetEnvironmentVariable('PATH', 'Process')
    $prior['LIB'] = [Environment]::GetEnvironmentVariable('LIB', 'Process')
    foreach ($architecture in $buildTargets.Keys) {
        $developer = $visualStudio[$architecture]
        $env:PATH = $developer.path
        $env:LIB = $developer.lib
        [void](Read-NativeOutput $pythonExe @(
            '-I', '-B', $buildProbe, '--rustc', (Join-Path $nativeRust 'rustc.exe'),
            '--linker', $developer.linker, '--target', $buildTargets[$architecture],
            '--scratch', $WorkRoot
        ))
    }
} finally {
    foreach ($key in $prior.Keys) {
        [Environment]::SetEnvironmentVariable($key, $prior[$key], 'Process')
    }
}

Assert-EmptyRoot $WorkRoot
Assert-EmptyRoot $WorkspaceRoot
$record = [ordered]@{
    schema = 2
    bundleSha256 = $ManifestSha256.ToLowerInvariant()
    architecture = 'arm64'
    activated = $true
    secureBoot = $true
    tpmReady = $true
    build = $windows.build
    buildTargets = @($buildTargets.Values)
    executedBuildTargets = @($buildTargets.Values)
    tools = [ordered]@{
        python = $windows.pythonVersion
        git = $windows.gitVersion
        dotnet = $windows.dotnetVersion
        rust = $windows.rustVersion
        visualStudio = $windows.visualStudio
        msvc = $windows.msvc
        sdk = $windows.sdk
    }
    visualStudioPath = $visualStudio.path
    toolsRoot = $ToolsRoot
    workRoot = $WorkRoot
    workspaceRoot = $WorkspaceRoot
}
if ($files.ContainsKey('dotnet-x64')) {
    $record['dotnetX64'] = $windows.dotnetVersion
}
$receipt = $record | ConvertTo-Json -Depth 4
$receiptPath = Get-LocalPath (Join-Path $ToolsRoot 'windows-provisioning.json')
$receiptBytes = [Text.UTF8Encoding]::new($false).GetBytes($receipt + "`n")
$receiptFile = [IO.File]::Open($receiptPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
try {
    $receiptFile.Write($receiptBytes, 0, $receiptBytes.Length)
} finally {
    $receiptFile.Dispose()
}
$receipt
