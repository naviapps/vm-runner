# Prepare an activated Windows ARM64 worker

Prepare a dedicated Windows 11 ARM64 UTM candidate with an activated Windows
license and working UTM Guest Tools. Follow the
[Windows login and isolation setup](../../docs/OPERATIONS.md#utm-worker).
The recipe checks the OS build in [toolchain.toml](toolchain.toml), takes no
product key and leaves the enrolled worker unchanged. The same recipe also
supports an existing dedicated Parallels candidate.

Stage the pinned inputs from a VM Runner checkout with Python 3.11 or later.
From an existing Windows Python installation:

```powershell
python -B -m tools.build_windows_inputs 'C:\windows-inputs'
```

On the Mac controller, use mise to select the
[checkout's pinned Python](../../README.md#develop-vm-runner). If you already have
Python 3.11 or later, you can also invoke that interpreter directly.

```sh
mise exec -- python3 -B -m tools.build_windows_inputs /absolute/path/to/windows-inputs
```

Use a new output directory. Keep the bundle manifest SHA-256 printed by the
command and transfer the entire directory to the candidate guest, for example
using read-only setup media. Do not enable shared folders on an enrolled CI VM.
Keep a verified bundle for later rebuilds; `--cache <existing-bundle>` stages
and rechecks the same inputs without fetching them again.
The bundle includes official ARM64 Python, PortableGit, .NET and an offline Rustup
mirror with the compiler, Clippy, rustfmt and both ARM64 and x64 standard libraries.
Rustup installs the toolchain from those files without changing the user's global
PATH. WinGet is suitable for optional workstation software and mise for
project tasks; neither is required to rebuild this worker.

For x64 managed and NuGet acceptance, append `--include-dotnet-x64` to the staging
command. Both variants use the same pinned SDK release and their own
[Microsoft archive checksums](https://github.com/dotnet/core/blob/main/release-notes/10.0/10.0.15/release.json).
Use this option with `--cache` when the saved bundle contains the x64 archive.

Bootstrap installs the optional SDK under `ToolsRoot\dotnet-x64`. It checks
the x64 PE machine and runs that executable to verify the pinned local SDK.
Actions workers use the ARM64 SDK by default. If [sealed build evidence](../../docs/LOCAL-VERIFICATION.md#seal-a-windows-baseline-with-build-evidence)
records `dotnetX64`, a job can pass `VM_RUNNER_DOTNET_X64_BIN` as `DOTNET_BIN`.
For local verification, select the installed executable with the
[x64 .NET resolver](../../docs/LOCAL-VERIFICATION.md#use-x64-net-in-a-windows-arm64-job).
For a separately reviewed tooling checkout in hosted jobs, use the
[Windows x64 SDK tooling enrollment](../../docs/OPERATIONS.md#approved-windows-x64-sdk-tooling).

Microsoft's fixed Build Tools installer still retrieves components online. The
script verifies the installed Visual Studio release and the MSVC and SDK versions
actually selected by the native developer shell. The selected SDK directory must
provide both `rc.exe` for resources and `MakeAppx.exe` for MSIX packaging. If
Microsoft stops serving the pinned release or installs different versions, the
script stops before accepting the worker.

The Build Tools configuration supplies the ARM64 and x64 MSVC target components.
The recipe verifies both native ARM64-hosted developer shells. For an x64 build
it checks the first-selected compiler, linker, static runtime and SDK libraries
in `HostARM64\x64` toolchain mode. The Rust standard library for
`x86_64-pc-windows-msvc` is already in the bundle. Before writing the receipt the
recipe compiles and runs a small Rust program for each target. It checks the
linked executable's PE machine and the program's output, exercising x64
execution under emulation. Run the product's Windows acceptance on the
prepared worker to verify the app and package.
[Visual Studio tools on Arm](https://learn.microsoft.com/en-us/visualstudio/install/visual-studio-on-arm-devices#native-development) ·
[Windows emulation on Arm](https://learn.microsoft.com/en-us/windows/arm/apps-on-arm-x86-emulation)

Run the bundled script from an elevated Windows PowerShell session. Use three
distinct paths that are empty or absent; the short workspace path avoids deep
Windows build paths. Check the manifest and script before running the transferred
script. Use the SHA-256 from the staging command's output, recorded separately
from the transferred files:

```powershell
$bundle = 'D:\windows-inputs'
$expected = '<bundle SHA-256>'
$manifest = Join-Path $bundle 'bundle.json'
$script = Join-Path $bundle 'bootstrap.ps1'
if ((Get-FileHash -LiteralPath $manifest).Hash -ne $expected) { throw 'Wrong bundle' }
$recipe = (Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json).recipe
if ((Get-FileHash -LiteralPath $script).Hash -ne $recipe.'bootstrap.ps1') { throw 'Wrong script' }
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script `
  -Bundle $bundle -ManifestSha256 $expected `
  -ToolsRoot 'C:\vm-runner\tools' -WorkRoot 'C:\vm-runner\work' -WorkspaceRoot 'C:\w'
if ($LASTEXITCODE -ne 0) { throw 'Windows provisioning failed' }
```

The bootstrap saves a version 2 `windows-provisioning.json` in `ToolsRoot`
after both Rust probes pass. Its `executedBuildTargets` field identifies the
targets exercised by the probes. Record the bundle digest and the saved
receipt's SHA-256 from that session.
The optional `dotnetX64` field reports the checked x64 .NET SDK version.

```powershell
$receipt = 'C:\vm-runner\tools\windows-provisioning.json'
(Get-FileHash -LiteralPath $receipt -Algorithm SHA256).Hash.ToLowerInvariant()
```

A version 1 receipt contains no recorded target capabilities. Older version 2
receipts may contain only the developer-shell and standard-library checks. See
[baseline sealing and offline verification](../../docs/LOCAL-VERIFICATION.md#seal-a-windows-baseline-with-build-evidence)
to bind the build checks to the selected UTM bundle or Parallels snapshot.

If an installer fails, inspect the failure before reusing any partially prepared
paths. If the candidate already has the exact Build Tools,
`-UseInstalledBuildTools` verifies them and skips the installer. Disconnect
setup media and follow the [profile setup and acceptance steps](../../docs/OPERATIONS.md#windows-arm64)
to record the stopped base, probe it and verify the candidate. For UTM, record
the stopped bundle digest separately and set `provisioning_sha256` to the
provisioning receipt's file digest printed above. VM Runner stages its command
bridge inside each clone.

An offline Build Tools install additionally needs a separately prepared
[Microsoft layout](https://learn.microsoft.com/en-us/visualstudio/install/create-a-network-installation-of-visual-studio).
Use the staged `vs_BuildTools.exe` with
`--layout <new-local-directory> --arch arm64 --lang en-US --config <vsconfig>`
and the bundled `build-tools.vsconfig`. Use a path shorter than 80 characters,
such as `C:\VSLayout`. Supply a trusted local copy with `-VisualStudioLayout` to
install with `--noWeb`. Verify the layout on a candidate before relying on it for
recovery; the pinned bootstrapper alone does not provide an offline install.
