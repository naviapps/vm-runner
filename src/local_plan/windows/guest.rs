//! The local Windows pre-helper bootstrap and pinned helper invocation.
//!
//! PowerShell is the Parallels guest transport. The bounded native helper handles
//! ZIP extraction, Git source setup, commands and artifact transfer once installed.

use serde_json::json;

pub(super) const RUNNER_PATH_CHECK: &str = r#"function Test-RunnerPath($p,[bool]$directory){
    $parent=[IO.Path]::GetDirectoryName($p);
    if($parent -and -not(Test-RunnerPath $parent $true)){return $false};
    try {$item=Get-Item -LiteralPath $p -Force -ErrorAction Stop}
    catch [System.Management.Automation.ItemNotFoundException] {
        if($parent -and [IO.Directory]::GetFileSystemEntries($parent,[IO.Path]::GetFileName($p)).Length){
            throw 'Uninspectable runner path'
        };
        return $false
    };
    if(($directory -and $item -isnot [IO.DirectoryInfo]) -or
       (-not $directory -and $item -isnot [IO.FileInfo]) -or
       ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.LinkType){
        throw 'Unsafe runner path: links and unexpected item types are not allowed'
    };
    return $true
};
"#;

pub(super) const PROBE_MARKER: &str = "VM_RUNNER_GUEST_PROBE_V1 ";

pub(super) fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

pub(super) fn join(parent: &str, name: &str) -> String {
    format!("{parent}\\{name}")
}

fn marker(lease: &str) -> String {
    // The native guest reader validates the JSON object. Keep the compact record
    // identical across initialization, acknowledgment inspection and helper use.
    json!({"lease": lease}).to_string()
}

pub(super) fn private_acl(paths: &[&str]) -> String {
    let paths = paths
        .iter()
        .map(|path| quote(path))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        concat!(
            "$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value;",
            "foreach($private in @({paths})){{",
            "& icacls.exe $private /inheritance:r /grant:r ('*'+$sid+':(OI)(CI)F') '*S-1-5-18:(OI)(CI)F' ",
            "'*S-1-5-32-544:(OI)(CI)F'|Out-Null;if($LASTEXITCODE -ne 0){{throw 'Private job ACL failed'}}}};",
        ),
        paths = paths
    )
}

pub(super) enum Initialization {
    Create,
    Inspect,
    Owned,
}

pub(super) fn initialize(
    work: &str,
    workspace: &str,
    lease: &str,
    action: Initialization,
) -> String {
    let mut script = format!(
        "{RUNNER_PATH_CHECK}$work={};$source={};$owner={};",
        quote(work),
        quote(workspace),
        quote(&marker(lease)),
    );
    script.push_str(concat!(
        "function Assert-Lease($root){",
        "if(-not(Test-RunnerPath $root $true)){throw 'Source directory ownership changed'};",
        "$lease=[IO.Path]::Combine($root,'lease.json');",
        "if(-not(Test-RunnerPath $lease $false)){throw 'Source directory ownership changed'};",
        "$f=[IO.File]::OpenRead($lease);try{",
        "if($f.Length -gt 16384 -or $f.Length -ne [Text.Encoding]::UTF8.GetByteCount($owner) -or ",
        "[IO.StreamReader]::new($f).ReadToEnd() -cne $owner){throw 'Source directory ownership changed'}",
        "}finally{$f.Dispose()}};",
        "function New-Record($path,$content){",
        "$f=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);",
        "try{$b=[Text.Encoding]::UTF8.GetBytes($content);$f.Write($b,0,$b.Length)}finally{$f.Dispose()}};",
    ));
    match action {
        Initialization::Create => script.push_str(concat!(
            "foreach($root in @([IO.Path]::GetDirectoryName($work),[IO.Path]::GetDirectoryName($source))){",
            "if(-not(Test-RunnerPath $root $true)){",
            "$p=[IO.Path]::GetDirectoryName($root);",
            "if(-not $p -or -not(Test-RunnerPath $p $true)){throw 'Unsafe local job parent'};",
            "New-Item -ItemType Directory -Path $root -ErrorAction Stop|Out-Null}};",
            "foreach($root in @($work,$source)){",
            "if(Test-RunnerPath $root $true){throw 'Local job already exists'};",
            "New-Item -ItemType Directory -Path $root -ErrorAction Stop|Out-Null;",
            "New-Record ([IO.Path]::Combine($root,'lease.json')) $owner};",
            "foreach($name in @('artifacts','chunks')){",
            "New-Item -ItemType Directory -Path ([IO.Path]::Combine($work,$name)) -ErrorAction Stop|Out-Null};",
            "New-Record ([IO.Path]::Combine($work,'payload.zip')) '';",
        )),
        Initialization::Inspect => script.push_str(concat!(
            "$w=Test-RunnerPath $work $true;$s=Test-RunnerPath $source $true;",
            "if(-not $w -and -not $s){exit 75};Assert-Lease $work;Assert-Lease $source;",
            "$names=@(Get-ChildItem -LiteralPath $source -Force|ForEach-Object {$_.Name});",
            "if($names.Count -ne 1 -or $names[0] -cne 'lease.json'){throw 'Initialization contains unexpected data'};",
            "$names=@(Get-ChildItem -LiteralPath $work -Force|ForEach-Object {$_.Name});",
            "if($names.Count -ne 4 -or @($names|Where-Object {$_ -cnotin @('lease.json','artifacts','chunks','payload.zip')}).Count){",
            "throw 'Initialization contains unexpected data'};",
            "foreach($name in @('artifacts','chunks')){",
            "$p=[IO.Path]::Combine($work,$name);",
            "if(-not(Test-RunnerPath $p $true) -or @(Get-ChildItem -LiteralPath $p -Force).Count){throw 'Initialization is no longer empty'}};",
            "$p=[IO.Path]::Combine($work,'payload.zip');",
            "if(-not(Test-RunnerPath $p $false) -or (Get-Item -LiteralPath $p -Force).Length -ne 0){throw 'Initialization is no longer empty'};",
        )),
        Initialization::Owned => script.push_str("Assert-Lease $work;Assert-Lease $source;"),
    }
    script
}

pub(super) fn probe_marker(stage: &str) -> String {
    format!("[Console]::Error.WriteLine('{}{}');", PROBE_MARKER, stage)
}

pub(super) fn desktop_probe() -> String {
    // Use the native Windows input desktop APIs through PowerShell.
    let mut script = probe_marker("desktop");
    script.push_str(r#"
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class VmRunnerInputDesktop {
    [DllImport("user32.dll", SetLastError=true)]
    private static extern IntPtr OpenInputDesktop(uint flags, bool inherit, uint access);
    [DllImport("user32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern bool GetUserObjectInformationW(IntPtr desktop, int index, StringBuilder name, uint length, out uint needed);
    [DllImport("user32.dll", SetLastError=true)]
    private static extern bool CloseDesktop(IntPtr desktop);
    public static string Name() {
        IntPtr desktop = OpenInputDesktop(0, false, 1);
        if (desktop == IntPtr.Zero) throw new InvalidOperationException("Interactive desktop is locked or unavailable");
        try {
            StringBuilder name = new StringBuilder(256);
            uint needed;
            if (!GetUserObjectInformationW(desktop, 2, name, 512, out needed)) throw new InvalidOperationException("Cannot inspect input desktop");
            return name.ToString();
        } finally { CloseDesktop(desktop); }
    }
}
'@;
$desktop=[VmRunnerInputDesktop]::Name();if($desktop -cne 'Default'){throw 'Interactive desktop is not unlocked'};
"#);
    script
}

pub(super) fn guest_info(workspace_root: &str, work_root: &str) -> String {
    let mut script = desktop_probe();
    script.push_str(&probe_marker("workspace"));
    script.push_str(&format!("$w={};$wc=0;if(Test-Path -LiteralPath $w){{$wc=@(Get-ChildItem -LiteralPath $w -Force).Count}};", quote(workspace_root)));
    script.push_str(&probe_marker("os-cim"));
    script.push_str("$os=Get-CimInstance Win32_OperatingSystem;");
    script.push_str(&probe_marker("license-cim"));
    script.push_str(concat!(
        "$lic=Get-CimInstance SoftwareLicensingProduct -Filter \"ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f'\" | ",
        "Where-Object {$_.Name -like 'Windows*' -and $_.PartialProductKey -and $_.LicenseStatus -eq 1};",
    ));
    script.push_str(&probe_marker("result"));
    // Keep the original baseline inspection of the configured work root.
    script.push_str(&format!(concat!(
        "[pscustomobject]@{{osVersion=$os.Version;build=$os.BuildNumber;",
        "architecture=[Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString();",
        "session=(Get-Process -Id $PID).SessionId;user=[Environment]::UserName;activated=($null -ne $lic);desktop=$desktop;",
        "workspaceEntries=$wc;workEntries=@(Get-ChildItem -LiteralPath {} -Force).Count}}",
        "|ConvertTo-Json -Compress;",
    ), quote(work_root)));
    script.push_str(&probe_marker("complete"));
    script
}

pub(super) enum HelperSetup {
    Use,
    Initialize,
    Inspect,
}

pub(super) fn helper_command(arguments: &[&str], stdin: bool) -> String {
    let arguments = arguments
        .iter()
        .map(|argument| quote(argument))
        .collect::<Vec<_>>()
        .join(" ");
    if stdin {
        format!(
            concat!(
                "$OutputEncoding=[Text.UTF8Encoding]::new($false);$data=[Console]::In.ReadToEnd();",
                "$data | & $p {arguments};exit $LASTEXITCODE",
            ),
            arguments = arguments
        )
    } else {
        format!("& $p {arguments};if($LASTEXITCODE -ne 0){{throw 'Windows helper command failed'}}")
    }
}

pub(super) fn helper_script(
    job: &str,
    lease: &str,
    digest: &str,
    command: &str,
    setup: HelperSetup,
) -> String {
    let work = join(job, ".windows-helper");
    let mut script = format!(
        "{RUNNER_PATH_CHECK}$p={};$l={};$owner={};$legacyOwner={};",
        quote(&join(&work, "vm-runner-source-pack.exe")),
        quote(&join(&work, "lease.json")),
        quote(&marker(lease)),
        quote(&format!("{{\"lease\": {}}}", json!(lease)))
    );
    match setup {
        HelperSetup::Initialize => {
            script.push_str(&format!("if(-not(Test-RunnerPath {} $true) -or (Test-RunnerPath {} $true)){{throw 'Windows helper requires an unused private job path'}};New-Item -ItemType Directory -Path {} -ErrorAction Stop|Out-Null;", quote(job), quote(&work), quote(&work)));
            script.push_str(&private_acl(&[&work]));
            script.push_str(concat!(
                "$f=[IO.File]::Open($l,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);",
                "try{$b=[Text.Encoding]::UTF8.GetBytes($owner);$f.Write($b,0,$b.Length)}finally{$f.Dispose()};",
                "$f=[IO.File]::Open($p,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);",
                "try{$b=[Convert]::FromBase64String([Console]::In.ReadToEnd());$f.Write($b,0,$b.Length)}finally{$f.Dispose()};",
            ));
        }
        HelperSetup::Inspect => script.push_str(&format!("if(-not(Test-RunnerPath {} $true)){{if(-not(Test-RunnerPath {} $true)){{throw 'Windows helper job path missing'}};'absent';return}};", quote(&work), quote(job))),
        HelperSetup::Use => {}
    }
    script.push_str(&format!(concat!(
        "if(-not(Test-RunnerPath $l $false)){{throw 'Windows helper lease changed'}};",
        "$m=[IO.File]::OpenRead($l);try {{",
        "if(-not(Test-RunnerPath $l $false) -or $m.Length -gt 16384){{throw 'Windows helper lease changed'}};",
        "$actual=[IO.StreamReader]::new($m).ReadToEnd();",
        "if(($actual -cne $owner -or $m.Length -ne $owner.Length) -and ",
        "($actual -cne $legacyOwner -or $m.Length -ne $legacyOwner.Length)){{throw 'Windows helper lease changed'}};",
        "if(-not(Test-RunnerPath $p $false)){{throw 'Windows helper missing'}};",
        "$f=[IO.File]::OpenRead($p);try {{",
        "if(-not(Test-RunnerPath $p $false) -or $f.Length -gt 16777216 -or ",
        "(Get-FileHash -InputStream $f -Algorithm SHA256).Hash.ToLowerInvariant() -cne {}){{throw 'Windows helper checksum mismatch'}};",
        "{command};}}finally{{$f.Dispose()}}}}finally{{$m.Dispose()}};",
    ), quote(digest), command = command));
    script
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dynamic_paths_are_quoted_and_initialize_is_never_repair() {
        let script = initialize(
            "C:\\work\\a'b",
            "C:\\source\\a'b",
            "fixture-lease",
            Initialization::Create,
        );
        assert!(script.contains("'C:\\work\\a''b'"));
        assert!(script.contains("CreateNew"));
        assert!(script.contains("Local job already exists"));
        let inspect = initialize(
            "C:\\work\\job",
            "C:\\source\\job",
            "fixture-lease",
            Initialization::Inspect,
        );
        assert!(inspect.contains("exit 75"));
        assert!(!inspect.contains("New-Item -ItemType Directory"));
    }

    #[test]
    fn pinned_helper_is_verified_open_and_payload_is_not_in_argv() {
        let command = helper_command(&["--windows-source-upload-v2"], true);
        let script = helper_script(
            "C:\\work\\job",
            "fixture-lease",
            &"a".repeat(64),
            &command,
            HelperSetup::Use,
        );
        assert!(script.contains("Get-FileHash -InputStream $f"));
        assert!(script.contains("[IO.File]::OpenRead($l)"));
        assert!(script.contains("[Console]::In.ReadToEnd()"));
        assert!(script.contains("finally{$f.Dispose()}"));
    }
}
