param([Parameter(Mandatory = $true)][string]$Result)
$ErrorActionPreference = 'Stop'

$cases = @(Get-Content -LiteralPath 'cases.txt')
if ($cases.Count -eq 0) { throw 'No test cases' }
foreach ($case in $cases) {
    $fields = $case -split '\s+'
    if ($fields[0] -notmatch '^[0-9]+$') { throw "Invalid case: $case" }
    $total = 0L
    for ($i = 1; $i -lt $fields.Count; $i++) {
        if ($fields[$i] -notmatch '^-?[0-9]+$') { throw "Invalid case: $case" }
        $value = [long]$fields[$i]
        $total += $value * $value
    }
    if ($total -ne [long]$fields[0]) { throw "Case failed: $case" }
}

$report = @{
    result = 'passed'
    cases = $cases.Count
    sourceSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath 'cases.txt').Hash.ToLowerInvariant()
    platform = 'Windows'
    architecture = [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture.ToString()
} | ConvertTo-Json -Compress
$directory = Split-Path -Parent $Result
if ($directory) { [IO.Directory]::CreateDirectory($directory) | Out-Null }
[IO.File]::WriteAllText($Result, "$report`n", [Text.UTF8Encoding]::new($false))
Write-Output $report
