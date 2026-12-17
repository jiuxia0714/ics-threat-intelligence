# Rebuild the launcher EXE. Requires .NET Framework 4.x (csc.exe).
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if (-not (Test-Path $csc)) {
    $csc = "C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe"
}
if (-not (Test-Path $csc)) {
    throw "csc.exe not found. Install .NET Framework 4.x or edit this script."
}
$icon = Join-Path $root "assets\app_icon.ico"
$manifest = Join-Path $PSScriptRoot "app.manifest"
$source = Join-Path $PSScriptRoot "Launcher.cs"
$dashboard = Join-Path $PSScriptRoot "DashboardForm.cs"
$dependency = Join-Path $PSScriptRoot "DependencyBootstrap.cs"
$output = Join-Path $root "工控威胁情报关联分析系统.exe"
& $csc /nologo /target:winexe /platform:anycpu /optimize+ /codepage:65001 `
    "/win32icon:$icon" "/win32manifest:$manifest" "/out:$output" `
    /r:System.dll /r:System.Core.dll /r:System.Windows.Forms.dll /r:System.Drawing.dll /r:System.Web.Extensions.dll `
    "$source" "$dashboard" "$dependency"
if ($LASTEXITCODE -ne 0) { throw "compile failed" }
Write-Host "built $output"
