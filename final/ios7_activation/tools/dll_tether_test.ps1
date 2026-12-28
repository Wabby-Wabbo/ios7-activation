# 对照实验：用 32 位 PowerShell 调用 SSH.jar 的原生引导库（jsyringeapi.dll）
# 的 tethered_boot，在 Apple 官方驱动下跑一遍已知可用的 Windows 引导流程。
# 仅用于诊断纯 Python 引导的协议差异，不是最终交付方案。

$ErrorActionPreference = 'Stop'
$root = 'C:\Users\admin\Documents\deepseek-harness\default-workspace\ios7_activation'
$native = 'C:\Users\admin\Documents\deepseek-harness\default-workspace\ios7-activation\jar\res\native'
$env:PATH = "$native;$env:PATH"
Set-Location $native

if (-not [Environment]::Is64BitProcess) {
    Write-Output '32-bit PowerShell OK'
} else {
    Write-Output 'WARNING: this is 64-bit PowerShell; jsyringeapi.dll is 32-bit and will not load'
    exit 2
}

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class JsyringeNative {
    [DllImport("jsyringeapi.dll", CharSet = CharSet.Ansi,
        CallingConvention = CallingConvention.Cdecl)]
    public static extern int tethered_boot(string ibss, string ibec,
        string kernelcache, string ramdisk, string devicetree);
}
"@

$ibss = Join-Path $root 'work\iBSS.pwned'
$ibec = Join-Path $root 'work\iBEC.pwned'
$kernel = Join-Path $root 'work\kernelcache.pwned'
$ramdisk = Join-Path $root 'work\ramdisk.pwned'
$dt = Join-Path $root 'work\DeviceTree.n90ap.img3'
foreach ($p in @($ibss, $ibec, $kernel, $ramdisk, $dt)) {
    if (-not (Test-Path $p)) {
        Write-Output "missing: $p"
        exit 3
    }
}

Write-Output 'waiting for DFU (tethered_boot will block until a DFU device is present)...'
$result = [JsyringeNative]::tethered_boot($ibss, $ibec, $kernel, $ramdisk, $dt)
Write-Output "tethered_boot returned $result"
exit $result
