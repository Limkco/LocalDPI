<#
.SYNOPSIS
  下载官方 WinDivert 发布包，校验 SHA256 后解压出运行时文件。

.DESCRIPTION
  WinDivert 二进制不入库。本脚本从 basil00/WinDivert 的 GitHub Release 下载
  固定版本的 WinDivert-<ver>-A.zip，校验 SHA256（与多个独立上游清单交叉核对过的值），
  解压出 x64/WinDivert.dll 与 x64/WinDivert64.sys 供打包使用。

  许可证：WinDivert 以 LGPLv3 / GPLv2 双许可发布（见仓库 third_party/windivert/LICENSE.txt）。
#>
[CmdletBinding()]
param(
    [string]$Version = "2.2.2",
    # WinDivert-2.2.2-A.zip 的 SHA256：
    # 来源：scoop 官方清单（reqrypt.org 官方镜像 URL）+ 多个独立项目固定值交叉一致
    [string]$ExpectedSha256 = "63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15",
    [string]$OutDir = (Join-Path (Split-Path $PSScriptRoot -Parent) "artifacts/windivert")
)

$ErrorActionPreference = "Stop"

$archiveName = "WinDivert-$Version-A.zip"
$url = "https://github.com/basil00/WinDivert/releases/download/v$Version/$archiveName"

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$zipPath = Join-Path $OutDir $archiveName

Write-Host "下载 $url"
Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $zipPath

$actual = (Get-FileHash -Algorithm SHA256 -Path $zipPath).Hash.ToLowerInvariant()
if ($actual -ne $ExpectedSha256.ToLowerInvariant()) {
    throw "SHA256 校验失败：期望 $ExpectedSha256，实际 $actual"
}
Write-Host "SHA256 校验通过：$actual"

$expandDir = Join-Path $OutDir "expanded"
if (Test-Path $expandDir) { Remove-Item -Recurse -Force $expandDir }
Expand-Archive -Path $zipPath -DestinationPath $expandDir -Force

$srcDir = Join-Path $expandDir "WinDivert-$Version-A/x64"
foreach ($file in @("WinDivert.dll", "WinDivert64.sys")) {
    $src = Join-Path $srcDir $file
    if (-not (Test-Path $src)) { throw "发布包中缺少 $file" }
    Copy-Item -Path $src -Destination (Join-Path $OutDir $file) -Force
}

Write-Host "WinDivert $Version 已就绪：$OutDir"
