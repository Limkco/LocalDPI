# WinDivert 第三方声明

本项目运行时依赖 **WinDivert**（Windows Packet Divert），用于捕获与改写本机 TCP 80/443 流量。

- 项目主页：<https://github.com/basil00/WinDivert>（官网 <https://www.reqrypt.org/windivert.html>）
- 固定版本：**2.2.2-A**（发布包 `WinDivert-2.2.2-A.zip`）
- 发布包 SHA256：`63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15`
  （与 scoop 官方清单等多个独立来源交叉核对一致）
- 许可证：**LGPLv3 或 GPLv2 双许可，由使用方选择**（原文见 [LICENSE.txt](LICENSE.txt)）

## 二进制不入库

本仓库 **不包含** WinDivert 的任何二进制文件（`.dll` / `.sys`）。
二进制仅在 CI 打包（`.github/workflows/release.yml`）时由
`scripts/fetch-windivert.ps1` 从上述官方 GitHub Release 下载，
并在解压前强制校验 SHA256；校验失败即中止构建。

分发的 ZIP 产物中附带 `LICENSE.WinDivert.txt`（即本目录 LICENSE.txt 的副本）。
