# LocalDPI

**Windows 本地 DPI 干扰处理工具**：在本机捕获并按需变换出站流量（不依赖代理服务器、不修改系统 DNS、不安装系统服务），尽力提高浏览器访问不同网站的成功率。

> **定位与承诺边界**：这是一个“尽力而为”的本地干扰处理工具，**不承诺所有网站可访问**。
> DNS 污染、IP 封锁等网络层问题无法通过本工具解决，详见 [限制与风险](#限制与风险)。

---

## 快速上手

1. 在 GitHub Actions 的 **“Build Windows ZIP”** 工作流（手动触发）中构建，下载产物 `LocalDPI-win-x64-*.zip`。
2. 解压到任意目录，双击 `LocalDPI.exe`（应用清单会请求管理员权限，WinDivert 驱动加载需要）。
3. 点击 **“启动”**，看到“状态：运行中”后即可正常使用浏览器访问网站。
4. 点击 **“停止”** 即完全停止：所有 WinDivert 句柄关闭、驱动释放，网络恢复系统默认行为。

无需填写任何参数、无需指定浏览器或网站；策略按主机名自动选择、失败自动切换、成功自动学习（重启后恢复）。

### 界面说明

| 区域 | 内容 |
| --- | --- |
| 主区 | **启动 / 停止** 按钮与**状态**（包计数、成功/失败/切换次数、QUIC 状态） |
| 高级区 | 阻断 QUIC 开关（默认开，可关）、DNS 解析增强（默认开，可关，自定义 DoH/UDP 上游）、学习记录查看、学习记录清除 |

- 学习记录只保存 **主机名 + 策略 + 时间** 三项，存于 `%AppData%\LocalDPI\learning.json`，7 天过期自动回退。
- 运行日志在 `%AppData%\LocalDPI\log.txt`，**只记录事件、主机名与策略，不记录 URL、请求/响应内容等浏览内容**。

---

## 工作原理

```
浏览器 ──► TCP 80/443 出站 ──► WinDivert 捕获 ──► 策略引擎（按主机选档）──► 变换后放行
                ▲                                                          │
                └──────── 失败信号（RST/超时）◄── 入站包观察 ◄──────────────┘
                                     │
                          档位推进 + 成功后写入学习库（本地 JSON）
```

1. **捕获**：WinDivert（内核驱动，用户态 P/Invoke 调用 `WinDivert.dll`）在网络层拦截本机
   出/入站的 TCP 80/443 流量；另开一个 `DROP` 句柄直接丢弃出站 UDP 443（QUIC）。
2. **解析**：核心类库（跨平台、可单测）解析 IPv4/IPv6、TCP/UDP，从首数据包中提取
   TLS ClientHello 的 **SNI** 或明文 HTTP 的 **Host**，得到“主机名”。
3. **选档**：按主机名查状态机——新主机从**直连**开始；有未过期学习记录则直接用学到的档位。
4. **变换**：按档位对首数据包生成发送计划（分片/乱序/fake/改写），出站包经校验和重算后发出。
5. **信号与切换**：
   - 首数据后被 **RST** 或 **超时无响应** → 判定被干扰 → 切换到下一档（末尾回绕）；
   - 服务器返回数据 → 判定成功 → **记录该档位**到学习库；
   - SYN 阶段 RST/超时（多为 IP 封锁等）→ 只计数，无主机信息可学。
6. **持久化**：学习库原子写盘，重启恢复，过期（7 天）回退直连；GUI 可查看与清除。

### 策略档位

| 档位 | 手段 | 说明 |
| --- | --- | --- |
| `Direct` | 直连 | 基线，原样放行 |
| `SplitEarly` | ClientHello 分片（位置1） | 首字节单独成段，破坏 DPI 的流重组假设 |
| `SplitMid` | ClientHello 分片（位置2） | 载荷中点切分 |
| `SplitAfterSni` | ClientHello 分片（位置3） | 在 SNI 结束处切分（无 SNI 时回退中点） |
| `OutOfOrder` | 乱序发送 | 后半段先发、前半段后发，接收端按序号重组 |
| `SniCaseRandomize` | SNI 变换 | SNI 主机名大小写随机改写（长度不变，服务器语义不变） |
| `FakeBadChecksum` | fake 包 | 先发一份**校验和损坏**的重复段再发真包，干扰 DPI 状态机，端点会丢弃假包 |
| `FakeLowTtl` | fake 包 | 同上且 TTL=1（第一跳即过期，不到达服务器） |

明文 HTTP（80 端口）载荷使用同一套分片/乱序/fake/Host 大小写改写机制。

### QUIC（HTTP/3）阻断

- 默认开启：直接丢弃本机出站 UDP 443，浏览器自动回退到 TCP + TLS。
- **副作用**：HTTP/3 站点会走 TCP（首包可能略慢）；少数依赖 QUIC 的应用会受影响。
- 可在“高级”区随时关闭（运行中即时生效）。

### DNS 解析增强（抗污染）

- **默认开启**，预置上游 `https://1.1.1.1/dns-query`（Cloudflare DoH，IP 直连）；
  高级区可选 Google/Quad9/阿里/腾讯 DoH 或普通 UDP DNS（如 `8.8.8.8`），也可手动输入任意地址。
- **原理**：用 WinDivert 单独句柄拦截本机发出的 UDP 53 查询（不修改系统 DNS 设置），
  由本工具向自定义上游（DoH 优先）发起解析，把干净响应**回注**给查询进程；
  停止工具或关闭模块后句柄关闭，53 端口完全放行、恢复原状。
- **处理范围**：只处理 A/AAAA 常见类型（带缓存，TTL 上限 5 分钟、条目封顶）；
  其他类型（TXT/CNAME 等）透传原查询。每次解析记录 `域名→IP、上游、耗时`（`event=DnsQuery` 日志）。
- **失败回退——放行原查询（不是 SERVFAIL）**：上游超时（2.5 秒）或出错时把原查询放行走系统路径。
  理由：DNS 模块是增强件而非闸门，**可用性优先**——SERVFAIL 会让所有解析立即失败、页面全挂，
  还会在系统解析器缓存负面记录；放行后即使个别结果被污染，网络仍可用，且分片等其他策略仍可尝试。
- **事务与并发**：按报文事务 ID 对应响应（DoH 上游 ID 为 0 时回写原 ID），每个查询独立任务，
  并发安全；上游等待上限 2.5 秒，短于系统解析器默认等待，回退后仍来得及走系统路径。

### 安全边界

- **不改**系统 DNS、**不装**系统服务/开机项；驱动仅在“运行中”由 WinDivert 句柄持有，
  **停止即关闭全部句柄并释放驱动**。
- 不经过任何代理服务器，流量路径不变，只做本机包级变换。
- 日志不记录浏览内容（URL/请求体/响应体一概不记）。

---

## 构建与开发

```bash
# 依赖：.NET 8 SDK
dotnet build LocalDPI.sln -c Release          # 构建全部（含 WinForms GUI，Linux 上也可交叉编译）
dotnet run --project tests/LocalDPI.Tests -c Release   # 运行全部单元测试（零外部依赖的自持测试运行器）
```

- `src/LocalDPI.Core`：跨平台核心类库——包解析、SNI/Host 解析、校验和、策略计划、状态机、学习持久化。
- `src/LocalDPI.App`：WinForms 界面 + WinDivert P/Invoke + 捕获执行线程（仅 Windows）。
- `tests/LocalDPI.Tests`：单元测试（不依赖 xunit 等 NuGet 包，任何环境 `dotnet run` 即可跑）。
- 本地打包（Windows）：`./scripts/fetch-windivert.ps1` 下载并校验 WinDivert，
  再 `dotnet publish src/LocalDPI.App -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true`，
  把 `WinDivert.dll`、`WinDivert64.sys` 放到 exe 同目录。
- 发布体积：保持**自包含**单文件 + 单文件内置压缩、关闭 ReadyToRun，ZIP 约 65 MB。
  **不启用裁剪**（`PublishTrimmed=false`）：真机验证 full 裁剪启动即崩
  （`Control.SetAcceptDrops` TypeLoadException → 无主界面）、partial 裁剪控件销毁仍崩
  （`Interop.UiaCore` → 关窗连环弹窗）——WinForms 官方不支持裁剪（NETSDK1175），
  按“功能优先”回退；单文件压缩只压 bundle 不改 IL，无 GUI 风险。
- 应用图标：多尺寸 `.ico`（16/32/48/256，原创设计），源文件
  `src/LocalDPI.App/Assets/appicon.ico`（由 `scripts/gen_icon.py` 生成）经 `ApplicationIcon`
  嵌入 exe，打包时校验 PE 图标资源；窗口与任务栏显示同一图标。

### CI

- **CI**（push / PR）：Ubuntu + Windows 双平台 `dotnet build` + 运行全部单元测试。
- **Build Windows ZIP**（手动触发，`workflow_dispatch`）：Windows 上发布 win-x64 单文件，
  下载固定版本 WinDivert 并**校验 SHA256**，组装 ZIP 产物（附带 WinDivert 许可证）；
  上报 exe/发布目录/ZIP 体积，校验 ZIP 必需文件清单与 exe 内嵌图标资源。

WinDivert 二进制**不入库**；版本、哈希与许可证声明见
[`third_party/windivert/NOTICE.md`](third_party/windivert/NOTICE.md)
（LGPLv3 / GPLv2 双许可，由使用方选择）。

---

## 限制与风险

**无法解决的情况（文档明示，不承诺绕过）：**

1. **DNS 污染**：本工具不接触 DNS。若域名解析被污染（返回错误 IP），浏览器连不上正确地址——
   需要自行使用干净的 DNS（DoH/DoT 等）或其他专门工具。
2. **IP 封锁 / 目的地址不可达**：目标 IP 被封或链路不通时，任何包级变换都无效
   （表现为 SYN 超时或握手即 RST，工具只会计数，不会奇迹恢复）。
3. **账号级 / 服务端风控、TLS 指纹识别（JA3 等）**：本工具不伪装 TLS 指纹，不处理应用层风控。
4. **不承诺所有网站可访问**：DPI 设备与策略各异，部分站点在所有档位下仍可能失败；
   档位回绕会持续重试，但不保证成功。
5. **延迟分片（SplitDelay50/200/500）不承诺突破**：该档把 ClientHello 按 SNI 中点切开、
   第二段延迟 50/200/500ms 补发，利用干扰设备的跨段重组时限——**若对方按 TLS 指纹（JA3 等）
   或多特征识别，或重组时限足够长，延迟分片同样无效**（见第 3 条）。
   另外：SYN/IP 级封锁（连接都建立不了）任何包级手段均无效，需代理/VPN 类方案。

**其他注意：**

- **驱动与杀毒软件**：WinDivert 是内核驱动，杀软/EDR 可能拦截；请自行评估信任。
- **驱动占用与退出清理**：WinDivert 驱动加载后不会随句柄关闭自动卸载（官方文档化行为）。
  本程序在正常退出时会先关闭全部句柄，再检测是否有其他程序在使用 WinDivert：
  没有则停止驱动服务并等待其真正停止（此时 `WinDivert64.sys` 可立即删除/移动），
  有则只关闭自身句柄并在日志说明；下次启动时也会清理上次异常退出的残留。
  任务管理器强制结束或崩溃时无法执行清理——届时可重新打开本程序、
  或管理员运行 `sc stop WinDivert`、或重启系统。
- **QUIC 阻断副作用**：见上文；不需要时请在高级区关闭。
- **DNS 模块边界**：只解决「查询结果被污染」这一层；上游 DoH 端点本身被墙/被劫持时按上述策略回退放行原查询（可能拿到污染结果）；SYN/IP 级封锁与 TLS 指纹识别不在 DNS 模块能力范围内（见上文不承诺声明）。
- **性能**：所有 80/443 流量经用户态队列，高负载下有轻微开销。
- **加密流量之外**：仅对首数据包（ClientHello / HTTP 请求行）做变换，不修改后续载荷。
- **合法性**：请在你有权管理的网络与设备上使用，遵守当地法律与服务条款。

### 已验证 / 未验证状态

| 项 | 状态 |
| --- | --- |
| 核心类库单元测试（解析/校验和/SNI/Host/分片/乱序/fake/SNI 改写/状态机/学习持久化） | ✅ CI（Ubuntu + Windows）实际运行通过 |
| 解决方案整体构建（含 WinForms GUI 交叉编译） | ✅ CI 构建通过 |
| win-x64 单文件发布 + WinDivert 下载校验 + ZIP 组装 | ✅ CI 工作流构建通过 |
| Windows 真机运行（驱动加载、抓包、浏览器实测、QUIC 阻断生效） | ⚠️ **未在本仓库开发环境中实测**，需在 Windows 10/11 上人工验证 |
| 对真实 DPI 设备的绕过效果 | ⚠️ **未实测**，因网络环境而异，不作承诺 |

---

## 许可证

- 本仓库自有代码：见仓库 LICENSE（如未标注即保留所有权利）。
- WinDivert：LGPLv3 / GPLv2 双许可（© Basil，原文见 `third_party/windivert/LICENSE.txt`）。
