# iPhone 4 / iOS 7 跳激活助手（纯 Python）— FINAL

把 `SSH.jar`（msftguy **ssh-rd**，deVbug 修改版）里“引导 SSH ramdisk + 手动改
文件”的整套流程，用 **Python + tkinter** 重写：limera1n → iBSS → iBEC →
恢复模式 → ramdisk/DeviceTree/kernelcache → bootx → SSH → 删 Setup.app →
改 MobileGestalt → 重启，全部由本程序完成。

> **最终状态（2026-12-14）**：在 iPhone 4（iPhone3,1 / n90ap，A4，CPID 8930）
> + iOS 7.0.4（11B554a）+ Windows 10（10.0.19045）上**实测通过**：
> 设备成功跳过激活，正常进入桌面。本 README 记录最终可工作的配置与用法。
>
> 本工具**不会解除 iCloud 绑定**，只是跳过激活界面；蜂窝信号、推送等 Apple
> 服务可能不可用。请只用于自己拥有的设备，风险自负。

---

## 1. 它解决什么问题

设备端跳激活的原理（社区通行做法）：

1. 删除 `/Applications/Setup.app` —— 不再进入“你好 → 激活”向导；
2. 在 `/private/var/mobile/Library/Caches/com.apple.MobileGestalt.plist` 的
   `CacheExtra` 字典里写入 `a6vjPkzcRjrsXmniFsm0dg = true` ——
   `mobileactivationd` 会认为设备已被激活，直接进桌面。

本程序把前置的引导链也一起做了（jar 的 `exploit` / `restore_bundle` 的 Python
对应实现），不再依赖 Java。

---

## 2. Windows 驱动要求（最关键的一步）

这台 Win10 上，iPhone 4 的三个 USB 模式需要**不同版本**的 Apple 驱动；装错会
分别导致 limera1n 不触发、或 SSH 隧道永远起不来：

| 模式 | VID:PID | 需要的驱动 | 原因 |
| --- | --- | --- | --- |
| DFU | 05AC:1227 | **2017 旧版 usbaapl64**（`oem112.inf`，6.0.9999.69） | limera1n 的 0x800 写要能被 10ms 超时 + CancelIo 在数据阶段中途取消；2023 驱动（1.67）会把控制传输同步完成，无法取消；WinUSB 下写约 2ms 就完成，取消太晚/太早都触发不了 |
| 正常 | 05AC:1297 | **2017 旧版 usbaapl64**（激活界面 / ramdisk 状态） | iPhone 4 的旧式 usbmux 接口（MI_00，class ff/50/43）只有旧版 usbaapl64 的 INF 有整设备匹配；2023 驱动下该接口 `CM_PROB_FAILED_INSTALL`，Apple Mobile Device Service 看不到设备，usbmux 列表为空、SSH 隧道起不来 |
| 恢复 | 05AC:1281 | 2023 版 appleusb（`oem111.inf`，538.x）或当前默认 | 恢复阶段用新的 `0x2201B6` bulk IOCTL；**不要在恢复模式里切旧驱动** |

### 怎么切驱动

GUI 里点 **“切换 2017 Apple 驱动”**，或双击/运行 `tools\switch_driver.bat`
（会自动请求管理员权限、弹 UAC，请点“是”）。它会执行
`force_old_apple_driver.py`（1227/1281/1282/1283 中**当前存在**的才切）和
`force_old_normal_driver.py`（1297），日志写到 `work\switch_driver.log`。

顺序：

1. 手机在**正常模式（激活界面）**时切一次 → 切 1297；
2. 手机进 **DFU** 后再切一次 → 切 1227；
3. **恢复模式 1281 不要切**；切完点“环境检查”，日志会逐项显示三个模式的驱动版本是否符合。

也可以手动（管理员 PowerShell / CMD）：

```bat
cd /d <本目录>
python tools\force_old_apple_driver.py
python tools\force_old_normal_driver.py
```

> 另一个坑（已修在程序里）：旧驱动的控制 IOCTL `0x2200A0` 必须把**同一个缓冲区**
> 同时作为输入和输出（与 libirecovery 一致），用两个独立缓冲区时旧驱动只返回
> 8 字节头、IN 数据丢失、每次写等满超时。

---

## 3. 完整引导链路（已在真机逐步验证）

```
DFU(1227, 2017驱动)  limera1n pwn（0x800 写 10ms 超时+CancelIo）
 → 用 DFU 协议发 iBSS（0x21,1 分块 + CRC + 结束通知）→ iBSS 启动
 → iBSS 的 DFU 模式(1227, 串号 SCEP:02、IBFL:1B)
 → 用 DFU 协议发 iBEC（不是恢复协议！）
 → iBEC 的恢复模式(1281, 串号 IBFL:1A + SRNM)
 → 恢复协议发 ramdisk → 发 "ramdisk" 命令
 → 发 DeviceTree → 发 "devicetree" 命令
 → 发 kernelcache → 发 0x21,1（iBEC 会拒绝，忽略）→ 发 "bootx"（bRequest=1）
 → 内核启动、挂载 ramdisk、/etc/rc.boot 启动 sshd
 → usbmux（16 字节头 <length,version=1,message=8,tag> + XML plist）转发 2022→22
 → SSH root/alpine（paramiko，已补 OpenSSH 5.2p1 的旧算法与 ssh-rsa/SHA-1）
 → mount.sh 挂载 /mnt1 /mnt2
 → 删除 /mnt1/Applications/Setup.app
 → 写 /mnt2/mobile/Library/Caches/com.apple.MobileGestalt.plist 的 CacheExtra 键
 → 校验 → /sbin/reboot_bak
 → 恢复模式里 setenv auto-boot true → saveenv → reboot → 正常进入系统
```

关键点（踩过的坑）：

- **iBSS 跑完仍在 DFU 模式（1227）**，iBEC 必须走 DFU 协议；之前等 1281 恢复模式、
  用恢复协议发 iBEC，永远跳不过去。
- `bootx` 必须 **bRequest=1**（0 会 stall）；bootx 前的 `0x21,1` 被 iBEC 拒绝，
  idevicerestore 也不检查它。
- iBEC 的恢复环境里没有 `getenv boot-args`，不能用来判断阶段；判断 iBSS 看串号
  `SCEP:02` / `IBFL:1B`。
- IMG3 头偏移 `0x0C`（sigCheckArea）在 xpwntool 里保持原值；我们曾改成新的
  `fullSize-0x14`，iBSS/iBEC 长度没变时看不出来，kernelcache/ramdisk 长度变了
  就会被 iBEC 拒绝（bootx 后停在恢复模式）。
- 重启后停在恢复模式是因为 `auto-boot=false`；`setenv auto-boot true` +
  `saveenv` + `reboot` 即可。

---

## 4. 使用

依赖已随项目放在 `vendor/`（paramiko 5.1.0 + cryptography + bcrypt + pynacl +
cffi 等），**不需要联网、不需要 pip**。

### 图形界面

双击 `启动GUI.bat`。首次进入界面时 paramiko 加载约 4~5 秒，属正常。
界面结构：连接设置 → 8 个步骤 → 日志 → 手动命令 → 常见问题。

推荐流程：

1. 首次点 **“切换 2017 Apple 驱动”**（正常模式切 1297 → 进 DFU 再切 1227；
   恢复模式 1281 不要切）；
2. 点 **“新手引导”**：选 IPSW → 进 DFU → 自动引导 SSH ramdisk → 连接 →
   挂载 → 删 Setup.app → 改 MobileGestalt → 校验 → 重启（重启后若仍停在
   恢复模式，用“手动命令”或恢复模式 `setenv auto-boot true; saveenv; reboot`）。
3. 也可以点 **“自动执行（逐步确认）”** 逐步执行/重试。

| 步骤 | 做什么 |
| --- | --- |
| 1. 环境与设备检查 | Python/paramiko/驱动版本/IPSW/DFU/端口 |
| 2. 启动 SSH ramdisk | 全 Python：limera1n → iBSS → iBEC → ramdisk（也可取消勾选“优先全 Python 引导”走 jar） |
| 3. 连接设备 SSH | 复用 127.0.0.1:2022，或自建 usbmux 转发 |
| 4. 挂载 | `mount.sh`，确认 `/mnt1`、`/mnt2` |
| 5. Setup.app | 检查并删除 `/mnt1/Applications/Setup.app` |
| 6. 改 plist | 先备份到 `backup/`，再写 `CacheExtra` 键 |
| 7. 校验 | Setup.app 没了、键为 true |
| 8. 重启 | `/sbin/reboot_bak`（ramdisk 的 rc.boot 已把 reboot 改名） |

### 命令行（调试/自动化）

```bat
cd /d <本目录>
set "PYTHONPATH=%CD%;%CD%\vendor"
py -m ios7bypass.gui
python tools\auto_continue.py     :: 等 DFU 后自动跑完全部步骤（WAIT_SECONDS 可调）
python tools\boot_jar_images.py   :: 用 data/reference 的参考镜像做一次完整引导
```

`auto_continue.py` 与 GUI 的“自动执行”走同一套 `boot.boot` / `ssh` /
`hacktivate`。设备需要在 DFU 模式。

---

## 5. 镜像生成与参考镜像

`prepare.py` 从本地 IPSW 生成：

- **iBSS / iBEC**：解密 → 打补丁 → 用原 IMG3 模板重新加密；与 jar 成品
  **逐字节一致**（iBSS sha1 `378707ba…`、iBEC `836625c8…`）。这部分纯 Python
  一直正常工作。
- **kernelcache / ramdisk**：`data/reference/` 下附带**已验证能被设备加载**的
  xpwntool 压缩 kernelcache 与 HFS ramdisk（`kernelcache.release.n90`、
  `058-1056-002.dmg`，来自同一 IPSW + 同一补丁 + 同一 ssh.tar）。`prepare.build`
  在 `use_reference=True`（GUI 默认）时直接用这两份参考镜像，其余文件照常生成。

为什么用参考镜像：Python 自写的**快速 LZSS 压缩流**（自洽、可被我们自己的解码器
解回）设备仍拒绝；自重建 catalog 的 **HFS+ 卷**也已修掉 B 树 map 记录全 0 的
问题，但未再做端到端复验。两份参考镜像让工具今天就能完整工作；纯 Python 的
kernelcache/ramdisk 生成代码仍保留在 `lzss.py`/`hfs.py` 中供继续完善。详见
`FINAL_REPORT.md`。

---

## 6. 目录结构

```
ios7_activation/
├─ 启动GUI.bat / 诊断环境.bat / 下载IPSW.bat
├─ config.json                上次选择的 IPSW 等
├─ vendor/                    依赖包（paramiko + cryptography + …）
├─ data/
│  ├─ all_keys.plist, ssh.tar, ipwndfu_shellcode.bin
│  ├─ nor*.patch.json / kernel*.patch.json / wtf.patch.json
│  └─ reference/              已验证的 kernelcache / ramdisk 参考镜像
├─ ios7bypass/
│  ├─ gui.py                  图形界面
│  ├─ limera1n.py             limera1n（Apple 2017 驱动 10ms+CancelIo；WinUSB 异步路径）
│  ├─ appleusb.py             Apple USB 驱动访问（0x2200A0 同一缓冲区）
│  ├─ usbdfu.py               DFU/恢复模式设备、send_buffer/CRC/命令
│  ├─ boot.py                 pwn→iBSS→iBEC→恢复→ramdisk→bootx→SSH 流程
│  ├─ mux.py                  usbmux 16 字节头 + 端口转发
│  ├─ ssh.py                  paramiko（旧算法 + ssh-rsa SHA-1 映射 + 兜底）
│  ├─ hacktivate.py           mount/删 Setup.app/改 MobileGestalt/校验/重启
│  ├─ ipsw.py, prepare.py     IPSW 读取、解密/补丁/注入
│  ├─ img3.py, aes.py, fuzzypatch.py
│  ├─ lzss.py                 complzss 解压/压缩（快速/树）
│  ├─ hfs.py, dmg.py          HFS+ 注入、UDIF
│  ├─ bootstrap.py, device.py, util.py
│  └─ __init__.py
├─ tools/
│  ├─ switch_driver.bat       切换 2017 驱动（自提权；GUI 按钮调用）
│  ├─ force_old_apple_driver.py / force_old_normal_driver.py
│  ├─ auto_continue.py / boot_jar_images.py
│  ├─ test_ibss_marker.py     标记 iBSS（串号 XPID）诊断 limera1n
│  ├─ diag_old_driver.py / ssh_debug.py / analyze_*.py
│  └─ vendor_deps.py / make_launchers.py
├─ tests/                     47 项离线测试
├─ work/                      生成的引导文件与日志
└─ backup/                    设备 MobileGestalt.plist 自动备份
```

---

## 7. 离线自测

```bat
cd /d <本目录>
set "PYTHONPATH=%CD%;%CD%\vendor"
py -m unittest discover -s tests -v
py -m ios7bypass.gui --selftest
```

47 项通过：AES/IMG3 加解密往返、fuzzy 补丁、DMG/HFS+ 往返、合成 IPSW 全链路、
DFU/recovery 报文与 CRC、usbmux、SSH 旧算法、limera1n 报文、跳激活流程
（模拟设备）、GUI 自检。

---

## 8. 已知限制

- 仅验证 **iPhone3,1 (n90ap) + iOS 7.0.4 (11B554a) + Windows 10**；
  其它机型/版本需要对应的补丁、密钥与参考镜像。
- Windows 驱动配置是本机特定组合（见第 2 节）；换机器/驱动版本后需重新验证。
- 不解除 iCloud 绑定；基带/蜂窝信号、推送等 Apple 服务可能不可用。
- 激活后设备正常模式会切到 MTP/照片接口，usbmux 列表可能为空；这不影响已激活
  的系统，只影响再次用 SSH 连接。
- 纯 Python 的 kernelcache 压缩与 ramdisk HFS 重建尚未被设备端接受（见第 5 节
  与 `FINAL_REPORT.md`）；当前引导使用 `data/reference/` 参考镜像。

---

## 9. 方法来源 / 致谢

- `SSH.jar`：msftguy **ssh-rd**（SSH Ramdisk Maker & Loader）deVbug 修改版；
  `res/*.patch.json`、`res/ssh.tar`、`res/all_keys.plist` 来自该 jar。
  上游：<https://github.com/msftguy/ssh-rd>。
- limera1n：libimobiledevice **idevicerestore**（`src/limera1n.c` /
  `src/limera1n_payload.h`，源自 geohot 的 limera1n / GreenPois0n Syringe），
  **LGPL-2.1**（`LICENSE-LGPL2.1.txt`）；早期参考过 axi0mX 的 **ipwndfu**
  （GPL-3.0，`LICENSE-GPL3.txt`）与 alfiecg24/limera1n-pwner 的 Python 移植。
- usbmux / lockdownd / DFU / recovery 协议：libimobiledevice、libirecovery、
  xpwn（`complzss`、`lzss`、`hfs`）的公开实现。
- 跳激活方法：删 Setup.app + MobileGestalt `CacheExtra` 键
  `a6vjPkzcRjrsXmniFsm0dg=true`（社区通行做法）。
