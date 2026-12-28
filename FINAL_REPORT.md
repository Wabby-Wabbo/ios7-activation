# FINAL 报告：项目为什么之前一直完成不了跳激活

最终状态：**iPhone 4 (iPhone3,1 / n90ap) + iOS 7.0.4 (11B554a)，
Windows 10 10.0.19045，2026-12-14 实测成功进入桌面。**

本文件记录最终可工作的配置、失败根因、验证证据，以及仍遗留的项。

---

## 1. 失败的根因（按引导链顺序）

### 1.1 limera1n 一直没有触发

触发点：向 DFU 写 2048 字节（`0x800`）并在传输中途取消，使 bootrom 的 DFU
堆状态异常。三种驱动在这台 Win10 上的行为：

| 驱动 | 0x800 写行为 | 结果 |
| --- | --- | --- |
| 2023 Apple 驱动（usbaapl64 1.67） | 控制传输**同步完成**，`CancelIo`/`CancelIoEx` 无法中止 | 触发点不存在 |
| WinUSB / libusb（Zadig） | 约 **2ms** 完成；取消太晚（10ms）或太早（0.5/1ms），payload 未执行 | 未触发 |
| **2017 旧 Apple 驱动（oem112，6.0.9999.69）** | 约 **16ms** 完成 → 10ms 超时 + `CancelIo` 正好落在数据阶段 | **触发成功** |

旧驱动下的另一个实现错误：控制 IOCTL `0x2200A0` 用了**两个独立缓冲区**。
libirecovery 用的是**同一缓冲区**作输入和输出；旧驱动会把 IN 响应写回输入
缓冲区。两个缓冲区时我们只拿到 8 字节头、没有数据，每次写都等满超时（约 2 秒），
漏洞自然不触发。改成同一缓冲区后：`GETSTATE → [8]`、`GETSTATUS → [0,50,0,0,8,0]`、
`0x800 写 completed_at=0.0157s`，10ms 触发写显示“超时/已取消（数据阶段被中止）”。

验证：上传**标记 iBSS**（把恢复模式串号里的 `CPID:` 改成 `XPID:`）后，设备串号出现
`XPID:8930 … SCEP:02 … IBFL:1B` —— 证明 limera1n payload 确实加载并执行了我们上传的 iBSS。

### 1.2 iBSS / iBEC 的模式与协议搞错

- iBSS 跑完后仍在 **DFU 模式（05AC:1227，串号 SCEP:02、IBFL:1B）**，不在恢复模式；
- iBEC 必须用 **DFU 协议**发（`0x21,1` 分块 + CRC + 结束通知）；
- 之前 iBSS 上传后一直等 1281 恢复模式，等到的是 NAND 里的正常 iBoot；iBEC 通过
  恢复协议发给了 iBoot，从未进入 iBSS，所以“传完不跳转”；
- iBEC 恢复模式里 `getenv boot-args` 不存在（stall），不能用来判断阶段；
- `bootx` 必须 `bRequest=1`；bootx 前的 `0x21,1` 会被 iBEC 拒绝（ignored）；
- IMG3 重新打包：保留模板每个 tag 的原始字节（含零填充）；头偏移 `0x04/0x08`
  更新、`0x0C` 保留原值。iBSS/iBEC 最终与 jar 成品逐字节一致
  （sha1 `378707ba…` / `836625c8…`）。

### 1.3 我们自己的 kernelcache / ramdisk 打包

- **IMG3 头偏移 `0x0C`（sigCheckArea）**：xpwntool 只更新 `0x04 fullSize`、`0x08 dataSize`，
  `0x0C` 保持原镜像值。我们曾把 `0x0C` 也改成新的 `fullSize-0x14`；iBSS/iBEC 长度
  没变所以看不出来，kernelcache/ramdisk 长度变化后 iBEC 拒绝加载（bootx 后停在恢复模式）。
  已修复。
- **kernelcache 的快速 LZSS 流**：我们自写的快速编码器输出流在我们的解码器下能还原、
  Adler-32 也匹配，但设备端拒绝；jar 的 xpwn 树压缩流被接受。差异在流尾部的解码行为
  （原 Apple 流在我们解码器下少 8 字节、jar 的流少 61 字节，说明设备端对尾部补零的
  处理与我们的端口不同）。**遗留**：当前用 `data/reference/kernelcache.release.n90`。
- **ramdisk 的 HFS+ catalog B 树**：重建出的 B 树头节点里的 **map 记录全是 0**，
  而 `freeNodes=0`（所有节点应为已用）。内核挂载后 `rc.boot` 第一条 `rm` 改 catalog
  时，B 树分配节点会把头节点当成空闲节点覆盖 → 内核崩溃、设备退回 NAND iOS。
  已改为按 MSB 在前标记 26 个已用节点，map 记录占满 3840 字节。**遗留**：本次激活
  用的是 `data/reference/058-1056-002.dmg`，修后的自建 ramdisk 尚未端到端复验。

### 1.4 Windows 正常模式的 usbmux 接口没有驱动（SSH 永远起不来）

- 2023 版 `appleusb.inf` 没有 iPhone 4 正常模式的 usbmux 接口（1297 的 MI_00，
  class `ff/50/43`）；设备管理器里“iPhone”是 **CM_PROB_FAILED_INSTALL**。
  Apple Mobile Device Service 枚举不到设备，usbmux 列表为空，即使 ramdisk 的
  sshd 已经在 22 端口监听，隧道也起不来。
- 2017 版 `usbaapl64`（`oem112.inf`）的 INF 有整设备的 `USB\VID_05ac&PID_1297`，
  可正确处理旧式 usbmux 接口。把 1297 切到 `oem112` 后 usbmux 立刻列出设备
  （ProductID 4759）。
- 结论：这台机器三个模式分别用不同驱动版本：
  **DFU 1227 = 2017、正常 1297（激活界面/ramdisk）= 2017、恢复 1281 = 默认 2023**。

### 1.5 usbmux / SSH 层

- Windows 的 Apple Mobile Device Service 要求新 usbmux 协议：
  **16 字节头** `<length, version=1, message=8, tag>` + XML plist；旧的 4 字节头会被
  直接重置连接。已在 `mux.py` 实现。
- **paramiko 5.1 删掉了旧 `ssh-rsa`（SHA-1）**：`RSAKey.HASHES` 里没有 `ssh-rsa`，
  `verify_ssh_sig` 直接返回 False，于是 OpenSSH 5.2p1 的合法主机签名报
  `Signature verification (ssh-rsa) failed.`。补上
  `RSAKey.HASHES["ssh-rsa"] = hashes.SHA1` 即可（不需要跳过校验）。
- `wait_for_ssh` 原来用 `id` 探测就绪；恢复 ramdisk 里没有 `/usr/bin/id`，连接其实
  成功却一直判为未就绪。改成 shell 内建 `echo ok`。

### 1.6 重启后停在恢复模式

hacktivate 成功后设备用 `/sbin/reboot_bak` 重启，但恢复环境留下的 `auto-boot=false`
让设备停在恢复模式。发送 `setenv auto-boot true` → `saveenv` → `reboot`，
31.8 秒后进入 Normal，即正常 iOS。

---

## 2. 最终可工作的配置

```
驱动：DFU 1227 = oem112(2017, 6.0.9999.69)；正常 1297 = oem112(2017)；
      恢复 1281 = 默认 2023 appleusb
镜像：iBSS/iBEC = Python 现场生成（与 jar 逐字节一致）；
      kernelcache/ramdisk = data/reference/（已验证）；
      DeviceTree = 原样；manifest = 原样
工具：ios7bypass/*.py + tools/switch_driver.bat + vendor/
```

验证记录（2026-12-14）：

1. 标记 iBSS 串号 `XPID:8930 … SCEP:02 … IBFL:1B`（limera1n 成功）；
2. iBEC 恢复模式 `CPID:8930 … IBFL:1A_SRNM:[5K116106A4S]`；
3. `bootx` 后设备进入 Normal，usbmux 列出设备；
4. `SSH ramdisk 已就绪：127.0.0.1:2022`（usbmux 转发 + OpenSSH 5.2p1 握手成功）；
5. `hacktivate`：
   - `已删除 /mnt1/Applications/Setup.app`
   - `已写入 /mnt2/…/com.apple.MobileGestalt.plist（CacheExtra.a6vjPkzcRjrsXmniFsm0dg=true）`
   - `校验通过：Setup.app 已移除，MobileGestalt 已打补丁`
   - `已发送重启命令：/sbin/reboot_bak`
6. `setenv auto-boot true` + `saveenv` + `reboot` → Normal → 用户确认正常进入桌面。

---

## 3. 仍遗留

1. **纯 Python 的 kernelcache 压缩**：快速 LZSS 流设备不接受，需实现设备可接受的
   流（xpwn 树压缩的高效实现，或找出尾部差异）；当前用参考镜像。
2. **纯 Python 的 ramdisk HFS**：B 树 map 已修，但未单独做完整引导复验；当前用参考镜像。
3. GUI/README 的“驱动”说明已改为 2017/2023 的组合与“切换 2017 Apple 驱动”按钮；
   若换机器需重新验证驱动版本。
