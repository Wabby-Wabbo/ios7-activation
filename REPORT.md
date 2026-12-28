# SSH.jar 逆向与“跳激活”方法分析

本文件记录 `SSH.jar`（3.6 MB）到底是干什么的、每个 native 方法对应什么、
以及为什么“删 Setup.app + 改 MobileGestalt”能让 iOS 7 设备跳过激活。

## 1. jar 的组成

```
Background.class   流程编排（线程、下载、解密、打补丁、注入 ssh、触发漏洞）
Device.class       设备表：ap 名（m68ap…k66ap）、产品 ID、armv6 / wtf 判断
DeviceProps.class  单个设备的静态属性
MobileDevice.class 监听 usbmux 的 DFU/Recovery 连接事件
Jsyringe.class     native 方法声明（jsyringeapi.dll / mux_redux.dll）
WebScraper.class   抓 The iPhone Wiki 固件页（jsoup）
gui.class / Test.class  Swing 界面与命令行选项（-t 测试、-f 抓 key）
res/              all_keys.plist、ssh.tar、nor*/kernel*/wtf 补丁、native/*.dll
```

版本字符串：`SSH ramdisk maker & loader, version 06-12-2013 git rev-04b-A`，
作者 msftguy，deVbug 修改以支持 iPhone3,2，iOS 7 补丁来自 winocm/opensn0w。

## 2. 主流程（Background.prepareRamdiskForDevice）

1. 从 `res/all_keys.plist` 取该 ap 的 IPSW 地址与密钥；
   iPhone4 (`n90ap`) 指向 **iOS 7.0.4 / 11B554a**，密钥是 32 字节（AES-256）：

   ```
   iBSSIV/iBSSKey, iBECIV/iBECKey, KernelcacheIV/KernelcacheKey,
   restoreiv/restorekey   ← ramdisk 的 IV/Key
   ```

2. 用 HTTP Range 从 IPSW（zip）里只取需要的成员：
   `Restore.plist`、`Firmware/dfu/iBSS.<ap>.RELEASE.dfu`、
   （iOS 5 才有 iBEC）、`DeviceTree.<ap>.img3`、`kernelcache.*`、`*.dmg`
   （User restore ramdisk）。
3. 每个 IMG3：AES 解密 DATA → 打补丁 → 用原文件当模板重新加密写回。
4. ramdisk 额外做 `add_ssh_to_ramdisk(dmg, ssh.tar, extend=1.05*len(tar))`：
   打开 DMG 里的 HFS+ 卷、**扩容 5%**、把 tar 里的文件/目录/符号链接写进
   catalog（这就是必须改 HFS+ 的原因）。
5. `Jsyringe.exploit()`（syringe/libpois0n）对 bootrom 打 limera1n/0x8900
   类漏洞，使设备接受未签名 iBSS；随后 `restore_bundle()` 通过 iTunes 的
   `iTunesMobileDevice` API 把 ramdisk/设备树/kernel 送进设备并引导。
6. `startMuxThread(lport=2022, iport=22)`（mux_redux）把本机 2022 转发到
   设备 22；sshd 由 ssh.tar 里的 `/etc/rc.boot` 启动。

## 3. 补丁文件（res/*.patch.json）

格式：`patternBytes` / `patchBytes` / `patchOffset` / 相似度。
iPhone4 + iOS 7 走的是：

| 目标 | 补丁文件 | 内容 |
| --- | --- | --- |
| iBSS | `nor7.ibss.patch.json` | 关签名校验（`00 20 18 60`） |
| iBEC | `nor7.ibec.patch.json` | 关签名校验 + BootArgs 条件 + 把 `rd=md0 nand-enable-reformat=1 -progress` 改成 `rd=md0 amfi=0xff …` |
| kernelcache | `kernel7.patch.json` | 签名/沙盒/调试开关等 11 处（opensn0w 同款） |

`fuzzy_patcher` 的匹配：把 pattern 与镜像逐字节 XOR 后查“相似度表”，
按离补丁点的距离加权；1.0 且唯一 → 应用；无精确匹配但 >80% → 应用。

## 4. ssh.tar 里有什么

`bin/bash`、`bin/ls`、`bin/mount.sh`、`sbin/sshd`、`usr/bin/scp`、
`usr/lib/libcrypto/libreadline/...`、`etc/ssh/*`（含主机密钥）、
`etc/rc.boot`、`var/root/.profile`。

`etc/rc.boot` 会 `mv /sbin/reboot /sbin/reboot_bak`、启动 sshd，然后跑
`/usr/local/bin/restored*`（原 ramdisk 的恢复流程）；`mount.sh` 负责把
`/dev/disk0s1s1`、`/dev/disk0s1s2` 挂到 `/mnt1`、`/mnt2`。

## 5. 为什么能跳过激活

激活由 `mobileactivationd` 决定，它读取 MobileGestalt 的
`CacheExtra` 字典。社区发现：写入

```
CacheExtra[a6vjPkzcRjrsXmniFsm0dg] = true
```

后，设备会按 `prod_fused`/`dev_fused` 路径走，直接认为“已激活”。
配合删除 `/Applications/Setup.app`（不再进入激活向导），重启后即进桌面。
这与 LIK 的 Hacktivation（换 lockdownd / 自定义固件）是两条不同路线。

## 6. 本项目做了什么

| jar 的 native 方法 | 本项目的 Python 对应 |
| --- | --- |
| `process_img3_file` | `ios7bypass/img3.py` + `aes.py` |
| `fuzzy_patch` | `ios7bypass/fuzzypatch.py`（含 numpy 加速路径） |
| `add_ssh_to_ramdisk` | `ios7bypass/hfs.py` + `dmg.py`（自建 HFS 的 B 树 map 已修；当前引导用 `data/reference` 参考镜像） |
| `startMuxThread` | `ios7bypass/mux.py`（usbmux + 端口转发） |
| `exploit` / `restore_bundle` | `ios7bypass/limera1n.py` + `usbdfu.py` + `boot.py`（2017 旧 Apple 驱动 + 10ms 取消；DFU 协议 iBSS/iBEC） |
| GUI 手工步骤 | `ios7bypass/gui.py` + `hacktivate.py`（自动引导 + 跳激活） |

**2026-12-14 最终状态**：以上全部在真机（iPhone3,1 / iOS 7.0.4 / Win10）验证通过，
手机已进入桌面。失败根因、完整引导链、驱动组合与遗留项见 `FINAL_REPORT.md`
与 `README.md`。

## 7. 已知限制 / 注意

- `all_keys.plist` 里的 iPhone4 固件是 7.0.4，Apple 旧地址可能已失效；
  需要自备对应 IPSW（GUI 里选本地文件）。
- 纯 Python 的 kernelcache 压缩流与自建 ramdisk 尚未被设备端接受；当前引导用
  `data/reference/` 下的已验证镜像（`prepare.build(..., use_reference=True)`）。
- 这台 Win10 需要分模式的驱动组合（DFU 1227/正常 1297 = 2017 旧版 usbaapl64，
  恢复 1281 = 默认 2023），见 `README.md` 第 2 节与 `tools/switch_driver.bat`。
- `mux.py` 用现代 usbmux 协议（16 字节头，plist）；`ssh.py` 已补 OpenSSH 5.2p1
  所需旧算法与 `ssh-rsa`/SHA-1 主机签名映射。
