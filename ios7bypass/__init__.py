"""纯 Python 实现的 iPhone 4 / iOS 7 "跳激活"（SSH）工具包。

本包按 msftguy 的 ssh-rd（SSH Ramdisk Maker & Loader，本目录 SSH.jar 即其
deVbug 修改版）的流程重写了各阶段：

  * img3 固件容器解析 / AES-128-CBC 解密与回写
  * fuzzy_patcher 的补丁引擎（iBSS / iBEC / kernelcache 的字节补丁）
  * IPSW 的 HTTP Range 增量下载与 Restore.plist 解析
  * DMG(UDIF) 容器读写 + HFS+ 卷内 tar 写入（把 ssh.tar 塞进 ramdisk）
  * usbmux 转发（把本机 2022 端口映射到设备 22 端口）
  * SSH 连接与 iOS 7 跳激活步骤

注意：A4（limera1n / 0x8940）bootrom 漏洞注入需要在 DFU 模式下发送 ARM
payload，这一步需要 USB 底层访问；本包不包含该 payload（见 README 的
“为什么没有 pwn 这一步”）。
"""

__version__ = "1.0.0"

from . import aes, img3, fuzzypatch  # noqa: F401
