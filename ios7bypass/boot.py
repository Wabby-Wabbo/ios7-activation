"""从 DFU 引导到“SSH ramdisk 就绪”的全 Python 流程。

iPhone 4（A4）的实际链路（已在这台机器上逐步验证）：

    limera1n（DFU）
      → 用 DFU 协议发 iBSS（iBSS 由 limera1n payload 的 usb_wait_for_image 接收）
      → 设备重新枚举为 **iBSS 的 DFU 模式**（仍是 05AC:1227，串号 SCEP:02）
      → 用 DFU 协议发 iBEC（finish 通知后 iBSS 跳入 iBEC）
      → 设备重新枚举为 **iBEC 的恢复模式**（05AC:1281，串号 IBFL:1A、带 SRNM）
      → 恢复协议发 ramdisk → ramdisk 命令
      → 恢复协议发 DeviceTree → devicetree 命令
      → 恢复协议发 kernelcache → 0x21,1 → bootx（bRequest=1）
      → 内核启动、挂载 ramdisk，等 SSH banner

要点：
* iBSS 不暴露恢复模式，iBEC 必须走 DFU 协议；之前用恢复协议发 iBEC 永远无效。
* iBEC 的恢复模式里 ``getenv boot-args`` 不存在（会 stall），不要用作阶段判断。
* ``bootx`` 必须 bRequest=1（bRequest=0 会 stall）。
* bootx 前那个 0x21,1 会被 iBEC 拒绝，idevicerestore 也不检查它，忽略即可。
* 不要发 ``setenv boot-args``：iBEC 的补丁已把默认 boot-args 改成
  ``rd=md0 amfi=0xff``。
"""

from __future__ import annotations

import socket
import time

from . import device, limera1n, mux, usbdfu


class BootError(Exception):
    pass


def _ibss_dfu_present() -> bool:
    """iBSS 的 DFU 模式：PID 1227 且 PnP 串号里是 SCEP:02（bootrom 是 SCEP:01）。"""
    try:
        mode, devices = device.detect_mode()
    except Exception:  # noqa: BLE001
        return False
    if mode != "DFU":
        return False
    return any("SCEP:02" in str(item.get("device_id", "")) for item in devices)


def _finish_from_recovery(prepared: dict, log, local_port: int, device_port: int,
                          timeout: float) -> None:
    log.important("等待 iBEC 恢复模式 ...")
    try:
        recovery = usbdfu.wait_recovery(timeout=90)
    except usbdfu.UsbError as exc:
        raise BootError(
            "没有等到 iBEC 恢复模式（05AC:1281）。常见原因：\n"
            "  · iBEC 没有加载（iBSS/iBEC 签名或补丁问题）；\n"
            "  · iBEC 起来后空闲超时重启了。\n"
            "请重新进 DFU 再试；若反复失败，把日志发我。") from exc

    log.important("上传 ramdisk / DeviceTree / kernelcache ...")
    try:
        with open(prepared["ramdisk"], "rb") as fp:
            recovery.send_file(fp.read(), log=log, label="ramdisk")
        time.sleep(0.5)
        for attempt in range(3):
            try:
                recovery.send_command("ramdisk")
                break
            except Exception:  # noqa: BLE001
                if attempt == 2:
                    raise
                time.sleep(1.0)
        with open(prepared["devicetree"], "rb") as fp:
            recovery.send_file(fp.read(), log=log, label="DeviceTree")
        recovery.send_command("devicetree")
        with open(prepared["kernelcache"], "rb") as fp:
            recovery.send_file(fp.read(), log=log, label="kernelcache")
        # idevicerestore 在这里发一个 0x21,1（空 DNLOAD）但不检查返回值；
        # iBEC 的恢复接口通常会拒绝它，忽略即可。
        try:
            recovery.ctrl(0x21, 1, 0, 0, b"", 5000)
        except Exception:  # noqa: BLE001
            log.trace("bootx 前的 0x21,1 被设备拒绝（忽略，继续 bootx）")
        recovery.send_command("bootx", breq=1)
    finally:
        recovery.close()

    log.important("启动并等待 SSH 隧道 ...")
    forwarder = mux.PortForwarder(local_port=local_port, device_port=device_port)
    try:
        forwarder.start()
    except Exception as exc:  # noqa: BLE001
        raise BootError(f"启动 usbmux 转发失败：{exc}") from exc
    deadline = time.time() + timeout
    while time.time() < deadline:
        if _ssh_banner(local_port):
            log.success(f"SSH ramdisk 已就绪：127.0.0.1:{local_port}")
            return
        time.sleep(2)
    forwarder.stop()
    raise BootError(
        f"等待 {local_port} 的 SSH banner 超时。可能原因：kernel 没起来（bootargs/补丁不匹配）、"
        "ramdisk 注入后的 HFS+ 卷不能被挂载、或 usbmux 没起来。")


def _ssh_banner(port: int, timeout: float = 3.0) -> bool:
    """本机转发端口上能收到 SSH banner 才算真正就绪（端口监听本身不代表设备已启动）。"""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            data = sock.recv(64)
            return data.startswith(b"SSH-")
    except OSError:
        return False


def boot_from_recovery(prepared: dict, log, local_port: int = 2022,
                       device_port: int = 22, timeout: float = 300) -> None:
    """设备已经在 iBEC 的恢复模式时，直接从上传 ramdisk 开始。"""
    _finish_from_recovery(prepared, log, local_port, device_port, timeout)


def boot(prepared: dict, log, local_port: int = 2022, device_port: int = 22,
         timeout: float = 300) -> None:
    """pwn → iBSS →（iBSS 的 DFU）iBEC → iBEC 恢复模式 → ramdisk → bootx → SSH。"""
    if usbdfu.recovery_present():
        raise BootError(
            "设备当前在恢复模式（05AC:1281），不是 DFU。恢复模式里运行的是正常 iBoot，"
            "无法加载修改过的 ramdisk。\n"
            "请按住 Home+Power 约 10 秒关机，重新进入 DFU（黑屏）后再试本步。")

    log.important("1/5 注入 limera1n ...")
    limera1n.pwn(log=log)

    log.important("2/5 用 DFU 协议上传 iBSS ...")
    try:
        dfu = usbdfu.wait_dfu(timeout=15)
    except usbdfu.UsbError as exc:
        raise BootError(
            "limera1n 之后设备没有回到 DFU 状态（05AC:1227）。\n"
            "请拔掉 USB 重新进入 DFU；如果反复这样，把日志发我。") from exc
    try:
        with open(prepared["ibss"], "rb") as fp:
            dfu.send_buffer(fp.read(), log=log, label="iBSS")
    finally:
        dfu.close()

    log.important("3/5 等 iBSS 的 DFU 模式，再用 DFU 协议上传 iBEC ...")
    deadline = time.time() + 30
    while time.time() < deadline and not _ibss_dfu_present():
        time.sleep(0.5)
    if not _ibss_dfu_present():
        raise BootError(
            "iBSS 上传后没有看到 iBSS 的 DFU 模式（串号 SCEP:02）。常见原因：\n"
            "  · iBSS 没有被 payload 接受（CRC/镜像问题）；\n"
            "  · limera1n 没有触发。\n"
            "请重新进 DFU 再试。")
    try:
        dfu = usbdfu.wait_dfu(timeout=10)
    except usbdfu.UsbError as exc:
        raise BootError("iBSS 的 DFU 模式没有打开成功。") from exc
    try:
        with open(prepared["ibec"], "rb") as fp:
            dfu.send_buffer(fp.read(), log=log, label="iBEC")
    finally:
        dfu.close()

    log.important("4/5 等待 iBEC 恢复模式（05AC:1281）...")
    _finish_from_recovery(prepared, log, local_port, device_port, timeout)
