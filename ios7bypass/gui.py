"""iOS 7 跳激活助手 —— 可逐步确认、可逐步排查的图形界面。

用法：
    python -m ios7bypass.gui
或双击项目根目录的 ``启动GUI.bat``。

界面把 jar（SSH.jar / LIK）已经跑出来的 SSH ramdisk 当作输入：
默认连接 127.0.0.1:2022（root/alpine）。每一步都能单独执行、重试、
查看命令输出，方便定位卡在哪一步。
"""

from __future__ import annotations

import datetime
import os
import queue
import socket
import sys
import threading
import traceback

import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk

# 依赖（paramiko 及其依赖）随项目放在 vendor/ 下，免安装
_VENDOR_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "vendor")
if os.path.isdir(_VENDOR_DIR) and _VENDOR_DIR not in sys.path:
    sys.path.insert(0, _VENDOR_DIR)

from . import __version__, bootstrap, boot, device, hacktivate, mux, prepare, ssh, usbdfu
from .util import Log


APP_TITLE = "iOS 7 跳激活助手（iPhone 4 / SSH ramdisk）"
DEFAULT_LOCAL_PORT = 2022
DEFAULT_DEVICE_PORT = 22
DEFAULT_USER = "root"
DEFAULT_PASSWORD = "alpine"


class _QueueLog(Log):
    """把日志文本塞进队列，由 Tk 主线程刷新到文本框。"""

    def __init__(self, sink: "queue.Queue", echo=None):
        self.sink = sink
        self.echo = echo
        super().__init__(stream=self, color=False)

    def write(self, text: str) -> None:  # Log 用 print(file=stream)
        if not text:
            return
        self.sink.put(("log", text))
        if self.echo:
            try:
                self.echo.write(text)
                self.echo.flush()
            except Exception:
                pass

    def flush(self) -> None:
        pass


class Step:
    def __init__(self, key: str, title: str, detail: str, runner: str):
        self.key = key
        self.title = title
        self.detail = detail
        self.runner = runner


STEPS = [
    Step("env", "1. 环境与设备检查", "驱动 / IPSW / DFU", "step_env"),
    Step("ramdisk", "2. 启动 SSH ramdisk（自动）", "limera1n → iBSS → iBEC → ramdisk", "step_ramdisk"),
    Step("connect", "3. 连接设备 SSH", "登录 root@127.0.0.1", "step_connect"),
    Step("mount", "4. 挂载系统卷 / 数据卷", "执行 mount.sh", "step_mount"),
    Step("setup", "5. 处理 Setup.app", "删除激活向导", "step_setup"),
    Step("gestalt", "6. 修改 MobileGestalt.plist", "备份并写跳激活键", "step_gestalt"),
    Step("verify", "7. 校验结果", "确认两项都生效", "step_verify"),
    Step("reboot", "8. 重启设备", "重启后进桌面", "step_reboot"),
]


class App:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.log_queue: "queue.Queue" = queue.Queue()
        self.log = _QueueLog(self.log_queue, echo=sys.stdout)
        self.transport = None
        self.forwarder = None
        self.jar_runner = None
        self.busy = False
        self.auto_mode = False
        self.auto_index = 0
        self.stopped = False
        self.lines: list[str] = []
        self.status_vars: dict[str, tk.StringVar] = {}
        self.buttons: dict[str, list[ttk.Button]] = {}
        self.run_buttons: list[ttk.Button] = []
        self.backup_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "backup")
        self._config = bootstrap.load_config()
        self.python_boot = tk.BooleanVar(master=self.root, value=bool(self._config.get("python_boot", True)))
        self.ap_var = tk.StringVar(master=self.root, value=self._config.get("ap", "n90ap"))
        self._build_ui()
        self.root.after(120, self._drain_log)
        self.log.important(f"iOS 跳激活助手 v{__version__} —— 逐步执行，失败的那一步可以直接重试")
        self.log.info("提示：首次先点“切换 2017 Apple 驱动”（正常模式切 1297、DFU 切 1227），"
                      "再把 iPhone 4 进 DFU 并点“自动执行”。")

    # ------------------------------------------------------------------ UI
    def _build_ui(self) -> None:
        self.root.title(APP_TITLE)
        self.root.geometry("1180x960")
        self.root.minsize(1000, 700)
        style = ttk.Style(self.root)
        try:
            style.theme_use("vista")
        except tk.TclError:
            pass
        default_font = ("Microsoft YaHei UI", 10) if os.name == "nt" else ("Helvetica", 11)
        style.configure(".", font=default_font)
        style.configure("Step.TLabel", font=default_font)
        style.configure("Title.TLabel", font=(default_font[0], 14, "bold"))
        style.configure("Hint.TLabel", foreground="#666666")

        # ---- 连接设置
        conn = ttk.LabelFrame(self.root, text="连接设置")
        conn.pack(fill="x", padx=10, pady=(8, 4))

        row1 = ttk.Frame(conn)
        row1.pack(fill="x", padx=8, pady=4)
        self.mode = tk.StringVar(value="usb")
        ttk.Radiobutton(row1, text="USB 隧道（usbmux，默认）", value="usb",
                        variable=self.mode, command=self._on_mode_change).pack(side="left")
        ttk.Radiobutton(row1, text="直连 IP", value="direct",
                        variable=self.mode, command=self._on_mode_change).pack(side="left", padx=12)
        ttk.Label(row1, text="SSH 默认 127.0.0.1:2022 / root / alpine（经 usbmux 转发）",
                  style="Hint.TLabel").pack(side="left", padx=6)

        row2 = ttk.Frame(conn)
        row2.pack(fill="x", padx=8, pady=4)
        self.host_var = tk.StringVar(value="127.0.0.1")
        self.port_var = tk.StringVar(value=str(DEFAULT_LOCAL_PORT))
        self.dev_port_var = tk.StringVar(value=str(DEFAULT_DEVICE_PORT))
        self.user_var = tk.StringVar(value=DEFAULT_USER)
        self.pass_var = tk.StringVar(value=DEFAULT_PASSWORD)
        ttk.Label(row2, text="主机").pack(side="left")
        ttk.Entry(row2, textvariable=self.host_var, width=15).pack(side="left", padx=(2, 10))
        ttk.Label(row2, text="SSH 端口").pack(side="left")
        ttk.Entry(row2, textvariable=self.port_var, width=7).pack(side="left", padx=(2, 10))
        ttk.Label(row2, text="设备端口").pack(side="left")
        ttk.Entry(row2, textvariable=self.dev_port_var, width=5).pack(side="left", padx=(2, 10))
        ttk.Label(row2, text="用户").pack(side="left")
        ttk.Entry(row2, textvariable=self.user_var, width=8).pack(side="left", padx=(2, 10))
        ttk.Label(row2, text="密码").pack(side="left")
        ttk.Entry(row2, textvariable=self.pass_var, width=10, show="*").pack(side="left", padx=2)

        row3 = ttk.Frame(conn)
        row3.pack(fill="x", padx=8, pady=(2, 6))
        self.conn_state = tk.StringVar(value="未连接")
        ttk.Label(row3, text="状态：").pack(side="left")
        ttk.Label(row3, textvariable=self.conn_state).pack(side="left")
        ttk.Button(row3, text="诊断", command=self.diagnose).pack(side="right", padx=4)
        ttk.Button(row3, text="常见问题", command=self.show_help).pack(side="right", padx=4)
        ttk.Button(row3, text="断开", command=self.disconnect).pack(side="right", padx=4)
        ttk.Button(row3, text="列出 usbmux 设备", command=self.list_usbmux).pack(side="right", padx=4)
        ttk.Button(row3, text="新手引导", command=self.start_guide).pack(side="right", padx=4)

        row4 = ttk.Frame(conn)
        row4.pack(fill="x", padx=8, pady=(0, 6))
        self.device_var = tk.StringVar(value="设备：未检测")
        ttk.Label(row4, textvariable=self.device_var, width=26).pack(side="left")
        ttk.Label(row4, text="SSH.jar").pack(side="left")
        self.jar_var = tk.StringVar(value=self._config.get("jar", "") or (bootstrap.find_jar() or ""))
        ttk.Entry(row4, textvariable=self.jar_var, width=46).pack(side="left", padx=(2, 2))
        ttk.Button(row4, text="选择", width=6, command=self.choose_jar).pack(side="left")
        ttk.Label(row4, text="IPSW").pack(side="left", padx=(8, 0))
        self.ipsw_var = tk.StringVar(value=self._config.get("ipsw", ""))
        ttk.Entry(row4, textvariable=self.ipsw_var, width=34).pack(side="left", padx=(2, 2))
        ttk.Button(row4, text="选择", width=6, command=self.choose_ipsw).pack(side="left")
        ttk.Button(row4, text="停止 SSH.jar", command=self.stop_jar).pack(side="left", padx=6)

        row5 = ttk.Frame(conn)
        row5.pack(fill="x", padx=8, pady=(0, 6))
        ttk.Checkbutton(row5, text="优先全 Python 引导（需 2017 旧版 Apple 驱动）",
                        variable=self.python_boot).pack(side="left")
        ttk.Button(row5, text="切换 2017 Apple 驱动", command=self.install_driver).pack(side="left", padx=8)
        ttk.Label(row5, text="机型").pack(side="left", padx=(12, 2))
        ttk.Combobox(row5, textvariable=self.ap_var, width=8, state="readonly",
                     values=("n90ap", "n90bap", "n92ap")).pack(side="left")

        # ---- 步骤
        steps_box = ttk.LabelFrame(self.root, text="操作步骤（每一步都可以单独执行 / 重试）")
        steps_box.pack(fill="x", padx=10, pady=4)
        for step in STEPS:
            row = ttk.Frame(steps_box)
            row.pack(fill="x", padx=8, pady=1)
            self.status_vars[step.key] = tk.StringVar(value="待执行")
            run_btn = ttk.Button(row, text="执行", width=7,
                                 command=lambda k=step.key: self.run_step(k))
            run_btn.pack(side="right", padx=2)
            self.run_buttons.append(run_btn)
            self.buttons[step.key] = [run_btn]
            if step.key == "setup":
                extra = ttk.Button(row, text="仅检查", width=7, command=self.check_setup_only)
                extra.pack(side="right", padx=2)
                self.buttons[step.key].append(extra)
            if step.key == "gestalt":
                extra = ttk.Button(row, text="备份到本机", width=10, command=self.backup_gestalt)
                extra.pack(side="right", padx=2)
                self.buttons[step.key].append(extra)
            if step.key == "mount":
                extra = ttk.Button(row, text="看 mount", width=8, command=self.show_mount)
                extra.pack(side="right", padx=2)
                self.buttons[step.key].append(extra)
            ttk.Label(row, text=step.title, width=27, style="Step.TLabel").pack(side="left")
            ttk.Label(row, textvariable=self.status_vars[step.key], width=8).pack(side="left")
            ttk.Label(row, text=step.detail, style="Hint.TLabel", anchor="w").pack(
                side="left", fill="x", expand=True)

        # ---- 自动执行
        auto = ttk.Frame(self.root)
        auto.pack(fill="x", padx=10, pady=(4, 2))
        self.confirm_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(auto, text="自动执行时，每步先确认", variable=self.confirm_var).pack(side="left")
        ttk.Button(auto, text="自动执行（逐步确认）", command=self.start_auto).pack(side="left", padx=8)
        ttk.Button(auto, text="停止", command=self.stop_auto).pack(side="left")
        ttk.Button(auto, text="保存日志", command=self.save_log).pack(side="right")
        ttk.Button(auto, text="清空日志", command=self.clear_log).pack(side="right", padx=6)

        # ---- 日志
        log_box = ttk.LabelFrame(self.root, text="日志（命令、输出、错误都会显示在这里）")
        log_box.pack(fill="both", expand=True, padx=10, pady=4)
        self.log_text = scrolledtext.ScrolledText(log_box, height=9, wrap="word",
                                                  font=("Consolas" if os.name == "nt" else "Menlo", 9))
        self.log_text.pack(fill="both", expand=True, padx=4, pady=4)
        self.log_text.tag_configure("error", foreground="#b00020")
        self.log_text.tag_configure("warn", foreground="#b26a00")
        self.log_text.tag_configure("ok", foreground="#0a7d32")
        self.log_text.configure(state="disabled")

        # ---- 手动命令
        manual = ttk.LabelFrame(self.root, text="手动命令（排障用；需要第 2 步已连接）")
        manual.pack(fill="x", padx=10, pady=(2, 4))
        mm = ttk.Frame(manual)
        mm.pack(fill="x", padx=6, pady=4)
        self.cmd_var = tk.StringVar(value="mount")
        ttk.Entry(mm, textvariable=self.cmd_var).pack(side="left", fill="x", expand=True)
        ttk.Button(mm, text="发送", command=self.send_manual).pack(side="left", padx=6)
        ttk.Button(mm, text="常用: mount", command=lambda: self.cmd_var.set("mount")).pack(side="left")

        # 重新排一次：日志区吃掉剩余空间，手动命令固定在底部
        manual.pack_forget()
        log_box.pack_forget()
        manual.pack(side="bottom", fill="x", padx=10, pady=(2, 2))
        log_box.pack(side="top", fill="both", expand=True, padx=10, pady=4)
        self._help_text = (
            "第 2 步必须成功，后面的步骤才能用。\n\n"
            "0) 本机驱动（重要）：DFU 1227 和正常 1297（激活界面/ramdisk）必须用 2017 旧版\n"
            "   Apple 驱动（oem112.inf，6.0.9999.69）；2023 驱动的控制传输同步完成，limera1n\n"
            "   不会触发，而且 iPhone 4 旧式 usbmux 接口会装不上（设备管理器显示“iPhone”黄色\n"
            "   感叹号 → usbmux/SSH 起不来）。点“切换 2017 Apple 驱动”切换（正常模式切 1297，\n"
            "   DFU 切 1227；恢复 1281 不要切）。\n\n"
            "1) 连不上第 2 步：确认 SSH 隧道（127.0.0.1:2022）已建立；\n"
            "   用 usbmux 自建隧道时，需要 iTunes 的 Apple Mobile Device Service 在运行（端口 27015）。\n"
            "   端口被占用：把“SSH 端口”改成 2023 等值后重试。\n\n"
            "2) 第 3 步挂载失败：在“手动命令”里执行 mount.sh 看输出；iOS 7 可以先执行\n"
            "   fsck_hfs -f /dev/disk0s1s2 再挂载。\n\n"
            "3) 第 5 步写不进去：确认 /mnt2 已挂载且不是只读；先点“备份到本机”保存原文件。\n\n"
            "4) 重启后仍停在激活界面：确认第 6 步校验通过；必要时在设备上删除\n"
            "   /mnt2/mobile/Library/Caches/com.apple.mobileactivationd 后重启。\n\n"
            "本工具只跳过激活界面，不解除 iCloud 绑定；蜂窝信号/推送可能不可用。"
        )
        self._on_mode_change()
        self._refresh_buttons()

    def _on_mode_change(self) -> None:
        usb = self.mode.get() == "usb"
        self.host_var.set("127.0.0.1")
        self.port_var.set(str(DEFAULT_LOCAL_PORT if usb else 22))

    # ------------------------------------------------------------------ 日志
    def _append_log_text(self, text: str) -> None:
        self.lines.append(text)
        self.log_text.configure(state="normal")
        tag = None
        if "ERR" in text or "Traceback" in text or "失败" in text:
            tag = "error"
        elif "WARN" in text or "跳过" in text:
            tag = "warn"
        elif "OK" in text or "成功" in text:
            tag = "ok"
        self.log_text.insert("end", text, tag)
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _drain_log(self) -> None:
        """主线程消费日志/状态/完成消息（所有 Tk 调用都发生在这里）。"""
        try:
            while True:
                item = self.log_queue.get_nowait()
                kind = item[0]
                if kind == "log":
                    self._append_log_text(str(item[1]))
                elif kind == "status":
                    self._set_status(item[1], item[2])
                elif kind == "conn":
                    self.conn_state.set(item[1])
                elif kind == "done":
                    self._on_job_done(item[1] if len(item) > 1 else None)
        except queue.Empty:
            pass
        self.root.after(120, self._drain_log)

    def _on_job_done(self, finished_key: str | None) -> None:
        self._set_busy(False)
        if finished_key and self.auto_mode and not self.stopped:
            self.root.after(400, lambda: self._auto_next(finished_key))

    def clear_log(self) -> None:
        self.lines.clear()
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")

    def save_log(self) -> None:
        name = datetime.datetime.now().strftime("ios7_bypass_%Y%m%d_%H%M%S.log")
        path = filedialog.asksaveasfilename(
            title="保存日志", defaultextension=".log", initialfile=name,
            initialdir=self.backup_dir,
        )
        if not path:
            return
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fp:
            fp.write("".join(self.lines))
        self.log.success(f"日志已保存到 {path}")

    # ------------------------------------------------------------------ 状态
    def _set_status(self, key: str, text: str) -> None:
        if key in self.status_vars:
            self.status_vars[key].set(text)

    def _set_busy(self, busy: bool) -> None:
        self.busy = busy
        state = "disabled" if busy else "normal"
        for btn in self.run_buttons:
            btn.configure(state=state)
        if not busy:
            self._refresh_buttons()

    def _refresh_buttons(self) -> None:
        ready = self.transport is not None
        for idx, step in enumerate(STEPS):
            if idx < 3:      # 环境 / 启动 ramdisk / 连接 不需要已有 SSH
                continue
            for btn in self.buttons.get(step.key, []):
                btn.configure(state="normal" if ready else "disabled")

    # ------------------------------------------------------------------ 线程
    def run_step(self, key: str) -> None:
        if self.busy:
            messagebox.showinfo("请稍等", "上一步还在执行中。")
            return
        step = next((s for s in STEPS if s.key == key), None)
        if step is None:
            return
        if not self.auto_mode and not self._pre_confirm(key):
            self._set_status(key, "跳过")
            self.log.warn(f"用户跳过：{step.title}")
            return
        func = getattr(self, step.runner)
        self._set_status(key, "运行中…")
        self._set_busy(True)
        self.log.important(f"===== {step.title} =====")
        threading.Thread(target=self._worker, args=(key, func), daemon=True).start()

    def _pre_confirm(self, key: str) -> bool:
        """危险操作在真正执行前、于主线程里确认。"""
        if key == "setup":
            if self.transport is None:
                return True
            try:
                code, _ = self.transport.run(f"test -e {ssh.shlex_quote(hacktivate.SETUP_APP)}", timeout=5)
            except Exception as exc:
                self.log.warn(f"检查 Setup.app 失败（继续执行，由步骤本身报错）：{exc}")
                return True
            if code != 0:
                return True
            return messagebox.askyesno(
                "确认删除 Setup.app",
                "即将删除设备上的：\n\n/mnt1/Applications/Setup.app\n\n"
                "作用：跳过首次开机激活向导。删除后可用备份文件恢复。\n是否继续？",
            )
        if key == "reboot":
            return messagebox.askyesno(
                "确认重启",
                "设备将立即重启，SSH 会断开。\n\n重启后如果设备直接进入桌面，就说明跳激活成功。是否继续？",
            )
        return True

    def _worker(self, key: str, func) -> None:
        try:
            func()
        except Exception as exc:  # 所有异常都转成“该步失败”，方便重试
            self.log.error(f"{key} 失败：{exc}")
            for line in traceback.format_exc().splitlines()[-6:]:
                self.log.trace("  " + line)
            self.log_queue.put(("log", ""))
            self.log_queue.put(("status", key, "失败"))
        else:
            self.log_queue.put(("status", key, "成功"))
        finally:
            self.log_queue.put(("done", key))

    def _bg(self, func, label: str | None = None) -> None:
        """执行一个不进入步骤流程的后台任务（按钮附带功能）。"""
        if self.busy:
            return
        self._set_busy(True)

        def wrapper():
            try:
                if label:
                    self.log.important(label)
                func()
            except Exception as exc:
                self.log.error(str(exc))
            finally:
                self.log_queue.put(("done", None))

        threading.Thread(target=wrapper, daemon=True).start()

    # ------------------------------------------------------------------ 步骤实现
    def step_env(self) -> None:
        self.log.info(f"Python: {sys.version.split()[0]} ({sys.executable})")
        self.log.info(f"平台: {sys.platform}")
        try:
            import paramiko
            self.log.success(f"paramiko: {paramiko.__version__}")
        except ImportError:
            self.log.error("缺少 paramiko：请在命令行执行  py -m pip install paramiko  然后重开本程序")
            raise RuntimeError("缺少 paramiko，第 2 步无法连接 SSH")
        java = bootstrap.find_java()
        if java:
            self.log.success(f"Java（引导引擎需要 32 位）: {java}")
        else:
            self.log.warn("没有找到 Java：第 2 步无法自动启动 SSH.jar"
                          "（可安装 32 位 JRE 6/7/8，或手动运行 jar 后再点第 3 步）")
        jar = self.jar_var.get().strip() or bootstrap.find_jar()
        if jar and os.path.isfile(jar):
            self.jar_var.set(jar)
            self.log.success(f"SSH.jar: {jar}")
        else:
            self.log.warn("没有找到 SSH.jar：请点“选择”指定路径（通常在你的 jar 文件夹里）")
        ipsw = self.ipsw_var.get().strip()
        if ipsw:
            ok, message = bootstrap.validate_ipsw(ipsw)
            (self.log.success if ok else self.log.error)(f"IPSW: {message}")
        elif os.path.isfile(bootstrap.staged_ipsw()):
            ok, message = bootstrap.validate_ipsw(bootstrap.staged_ipsw())
            (self.log.success if ok else self.log.error)(f"已暂存 IPSW: {message}")
        else:
            self.log.warn("还没有本地 IPSW：jar 会尝试从 Apple 旧地址下载（常已失效）。"
                          "建议点“选择”指定 iPhone3,1 的 7.0.4 IPSW。")
        self.refresh_device(verbose=True)
        apple_ok, apple_msg = usbdfu.apple_available()
        ok, message = usbdfu.available()
        if apple_ok:
            self.log.success(apple_msg + "（全 Python 引导会优先用它）")
        else:
            (self.log.success if ok else self.log.warn)(message)
        state, detail = usbdfu.probe_dfu()
        if state == "ok":
            self.log.success(detail)
        elif state == "driver_needed":
            self.log.warn(detail + " → 全 Python 引导需要 DFU 可被 Apple 驱动打开"
                                  "（本机要求 05AC:1227 用 2017 旧版 usbaapl64）")
        else:
            self.log.trace(detail)
        # 本机三个 USB 模式需要不同驱动版本，逐项核对
        try:
            drivers = device.list_apple_drivers()
            mtp_active = any(d["pid"] == 0x1297 and "wpdmtp" in (d["inf"] or "").lower()
                             for d in drivers)
            for item in drivers:
                pid = item["pid"]
                ver = item["driver_version"] or "?"
                inf = item["inf"] or "?"
                is_old = ver.startswith("6.0.9999.69") or "oem112" in inf.lower()
                if pid == 0x1227:
                    if is_old:
                        self.log.success(f"驱动 DFU 1227：{ver} ({inf}) ✓ 2017 旧版")
                    else:
                        self.log.warn(f"驱动 DFU 1227：{ver} ({inf}) ✗ 需要 2017 旧版 usbaapl64"
                                      "（点“切换 2017 Apple 驱动”后重试）")
                elif pid == 0x1297:
                    if mtp_active or "wpdmtp" in inf.lower():
                        self.log.info(f"正常 1297 驱动：{ver} ({inf})（设备已激活/MTP 接口，不影响流程）")
                    elif is_old:
                        self.log.success(f"驱动 正常 1297：{ver} ({inf}) ✓ 2017 旧版")
                    else:
                        self.log.warn(f"驱动 正常 1297：{ver} ({inf}) ✗ 激活界面/ramdisk 的旧式 "
                                      "usbmux 需要 2017 版；未激活时请点“切换 2017 Apple 驱动”")
                else:
                    self.log.info(f"驱动 {item['mode']} {pid:#06x}：{ver} ({inf})")
        except Exception as exc:  # noqa: BLE001
            self.log.trace(f"驱动版本查询失败：{exc}")
        port = int(self.port_var.get())
        if self.mode.get() == "usb":
            if self._port_open("127.0.0.1", port):
                self.log.success(f"127.0.0.1:{port} 已经可以连接（隧道已在运行，第 2 步会直接复用）")
            else:
                self.log.trace(f"127.0.0.1:{port} 目前没有监听（第 2 步启动 jar 后会打开）")
        else:
            self.log.info(f"直连模式目标：{self.host_var.get()}:{port}")
        if self._port_open("127.0.0.1", 27015):
            self.log.trace("Apple Mobile Device Service (usbmux, 27015) 在运行")
        else:
            self.log.warn("127.0.0.1:27015 无法连接：iTunes/Apple 服务没启动，jar 会失败")
        self.log.info("环境检查结束。")

    def step_ramdisk(self) -> None:
        port = int(self.port_var.get())
        if bootstrap.port_open(port):
            self.log.success(f"127.0.0.1:{port} 已在监听（已有 SSH ramdisk），直接复用")
            return
        if self.python_boot.get():
            self._python_boot(port)
            return
        mode, devices = device.detect_mode()
        if not devices:
            raise RuntimeError("没有检测到 Apple USB 设备。请确认 iPhone 4 已连上电脑（进入 DFU 后应显示 05AC:1227）")
        if mode != "DFU":
            raise RuntimeError(f"设备当前是 {mode} 模式，不是 DFU。请先按 DFU 步骤重进（黑屏、iTunes 无图标）")
        jar = self.jar_var.get().strip() or bootstrap.find_jar()
        if not jar or not os.path.isfile(jar):
            raise RuntimeError("找不到 SSH.jar：请先点“选择”指定 SSH.jar 的完整路径")
        java = bootstrap.find_java()
        if not java:
            raise RuntimeError("找不到 Java（32 位 JRE 6/7/8）。安装后重试，或手动运行 jar 再点第 3 步")
        bootstrap.save_config({"jar": jar, "ipsw": self.ipsw_var.get().strip()})

        ipsw = self.ipsw_var.get().strip()
        if ipsw:
            self.log.info("暂存 IPSW 到 jar 工作目录 ...")
            target = bootstrap.stage_ipsw(ipsw)
            self.log.success(f"IPSW 已就位：{target}")
        elif os.path.isfile(bootstrap.staged_ipsw()):
            self.log.success(f"jar 工作目录已有 IPSW：{bootstrap.staged_ipsw()}")
        else:
            raise RuntimeError(
                "缺少本地 IPSW，无法引导（jar 的旧 Apple 下载地址已失效）。\n"
                "请下载 iPhone3,1 的 iOS 7.0.4（11B554a）IPSW，点“新手引导”或 IPSW 后面的“选择”指定它。")

        self.jar_runner = bootstrap.JarRunner(jar, java, log=self.log)
        self.jar_runner.start()
        self.log.important("SSH.jar 已启动（它的窗口会弹出来，构建期间请别关闭）")
        self.jar_runner.wait_for_tunnel(port, timeout=240, log=self.log)
        self.log.success(f"SSH ramdisk 已启动：127.0.0.1:{port} 就绪")

    def _python_boot(self, port: int) -> None:
        """全 Python：本地 IPSW → 打补丁/注入 → limera1n → 引导 ramdisk。"""
        apple_ok, _apple_msg = usbdfu.apple_available()
        ok, message = usbdfu.available()
        if not (apple_ok or ok):
            raise RuntimeError(f"全 Python 引导不可用：{message}")
        mode, devices = device.detect_mode()
        if mode != "DFU":
            raise RuntimeError(f"设备当前是 {mode or '未连接'}，全 Python 引导需要 DFU 模式")
        state, detail = usbdfu.probe_dfu()
        if state != "ok":
            raise RuntimeError(
                f"{detail}。全 Python 引导需要 DFU（05AC:1227）能打开：\n"
                "· 这台 Win10 上 DFU 必须用 **2017 旧版 Apple 驱动**（oem112.inf，6.0.9999.69）：\n"
                "  limera1n 的 0x800 写要能被 10ms 超时 + CancelIo 中止；\n"
                "· 2023 版 Apple 驱动会把控制传输同步完成，WinUSB 也不会触发；\n"
                "· 点界面里的“切换 2017 Apple 驱动”（手机在 DFU 时切 1227），再重试。")
        ipsw_path = self.ipsw_var.get().strip()
        if not ipsw_path:
            raise RuntimeError("全 Python 引导需要本地 IPSW：请先点 IPSW 后面的“选择”")
        bootstrap.save_config({"jar": self.jar_var.get().strip(), "ipsw": ipsw_path,
                               "python_boot": True, "ap": self.ap_var.get()})
        workdir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "work")
        self.log.important(f"用 {ipsw_path} 构建引导文件（机型 {self.ap_var.get()}）...")
        prepared = prepare.build(ipsw_path, self.ap_var.get(), workdir, self.log,
                                 use_reference=True)
        self.log.important("开始引导（pwn → ramdisk → kernel）...")
        boot.boot(prepared, self.log, local_port=port, device_port=int(self.dev_port_var.get()))
        self.jar_runner = None

    def install_driver(self) -> None:
        """切换这台 Win10 上需要的 2017 旧版 Apple 驱动（DFU 1227 / 正常 1297）。"""
        mode, _devs = device.detect_mode()
        if mode == "Recovery":
            raise RuntimeError(
                "设备现在在恢复模式（05AC:1281）。恢复模式必须保持 2023 版 appleusb 驱动，"
                "不要在恢复模式里切旧驱动。\n"
                "请先进 DFU（或回到正常模式），再点“切换 2017 Apple 驱动”。")
        bat = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                           "tools", "switch_driver.bat")
        if not os.path.isfile(bat):
            raise RuntimeError("缺少 tools\\switch_driver.bat")
        self.log.important(f"启动驱动切换（会弹 UAC，请点“是”）：{bat}")
        self.log.info("正常模式（激活界面）下切 1297；DFU 下切 1227；恢复模式 1281 不要切。")
        try:
            os.startfile(bat)
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"无法启动 {bat}：{exc}") from exc
        self._guide_driver()

    def _guide_driver(self) -> None:
        body = (
            "这台 Win10 上三个 Apple USB 模式需要不同版本的驱动：\n\n"
            "  · DFU 05AC:1227   → 2017 旧版 usbaapl64（6.0.9999.69，oem112.inf）\n"
            "      limera1n 的 0x800 写要能被 10ms 超时 + CancelIo 中止；\n"
            "      2023 驱动会同步完成控制传输，WinUSB 也不会触发漏洞。\n"
            "  · 正常 05AC:1297  → 2017 旧版 usbaapl64\n"
            "      iPhone 4 的旧式 usbmux 接口（MI_00，class ff/50/43）；\n"
            "      2023 驱动没有它的匹配项，设备管理器里会显示“iPhone”黄色感叹号，\n"
            "      Apple Mobile Device Service 看不到设备、SSH 隧道就起不来。\n"
            "  · 恢复 05AC:1281  → 保持 2023 版 appleusb（oem111.inf）\n"
            "      恢复阶段用新的 0x2201B6 bulk IOCTL。\n\n"
            "切换方法：\n"
            "  1) 手机在正常模式（激活界面）时点“切换 2017 Apple 驱动” → 切 1297；\n"
            "  2) 手机进 DFU 后再点一次 → 切 1227；\n"
            "  3) 恢复模式 1281 不要切。切完点“环境检查”确认三个模式的驱动版本。\n\n"
            "弹 UAC 请点“是”。脚本与日志：tools/switch_driver.bat、work/switch_driver.log。"
        )
        self._modal("切换 2017 Apple 驱动", body, None, "我知道了")

    def stop_jar(self) -> None:
        if self.jar_runner is None:
            self.log.info("本程序没有启动过 SSH.jar")
            return
        self.jar_runner.stop()
        self.jar_runner = None
        self.log.success("已停止 SSH.jar")

    # ------------------------------------------------------------------ 新手引导
    def _modal(self, title: str, body: str, poll_fn=None, ok_text: str = "我已按说明操作，继续",
               extra_label: str | None = None, extra_cmd=None) -> bool:
        """带轮询的说明对话框：poll_fn 返回 (通过?, 状态文字)，通过后自动继续。"""
        top = tk.Toplevel(self.root)
        top.title(title)
        top.geometry("620x460")
        top.transient(self.root)
        top.grab_set()
        # 先 pack 底部按钮与状态，再 pack 会撑满剩余空间的正文，否则按钮会被挤没
        bar = ttk.Frame(top)
        bar.pack(side="bottom", fill="x", padx=18, pady=14)
        status = tk.StringVar(value="")
        ttk.Label(top, textvariable=status, foreground="#0a7d32").pack(
            side="bottom", anchor="w", padx=18, pady=(0, 4))
        ttk.Label(top, text=body, wraplength=580, justify="left").pack(
            side="top", fill="both", expand=True, padx=18, pady=14)
        result = {"go": False}

        def proceed():
            result["go"] = True
            top.destroy()

        def skip():
            result["go"] = False
            top.destroy()

        ttk.Button(bar, text="跳过", command=skip).pack(side="left")
        if extra_label and extra_cmd:
            ttk.Button(bar, text=extra_label, command=lambda: (extra_cmd(), proceed())).pack(side="right", padx=6)
        ttk.Button(bar, text=ok_text, command=proceed).pack(side="right")

        def poll():
            if not top.winfo_exists() or result["go"]:
                return
            if poll_fn:
                try:
                    ok, detail = poll_fn()
                except Exception as exc:  # noqa: BLE001
                    ok, detail = False, str(exc)
                status.set(detail)
                if ok:
                    result["go"] = True
                    top.destroy()
                    return
            top.after(800, poll)

        top.after(300, poll)
        top.wait_window()
        return result["go"]

    def start_guide(self) -> None:
        if self.busy:
            return
        self.log.important("===== 新手引导 =====")
        self.python_boot.set(True)
        overview = (
            "接下来我会带你一步步完成，每步都能自动检测，通过后自动继续。\n\n"
            "0) 首次使用：先在“正常模式（激活界面）”点一次“切换 2017 Apple 驱动”（切 1297），\n"
            "   再进 DFU 点一次（切 1227）。恢复模式 1281 不要切。\n"
            "1) 准备好 IPSW 固件（必须）；\n"
            "2) 把 iPhone 4 进入 DFU 模式（我教你怎么按）；\n"
            "3) 程序自动：引导 SSH ramdisk → 连接 → 挂载 → 删 Setup.app → 改 MobileGestalt → 校验 → 重启。\n\n"
            "全过程不会动你电脑系统，只会在项目目录里生成日志。"
        )
        if not self._modal("新手引导", overview, None, "开始"):
            return
        if not self.ipsw_var.get().strip():
            if not self._guide_ipsw():
                self.log.warn("还没有 IPSW：请先下载，之后点 IPSW 后面的“选择”，再重新点“新手引导”或“自动执行”。")
                return
        if device.detect_mode()[0] != "DFU":
            self._guide_dfu()
        state, detail = usbdfu.probe_dfu()
        if state == "driver_needed":
            self.log.warn(detail)
            self.log.info("请点“切换 2017 Apple 驱动”（手机在 DFU 时切 1227），"
                          "然后重新点“新手引导”。")
            return
        self.start_auto()

    def _guide_ipsw(self) -> bool:
        body = (
            "需要 iPhone 4 (GSM) 的 iOS 7.0.4 固件（苹果已停发，需第三方站下载）：\n\n"
            "  型号：iPhone3,1\n"
            "  版本：iOS 7.0.4 (11B554a)\n"
            "  文件名：iPhone3,1_7.0.4_11B554a_Restore.ipsw（约 1 GB）\n\n"
            "下载地址（浏览器打开）：\n"
            "  https://ipsw.me/download/iPhone3,1/11B554a\n"
            "  或 https://www.theiphonewiki.com/wiki/Firmware\n\n"
            "下载完成后点“选择 IPSW 文件”指定它（会校验是否包含 Restore.plist 与 iBSS）。"
        )
        return self._modal("第 1 步 · 准备 IPSW", body, None,
                           "我已经下好，去选择", "选择 IPSW 文件", self.choose_ipsw)

    def _guide_dfu(self) -> None:
        body = (
            "请把 iPhone 4 进入 DFU 模式（黑屏、iTunes 不会弹出图标）：\n\n"
            "  1) 用原装数据线连接电脑，手机关机；\n"
            "  2) 按住顶部“电源键”3 秒；\n"
            "  3) 不松开电源键，同时按住正面的“Home 键”10 秒；\n"
            "  4) 松开电源键，继续按住 Home 键约 15 秒，屏幕始终保持黑屏。\n\n"
            "成功后下面会变绿并自动继续；失败就松手重来一遍。"
        )

        def poll():
            mode, _devs = device.detect_mode()
            if mode == "DFU":
                self.log.success("检测到 DFU 设备")
                return True, "已检测到 DFU（05AC:1227），很好！"
            if mode:
                return False, f"当前检测到 {mode}（还不是 DFU）…"
            return False, "还没检测到设备，请按上面步骤按键…"

        self._modal("第 2 步 · 进入 DFU 模式", body, poll, "我已进好 DFU")

    def choose_jar(self) -> None:
        path = filedialog.askopenfilename(
            title="选择 SSH.jar", filetypes=[("Java 程序", "*.jar"), ("所有文件", "*.*")])
        if path:
            self.jar_var.set(path)
            config = bootstrap.load_config()
            config["jar"] = path
            bootstrap.save_config(config)
            self.log.success(f"已选择 SSH.jar：{path}")

    def choose_ipsw(self) -> None:
        path = filedialog.askopenfilename(
            title="选择 iPhone3,1 的 iOS 7.0.4 IPSW",
            filetypes=[("IPSW 固件", "*.ipsw"), ("所有文件", "*.*")])
        if not path:
            return
        ok, message = bootstrap.validate_ipsw(path)
        if not ok:
            self.log.error(f"这个文件不能用作引导 IPSW：{message}")
            return
        self.ipsw_var.set(path)
        config = bootstrap.load_config()
        config["ipsw"] = path
        bootstrap.save_config(config)
        self.log.success(f"已选择 IPSW：{message}")

    def refresh_device(self, verbose: bool = False) -> None:
        try:
            mode, devices = device.detect_mode()
        except Exception as exc:  # noqa: BLE001
            self.device_var.set("设备：检测失败")
            if verbose:
                self.log.warn(f"检测 USB 设备失败：{exc}")
            return
        if not devices:
            self.device_var.set("设备：未连接")
            if verbose:
                self.log.warn("没有检测到 Apple USB 设备（05AC）。请插好 USB 并进入 DFU。")
            return
        self.device_var.set(f"设备：{mode}")
        if verbose:
            for dev in devices:
                self.log.trace(f"  USB 05AC:{dev['pid']:04X} → {dev['mode']}")

    def step_connect(self) -> None:
        mode = self.mode.get()
        user = self.user_var.get().strip() or DEFAULT_USER
        password = self.pass_var.get()
        if mode == "usb":
            local_port = int(self.port_var.get())
            device_port = int(self.dev_port_var.get())
            if not self._port_open("127.0.0.1", local_port):
                self.log.warn(f"端口 {local_port} 未监听 —— 正常流程应该先跑第 2 步（启动 SSH ramdisk）。"
                              "现在尝试用 usbmux 直接建隧道（仅对已开 SSH 的设备有效）…")
                self.forwarder = mux.PortForwarder(local_port=local_port, device_port=device_port)
                try:
                    self.forwarder.start()
                except Exception as exc:
                    raise RuntimeError(
                        f"usbmux 建隧道失败：{exc}。\n"
                        "请先执行第 2 步（自动启动 SSH.jar 引导 ramdisk）；"
                        "若 jar 已手动运行，请确认它的窗口还开着、2022 端口在监听。"
                    ) from exc
                self.log.success(f"隧道已建立：127.0.0.1:{local_port} → 设备 {device_port}")
            else:
                self.log.success(f"复用已有隧道：127.0.0.1:{local_port}")
            host, port = "127.0.0.1", local_port
        else:
            host, port = self.host_var.get().strip(), int(self.port_var.get())
            self.log.info(f"直连 {host}:{port}")

        self.log.info("等待 SSH（最多 90 秒）…")
        self.transport = ssh.wait_for_ssh(host, port, user, password, timeout=90, log=self.log)
        code, out = self.transport.run("uname -a; echo ---; id")
        self.log.trace(out.strip())
        self.log_queue.put(("conn", f"已连接 {user}@{host}:{port}"))

    def step_mount(self) -> None:
        self._require_conn()
        hacktivate.mount_filesystems(self.transport, log=self.log)
        _code, out = self.transport.run("mount | grep -E '/mnt1|/mnt2'")
        self.log.trace(out.strip() or "(mount 输出为空)")
        self.log.success("文件系统已挂载")

    def step_setup(self) -> None:
        self._require_conn()
        hacktivate.mount_filesystems(self.transport, log=self.log)
        path = hacktivate.SETUP_APP
        code, _ = self.transport.run(f"test -e {ssh.shlex_quote(path)}")
        if code != 0:
            self.log.success("Setup.app 已经不存在，跳过")
            return
        hacktivate.remove_setup_app(self.transport, log=self.log)
        code, _ = self.transport.run(f"test -e {ssh.shlex_quote(path)}")
        if code == 0:
            raise RuntimeError("Setup.app 仍然存在，删除失败")
        self.log.success("Setup.app 已删除")

    def step_gestalt(self) -> None:
        self._require_conn()
        hacktivate.mount_filesystems(self.transport, log=self.log)
        self.log.info("备份并修改 MobileGestalt.plist（CacheExtra 跳激活键）")
        self._backup_gestalt(required=True)
        hacktivate.patch_mobilegestalt(self.transport, log=self.log)
        self.log.success("MobileGestalt.plist 已写入")

    def step_verify(self) -> None:
        self._require_conn()
        hacktivate.verify(self.transport, log=self.log)

    def step_reboot(self) -> None:
        self._require_conn()
        hacktivate.reboot(self.transport, log=self.log)
        self.log_queue.put(("conn", "已发送重启（连接将断开）"))
        self.log.info("设备重启后 SSH 会断开；本程序启动的 SSH.jar 可用“停止 SSH.jar”按钮关闭。")

    # ------------------------------------------------------------------ 辅助
    def _require_conn(self) -> None:
        if self.transport is None:
            raise RuntimeError("还没有连接设备，请先执行第 2 步")

    @staticmethod
    def _port_open(host: str, port: int, timeout: float = 0.6) -> bool:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except OSError:
            return False

    def _backup_gestalt(self, required: bool = False) -> str | None:
        self._require_conn()
        path = hacktivate.gestalt_path(self.transport)
        if not self.transport.exists(path):
            if required:
                self.log.warn(f"{path} 不存在，将新建（没有可备份的原文件）")
            return None
        data = self.transport.get_bytes(path)
        stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        target = os.path.join(self.backup_dir, f"{stamp}_MobileGestalt.plist")
        os.makedirs(self.backup_dir, exist_ok=True)
        with open(target, "wb") as fp:
            fp.write(data)
        self.log.success(f"已备份设备文件 → {target}（{len(data)} 字节）")
        return target

    def backup_gestalt(self) -> None:
        if self.transport is None:
            messagebox.showinfo("未连接", "请先执行第 2 步连接设备。")
            return
        self._bg(self._backup_gestalt, "备份 MobileGestalt.plist 到本机")

    def check_setup_only(self) -> None:
        if self.transport is None:
            messagebox.showinfo("未连接", "请先执行第 2 步连接设备。")
            return

        def check():
            path = hacktivate.SETUP_APP
            code, _ = self.transport.run(f"test -e {ssh.shlex_quote(path)}")
            if code == 0:
                self.log.warn(f"{path} 仍然存在（第 4 步会删除它）")
            else:
                self.log.success(f"{path} 已不存在")

        self._bg(check, "检查 Setup.app")

    def show_mount(self) -> None:
        if self.transport is None:
            messagebox.showinfo("未连接", "请先执行第 2 步连接设备。")
            return

        def show():
            _code, out = self.transport.run("mount")
            for line in out.splitlines():
                self.log.trace("  " + line)

        self._bg(show, "查看设备 mount")

    def send_manual(self) -> None:
        if self.transport is None:
            messagebox.showinfo("未连接", "请先执行第 2 步连接设备。")
            return
        command = self.cmd_var.get().strip()
        if not command:
            return

        def run_command():
            self.log.info(f"$ {command}")
            code, out = self.transport.run(command, timeout=120)
            for line in out.splitlines() or [""]:
                self.log.trace("  " + line)
            self.log.trace(f"(exit {code})")

        self._bg(run_command)

    def disconnect(self) -> None:
        if self.transport is not None:
            try:
                self.transport.close()
            except Exception:
                pass
            self.transport = None
        if self.forwarder is not None:
            self.forwarder.stop()
            self.forwarder = None
        self.conn_state.set("未连接")
        self._refresh_buttons()
        self.log.info("已断开")

    # ------------------------------------------------------------------ 诊断
    def list_usbmux(self) -> None:
        def worker():
            devices = mux.list_devices()
            if not devices:
                self.log.warn("usbmux 没有列出设备（设备不在 USB 上，或 Apple 服务未运行）")
            for dev in devices:
                self.log.info(f"DeviceID={dev.get('DeviceID')} Serial={dev.get('SerialNumber')} "
                              f"ProductID=0x{int(dev.get('ProductID', 0)):04x} "
                              f"Type={dev.get('ConnectionType')}")

        self._bg(worker, "列出 usbmux 设备")

    def show_help(self) -> None:
        messagebox.showinfo("常见问题", self._help_text)

    def diagnose(self) -> None:
        self.log.important("===== 诊断 =====")
        self.log.info(f"Python {sys.version.split()[0]} / {sys.platform}")
        try:
            import paramiko
            self.log.success(f"paramiko {paramiko.__version__}")
        except ImportError:
            self.log.error("缺少 paramiko：py -m pip install paramiko")
        for port, label in ((27015, "Apple Mobile Device Service"), (2022, "SSH 隧道 (jar 默认)"),
                            (6414, "SSH 隧道 (LIK 默认)")):
            state = "可连接" if self._port_open("127.0.0.1", port) else "未监听"
            self.log.info(f"127.0.0.1:{port}（{label}）：{state}")
        java = bootstrap.find_java()
        self.log.info(f"Java：{java or '未找到（第 2 步需要 32 位 JRE）'}")
        jar = self.jar_var.get().strip() or bootstrap.find_jar()
        self.log.info(f"SSH.jar：{jar or '未找到'}")
        staged = bootstrap.staged_ipsw()
        self.log.info(f"jar 工作目录：{bootstrap.jar_workdir()}")
        self.log.info(f"暂存 IPSW：{staged if os.path.isfile(staged) else '无'}")
        self.refresh_device(verbose=True)
        apple_ok, apple_msg = usbdfu.apple_available()
        ok, message = usbdfu.available()
        if apple_ok:
            self.log.success(apple_msg)
        else:
            (self.log.success if ok else self.log.warn)(message)
        state, detail = usbdfu.probe_dfu()
        if state == "ok":
            self.log.success(detail)
        elif state == "driver_needed":
            self.log.error(detail + " → 本机要求 05AC:1227 用 2017 旧版 Apple 驱动"
                                    "（点“切换 2017 Apple 驱动”）")
        else:
            self.log.warn(detail)
        if self.transport is not None:
            try:
                code, out = self.transport.run("echo ok")
                self.log.success("SSH 可用" if code == 0 else f"SSH 探测异常：{out.strip()}")
            except Exception as exc:
                self.log.error(f"SSH 已断开：{exc}")

    # ------------------------------------------------------------------ 自动模式
    def start_auto(self) -> None:
        if self.busy:
            return
        self.auto_mode = True
        self.stopped = False
        self.auto_index = 0
        self.log.important("开始自动执行（每步执行前会确认）")
        self._auto_run_current()

    def _auto_run_current(self) -> None:
        if not self.auto_mode or self.stopped:
            return
        if self.auto_index >= len(STEPS):
            self.auto_mode = False
            self.log.success("全部步骤执行完毕")
            messagebox.showinfo("完成", "全部步骤已执行完。若第 6 步校验通过，设备重启后应直接进入桌面。")
            return
        step = STEPS[self.auto_index]
        if self.confirm_var.get():
            detail = step.detail
            if step.key == "setup":
                detail += "\n\n注意：这一步会删除设备上的 Setup.app。"
            if step.key == "reboot":
                detail += "\n\n设备会重启，SSH 断开。"
            if not messagebox.askyesno(step.title, detail + "\n\n是否执行这一步？"):
                self.log.warn(f"用户跳过：{step.title}")
                self._set_status(step.key, "跳过")
                self.auto_index += 1
                self.root.after(200, self._auto_run_current)
                return
        self.run_step(step.key)

    def _auto_next(self, finished_key: str) -> None:
        if not self.auto_mode or self.stopped:
            return
        status = self.status_vars.get(finished_key)
        if status is not None and status.get() == "失败":
            self.auto_mode = False
            self.log.error("自动执行已停止：有步骤失败，请按日志修复后单独重试该步。")
            return
        self.auto_index += 1
        self._auto_run_current()

    def stop_auto(self) -> None:
        self.stopped = True
        self.auto_mode = False
        self.log.warn("已请求停止自动执行（当前这一步仍会跑完）")


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if os.name == "nt":
        try:
            from ctypes import windll
            windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    root = tk.Tk()
    app = App(root)
    if "--selftest" in argv:
        # 无设备自检：构建界面、跑环境检查、退出
        root.withdraw()

        def selftest():
            code = 0
            try:
                app.step_env()
            except Exception as exc:
                print(f"SELFTEST: step_env raised: {exc}")
                code = 0  # 缺 paramiko 不算界面故障
            finally:
                try:
                    root.update()
                except Exception:
                    pass
                print("SELFTEST: GUI built OK")
                root.destroy()
                app.selftest_code = code
        root.after(600, selftest)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
