"""Local masked SMTP setup. Credentials stay outside Git and documentation."""

import json
import os
from pathlib import Path
import smtplib
import subprocess
import sys
import tempfile
import tkinter as tk
from tkinter import messagebox, ttk

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.platform_mail import MailSettings, default_mail_config_path, send_mail


def save_settings(settings):
    settings.validate()
    if os.name != "nt":
        raise RuntimeError("This setup window requires Windows")
    directory = default_mail_config_path().parent
    directory.mkdir(parents=True, exist_ok=True)
    # Query the numeric SID without depending on localized account names.
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-Command", "[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value"],
        capture_output=True, text=True, check=True,
    )
    sid = result.stdout.strip()
    subprocess.run(
        ["icacls", str(directory), "/inheritance:r", "/grant:r", f"*{sid}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F"],
        capture_output=True, check=True,
    )
    # New files inherit the restricted directory ACL before receiving secrets.
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=directory, delete=False) as temporary:
        temporary_path = Path(temporary.name)
        json.dump(vars(settings), temporary, ensure_ascii=False)
    try:
        temporary_path.replace(default_mail_config_path())
    finally:
        temporary_path.unlink(missing_ok=True)


def main():
    window = tk.Tk()
    window.title("AIDefender 邮箱发信配置")
    window.resizable(False, False)
    frame = ttk.Frame(window, padding=24)
    frame.grid()
    ttk.Label(frame, text="填写 QQ 邮箱授权码", font=("Microsoft YaHei UI", 14)).grid(row=0, columnspan=2, pady=(0, 16))
    ttk.Label(frame, text="发信邮箱  nkamg-aidefender@qq.com\nSMTP 登录  347011128@qq.com\nSSL  smtp.qq.com / 465", justify="left").grid(row=1, columnspan=2, sticky="w")
    ttk.Label(frame, text="授权码").grid(row=2, column=0, pady=16)
    password = tk.StringVar()
    entry = ttk.Entry(frame, textvariable=password, show="●", width=34)
    entry.grid(row=2, column=1)
    status = tk.StringVar(value="保存到本机受限目录，填写后点击保存。")
    ttk.Label(frame, textvariable=status, wraplength=420).grid(row=4, columnspan=2, pady=(16, 0))

    def save():
        settings = MailSettings("smtp.qq.com", 465, "347011128@qq.com", "nkamg-aidefender@qq.com", password.get().strip())
        try:
            save_settings(settings)
        except Exception:
            messagebox.showerror("保存失败", "请检查授权码是否填写，以及本机目录访问权限。")
            return
        password.set("")
        status.set("配置已保存。可点击测试发信，检查 QQ 邮箱收件箱及垃圾箱。")
        test_button.configure(state="normal")

    def test():
        if not messagebox.askyesno("发送测试邮件", "向 347011128@qq.com 发送一封 AIDefender 配置测试邮件？"):
            return
        test_button.configure(state="disabled")
        status.set("正在连接 QQ 邮箱，请稍候……")
        window.update_idletasks()
        try:
            send_mail(MailSettings.from_file(), "347011128@qq.com", "AIDefender 发信配置测试", "这是一封发信配置测试邮件。收到邮件后，说明当前 SMTP 配置可以发信。注册验证码功能仍在开发中。")
        except smtplib.SMTPAuthenticationError:
            status.set("QQ 邮箱拒绝登录。请检查 SMTP 服务已开启，重新填写授权码。")
        except Exception:
            status.set("发信未确认成功，请检查网络和 SMTP 配置。")
        else:
            status.set("QQ 邮箱服务器已接受测试邮件，请在邮箱中确认收件。")
        finally:
            test_button.configure(state="normal")

    ttk.Button(frame, text="保存配置", command=save).grid(row=3, column=0, padx=(0, 12))
    test_button = ttk.Button(frame, text="测试发信", command=test, state="disabled")
    test_button.grid(row=3, column=1, sticky="w")
    if default_mail_config_path().is_file():
        test_button.configure(state="normal")
        status.set("已存在本机配置，可直接测试发信或填写新授权码后保存。")
    entry.focus_set()
    window.mainloop()


if __name__ == "__main__":
    main()
