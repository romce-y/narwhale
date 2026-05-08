"""Windows 上定位 Git Bash、检测 winget、可选一键安装 Git for Windows。"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import webbrowser
from pathlib import Path


def find_git_bash() -> str | None:
    """
    返回可执行 bash.exe 路径。
    优先级：环境变量 GIT_BASH / VG_GIT_BASH → 标准目录（%ProgramFiles% 等）→
    从 PATH 中 git.exe 推导 …/Git/bin/bash.exe（任意安装盘符均适用）。
    """
    if sys.platform != "win32":
        return shutil.which("bash")

    for key in ("GIT_BASH", "VG_GIT_BASH"):
        raw = os.environ.get(key, "").strip()
        if raw:
            p = Path(raw).expanduser()
            if p.is_file():
                return str(p)

    pf = os.environ.get("ProgramFiles", r"C:\Program Files")
    pfx86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
    for candidate in (
        Path(pf) / "Git" / "bin" / "bash.exe",
        Path(pfx86) / "Git" / "bin" / "bash.exe",
        Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Git" / "bin" / "bash.exe",
    ):
        if candidate.is_file():
            return str(candidate)

    git_exe = shutil.which("git")
    if git_exe:
        git_cmd = Path(git_exe).resolve()
        bash = git_cmd.parent.parent / "bin" / "bash.exe"
        if bash.is_file():
            return str(bash)

    w = shutil.which("bash")
    if w and "system32" not in w.lower():
        return w
    return None


def winget_available() -> bool:
    return shutil.which("winget") is not None


def install_git_via_winget() -> tuple[int, str]:
    """调用 winget 安装 Git.Git；返回 (退出码, 合并输出)。"""
    winget = shutil.which("winget")
    if not winget:
        return -1, "未找到 winget（需 Windows 10/11 应用安装程序）"
    cmd = [
        winget,
        "install",
        "--id",
        "Git.Git",
        "-e",
        "--source",
        "winget",
        "--accept-package-agreements",
        "--accept-source-agreements",
    ]
    _cf = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        r = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=600,
            encoding="utf-8",
            errors="replace",
            creationflags=_cf if sys.platform == "win32" else 0,
        )
        out = (r.stdout or "") + "\n" + (r.stderr or "")
        return r.returncode, out
    except subprocess.TimeoutExpired:
        return -2, "安装超时（>10 分钟）"
    except Exception as e:
        return -3, str(e)


def open_git_download_page() -> None:
    webbrowser.open("https://git-scm.com/download/win")


def bash_status_text() -> str:
    p = find_git_bash()
    if p:
        return f"已检测到 Git Bash：`{p}`"
    return "未检测到 Git Bash（`.sh` 守卫将无法运行）。"
