import shutil
import subprocess
import platform
import os


def _run(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        return r.returncode == 0, r.stdout.strip()
    except Exception:
        return False, ""


def detect_available():
    available = []
    system = platform.system()

    if system == "Windows":
        available.append("windows")
        return available

    if system == "Darwin":
        if shutil.which("pfctl"):
            available.append("macos")
        return available

    if shutil.which("ufw"):
        available.append("ufw")
    if shutil.which("nft"):
        available.append("nftables")
    if shutil.which("iptables"):
        available.append("iptables")
    return available


def detect_active():
    system = platform.system()

    if system == "Windows":
        ok, out = _run(["netsh", "advfirewall", "show", "allprofiles", "state"])
        if ok and "ON" in out.upper():
            return "windows"
        return None

    if system == "Darwin":
        ok, out = _run(["pfctl", "-s", "info"])
        if ok and "Status: Enabled" in out:
            return "macos"
        return None

    if shutil.which("ufw"):
        ok, out = _run(["ufw", "status"])
        if ok and "Status: active" in out:
            return "ufw"
    if shutil.which("nft"):
        ok, out = _run(["nft", "list", "ruleset"])
        if ok and out.strip():
            return "nftables"
    if shutil.which("iptables"):
        ok, out = _run(["iptables", "-L", "-n"])
        if ok and len(out.strip().splitlines()) > 8:
            return "iptables"
    return None


def is_root():
    if platform.system() == "Windows":
        return True
    if platform.system() == "Darwin":
        try:
            return os.geteuid() == 0
        except AttributeError:
            return True
    return __import__('os').geteuid() == 0
