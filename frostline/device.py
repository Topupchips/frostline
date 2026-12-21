"""Checks on this computer only: open services, firewall, disk encryption."""
import platform
import socket
import subprocess

from .core import Finding

# Services that should rarely be reachable from the rest of the network.
RISKY = {
    21: ("FTP", "high"), 23: ("Telnet", "high"), 445: ("Windows file sharing", "medium"),
    1433: ("SQL Server", "high"), 2375: ("Docker without a password", "high"),
    3306: ("MySQL", "high"), 3389: ("Remote Desktop", "high"), 5432: ("PostgreSQL", "high"),
    5900: ("Screen sharing (VNC)", "high"), 6379: ("Redis", "high"),
    9200: ("Elasticsearch", "high"), 11434: ("Ollama (your local AI)", "medium"),
    27017: ("MongoDB", "high"),
}


def own_ip():
    """This machine's address on the local network. No packet is sent."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


def is_open(ip, port, timeout=0.4):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def check_ports(ip=None, risky=None):
    ip = ip or own_ip()
    if not ip or ip.startswith("127."):
        return [Finding("ports", "info", "Not on a network, so open services were not checked.")]
    out = []
    for port, (name, level) in (risky or RISKY).items():
        if is_open(ip, port):
            out.append(Finding("ports", level, f"{name} is listening on your network address (port {port}).",
                               "Turn it off if you don't use it. If you do, limit it to this computer or put it behind a VPN."))
    return out or [Finding("ports", "ok", f"None of the {len(risky or RISKY)} risky services checked are listening on your network address.")]


def run(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        return (r.stdout + r.stderr).strip() if r.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def _state(check, name, on, fix):
    if on is None:
        return Finding(check, "info", f"Could not read whether {name} is on. It may need admin rights, so check it by hand.", fix)
    if on:
        return Finding(check, "ok", f"{name[0].upper() + name[1:]} is on.")
    return Finding(check, "high", f"{name[0].upper() + name[1:]} is off.", fix)


def check_firewall(system=None):
    system = system or platform.system()
    on = None
    if system == "Darwin":
        t = run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])
        on = None if t is None else "enabled" in t.lower()
    elif system == "Windows":
        t = run(["powershell", "-NoProfile", "-Command", "(Get-NetFirewallProfile).Enabled"])
        on = None if not t else "false" not in t.lower()
    else:
        t = run(["ufw", "status"])
        on = None if t is None else "status: active" in t.lower()
    return _state("firewall", "the firewall", on, "Turn on the built-in firewall in your system settings.")


def check_encryption(system=None):
    system = system or platform.system()
    on = None
    if system == "Darwin":
        t = run(["fdesetup", "status"])
        on = None if t is None else "filevault is on" in t.lower()
    elif system == "Windows":
        t = run(["powershell", "-NoProfile", "-Command", "(Get-BitLockerVolume -MountPoint $env:SystemDrive).ProtectionStatus"])
        on = None if not t else t.strip().lower() in ("on", "1")
    else:
        t = run(["lsblk", "-o", "TYPE", "-n"])
        # No "crypt" device could also mean hardware encryption, so stay unsure instead of saying "off".
        on = True if t and "crypt" in t else None
    return _state("encryption", "disk encryption", on,
                  "Turn on FileVault (Mac), BitLocker (Windows) or LUKS (Linux) so a stolen laptop is unreadable.")


def check_all():
    return [*check_ports(), check_firewall(), check_encryption()]
