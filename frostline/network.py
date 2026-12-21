"""Looks at your own office network for devices with risky services open. It connects and hangs up. It never logs in."""
import ipaddress
from concurrent.futures import ThreadPoolExecutor

from .core import Finding
from .device import RISKY, is_open, own_ip

PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def target(text=None):
    """The network to check. Only private office and home ranges, at most 256 addresses."""
    if not text:
        ip = own_ip()
        if not ip:
            raise ValueError("this computer isn't on a network")
        text = ip + "/24"
    net = ipaddress.ip_network(text, strict=False)
    if net.version != 4 or not any(net.subnet_of(p) for p in PRIVATE):
        raise ValueError(f"{net} is not a private network. Frostline only checks your own office or home network")
    if net.num_addresses > 256:
        raise ValueError(f"{net} is too big. Check 256 addresses or fewer at a time, like 192.168.1.0/24")
    return net


def check(net, probe=is_open):
    todo = [(str(ip), port) for ip in net.hosts() for port in RISKY]
    with ThreadPoolExecutor(64) as pool:
        found = [t for t, up in zip(todo, pool.map(lambda t: probe(*t), todo)) if up]
    out = [Finding("network", RISKY[port][1], f"{ip}: {RISKY[port][0]} is open to everyone on the network (port {port}).",
                   "Find out which device this is. Turn the service off, or limit who can reach it.") for ip, port in found]
    return out or [Finding("network", "ok", f"No risky services found on {net}.")]
