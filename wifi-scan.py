#!/usr/bin/env python3
# wifi-scan.py — scanner for active hosts on the local network (macOS & Linux)
#
# Usage:
#   ./wifi-scan.py                 # auto-detect interface and subnet, then scan
#   ./wifi-scan.py -v              # verbose (interface, CIDR, engine)
#   ./wifi-scan.py --interface en0 # pick interface manually
#   ./wifi-scan.py --no-resolve    # skip reverse DNS (faster)
#   ./wifi-scan.py --timeout 0.5   # ping timeout in seconds (fallback mode)
#   sudo ./wifi-scan.py            # with sudo nmap does an ARP scan (fuller/faster)
#
# Engine: as root — nmap (-sn, ARP scan); otherwise — parallel ping-sweep + arp.
# Install nmap: brew install nmap

import argparse
import concurrent.futures
import ipaddress
import itertools
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET

# System utilities (route/ifconfig/arp) live in /sbin and /usr/sbin —
# make sure they are reachable even with a stripped PATH.
for _p in ("/sbin", "/usr/sbin", "/bin", "/usr/bin"):
    if _p not in os.environ.get("PATH", "").split(os.pathsep):
        os.environ["PATH"] = os.environ.get("PATH", "") + os.pathsep + _p

IS_MAC = sys.platform == "darwin"   # else assume Linux (iproute2)


# ----------------------------------------------------------------------------- #
# Animation: spinner indicator during the scan (erased cleanly on stop)
# ----------------------------------------------------------------------------- #
class Spinner:
    """Spins a spinner with a counter on a single line via \\r.

    This is only a progress indicator: stop() erases the line, so the final
    output (the table) stays unchanged. Silently disabled when stderr is not
    a TTY (output piped/redirected).
    """

    FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

    def __init__(self, message):
        self.enabled = sys.stderr.isatty()
        self.message = message
        self.count = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None

    def _spin(self):
        for ch in itertools.cycle(self.FRAMES):
            if self._stop.is_set():
                break
            with self._lock:
                sys.stderr.write(f"\r\033[K{ch} {self.message}… found: {self.count}")
                sys.stderr.flush()
            time.sleep(0.08)

    def start(self):
        if self.enabled:
            self._thread = threading.Thread(target=self._spin, daemon=True)
            self._thread.start()

    def tick(self):
        with self._lock:
            self.count += 1

    def set_message(self, message):
        with self._lock:
            self.message = message

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join()
        if self.enabled:
            sys.stderr.write("\r\033[K")  # erase the indicator line
            sys.stderr.flush()


# ----------------------------------------------------------------------------- #
# Interface and subnet detection
# ----------------------------------------------------------------------------- #
def run(cmd, timeout=120):
    """Run a command, return stdout (or '' on error)."""
    try:
        return subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout
        ).stdout
    except (subprocess.SubprocessError, FileNotFoundError):
        return ""


def _target_macos(iface):
    """(iface, ip, prefix, gateway) on macOS via route/ipconfig/ifconfig."""
    route = run(["route", "-n", "get", "default"])
    if not iface:
        m = re.search(r"interface:\s*(\S+)", route)
        iface = m.group(1) if m else None
    g = re.search(r"gateway:\s*(\d+\.\d+\.\d+\.\d+)", route)
    gateway = g.group(1) if g else None
    if not iface:
        return None, None, None, gateway
    ip = run(["ipconfig", "getifaddr", iface]).strip() or None
    prefix = None
    mm = re.search(r"netmask\s+0x([0-9a-fA-F]{8})", run(["ifconfig", iface]))
    if mm:  # ifconfig reports the mask in hex: 0xffffff00
        prefix = bin(int(mm.group(1), 16)).count("1")
    return iface, ip, prefix, gateway


def _target_linux(iface):
    """(iface, ip, prefix, gateway) on Linux via iproute2 (ip)."""
    route = run(["ip", "-o", "-4", "route", "show", "default"])
    g = re.search(r"default via (\d+\.\d+\.\d+\.\d+)\s+dev\s+(\S+)", route)
    gateway = g.group(1) if g else None
    if not iface:
        iface = g.group(2) if g else None
    if not iface:
        return None, None, None, gateway
    addr = run(["ip", "-o", "-4", "addr", "show", "dev", iface])
    a = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)", addr)  # CIDR directly
    ip = a.group(1) if a else None
    prefix = int(a.group(2)) if a else None
    return iface, ip, prefix, gateway


def resolve_target():
    """Return (iface, ip, network, gateway) or exit with an error."""
    detect = _target_macos if IS_MAC else _target_linux
    iface, ip, prefix, gateway = detect(args.interface)
    if not iface:
        sys.exit("Error: no active network interface found. Connect to a network.")
    if not ip:
        sys.exit(f"Error: interface {iface} has no IPv4 address. Not connected?")
    if not prefix:
        sys.exit(f"Error: could not determine the subnet for {iface}.")
    network = ipaddress.IPv4Network(f"{ip}/{prefix}", strict=False)
    return iface, ip, network, gateway


# ----------------------------------------------------------------------------- #
# Scan: nmap (as root) and ping+arp (without root)
# ----------------------------------------------------------------------------- #
def scan_nmap(cidr, spinner):
    """nmap -sn as XML. Return {ip: {'mac', 'vendor', 'host'}}."""
    out = run(["nmap", "-sn", "-oX", "-", str(cidr)], timeout=300)
    hosts = {}
    if not out.strip():
        return hosts
    try:
        root = ET.fromstring(out)
    except ET.ParseError:
        return hosts

    for host in root.findall("host"):
        status = host.find("status")
        if status is None or status.get("state") != "up":
            continue
        ip = mac = vendor = name = None
        for addr in host.findall("address"):
            if addr.get("addrtype") == "ipv4":
                ip = addr.get("addr")
            elif addr.get("addrtype") == "mac":
                mac = addr.get("addr")
                vendor = addr.get("vendor")
        hn = host.find("hostnames/hostname")
        if hn is not None:
            name = hn.get("name")
        if ip:
            hosts[ip] = {"mac": mac, "vendor": vendor, "host": name,
                         "rtt": None, "ttl": None}
            spinner.tick()
    return hosts


def nmap_os(ips):
    """nmap -O over the given live IPs; return {ip: os_name} (root only)."""
    if not ips:
        return {}
    out = run(["nmap", "-O", "--osscan-limit", "-oX", "-", *ips], timeout=600)
    res = {}
    if not out.strip():
        return res
    try:
        root = ET.fromstring(out)
    except ET.ParseError:
        return res
    for host in root.findall("host"):
        addr = host.find("address[@addrtype='ipv4']")
        osm = host.find("os/osmatch")
        if addr is not None and osm is not None:
            res[addr.get("addr")] = osm.get("name")
    return res


def ping_host(ip, timeout):
    """Ping once; return (rtt_ms, ttl) on reply, else None (down)."""
    if IS_MAC:                                   # macOS: -W in milliseconds
        wait = str(max(100, int(timeout * 1000)))
    else:                                        # Linux: -W in whole seconds
        wait = str(max(1, int(round(timeout))))
    r = subprocess.run(
        ["ping", "-c", "1", "-W", wait, str(ip)],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        return None
    m = re.search(r"time[=<]([\d.]+)\s*ms", r.stdout)
    t = re.search(r"ttl=(\d+)", r.stdout, re.I)
    return (float(m.group(1)) if m else 0.0, int(t.group(1)) if t else None)


def os_from_ttl(ttl):
    """Rough OS class from the received TTL (no hops on a local subnet)."""
    if not ttl:
        return None
    if ttl <= 64:
        return "Linux/Apple"   # Linux, macOS, iOS, Android, *BSD all use 64
    if ttl <= 128:
        return "Windows"
    return "Network/IoT"       # routers, printers, some appliances use 255


def scan_ping(network, timeout, spinner):
    """Parallel ping-sweep over all hosts in the subnet (captures RTT + TTL)."""
    targets = list(network.hosts())
    alive = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=128) as pool:
        futures = {pool.submit(ping_host, ip, timeout): str(ip) for ip in targets}
        for fut in concurrent.futures.as_completed(futures):
            res = fut.result()
            if res is not None:
                rtt, ttl = res
                ip = futures[fut]
                alive[ip] = {"mac": None, "vendor": None, "host": None,
                             "rtt": rtt, "ttl": ttl}
                spinner.tick()
    return alive


# ----------------------------------------------------------------------------- #
# Enrichment: MAC from ARP cache, vendor by OUI, hostname by reverse DNS
# ----------------------------------------------------------------------------- #
def arp_table():
    """{ip: mac} from the system ARP/neighbour cache (filled after the scan)."""
    table = {}
    if IS_MAC:
        # macOS: "host (1.2.3.4) at aa:bb:cc:dd:ee:ff on en0 ..."
        for line in run(["arp", "-a"]).splitlines():
            m = re.search(r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:]+)", line)
            if not m or m.group(2) == "(incomplete)":
                continue
            mac = ":".join(p.zfill(2) for p in m.group(2).split(":")).lower()
            if mac != "ff:ff:ff:ff:ff:ff":  # skip broadcast
                table[m.group(1)] = mac
    else:
        # Linux: "192.168.1.1 dev wlan0 lladdr aa:bb:cc:dd:ee:ff REACHABLE"
        for line in run(["ip", "neigh", "show"]).splitlines():
            m = re.search(r"^(\d+\.\d+\.\d+\.\d+)\s+.*lladdr\s+([0-9a-fA-F:]+)", line)
            if not m:
                continue
            mac = m.group(2).lower()
            if mac != "ff:ff:ff:ff:ff:ff":
                table[m.group(1)] = mac
    return table


def load_oui():
    """OUI database from nmap (vendor by first 3 MAC bytes). {} if not found."""
    paths = [
        "/opt/homebrew/share/nmap/nmap-mac-prefixes",
        "/usr/local/share/nmap/nmap-mac-prefixes",
        "/usr/share/nmap/nmap-mac-prefixes",
    ]
    oui = {}
    for p in paths:
        if os.path.exists(p):
            with open(p, encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split(None, 1)
                    if len(parts) == 2:
                        oui[parts[0].upper()] = parts[1]
            break
    return oui


def vendor_from_mac(mac, oui):
    if not mac or not oui:
        return None
    prefix = mac.replace(":", "").upper()[:6]
    return oui.get(prefix)


def reverse_dns(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return None


# Маркерные TCP-порты для эвристики типа устройства
# (5000/5001 намеренно исключены — на macOS их занимает Control Center/AirPlay)
MARKER_PORTS = [22, 53, 80, 139, 443, 445, 515, 548, 631,
                3389, 7000, 8008, 8009, 9100, 32400, 62078]


def scan_ports(ip, timeout=0.4):
    """Быстрый параллельный TCP-connect к маркерным портам; множество открытых."""
    def check(port):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            return port if s.connect_ex((ip, port)) == 0 else None
        except OSError:
            return None
        finally:
            s.close()

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(MARKER_PORTS)) as pool:
        return {p for p in pool.map(check, MARKER_PORTS) if p}


def classify(ip, gateway, vendor, ports):
    """Эвристика типа устройства по gateway-флагу, портам и vendor."""
    if ip == gateway:
        return "router"
    if ports & {9100, 631, 515}:
        return "printer"
    if 62078 in ports:
        return "iPhone/iPad"
    if ports & {8008, 8009}:
        return "Chromecast/TV"
    if 32400 in ports:
        return "media/Plex"
    if 548 in ports:
        return "Apple/NAS"
    if ports & {445, 139, 3389}:
        return "Windows/SMB"
    if 7000 in ports:
        return "AirPlay/Apple"
    if 22 in ports:
        return "server/SSH"
    if ports & {80, 443}:
        return "web/embedded"
    v = (vendor or "").lower()
    if "apple" in v:
        return "Apple device"
    if any(x in v for x in ("intel", "dell", "hewlett", "lenovo",
                            "asus", "micro-star", "giga")):
        return "computer"
    return "—"


# ----------------------------------------------------------------------------- #
# Output
# ----------------------------------------------------------------------------- #
def print_table(hosts):
    rows = []
    for ip in sorted(hosts, key=lambda x: ipaddress.IPv4Address(x)):
        h = hosts[ip]
        rtt = h.get("rtt")
        rows.append([
            ip,
            h.get("mac") or "—",
            (h.get("vendor") or "—")[:24],
            h.get("type") or "—",
            (h.get("os") or h.get("os_class") or "—")[:22],
            h.get("host") or "—",
            f"{rtt:.1f}" if isinstance(rtt, float) else "—",
            h.get("note") or "",
        ])

    headers = ["IP", "MAC", "Vendor", "Type", "OS", "Hostname", "RTT,ms", "Note"]
    n = len(headers)
    widths = [
        max(len(headers[i]), max((len(r[i]) for r in rows), default=0))
        for i in range(n)
    ]
    line = "  ".join(headers[i].ljust(widths[i]) for i in range(n))
    print(line)
    print("  ".join("-" * widths[i] for i in range(n)))
    for r in rows:
        print("  ".join(r[i].ljust(widths[i]) for i in range(n)))
    print(f"\nActive hosts found: {len(rows)}")


# ----------------------------------------------------------------------------- #
# main
# ----------------------------------------------------------------------------- #
def enrich(hosts, own_ip, gateway, network, timeout, resolve, do_ports):
    """Fill MAC/vendor/RTT/hostname/type/note in parallel."""
    arp = arp_table()
    oui = load_oui()
    broadcast = str(network.broadcast_address)

    def work(item):
        h_ip, h = item
        if not h.get("mac") and h_ip in arp:
            h["mac"] = arp[h_ip]
        if not h.get("vendor"):
            h["vendor"] = vendor_from_mac(h.get("mac"), oui)
        if h.get("rtt") is None:  # nmap path has no RTT/TTL yet
            res = ping_host(h_ip, timeout)
            if res is not None:
                h["rtt"], h["ttl"] = res
        h["os_class"] = os_from_ttl(h.get("ttl"))
        if not h.get("host") and resolve:
            h["host"] = reverse_dns(h_ip)
        ports = scan_ports(h_ip) if do_ports else set()
        h["type"] = classify(h_ip, gateway, h.get("vendor"), ports)
        if h_ip == own_ip:
            h["note"] = "this device"
        elif h_ip == gateway:
            h["note"] = "gateway"
        elif h_ip == broadcast:
            h["note"] = "broadcast"
        else:
            h["note"] = ""

    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as pool:
        list(pool.map(work, list(hosts.items())))


def main():
    iface, ip, network, gateway = resolve_target()
    is_root = os.geteuid() == 0
    # nmap is only useful as root (ARP scan). Without privileges it only sees
    # hosts that reply to ICMP — usually just yourself; ping-sweep is safer then.
    use_nmap = is_root and shutil.which("nmap") is not None

    if args.verbose:
        print(f"Interface : {iface}")
        print(f"Local IP  : {ip}")
        print(f"Subnet    : {network}")
        print(f"Engine    : {'nmap (ARP scan)' if use_nmap else 'ping+arp'}")
        if not is_root:
            print("Hint      : run with sudo for nmap ARP scan (fuller/faster)")
        print()

    spinner = Spinner(f"Scanning {network}")
    spinner.start()
    try:
        if use_nmap:
            hosts = scan_nmap(network, spinner)
            if not hosts:  # nmap came up empty — fall back to ping
                hosts = scan_ping(network, args.timeout, spinner)
        else:
            hosts = scan_ping(network, args.timeout, spinner)

        # Enrich with MAC / vendor / RTT / hostname / type / OS-class / note
        spinner.set_message("Probing hosts")
        enrich(hosts, ip, gateway, network, args.timeout,
               not args.no_resolve, not args.no_ports)

        # Precise OS via nmap -O (root only); refines the TTL-based class
        if use_nmap and not args.no_os:
            spinner.set_message("Detecting OS")
            for h_ip, name in nmap_os(list(hosts)).items():
                if h_ip in hosts:
                    hosts[h_ip]["os"] = name
    finally:
        spinner.stop()

    print_table(hosts)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Scanner for active hosts on the local network (macOS & Linux)."
    )
    parser.add_argument("--interface", help="network interface (auto by default)")
    parser.add_argument("--timeout", type=float, default=1.0,
                        help="ping timeout in seconds, fallback mode (default 1.0)")
    parser.add_argument("--no-resolve", action="store_true",
                        help="do not resolve hostnames (faster)")
    parser.add_argument("--no-ports", action="store_true",
                        help="skip TCP port probing used for device type (faster/quieter)")
    parser.add_argument("--no-os", action="store_true",
                        help="skip precise OS detection via nmap -O (root only)")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="show interface, CIDR and engine")
    args = parser.parse_args()

    try:
        main()
    except KeyboardInterrupt:
        sys.exit("\nInterrupted.")
