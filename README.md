# wifi-host-scanner

A zero-dependency CLI scanner for active hosts on your local network
(**macOS & Linux**). Auto-detects the interface and subnet, scans it, and prints
a clean table with
**IP · MAC · Vendor · Type · OS · Hostname · RTT · Note** — no install, no cloud,
no telemetry. Just `python3`.

```
IP            MAC                Vendor                Type           OS           Hostname  RTT,ms  Note
------------  -----------------  --------------------  -------------  -----------  --------  ------  -----------
192.168.1.1   c4:a8:1d:66:ba:8b  D-Link International  router         Linux/Apple  —         4.0     gateway
192.168.1.29  28:7f:cf:94:28:70  Intel Corporate       computer       Windows      —         77.8
192.168.1.40  92:6f:56:97:e3:05  —                     AirPlay/Apple  Linux/Apple  —         0.1     this device
```

## Features

- **Auto-detection** of the active interface, local IP and subnet (CIDR).
- **Two engines, picked automatically:**
  - without root — parallel ICMP ping-sweep + ARP (finds hosts that ignore nmap);
  - with `sudo` and `nmap` installed — nmap ARP scan (fuller and faster).
- **Vendor** resolution via the nmap OUI database (offline).
- **Device type** heuristic from open marker ports + vendor
  (router / printer / iPhone / Chromecast / NAS / Windows / SSH / web …).
- **OS class** from the ICMP TTL (Linux/Apple · Windows · Network/IoT), refined to
  a precise OS family/version via `nmap -O` when run as root.
- **RTT** per host, and notes for `gateway` / `this device` / `broadcast`.
- **Live spinner** on stderr while scanning; the table on stdout stays clean and
  pipe-friendly (`wifi-scan.py > hosts.txt` writes only the table).

## Requirements

- **macOS** (uses `route`, `ipconfig`, `ifconfig`, `arp`, `ping`) or
  **Linux** (uses `iproute2`: `ip`, plus `ping`) — `ip` ships with Ubuntu.
- Python 3 (ships with macOS; `apt install python3` on minimal systems).
- Optional: [`nmap`](https://nmap.org) for ARP scan and precise OS detection —
  `brew install nmap` (macOS) / `sudo apt install nmap` (Ubuntu).

## Install

```bash
git clone https://github.com/kolomensky/wifi-host-scanner.git
cd wifi-host-scanner
chmod +x wifi-scan.py

# optional: make it available everywhere
ln -s "$PWD/wifi-scan.py" /opt/homebrew/bin/wifi-scan   # macOS
ln -s "$PWD/wifi-scan.py" /usr/local/bin/wifi-scan      # Linux
```

## Usage

```bash
./wifi-scan.py                 # auto-detect and scan
./wifi-scan.py -v              # verbose: interface, subnet, engine
sudo ./wifi-scan.py            # nmap ARP scan + precise OS detection
./wifi-scan.py --no-resolve    # skip reverse DNS (faster)
./wifi-scan.py --no-ports      # skip TCP port probing / device type (quieter)
./wifi-scan.py --no-os         # skip nmap -O OS detection
./wifi-scan.py --interface en0 # pick the interface manually
./wifi-scan.py --timeout 0.5   # ping timeout in seconds (ping-sweep mode)
```

| Flag | Effect |
|---|---|
| `-v`, `--verbose` | show interface, CIDR and the selected engine |
| `--interface` | force a specific interface (default: auto) |
| `--timeout` | ping timeout in seconds, ping-sweep mode (default `1.0`) |
| `--no-resolve` | do not resolve hostnames (faster) |
| `--no-ports` | skip TCP port probing used for device type |
| `--no-os` | skip precise OS detection via `nmap -O` |

## How it works

1. Resolve the active interface and its IPv4/netmask, compute the subnet CIDR
   (`route`/`ipconfig`/`ifconfig` on macOS, `ip` from iproute2 on Linux).
2. Discover live hosts: `nmap -sn` (ARP) as root, otherwise a parallel ping-sweep
   that also captures RTT and TTL.
3. Enrich each host in parallel: MAC from the ARP/neighbour cache (`arp -a` on
   macOS, `ip neigh` on Linux), vendor by OUI, reverse DNS, device type from
   marker ports, OS class from TTL.
4. As root: refine OS with `nmap -O --osscan-limit` over the live hosts.
5. Print a sorted, aligned table.

## Notes & limitations

- Phones and many IoT devices stay silent (no open ports, no ICMP fingerprint), so
  their `Type`/`OS` may show `—`. Running with `sudo` (ARP scan) finds more of them.
- Detailed model names (e.g. "iPhone 14 Pro") require a cloud fingerprint database
  and are intentionally out of scope — this tool stays local and dependency-free.
- Tested on macOS and Ubuntu. Windows is not supported.

## License

[MIT](LICENSE) © Evgeny Kolomensky
