#!/usr/bin/env python3
"""
Advanced Port Scanner
Özellikler: TCP/UDP tarama, Banner Grabbing, Servis Tespiti,
            OS Fingerprinting, Threading, JSON/CSV rapor çıktısı
"""

import socket
import struct
import threading
import argparse
import json
import csv
import time
import sys
import os
import ipaddress
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, asdict
from typing import Optional


# ─── Renk Sabitleri ───────────────────────────────────────────────────────────
class Colors:
    RED    = "\033[91m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    CYAN   = "\033[96m"
    BOLD   = "\033[1m"
    RESET  = "\033[0m"

def c(color, text): return f"{color}{text}{Colors.RESET}"


# ─── Yaygın Port → Servis Eşlemesi ────────────────────────────────────────────
COMMON_SERVICES = {
    20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet",
    25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
    80: "HTTP", 110: "POP3", 119: "NNTP", 123: "NTP",
    137: "NetBIOS", 139: "NetBIOS", 143: "IMAP", 161: "SNMP",
    194: "IRC", 389: "LDAP", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 514: "Syslog", 587: "SMTP-TLS", 631: "IPP",
    993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle",
    1723: "PPTP", 2049: "NFS", 2082: "cPanel", 2083: "cPanel-SSL",
    2375: "Docker", 3000: "Dev-Server", 3306: "MySQL", 3389: "RDP",
    4200: "Angular-Dev", 4443: "HTTPS-Alt", 5000: "Flask/UPnP",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 6443: "K8s-API",
    7070: "RTSP", 8000: "HTTP-Alt", 8080: "HTTP-Proxy", 8443: "HTTPS-Alt",
    8888: "Jupyter", 9000: "PHP-FPM", 9090: "Prometheus", 9200: "Elasticsearch",
    9300: "Elasticsearch-Transport", 27017: "MongoDB", 27018: "MongoDB",
}

# Banner'dan servis versiyonu çıkarmak için pattern'ler
BANNER_PATTERNS = [
    ("SSH",        lambda b: b"SSH" in b),
    ("FTP",        lambda b: b"220" in b and b"FTP" in b.upper()),
    ("SMTP",       lambda b: b"220" in b and (b"SMTP" in b.upper() or b"ESMTP" in b.upper())),
    ("HTTP",       lambda b: b"HTTP/" in b),
    ("MySQL",      lambda b: b"\x00\x00\x00" in b and b"\n" in b),
    ("Redis",      lambda b: b"Redis" in b or b"-ERR" in b),
    ("MongoDB",    lambda b: b"MongoDB" in b),
    ("VNC",        lambda b: b"RFB" in b),
]


# ─── Veri Sınıfları ────────────────────────────────────────────────────────────
@dataclass
class PortResult:
    port:    int
    state:   str          # open / closed / filtered
    service: str  = ""
    banner:  str  = ""
    version: str  = ""
    latency: float = 0.0  # ms


@dataclass
class ScanResult:
    target:      str
    ip:          str
    hostname:    str       = ""
    os_guess:    str       = ""
    ttl:         Optional[int] = None
    scan_start:  str       = ""
    scan_end:    str       = ""
    elapsed:     float     = 0.0
    ports:       list      = field(default_factory=list)

    def open_ports(self):
        return [p for p in self.ports if p.state == "open"]


# ─── Banner Grabbing ───────────────────────────────────────────────────────────
def grab_banner(ip: str, port: int, timeout: float = 2.0) -> tuple[str, str]:
    """
    Port'a bağlanıp banner yakalar.
    Dönüş: (raw_banner, detected_service)
    """
    probes = {
        80:   b"HEAD / HTTP/1.0\r\nHost: " + ip.encode() + b"\r\n\r\n",
        8080: b"HEAD / HTTP/1.0\r\nHost: " + ip.encode() + b"\r\n\r\n",
        443:  b"HEAD / HTTP/1.0\r\nHost: " + ip.encode() + b"\r\n\r\n",
        21:   None,   # FTP kendi gönderir
        22:   None,   # SSH kendi gönderir
        25:   None,   # SMTP kendi gönderir
    }

    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            probe = probes.get(port)
            if probe:
                s.sendall(probe)
            raw = s.recv(1024)

        banner = raw.decode("utf-8", errors="replace").strip()[:200]

        # Servis tahmini
        detected = ""
        for svc, matcher in BANNER_PATTERNS:
            if matcher(raw):
                detected = svc
                break

        return banner, detected

    except Exception:
        return "", ""


# ─── OS Fingerprinting (TTL tabanlı) ─────────────────────────────────────────
def os_fingerprint_ttl(ip: str) -> tuple[Optional[int], str]:
    """
    ICMP ping ile TTL alıp OS tahmini yapar.
    Windows: 128 / Linux: 64 / Cisco/Network: 255
    """
    import subprocess, platform
    param = "-n" if platform.system().lower() == "windows" else "-c"
    cmd = ["ping", param, "1", "-W", "1", ip]
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, timeout=3).decode()
        for token in out.split():
            if "ttl=" in token.lower():
                ttl = int(token.split("=")[1])
                if ttl <= 64:
                    return ttl, "Linux/Unix (TTL≤64)"
                elif ttl <= 128:
                    return ttl, "Windows (TTL≤128)"
                else:
                    return ttl, "Network Device/Cisco (TTL≤255)"
    except Exception:
        pass
    return None, "Bilinmiyor (ping engellendi)"


# ─── Tek Port Tarama ──────────────────────────────────────────────────────────
def scan_port(ip: str, port: int, timeout: float, grab: bool) -> PortResult:
    t0 = time.perf_counter()
    result = PortResult(port=port, state="closed")
    result.service = COMMON_SERVICES.get(port, "")

    try:
        with socket.create_connection((ip, port), timeout=timeout):
            latency = (time.perf_counter() - t0) * 1000
            result.state   = "open"
            result.latency = round(latency, 2)

            if grab:
                banner, detected = grab_banner(ip, port, timeout)
                result.banner  = banner
                if detected:
                    result.service = detected

    except socket.timeout:
        result.state = "filtered"
    except ConnectionRefusedError:
        result.state = "closed"
    except OSError:
        result.state = "filtered"

    return result


# ─── UDP Yaygın Servis Probe'ları ─────────────────────────────────────────────
UDP_PROBES = {
    53:  b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03",  # DNS
    67:  b"\x01\x01\x06\x00" + b"\x00" * 236,   # DHCP
    123: b"\x1b" + b"\x00" * 47,                 # NTP
    161: b"\x30\x26\x02\x01\x00\x04\x06public\xa0\x19\x02\x04\x00\x00\x00\x00\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05+\x06\x01\x02\x01\x05\x00",  # SNMP
    137: b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00!\x00\x01",  # NetBIOS
    500: b"\x00" * 20,  # IKE
    1900: b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n",  # SSDP/UPnP
}

UDP_SERVICES = {
    53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP", 123: "NTP",
    137: "NetBIOS-NS", 138: "NetBIOS-DGM", 161: "SNMP", 162: "SNMP-Trap",
    500: "IKE/VPN", 514: "Syslog", 520: "RIP", 1194: "OpenVPN",
    1900: "SSDP/UPnP", 4500: "IPSec-NAT", 5353: "mDNS", 5355: "LLMNR",
}

def scan_udp_port(ip: str, port: int, timeout: float) -> PortResult:
    """
    UDP port taraması.
    - Cevap gelirse: open
    - ICMP port unreachable gelirse: closed
    - Timeout olursa: open|filtered (UDP'nin doğası gereği belirsiz)
    """
    result = PortResult(port=port, state="open|filtered")
    result.service = UDP_SERVICES.get(port, COMMON_SERVICES.get(port, ""))

    probe = UDP_PROBES.get(port, b"\x00" * 4)

    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        t0 = time.perf_counter()
        s.sendto(probe, (ip, port))
        try:
            data, _ = s.recvfrom(1024)
            latency = (time.perf_counter() - t0) * 1000
            result.state   = "open"
            result.latency = round(latency, 2)
            result.banner  = data.decode("utf-8", errors="replace").strip()[:100]
        except socket.timeout:
            result.state = "open|filtered"
        finally:
            s.close()
    except PermissionError:
        result.state   = "error"
        result.banner  = "Yönetici yetkisi gerekli"
    except OSError as e:
        # ICMP port unreachable → closed
        if "10054" in str(e) or "Connection reset" in str(e).lower():
            result.state = "closed"
        else:
            result.state = "filtered"

    return result


# ─── Ana Tarama Motoru ────────────────────────────────────────────────────────
def run_scan(
    target: str,
    port_range: tuple[int, int],
    timeout: float     = 1.0,
    threads: int       = 200,
    grab_banners: bool = True,
    show_closed: bool  = False,
    os_detect: bool    = True,
    udp_scan: bool     = False,
    verbose: bool      = True,
) -> ScanResult:

    # IP çözümle
    try:
        ip = socket.gethostbyname(target)
    except socket.gaierror:
        print(c(Colors.RED, f"[!] Hedef çözümlenemedi: {target}"))
        sys.exit(1)

    hostname = ""
    try:
        hostname = socket.gethostbyaddr(ip)[0]
    except Exception:
        pass

    result = ScanResult(
        target=target, ip=ip, hostname=hostname,
        scan_start=datetime.now().isoformat(timespec="seconds"),
    )

    # OS Fingerprint
    if os_detect:
        if verbose:
            print(c(Colors.CYAN, f"[*] OS Fingerprinting: {ip} ..."))
        ttl, os_guess = os_fingerprint_ttl(ip)
        result.ttl      = ttl
        result.os_guess = os_guess
        if verbose:
            print(c(Colors.YELLOW, f"    TTL={ttl}  →  {os_guess}"))

    ports_to_scan = list(range(port_range[0], port_range[1] + 1))
    total = len(ports_to_scan)

    if verbose:
        proto = "TCP+UDP" if udp_scan else "TCP"
        print(c(Colors.CYAN,
            f"\n[*] {ip} ({hostname or target}) taranıyor — "
            f"{total} port, {threads} thread, {proto}\n"
        ))

    t_start  = time.perf_counter()
    done     = 0
    lock     = threading.Lock()

    def worker(port):
        nonlocal done
        # TCP tarama
        pr = scan_port(ip, port, timeout, grab_banners)
        # UDP tarama (istenirse)
        if udp_scan:
            udp_pr = scan_udp_port(ip, port, timeout)
            # UDP open veya open|filtered ise ayrı kayıt ekle
            if udp_pr.state in ("open", "open|filtered"):
                udp_pr.service = (udp_pr.service or "") + " (UDP)"
                with lock:
                    if udp_pr.state == "open" and verbose:
                        svc = f"  {c(Colors.YELLOW, udp_pr.service)}" if udp_pr.service else ""
                        print(f"\n  {c(Colors.CYAN, '◉')} Port {c(Colors.BOLD, str(port))}/udp  {udp_pr.state.upper()}{svc}")
                    result.ports.append(udp_pr)
        with lock:
            done += 1
            if verbose:
                pct = done / total * 100
                bar_len = 30
                filled  = int(bar_len * done / total)
                bar = "█" * filled + "░" * (bar_len - filled)
                print(f"\r  [{bar}] {pct:5.1f}%  {done}/{total}", end="", flush=True)
            if pr.state == "open" and verbose:
                svc     = f"  {c(Colors.YELLOW, pr.service)}" if pr.service else ""
                banner  = f"  {c(Colors.CYAN, repr(pr.banner[:60]))}" if pr.banner else ""
                latency = f"  {pr.latency}ms"
                print(f"\n  {c(Colors.GREEN, '●')} Port {c(Colors.BOLD, str(port))}/tcp  OPEN{svc}{latency}{banner}")
        return pr

    with ThreadPoolExecutor(max_workers=threads) as ex:
        futures = {ex.submit(worker, p): p for p in ports_to_scan}
        for f in as_completed(futures):
            pr = f.result()
            if pr.state == "open" or show_closed:
                result.ports.append(pr)

    elapsed = time.perf_counter() - t_start
    result.elapsed  = round(elapsed, 2)
    result.scan_end = datetime.now().isoformat(timespec="seconds")
    result.ports.sort(key=lambda x: x.port)

    if verbose:
        open_c = len(result.open_ports())
        print(f"\n\n{c(Colors.BOLD, '─'*50)}")
        print(f"  Açık port : {c(Colors.GREEN, str(open_c))}")
        print(f"  Süre      : {elapsed:.2f}s")
        print(c(Colors.BOLD, "─"*50))

    return result


# ─── Rapor Çıktısı ────────────────────────────────────────────────────────────
def export_json(result: ScanResult, path: str):
    data = asdict(result)
    data["ports"] = [asdict(p) for p in result.ports]
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    print(c(Colors.GREEN, f"[+] JSON rapor: {path}"))


def export_csv(result: ScanResult, path: str):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["target", "ip", "hostname", "os_guess", "ttl",
                    "port", "state", "service", "banner", "version", "latency_ms"])
        for p in result.ports:
            w.writerow([
                result.target, result.ip, result.hostname,
                result.os_guess, result.ttl,
                p.port, p.state, p.service, p.banner, p.version, p.latency,
            ])
    print(c(Colors.GREEN, f"[+] CSV rapor : {path}"))


# ─── CLI ──────────────────────────────────────────────────────────────────────
def parse_ports(port_str: str) -> tuple[int, int]:
    """'80', '1-1024', '1-65535' gibi ifadeleri ayrıştırır."""
    if "-" in port_str:
        a, b = port_str.split("-", 1)
        return int(a), int(b)
    p = int(port_str)
    return p, p


def banner():
    print(c(Colors.CYAN, r"""
  ██████╗  ██████╗ ██████╗ ████████╗    ███████╗ ██████╗ █████╗ ███╗   ██╗
  ██╔══██╗██╔═══██╗██╔══██╗╚══██╔══╝    ██╔════╝██╔════╝██╔══██╗████╗  ██║
  ██████╔╝██║   ██║██████╔╝   ██║       ███████╗██║     ███████║██╔██╗ ██║
  ██╔═══╝ ██║   ██║██╔══██╗   ██║       ╚════██║██║     ██╔══██║██║╚██╗██║
  ██║     ╚██████╔╝██║  ██║   ██║       ███████║╚██████╗██║  ██║██║ ╚████║
  ╚═╝      ╚═════╝ ╚═╝  ╚═╝   ╚═╝       ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
    """))
    print(c(Colors.YELLOW, "  Advanced Port Scanner — Banner Grabbing · OS Detect · JSON/CSV Export\n"))


def main():
    banner()

    parser = argparse.ArgumentParser(
        prog="port_scanner",
        description="Gelişmiş Python Port Scanner",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument("target",              help="Hedef IP veya hostname")
    parser.add_argument("-p", "--ports",       default="1-1024",
                        help="Port aralığı (varsayılan: 1-1024)\nÖrnekler: 80  |  22-443  |  1-65535")
    parser.add_argument("-t", "--timeout",     type=float, default=1.0,
                        help="Bağlantı timeout (sn, varsayılan: 1.0)")
    parser.add_argument("-T", "--threads",     type=int,   default=200,
                        help="Thread sayısı (varsayılan: 200)")
    parser.add_argument("-b", "--no-banner",   action="store_true",
                        help="Banner grabbing devre dışı")
    parser.add_argument("-o", "--os",          action="store_true", default=True,
                        help="OS fingerprinting (varsayılan: açık)")
    parser.add_argument("--no-os",             dest="os", action="store_false")
    parser.add_argument("--show-closed",       action="store_true",
                        help="Kapalı portları da göster")
    parser.add_argument("--json",              metavar="FILE",
                        help="JSON rapor dosya yolu")
    parser.add_argument("--csv",               metavar="FILE",
                        help="CSV rapor dosya yolu")
    parser.add_argument("-q", "--quiet",       action="store_true",
                        help="Sessiz mod (sadece rapor üret)")
    args = parser.parse_args()

    port_range = parse_ports(args.ports)

    result = run_scan(
        target      = args.target,
        port_range  = port_range,
        timeout     = args.timeout,
        threads     = args.threads,
        grab_banners= not args.no_banner,
        show_closed = args.show_closed,
        os_detect   = args.os,
        verbose     = not args.quiet,
    )

    # Otomatik rapor adı
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_target = args.target.replace(".", "_").replace(":", "_")

    if args.json:
        export_json(result, args.json)
    else:
        export_json(result, f"scan_{safe_target}_{ts}.json")

    if args.csv:
        export_csv(result, args.csv)
    else:
        export_csv(result, f"scan_{safe_target}_{ts}.csv")


if __name__ == "__main__":
    main()
