"""TCP connect scanner with conservative banners and IPv4/IPv6 support."""
from __future__ import annotations
import math, re, socket
from concurrent.futures import ThreadPoolExecutor, as_completed

from moprix import USER_AGENT

COMMON_SERVICES = {21:"ftp",22:"ssh",23:"telnet",25:"smtp",53:"dns",80:"http",110:"pop3",111:"rpcbind",135:"msrpc",139:"netbios",143:"imap",443:"https",445:"smb",465:"smtps",587:"submission",993:"imaps",995:"pop3s",1433:"mssql",1521:"oracle",2049:"nfs",3306:"mysql",3389:"rdp",5432:"postgresql",5900:"vnc",6379:"redis",8000:"http-alt",8080:"http-proxy",8443:"https-alt",9200:"elasticsearch",27017:"mongodb"}
TOP_PORTS = sorted(COMMON_SERVICES)
HTTP_PROBE_PORTS = frozenset({80,3000,5000,8000,8008,8080,8081,8888})

def parse_ports(spec: str) -> list[int]:
    """Parse ports while validating range bounds before expanding them."""
    result = set()
    for part in spec.split(","):
        part = part.strip()
        if not part: continue
        try:
            if "-" in part:
                a, b = (int(x) for x in part.split("-", 1))
                if not (1 <= a <= 65535 and 1 <= b <= 65535):
                    raise ValueError("Ports must be between 1 and 65535")
                if a > b: raise ValueError(f"Invalid range: {part}")
                result.update(range(a, b + 1))
            else:
                port = int(part)
                if not 1 <= port <= 65535: raise ValueError("Ports must be between 1 and 65535")
                result.add(port)
        except (TypeError, ValueError) as exc:
            if str(exc).startswith(("Ports must", "Invalid range")): raise
            raise ValueError(f"Invalid port specification: {part!r}") from exc
    if not result: raise ValueError("No ports given")
    return sorted(result)

def _clean(data: bytes) -> str:
    if not data: return ""
    text = data.decode("latin-1").replace("\r", "")
    bad = sum(1 for c in text if not (c.isprintable() or c == "\n"))
    if bad > len(text) * .3: return ""
    return "".join(c if c.isprintable() or c == "\n" else "." for c in text).strip()[:300]

def _safe_banner(data: bytes) -> str:
    """Keep useful HTTP identification data without exporting cookies or credentials."""
    banner = _clean(data)
    if not banner.startswith("HTTP/"):
        return banner
    lines = banner.splitlines()
    safe = [lines[0]]
    for line in lines[1:]:
        if not line:
            break
        name, separator, value = line.partition(":")
        if separator and name.strip().lower() == "server":
            safe.append("Server: " + value.strip()[:120])
    return "\n".join(safe)[:300]

def grab_banner(sock: socket.socket, host: str, timeout: float, probe_http: bool = False) -> str:
    """Read passive banners; only send HTTP HEAD on explicitly recognized web ports."""
    try:
        sock.settimeout(min(timeout, .6))
        data = sock.recv(512)
        if data: return _safe_banner(data)
    except (socket.timeout, OSError): pass
    if not probe_http: return ""
    try:
        sock.settimeout(timeout)
        host_header = f"[{host}]" if ":" in host else host
        sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host_header}\r\nUser-Agent: {USER_AGENT}\r\nConnection: close\r\n\r\n".encode())
        return _safe_banner(sock.recv(512))
    except (socket.timeout, OSError): return ""

def identify(banner: str) -> tuple[str | None, str]:
    if not banner: return None, ""
    m = re.match(r"SSH-[\d.]+-(\S+)", banner)
    if m: return "ssh", m.group(1)
    if banner.startswith("HTTP/"):
        m = re.search(r"^Server:\s*(.+)$", banner, re.I | re.M)
        return "http", m.group(1).strip() if m else ""
    m = re.match(r"220[ -](.*)", banner)
    if m:
        value = m.group(1).strip(); low = value.lower()
        return ("smtp" if "smtp" in low else "ftp" if "ftp" in low else None), value[:80]
    return None, ""

def scan_port(host: str, port: int, timeout: float = 1.0, banners: bool = True) -> dict | None:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            banner = grab_banner(sock, host, timeout, port in HTTP_PROBE_PORTS) if banners else ""
    except (socket.timeout, OSError): return None
    service = COMMON_SERVICES.get(port, "unknown")
    guessed, version = identify(banner)
    if guessed and service in ("unknown", "http-alt", "http-proxy", "https-alt"): service = guessed
    return {"port":port,"state":"open","service":service,"version":version,"banner":banner}

def scan(host: str, ports: list[int] | None = None, timeout: float = 1.0, threads: int = 100, banners: bool = True, progress=None) -> dict:
    """Scan selected TCP ports on every unique address returned by DNS."""
    raw_selected = list(ports if ports is not None else TOP_PORTS)
    if any(not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535 for port in raw_selected):
        raise ValueError("Ports must be integers between 1 and 65535")
    selected = sorted(set(raw_selected))
    if not selected:
        return {"host":host,"ip":None,"addresses":[],"protocol":"TCP","udp_scanned":False,
                "requested_ports":[],"timeout_seconds":timeout,"error":"No ports selected","open_ports":[]}
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("Timeout must be a finite positive number")
    if threads < 1: raise ValueError("Threads must be at least 1")
    try:
        records = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        addresses = list(dict.fromkeys(record[4][0] for record in records))
        if not addresses:
            raise IndexError("No stream addresses returned")
    except (socket.gaierror, IndexError) as exc:
        return {"host":host,"ip":None,"addresses":[],"protocol":"TCP","udp_scanned":False,
                "requested_ports":selected,"timeout_seconds":timeout,
                "error":f"DNS resolution failed: {exc}","open_ports":[]}
    total = len(addresses) * len(selected)
    found=[]
    pool=ThreadPoolExecutor(max_workers=max(1,min(threads,total,500)))
    try:
        futures = {
            pool.submit(scan_port, address, port, timeout, banners): address
            for address in addresses for port in selected
        }
        for done, future in enumerate(as_completed(futures), 1):
            item = future.result()
            if item:
                item["ip"] = futures[future]
                found.append(item)
            if progress: progress(done, total)
    except KeyboardInterrupt:
        pool.shutdown(wait=False,cancel_futures=True); raise
    finally:
        pool.shutdown(wait=True)
    return {
        "host": host,
        "ip": addresses[0],
        "addresses": addresses,
        "protocol": "TCP",
        "udp_scanned": False,
        "requested_ports": selected,
        "timeout_seconds": timeout,
        "ports_per_address": len(selected),
        "scanned": total,
        "open_ports": sorted(found,key=lambda item:(item["ip"],item["port"])),
    }
