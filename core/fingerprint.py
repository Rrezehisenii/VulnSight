import socket


def grab_banner(host: str, port: int, timeout: float = 2.0) -> str:
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)

            # HTTP probe minimale
            if port in (80, 8080, 8000):
                s.sendall(b"HEAD / HTTP/1.0\r\nHost: x\r\n\r\n")

            data = s.recv(2048)
            return data.decode(errors="ignore").strip()
    except Exception:
        return ""


def guess_service_and_version(port: int, banner: str) -> dict:
    b = (banner or "").lower()

    if port == 22 or "ssh" in b:
        return {"service": "ssh", "version": banner[:120]}
    if port in (80, 8080, 8000) or "http" in b:
        return {"service": "http", "version": banner[:200]}
    if port == 21 or "ftp" in b:
        return {"service": "ftp", "version": banner[:120]}
    if port in (25, 587) or "smtp" in b:
        return {"service": "smtp", "version": banner[:120]}

    return {"service": f"port-{port}", "version": banner[:120]}

import re

def extract_cve_query(service: str, banner: str) -> str:
    b = banner or ""

    if service == "http":
        # kërkon "Python/3.14.2" ose "OpenSSH_8.2" etj.
        m = re.search(r"Python/(\d+\.\d+(\.\d+)?)", b)
        if m:
            return f"Python {m.group(1)}"

    if service == "ssh":
        m = re.search(r"OpenSSH[_\s-]?(\d+\.\d+(\.\d+)?)", b, re.IGNORECASE)
        if m:
            return f"OpenSSH {m.group(1)}"

    return ""