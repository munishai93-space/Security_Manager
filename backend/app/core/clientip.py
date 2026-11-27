"""Client IP for audit and throttling.

Behind our reverse proxy every socket peer is the proxy itself. Once the proxy has proven
itself (shared secret, checked by the device gate) we may read the forwarded address it
sets; otherwise we use the socket peer. Malformed values are ignored."""
import ipaddress

from fastapi import Request


def parse_forwarded(value: str | None) -> str | None:
    if not value:
        return None
    first = value.split(",")[0].strip()
    try:
        return str(ipaddress.ip_address(first))
    except ValueError:
        return None


def client_ip(request: Request) -> str:
    ip = getattr(request.state, "client_ip", None)
    if ip:
        return ip
    return request.client.host if request.client else "unknown"
