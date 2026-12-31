"""Approximate IP region, local DB-IP City Lite only. No network fallback."""
from functools import lru_cache
from ipaddress import ip_address, ip_network
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent / "geo"
PRIVATE = tuple(map(ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")))
CGN = ip_network("100.64.0.0/10")


@lru_cache(maxsize=2)
def reader(version):
    try:
        import maxminddb
        return maxminddb.open_database(str(ROOT / f"dbip-city-ipv{version}.mmdb"))
    except Exception as exc:
        print("GeoIP unavailable", version, type(exc).__name__, flush=True)
        return None


@lru_cache(maxsize=2048)
def region(ip):
    if not ip:
        return ""
    try:
        addr = ip_address(ip)
    except ValueError:
        return "IP không hợp lệ"
    addr = getattr(addr, "ipv4_mapped", None) or addr
    if addr.is_loopback:
        return "Máy cục bộ"
    if addr.is_link_local:
        return "Liên kết cục bộ"
    if any(addr in block for block in PRIVATE):
        return "Mạng nội bộ"
    if addr in CGN:
        return "Mạng dùng chung (CGNAT)"
    if not addr.is_global or addr.is_multicast or addr.is_reserved:
        return "Địa chỉ đặc biệt"
    db = reader(addr.version)
    if db is None:
        return "Thiếu dữ liệu GeoIP"
    try:
        row = db.get(str(addr)) or {}
        code = row.get("country_code", "")
        parts = []
        for field in ("city", "state1"):
            value = " ".join((row.get(field) or "").split())[:48]
            if value and value not in parts:
                parts.append(value)
        if re.fullmatch("[A-Z]{2}", code):
            flag = "".join(chr(127397 + ord(char)) for char in code)
            parts.append(flag + " " + code)
        return ", ".join(parts) or "Chưa rõ khu vực"
    except Exception:
        # Keep alert delivery independent of the optional location data.
        return "Chưa rõ khu vực"
