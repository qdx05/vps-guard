"""Local DB-IP lookups. Optional read-only MMDB overrides are selected on startup."""
from datetime import datetime, timezone
from functools import lru_cache
from ipaddress import ip_address, ip_network
from pathlib import Path
import re

from countries import NAMES

ROOT = Path(__file__).resolve().parent / "geo"
OVERRIDE = Path("/geo")
PRIVATE = tuple(map(ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")))
CGN = ip_network("100.64.0.0/10")
FILES = {4: ("dbip-city-ipv4.mmdb", "city ipv4"), 6: ("dbip-city-ipv6.mmdb", "city ipv6"),
         "asn": ("dbip-asn.mmdb", "asn ipvAll")}
errors = set()


@lru_cache(maxsize=3)
def open_file(key):
    name, kind = FILES[key]
    for folder in (OVERRIDE, ROOT):
        try:
            path = folder / name
            if folder == OVERRIDE and not path.exists():
                continue
            import maxminddb
            db = maxminddb.open_database(str(path))
            if db.metadata().database_type != kind:
                db.close()
                raise ValueError("wrong database")
            db.get("2606:4700:4700::1111" if key == 6 else "8.8.8.8")
            return db, folder
        except Exception as exc:
            errors.add(key)
            print("GeoIP unavailable", name, type(exc).__name__, flush=True)
    return None, None


def reader(version):
    return open_file(version)[0]


def doctor():
    ok = True
    for key, (name, _) in FILES.items():
        db, folder = open_file(key)
        if db is None:
            ok = False
            continue
        date = datetime.fromtimestamp(db.metadata().build_epoch, timezone.utc).date()
        print("GeoIP", name, date, "custom" if folder == OVERRIDE else "bundled")
    return ok and not errors


def country_name(code):
    if not code:
        return "Chưa xác định"
    flag = "".join(chr(127397 + ord(char)) for char in code)
    return flag + " " + code + " · " + NAMES.get(code, code)


@lru_cache(maxsize=2048)
def lookup(ip):
    if not ip:
        return "", "", ""
    try:
        addr = ip_address(ip)
    except ValueError:
        return "IP không hợp lệ", "", ""
    addr = getattr(addr, "ipv4_mapped", None) or addr
    if addr.is_loopback:
        return "Máy cục bộ", "", ""
    if addr.is_link_local:
        return "Liên kết cục bộ", "", ""
    if any(addr in block for block in PRIVATE):
        return "Mạng nội bộ", "", ""
    if addr in CGN:
        return "Mạng dùng chung (CGNAT)", "", ""
    if not addr.is_global or addr.is_multicast or addr.is_reserved:
        return "Địa chỉ đặc biệt", "", ""
    address = str(addr)
    db = reader(addr.version)
    if db is None:
        return "Thiếu dữ liệu GeoIP", "", address
    try:
        row = db.get(address) or {}
        code = row.get("country_code", "")
        parts = []
        for field in ("city", "state1"):
            value = " ".join((row.get(field) or "").split())[:48]
            if value and value not in parts:
                parts.append(value)
        if re.fullmatch("[A-Z]{2}", code) and code != "ZZ":
            parts.append(country_name(code))
        else:
            code = ""
        return ", ".join(parts) or "Chưa rõ khu vực", code, address
    except Exception:
        return "Chưa rõ khu vực", "", address


@lru_cache(maxsize=2048)
def network(address):
    if not address:
        return ""
    try:
        row = open_file("asn")[0].get(address) or {}
        number = int(row.get("autonomous_system_number", 0))
        org = " ".join((row.get("autonomous_system_organization") or "").split())[:64]
        return ("AS" + str(number) + " " + org).strip() if number else ""
    except Exception:
        return ""


def region(ip):
    label, _, addr = lookup(ip)
    return " · ".join(filter(None, (label, network(addr))))


@lru_cache(maxsize=1)
def signature():
    versions = []
    for key in FILES:
        db, _ = open_file(key)
        versions.append(str(db.metadata().build_epoch) if db else "-")
    return "/".join(versions)
