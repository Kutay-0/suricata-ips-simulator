"""Hedef modeli: Metasploitable2 portları ve DVWA (low) SQLi sayfası."""
from __future__ import annotations

import re
from urllib.parse import parse_qs, unquote_plus, urlsplit

from .config import Host
from .packet import HttpRequest, Packet, Response

# DVWA'nın varsayılan kullanıcı tablosu (user_id, user, first_name, last_name)
DVWA_USERS = [
    (1, "admin", "admin", "admin"),
    (2, "gordonb", "Gordon", "Brown"),
    (3, "1337", "Hack", "Me"),
    (4, "pablo", "Pablo", "Picasso"),
    (5, "smithy", "Bob", "Smith"),
]
SQLI_PATH = "/dvwa/vulnerabilities/sqli/"
HASH_MASK = "******** (MD5 özeti)"
SQL_ERROR = ("You have an error in your SQL syntax; check the manual that "
             "corresponds to your MySQL server version")

_UNION = re.compile(r"union\s+(all\s+)?select", re.I)
_SLEEP = re.compile(r"sleep\s*\(\s*(\d+)\s*\)", re.I)
_OR = re.compile(r"\bor\b\s*'?\s*(\w+)\s*'?\s*=\s*'?\s*(\w+)", re.I)
_AND = re.compile(r"\band\b\s*'?\s*(\w+)\s*'?\s*=\s*'?\s*(\w+)", re.I)
_ORDER = re.compile(r"order\s+by\s+(\d+)", re.I)


def classify_sqli_input(value: str) -> str:
    """DVWA low'daki sorgu: ... WHERE user_id = '$id'
    Girdinin bu sorguyu nasıl değiştirdiğini sınıflandırır."""
    comment = re.search(r"#|--\s", value)
    effective = value[:comment.start()] if comment else value
    quotes = effective.count("'")
    # Açık kalan tırnak sorguyu bozar; yorum varsa kapanış tırnağı yok sayılır
    valid = (quotes % 2 == 1) if comment else (quotes % 2 == 0)
    if not valid:
        return "error"
    if _SLEEP.search(effective):
        return "time"
    if _UNION.search(effective):
        return "union"
    order = _ORDER.search(effective)
    if order:
        # Sorgu 2 sütun döndürüyor (first_name, last_name)
        return "order_error" if int(order.group(1)) > 2 else "boolean_true"
    m = _OR.search(effective)
    if m and m.group(1).lower() == m.group(2).lower():
        return "tautology"
    m = _AND.search(effective)
    if m:
        return "boolean_true" if m.group(1).lower() == m.group(2).lower() else "boolean_false"
    if effective.strip().isdigit():
        return "normal"
    return "empty"


class Dvwa:
    def handle(self, req: HttpRequest) -> Response:
        parts = urlsplit(req.uri)
        if parts.path != SQLI_PATH:
            return Response("http", "Sayfa döndü", http_status=200)

        raw = parse_qs(parts.query, keep_blank_values=True).get("id", [""])[0]
        value = unquote_plus(raw)
        kind = classify_sqli_input(value)
        lead = re.match(r"\s*(\d+)", value)
        user_id = int(lead.group(1)) if lead else None
        own = [(u[2], u[3]) for u in DVWA_USERS if u[0] == user_id]

        if kind == "error":
            return Response("http", f"SQL hatası: {SQL_ERROR}", http_status=200)
        if kind == "order_error":
            col = _ORDER.search(value).group(1)
            return Response("http", f"SQL hatası: Unknown column '{col}' in 'order clause'",
                            http_status=200)
        if kind == "time":
            delay = int(_SLEEP.search(value).group(1))
            return Response("http", f"Cevap {delay} sn gecikti (zaman tabanlı kör SQLi)",
                            http_status=200, extra_delay_ms=delay * 1000)
        if kind == "union":
            if re.search(r"\busers\b", value, re.I):
                rows = own + [(u[1], HASH_MASK) for u in DVWA_USERS]
                return Response("http", "Kullanıcı adları ve parola özetleri sızdı",
                                http_status=200, rows=rows)
            if re.search(r"database\(\)|user\(\)", value, re.I):
                return Response("http", "Veritabanı adı ve bağlantı kullanıcısı sızdı",
                                http_status=200, rows=own + [("dvwa", "root@localhost")])
            return Response("http", "UNION sorgusu ek satır döndürdü",
                            http_status=200, rows=own + [("", "")])
        if kind == "tautology":
            rows = [(u[2], u[3]) for u in DVWA_USERS]
            return Response("http", "Koşul her zaman doğru: tüm kullanıcılar listelendi",
                            http_status=200, rows=rows)
        if kind == "boolean_false":
            return Response("http", "Koşul yanlış: sonuç boş", http_status=200)
        if kind in ("boolean_true", "normal"):
            return Response("http", f"{len(own)} kayıt döndü", http_status=200, rows=own)
        return Response("http", "Sonuç boş", http_status=200)


class Metasploitable:
    def __init__(self, host: Host):
        self.host = host
        self.dvwa = Dvwa()

    def is_open(self, proto: str, port: int) -> bool:
        ports = self.host.open_tcp if proto == "tcp" else self.host.open_udp
        return port in ports

    def respond(self, pkt: Packet) -> Response:
        if pkt.proto == "icmp":
            return Response("echo-reply", "Ping cevabı döndü")
        if pkt.proto == "udp":
            return self._udp(pkt)
        return self._tcp(pkt)

    def _udp(self, pkt: Packet) -> Response:
        if self.is_open("udp", pkt.dport):
            return Response("udp-reply", f"UDP {pkt.dport} servisi cevap verdi")
        return Response("icmp-unreachable", f"UDP {pkt.dport} kapalı: ICMP port unreachable")

    def _tcp(self, pkt: Packet) -> Response:
        is_open = self.is_open("tcp", pkt.dport)

        if pkt.established or pkt.http is not None:
            if not is_open:
                return Response("rst", f"TCP {pkt.dport} kapalı, bağlantı kurulamadı")
            if pkt.http is not None and pkt.dport == 80:
                return self.dvwa.handle(pkt.http)
            return Response("ack", f"TCP {pkt.dport} veriyi kabul etti")

        flags = set(pkt.flags)
        if "R" in flags:
            return Response("none", "RST paketine cevap verilmez")
        if "S" in flags and "A" not in flags:
            if is_open:
                return Response("syn-ack", f"TCP {pkt.dport} açık: SYN-ACK döndü")
            return Response("rst", f"TCP {pkt.dport} kapalı: RST döndü")
        if "A" in flags and "S" not in flags:
            return Response("rst", "ACK paketine RST döndü (port filtrelenmemiş)")
        if not flags & {"S", "A", "R"}:
            # FIN / NULL / Xmas: Linux açık portta susar, kapalı portta RST döner
            if is_open:
                return Response("none", f"TCP {pkt.dport}: cevap yok (açık ya da filtreli)")
            return Response("rst", f"TCP {pkt.dport} kapalı: RST döndü")
        return Response("none", "Cevap yok")
