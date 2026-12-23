"""Simülasyonda dolaşan paket ve cevap tipleri."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class HttpRequest:
    method: str = "GET"
    uri: str = "/"
    user_agent: str = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
    host: str = ""


@dataclass
class Packet:
    src: str
    dst: str
    proto: str                     # tcp, udp, icmp
    sport: int = 0
    dport: int = 0
    flags: str = ""                # TCP bayrakları: S, A, F, R, P, U (ör. "S", "FPU", "")
    payload: bytes = b""
    http: HttpRequest | None = None
    established: bool = False      # kurulmuş bağlantı içindeki veri paketi mi
    label: str = ""                # tabloda görünecek kısa açıklama
    category: str = ""             # tarama, sqli, guvenli
    attempt: int = 1               # nmap'in kaçıncı denemesi

    def has(self, flag: str) -> bool:
        return flag in self.flags


@dataclass
class Response:
    kind: str                      # syn-ack, rst, none, ack, icmp-unreachable, echo-reply, udp-reply, http
    detail: str = ""
    http_status: int | None = None
    rows: list[tuple[str, str]] = field(default_factory=list)
    extra_delay_ms: float = 0.0
