"""Ağ modeli: bölgeler, OPNsense üzerinden geçiş ve ölçülmüş gecikme."""
from __future__ import annotations

import ipaddress
import random

from .config import LabConfig


class Network:
    def __init__(self, cfg: LabConfig):
        self.cfg = cfg

    def zone_of(self, ip: str) -> str | None:
        addr = ipaddress.ip_address(ip)
        for name, zone in self.cfg.zones.items():
            if addr in zone.network:
                return name
        return None

    def in_home_net(self, ip: str) -> bool:
        return ipaddress.ip_address(ip) in self.cfg.home_net

    def crosses_firewall(self, src: str, dst: str) -> bool:
        # Bölgeler farklıysa trafik OPNsense'ten geçmek zorunda ("tek kapı")
        return self.zone_of(src) != self.zone_of(dst)

    def path(self, src: str, dst: str) -> list[str]:
        if not self.crosses_firewall(src, dst):
            return [src, dst]
        ifs = self.cfg.firewall["interfaces"]
        return [src,
                f"OPNsense {ifs[self.zone_of(src)]['if']}",
                f"OPNsense {ifs[self.zone_of(dst)]['if']}",
                dst]

    def hops(self, src: str, dst: str) -> int:
        return 2 if self.crosses_firewall(src, dst) else 1

    def ttl_at_destination(self, src: str, dst: str, initial_ttl: int = 64) -> int:
        # Her yönlendirici TTL'i 1 azaltır; lab'da 64 -> 63 gördük
        return initial_ttl - (self.hops(src, dst) - 1)

    def inspected(self, src: str, dst: str) -> bool:
        # Suricata sadece izlenen arayüzden (LAN/em1) geçen trafiği görür
        watched = self.cfg.suricata["monitored_zone"]
        return self.crosses_firewall(src, dst) and watched in (
            self.zone_of(src), self.zone_of(dst))


class LatencyModel:
    """Lab ping ölçümlerinden (ortalama + sapma) gecikme üretir."""

    def __init__(self, cfg: LabConfig, seed: int | None = None):
        self.ping = cfg.measurements["ping_ms"]
        self.http = cfg.measurements["http_req_per_s"]
        self.rng = random.Random(cfg.seed if seed is None else seed)

    def sample(self, mode: str) -> float:
        m = self.ping[mode]
        value = self.rng.gauss(m["mean"], m["mdev"])
        return round(max(value, m["mean"] * 0.3), 3)

    def mean(self, mode: str) -> float:
        return self.ping[mode]["mean"]

    def throughput(self, mode: str) -> float:
        return self.http[mode]
