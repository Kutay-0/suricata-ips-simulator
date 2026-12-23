"""config/lab.yaml dosyasını okur."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG = ROOT / "config" / "lab.yaml"


@dataclass
class Zone:
    name: str
    network: ipaddress.IPv4Network
    interface: str
    description: str = ""


@dataclass
class Host:
    name: str
    ip: str
    zone: str
    role: str
    os: str = ""
    open_tcp: dict[int, str] = field(default_factory=dict)
    open_udp: dict[int, str] = field(default_factory=dict)
    versions: dict[int, str] = field(default_factory=dict)
    os_guess: str = ""


@dataclass
class LabConfig:
    name: str
    seed: int
    zones: dict[str, Zone]
    hosts: dict[str, Host]
    firewall: dict
    suricata: dict
    measurements: dict

    @property
    def home_net(self) -> ipaddress.IPv4Network:
        return ipaddress.ip_network(self.suricata["home_net"])

    @property
    def attacker(self) -> Host:
        return next(h for h in self.hosts.values() if h.role == "attacker")

    @property
    def target(self) -> Host:
        return next(h for h in self.hosts.values() if h.role == "target")


def load_config(path: str | Path = DEFAULT_CONFIG) -> LabConfig:
    with open(path, encoding="utf-8") as f:
        raw = yaml.safe_load(f)

    zones = {
        name: Zone(name, ipaddress.ip_network(z["subnet"]), z["interface"],
                   z.get("description", ""))
        for name, z in raw["zones"].items()
    }
    hosts = {
        name: Host(
            name=name,
            ip=h["ip"],
            zone=h["zone"],
            role=h["role"],
            os=h.get("os", ""),
            open_tcp={int(p): s for p, s in (h.get("open_tcp") or {}).items()},
            open_udp={int(p): s for p, s in (h.get("open_udp") or {}).items()},
            versions={int(p): s for p, s in (h.get("versions") or {}).items()},
            os_guess=h.get("os_guess", ""),
        )
        for name, h in raw["hosts"].items()
    }
    return LabConfig(
        name=raw["lab"]["name"],
        seed=int(raw["lab"].get("seed", 42)),
        zones=zones,
        hosts=hosts,
        firewall=raw["firewall"],
        suricata=raw["suricata"],
        measurements=raw["measurements"],
    )
