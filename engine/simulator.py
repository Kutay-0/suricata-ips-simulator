"""Simülasyon döngüsü: trafik türlerini zaman sırasına göre çalıştırır.

Her paket sırayla: Suricata motoru -> (düşmediyse) hedef -> cevap.
Seçilen türler aynı anda başlar; olay kuyruğu paketleri zamana göre karıştırır.
"""
from __future__ import annotations

import heapq
import itertools
import random
import statistics
from dataclasses import dataclass, field

from .config import ROOT, LabConfig, load_config
from .network import LatencyModel, Network
from .packet import Response
from .rules import RuleSet, default_variables
from .suricata import DUSTU, GECTI, UYARI, SuricataSim
from .target import Metasploitable
from .traffic import CATALOG, GROUPS, Ctx, Outcome, Send, Wait

MODE_NAMES = {"off": "Kapalı", "ids": "IDS", "ips": "IPS"}
ATTACK_GROUPS = ("port_tarama", "sqli")


@dataclass
class PacketRecord:
    no: int
    time: float
    type_id: str
    type_name: str
    group: str
    src: str
    sport: int
    dst: str
    dport: int
    proto: str
    flags: str
    label: str
    attempt: int
    decision: str
    sids: list[int]
    note: str
    response: str
    response_kind: str             # syn-ack, rst, http, ... ya da "dropped"
    latency_ms: float | None
    events: list[dict] = field(default_factory=list)
    rules_info: list[dict] = field(default_factory=list)   # çalıştırma anındaki kural bilgisi


@dataclass
class RunResult:
    mode: str
    type_ids: list[str]
    records: list[PacketRecord]
    outcomes: dict[str, Outcome]
    duration: float
    metrics: dict

    @property
    def events(self) -> list[dict]:
        return [e for r in self.records for e in r.events]


class Simulator:
    def __init__(self, cfg: LabConfig | None = None, rules_dir=None, seed: int | None = None):
        self.cfg = cfg or load_config()
        self.network = Network(self.cfg)
        self.rules = RuleSet.load_dir(rules_dir or ROOT / "rules",
                                      default_variables(self.cfg.suricata["home_net"]))
        self.engine = SuricataSim(self.cfg, self.rules, self.network)
        self.target = Metasploitable(self.cfg.target)
        self.seed = self.cfg.seed if seed is None else seed
        self._rules_dir = rules_dir or ROOT / "rules"

    def reload_rules(self) -> None:
        """Kuralları dosyadan, istisnaları config'den yeniden yükler (lab ayarları)."""
        self.rules = RuleSet.load_dir(self._rules_dir,
                                      default_variables(self.cfg.suricata["home_net"]))
        self.engine.rules = self.rules
        self.engine.overrides = {o["sid"]: o["action"]
                                 for o in self.cfg.suricata.get("rule_overrides", [])}

    def run(self, type_ids: list[str], mode: str) -> RunResult:
        if mode not in self.cfg.suricata["modes"]:
            raise ValueError(f"Bilinmeyen mod: {mode}")
        unknown = [t for t in type_ids if t not in CATALOG]
        if unknown:
            raise ValueError(f"Bilinmeyen trafik türü: {unknown}")

        rng = random.Random(self.seed)
        latency = LatencyModel(self.cfg, self.seed)
        ctx = Ctx(self.cfg, rng)
        self.engine.reset()

        gens = {tid: CATALOG[tid].run(ctx) for tid in type_ids}
        clocks = {tid: 0.0 for tid in type_ids}
        outcomes: dict[str, Outcome] = {}
        queue: list = []
        order = itertools.count()

        def advance(tid: str, value: Response | None) -> None:
            ctx.now = clocks[tid]
            try:
                action = gens[tid].send(value)
            except StopIteration as stop:
                outcomes[tid] = stop.value
                return
            delay = action.gap if isinstance(action, Send) else action.seconds
            heapq.heappush(queue, (clocks[tid] + delay, next(order), tid, action))

        for tid in type_ids:
            advance(tid, None)

        records: list[PacketRecord] = []
        while queue:
            t, _, tid, action = heapq.heappop(queue)
            clocks[tid] = t
            if isinstance(action, Wait):
                advance(tid, None)
                continue

            tt = CATALOG[tid]
            pkt = action.pkt
            pkt.category = tt.group
            verdict = self.engine.process(pkt, mode, t)
            resp = None if verdict.decision == DUSTU else self.target.respond(pkt)
            answered = resp is not None and resp.kind != "none"
            records.append(PacketRecord(
                no=len(records) + 1, time=round(t, 6), type_id=tid, type_name=tt.name,
                group=tt.group, src=pkt.src, sport=pkt.sport, dst=pkt.dst, dport=pkt.dport,
                proto=pkt.proto, flags=pkt.flags, label=pkt.label, attempt=pkt.attempt,
                decision=verdict.decision,
                sids=sorted({h.rule.sid for h in verdict.hits}),
                note=verdict.note,
                response=("Cevap yok (paket düşürüldü)" if resp is None else resp.detail),
                response_kind="dropped" if resp is None else resp.kind,
                latency_ms=latency.sample(mode) if answered else None,
                events=verdict.events,
                rules_info=[{"sid": h.rule.sid, "msg": h.rule.msg, "ruleset": h.rule.ruleset,
                             "action": h.action, "threshold": h.rule.threshold}
                            for h in verdict.hits],
            ))
            advance(tid, resp)

        duration = max(clocks.values(), default=0.0)
        metrics = compute_metrics(records, type_ids, duration)
        return RunResult(mode, list(type_ids), records, outcomes, round(duration, 3), metrics)


def compute_metrics(records: list[PacketRecord], type_ids: list[str], duration: float) -> dict:
    lat = [r.latency_ms for r in records if r.latency_ms is not None]
    attacks = [t for t in type_ids if CATALOG[t].group in ATTACK_GROUPS]
    detected = [t for t in attacks
                if any(r.type_id == t and (r.events or r.decision == DUSTU) for r in records)]
    blocked = [t for t in attacks
               if any(r.type_id == t and r.decision == DUSTU for r in records)]
    false_pos = [r for r in records if r.group not in ATTACK_GROUPS and r.decision != GECTI]

    def rate(part, whole):
        return round(100 * len(part) / len(whole), 1) if whole else None

    return {
        "gonderilen": len(records),
        "gecti": sum(r.decision == GECTI for r in records),
        "uyari": sum(r.decision == UYARI for r in records),
        "dustu": sum(r.decision == DUSTU for r in records),
        "log": sum(len(r.events) for r in records),
        "ort_gecikme_ms": round(statistics.mean(lat), 3) if lat else None,
        "sure_s": round(duration, 3),
        "saldiri": len(attacks),
        "algilanan": len(detected),
        "engellenen": len(blocked),
        "algilama_orani": rate(detected, attacks),
        "engelleme_orani": rate(blocked, attacks),
        "yanlis_pozitif": len(false_pos),
    }
