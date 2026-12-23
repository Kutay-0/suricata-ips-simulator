"""Suricata karar motoru: mod, policy, kural istisnaları ve eşikler."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from .config import LabConfig
from .network import Network
from .packet import Packet
from .rules import Rule, RuleSet

CLOCK_START = datetime(2026, 12, 22, 5, 44, 52, tzinfo=timezone.utc)

GECTI, UYARI, DUSTU = "Geçti", "Uyarı", "Düştü"


@dataclass
class RuleHit:
    rule: Rule
    action: str          # policy ve istisnalardan sonraki aksiyon
    applied: bool        # eşik aksiyonun uygulanmasına izin verdi mi
    logged: bool         # eve.json'a yazıldı mı


@dataclass
class Verdict:
    mode: str
    inspected: bool
    decision: str
    hits: list[RuleHit] = field(default_factory=list)
    events: list[dict] = field(default_factory=list)
    note: str = ""


class SuricataSim:
    def __init__(self, cfg: LabConfig, rules: RuleSet, network: Network):
        self.cfg = cfg
        self.rules = rules
        self.network = network
        self.policies = sorted(cfg.suricata.get("policies", []), key=lambda p: p["priority"])
        self.overrides: dict[int, str] = {
            o["sid"]: o["action"] for o in cfg.suricata.get("rule_overrides", [])}
        self._threshold_state: dict[tuple, dict] = {}
        self._dropped_flows: set[tuple] = set()

    def reset(self) -> None:
        self._threshold_state.clear()
        self._dropped_flows.clear()

    @staticmethod
    def _flow_key(pkt: Packet) -> tuple:
        return (pkt.proto, pkt.src, pkt.sport, pkt.dst, pkt.dport)

    # ------------------------------------------------------------ aksiyon

    def effective_action(self, rule: Rule) -> str:
        action = rule.action
        for policy in self.policies:
            if rule.ruleset in policy["rulesets"] and action == policy["match_action"]:
                action = policy["new_action"]
                break
        # Kurallar sekmesinde elle verilen aksiyon policy'den önce gelir
        return self.overrides.get(rule.sid, action)

    def set_override(self, sid: int, action: str | None) -> None:
        if action is None:
            self.overrides.pop(sid, None)
        else:
            self.overrides[sid] = action

    def _threshold(self, rule: Rule, pkt: Packet, t: float, inline: bool) -> tuple[bool, bool]:
        th = rule.threshold
        if not th:
            return True, True
        key = (rule.sid, pkt.src if th["track"] == "by_src" else pkt.dst)
        state = self._threshold_state.get(key)
        if state is None or t - state["start"] >= th["seconds"]:
            state = {"start": t, "count": 0}
            self._threshold_state[key] = state
        state["count"] += 1
        n, limit = state["count"], th["count"]
        if th["type"] == "limit":
            return True, n <= limit
        if th["type"] == "threshold":
            return (n % limit == 0,) * 2
        # type both: eşiğe kadar hiçbir şey olmaz.
        # Lab S4 (IPS): eşikten sonraki her paket düşürülüp loglandı.
        # Lab S1 (IDS): pencere başına tek uyarı.
        if n < limit:
            return False, False
        return True, (True if inline else n == limit)

    # ------------------------------------------------------------ karar

    def process(self, pkt: Packet, mode: str, t: float = 0.0) -> Verdict:
        mode_cfg = self.cfg.suricata["modes"][mode]
        if not mode_cfg["inspect"]:
            return Verdict(mode, False, GECTI, note="Suricata kapalı, paket incelenmedi")
        if not self.network.inspected(pkt.src, pkt.dst):
            return Verdict(mode, False, GECTI, note="Paket izlenen arayüzden geçmiyor")

        inline = mode_cfg["inline"]
        hits = []
        for rule in self.rules.enabled_rules:
            if not rule.matches(pkt):
                continue
            action = self.effective_action(rule)
            applied, logged = self._threshold(rule, pkt, t, inline)
            hits.append(RuleHit(rule, action, applied, logged))

        if any(h.applied and h.action == "pass" for h in hits):
            return Verdict(mode, True, GECTI, hits, note="pass kuralı eşleşti")

        dropped = inline and any(h.applied and h.action in ("drop", "reject") for h in hits)
        flow_key = self._flow_key(pkt)
        if dropped and pkt.proto == "tcp":
            self._dropped_flows.add(flow_key)
        elif inline and pkt.proto == "tcp" and flow_key in self._dropped_flows:
            # Kurala takılmayan paket, daha önce düşürülmüş bir bağlantıya ait
            return Verdict(mode, True, DUSTU, hits,
                           note="Bu bağlantı daha önce düşürüldü; akışın kalanı da düşer")
        events = [self._event(pkt, h, dropped, t) for h in hits if h.logged]
        if dropped:
            decision = DUSTU
        elif events:
            decision = UYARI
        else:
            decision = GECTI
        return Verdict(mode, True, decision, hits, events, self._note(hits, dropped, inline))

    @staticmethod
    def _note(hits: list[RuleHit], dropped: bool, inline: bool) -> str:
        if not hits:
            return "Hiçbir kural eşleşmedi"
        first = hits[0]
        if dropped:
            return f"{first.rule.sid} eşleşti, aksiyon drop: paket hedefe ulaşmadı"
        if not any(h.applied for h in hits):
            th = first.rule.threshold
            return (f"{first.rule.sid} eşleşti ama eşik dolmadı "
                    f"({th['count']} eşleşme / {th['seconds']} sn)")
        if not inline and any(h.action == "drop" for h in hits):
            return f"{first.rule.sid} drop olsa da IDS pasif: sadece uyarı verildi"
        if not any(h.logged for h in hits):
            return f"{first.rule.sid} eşleşti, uyarı sınırı dolduğu için loglanmadı"
        return f"{first.rule.sid} eşleşti, uyarı verildi, paket geçti"

    def _event(self, pkt: Packet, hit: RuleHit, dropped: bool, t: float) -> dict:
        ts = CLOCK_START + timedelta(seconds=t)
        return {
            "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%S.%f+0000"),
            "event_type": "alert",
            "src_ip": pkt.src, "src_port": pkt.sport,
            "dest_ip": pkt.dst, "dest_port": pkt.dport,
            "proto": pkt.proto.upper(),
            "alert": {
                "action": "blocked" if dropped and hit.action in ("drop", "reject") else "allowed",
                "signature_id": hit.rule.sid,
                "rev": hit.rule.rev,
                "signature": hit.rule.msg,
                "category": hit.rule.classtype,
            },
        }
