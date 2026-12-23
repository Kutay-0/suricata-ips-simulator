"""Lab senaryoları (S1-S7 ve gecikme ölçümü).

Her senaryo, lab'daki mod ve kural ayarlarıyla temiz bir simülatörde çalışır ve
sonucu lab'da ölçtüğümüz değerlerle yan yana koyar.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Callable

from .simulator import RunResult, Simulator
from .suricata import DUSTU

# S6'dan önce 2010937 de policy gereği drop'taydı
BEFORE_S6 = {2010937: None}


@dataclass
class Check:
    label: str
    lab: str
    sim: str
    ok: bool


@dataclass
class ScenarioResult:
    scenario: "Scenario"
    checks: list[Check]
    runs: dict[str, RunResult] = field(default_factory=dict)

    @property
    def passed(self) -> bool:
        return all(c.ok for c in self.checks)

    @property
    def score(self) -> str:
        return f"{sum(c.ok for c in self.checks)}/{len(self.checks)}"


@dataclass
class Scenario:
    id: str
    title: str
    lab_setup: str
    question: str
    func: Callable[["Scenario"], ScenarioResult]
    calibrated: bool = False
    note: str = ""

    def run(self) -> ScenarioResult:
        return self.func(self)


# ---------------------------------------------------------------- yardımcılar

def fresh(overrides: dict | None = None, enabled: dict | None = None) -> Simulator:
    """Kurallar dosyadan, ayarlar config'den: kullanıcının arayüzdeki değişikliklerinden bağımsız."""
    sim = Simulator()
    for sid, action in (overrides or {}).items():
        sim.engine.set_override(sid, action)
    for sid, on in (enabled or {}).items():
        sim.rules.set_enabled(sid, on)
    return sim


def open_ports(run: RunResult) -> set[int]:
    return {r.dport for r in run.records if r.flags == "S" and r.response_kind == "syn-ack"}


def dropped_ports(run: RunResult) -> list[int]:
    return sorted({r.dport for r in run.records if r.flags == "S" and r.decision == DUSTU})


def sid_counts(run: RunResult) -> Counter:
    return Counter(e["alert"]["signature_id"] for e in run.events)


def sec(x: float) -> str:
    return f"{x:.2f}".replace(".", ",") + " sn"


def ms(x: float) -> str:
    return f"{x:.3f}".replace(".", ",") + " ms"


def pct(x) -> str:
    return "-" if x is None else f"%{x:g}".replace(".", ",")


def eq(label: str, lab, sim) -> Check:
    return Check(label, str(lab), str(sim), str(lab) == str(sim))


def alerted(run: RunResult, tid: str) -> set[int]:
    return {e["alert"]["signature_id"] for r in run.records if r.type_id == tid for e in r.events}


# ---------------------------------------------------------------- senaryolar

def _s1(sc):
    run = fresh(BEFORE_S6).run(["syn"], "ids")
    return ScenarioResult(sc, [
        eq("Açık port", 23, len(open_ports(run))),
        eq("Uyarı sayısı", 5, run.metrics["log"]),
        eq("Uyarı veren farklı kural", 5, len(sid_counts(run))),
        eq("Engellenen paket", 0, run.metrics["dustu"]),
        Check("Tarama süresi", sec(0.68), sec(run.duration), abs(run.duration - 0.68) < 0.05),
    ], {"IDS": run})


def _s2(sc):
    run = fresh(BEFORE_S6).run(["aggressive"], "ids")
    c = sid_counts(run)
    db = c[2010939] + c[2010937] + c[2010936] + c[2010935]
    small = c[2002910] + c[2001219] + c[2018489]
    return ScenarioResult(sc, [
        eq("Toplam uyarı", 83, run.metrics["log"]),
        eq("Uyarı veren farklı kural", 9, len(c)),
        eq("Nmap Scripting Engine User-Agent", 58, c[2009358]),
        eq("Veritabanı portları (PostgreSQL, MySQL, Oracle, MSSQL)", 18, db),
        eq("MS Terminal Server, standart dışı port", 4, c[2023753]),
        eq("VNC / SSH / OS tespiti", 3, small),
        Check("Tarama süresi", sec(227), sec(run.duration), abs(run.duration - 227) < 2),
    ], {"IDS": run})


def _sqli_checks(run: RunResult, mode: str) -> list[Check]:
    normal = alerted(run, "dvwa_normal")
    union_sids = alerted(run, "union")
    taut = alerted(run, "tautology")
    o = run.outcomes
    checks = [eq("Normal istek (id=1)", "Uyarı yok", "Uyarı yok" if not normal else "Uyarı var")]
    if mode == "ids":
        checks += [
            eq("UNION", "Yakalandı (2010963)",
               f"Yakalandı ({', '.join(map(str, sorted(union_sids)))})" if union_sids else "Yakalanmadı"),
            eq("Tautoloji (OR)", "Yakalanmadı", "Yakalandı" if taut else "Yakalanmadı"),
            eq("Veri sızdı mı", "Evet, iki saldırıda da",
               "Evet, iki saldırıda da" if o["union"].attacker_success and o["tautology"].attacker_success
               else "Hayır"),
            eq("Algılama oranı", pct(50.0), pct(run.metrics["algilama_orani"])),
        ]
    else:
        checks += [
            eq("UNION", "Engellendi, sayfa cevap vermedi",
               "Engellendi, sayfa cevap vermedi" if not o["union"].attacker_success else "Geçti"),
            eq("Tautoloji (OR)", "Geçti, veri sızdı",
               "Geçti, veri sızdı" if o["tautology"].attacker_success else "Engellendi"),
            eq("Engelleme oranı", pct(50.0), pct(run.metrics["engelleme_orani"])),
        ]
    return checks


def _s3(sc):
    run = fresh(BEFORE_S6).run(["dvwa_normal", "union", "tautology"], "ids")
    return ScenarioResult(sc, _sqli_checks(run, "ids"), {"IDS": run})


def _s5(sc):
    run = fresh(BEFORE_S6).run(["dvwa_normal", "union", "tautology"], "ips")
    return ScenarioResult(sc, _sqli_checks(run, "ips"), {"IPS": run})


def _s4(sc):
    run = fresh(BEFORE_S6).run(["syn"], "ips")
    acik = open_ports(run)
    dusen = dropped_ports(run)
    vnc = [p for p in dusen if 5800 <= p <= 5820]
    return ScenarioResult(sc, [
        eq("Açık port (Kapalı modda 23)", 21, len(acik)),
        eq("3306 ve 5432", "filtered",
           "filtered" if {3306, 5432}.isdisjoint(acik) and {3306, 5432} <= set(dusen) else "açık"),
        Check("Engellenen port", "6 (1433, 1521, 3306, 5432, 5811, 5815)",
              f"{len(dusen)} ({', '.join(map(str, dusen))})", len(dusen) == 6),
        Check("VNC aralığında engellenen", "2 port (5811, 5815)",
              f"{len(vnc)} port ({', '.join(map(str, vnc))})", len(vnc) == 2),
        eq("5900 (VNC)", "Açık kaldı", "Açık kaldı" if 5900 in acik else "Engellendi"),
        Check("Tarama süresi", sec(2.12), sec(run.duration), abs(run.duration - 2.12) < 0.05),
    ], {"IPS": run})


def _s6(sc):
    before = fresh(BEFORE_S6).run(["mysql_client"], "ips")
    after = fresh().run(["mysql_client"], "ips")     # config: 2010937 -> alert
    actions_before = {e["alert"]["action"] for e in before.events}
    actions_after = {e["alert"]["action"] for e in after.events}
    short = {True: "Bağlantı açıldı", False: "Zaman aşımı"}
    return ScenarioResult(sc, [
        eq("2010937 drop iken nc 3306", "Zaman aşımı",
           short[bool(before.outcomes["mysql_client"].attacker_success)]),
        eq("Bu sırada log", "blocked", ", ".join(sorted(actions_before)) or "yok"),
        eq("2010937 alert'e çekilince nc 3306", "Bağlantı açıldı",
           short[bool(after.outcomes["mysql_client"].attacker_success)]),
        eq("Bu sırada log", "allowed", ", ".join(sorted(actions_after)) or "yok"),
    ], {"Kural drop": before, "Kural alert": after})


def _s7(sc):
    off = fresh().run(["union", "tautology"], "ids")
    on = fresh(enabled={9000001: True}).run(["union", "tautology"], "ids")
    msgs = {e["alert"]["signature"] for r in on.records if r.type_id == "tautology" for e in r.events}
    frac = lambda run: f"{run.metrics['algilanan']}/{run.metrics['saldiri']}"
    return ScenarioResult(sc, [
        eq("Özel kural kapalıyken algılama", "1/2", frac(off)),
        eq("Özel kural açıkken algılama", "2/2", frac(on)),
        eq("Tautoloji isteğindeki uyarı", "LOCAL SQLi OR Tautology 1=1",
           ", ".join(sorted(msgs)) or "yok"),
    ], {"Kural kapalı": off, "Kural açık": on})


LAB_PING = {"off": 2.435, "ids": 2.552, "ips": 3.140}


def _olcum(sc):
    sim = fresh()
    runs = {m: sim.run(["ping50"], m) for m in ("off", "ids", "ips")}
    avg = {m: runs[m].metrics["ort_gecikme_ms"] for m in runs}
    names = {"off": "Kapalı", "ids": "IDS", "ips": "IPS"}
    checks = [Check(f"Ortalama gecikme, {names[m]}", ms(LAB_PING[m]), ms(avg[m]),
                    abs(avg[m] - LAB_PING[m]) < 0.15) for m in runs]
    fark = avg["ips"] - avg["off"]
    checks.append(Check("IPS'in getirdiği ek gecikme", "+0,705 ms (%29)",
                        f"+{fark:.3f} ms (%{100 * fark / avg['off']:.0f})".replace(".", ","),
                        abs(fark - 0.705) < 0.2))
    return ScenarioResult(sc, checks, {names[m]: runs[m] for m in runs})


SCENARIOS: list[Scenario] = [
    Scenario("S1", "SYN taraması, IDS", "Suricata IDS modunda; Kali'den nmap -sS 192.168.20.10",
             "Sessiz bir port taraması fark ediliyor mu?", _s1),
    Scenario("S2", "Agresif tarama, IDS", "Suricata IDS modunda; Kali'den nmap -A 192.168.20.10",
             "Gürültülü bir tarama ne kadar uyarı üretiyor?", _s2, calibrated=True,
             note="NSE betiklerinin bağlantı sayıları bu senaryonun uyarı dağılımına göre "
                  "ayarlandı; bu yüzden uyum tasarım gereğidir."),
    Scenario("S3", "SQL Injection, IDS", "IDS modunda DVWA (low) arama kutusuna normal istek, "
             "UNION ve tautoloji", "IDS hangi SQLi türünü görüyor, saldırıyı durdurabiliyor mu?", _s3),
    Scenario("S4", "SYN taraması, IPS", "IPS (Netmap, inline) modunda, scan ve web_server "
             "kategorileri drop'ta; nmap -sS", "IPS saldırganın gördüğü portları değiştiriyor mu?", _s4,
             note="Hangi iki VNC portunun düştüğü nmap'in rastgele port sırasına bağlı. "
                  "Simülatör test_saldiri.pcap'teki sırayı kullanıyor (5802, 5810); "
                  "S4'teki taramada sıra farklıydı (5811, 5815). Sayı her iki durumda 2."),
    Scenario("S5", "SQL Injection, IPS", "IPS modunda S3'teki üç istek",
             "IPS yakaladığı saldırıyı durduruyor mu?", _s5),
    Scenario("S6", "Yanlış pozitif ayıklama", "IPS modunda meşru MySQL bağlantısı (nc 3306); "
             "önce kural drop'ta, sonra alert'e çekildi",
             "Meşru bir bağlantı engelleniyorsa nasıl düzeltilir?", _s6,
             note="OPNsense'in Alerts ekranı düşen her paketi çoğunlukla iki satır gösteriyordu "
                  "(lab'da 10 satır). Simülatör her paketi bir kez loglar (5 deneme)."),
    Scenario("S7", "Özel kural (9000001)", "Tautolojiyi yakalayan kendi kuralımızı ekleyip "
             "aynı saldırıları tekrar denedik", "ET kurallarının kaçırdığını özel kural yakalıyor mu?",
             _s7, note="Lab'da bu test Kali'de PCAP üzerinden (suricata -r) yapıldı. "
                       "Burada aynı istekler canlı trafik olarak tekrarlanıyor."),
    Scenario("Ö", "Gecikme ölçümü", "Kapalı, IDS ve IPS durumlarında 50 paketlik ping",
             "IDS/IPS ağı ne kadar yavaşlatıyor?", _olcum),
]


def get(scenario_id: str) -> Scenario:
    return next(s for s in SCENARIOS if s.id == scenario_id)
