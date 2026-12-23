"""3. aşama: trafik üretici + simülatörün lab senaryolarıyla karşılaştırılması.

Beklenen değerler lab ölçümlerinden (S1-S7) ve test_saldiri.pcap'ten alındı.
"""
import collections

import pytest

from engine.simulator import Simulator
from engine.suricata import DUSTU, GECTI
from engine.traffic import CATALOG, by_group

# test_saldiri.pcap (IPS, S6 sonrası): SYN-ACK dönen 22 port
PCAP_ACIK = {21, 22, 23, 25, 53, 80, 111, 139, 445, 512, 513, 514, 1099, 1524, 2049,
             2121, 3306, 5900, 6000, 6667, 8009, 8180}
# test_saldiri.pcap: nmap'in ikinci kez denediği (IPS'in düşürdüğü) portlar
PCAP_TEKRAR = {1433, 1521, 5432, 5802, 5810}


def portlar(sonuc, tid="syn"):
    return sonuc.outcomes[tid]


def kayitlar(sonuc, **kosul):
    return [r for r in sonuc.records if all(getattr(r, k) == v for k, v in kosul.items())]


def acik_portlar(sonuc):
    return {r.dport for r in sonuc.records if r.flags == "S" and r.response.endswith("SYN-ACK döndü")}


def tekrar_portlari(sonuc):
    return {r.dport for r in sonuc.records if r.attempt == 2}


@pytest.fixture
def sim():
    return Simulator()


def test_s1_syn_ids(sim):
    s = sim.run(["syn"], "ids")
    assert len(acik_portlar(s)) == 23
    assert s.metrics["log"] == 5
    assert s.metrics["dustu"] == 0
    assert abs(s.duration - 0.68) < 0.01                     # nmap: 0.68 sn


def test_pcap_ile_birebir(sim):
    """Varsayılan durum (IPS, 2010937 alert) = test_saldiri.pcap'in kaydedildiği an."""
    s = sim.run(["syn"], "ips")
    assert acik_portlar(s) == PCAP_ACIK
    assert tekrar_portlari(s) == PCAP_TEKRAR
    syn = [r for r in s.records if r.flags == "S"]
    assert len(syn) == 1006                                  # 1000 + 5 tekrar + 1 keşif
    assert len([r for r in s.records if r.flags == "R"]) == 22
    tekrar = [r for r in syn if r.attempt == 2]
    ilk = next(r for r in syn if r.dport == tekrar[0].dport and r.attempt == 1)
    assert tekrar[0].sport == ilk.sport + 2                   # 39332 -> 39334


def test_s4_ips_s6_oncesi(sim):
    sim.engine.set_override(2010937, None)
    s = sim.run(["syn"], "ips")
    acik = acik_portlar(s)
    assert len(acik) == 21                                    # 23 -> 21
    assert {3306, 5432}.isdisjoint(acik)
    assert 5900 in acik                                       # 5900-5920 kuralı kapalı
    assert abs(s.duration - 2.12) < 0.02                      # nmap: 2.12 sn


def test_s2_agresif_ids(sim):
    s = sim.run(["aggressive"], "ids")
    sayim = collections.Counter(e["alert"]["signature_id"] for e in s.events)
    assert sayim == {2009358: 58, 2010939: 9, 2010937: 7, 2023753: 4, 2010936: 1,
                     2010935: 1, 2002910: 1, 2001219: 1, 2018489: 1}
    assert s.duration == pytest.approx(227, abs=1)


def test_s3_sqli_ids(sim):
    s = sim.run(["union", "tautology"], "ids")
    assert kayitlar(s, type_id="union", decision="Uyarı")
    assert not kayitlar(s, type_id="tautology", decision="Uyarı")
    assert s.outcomes["union"].attacker_success                # IDS durdurmaz, veri sızar
    assert s.outcomes["tautology"].attacker_success
    assert s.metrics["algilama_orani"] == 50.0


def test_s5_sqli_ips(sim):
    s = sim.run(["union", "tautology"], "ips")
    union = [r for r in kayitlar(s, type_id="union") if r.flags == "PA"]
    assert len(union) == 9                                    # PCAP: istek 9 kez gönderildi
    assert all(r.decision == DUSTU for r in union)
    # Her yeniden gönderim kurala tekrar takılır ve loglanır (S6'daki nc gibi)
    assert sum(len(r.events) for r in union) == 9
    assert not s.outcomes["union"].attacker_success
    assert s.outcomes["tautology"].attacker_success
    assert s.metrics["algilama_orani"] == 50.0
    assert s.metrics["engelleme_orani"] == 50.0


def test_s7_ozel_kural(sim):
    sim.rules.set_enabled(9000001, True)
    s = sim.run(["union", "tautology"], "ids")
    assert s.metrics["algilama_orani"] == 100.0


@pytest.mark.parametrize("mod", ["off", "ids", "ips"])
def test_guvenli_trafik_hic_takilmaz(sim, mod):
    s = sim.run([t.id for t in by_group("guvenli")], mod)
    assert all(r.decision == GECTI for r in s.records)
    assert s.metrics["yanlis_pozitif"] == 0


def test_yavas_tarama_esigi_atlatir(sim):
    s = sim.run(["slow"], "ips")
    assert tekrar_portlari(s) == {1433, 1521, 5432}           # VNC eşiği dolmadı
    assert not {r.dport for r in s.records if r.decision == DUSTU} & set(range(5800, 5821))


@pytest.mark.parametrize("tid", ["fin", "xmas", "null"])
def test_gizli_taramalar_bu_kural_setinde_gorunmez(sim, tid):
    s = sim.run([tid], "ips")
    assert s.metrics["log"] == 0
    assert "23 port open|filtered" in s.outcomes[tid].summary


def test_karisik_calisma(sim):
    s = sim.run(["syn", "union", "web", "ping"], "ips")
    zamanlar = [r.time for r in s.records]
    assert zamanlar == sorted(zamanlar)
    tarama_bitis = max(r.time for r in s.records if r.type_id == "syn")
    for tid in ("union", "web", "ping"):                      # tarama sürerken başlıyorlar
        assert min(r.time for r in s.records if r.type_id == tid) < tarama_bitis
    assert set(s.outcomes) == {"syn", "union", "web", "ping"}
    assert s.metrics["yanlis_pozitif"] == 0
    assert s.metrics["saldiri"] == 2


def test_gecikme_modlara_gore(sim):
    ort = {m: sim.run(["syn"], m).metrics["ort_gecikme_ms"] for m in ("off", "ids", "ips")}
    assert ort["off"] == pytest.approx(2.435, abs=0.1)
    assert ort["ids"] == pytest.approx(2.552, abs=0.1)
    assert ort["ips"] == pytest.approx(3.140, abs=0.1)


def test_ayni_seed_ayni_sonuc():
    a = Simulator().run(["syn", "union", "web"], "ips")
    b = Simulator().run(["syn", "union", "web"], "ips")
    assert [(r.time, r.dport, r.decision, r.latency_ms) for r in a.records] == \
           [(r.time, r.dport, r.decision, r.latency_ms) for r in b.records]


def test_katalog_eksiksiz():
    assert len(by_group("port_tarama")) == 11
    assert len(by_group("sqli")) == 6
    assert len(by_group("guvenli")) == 6
    assert {t.id for t in CATALOG.values() if t.measured} >= {"syn", "aggressive", "union",
                                                              "tautology"}
