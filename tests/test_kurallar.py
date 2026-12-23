"""2. aşama: kural okuyucu ve karar motorunun lab sonuçlarıyla tutarlılığı."""
import itertools
from urllib.parse import quote_plus

import pytest

from engine.config import ROOT, load_config
from engine.network import Network
from engine.packet import HttpRequest, Packet
from engine.rules import RuleError, RuleSet, default_variables, parse_rule
from engine.suricata import DUSTU, GECTI, UYARI, SuricataSim
from engine.target import SQLI_PATH

CFG = load_config()
KALI, HEDEF = CFG.attacker.ip, CFG.target.ip
NSE_UA = "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)"
UNION = "1' UNION SELECT user, password FROM users#"
TAUTOLOJI = "1' OR '1'='1"


def motor(override_kalksin=False):
    rules = RuleSet.load_dir(ROOT / "rules", default_variables(CFG.suricata["home_net"]))
    sim = SuricataSim(CFG, rules, Network(CFG))
    if override_kalksin:                 # S6 düzeltmesinden önceki durum (S4)
        sim.set_override(2010937, None)
    return sim


def syn(port, sport=45288):
    return Packet(KALI, HEDEF, "tcp", sport, port, "S")


_kaynak_port = itertools.count(40000)


def http(value=None, ua=None, uri=None):
    """Her istek ayrı bir TCP bağlantısından (farklı kaynak port) gider."""
    uri = uri or f"{SQLI_PATH}?id={quote_plus(value)}&Submit=Submit"
    req = HttpRequest(uri=uri) if ua is None else HttpRequest(uri=uri, user_agent=ua)
    return Packet(KALI, HEDEF, "tcp", next(_kaynak_port), 80, "PA", http=req, established=True)


# ---------------------------------------------------------------- okuyucu

def test_kurallar_yuklendi():
    sim = motor()
    assert len(sim.rules.rules) == 15
    assert len(sim.rules.enabled_rules) == 12
    kapali = {r.sid for r in sim.rules.rules if not r.enabled}
    assert kapali == {2010938, 2002911, 9000001}


def test_kural_alanlari():
    rs = motor().rules
    vnc = rs.get(2002910)
    assert vnc.ruleset == "emerging-scan"
    assert vnc.threshold == {"type": "both", "track": "by_src", "count": 5, "seconds": 60}
    assert rs.get(2010963).ruleset == "emerging-web_server"
    assert rs.get(9000001).ruleset == "local"
    assert not rs.get(2010937).unsupported


def test_hatali_kural_reddedilir():
    with pytest.raises(RuleError):
        parse_rule('alert tcp any any -> any 80 (msg:"sid yok";)')
    with pytest.raises(RuleError):
        parse_rule("bu bir kural değil")


# ---------------------------------------------------------------- policy

def test_policy_ve_istisna():
    sim = motor()
    assert sim.effective_action(sim.rules.get(2010939)) == "drop"     # scan -> drop
    assert sim.effective_action(sim.rules.get(2010963)) == "drop"     # web_server -> drop
    assert sim.effective_action(sim.rules.get(2010937)) == "alert"    # S6 istisnası
    assert sim.effective_action(sim.rules.get(9000001)) == "alert"    # local: policy dışı


# ---------------------------------------------------------------- modlar

def test_kapali_modda_inceleme_yok():
    v = motor().process(syn(5432), "off")
    assert not v.inspected and v.decision == GECTI


def test_ids_uyari_verir_gecirir():                     # S1
    v = motor().process(syn(5432), "ids")
    assert v.decision == UYARI
    assert v.events[0]["alert"]["action"] == "allowed"


def test_ips_dusurur():                                  # S4
    v = motor().process(syn(5432), "ips")
    assert v.decision == DUSTU
    assert v.events[0]["alert"]["action"] == "blocked"


def test_ips_mysql_s6_oncesi_ve_sonrasi():               # S4 / S6
    assert motor(override_kalksin=True).process(syn(3306), "ips").decision == DUSTU
    assert motor().process(syn(3306), "ips").decision == UYARI


def test_5900_kurali_kapali():
    assert motor().process(syn(5900), "ips").decision == GECTI


def test_s1_ids_bes_uyari():
    """S1: nmap -sS, IDS -> 5 kuraldan 5 uyarı."""
    sim = motor()
    portlar = [1433, 1521, 3306, 5432, 5811, 5801, 5800, 5815, 5802, 5810, 80, 22]
    olaylar = [e for i, p in enumerate(portlar) for e in sim.process(syn(p), "ids", i * 0.01).events]
    assert len(olaylar) == 5
    assert {e["alert"]["signature_id"] for e in olaylar} == {2010935, 2010936, 2010937,
                                                             2010939, 2002910}


def test_vnc_esigi_ips():
    """Eşik 5: sıradaki ilk 4 VNC portu geçer, 5. ve 6. düşer."""
    sim = motor()
    sira = [5811, 5801, 5800, 5815, 5802, 5810]           # test_saldiri.pcap sırası
    sonuc = {p: sim.process(syn(p), "ips", i * 0.01).decision for i, p in enumerate(sira)}
    assert [p for p, d in sonuc.items() if d == DUSTU] == [5802, 5810]


def test_vnc_esigi_ids_tek_uyari():
    sim = motor()
    olay = sum(len(sim.process(syn(p), "ids", i * 0.01).events)
               for i, p in enumerate([5811, 5801, 5800, 5815, 5802, 5810]))
    assert olay == 1


# ---------------------------------------------------------------- SQLi

def test_s3_union_yakalanir_tautoloji_kacar():
    sim = motor()
    union = sim.process(http(UNION), "ids")
    assert union.decision == UYARI
    assert union.events[0]["alert"]["signature_id"] == 2010963
    assert sim.process(http(TAUTOLOJI), "ids").decision == GECTI
    assert sim.process(http("1"), "ids").decision == GECTI


def test_s5_ips_union_duser():
    sim = motor()
    assert sim.process(http(UNION), "ips").decision == DUSTU
    assert sim.process(http(TAUTOLOJI), "ips").decision == GECTI


def test_s7_ozel_kural():
    sim = motor()
    sim.rules.set_enabled(9000001, True)
    v = sim.process(http(TAUTOLOJI), "ips")
    assert v.decision == UYARI
    assert v.events[0]["alert"]["signature_id"] == 9000001
    sim.set_override(9000001, "drop")
    assert sim.process(http(TAUTOLOJI), "ips").decision == DUSTU


# ---------------------------------------------------------------- diğer kurallar

def test_nse_user_agent():
    v = motor().process(http(uri="/", ua=NSE_UA), "ids")
    assert 2009358 in {e["alert"]["signature_id"] for e in v.events}


def test_normal_tarayici_temiz():
    assert motor().process(http(uri="/dvwa/login.php"), "ips").decision == GECTI


def test_rdp_cerezi_standart_disi_port():
    rdp = b"\x03\x00\x00\x2b\x26\xe0\x00\x00\x00\x00\x00Cookie: mstshash=nmap\r\n"
    pkt = Packet(KALI, HEDEF, "tcp", 41000, 1524, "PA", payload=rdp, established=True)
    assert motor().process(pkt, "ids").decision == UYARI
    pkt.dport = 3389
    assert motor().process(pkt, "ids").decision == GECTI


def test_os_tespit_sondasi():
    pkt = Packet(KALI, HEDEF, "udp", 41234, 37845, payload=b"C" * 300)
    assert motor().process(pkt, "ids").decision == UYARI


def test_kural_ekle_sil():
    sim = motor()
    sim.rules.add('alert tcp any any -> $HOME_NET 6667 (msg:"IRC deneme"; flags:S; sid:9000002;)')
    assert sim.process(syn(6667), "ids").decision == UYARI
    sim.rules.remove(9000002)
    assert sim.process(syn(6667), "ids").decision == GECTI
    with pytest.raises(RuleError):
        sim.rules.add('alert tcp any any -> any 1 (msg:"tekrar"; sid:2010937;)')
