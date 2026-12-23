"""1. aşama: ortam, ağ ve hedef modelinin lab ile tutarlılığı."""
import statistics

import pytest

from engine.config import load_config
from engine.network import LatencyModel, Network
from engine.packet import HttpRequest, Packet
from engine.target import Metasploitable, SQLI_PATH, classify_sqli_input

CFG = load_config()
NET = Network(CFG)
KALI = CFG.attacker.ip
TARGET_IP = CFG.target.ip
MSF = Metasploitable(CFG.target)


def syn(port, flags="S"):
    return Packet(KALI, TARGET_IP, "tcp", 45288, port, flags)


def sqli(value):
    from urllib.parse import quote_plus
    uri = f"{SQLI_PATH}?id={quote_plus(value)}&Submit=Submit"
    return Packet(KALI, TARGET_IP, "tcp", 40000, 80, "PA",
                  http=HttpRequest(uri=uri), established=True)


def test_bolgeler_ve_home_net():
    assert NET.zone_of(KALI) == "lan"
    assert NET.zone_of(TARGET_IP) == "dmz"
    assert NET.in_home_net(TARGET_IP)
    assert not NET.in_home_net(KALI)        # Kali dışarıdan sayılır


def test_tek_kapi_ttl_ve_hop():
    assert NET.crosses_firewall(KALI, TARGET_IP)
    assert NET.hops(KALI, TARGET_IP) == 2   # traceroute'ta 2 adım
    assert NET.ttl_at_destination(KALI, TARGET_IP) == 63
    assert NET.inspected(KALI, TARGET_IP)


def test_23_acik_port():
    assert len(CFG.target.open_tcp) == 23


@pytest.mark.parametrize("port,beklenen", [(3306, "syn-ack"), (80, "syn-ack"), (3389, "rst")])
def test_syn_cevaplari(port, beklenen):
    assert MSF.respond(syn(port)).kind == beklenen


@pytest.mark.parametrize("flags", ["F", "", "FPU"])
def test_fin_null_xmas(flags):
    assert MSF.respond(syn(80, flags)).kind == "none"
    assert MSF.respond(syn(3389, flags)).kind == "rst"


def test_ack_taramasi():
    assert MSF.respond(syn(80, "A")).kind == "rst"


@pytest.mark.parametrize("deger,tur", [
    ("1", "normal"),
    ("1'", "error"),
    ("1' OR '1'='1", "tautology"),
    ("1' UNION SELECT user, password FROM users#", "union"),
    ("1' AND 1=1#", "boolean_true"),
    ("1' AND 1=2#", "boolean_false"),
    ("1' AND SLEEP(3)#", "time"),
])
def test_sqli_siniflandirma(deger, tur):
    assert classify_sqli_input(deger) == tur


def test_dvwa_sonuclari():
    assert len(MSF.respond(sqli("1")).rows) == 1
    assert len(MSF.respond(sqli("1' OR '1'='1")).rows) == 5         # S3: hepsi sızdı
    union = MSF.respond(sqli("1' UNION SELECT user, password FROM users#"))
    assert len(union.rows) == 6 and "MD5" in union.rows[-1][1]
    assert MSF.respond(sqli("1' AND 1=2#")).rows == []
    assert MSF.respond(sqli("1' AND SLEEP(3)#")).extra_delay_ms == 3000


@pytest.mark.parametrize("mod", ["off", "ids", "ips"])
def test_gecikme_lab_olcumune_yakin(mod):
    model = LatencyModel(CFG)
    ornek = [model.sample(mod) for _ in range(2000)]
    assert abs(statistics.mean(ornek) - CFG.measurements["ping_ms"][mod]["mean"]) < 0.05


def test_ayni_seed_ayni_sonuc():
    a, b = LatencyModel(CFG), LatencyModel(CFG)
    assert [a.sample("ips") for _ in range(20)] == [b.sample("ips") for _ in range(20)]
