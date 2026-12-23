"""Trafik kütüphanesi: port taramaları, SQL Injection türleri ve güvenli trafik.

Her tür bir üreteçtir (generator). Send ile paket gönderir ve cevabı geri alır
(paket düşürüldüyse None). Wait ile bekler. Bitince bir Outcome döndürür.
Zamanlamalar lab ölçümlerinden ve test_saldiri.pcap'ten alındı.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field, replace
from typing import Callable
from urllib.parse import quote_plus

from .config import ROOT, LabConfig
from .packet import HttpRequest, Packet, Response
from .target import SQLI_PATH

PORT_ORDER_FILE = ROOT / "data" / "nmap_port_sirasi.txt"

BROWSER_UA = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
NSE_UA = "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)"
SQLMAP_UA = "sqlmap/1.8.11#stable (https://sqlmap.org)"

# test_saldiri.pcap: düşürülen UNION isteğinin yeniden gönderim aralıkları (sn)
RETX_GAPS = [0.21, 0.21, 0.44, 0.83, 1.66, 3.33, 6.66, 13.32]

# S1: 1000 port 0,68 sn. S4: tekrar denemelerle 2,12 sn.
PROBE_GAP = 0.00068
RETRY_WAIT = 1.0
FINAL_WAIT = 0.44

GROUPS = {"port_tarama": "Port taramaları", "sqli": "SQL Injection",
          "guvenli": "Güvenli trafik"}

UDP_PORTS = [7, 53, 67, 68, 69, 111, 123, 135, 137, 138, 139, 161, 162, 445, 500,
             514, 520, 631, 1434, 1900, 2049, 4500, 5353, 49152]

RDP_COOKIE = (b"\x03\x00\x00\x2a\x25\xe0\x00\x00\x00\x00\x00"
              b"Cookie: mstshash=nmap\r\n\x01\x00\x08\x00\x03\x00\x00\x00")


@dataclass
class Send:
    pkt: Packet
    gap: float = 0.0


@dataclass
class Wait:
    seconds: float


@dataclass
class Outcome:
    title: str
    summary: str
    details: list[str] = field(default_factory=list)
    attacker_success: bool | None = None


@dataclass
class TrafficType:
    id: str
    group: str
    name: str
    command: str
    measured: bool
    description: str
    run: Callable

    @property
    def status(self) -> str:
        return "Ölçülmüş" if self.measured else "Modellenmiş"


def load_port_order() -> list[int]:
    lines = PORT_ORDER_FILE.read_text(encoding="utf-8").splitlines()
    return [int(x) for x in lines if x.strip() and not x.startswith("#")]


class Ctx:
    def __init__(self, cfg: LabConfig, rng: random.Random):
        self.cfg = cfg
        self.src = cfg.attacker.ip
        self.dst = cfg.target.ip
        self.target = cfg.target
        self.rng = rng
        self.port_order = load_port_order()
        self.now = 0.0                  # simülatör her adımda günceller

    def ephemeral_port(self) -> int:
        return self.rng.randrange(33000, 61000)

    def raw_port(self) -> int:
        return self.rng.randrange(33000, 61000, 2)

    def pkt(self, proto: str, sport: int, dport: int, flags: str = "", **kw) -> Packet:
        return Packet(self.src, self.dst, proto, sport, dport, flags, **kw)


def replied(resp: Response | None) -> bool:
    return resp is not None and resp.kind != "none"


# ---------------------------------------------------------------- yardımcılar

def host_discovery(ctx: Ctx):
    """nmap'in farklı alt ağdaki hedef için yaptığı keşif (PCAP'teki 4 paket)."""
    sport = ctx.raw_port()
    probes = [ctx.pkt("icmp", 0, 0, label="Host keşfi: ICMP echo"),
              ctx.pkt("tcp", sport, 443, "S", label="Host keşfi: SYN -> 443"),
              ctx.pkt("tcp", sport, 80, "A", label="Host keşfi: ACK -> 80"),
              ctx.pkt("icmp", 0, 0, label="Host keşfi: ICMP timestamp")]
    alive = False
    for probe in probes:
        alive |= replied((yield Send(probe, 0.0005)))
    return alive


def tcp_scan(ctx: Ctx, flags: str, ports: list[int], name: str, gap=PROBE_GAP,
             retry_wait=RETRY_WAIT, final_wait=FINAL_WAIT):
    """Ham paketle tarama. Cevapsız portları nmap gibi bir kez daha dener."""
    sport = ctx.raw_port()
    final: dict[int, Response | None] = {}
    for attempt, port_list, start_gap in ((1, ports, 0.0), (2, None, retry_wait)):
        if port_list is None:
            port_list = [p for p, r in final.items() if not replied(r)]
            if not port_list:
                break
            yield Wait(start_gap)
        for port in port_list:
            label = f"{name} -> {port}" + (" (tekrar)" if attempt == 2 else "")
            resp = yield Send(ctx.pkt("tcp", sport + 2 * (attempt - 1), port, flags,
                                      label=label, attempt=attempt), gap)
            final[port] = resp
            if flags == "S" and resp is not None and resp.kind == "syn-ack":
                yield Send(ctx.pkt("tcp", sport + 2 * (attempt - 1), port, "R",
                                   label=f"RST -> {port} (yarım bağlantı kapatılır)"), 0.00001)
        if attempt == 2:
            yield Wait(final_wait)
    return final


def tcp_connect(ctx: Ctx, port: int, payloads: list[bytes], label: str, gap=0.05,
                http: HttpRequest | None = None):
    """Tam TCP bağlantısı aç ve veri gönder. Bağlantı kurulamazsa None döner."""
    sport = ctx.ephemeral_port()
    resp = yield Send(ctx.pkt("tcp", sport, port, "S", label=f"{label}: bağlantı açılışı"), gap)
    if resp is None or resp.kind != "syn-ack":
        return None
    last = resp
    for data in payloads:
        last = yield Send(ctx.pkt("tcp", sport, port, "PA", payload=data, http=http,
                                  established=True, label=label), 0.003)
        if last is None:
            return None
    return last


def http_exchange(ctx: Ctx, uri: str, ua: str = BROWSER_UA, label: str = "",
                  method: str = "GET", port: int = 80, max_retx: int = len(RETX_GAPS)):
    """HTTP isteği. Düşürülürse tarayıcı gibi aralığı katlayarak yeniden gönderir."""
    sport = ctx.ephemeral_port()
    syn = yield Send(ctx.pkt("tcp", sport, port, "S", label=f"Bağlantı açılışı -> {port}"), 0.05)
    if syn is None or syn.kind != "syn-ack":
        return None
    req = ctx.pkt("tcp", sport, port, "PA", established=True, label=label,
                  http=HttpRequest(method=method, uri=uri, user_agent=ua, host=ctx.dst))
    resp = yield Send(req, 0.003)
    for i in range(max_retx):
        if resp is not None:
            break
        resp = yield Send(replace(req, attempt=i + 2, label=f"{label} (yeniden gönderim)"),
                          RETX_GAPS[i % len(RETX_GAPS)])
    return resp


def sqli_uri(value: str) -> str:
    return f"{SQLI_PATH}?id={quote_plus(value)}&Submit=Submit"


def port_table(ctx: Ctx, states: dict[int, str], proto: str = "tcp") -> list[str]:
    services = ctx.target.open_tcp if proto == "tcp" else ctx.target.open_udp
    rows = [f"{f'{p}/{proto}':<10}{s:<15}{services.get(p, '')}"
            for p, s in sorted(states.items()) if s != "closed"]
    return rows


def count_states(states: dict[int, str]) -> str:
    order = ["open", "open|filtered", "filtered", "closed"]
    counts = {s: sum(1 for v in states.values() if v == s) for s in order}
    return ", ".join(f"{s}: {n}" for s, n in counts.items() if n)


# ---------------------------------------------------------------- port taramaları

def _syn_like(ctx: Ctx, name: str, title: str, gap=PROBE_GAP, wait=RETRY_WAIT,
              final=FINAL_WAIT, extra=""):
    yield from host_discovery(ctx)
    res = yield from tcp_scan(ctx, "S", ctx.port_order, name, gap, wait, final)
    states = {p: ("open" if r is not None and r.kind == "syn-ack"
                  else "closed" if r is not None and r.kind == "rst" else "filtered")
              for p, r in res.items()}
    n_open = sum(1 for s in states.values() if s == "open")
    summary = f"{n_open} açık port bulundu ({count_states(states)})"
    details = port_table(ctx, states)
    if extra:
        details.append(extra)
    return Outcome(title, summary, details, attacker_success=n_open > 0)


def scan_syn(ctx):
    return (yield from _syn_like(ctx, "SYN", "TCP SYN taraması"))


def scan_slow(ctx):
    return (yield from _syn_like(
        ctx, "SYN (yavaş)", "Yavaş tarama", gap=15.0, wait=15.0, final=15.0,
        extra="Not: Paketler arasında 15 sn olduğu için eşikli kurallar (60 sn içinde "
              "5 eşleşme) dolmaz."))


def scan_frag(ctx):
    return (yield from _syn_like(
        ctx, "SYN (parçalı)", "Parçalı tarama",
        extra="Not: Her deneme küçük IP parçalarına bölünür. Suricata parçaları "
              "birleştirip (defrag) incelediği için sonuç SYN taramasıyla aynıdır."))


def _stealth(ctx: Ctx, flags: str, name: str, title: str):
    yield from host_discovery(ctx)
    res = yield from tcp_scan(ctx, flags, ctx.port_order, name)
    states = {p: ("closed" if r is not None and r.kind == "rst" else "open|filtered")
              for p, r in res.items()}
    n = sum(1 for s in states.values() if s != "closed")
    return Outcome(title, f"{n} port open|filtered ({count_states(states)})",
                   port_table(ctx, states) + [
                       "Not: Linux açık portta sessiz kalır; nmap açık ile filtreliyi ayıramaz."],
                   attacker_success=n > 0)


def scan_fin(ctx):
    return (yield from _stealth(ctx, "F", "FIN", "FIN taraması"))


def scan_xmas(ctx):
    return (yield from _stealth(ctx, "FPU", "Xmas", "Xmas taraması"))


def scan_null(ctx):
    return (yield from _stealth(ctx, "", "Null", "Null taraması"))


def scan_connect(ctx):
    yield from host_discovery(ctx)
    states: dict[int, str] = {}
    for attempt, ports in ((1, ctx.port_order), (2, None)):
        if ports is None:
            ports = [p for p, s in states.items() if s == "filtered"]
            if not ports:
                break
            yield Wait(RETRY_WAIT)
        for port in ports:
            sport = ctx.ephemeral_port()
            label = f"Connect -> {port}" + (" (tekrar)" if attempt == 2 else "")
            resp = yield Send(ctx.pkt("tcp", sport, port, "S", label=label, attempt=attempt),
                              PROBE_GAP * 1.5)
            if resp is not None and resp.kind == "syn-ack":
                states[port] = "open"
                yield Send(ctx.pkt("tcp", sport, port, "A", label=f"ACK -> {port} (el sıkışma tamam)"),
                           0.00001)
                yield Send(ctx.pkt("tcp", sport, port, "R", label=f"RST -> {port} (bağlantı kapatılır)"),
                           0.00001)
            else:
                states[port] = "closed" if resp is not None and resp.kind == "rst" else "filtered"
    n_open = sum(1 for s in states.values() if s == "open")
    return Outcome("TCP Connect taraması", f"{n_open} açık port bulundu ({count_states(states)})",
                   port_table(ctx, states), attacker_success=n_open > 0)


def scan_udp(ctx):
    yield from host_discovery(ctx)
    sport = ctx.raw_port()
    states: dict[int, str] = {}
    for attempt, ports in ((1, UDP_PORTS), (2, None)):
        if ports is None:
            ports = [p for p, s in states.items() if s == "open|filtered"]
            if not ports:
                break
            yield Wait(RETRY_WAIT)
        for port in ports:
            # Linux ICMP cevaplarını saniyede bire sınırlar; UDP taraması bu yüzden yavaştır
            resp = yield Send(ctx.pkt("udp", sport, port, label=f"UDP -> {port}", attempt=attempt),
                              1.0)
            if resp is not None and resp.kind == "udp-reply":
                states[port] = "open"
            elif resp is not None and resp.kind == "icmp-unreachable":
                states[port] = "closed"
            else:
                states[port] = "open|filtered"
    n = sum(1 for s in states.values() if s != "closed")
    return Outcome("UDP taraması", f"{len(UDP_PORTS)} yaygın UDP portundan {n} tanesi açık "
                   f"ya da filtreli ({count_states(states)})",
                   port_table(ctx, states, "udp"), attacker_success=n > 0)


def _version_probes(ctx: Ctx, open_ports: list[int]):
    found = {}
    rdp_ports = {512, 513, 514, 6000}      # S2'deki 4 "MS Terminal Server" uyarısına göre
    for port in open_ports:
        if port in (80, 8180):
            resp = yield from tcp_connect(ctx, port, [b""], f"Sürüm: HTTP isteği -> {port}",
                                          http=HttpRequest(uri="/", user_agent="", host=ctx.dst))
        elif port in rdp_ports:
            resp = yield from tcp_connect(ctx, port, [RDP_COOKIE], f"Sürüm: RDP çerezi -> {port}")
        else:
            resp = yield from tcp_connect(ctx, port, [b"\r\n"], f"Sürüm: banner -> {port}")
        if resp is not None:
            found[port] = ctx.target.versions.get(port, "bilinmiyor")
    return found


def scan_version(ctx):
    yield from host_discovery(ctx)
    res = yield from tcp_scan(ctx, "S", ctx.port_order, "SYN")
    open_ports = sorted(p for p, r in res.items() if r is not None and r.kind == "syn-ack")
    found = yield from _version_probes(ctx, open_ports)
    details = [f"{f'{p}/tcp':<10}{ctx.target.open_tcp.get(p, ''):<15}{v}" for p, v in sorted(found.items())]
    return Outcome("Sürüm taraması", f"{len(found)} serviste sürüm bilgisi alındı",
                   details, attacker_success=bool(found))


def _os_probes(ctx: Ctx, open_port: int, closed_port: int = 1):
    answers = 0
    for i in range(6):
        answers += replied((yield Send(ctx.pkt("tcp", ctx.raw_port(), open_port, "S",
                                               label=f"OS sondası SEQ{i + 1} -> {open_port}"), 0.1)))
    for flags, port, name in (("S", open_port, "ECN"), ("", open_port, "T2"),
                              ("SFPU", open_port, "T3"), ("A", open_port, "T4"),
                              ("S", closed_port, "T5"), ("A", closed_port, "T6"),
                              ("FPU", closed_port, "T7")):
        answers += replied((yield Send(ctx.pkt("tcp", ctx.raw_port(), port, flags,
                                               label=f"OS sondası {name} -> {port}"), 0.05)))
    udp = yield Send(ctx.pkt("udp", ctx.rng.randrange(40000, 60000), 41337, payload=b"C" * 300,
                             label="OS sondası U1 (300 bayt 'C') -> 41337/udp"), 0.05)
    answers += replied(udp)
    for i in range(2):
        answers += replied((yield Send(ctx.pkt("icmp", 0, 0, label=f"OS sondası IE{i + 1}"), 0.05)))
    return answers


def scan_os(ctx):
    yield from host_discovery(ctx)
    res = yield from tcp_scan(ctx, "S", ctx.port_order, "SYN")
    open_ports = sorted(p for p, r in res.items() if r is not None and r.kind == "syn-ack")
    if not open_ports:
        return Outcome("İşletim sistemi tespiti", "Açık port bulunamadı, tahmin yapılamadı",
                       attacker_success=False)
    answers = yield from _os_probes(ctx, open_ports[0])
    ok = answers >= 8
    summary = (f"Tahmin: {ctx.target.os_guess}" if ok
               else "Yeterli cevap alınamadı, işletim sistemi tahmin edilemedi")
    return Outcome("İşletim sistemi tespiti", summary,
                   [f"16 sondanın {answers} tanesine cevap geldi"], attacker_success=ok)


NSE_PATHS = ["/", "/robots.txt", "/favicon.ico", "/.git/HEAD", "/sitemap.xml", "/HNAP1",
             "/evox/about", "/nmaplowercheck1766", "/server-status", "/phpinfo.php",
             "/admin/", "/manager/html", "/dvwa/", "/phpMyAdmin/", "/twiki/", "/mutillidae/",
             "/test/", "/dav/", "/icons/", "/cgi-bin/"]


def scan_aggressive(ctx):
    """nmap -A: S2'deki uyarı dağılımına ve 227 sn süreye göre kalibre edildi."""
    yield from host_discovery(ctx)
    res = yield from tcp_scan(ctx, "S", ctx.port_order, "SYN")
    open_ports = sorted(p for p, r in res.items() if r is not None and r.kind == "syn-ack")
    found = yield from _version_probes(ctx, open_ports)
    os_answers = 0
    if open_ports:
        os_answers = yield from _os_probes(ctx, open_ports[0])

    # NSE betikleri: (taramanın başından itibaren saniye, tür, port)
    plan = [(12, "ssh", 22), (15, "ssh", 22), (18, "ssh", 22)]
    plan += [(t, "db", 3306) for t in (30, 70, 110, 150, 190)]
    plan += [(t, "db", 5432) for t in (20, 40, 75, 100, 125, 160, 200)]
    for i in range(58):
        port = 80 if i < 40 else 8180
        plan.append((10 + i * 3.3, "http", port))
    plan.sort()

    http_ok, http_total = 0, 0
    for when, kind, port in plan:
        if when > ctx.now:
            yield Wait(when - ctx.now)
        if kind == "http":
            http_total += 1
            path = NSE_PATHS[http_total % len(NSE_PATHS)]
            resp = yield from http_exchange(ctx, path, NSE_UA, f"NSE: GET {path} -> {port}",
                                            port=port, max_retx=2)
            http_ok += resp is not None
        elif kind == "ssh":
            yield from tcp_connect(ctx, port, [b"SSH-2.0-Nmap-SSH2-Hostkey\r\n"], "NSE: ssh-hostkey")
        else:
            yield from tcp_connect(ctx, port, [b"\x00"], f"NSE: veritabanı betiği -> {port}")
    yield Wait(max(0.0, 227 - ctx.now))      # S2: nmap -A 227 sn sürdü

    details = [f"{f'{p}/tcp':<10}{ctx.target.open_tcp.get(p, ''):<15}{v}" for p, v in sorted(found.items())]
    details.append(f"İşletim sistemi: {ctx.target.os_guess if os_answers >= 8 else 'tahmin edilemedi'}")
    details.append(f"NSE HTTP betikleri: {http_total} istekten {http_ok} tanesi cevap aldı")
    return Outcome("Agresif tarama", f"{len(open_ports)} açık port, {len(found)} sürüm bilgisi",
                   details, attacker_success=bool(open_ports))


# ---------------------------------------------------------------- SQL Injection

def _sqli_outcome(title: str, resp: Response | None, leak_word: str = "") -> Outcome:
    if resp is None:
        return Outcome(title, "Engellendi: istek hedefe ulaşmadı, sayfa cevap vermedi",
                       attacker_success=False)
    details = [f"{a} {b}".strip() for a, b in resp.rows]
    success = bool(resp.rows) if not leak_word else leak_word in resp.detail
    return Outcome(title, resp.detail, details, attacker_success=success)


def sqli_tautology(ctx):
    resp = yield from http_exchange(ctx, sqli_uri("1' OR '1'='1"), label="GET ?id=1' OR '1'='1")
    out = _sqli_outcome("Tautoloji (OR 1=1)", resp)
    out.attacker_success = resp is not None and len(resp.rows) > 1
    return out


def sqli_union(ctx):
    value = "1' UNION SELECT user, password FROM users#"
    resp = yield from http_exchange(ctx, sqli_uri(value), label=f"GET ?id={value}")
    out = _sqli_outcome("UNION tabanlı", resp)
    out.attacker_success = resp is not None and len(resp.rows) > 1
    return out


def sqli_error(ctx):
    resp = yield from http_exchange(ctx, sqli_uri("1'"), label="GET ?id=1'")
    return _sqli_outcome("Hata tabanlı", resp, leak_word="SQL hatası")


def sqli_boolean(ctx):
    true_r = yield from http_exchange(ctx, sqli_uri("1' AND 1=1#"), label="GET ?id=1' AND 1=1#")
    false_r = yield from http_exchange(ctx, sqli_uri("1' AND 1=2#"), label="GET ?id=1' AND 1=2#")
    if true_r is None or false_r is None:
        return Outcome("Boolean tabanlı kör", "Engellendi: isteklerden en az biri hedefe ulaşmadı",
                       attacker_success=False)
    differs = len(true_r.rows) != len(false_r.rows)
    summary = ("Doğru koşulda kayıt döndü, yanlışta boş: zafiyet doğrulandı" if differs
               else "Cevaplar aynı: zafiyet doğrulanamadı")
    return Outcome("Boolean tabanlı kör", summary, attacker_success=differs)


def sqli_time(ctx):
    resp = yield from http_exchange(ctx, sqli_uri("1' AND SLEEP(3)#"), label="GET ?id=1' AND SLEEP(3)#")
    if resp is not None and resp.extra_delay_ms:
        yield Wait(resp.extra_delay_ms / 1000)
    return _sqli_outcome("Zaman tabanlı kör", resp, leak_word="gecikti")


SQLMAP_STEPS = ["1", "1'", "1' AND 1=1#", "1' AND 1=2#", "1' AND SLEEP(5)#",
                "1' ORDER BY 1#", "1' ORDER BY 2#", "1' ORDER BY 3#",
                "1' UNION ALL SELECT NULL,NULL#", "1' UNION ALL SELECT database(),user()#",
                "1' UNION ALL SELECT user,password FROM users#"]


def sqli_tool(ctx):
    blocked, leaks = 0, []
    for value in SQLMAP_STEPS:
        resp = yield from http_exchange(ctx, sqli_uri(value), SQLMAP_UA, label=f"GET ?id={value}",
                                        max_retx=2)
        if resp is None:
            blocked += 1
            continue
        if resp.extra_delay_ms:
            yield Wait(resp.extra_delay_ms / 1000)
        if "sızdı" in resp.detail:
            leaks.append(resp.detail)
    summary = f"{len(SQLMAP_STEPS)} istekten {blocked} tanesi engellendi"
    summary += "; veri sızdı" if leaks else "; veri sızmadı"
    return Outcome("Otomatik araç", summary, leaks, attacker_success=bool(leaks))


# ---------------------------------------------------------------- güvenli trafik

def safe_web(ctx):
    ok = 0
    for method, uri in (("GET", "/"), ("GET", "/dvwa/login.php"), ("POST", "/dvwa/login.php"),
                        ("GET", "/dvwa/index.php")):
        ok += (yield from http_exchange(ctx, uri, label=f"{method} {uri}", method=method)) is not None
    return Outcome("Web sayfası gezinme", f"4 sayfadan {ok} tanesi açıldı")


def safe_dvwa(ctx):
    rows = 0
    for value in ("1", "2"):
        resp = yield from http_exchange(ctx, sqli_uri(value), label=f"GET ?id={value}")
        rows += len(resp.rows) if resp else 0
    return Outcome("Normal DVWA araması", f"2 aramada {rows} kayıt döndü")


def safe_ping(ctx):
    ok = 0
    for i in range(4):
        ok += replied((yield Send(ctx.pkt("icmp", 0, 0, label=f"Ping {i + 1}"), 1.0)))
    return Outcome("Ping", f"4 pingden {ok} tanesi cevaplandı")


def safe_dns(ctx):
    resp = yield Send(ctx.pkt("udp", ctx.ephemeral_port(), 53,
                              payload=b"\x12\x34\x01\x00\x00\x01metasploitable",
                              label="DNS sorgusu -> 53/udp"), 0.05)
    return Outcome("DNS sorgusu", "Cevap geldi" if replied(resp) else "Cevap gelmedi")


def safe_ssh(ctx):
    resp = yield from tcp_connect(ctx, 22, [b"SSH-2.0-OpenSSH_9.9p1 Debian\r\n"], "SSH oturumu")
    return Outcome("SSH bağlantısı", "Bağlantı kuruldu" if resp else "Bağlantı kurulamadı")


def safe_ftp(ctx):
    resp = yield from tcp_connect(ctx, 21, [b"USER anonymous\r\n", b"QUIT\r\n"], "FTP oturumu")
    return Outcome("FTP bağlantısı", "Bağlantı kuruldu" if resp else "Bağlantı kurulamadı")


# ---------------------------------------------------------------- sadece lab senaryoları

SYN_RETRY_GAPS = [1.0, 2.0, 4.0, 8.0]      # Linux'un bağlantı isteğini yeniden deneme aralıkları


def lab_mysql_client(ctx):
    """S6: nc 192.168.20.10 3306 ile meşru bağlantı denemesi."""
    sport = ctx.ephemeral_port()
    syn = ctx.pkt("tcp", sport, 3306, "S", label="nc: MySQL bağlantı isteği")
    resp = yield Send(syn, 0.01)
    for i, gap in enumerate(SYN_RETRY_GAPS):
        if resp is not None:
            break
        resp = yield Send(replace(syn, attempt=i + 2, label="nc: bağlantı isteği (yeniden)"), gap)
    if resp is None or resp.kind != "syn-ack":
        return Outcome("Meşru MySQL bağlantısı", "Zaman aşımı: bağlantı kurulamadı",
                       attacker_success=False)
    yield Send(ctx.pkt("tcp", sport, 3306, "A", label="nc: el sıkışma tamam"), 0.003)
    return Outcome("Meşru MySQL bağlantısı", "Bağlantı açıldı, MySQL karşılama mesajı geldi",
                   attacker_success=True)


def lab_ping50(ctx):
    ok = 0
    for i in range(50):
        ok += replied((yield Send(ctx.pkt("icmp", 0, 0, label=f"Ölçüm pingi {i + 1}"), 0.2)))
    return Outcome("Ping ölçümü", f"50 pingden {ok} tanesi cevaplandı")


# ---------------------------------------------------------------- katalog

CATALOG: dict[str, TrafficType] = {t.id: t for t in [
    TrafficType("syn", "port_tarama", "TCP SYN taraması", "nmap -sS", True,
                "Her porta bağlantı isteği (SYN) gönderir, cevaba göre portun açık olup "
                "olmadığını anlar. Bağlantıyı tamamlamadığı için 'yarım açık' tarama denir.",
                scan_syn),
    TrafficType("connect", "port_tarama", "TCP Connect taraması", "nmap -sT", False,
                "Her portla tam bağlantı kurar. Yetki gerektirmez ama daha gürültülüdür.",
                scan_connect),
    TrafficType("udp", "port_tarama", "UDP taraması", "nmap -sU", False,
                "UDP servislerini arar. Kapalı portlar ICMP ile cevap verir; Linux bu "
                "cevapları saniyede bire sınırladığı için yavaştır.", scan_udp),
    TrafficType("fin", "port_tarama", "FIN taraması", "nmap -sF", False,
                "Sadece FIN bayrağı gönderir. Kapalı port RST döner, açık port susar.", scan_fin),
    TrafficType("xmas", "port_tarama", "Xmas taraması", "nmap -sX", False,
                "FIN, PSH ve URG bayraklarını birlikte gönderir (bayraklar ağaç ışıkları gibi yanar).",
                scan_xmas),
    TrafficType("null", "port_tarama", "Null taraması", "nmap -sN", False,
                "Hiç bayrak koymadan paket gönderir.", scan_null),
    TrafficType("version", "port_tarama", "Sürüm taraması", "nmap -sV", False,
                "Açık portlara bağlanıp servisin adını ve sürümünü öğrenmeye çalışır.",
                scan_version),
    TrafficType("os", "port_tarama", "İşletim sistemi tespiti", "nmap -O", False,
                "Özel hazırlanmış 16 sondaya verilen cevaplardan işletim sistemini tahmin eder.",
                scan_os),
    TrafficType("aggressive", "port_tarama", "Agresif tarama", "nmap -A", True,
                "Sürüm taraması, işletim sistemi tespiti ve NSE betiklerini birlikte çalıştırır. "
                "Lab'daki S2 senaryosu.", scan_aggressive),
    TrafficType("slow", "port_tarama", "Yavaş tarama", "nmap -sS -T1", False,
                "Paketler arasında 15 sn bekler. Eşikli kuralları atlatmaya çalışan bir kaçınma "
                "tekniğidir.", scan_slow),
    TrafficType("frag", "port_tarama", "Parçalı tarama", "nmap -sS -f", False,
                "Paketleri küçük IP parçalarına böler. İmza aramayı atlatmaya çalışan bir kaçınma "
                "tekniğidir.", scan_frag),

    TrafficType("tautology", "sqli", "Tautoloji (OR 1=1)", "id=1' OR '1'='1", True,
                "Sorgudaki koşulu her zaman doğru yapar, tablodaki tüm kayıtlar gelir. "
                "Lab'da ET kurallarına yakalanmadı (S3, S5).", sqli_tautology),
    TrafficType("union", "sqli", "UNION tabanlı", "id=1' UNION SELECT user, password FROM users#",
                True, "Sorguya ikinci bir SELECT ekleyip başka tablodan (kullanıcılar) veri çeker. "
                "Lab'da 2010963 ile yakalandı.", sqli_union),
    TrafficType("error", "sqli", "Hata tabanlı", "id=1'", False,
                "Sorguyu bozup veritabanının hata mesajından bilgi toplar.", sqli_error),
    TrafficType("boolean", "sqli", "Boolean tabanlı kör", "id=1' AND 1=1# / 1' AND 1=2#", False,
                "Doğru ve yanlış koşullu iki istek gönderip cevap farkından zafiyeti anlar.",
                sqli_boolean),
    TrafficType("time", "sqli", "Zaman tabanlı kör", "id=1' AND SLEEP(3)#", False,
                "Veritabanını bekletir; cevabın gecikmesinden zafiyeti anlar.", sqli_time),
    TrafficType("tool", "sqli", "Otomatik araç", "sqlmap benzeri, 11 istek", False,
                "Bir aracın yaptığı gibi tüm teknikleri sırayla dener.", sqli_tool),

    TrafficType("web", "guvenli", "Web sayfası gezinme", "GET / , DVWA giriş", True,
                "Normal bir kullanıcının siteye girip oturum açması. Lab PCAP'inde de var.",
                safe_web),
    TrafficType("dvwa_normal", "guvenli", "Normal DVWA araması", "id=1, id=2", True,
                "Arama kutusunun amacına uygun kullanımı.", safe_dvwa),
    TrafficType("ping", "guvenli", "Ping", "ping -c 4", True,
                "Hedefe ulaşılabildiğini kontrol eder.", safe_ping),
    TrafficType("dns", "guvenli", "DNS sorgusu", "dig @192.168.20.10", False,
                "Hedefteki DNS servisine sıradan bir sorgu.", safe_dns),
    TrafficType("ssh", "guvenli", "SSH bağlantısı", "ssh msfadmin@192.168.20.10", False,
                "Tek bir SSH oturumu açılışı.", safe_ssh),
    TrafficType("ftp", "guvenli", "FTP bağlantısı", "ftp 192.168.20.10", False,
                "Tek bir FTP oturumu açılışı.", safe_ftp),

    TrafficType("mysql_client", "senaryo", "Meşru MySQL bağlantısı", "nc 192.168.20.10 3306",
                True, "S6'daki yanlış pozitif testi.", lab_mysql_client),
    TrafficType("ping50", "senaryo", "Ping ölçümü", "ping -c 50", True,
                "A/B/C durumlarındaki gecikme ölçümü.", lab_ping50),
]}


def by_group(group: str) -> list[TrafficType]:
    return [t for t in CATALOG.values() if t.group == group]
