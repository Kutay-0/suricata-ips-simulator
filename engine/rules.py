"""Suricata kural söz diziminin bu projede kullanılan alt kümesi.

Desteklenen anahtar kelimeler: msg, sid, rev, classtype, flow, flags, dsize,
threshold, content (nocase, depth, offset, distance, within, startswith,
endswith), pcre, http.uri, http.user_agent, http.method, pkt_data.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote

from .packet import Packet

ACTIONS = ("alert", "drop", "pass", "reject")
PROTOS = ("tcp", "udp", "icmp", "http", "ip")
STICKY_BUFFERS = {"http.uri", "http.user_agent", "http.method", "http.header", "pkt_data"}
LEGACY_BUFFERS = {"http_uri": "http.uri", "http_user_agent": "http.user_agent",
                  "http_method": "http.method", "http_header": "http.header"}
CONTENT_MODS = {"nocase", "depth", "offset", "distance", "within", "startswith",
                "endswith", "fast_pattern"}
INFO_KEYS = {"msg", "sid", "rev", "classtype", "metadata", "reference", "priority",
             "gid", "target"}

_HEADER = re.compile(
    r"^(\w+)\s+(\w+)\s+(\S+)\s+(\S+)\s+(->|<>)\s+(\S+)\s+(\S+)\s*\((.*)\)\s*$")


class RuleError(ValueError):
    pass


def default_variables(home_net: str) -> dict[str, str]:
    v = {"HOME_NET": f"[{home_net}]", "EXTERNAL_NET": "!$HOME_NET"}
    for name in ("HTTP_SERVERS", "SQL_SERVERS", "SMTP_SERVERS", "DNS_SERVERS",
                 "TELNET_SERVERS", "DC_SERVERS"):
        v[name] = "$HOME_NET"
    v.update({"HTTP_PORTS": "80", "ORACLE_PORTS": "1521", "SSH_PORTS": "22",
              "SHELLCODE_PORTS": "!80"})
    return v


# ---------------------------------------------------------------- yardımcılar

def _split_options(body: str) -> list[tuple[str, str | None]]:
    opts, buf, in_quote, escaped = [], [], False, False
    for ch in body:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\":
            buf.append(ch)
            escaped = True
            continue
        if ch == '"':
            in_quote = not in_quote
        if ch == ";" and not in_quote:
            item = "".join(buf).strip()
            buf = []
            if item:
                key, sep, value = item.partition(":")
                opts.append((key.strip(), value.strip() if sep else None))
            continue
        buf.append(ch)
    if "".join(buf).strip():
        raise RuleError("Kural seçenekleri ';' ile bitmeli")
    return opts


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        value = value[1:-1]
    return value


def _unescape(text: str) -> str:
    return re.sub(r'\\([;"\\:])', r"\1", text)


def _parse_content(value: str) -> tuple[bytes, bool]:
    negated = value.startswith("!")
    text = _unescape(_unquote(value[1:] if negated else value))
    out, hex_mode, hex_buf = bytearray(), False, ""
    for ch in text:
        if ch == "|":
            if hex_mode:
                out += bytes.fromhex(hex_buf)
                hex_buf = ""
            hex_mode = not hex_mode
        elif hex_mode:
            hex_buf += ch
        else:
            out += ch.encode("latin-1")
    if hex_mode:
        raise RuleError("content içinde kapanmamış '|'")
    return bytes(out), negated


def _split_list(text: str) -> list[str]:
    items, depth, buf = [], 0, ""
    for ch in text:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch == "," and depth == 0:
            items.append(buf.strip())
            buf = ""
        else:
            buf += ch
    if buf.strip():
        items.append(buf.strip())
    return items


def _addr_matcher(spec: str, variables: dict[str, str]):
    spec = spec.strip()
    if spec.startswith("!"):
        inner = _addr_matcher(spec[1:], variables)
        return lambda ip: not inner(ip)
    if spec.startswith("$"):
        name = spec[1:]
        if name not in variables:
            raise RuleError(f"Tanımsız değişken: {spec}")
        return _addr_matcher(variables[name], variables)
    if spec == "any":
        return lambda ip: True
    if spec.startswith("["):
        items = _split_list(spec[1:-1])
        pos = [_addr_matcher(i, variables) for i in items if not i.startswith("!")]
        neg = [_addr_matcher(i[1:], variables) for i in items if i.startswith("!")]
        return lambda ip: (any(m(ip) for m in pos) if pos else True) and not any(m(ip) for m in neg)
    try:
        net = ipaddress.ip_network(spec, strict=False)
    except ValueError as exc:
        raise RuleError(f"Geçersiz adres: {spec}") from exc
    return lambda ip: ipaddress.ip_address(ip) in net


def _port_matcher(spec: str, variables: dict[str, str]):
    spec = spec.strip()
    if spec.startswith("!"):
        inner = _port_matcher(spec[1:], variables)
        return lambda p: not inner(p)
    if spec.startswith("$"):
        return _port_matcher(variables.get(spec[1:], "any"), variables)
    if spec == "any":
        return lambda p: True
    if spec.startswith("["):
        items = _split_list(spec[1:-1])
        pos = [_port_matcher(i, variables) for i in items if not i.startswith("!")]
        neg = [_port_matcher(i[1:], variables) for i in items if i.startswith("!")]
        return lambda p: (any(m(p) for m in pos) if pos else True) and not any(m(p) for m in neg)
    try:
        if ":" in spec:
            lo, hi = spec.split(":")
            lo_v, hi_v = int(lo) if lo else 0, int(hi) if hi else 65535
            return lambda p: lo_v <= p <= hi_v
        value = int(spec)
    except ValueError as exc:
        raise RuleError(f"Geçersiz port: {spec}") from exc
    return lambda p: p == value


FLAG_ALIASES = {"1": "C", "2": "E"}


def _parse_flags(value: str):
    main = value.split(",")[0].strip()
    modifier = ""
    if main and main[0] in "+*!":
        modifier, main = main[0], main[1:]
    elif main and main[-1] in "+*":
        modifier, main = main[-1], main[:-1]
    required = {FLAG_ALIASES.get(c, c) for c in main.upper() if c != "0"}
    return required, modifier


def _parse_dsize(value: str):
    value = value.replace(" ", "")
    if "<>" in value:
        lo, hi = map(int, value.split("<>"))
        return lambda n: lo < n < hi
    if value.startswith(">"):
        v = int(value[1:])
        return lambda n: n > v
    if value.startswith("<"):
        v = int(value[1:])
        return lambda n: n < v
    v = int(value)
    return lambda n: n == v


def _parse_threshold(value: str) -> dict:
    parts = {}
    for item in value.split(","):
        key, _, val = item.strip().partition(" ")
        parts[key] = val.strip()
    try:
        return {"type": parts["type"], "track": parts.get("track", "by_src"),
                "count": int(parts["count"]), "seconds": int(parts["seconds"])}
    except (KeyError, ValueError) as exc:
        raise RuleError(f"Geçersiz threshold: {value}") from exc


def _parse_pcre(value: str):
    text = _unescape(_unquote(value))
    negated = text.startswith("!")
    if negated:
        text = text[1:]
    m = re.match(r"^/(.*)/([A-Za-z]*)$", text, re.S)
    if not m:
        raise RuleError(f"Geçersiz pcre: {value}")
    pattern, mods = m.groups()
    flags = 0
    for ch, fl in (("i", re.I), ("s", re.S), ("m", re.M), ("x", re.X)):
        if ch in mods:
            flags |= fl
    try:
        regex = re.compile(pattern, flags)
    except re.error as exc:
        raise RuleError(f"pcre derlenemedi: {exc}") from exc
    return regex, negated, mods


# ---------------------------------------------------------------- koşullar

@dataclass
class Content:
    pattern: bytes
    buffer: str = "pkt_data"
    negated: bool = False
    nocase: bool = False
    depth: int | None = None
    offset: int | None = None
    distance: int | None = None
    within: int | None = None
    startswith: bool = False
    endswith: bool = False


@dataclass
class Pcre:
    regex: re.Pattern
    buffer: str = "pkt_data"
    negated: bool = False
    relative: bool = False


def packet_buffers(pkt: Packet) -> dict[str, bytes | None]:
    buffers: dict[str, bytes | None] = {
        "http.uri": None, "http.user_agent": None, "http.method": None, "http.header": None}
    payload = pkt.payload
    if pkt.http is not None:
        req = pkt.http
        header = (f"Host: {req.host or pkt.dst}\r\n"
                  f"User-Agent: {req.user_agent}\r\n\r\n").encode("latin-1", "replace")
        if not payload:
            payload = f"{req.method} {req.uri} HTTP/1.1\r\n".encode("latin-1", "replace") + header
        # Suricata http.uri: yüzde kodları çözülmüş URI ('+' olduğu gibi kalır)
        buffers["http.uri"] = unquote(req.uri).encode("utf-8", "replace")
        buffers["http.user_agent"] = req.user_agent.encode("utf-8", "replace")
        buffers["http.method"] = req.method.encode()
        buffers["http.header"] = header
    buffers["pkt_data"] = payload
    return buffers


def _match_content(c: Content, buffers, prev_end) -> bool:
    buf = buffers.get(c.buffer)
    if buf is None:
        return False
    hay, needle = (buf.lower(), c.pattern.lower()) if c.nocase else (buf, c.pattern)
    prev = prev_end.get(c.buffer, 0)
    if c.distance is not None or c.within is not None:
        start = prev + (c.distance or 0)
        end = start + c.within if c.within is not None else len(hay)
    else:
        start = c.offset or 0
        end = start + c.depth if c.depth is not None else len(hay)
    end = min(end, len(hay))
    if c.startswith:
        pos = 0 if hay.startswith(needle) else -1
    else:
        pos = hay.find(needle, max(start, 0), end) if start <= end else -1
    found = pos >= 0 and (not c.endswith or pos + len(needle) == len(hay))
    if c.negated:
        return not found
    if found:
        prev_end[c.buffer] = pos + len(needle)
    return found


def _match_pcre(p: Pcre, buffers, prev_end) -> bool:
    buf = buffers.get(p.buffer)
    if buf is None:
        return False
    start = prev_end.get(p.buffer, 0) if p.relative else 0
    m = p.regex.search(buf.decode("latin-1"), start)
    if p.negated:
        return m is None
    if m:
        prev_end[p.buffer] = m.end()
    return m is not None


# ---------------------------------------------------------------- kural

@dataclass
class Rule:
    raw: str
    action: str
    proto: str
    src: str
    sport: str
    direction: str
    dst: str
    dport: str
    sid: int
    rev: int = 1
    msg: str = ""
    classtype: str = ""
    ruleset: str = "local"
    enabled: bool = True
    threshold: dict | None = None
    flow: set[str] = field(default_factory=set)
    flags: tuple | None = None
    dsize: object = None
    matchers: list = field(default_factory=list)
    unsupported: list[str] = field(default_factory=list)
    _compiled: tuple | None = field(default=None, repr=False)

    def compile(self, variables: dict[str, str]) -> None:
        self._compiled = (
            _addr_matcher(self.src, variables), _port_matcher(self.sport, variables),
            _addr_matcher(self.dst, variables), _port_matcher(self.dport, variables))

    def _header_matches(self, pkt: Packet) -> bool:
        if self.proto == "http" and pkt.http is None:
            return False
        if self.proto in ("tcp", "udp", "icmp") and pkt.proto != self.proto:
            return False
        src_ok, sport_ok, dst_ok, dport_ok = self._compiled
        ports = pkt.proto in ("tcp", "udp")

        def forward(s, sp, d, dp):
            return (src_ok(s) and dst_ok(d) and
                    (not ports or (sport_ok(sp) and dport_ok(dp))))

        if forward(pkt.src, pkt.sport, pkt.dst, pkt.dport):
            return True
        return self.direction == "<>" and forward(pkt.dst, pkt.dport, pkt.src, pkt.sport)

    def matches(self, pkt: Packet) -> bool:
        if self._compiled is None:
            raise RuleError("Kural derlenmeden kullanıldı")
        if not self._header_matches(pkt):
            return False
        # Simülasyon sadece istemciden sunucuya giden paketleri inceler
        if "to_client" in self.flow or "from_server" in self.flow:
            return False
        if "established" in self.flow and not pkt.established:
            return False
        if "not_established" in self.flow and pkt.established:
            return False
        if self.flags is not None:
            if pkt.proto != "tcp":
                return False
            required, modifier = self.flags
            have = set(pkt.flags) - {"C", "E"}
            if modifier == "+" and not required <= have:
                return False
            if modifier == "*" and not required & have:
                return False
            if modifier == "!" and required & have:
                return False
            if modifier == "" and have != required:
                return False
        buffers = packet_buffers(pkt)
        if self.dsize is not None and not self.dsize(len(buffers["pkt_data"])):
            return False
        prev_end: dict[str, int] = {}
        for cond in self.matchers:
            ok = (_match_content(cond, buffers, prev_end) if isinstance(cond, Content)
                  else _match_pcre(cond, buffers, prev_end))
            if not ok:
                return False
        return True

    def to_text(self) -> str:
        return self.raw if self.enabled else f"# {self.raw}"


def parse_rule(text: str, ruleset: str = "local", enabled: bool = True) -> Rule:
    text = text.strip()
    m = _HEADER.match(text)
    if not m:
        raise RuleError("Kural başlığı okunamadı. Biçim: "
                        "aksiyon protokol kaynak port -> hedef port (seçenekler;)")
    action, proto, src, sport, direction, dst, dport, body = m.groups()
    if action not in ACTIONS:
        raise RuleError(f"Bilinmeyen aksiyon: {action}")
    if proto not in PROTOS:
        raise RuleError(f"Desteklenmeyen protokol: {proto}")

    rule = Rule(raw=text, action=action, proto=proto, src=src, sport=sport,
                direction=direction, dst=dst, dport=dport, sid=0,
                ruleset=ruleset, enabled=enabled)
    buffer = "pkt_data"
    last_content: Content | None = None

    for key, value in _split_options(body):
        if key == "msg":
            rule.msg = _unescape(_unquote(value or ""))
        elif key == "sid":
            rule.sid = int(value)
        elif key == "rev":
            rule.rev = int(value)
        elif key == "classtype":
            rule.classtype = value or ""
        elif key in INFO_KEYS:
            continue
        elif key == "flow":
            rule.flow = {v.strip() for v in (value or "").split(",")}
        elif key == "flags":
            rule.flags = _parse_flags(value or "")
        elif key == "dsize":
            rule.dsize = _parse_dsize(value or "")
        elif key == "threshold":
            rule.threshold = _parse_threshold(value or "")
        elif key in STICKY_BUFFERS:
            buffer = key
        elif key in LEGACY_BUFFERS:
            if last_content is None:
                raise RuleError(f"{key} bir content'ten sonra gelmeli")
            last_content.buffer = LEGACY_BUFFERS[key]
        elif key == "content":
            pattern, negated = _parse_content(value or "")
            last_content = Content(pattern=pattern, buffer=buffer, negated=negated)
            rule.matchers.append(last_content)
        elif key in CONTENT_MODS:
            if last_content is None:
                raise RuleError(f"{key} bir content'ten sonra gelmeli")
            if key in ("nocase", "startswith", "endswith"):
                setattr(last_content, key, True)
            elif key != "fast_pattern":
                setattr(last_content, key, int(value))
        elif key == "pcre":
            regex, negated, mods = _parse_pcre(value or "")
            buf = "http.uri" if "U" in mods else buffer
            rule.matchers.append(Pcre(regex, buf, negated, "R" in mods))
        else:
            rule.unsupported.append(key)

    if rule.sid <= 0:
        raise RuleError("Kuralda sid yok")
    return rule


# ---------------------------------------------------------------- kural seti

class RuleSet:
    def __init__(self, variables: dict[str, str]):
        self.variables = variables
        self.rules: list[Rule] = []

    @classmethod
    def load_dir(cls, path: str | Path, variables: dict[str, str]) -> "RuleSet":
        rs = cls(variables)
        for file in sorted(Path(path).glob("*.rules")):
            for line in file.read_text(encoding="utf-8").splitlines():
                rs._load_line(line, file.stem)
        return rs

    def _load_line(self, line: str, ruleset: str) -> None:
        stripped = line.strip()
        if not stripped:
            return
        enabled = not stripped.startswith("#")
        body = stripped.lstrip("#").strip()
        if not body.split(" ", 1)[0] in ACTIONS or "sid:" not in body:
            return                      # düz yorum satırı
        rule = parse_rule(body, ruleset, enabled)
        rule.compile(self.variables)
        self.rules.append(rule)

    def get(self, sid: int) -> Rule:
        for rule in self.rules:
            if rule.sid == sid:
                return rule
        raise KeyError(sid)

    @property
    def enabled_rules(self) -> list[Rule]:
        return [r for r in self.rules if r.enabled]

    def set_enabled(self, sid: int, enabled: bool) -> None:
        self.get(sid).enabled = enabled

    def add(self, text: str, ruleset: str = "local") -> Rule:
        rule = parse_rule(text, ruleset)
        if any(r.sid == rule.sid for r in self.rules):
            raise RuleError(f"sid {rule.sid} zaten var")
        rule.compile(self.variables)
        self.rules.append(rule)
        return rule

    def remove(self, sid: int) -> None:
        self.rules.remove(self.get(sid))
