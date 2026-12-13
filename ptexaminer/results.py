"""Strutture dati condivise dai moduli di analisi (finding, test, host)."""
from __future__ import annotations

from dataclasses import dataclass, field

from .engine import Trace

SEV_ORDER = {"critico": 0, "errore": 1, "avviso": 2, "info": 3}
SEV_PENALTY = {"critico": 20, "errore": 10, "avviso": 3, "info": 0}


@dataclass
class Finding:
    severity: str
    category: str
    exercise: str
    title: str
    detail: str
    devices: list = field(default_factory=list)
    fix: list = field(default_factory=list)          # [(device, [cmd...])]
    tests: list = field(default_factory=list)        # id dei test collegati
    why: str = ""                                    # spiegazione didattica
    from_tests: bool = False


@dataclass
class TestResult:
    id: str
    exercise: str
    kind: str              # host-host | gateway | pdu | ipv6 | service | dhcp
    src: str
    dst: str
    dst_ip: str
    expected: bool | None
    expect_reason: str
    trace: Trace
    service: str = ""      # nome del servizio per i test di tipo service/dhcp

    @property
    def verdict(self) -> str:
        ok = self.trace.ok
        if self.expected is None:
            return "ok" if ok else "info"
        if self.expected and ok:
            return "ok"
        if not self.expected and not ok:
            return "isolato"
        if self.expected and not ok:
            return "fail"
        return "leak"


@dataclass
class HostInfo:
    name: str
    port: str
    ip: str
    mask: str
    gateway: str
    dhcp: bool
    switch: str = ""
    sw_port: str = ""
    mode: str = ""
    vlan: int | None = None
    lease: bool = False     # indirizzo ottenuto dalla simulazione DHCP


def F(sev, cat, ex, title, detail, devices=(), fix=(), why="", tests=(), from_tests=False):
    return Finding(sev, cat, ex, title, detail, list(devices), list(fix), list(tests), why, from_tests)
