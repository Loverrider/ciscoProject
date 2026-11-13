"""Generazione del report HTML unico (autocontenuto, nessuna dipendenza esterna)."""
from __future__ import annotations

import html
import json
from datetime import datetime
from pathlib import Path

from .analyzer import SEV_ORDER, Analysis
from .ios_config import Interface, normalize_ifname


def vlan_ranges(vs) -> str:
    vs = sorted(v for v in vs if isinstance(v, int))
    if not vs:
        return "nessuna"
    if vs == list(range(1, 4095)):
        return "tutte"
    out, start, prev = [], vs[0], vs[0]
    for v in vs[1:] + [None]:
        if v is not None and v == prev + 1:
            prev = v
            continue
        out.append(str(start) if start == prev else f"{start}-{prev}")
        if v is not None:
            start = prev = v
    return ",".join(out)


def short_if(n: str) -> str:
    for full, ab in (("FastEthernet", "Fa"), ("GigabitEthernet", "Gi"), ("Ethernet", "Eth"), ("Serial", "Se"),
                     ("TenGigabitEthernet", "Te"), ("Wireless", "Wl")):
        if n.startswith(full):
            return ab + n[len(full):]
    return n


def _hop(h):
    return {"dev": h.device, "action": h.action, "detail": h.detail, "in": h.in_if, "out": h.out_if,
            "nh": h.next_hop, "src": h.src, "dst": h.dst,
            "l2": [{"from": s["from"], "fp": short_if(s["from_port"]), "to": s["to"], "tp": short_if(s["to_port"]),
                    "vlan": s["vlan"], "tag": s["tag"]} for s in h.l2]}


def _test(t):
    tr = t.trace
    return {"id": t.id, "kind": t.kind, "src": t.src, "dst": t.dst, "ip": t.dst_ip, "exp": t.expected,
            "why": t.expect_reason, "verdict": t.verdict, "ok": tr.ok, "reason": tr.reason, "cat": tr.category,
            "failed_at": tr.failed_at, "src_ip": tr.src_ip,
            "root": [k for k in (tr.root_key or ())[1:] if isinstance(k, str) and "|" not in k][:1]
                    + [k.split("|")[0] for k in (tr.root_key or ())[1:] if isinstance(k, str) and "|" in k][:1],
            "req": [_hop(h) for h in tr.request], "rep": [_hop(h) for h in tr.reply],
            "fix": [{"dev": d, "cmds": c} for d, c in tr.fix]}


def _finding(f):
    return {"sev": f.severity, "cat": f.category, "title": f.title, "detail": f.detail, "devices": f.devices,
            "fix": [{"dev": d, "cmds": c} for d, c in f.fix], "tests": f.tests, "why": f.why, "ex": f.exercise}


def _device(a: Analysis, name: str):
    net, eng = a.net, a.engine
    d = net.devices[name]
    j = {"name": d.name, "kind": d.kind, "model": d.model, "type": d.pt_type, "hostname": d.hostname,
         "x": d.x, "y": d.y, "power": d.power, "saved": d.startup_lines > 0 if d.config else None,
         "ifaces": [], "vlans": [], "routes": [], "config": d.config.raw if d.config else [],
         "label": ""}
    if d.kind == "host":
        for hp in d.host_ports.values():
            l = net.link_at(d.name, hp.name)
            if l is None and not hp.ip:
                continue
            nb = l.other(d.name) if l else None
            up, why = eng.port_up(d.name, hp.name) if l else (False, "non collegata")
            j["ifaces"].append({"name": hp.name, "ip": hp.ip, "mask": hp.mask, "gw": hp.gateway, "dhcp": hp.dhcp,
                                "mac": hp.mac, "up": up, "why": why, "nb": f"{nb[0]} {short_if(nb[1])}" if nb else ""})
            if hp.ip and l:
                j["label"] = hp.ip
        return j
    if d.config:
        for ifc in d.config.interfaces.values():
            l = net.link_at(d.name, ifc.name) if not ifc.is_sub else None
            nb = l.other(d.name) if l else None
            e = {"name": ifc.name, "short": short_if(ifc.name), "ip": ifc.ip or "", "mask": ifc.mask or "",
                 "shut": ifc.shutdown, "nb": f"{nb[0]} {short_if(nb[1])}" if nb else "", "desc": ifc.description}
            x = eng.l3.get(f"{d.name}|{ifc.name}")
            if x is not None:
                e["up"], e["why"] = x.up, x.down_reason
            elif l is not None:
                e["up"], e["why"] = eng.port_up(d.name, ifc.name)
            else:
                e["up"], e["why"] = None, "non collegata"
            if d.kind in ("switch", "l3switch") and ifc.switchport is not False and not ifc.name.startswith(("Vlan", "Loopback")):
                mode = eng._oper_mode(d, ifc.name) if l else (ifc.mode or "dynamic auto")
                e["mode"] = mode
                e["cfgmode"] = ifc.mode or "dynamic auto (default)"
                if mode == "trunk":
                    e["vlan"] = f"native {ifc.native_vlan}; allowed {vlan_ranges(ifc.trunk_allowed)}"
                else:
                    e["vlan"] = str(ifc.access_vlan)
            if ifc.encapsulation_vlan is not None:
                e["vlan"] = f"dot1Q {ifc.encapsulation_vlan}" + (" native" if ifc.encapsulation_native else "")
            if ifc.acl_in or ifc.acl_out:
                e["acl"] = " ".join(x for x in (f"in:{ifc.acl_in}" if ifc.acl_in else "", f"out:{ifc.acl_out}" if ifc.acl_out else "") if x)
            if ifc.nat:
                e["nat"] = ifc.nat
            j["ifaces"].append(e)
    if d.vlan_db:
        for v, n in sorted(d.vlan_db.items()):
            if v >= 1002:
                continue
            ports = []
            for (dn, p), m in eng.port_map.items():
                if dn != d.name:
                    continue
                if ("vlan", dn, v) in m.values():
                    tagged = [t for t, node in m.items() if node == ("vlan", dn, v) and t is not None]
                    ports.append(short_if(p) + ("(T)" if tagged or eng._oper_mode(d, p) == "trunk" else ""))
            j["vlans"].append({"id": v, "name": n, "ports": sorted(ports)})
    for r in eng.routes.get(d.name, []):
        j["routes"].append({"code": r.proto, "prefix": str(r.prefix), "ad": r.ad, "metric": r.metric,
                            "nh": r.next_hop or "", "out": r.out_if or "", "note": r.note})
    rp = []
    if d.config:
        for p in d.config.routing:
            rp.append({"proto": p.protocol, "pid": p.pid, "lines": p.lines})
    j["rprocs"] = rp
    j["adj"] = [x for x in eng.adjacencies if x["a"] == d.name or x["b"] == d.name]
    return j


def _link(a: Analysis, l):
    eng = a.engine
    up, why = eng.port_up(l.a, l.pa)
    da, db = a.net.devices[l.a], a.net.devices[l.b]
    carry = ""
    for dev, p in ((da, l.pa), (db, l.pb)):
        if dev.kind in ("switch", "l3switch") and eng._is_switchport(dev, p):
            mode = eng._oper_mode(dev, p)
            ifc = dev.iface(p) or Interface(normalize_ifname(p))
            carry = "trunk" if mode == "trunk" else f"VLAN {ifc.access_vlan}"
            if mode == "trunk":
                break
    issue = any(li["link"] is l for li in eng.link_issues)
    vlan = int(carry.split()[1]) if carry.startswith("VLAN ") else None
    return {"a": l.a, "pa": short_if(l.pa), "b": l.b, "pb": short_if(l.pb), "up": up, "why": why,
            "cable": l.cable, "medium": l.medium, "carry": carry, "issue": issue,
            "trunk": carry == "trunk", "vlan": vlan}


# aree di valutazione: categoria finding -> area
AREAS = [
    ("cablaggio", "Cablaggio e interfacce", ("Cablaggio", "Interfacce", "Dispositivi", "Connettivita' (fisico)")),
    ("vlan", "VLAN e trunk", ("VLAN", "VLAN / Trunk", "Spanning Tree", "Connettivita' (VLAN/L2)")),
    ("ip", "Indirizzamento IP", ("Indirizzamento IP", "Connettivita' (host)", "DHCP")),
    ("routing", "Routing", ("Routing statico", "Routing dinamico", "Inter-VLAN routing", "Connettivita' (routing)")),
    ("sicurezza", "ACL, NAT e sicurezza", ("ACL", "NAT", "Connettivita' (ACL)", "Sicurezza")),
    ("config", "Salvataggio e buone pratiche", ("Configurazione", "Buone pratiche")),
]
CAT2AREA = {c: k for k, _, cats in AREAS for c in cats}


def _areas(a: Analysis, er, ex) -> list:
    devs = [a.net.devices[n] for n in er.devices]
    has = {
        "cablaggio": True,
        "vlan": any(len([v for v in d.vlan_db if 1 < v < 1002]) for d in devs),
        "ip": any(d.kind == "host" for d in devs),
        "routing": any(d.kind in ("router", "l3switch") for d in devs),
        "sicurezza": any(d.config and (d.config.acls or d.config.nat_rules) for d in devs),
        "config": any(d.config for d in devs),
    }
    rank = {"critico": 3, "errore": 3, "avviso": 2, "info": 1}
    out = []
    for key, name, _ in AREAS:
        fs = [f for f in er.findings if CAT2AREA.get(f.category, "config") == key]
        worst = max((rank[f.severity] for f in fs), default=0)
        status = {3: "bad", 2: "warn", 1: "tip", 0: "ok"}[worst]
        relevant = has[key] or bool(fs)
        if key == "sicurezza" and not has[key] and worst <= 1:
            relevant = bool(fs)
        out.append({"key": key, "name": name, "status": status if relevant else "na",
                    "errors": sum(1 for f in fs if f.severity in ("critico", "errore")),
                    "warnings": sum(1 for f in fs if f.severity == "avviso"),
                    "tips": sum(1 for f in fs if f.severity == "info")})
    return out


def _subnets(a: Analysis, er) -> list:
    import ipaddress
    groups = {}
    for x in a.engine.l3.values():
        if x.dev not in er.devices or x.network is None:
            continue
        g = groups.setdefault(str(x.network), {"net": str(x.network), "mask": str(x.network.netmask),
                                                "members": [], "vlans": set(), "gateways": set()})
        d = a.net.devices[x.dev]
        role = "host" if x.kind == "host" else "router" if d.kind in ("router", "l3switch") else "switch"
        g["members"].append({"dev": x.dev, "if": short_if(x.name), "ip": x.ip, "role": role, "up": x.up})
        if role == "router":
            g["gateways"].add(x.ip)
        if x.tag is not None:
            g["vlans"].add(x.tag)
        if x.svi_vlan is not None:
            g["vlans"].add(x.svi_vlan)
    for h in er.hosts:
        if h.ip and h.vlan is not None:
            try:
                n = str(ipaddress.IPv4Interface(f"{h.ip}/{h.mask}").network)
            except ValueError:
                continue
            if n in groups:
                groups[n]["vlans"].add(h.vlan)
    out = []
    for g in sorted(groups.values(), key=lambda g: ipaddress.IPv4Network(g["net"])):
        g["vlans"] = sorted(g["vlans"])
        g["gateways"] = sorted(g["gateways"])
        g["members"].sort(key=lambda m: ipaddress.IPv4Address(m["ip"]))
        out.append(g)
    return out


def build_data(a: Analysis) -> dict:
    exs = []
    for er in a.exercises:
        ex = next(e for e in a.net.exercises if e.name == er.name)
        exs.append({
            "name": er.name, "score": er.score, "conn": er.conn_score, "quality": er.quality, "grade": er.grade,
            "summary": er.summary, "topics": er.topics,
            "devices": [_device(a, n) for n in er.devices],
            "links": [_link(a, l) for l in ex.links],
            "hosts": [{"name": h.name, "port": h.port, "ip": h.ip, "mask": h.mask, "gw": h.gateway, "dhcp": h.dhcp,
                       "sw": h.switch, "swp": short_if(h.sw_port) if h.sw_port else "", "mode": h.mode, "vlan": h.vlan}
                      for h in er.hosts],
            "tests": [_test(t) for t in er.tests],
            "findings": [dict(_finding(f), area=CAT2AREA.get(f.category, "config")) for f in er.findings],
            "areas": _areas(a, er, ex),
            "subnets": _subnets(a, er),
            "vlanNames": {str(v): n for n_ in er.devices for v, n in a.net.devices[n_].vlan_db.items() if 1 <= v < 1002},
        })
    sev = {k: 0 for k in SEV_ORDER}
    for f in a.findings:
        sev[f.severity] += 1
    all_tests = [t for er in a.exercises for t in er.tests if t.expected is not None]
    return {
        "meta": {"file": Path(a.file).name if a.file else "", "version": a.version,
                 "generated": datetime.now().strftime("%d/%m/%Y %H:%M"), "score": a.score, "grade": a.grade,
                 "devices": len(a.net.devices) - len(a.net.isolated), "links": len(a.net.links),
                 "tests": len(all_tests), "passed": sum(1 for t in all_tests if t.verdict in ("ok", "isolato")),
                 "sev": sev, "isolated": a.net.isolated},
        "exercises": exs,
        "pdus": [dict(_test(t), scenario=t.expect_reason) for t in a.pdu_tests],
        "logs": [{"t": l.time, "dev": l.device, "p": l.prompt, "c": l.command} for l in a.net.logs],
        "logstats": a.log_stats,
        "areas": [{"key": k, "name": n} for k, n, _ in AREAS],
    }


def render_html(a: Analysis) -> str:
    data = build_data(a)
    payload = json.dumps(data, ensure_ascii=False).replace("</", "<\\/")
    title = f"Report {html.escape(data['meta']['file'] or 'Packet Tracer')}"
    return TEMPLATE.replace("{{TITLE}}", title).replace("{{DATA}}", payload)


def write_report(a: Analysis, path: str | Path) -> Path:
    p = Path(path)
    p.write_text(render_html(a), encoding="utf-8")
    return p


TEMPLATE = (Path(__file__).with_name("report_template.html")).read_text(encoding="utf-8")
