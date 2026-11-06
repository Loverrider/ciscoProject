"""Interfaccia a riga di comando.

    python -m ptexaminer esercizio.pkt                 # report accanto al file
    python -m ptexaminer cartella/ -o report/          # tutti i .pkt/.pka + indice classe
    python -m ptexaminer file.pkt --xml                # salva anche l'XML decifrato
"""
from __future__ import annotations

import argparse
import html
import json
import sys
import webbrowser
from pathlib import Path

from . import __version__
from .analyzer import analyze
from .model import parse_network
from .pkt_reader import PktFormatError, read_pkt
from .report import build_data, write_report

EXTS = {".pkt", ".pka"}


def analyze_file(path: Path, out_dir: Path | None, save_xml=False, save_json=False):
    pf = read_pkt(path)
    net = parse_network(pf.xml)
    a = analyze(net, str(path))
    od = out_dir or path.parent
    od.mkdir(parents=True, exist_ok=True)
    rep = write_report(a, od / f"{path.stem}_report.html")
    if save_xml:
        (od / f"{path.stem}.xml").write_bytes(pf.xml)
    if save_json:
        d = build_data(a)
        (od / f"{path.stem}_analisi.json").write_text(json.dumps(d, ensure_ascii=False, indent=1), encoding="utf-8")
    return a, rep


def write_index(rows, out: Path):
    tr = []
    for name, rep, a, err in rows:
        if err:
            tr.append(f"<tr><td>{html.escape(name)}</td><td colspan=4 style='color:#b02a2a'>{html.escape(err)}</td></tr>")
            continue
        ex = " ".join(f"<span title='{html.escape(e.summary)}'>{html.escape(e.name)}: <b>{e.grade:.1f}</b></span>" for e in a.exercises)
        errs = sum(1 for f in a.findings if f.severity in ("critico", "errore"))
        tr.append(f"<tr><td><a href='{html.escape(rep.name)}'>{html.escape(name)}</a></td><td style='text-align:right'><b>{a.grade:.1f}</b></td>"
                  f"<td style='text-align:right'>{a.score:.1f}</td><td style='text-align:right'>{errs}</td><td>{ex}</td></tr>")
    out.write_text(f"""<!doctype html><html lang="it"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Riepilogo classe</title><style>
:root{{color-scheme:light dark;--bg:#f9f9f7;--fg:#0b0b0b;--line:#e1e0d9}}
@media (prefers-color-scheme:dark){{:root{{--bg:#0d0d0d;--fg:#f0efec;--line:#2c2c2a}}}}
body{{font:14px system-ui,sans-serif;background:var(--bg);color:var(--fg);margin:0;padding:16px;max-width:1100px;margin:auto}}
table{{border-collapse:collapse;width:100%}}td,th{{padding:6px 8px;border-bottom:1px solid var(--line);text-align:left}}a{{color:#2a78d6}}
td span{{margin-right:10px;white-space:nowrap}}</style></head><body>
<h1>Riepilogo elaborati</h1><table><thead><tr><th>File</th><th>Voto</th><th>Punteggio</th><th>Errori</th><th>Esercizi</th></tr></thead>
<tbody>{''.join(tr)}</tbody></table></body></html>""", encoding="utf-8")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="ptexaminer", description="Analisi e correzione automatica di progetti Cisco Packet Tracer")
    ap.add_argument("inputs", nargs="+", help="file .pkt/.pka o cartelle")
    ap.add_argument("-o", "--out", help="cartella di output (default: accanto al file)")
    ap.add_argument("--xml", action="store_true", help="salva anche l'XML decifrato")
    ap.add_argument("--json", action="store_true", help="salva anche l'analisi in JSON")
    ap.add_argument("--open", action="store_true", help="apre il report nel browser")
    ap.add_argument("--version", action="version", version=f"ptexaminer {__version__}")
    args = ap.parse_args(argv)

    files = []
    for i in args.inputs:
        p = Path(i)
        if p.is_dir():
            files += sorted(f for f in p.rglob("*") if f.suffix.lower() in EXTS)
        elif p.exists():
            files.append(p)
        else:
            print(f"File non trovato: {p}", file=sys.stderr)
    if not files:
        print("Nessun file .pkt/.pka da analizzare", file=sys.stderr)
        return 2
    out = Path(args.out) if args.out else None
    rows, last = [], None
    for f in files:
        try:
            a, rep = analyze_file(f, out, args.xml, args.json)
            errs = sum(1 for x in a.findings if x.severity in ("critico", "errore"))
            print(f"{f.name}: voto {a.grade:.1f}/10 (punteggio {a.score:.1f}) · {len(a.exercises)} esercizi · {errs} errori → {rep}")
            rows.append((f.name, rep, a, None))
            last = rep
        except PktFormatError as e:
            print(f"{f.name}: ERRORE {e}", file=sys.stderr)
            rows.append((f.name, None, None, str(e)))
    if len(files) > 1:
        idx = (out or files[0].parent) / "riepilogo_classe.html"
        write_index(rows, idx)
        print(f"Riepilogo: {idx}")
        last = idx
    if args.open and last:
        webbrowser.open(Path(last).resolve().as_uri())
    return 0 if all(r[3] is None for r in rows) else 1


if __name__ == "__main__":
    sys.exit(main())
