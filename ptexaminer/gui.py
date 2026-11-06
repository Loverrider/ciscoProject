"""Interfaccia grafica minimale (tkinter, inclusa in Python)."""
from __future__ import annotations

import threading
import webbrowser
from pathlib import Path


def run():
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    from .cli import EXTS, analyze_file, write_index
    from .pkt_reader import PktFormatError

    root = tk.Tk()
    root.title("Packet Tracer Examiner")
    root.geometry("720x460")
    files: list[Path] = []
    out_var = tk.StringVar(value="")

    frm = ttk.Frame(root, padding=12)
    frm.pack(fill="both", expand=True)
    ttk.Label(frm, text="Analisi automatica di progetti Cisco Packet Tracer", font=("", 13, "bold")).pack(anchor="w")
    bar = ttk.Frame(frm)
    bar.pack(fill="x", pady=8)
    lst = tk.Listbox(frm, height=10)
    lst.pack(fill="both", expand=True)
    log = tk.Text(frm, height=7, state="disabled")
    log.pack(fill="x", pady=(8, 0))

    def say(msg):
        log.configure(state="normal")
        log.insert("end", msg + "\n")
        log.see("end")
        log.configure(state="disabled")

    def add_files():
        for f in filedialog.askopenfilenames(filetypes=[("Packet Tracer", "*.pkt *.pka"), ("Tutti", "*.*")]):
            files.append(Path(f))
            lst.insert("end", f)

    def add_dir():
        d = filedialog.askdirectory()
        if d:
            for f in sorted(Path(d).rglob("*")):
                if f.suffix.lower() in EXTS:
                    files.append(f)
                    lst.insert("end", str(f))

    def choose_out():
        d = filedialog.askdirectory()
        if d:
            out_var.set(d)

    def work():
        out = Path(out_var.get()) if out_var.get() else None
        rows, last = [], None
        for f in files:
            try:
                a, rep = analyze_file(f, out)
                root.after(0, say, f"✓ {f.name}: voto {a.grade:.1f}/10 → {rep.name}")
                rows.append((f.name, rep, a, None))
                last = rep
            except (PktFormatError, Exception) as e:  # noqa: BLE001
                root.after(0, say, f"✕ {f.name}: {e}")
                rows.append((f.name, None, None, str(e)))
        if len(files) > 1:
            idx = (out or files[0].parent) / "riepilogo_classe.html"
            write_index(rows, idx)
            last = idx
        if last:
            webbrowser.open(Path(last).resolve().as_uri())
        root.after(0, lambda: go_btn.configure(state="normal"))

    def start():
        if not files:
            messagebox.showinfo("Packet Tracer Examiner", "Aggiungi almeno un file .pkt")
            return
        go_btn.configure(state="disabled")
        threading.Thread(target=work, daemon=True).start()

    ttk.Button(bar, text="Aggiungi file…", command=add_files).pack(side="left")
    ttk.Button(bar, text="Aggiungi cartella…", command=add_dir).pack(side="left", padx=6)
    ttk.Button(bar, text="Cartella report…", command=choose_out).pack(side="left")
    ttk.Label(bar, textvariable=out_var, foreground="#666").pack(side="left", padx=6)
    go_btn = ttk.Button(bar, text="Analizza", command=start)
    go_btn.pack(side="right")
    root.mainloop()
