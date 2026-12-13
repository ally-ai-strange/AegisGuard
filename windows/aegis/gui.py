"""AegisGuard Antivirus - Windows desktop interface (tkinter)."""
import os
import queue
import threading
import time
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

from . import paths, quarantine, system, updater, selfprotect, winapi, webshield
from .gui_extra import ExtraPages
from .engine import Definitions, Scanner, quick_scan_targets, full_scan_targets, MALICIOUS, EXECUTABLE_EXT, SCRIPT_EXT
from .realtime import RealtimeMonitor

APP = "AegisGuard Antivirus"
VERSION = "2.0.0"

BG, PANEL, CARD, FG, MUTED = "#0f1720", "#16212d", "#1d2b3a", "#e6edf3", "#8aa0b4"
ACCENT, OK, WARN, BAD = "#2f81f7", "#2ea043", "#d29922", "#f85149"


class App(ExtraPages, tk.Tk):
    def __init__(self, minimized=False, revived=False):
        super().__init__()
        self.title(f"{APP} {VERSION}")
        self.geometry("1040x660")
        self.minsize(900, 560)
        self.configure(bg=BG)
        self.settings = paths.load_settings()
        self.defs = Definitions().load()
        self.scanner = None
        self.monitor = None
        self.events = queue.Queue()
        self.results = []          # detections from the current/last manual scan
        self.scanning = False
        self.last_scan = "Never"

        self._style()
        self._layout()
        self.show("dashboard")
        self.after(200, self._pump)
        self.after(30_000, self._scheduler)
        if self.settings.get("realtime", True):
            self.toggle_realtime(True)
        self.start_modules()
        # self-protection
        selfprotect.clear_clean_exit()
        winapi.harden_own_process()
        self.watchdog = None
        if self.settings.get("watchdog", True) and not revived:
            self.watchdog = selfprotect.start_watchdog()
            if self.watchdog:
                winapi.protect_pid(self.watchdog.pid)
        if revived:
            self.after(1500, lambda: self.log("AegisGuard was terminated unexpectedly and has been restarted by its watchdog"))
        if selfprotect.integrity_report() == "CHANGED":
            self.after(2000, lambda: self.log("NOTE: AegisGuard's program file changed since last run (expected after an update)"))
        self.after(60_000, self._auto_update)
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        if minimized:
            self.iconify()

    # ------------------------------------------------------------------ UI
    def _style(self):
        s = ttk.Style(self)
        s.theme_use("clam")
        s.configure(".", background=BG, foreground=FG, fieldbackground=CARD, font=("Segoe UI", 10))
        s.configure("Side.TFrame", background=PANEL)
        s.configure("Card.TFrame", background=CARD)
        s.configure("Card.TLabel", background=CARD, foreground=FG)
        s.configure("Muted.TLabel", background=BG, foreground=MUTED)
        s.configure("CardMuted.TLabel", background=CARD, foreground=MUTED)
        s.configure("H1.TLabel", background=BG, foreground=FG, font=("Segoe UI Semibold", 20))
        s.configure("Big.TLabel", background=CARD, foreground=FG, font=("Segoe UI Semibold", 16))
        s.configure("Nav.TButton", background=PANEL, foreground=FG, borderwidth=0, anchor="w", padding=(18, 10))
        s.map("Nav.TButton", background=[("active", CARD)])
        s.configure("NavOn.TButton", background=CARD, foreground=FG, borderwidth=0, anchor="w", padding=(18, 10))
        s.configure("Accent.TButton", background=ACCENT, foreground="white", borderwidth=0, padding=(16, 9))
        s.map("Accent.TButton", background=[("active", "#4493f8"), ("disabled", "#30363d")])
        s.configure("TButton", background=CARD, foreground=FG, borderwidth=0, padding=(12, 7))
        s.map("TButton", background=[("active", "#26384b")])
        s.configure("Treeview", background=CARD, fieldbackground=CARD, foreground=FG, rowheight=26, borderwidth=0)
        s.configure("Treeview.Heading", background=PANEL, foreground=MUTED, borderwidth=0)
        s.map("Treeview", background=[("selected", "#1f4a7a")])
        s.configure("TCheckbutton", background=BG, foreground=FG)
        s.configure("Horizontal.TProgressbar", background=ACCENT, troughcolor=CARD, borderwidth=0)

    def _layout(self):
        side = ttk.Frame(self, style="Side.TFrame", width=210)
        side.pack(side="left", fill="y"); side.pack_propagate(False)
        tk.Label(side, text="🛡 AegisGuard", bg=PANEL, fg=FG, font=("Segoe UI Semibold", 15)).pack(anchor="w", padx=18, pady=(20, 18))
        self.nav = {}
        for key, label in [("dashboard", "Dashboard"), ("scan", "Scan"), ("protection", "Protection"), ("quarantine", "Quarantine"),
                           ("firewall", "Firewall"), ("identity", "Passwords & ID"), ("tools", "Tools"),
                           ("startup", "Startup & System"), ("update", "Updates"), ("settings", "Settings"), ("log", "Event log")]:
            b = ttk.Button(side, text=label, style="Nav.TButton", command=lambda k=key: self.show(k))
            b.pack(fill="x"); self.nav[key] = b
        tk.Label(side, text=f"v{VERSION}", bg=PANEL, fg=MUTED).pack(side="bottom", anchor="w", padx=18, pady=12)

        self.body = ttk.Frame(self, padding=24)
        self.body.pack(side="left", fill="both", expand=True)
        self.pages = {k: getattr(self, "_page_" + k)() for k in self.nav}

    def show(self, key):
        for k, f in self.pages.items():
            f.pack_forget()
            self.nav[k].configure(style="NavOn.TButton" if k == key else "Nav.TButton")
        self.pages[key].pack(fill="both", expand=True)
        refresh = getattr(self, "_refresh_" + key, None)
        if refresh:
            refresh()

    def _card(self, parent, title, value_var, sub_var=None):
        c = ttk.Frame(parent, style="Card.TFrame", padding=16)
        ttk.Label(c, text=title, style="CardMuted.TLabel").pack(anchor="w")
        ttk.Label(c, textvariable=value_var, style="Big.TLabel").pack(anchor="w", pady=(4, 0))
        if sub_var:
            ttk.Label(c, textvariable=sub_var, style="CardMuted.TLabel").pack(anchor="w")
        return c

    # ---- Dashboard
    def _page_dashboard(self):
        f = ttk.Frame(self.body)
        self.status_banner = tk.Label(f, text="", font=("Segoe UI Semibold", 16), fg="white", bg=OK, anchor="w", padx=20, pady=18)
        self.status_banner.pack(fill="x")
        grid = ttk.Frame(f); grid.pack(fill="x", pady=16)
        self.v_rt, self.v_defs, self.v_last, self.v_q = (tk.StringVar() for _ in range(4))
        self.v_defs_sub = tk.StringVar()
        for i, (t, v, sub) in enumerate([("Real-time protection", self.v_rt, None), ("Definitions", self.v_defs, self.v_defs_sub),
                                         ("Last scan", self.v_last, None), ("Quarantined", self.v_q, None)]):
            self._card(grid, t, v, sub).grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 10, 0))
            grid.columnconfigure(i, weight=1)
        row = ttk.Frame(f); row.pack(fill="x", pady=4)
        ttk.Button(row, text="⚡ Quick scan", style="Accent.TButton", command=lambda: self.start_scan("quick")).pack(side="left")
        ttk.Button(row, text="Full scan", command=lambda: self.start_scan("full")).pack(side="left", padx=8)
        ttk.Button(row, text="Update definitions", command=self.run_update).pack(side="left")
        self.v_modules = tk.StringVar()
        ttk.Label(f, textvariable=self.v_modules, style="Muted.TLabel").pack(anchor="w", pady=(12, 0))
        ttk.Label(f, text="Recent activity", style="Muted.TLabel").pack(anchor="w", pady=(10, 4))
        self.recent = tk.Listbox(f, bg=CARD, fg=FG, bd=0, highlightthickness=0, font=("Consolas", 9), height=12)
        self.recent.pack(fill="both", expand=True)
        return f

    def _refresh_dashboard(self):
        rt = self.monitor is not None
        threats = sum(1 for r in self.results if r.get("status") == "active")
        if threats:
            self.status_banner.configure(text=f"⚠  {threats} threat(s) need your attention", bg=BAD)
        elif not rt or not getattr(self, "pguard", True) or not getattr(self, "rshield", True):
            self.status_banner.configure(text="⚠  Some protection is turned off", bg=WARN)
        else:
            self.status_banner.configure(text="✔  Your PC is protected", bg=OK)
        self.v_rt.set("ON" if rt else "OFF")
        self.v_defs.set(f"{self.defs.count:,} signatures")
        self.v_defs_sub.set("Version " + self.defs.version)
        self.v_last.set(self.last_scan)
        self.v_q.set(str(len(quarantine.list_items())))
        on = lambda b: "ON" if b else "off"
        self.v_modules.set(f"Process Guard {on(getattr(self, 'pguard', None))}  ·  Ransomware Shield {on(getattr(self, 'rshield', None))}  ·  "
                           f"Web Shield {on(self.settings.get('web_shield'))}  ·  Protected DNS {self.settings.get('protected_dns') or 'off'}  ·  "
                           f"Cloud {on(self.settings.get('cloud_lookup') and self.settings.get('vt_api_key'))}  ·  "
                           f"Self-protection {on(getattr(self, 'watchdog', None))}")

    # ---- Scan
    def _page_scan(self):
        f = ttk.Frame(self.body)
        ttk.Label(f, text="Scan", style="H1.TLabel").pack(anchor="w")
        row = ttk.Frame(f); row.pack(fill="x", pady=12)
        self.scan_buttons = [
            ttk.Button(row, text="Quick scan", style="Accent.TButton", command=lambda: self.start_scan("quick")),
            ttk.Button(row, text="Full scan", command=lambda: self.start_scan("full")),
            ttk.Button(row, text="Custom folder…", command=lambda: self.start_scan("custom")),
            ttk.Button(row, text="Scan file…", command=lambda: self.start_scan("file")),
            ttk.Button(row, text="Defender deep scan…", command=self.defender_scan),
        ]
        for b in self.scan_buttons:
            b.pack(side="left", padx=(0, 8))
        self.stop_btn = ttk.Button(row, text="Stop", command=self.stop_scan, state="disabled")
        self.stop_btn.pack(side="right")
        self.v_scan = tk.StringVar(value="Ready.")
        ttk.Label(f, textvariable=self.v_scan, style="Muted.TLabel").pack(anchor="w")
        self.progress = ttk.Progressbar(f, mode="indeterminate")
        self.progress.pack(fill="x", pady=8)
        cols = ("threat", "verdict", "method", "path")
        self.tree = ttk.Treeview(f, columns=cols, show="headings", selectmode="extended")
        for c, w in zip(cols, (230, 90, 90, 480)):
            self.tree.heading(c, text=c.capitalize()); self.tree.column(c, width=w, anchor="w")
        self.tree.tag_configure("malicious", foreground=BAD)
        self.tree.tag_configure("suspicious", foreground=WARN)
        self.tree.tag_configure("handled", foreground=MUTED)
        self.tree.pack(fill="both", expand=True)
        act = ttk.Frame(f); act.pack(fill="x", pady=(10, 0))
        ttk.Button(act, text="Quarantine selected", style="Accent.TButton", command=self.quarantine_selected).pack(side="left")
        ttk.Button(act, text="Quarantine all", command=lambda: self.quarantine_selected(all_=True)).pack(side="left", padx=8)
        ttk.Button(act, text="Ignore (add exclusion)", command=self.exclude_selected).pack(side="left")
        ttk.Button(act, text="Details", command=self.show_details).pack(side="left", padx=8)
        ttk.Button(act, text="Cloud check", command=lambda: self.cloud_check(self.results[int(self.tree.selection()[0])]["path"]) if self.tree.selection() else None).pack(side="left")
        return f

    def start_scan(self, kind):
        if self.scanning:
            self.show("scan"); return
        if kind == "quick":
            targets, label = quick_scan_targets(), "Quick scan"
        elif kind == "full":
            targets, label = full_scan_targets(), "Full scan"
        elif kind == "custom":
            d = filedialog.askdirectory(title="Choose a folder to scan")
            if not d: return
            targets, label = [d], "Custom scan"
        else:
            p = filedialog.askopenfilename(title="Choose a file to scan")
            if not p: return
            targets, label = [p], "File scan"
        self.show("scan")
        self.results.clear()
        self.tree.delete(*self.tree.get_children())
        self.scanning = True
        self.scanner = Scanner(self.defs, self.settings)
        for b in self.scan_buttons: b.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.progress.start(12)
        self.v_scan.set(f"{label} running…")
        self.log(f"{label} started: {', '.join(targets)[:200]}")

        def work():
            stats = self.scanner.scan_paths(
                targets,
                on_progress=lambda p, s: self.events.put(("progress", (label, p, s))),
                on_detect=lambda d: self.events.put(("detect", d)))
            self.events.put(("done", (label, stats)))
        threading.Thread(target=work, daemon=True).start()

    def stop_scan(self):
        if self.scanner:
            self.scanner.cancel.set()

    def _add_result(self, det, status="active"):
        r = det.to_dict(); r["status"] = status
        self.results.append(r)
        iid = str(len(self.results) - 1)
        self.tree.insert("", "end", iid=iid, values=(r["threat"], r["verdict"], r["method"], r["path"]),
                         tags=("handled" if status != "active" else r["verdict"],))
        return iid

    def _selected(self, all_=False):
        ids = self.tree.get_children() if all_ else self.tree.selection()
        return [(i, self.results[int(i)]) for i in ids if self.results[int(i)]["status"] == "active"]

    def quarantine_selected(self, all_=False):
        for iid, r in self._selected(all_):
            try:
                quarantine.quarantine(r["path"], r["threat"], r["sha256"])
                r["status"] = "quarantined"
                self.tree.item(iid, tags=("handled",), values=(r["threat"], "quarantined", r["method"], r["path"]))
                self.log(f"Quarantined {r['path']} ({r['threat']})")
            except Exception as e:
                messagebox.showerror(APP, f"Could not quarantine:\n{r['path']}\n\n{e}\n\nTry running as administrator.")

    def exclude_selected(self):
        for iid, r in self._selected():
            self.settings.setdefault("exclusions", []).append(r["path"])
            r["status"] = "ignored"
            self.tree.item(iid, tags=("handled",), values=(r["threat"], "ignored", r["method"], r["path"]))
            self.log(f"Excluded {r['path']}")
        paths.save_settings(self.settings)

    def show_details(self):
        sel = self.tree.selection()
        if not sel: return
        r = self.results[int(sel[0])]
        messagebox.showinfo(APP, f"Threat: {r['threat']}\nVerdict: {r['verdict']}\nMethod: {r['method']}\n"
                                 f"Score: {r['score']}\nSHA-256: {r['sha256']}\nFile: {r['path']}\n\n"
                                 f"Indicators:\n- " + "\n- ".join(r.get("details") or ["(none)"]))

    def defender_scan(self):
        p = filedialog.askdirectory(title="Folder for Microsoft Defender deep scan")
        if p:
            threading.Thread(target=lambda: system.defender_scan(p, log=lambda m: self.events.put(("log", m))), daemon=True).start()
            self.show("log")

    # ---- Quarantine
    def _page_quarantine(self):
        f = ttk.Frame(self.body)
        ttk.Label(f, text="Quarantine", style="H1.TLabel").pack(anchor="w")
        ttk.Label(f, text="Quarantined files are encrypted and cannot run. Restore only files you trust.", style="Muted.TLabel").pack(anchor="w", pady=(2, 12))
        cols = ("date", "threat", "original")
        self.qtree = ttk.Treeview(f, columns=cols, show="headings")
        for c, w in zip(cols, (150, 240, 520)):
            self.qtree.heading(c, text=c.capitalize()); self.qtree.column(c, width=w, anchor="w")
        self.qtree.pack(fill="both", expand=True)
        row = ttk.Frame(f); row.pack(fill="x", pady=10)
        ttk.Button(row, text="Delete permanently", style="Accent.TButton", command=self.q_delete).pack(side="left")
        ttk.Button(row, text="Restore", command=self.q_restore).pack(side="left", padx=8)
        return f

    def _refresh_quarantine(self):
        self.qtree.delete(*self.qtree.get_children())
        for it in quarantine.list_items():
            self.qtree.insert("", "end", iid=it["id"], values=(it["date"], it["threat"], it["original"]))

    def q_delete(self):
        sel = self.qtree.selection()
        if sel and messagebox.askyesno(APP, f"Permanently delete {len(sel)} item(s)? This cannot be undone."):
            for q in sel:
                quarantine.delete(q); self.log(f"Deleted quarantined item {q}")
            self._refresh_quarantine()

    def q_restore(self):
        sel = self.qtree.selection()
        if sel and messagebox.askyesno(APP, "Restore the selected file(s)? They will be added to exclusions."):
            for q in sel:
                dst = quarantine.restore(q)
                self.settings.setdefault("exclusions", []).append(dst)
                self.log(f"Restored {dst}")
            paths.save_settings(self.settings)
            self._refresh_quarantine()

    # ---- Startup & system
    def _page_startup(self):
        f = ttk.Frame(self.body)
        ttk.Label(f, text="Startup & System", style="H1.TLabel").pack(anchor="w")
        ttk.Label(f, text="Programs that start with Windows. Malware often hides here.", style="Muted.TLabel").pack(anchor="w", pady=(2, 12))
        cols = ("verdict", "name", "command", "location")
        self.stree = ttk.Treeview(f, columns=cols, show="headings")
        for c, w in zip(cols, (110, 170, 380, 260)):
            self.stree.heading(c, text=c.capitalize()); self.stree.column(c, width=w, anchor="w")
        self.stree.tag_configure("malicious", foreground=BAD); self.stree.tag_configure("suspicious", foreground=WARN)
        self.stree.tag_configure("missing", foreground=MUTED)
        self.stree.pack(fill="both", expand=True)
        row = ttk.Frame(f); row.pack(fill="x", pady=10)
        ttk.Button(row, text="Scan startup items", style="Accent.TButton", command=self._refresh_startup).pack(side="left")
        ttk.Button(row, text="Remove selected from startup", command=self.remove_startup).pack(side="left", padx=8)
        ttk.Button(row, text="Check hosts file", command=self.check_hosts).pack(side="left")
        return f

    def _refresh_startup(self):
        self.stree.delete(*self.stree.get_children())
        sc = Scanner(self.defs, self.settings)
        self._startup = system.startup_items()
        for i, it in enumerate(self._startup):
            verdict, tag = "clean", ""
            p = it["path"]
            if not os.path.isfile(p):
                verdict, tag = "file missing", "missing"
            else:
                try:
                    d = sc.scan_file(p)
                    if d: verdict, tag = d.verdict + ": " + d.threat, d.verdict
                except OSError:
                    verdict = "unreadable"
            self.stree.insert("", "end", iid=str(i), values=(verdict, it["name"], it["command"], it["location"]), tags=(tag,))

    def remove_startup(self):
        for iid in self.stree.selection():
            it = self._startup[int(iid)]
            if messagebox.askyesno(APP, f"Remove '{it['name']}' from startup?"):
                ok = system.remove_startup_item(it)
                self.log(("Removed" if ok else "Failed to remove (try as admin)") + f" startup item {it['name']}")
        self._refresh_startup()

    def check_hosts(self):
        bad = system.hosts_file_check()
        if bad:
            messagebox.showwarning(APP, "Suspicious hosts-file redirects found:\n\n" + "\n".join(bad))
        else:
            messagebox.showinfo(APP, "Hosts file looks clean.")

    # ---- Updates
    def _page_update(self):
        f = ttk.Frame(self.body)
        ttk.Label(f, text="Updates", style="H1.TLabel").pack(anchor="w")
        ttk.Label(f, text="One source per line: AegisGuard JSON definitions or a plain SHA-256 hash list.", style="Muted.TLabel").pack(anchor="w", pady=(2, 10))
        self.urls = tk.Text(f, height=6, bg=CARD, fg=FG, insertbackground=FG, bd=0, font=("Consolas", 10))
        self.urls.pack(fill="x")
        self.urls.insert("1.0", "\n".join(self.settings.get("update_urls", [])))
        row = ttk.Frame(f); row.pack(fill="x", pady=10)
        ttk.Button(row, text="Save sources", command=self.save_urls).pack(side="left")
        ttk.Button(row, text="Update now", style="Accent.TButton", command=self.run_update).pack(side="left", padx=8)
        ttk.Button(row, text="Import definitions file…", command=self.import_defs).pack(side="left")
        return f

    def save_urls(self):
        self.settings["update_urls"] = [u.strip() for u in self.urls.get("1.0", "end").splitlines() if u.strip()]
        paths.save_settings(self.settings)

    def run_update(self):
        if hasattr(self, "urls"):
            self.save_urls()
        self.log("Checking for definition updates…")

        def work():
            try:
                n = updater.update(self.settings.get("update_urls", []), log=lambda m: self.events.put(("log", m)),
                                   settings=self.settings, defs=self.defs)
                self.settings["last_update"] = time.time(); paths.save_settings(self.settings)
                self.events.put(("log", f"Update finished: {n} source(s) updated"))
            except Exception as e:
                self.events.put(("log", f"Update error: {e}"))
            self.events.put(("reload", 0))
        threading.Thread(target=work, daemon=True).start()

    def import_defs(self):
        p = filedialog.askopenfilename(filetypes=[("Definitions", "*.json *.txt")])
        if p:
            import shutil
            dst = paths.user_definitions() if p.lower().endswith(".json") else os.path.join(paths.defs_dir(), os.path.basename(p))
            shutil.copy(p, dst)
            self.reload_defs(); self.log(f"Imported definitions from {p}")

    def reload_defs(self):
        self.defs.load()
        self.log(f"Definitions loaded: {self.defs.count:,} (v{self.defs.version})")
        self._refresh_dashboard()

    # ---- Settings
    def _page_settings(self):
        f = ttk.Frame(self.body)
        ttk.Label(f, text="Settings", style="H1.TLabel").pack(anchor="w", pady=(0, 8))
        nb = ttk.Notebook(f); nb.pack(fill="both", expand=True)
        g = ttk.Frame(nb, padding=12); c = ttk.Frame(nb, padding=12); sp = ttk.Frame(nb, padding=12)
        nb.add(g, text="General"); nb.add(c, text="Cloud & identity"); nb.add(sp, text="Self-protection")

        self.opt = {k: tk.BooleanVar(value=self.settings.get(k)) for k in ("realtime", "auto_quarantine", "heuristics", "start_with_windows")}
        labels = {"realtime": "Real-time protection", "auto_quarantine": "Automatically quarantine threats found by real-time protection",
                  "heuristics": "Heuristic detection (finds unknown threats; may cause false positives)", "start_with_windows": "Start AegisGuard with Windows"}
        for k, v in self.opt.items():
            ttk.Checkbutton(g, text=labels[k], variable=v, command=self.save_settings).pack(anchor="w", pady=3)
        row = ttk.Frame(g); row.pack(fill="x", pady=(10, 0))
        ttk.Label(row, text="Daily quick scan at (HH:MM, blank = off):", style="Muted.TLabel").pack(side="left")
        self.v_sched = tk.StringVar(value=self.settings.get("scheduled_scan_time", ""))
        ttk.Entry(row, textvariable=self.v_sched, width=8).pack(side="left", padx=6)
        ttk.Label(row, text="Auto-update every (hours, 0 = off):", style="Muted.TLabel").pack(side="left", padx=(16, 0))
        self.v_auto = tk.StringVar(value=str(self.settings.get("auto_update_hours", 6)))
        ttk.Entry(row, textvariable=self.v_auto, width=5).pack(side="left", padx=6)
        rb = ttk.Frame(g); rb.pack(fill="x", pady=(8, 0))
        ttk.Label(rb, text="Backup vault size limit (GB):", style="Muted.TLabel").pack(side="left")
        self.v_cap = tk.StringVar(value=str(self.settings.get("backup_cap_gb", 20)))
        ttk.Entry(rb, textvariable=self.v_cap, width=6).pack(side="left", padx=6)
        ttk.Label(g, text="Real-time watched folders (blank = Downloads, Desktop, Documents, Temp, Startup):", style="Muted.TLabel").pack(anchor="w", pady=(10, 2))
        self.watch_txt = tk.Text(g, height=3, bg=CARD, fg=FG, insertbackground=FG, bd=0); self.watch_txt.pack(fill="x")
        self.watch_txt.insert("1.0", "\n".join(self.settings.get("watch_folders", [])))
        ttk.Label(g, text="Ransomware-protected folders (blank = Documents, Desktop, Pictures, Videos, Music):", style="Muted.TLabel").pack(anchor="w", pady=(8, 2))
        self.rw_txt = tk.Text(g, height=3, bg=CARD, fg=FG, insertbackground=FG, bd=0); self.rw_txt.pack(fill="x")
        self.rw_txt.insert("1.0", "\n".join(self.settings.get("ransomware_folders", [])))
        ttk.Label(g, text="Exclusions (files or folders never scanned):", style="Muted.TLabel").pack(anchor="w", pady=(8, 2))
        self.excl_txt = tk.Text(g, height=3, bg=CARD, fg=FG, insertbackground=FG, bd=0); self.excl_txt.pack(fill="x")
        self.excl_txt.insert("1.0", "\n".join(self.settings.get("exclusions", [])))

        self.keys = {}
        for key, label in (("vt_api_key", "VirusTotal API key (free at virustotal.com → API key)"),
                           ("hibp_api_key", "Have I Been Pwned API key (optional, for email breach monitoring)"),
                           ("abuse_ch_key", "abuse.ch Auth-Key (free at auth.abuse.ch - needed for MalwareBazaar and URLhaus feeds)")):
            ttk.Label(c, text=label, style="Muted.TLabel").pack(anchor="w", pady=(8, 2))
            v = tk.StringVar(value=self.settings.get(key, "")); self.keys[key] = v
            ttk.Entry(c, textvariable=v, width=72, show="•").pack(anchor="w")
        r2 = ttk.Frame(c); r2.pack(fill="x", pady=(10, 0))
        ttk.Label(r2, text="Flag as malicious when at least", style="Muted.TLabel").pack(side="left")
        self.v_thr = tk.StringVar(value=str(self.settings.get("vt_threshold", 3)))
        ttk.Entry(r2, textvariable=self.v_thr, width=4).pack(side="left", padx=4)
        ttk.Label(r2, text="VirusTotal engines agree", style="Muted.TLabel").pack(side="left")

        self.v_wd = tk.BooleanVar(value=self.settings.get("watchdog", True))
        ttk.Checkbutton(sp, text="Watchdog: restart AegisGuard automatically if malware kills it", variable=self.v_wd, command=self.save_settings).pack(anchor="w", pady=3)
        ttk.Label(sp, text="Settings PIN (needed to turn protection off or exit). Leave blank to keep current.", style="Muted.TLabel").pack(anchor="w", pady=(10, 2))
        self.v_pin = tk.StringVar()
        ttk.Entry(sp, textvariable=self.v_pin, width=20, show="•").pack(anchor="w")
        rr = ttk.Frame(sp); rr.pack(fill="x", pady=10)
        ttk.Button(rr, text="Remove PIN", command=self.remove_pin).pack(side="left")
        ttk.Button(rr, text="Start protected at logon (admin, no UAC prompt)", command=self.elevated_autostart).pack(side="left", padx=6)
        ttk.Button(rr, text="Lock AegisGuard data folder", command=self.lock_folder).pack(side="left")
        ttk.Label(sp, text="Locking the data folder means only administrators can change definitions, quarantine and settings.\n"
                           "AegisGuard's process is also protected so non-admin programs cannot terminate it.", style="Muted.TLabel").pack(anchor="w")

        row = ttk.Frame(f); row.pack(fill="x", pady=8)
        ttk.Button(row, text="Save", style="Accent.TButton", command=self.save_settings).pack(side="left")
        if os.name == "nt" and not system.is_admin():
            ttk.Button(row, text="Restart as administrator", command=lambda: (selfprotect.mark_clean_exit(), system.relaunch_as_admin(), self.destroy())).pack(side="left", padx=8)
        return f

    def remove_pin(self):
        if self.require_pin():
            self.settings["settings_pin_hash"] = ""; paths.save_settings(self.settings)
            messagebox.showinfo(APP, "PIN removed.")

    def elevated_autostart(self):
        try:
            selfprotect.install_elevated_autostart()
            messagebox.showinfo(APP, "AegisGuard will start with full admin protection at every logon.")
        except Exception as e:
            messagebox.showerror(APP, f"{e}\n\nUse 'Restart as administrator' first.")

    def lock_folder(self):
        ok = selfprotect.lock_data_folder()
        messagebox.showinfo(APP, "Data folder locked to administrators." if ok else "Needs administrator rights.")

    def save_settings(self):
        if self.settings.get("realtime") and not self.opt["realtime"].get() and not self.require_pin():
            self.opt["realtime"].set(True); return
        for k, v in self.opt.items():
            self.settings[k] = v.get()
        self.settings["scheduled_scan_time"] = self.v_sched.get().strip()
        try:
            self.settings["auto_update_hours"] = float(self.v_auto.get() or 0)
            self.settings["vt_threshold"] = max(1, int(self.v_thr.get() or 3))
            self.settings["backup_cap_gb"] = max(1, int(float(self.v_cap.get() or 20)))
        except ValueError:
            pass
        self.settings["watch_folders"] = [l.strip() for l in self.watch_txt.get("1.0", "end").splitlines() if l.strip()]
        self.settings["ransomware_folders"] = [l.strip() for l in self.rw_txt.get("1.0", "end").splitlines() if l.strip()]
        self.settings["exclusions"] = [l.strip() for l in self.excl_txt.get("1.0", "end").splitlines() if l.strip()]
        for k, v in self.keys.items():
            self.settings[k] = v.get().strip()
        self.settings["watchdog"] = self.v_wd.get()
        if self.v_pin.get().strip():
            self.settings["settings_pin_hash"] = selfprotect.hash_pin(self.v_pin.get().strip()); self.v_pin.set("")
            messagebox.showinfo(APP, "Settings PIN set.")
        paths.save_settings(self.settings)
        try:
            system.set_autostart(self.settings["start_with_windows"])
        except OSError:
            pass
        want = self.settings["realtime"]
        if want and self.monitor:
            self.toggle_realtime(False)  # restart with new folders / exclusions
        self.toggle_realtime(want)
        if getattr(self, "rshield", None):
            self.toggle_ransomware(False); self.toggle_ransomware(True)

    # ---- Log
    def _page_log(self):
        f = ttk.Frame(self.body)
        ttk.Label(f, text="Event log", style="H1.TLabel").pack(anchor="w", pady=(0, 10))
        self.logbox = tk.Text(f, bg=CARD, fg=FG, bd=0, font=("Consolas", 9), state="disabled")
        self.logbox.pack(fill="both", expand=True)
        try:
            with open(paths.log_file(), "r", encoding="utf-8") as fh:
                tail = fh.readlines()[-400:]
            self.logbox.configure(state="normal"); self.logbox.insert("end", "".join(tail)); self.logbox.configure(state="disabled")
        except OSError:
            pass
        return f

    # ------------------------------------------------------------ logic
    def log(self, msg):
        line = time.strftime("%Y-%m-%d %H:%M:%S ") + msg
        try:
            with open(paths.log_file(), "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError:
            pass
        if hasattr(self, "recent"):
            self.recent.insert(0, line)
        if hasattr(self, "logbox"):
            self.logbox.configure(state="normal"); self.logbox.insert("end", line + "\n"); self.logbox.see("end"); self.logbox.configure(state="disabled")

    def toggle_realtime(self, on):
        if on and not self.monitor:
            sc = Scanner(self.defs, self.settings)
            from .engine import quick_scan_targets
            folders = list(self.settings.get("watch_folders") or quick_scan_targets())
            if self.settings.get("email_protection", True):
                folders += webshield.outlook_attachment_folders()
            self.monitor = RealtimeMonitor(sc, lambda d: self.events.put(("rt_detect", d)), folders,
                                           log=lambda m: self.events.put(("log", m)))
            self.monitor.start()
        elif not on and self.monitor:
            self.monitor.stop(); self.monitor = None
        self._refresh_dashboard()

    def on_realtime_detect(self, det):
        if self.settings.get("auto_quarantine", True):
            try:
                quarantine.quarantine(det.path, det.threat, det.sha256)
                self.log(f"REAL-TIME: blocked and quarantined {det.path} ({det.threat})")
                self.notify(f"Threat blocked: {det.threat}", det.path)
                return
            except Exception as e:
                self.log(f"REAL-TIME: could not quarantine {det.path}: {e}")
        self.log(f"REAL-TIME: {det.verdict} {det.threat} in {det.path}")
        self._add_result(det)
        self.notify(f"Threat found: {det.threat}", det.path)

    def notify(self, title, msg):
        self.deiconify(); self.lift()
        self.attributes("-topmost", True); self.after(1500, lambda: self.attributes("-topmost", False))
        self._refresh_dashboard()
        top = tk.Toplevel(self, bg=BAD); top.overrideredirect(True)
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        top.geometry(f"380x90+{sw-400}+{sh-150}"); top.attributes("-topmost", True)
        tk.Label(top, text="🛡 " + title, bg=BAD, fg="white", font=("Segoe UI Semibold", 11), anchor="w").pack(fill="x", padx=12, pady=(10, 2))
        tk.Label(top, text=msg[-60:], bg=BAD, fg="white", anchor="w").pack(fill="x", padx=12)
        top.after(6000, top.destroy)

    def _pump(self):
        try:
            while True:
                kind, data = self.events.get_nowait()
                try:
                    self._handle_event(kind, data)
                except Exception as e:   # never let one bad event stop the UI from updating
                    self.log(f"Internal error handling {kind}: {e}")
        except queue.Empty:
            pass
        self.after(200, self._pump)

    def _handle_event(self, kind, data):
        if kind == "progress":
            label, p, s = data
            self.v_scan.set(f"{label}: {s.files:,} files scanned, {s.threats} threats — {p[-90:]}")
        elif kind == "detect":
            self._add_result(data)
            self.log(f"Detected {data.verdict}: {data.threat} in {data.path}")
        elif kind == "done":
            label, s = data
            self.scanning = False
            self.progress.stop()
            for b in self.scan_buttons: b.configure(state="normal")
            self.stop_btn.configure(state="disabled")
            dur = int(s.finished - s.started)
            msg = f"{label} finished in {dur}s: {s.files:,} files, {s.threats} threats, {s.skipped} skipped (locked/unreadable)."
            self.v_scan.set(msg); self.log(msg)
            self.last_scan = time.strftime("%b %d, %H:%M") + (f" · {s.threats} threats" if s.threats else " · clean")
            self._refresh_dashboard()
            if s.threats:
                messagebox.showwarning(APP, f"{s.threats} threat(s) found. Review them on the Scan page.")
        elif kind == "rt_detect":
            self.on_realtime_detect(data)
        elif kind == "log":
            self.log(data)
        elif kind in ("pg_blocked", "pg_warn"):
            self.on_pg_event(kind[3:], data)
        elif kind == "ransom":
            self.on_ransom(data)
        elif kind == "info":
            messagebox.showinfo(APP, data)
        elif kind == "tool":
            self.tool_print(data)
        elif kind == "reload":
            self.reload_defs()
            if self.monitor:  # restart so real-time uses new definitions
                self.toggle_realtime(False); self.toggle_realtime(True)
            if self.settings.get("web_shield", True):
                threading.Thread(target=self._apply_web, daemon=True).start()

    def _scheduler(self):
        t = self.settings.get("scheduled_scan_time", "")
        today = time.strftime("%Y-%m-%d")
        if t and time.strftime("%H:%M") >= t and self.settings.get("last_scheduled") != today and not self.scanning:
            self.settings["last_scheduled"] = today; paths.save_settings(self.settings)
            self.log("Scheduled quick scan starting")
            self.start_scan("quick")
        self.vault_auto_lock()
        if self.settings.get("watchdog", True) and self.watchdog and self.watchdog.poll() is not None:
            self.log("Watchdog was stopped - restarting it")
            self.watchdog = selfprotect.start_watchdog()
            if self.watchdog:
                winapi.protect_pid(self.watchdog.pid)
        self.after(30_000, self._scheduler)

    def _auto_update(self):
        hrs = float(self.settings.get("auto_update_hours", 6) or 0)
        if hrs and time.time() - float(self.settings.get("last_update", 0)) > hrs * 3600:
            self.log("Automatic definition update")
            self.run_update()
        self.after(15 * 60_000, self._auto_update)

    def on_close(self):
        if self.monitor and messagebox.askyesno(APP, "Keep real-time protection running in the background?\n\n"
                                                     "Yes = minimize, No = exit AegisGuard"):
            self.iconify(); return
        if not self.require_pin():
            return
        selfprotect.mark_clean_exit()
        if self.monitor:
            self.monitor.stop()
        self.stop_modules()
        self.destroy()


def main(minimized=False, revived=False):
    App(minimized=minimized, revived=revived).mainloop()
