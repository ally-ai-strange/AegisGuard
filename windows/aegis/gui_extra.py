"""Additional AegisGuard pages: Protection, Firewall, Identity & Passwords, Tools. Mixed into gui.App."""
import hashlib
import os
import threading
import time
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog

from . import paths, quarantine, cloud, webshield, firewall, vault, ransomware, deep, hashdb, updater, selfprotect, winapi
from .engine import Scanner, MALICIOUS
from .processguard import ProcessGuard

CARD, FG, MUTED, BAD, OK, WARN = "#1d2b3a", "#e6edf3", "#8aa0b4", "#f85149", "#2ea043", "#d29922"
APP = "AegisGuard Antivirus"


class ExtraPages:
    # ================================================================ module control
    def start_modules(self):
        self.pguard = None
        self.rshield = None
        self.vault = None
        if self.settings.get("process_guard", True):
            self.toggle_processguard(True)
        if self.settings.get("ransomware_shield", True):
            self.toggle_ransomware(True)
        if self.settings.get("web_shield", True) and system_admin():
            threading.Thread(target=self._apply_web, daemon=True).start()
        self._refresh_dashboard()

    def stop_modules(self):
        if getattr(self, "pguard", None):
            self.pguard.stop(); self.pguard = None
        if getattr(self, "rshield", None):
            self.rshield.stop(); self.rshield = None

    def toggle_processguard(self, on):
        if on and not self.pguard:
            self.pguard = ProcessGuard(Scanner(self.defs, self.settings), self.settings,
                                       lambda k, d: self.events.put(("pg_" + k, d)), log=lambda m: self.events.put(("log", m)))
            self.pguard.start()
        elif not on and self.pguard:
            self.pguard.stop(); self.pguard = None

    def toggle_ransomware(self, on):
        if on and not self.rshield:
            self.rshield = ransomware.RansomwareShield(self.settings, lambda inc: self.events.put(("ransom", inc)),
                                                       log=lambda m: self.events.put(("log", m)))
            self.rshield.start()
        elif not on and self.rshield:
            self.rshield.stop(); self.rshield = None

    def _apply_web(self):
        log = lambda m: self.events.put(("log", m))
        try:
            if self.settings.get("web_shield", True):
                webshield.apply_hosts(self.settings.get("web_categories", ["malware", "phishing"]), log)
            else:
                webshield.remove_hosts(log)
        except PermissionError:
            log("Web Shield needs administrator rights to update the hosts file")
        except Exception as e:
            log(f"Web Shield error: {e}")

    def on_pg_event(self, kind, det):
        if kind == "blocked":
            try:
                quarantine.quarantine(det.path, det.threat, det.sha256)
                self.log(f"PROCESS GUARD: stopped and quarantined {det.path} ({det.threat})")
            except Exception as e:
                self.log(f"PROCESS GUARD: stopped {det.path} ({det.threat}); quarantine failed: {e}")
            self.notify(f"Malware stopped: {det.threat}", det.path)
        else:
            self.log(f"PROCESS GUARD: suspicious program running {det.path} ({det.threat})")
            self._add_result(det)
            self.notify(f"Suspicious program: {det.threat}", det.path)

    def on_ransom(self, inc):
        self.notify("RANSOMWARE ATTACK BLOCKED", inc["reason"])
        top = tk.Toplevel(self, bg="#3b0d0c"); top.title("Ransomware Shield"); top.attributes("-topmost", True); top.geometry("640x420")
        tk.Label(top, text="⛔ Possible ransomware attack stopped", bg="#3b0d0c", fg="white", font=("Segoe UI Semibold", 15)).pack(anchor="w", padx=16, pady=(14, 4))
        tk.Label(top, text=inc["reason"], bg="#3b0d0c", fg="#ffb4ad", wraplength=600, justify="left").pack(anchor="w", padx=16)
        lb = tk.Listbox(top, bg="#1d1010", fg="white", bd=0, height=8)
        lb.pack(fill="both", expand=True, padx=16, pady=10)
        for f in inc["frozen"]:
            lb.insert("end", f"FROZEN  PID {f['pid']}  {f['path']}  ({f['why']})")
        for f in inc["files"][:10]:
            lb.insert("end", "changed: " + f)
        row = tk.Frame(top, bg="#3b0d0c"); row.pack(fill="x", padx=16, pady=(0, 14))

        def kill():
            for f in inc["frozen"]:
                winapi.terminate(f["pid"])
                if os.path.isfile(f["path"]):
                    try:
                        quarantine.quarantine(f["path"], "Ransom.Behavior.Blocked")
                    except Exception:
                        pass
            self.log(f"Ransomware Shield: killed and quarantined {len(inc['frozen'])} process(es)")

        def resume():
            for f in inc["frozen"]:
                winapi.resume(f["pid"])
            self.log("Ransomware Shield: user resumed processes (false alarm)")
            if self.rshield:
                self.rshield.plant_canaries()
            top.destroy()

        def restore():
            n = ransomware.restore_since(inc["time"] - 5, self.rshield, log=lambda m: self.events.put(("log", m)))
            messagebox.showinfo(APP, f"{n} file(s) restored from the backup vault.", parent=top)
            if self.rshield:
                self.rshield.plant_canaries()

        ttk.Button(row, text="Kill & quarantine", style="Accent.TButton", command=kill).pack(side="left")
        ttk.Button(row, text="Restore my files", command=restore).pack(side="left", padx=8)
        ttk.Button(row, text="Resume (false alarm)", command=resume).pack(side="left")
        ttk.Button(row, text="Close", command=top.destroy).pack(side="right")

    # ================================================================ Protection page
    def _page_protection(self):
        f = ttk.Frame(self.body)
        ttk.Label(f, text="Protection", style="H1.TLabel").pack(anchor="w", pady=(0, 10))
        self.prot_vars = {}
        rows = [
            ("realtime", "Real-time file protection", "Scans files the moment they are created or downloaded"),
            ("process_guard", "Process Guard", "Freezes unknown programs as they start, scans them, kills malware"),
            ("ransomware_shield", "Ransomware Shield", "Bait files + mass-encryption detection, automatic freeze, file rollback"),
            ("backup_vault", "Backup vault", "Keeps versions of your documents so they can be restored after an attack"),
            ("web_shield", "Web Shield", "Blocks malware sites in every browser; turn on Protected DNS below to also block phishing/adult"),
            ("email_protection", "Email protection", "Scans email files, Outlook attachment cache and Thunderbird mailboxes"),
            ("cloud_lookup", "Cloud reputation (VirusTotal)", "Checks unknown programs against 70+ antivirus engines"),
            ("deep_scan", "Deep scan", "Looks inside archives, Office macros, encoded scripts and program imports"),
        ]
        for key, title, desc in rows:
            box = ttk.Frame(f, style="Card.TFrame", padding=(14, 8)); box.pack(fill="x", pady=3)
            v = tk.BooleanVar(value=self.settings.get(key, True)); self.prot_vars[key] = v
            ttk.Checkbutton(box, variable=v, command=lambda k=key: self.set_protection(k)).pack(side="left")
            col = ttk.Frame(box, style="Card.TFrame"); col.pack(side="left", padx=8)
            ttk.Label(col, text=title, style="Card.TLabel", font=("Segoe UI Semibold", 10)).pack(anchor="w")
            ttk.Label(col, text=desc, style="CardMuted.TLabel").pack(anchor="w")
        web = ttk.Frame(f); web.pack(fill="x", pady=(10, 0))
        ttk.Label(web, text="Web Shield blocks:", style="Muted.TLabel").pack(side="left")
        self.cat_vars = {}
        for c, lbl in (("malware", "Malware"), ("phishing", "Phishing"), ("adult", "Adult (parental control)")):
            v = tk.BooleanVar(value=c in self.settings.get("web_categories", [])); self.cat_vars[c] = v
            ttk.Checkbutton(web, text=lbl, variable=v, command=self.set_categories).pack(side="left", padx=6)
        dns = ttk.Frame(f); dns.pack(fill="x", pady=6)
        ttk.Label(dns, text="Protected DNS (blocks threats from global real-time feeds):", style="Muted.TLabel").pack(side="left")
        self.dns_var = tk.StringVar(value=self.settings.get("protected_dns") or "off")
        cb = ttk.Combobox(dns, textvariable=self.dns_var, state="readonly", width=48,
                          values=["off"] + [f"{k}: {v[0]}" for k, v in webshield.DNS_PROFILES.items()])
        cb.pack(side="left", padx=8)
        cb.bind("<<ComboboxSelected>>", lambda _: self.set_dns())
        row = ttk.Frame(f); row.pack(fill="x", pady=8)
        ttk.Button(row, text="Restore files from backup…", command=self.restore_dialog).pack(side="left")
        ttk.Button(row, text="Scan running programs", command=self.scan_processes).pack(side="left", padx=8)
        self.v_prot = tk.StringVar()
        ttk.Label(f, textvariable=self.v_prot, style="Muted.TLabel").pack(anchor="w")
        return f

    def _refresh_protection(self):
        c = webshield.counts()
        used = ransomware.vault_usage() / 1024 ** 2
        self.v_prot.set(f"Hosts blocklist: malware {c['malware']:,}  ·  phishing & adult via Protected DNS + link checks  |  "
                        f"Backup vault: {used:,.0f} MB  |  Admin rights: {'yes' if system_admin() else 'NO - some shields limited'}")

    def require_pin(self):
        if not self.settings.get("settings_pin_hash"):
            return True
        pin = simpledialog.askstring(APP, "Enter the settings PIN:", show="•", parent=self)
        ok = selfprotect.check_pin(self.settings, pin or "")
        if not ok:
            messagebox.showerror(APP, "Wrong PIN.")
        return ok

    def set_protection(self, key):
        val = self.prot_vars[key].get()
        if not val and not self.require_pin():
            self.prot_vars[key].set(True); return
        self.settings[key] = val
        paths.save_settings(self.settings)
        if key == "realtime":
            self.toggle_realtime(val)
            if hasattr(self, "opt"):
                self.opt["realtime"].set(val)
        elif key == "process_guard":
            self.toggle_processguard(val)
        elif key == "ransomware_shield":
            self.toggle_ransomware(val)
        elif key == "web_shield":
            threading.Thread(target=self._apply_web, daemon=True).start()
        elif key == "email_protection" and self.monitor:
            self.toggle_realtime(False); self.toggle_realtime(True)
        self.log(f"{key.replace('_', ' ').title()} {'enabled' if val else 'disabled'}")
        self._refresh_dashboard()

    def set_categories(self):
        if not self.cat_vars["adult"].get() and "adult" in self.settings.get("web_categories", []) and not self.require_pin():
            self.cat_vars["adult"].set(True); return
        self.settings["web_categories"] = [c for c, v in self.cat_vars.items() if v.get()]
        paths.save_settings(self.settings)
        threading.Thread(target=self._apply_web, daemon=True).start()
        want = "family" if "adult" in self.settings["web_categories"] else "security" if "phishing" in self.settings["web_categories"] else None
        if want and self.settings.get("protected_dns") not in (want, "family") and messagebox.askyesno(
                APP, f"Phishing{' and adult' if want == 'family' else ''} sites are blocked through Protected DNS "
                     f"({webshield.DNS_PROFILES[want][0]}).\n\nTurn it on now?"):
            self.dns_var.set(f"{want}: {webshield.DNS_PROFILES[want][0]}")
            self.set_dns()

    def set_dns(self):
        sel = self.dns_var.get().split(":")[0]
        prof = None if sel == "off" else sel
        if prof is None and self.settings.get("protected_dns") and not self.require_pin():
            return
        self.settings["protected_dns"] = prof or ""
        paths.save_settings(self.settings)

        def work():
            try:
                webshield.set_protected_dns(prof, log=lambda m: self.events.put(("log", m)))
            except Exception as e:
                self.events.put(("log", f"Protected DNS: {e}"))
        threading.Thread(target=work, daemon=True).start()

    def restore_dialog(self):
        ans = simpledialog.askstring(APP, "Restore every backed-up file to how it was before this time.\n"
                                          "Enter minutes ago (e.g. 30):", parent=self)
        if ans and ans.strip().isdigit():
            since = time.time() - int(ans) * 60
            threading.Thread(target=lambda: ransomware.restore_since(since, self.rshield, log=lambda m: self.events.put(("log", m))),
                             daemon=True).start()
            self.show("log")

    def scan_processes(self):
        pg = self.pguard or ProcessGuard(Scanner(self.defs, self.settings), self.settings, lambda k, d: None)

        def work():
            def found(det, pid):
                self.events.put(("detect", det))
            n = pg.scan_running(found)
            self.events.put(("log", f"Running-programs scan finished: {n} program images checked"))
        threading.Thread(target=work, daemon=True).start()
        self.show("scan")

    # ================================================================ Firewall page
    def _page_firewall(self):
        f = ttk.Frame(self.body)
        ttk.Label(f, text="Firewall", style="H1.TLabel").pack(anchor="w")
        self.v_fw = tk.StringVar()
        ttk.Label(f, textvariable=self.v_fw, style="Muted.TLabel").pack(anchor="w", pady=(2, 8))
        row = ttk.Frame(f); row.pack(fill="x")
        ttk.Button(row, text="Turn firewall ON", style="Accent.TButton", command=lambda: (firewall.enable_all(), self._refresh_firewall())).pack(side="left")
        ttk.Button(row, text="Stealth mode ON", command=lambda: self._fw(firewall.stealth_mode, True)).pack(side="left", padx=6)
        ttk.Button(row, text="Stealth mode OFF", command=lambda: self._fw(firewall.stealth_mode, False)).pack(side="left")
        ttk.Button(row, text="Block a program…", command=self.fw_block_pick).pack(side="left", padx=6)
        ttk.Label(f, text="Programs blocked from the internet", style="Muted.TLabel").pack(anchor="w", pady=(12, 2))
        self.fw_list = tk.Listbox(f, bg=CARD, fg=FG, bd=0, height=5, highlightthickness=0); self.fw_list.pack(fill="x")
        ttk.Button(f, text="Unblock selected", command=self.fw_unblock).pack(anchor="w", pady=4)
        ttk.Label(f, text="Live connections", style="Muted.TLabel").pack(anchor="w", pady=(10, 2))
        cols = ("program", "proto", "remote", "state", "pid")
        self.conn = ttk.Treeview(f, columns=cols, show="headings", height=10)
        for c, w in zip(cols, (360, 60, 220, 100, 60)):
            self.conn.heading(c, text=c.capitalize()); self.conn.column(c, width=w, anchor="w")
        self.conn.pack(fill="both", expand=True)
        r2 = ttk.Frame(f); r2.pack(fill="x", pady=6)
        ttk.Button(r2, text="Refresh", command=self._refresh_firewall).pack(side="left")
        ttk.Button(r2, text="Block selected program", command=self.fw_block_selected).pack(side="left", padx=6)
        ttk.Button(r2, text="Scan selected program", command=self.fw_scan_selected).pack(side="left")
        return f

    def _fw(self, fn, *a):
        code, out = fn(*a)
        if code != 0:
            messagebox.showerror(APP, out.strip() or "Failed - run AegisGuard as administrator.")
        self._refresh_firewall()

    def _refresh_firewall(self):
        st = firewall.status()
        self.v_fw.set("Windows Firewall: " + (", ".join(f"{k} {v}" for k, v in st.items()) or "unavailable"))
        self.fw_list.delete(0, "end")
        for p in firewall.blocked_programs():
            self.fw_list.insert("end", p)
        self.conn.delete(*self.conn.get_children())
        for c in firewall.connections()[:400]:
            if c["remote"] in ("*:*", "0.0.0.0:0", "[::]:0") and c["state"] != "LISTENING":
                continue
            self.conn.insert("", "end", values=(c["program"], c["proto"], c["remote"], c["state"] or "-", c["pid"]))

    def fw_block_pick(self):
        p = filedialog.askopenfilename(title="Program to block", filetypes=[("Programs", "*.exe"), ("All", "*.*")])
        if p:
            self._fw_block(p)

    def _fw_block(self, p):
        try:
            firewall.block_program(p); self.log(f"Firewall: blocked {p}")
        except Exception as e:
            messagebox.showerror(APP, str(e))
        self._refresh_firewall()

    def fw_unblock(self):
        for i in self.fw_list.curselection():
            p = self.fw_list.get(i); firewall.unblock_program(p); self.log(f"Firewall: unblocked {p}")
        self._refresh_firewall()

    def _sel_program(self):
        sel = self.conn.selection()
        return self.conn.item(sel[0])["values"][0] if sel else None

    def fw_block_selected(self):
        p = self._sel_program()
        if p and os.path.isfile(str(p)):
            self._fw_block(str(p))

    def fw_scan_selected(self):
        p = self._sel_program()
        if p and os.path.isfile(str(p)):
            self.cloud_check(str(p))

    # ================================================================ Identity & passwords
    def _page_identity(self):
        f = ttk.Frame(self.body)
        ttk.Label(f, text="Passwords & Identity", style="H1.TLabel").pack(anchor="w", pady=(0, 8))
        self.vault_frame = ttk.Frame(f); self.vault_frame.pack(fill="both", expand=True)
        idf = ttk.Frame(f, style="Card.TFrame", padding=12); idf.pack(fill="x", pady=(10, 0))
        ttk.Label(idf, text="Identity monitoring", style="Card.TLabel", font=("Segoe UI Semibold", 11)).pack(anchor="w")
        r = ttk.Frame(idf, style="Card.TFrame"); r.pack(fill="x", pady=6)
        ttk.Button(r, text="Check a password for leaks", command=self.check_password).pack(side="left")
        ttk.Button(r, text="Check an email for data breaches", command=self.check_email).pack(side="left", padx=8)
        ttk.Label(idf, text="Passwords are checked with k-anonymity: only the first 5 characters of their hash leave your PC.",
                  style="CardMuted.TLabel").pack(anchor="w")
        return f

    def _refresh_identity(self):
        for w in self.vault_frame.winfo_children():
            w.destroy()
        fr = self.vault_frame
        if self.vault is None:
            box = ttk.Frame(fr, style="Card.TFrame", padding=16); box.pack(fill="x")
            ttk.Label(box, text="🔒 Password vault", style="Card.TLabel", font=("Segoe UI Semibold", 12)).pack(anchor="w")
            ttk.Label(box, text="Encrypted with your master password and your Windows account (DPAPI).", style="CardMuted.TLabel").pack(anchor="w", pady=(2, 8))
            pw = ttk.Entry(box, show="•", width=34); pw.pack(anchor="w")
            label = "Unlock" if vault.exists() else "Create vault"

            def go():
                try:
                    self.vault = vault.Vault.open(pw.get()) if vault.exists() else vault.Vault.create(pw.get())
                    self._vault_touch()
                    self._refresh_identity()
                except Exception as e:
                    messagebox.showerror(APP, str(e))
            ttk.Button(box, text=label, style="Accent.TButton", command=go).pack(anchor="w", pady=8)
            pw.bind("<Return>", lambda _: go())
            return
        issues = self.vault.weak_or_reused()
        cols = ("site", "username", "status")
        tv = ttk.Treeview(fr, columns=cols, show="headings", height=9)
        for c, w in zip(cols, (300, 260, 240)):
            tv.heading(c, text=c.capitalize()); tv.column(c, width=w, anchor="w")
        for i, e in enumerate(self.vault.entries):
            tv.insert("", "end", iid=str(i), values=(e["site"], e["username"], issues.get(i, "strong")))
        tv.pack(fill="both", expand=True)
        self.vtree = tv
        row = ttk.Frame(fr); row.pack(fill="x", pady=6)
        for label, cmd in (("Add", self.vault_add), ("Copy password", lambda: self.vault_copy("password")),
                           ("Copy username", lambda: self.vault_copy("username")), ("Show", self.vault_show),
                           ("Delete", self.vault_delete), ("Check all for leaks", self.vault_breach), ("Lock", self.vault_lock)):
            ttk.Button(row, text=label, command=cmd).pack(side="left", padx=(0, 6))

    def _vault_touch(self):
        self._vault_last = time.time()

    def vault_auto_lock(self):
        if self.vault is not None and time.time() - getattr(self, "_vault_last", 0) > 300:
            self.vault_lock()

    def vault_lock(self):
        self.vault = None
        self._refresh_identity()

    def _sel_entry(self):
        sel = self.vtree.selection() if self.vault else ()
        return int(sel[0]) if sel else None

    def vault_add(self):
        site = simpledialog.askstring(APP, "Website or app:", parent=self)
        if not site:
            return
        user = simpledialog.askstring(APP, "Username / email:", parent=self) or ""
        gen = vault.generate()
        pw = simpledialog.askstring(APP, f"Password (leave as is to use a generated strong password):", initialvalue=gen, parent=self)
        if pw is None:
            return
        self.vault.add(site, user, pw)
        self._vault_touch(); self._refresh_identity()

    def vault_copy(self, field):
        i = self._sel_entry()
        if i is None:
            return
        val = self.vault.entries[i][field]
        self.clipboard_clear(); self.clipboard_append(val)
        self._vault_touch()
        def clear():
            try:
                if self.clipboard_get() == val:
                    self.clipboard_clear()
            except tk.TclError:
                pass
        self.after(20000, clear)
        self.log(f"Copied {field} for {self.vault.entries[i]['site']} (clipboard clears in 20 s)")

    def vault_show(self):
        i = self._sel_entry()
        if i is not None:
            e = self.vault.entries[i]
            messagebox.showinfo(APP, f"{e['site']}\nUser: {e['username']}\nPassword: {e['password']}\n\n"
                                     f"Strength: {vault.strength(e['password'])}/4")
            self._vault_touch()

    def vault_delete(self):
        i = self._sel_entry()
        if i is not None and messagebox.askyesno(APP, "Delete this entry?"):
            self.vault.delete(i); self._refresh_identity()

    def vault_breach(self):
        entries = list(self.vault.entries)

        def work():
            leaked = []
            for e in entries:
                try:
                    n = cloud.pwned_password_count(e["password"])
                    if n:
                        leaked.append(f"{e['site']}: seen {n:,} times in breaches")
                except Exception as ex:
                    self.events.put(("log", f"Breach check failed: {ex}")); return
            self.events.put(("info", "Leaked passwords - change these now:\n\n" + "\n".join(leaked) if leaked
                             else "None of your saved passwords appear in known data breaches."))
        threading.Thread(target=work, daemon=True).start()

    def check_password(self):
        pw = simpledialog.askstring(APP, "Password to check (it never leaves your PC):", show="•", parent=self)
        if not pw:
            return

        def work():
            try:
                n = cloud.pwned_password_count(pw)
                msg = (f"⚠ This password appeared {n:,} times in data breaches. Don't use it." if n
                       else "✔ This password was not found in known breaches.") + f"\nStrength: {vault.strength(pw)}/4"
            except Exception as e:
                msg = f"Check failed: {e}"
            self.events.put(("info", msg))
        threading.Thread(target=work, daemon=True).start()

    def check_email(self):
        em = simpledialog.askstring(APP, "Email address to check:", parent=self)
        if not em:
            return

        def work():
            try:
                br = cloud.breached_account(em, self.settings)
                msg = ("⚠ Found in these breaches:\n\n" + "\n".join(f"{b['name']} ({b['date']}): {b['data']}" for b in br[:25])
                       if br else "✔ No breaches found for this email.")
            except Exception as e:
                msg = str(e)
            self.events.put(("info", msg))
        threading.Thread(target=work, daemon=True).start()

    # ================================================================ Tools page
    def _page_tools(self):
        f = ttk.Frame(self.body)
        ttk.Label(f, text="Tools", style="H1.TLabel").pack(anchor="w", pady=(0, 10))
        url = ttk.Frame(f, style="Card.TFrame", padding=12); url.pack(fill="x")
        ttk.Label(url, text="Check a link before you open it", style="Card.TLabel", font=("Segoe UI Semibold", 11)).pack(anchor="w")
        r = ttk.Frame(url, style="Card.TFrame"); r.pack(fill="x", pady=6)
        self.url_entry = ttk.Entry(r, width=70); self.url_entry.pack(side="left")
        ttk.Button(r, text="Check", style="Accent.TButton", command=self.check_url).pack(side="left", padx=6)
        grid = ttk.Frame(f); grid.pack(fill="x", pady=10)
        tools = [
            ("Cloud-check a file (VirusTotal)", lambda: self.cloud_check(filedialog.askopenfilename())),
            ("Submit a file to VirusTotal", self.vt_submit),
            ("Open a file in Windows Sandbox", self.sandbox),
            ("Scan an email (.eml) or mailbox", self.scan_mail_file),
            ("Scan Thunderbird mailboxes", self.scan_thunderbird),
            ("Scan running programs", self.scan_processes),
            ("Import ClamAV database…", self.import_clam),
            ("Rebuild threat database", lambda: threading.Thread(target=lambda: updater.rebuild_db(lambda m: self.events.put(("log", m)), self.defs), daemon=True).start()),
        ]
        for i, (label, cmd) in enumerate(tools):
            ttk.Button(grid, text=label, command=cmd).grid(row=i // 2, column=i % 2, sticky="ew", padx=4, pady=4)
        grid.columnconfigure(0, weight=1); grid.columnconfigure(1, weight=1)
        self.tool_out = tk.Text(f, height=10, bg=CARD, fg=FG, bd=0, font=("Consolas", 9))
        self.tool_out.pack(fill="both", expand=True)
        return f

    def tool_print(self, msg):
        self.tool_out.insert("end", msg + "\n"); self.tool_out.see("end")

    def check_url(self):
        u = self.url_entry.get().strip()
        if not u:
            return
        verdict, reasons = webshield.analyze_url(u)
        self.tool_print(f"{u}\n  Local verdict: {verdict or 'no known threat'}" + "".join("\n   - " + r for r in reasons))
        if self.settings.get("vt_api_key"):
            def work():
                try:
                    r = cloud.vt_url_report(u, self.settings)
                    msg = ("  VirusTotal: not seen before - submitted for scanning, check again in a minute" if r.get("unknown")
                           else f"  VirusTotal: {r['malicious']} malicious, {r['suspicious']} suspicious, {r['harmless']} harmless")
                except Exception as e:
                    msg = f"  VirusTotal error: {e}"
                self.events.put(("tool", msg))
            threading.Thread(target=work, daemon=True).start()

    def cloud_check(self, path):
        if not path:
            return
        self.show("tools")
        if not self.settings.get("vt_api_key"):
            messagebox.showinfo(APP, "Add your free VirusTotal API key in Settings first (virustotal.com → sign up → API key).")
            return

        def work():
            try:
                with open(path, "rb") as fh:
                    sha = hashlib.sha256(fh.read()).hexdigest()
                r = cloud.vt_file_report(sha, self.settings)
                if not r or r.get("unknown"):
                    msg = f"{path}\n  VirusTotal: never seen before. Use 'Submit a file to VirusTotal' for a full analysis."
                else:
                    msg = (f"{path}\n  VirusTotal: {r['malicious']} engines say malicious, {r['suspicious']} suspicious, "
                           f"{r['undetected']} clean. {('Label: ' + r['label']) if r['label'] else ''}\n  {r['link']}")
            except Exception as e:
                msg = f"Cloud check failed: {e}"
            self.events.put(("tool", msg))
        threading.Thread(target=work, daemon=True).start()

    def vt_submit(self):
        p = filedialog.askopenfilename()
        if p:
            def work():
                try:
                    self.events.put(("tool", "Submitted. Results (refresh in 1-2 min): " + cloud.vt_upload(p, self.settings)))
                except Exception as e:
                    self.events.put(("tool", f"Upload failed: {e}"))
            threading.Thread(target=work, daemon=True).start()

    def sandbox(self):
        p = filedialog.askopenfilename(title="File to open in an isolated Windows Sandbox")
        if not p:
            return
        auto = messagebox.askyesno(APP, "Run the file automatically inside the sandbox?\n\nYes = run it, No = just open the folder.\n"
                                        "Networking is disabled; everything is erased when the sandbox closes.")
        try:
            deep.run_in_sandbox(p, autorun=auto)
            self.tool_print(f"Opened {p} in Windows Sandbox (isolated, no network).")
        except Exception as e:
            messagebox.showerror(APP, str(e))

    def scan_mail_file(self):
        p = filedialog.askopenfilename(title="Email file or mailbox", filetypes=[("Email", "*.eml *.mbox *.mht"), ("All", "*.*")])
        if p:
            threading.Thread(target=self._scan_mail, args=([p],), daemon=True).start()

    def scan_thunderbird(self):
        boxes = webshield.thunderbird_mailboxes()
        if not boxes:
            messagebox.showinfo(APP, "No Thunderbird mailboxes found.")
            return
        threading.Thread(target=self._scan_mail, args=(boxes,), daemon=True).start()

    def _scan_mail(self, files):
        sc = Scanner(self.defs, self.settings)
        found = 0
        for f in files:
            msgs = [open(f, "rb").read()] if f.lower().endswith((".eml", ".mht")) else list(deep.iter_mailbox(f))
            for i, raw in enumerate(msgs):
                d = sc.scan_email(raw, f"{f} (message {i + 1})")
                if d:
                    found += 1
                    self.events.put(("detect", d))
        self.events.put(("tool", f"Email scan finished: {len(files)} file(s), {found} threat(s). See the Scan page for details."))

    def import_clam(self):
        auto = hashdb.find_clamav_install()
        src = auto if auto and messagebox.askyesno(APP, f"Found ClamAV databases in:\n{auto}\n\nImport them?") else \
            filedialog.askopenfilename(title="ClamAV database", filetypes=[("ClamAV", "*.cvd *.cld *.hdb *.hsb"), ("All", "*.*")])
        if not src:
            return

        def work():
            log = lambda m: self.events.put(("log", m))
            if updater.import_clamav(src, log):
                updater.rebuild_db(log, self.defs)
                self.events.put(("reload", 0))
        threading.Thread(target=work, daemon=True).start()
        self.show("log")


def system_admin():
    if os.name != "nt":
        return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False
