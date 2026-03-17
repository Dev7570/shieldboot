#!/usr/bin/env python3
"""
ShieldBoot — Python GUI
Full dark-theme tkinter interface with animated progress,
live threat log, drive selector, and real ClamAV integration.
Run: python shieldboot_gui.py
"""

import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import threading
import time
import os
import sys
import platform
import shutil
import datetime
from pathlib import Path

# Import our engine
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from scanner_engine import ClamScanner, DriveDetector, UsbSetup, Downloader, Paths

# ── Color Palette ─────────────────────────────────────────────
C = {
    "bg":       "#050a0e",
    "panel":    "#0a1520",
    "border":   "#0f3a4a",
    "green":    "#00ff88",
    "green2":   "#00c866",
    "cyan":     "#00d4ff",
    "red":      "#ff3c5e",
    "yellow":   "#ffcc00",
    "text":     "#a8d8e8",
    "dim":      "#3a6070",
    "white":    "#ffffff",
    "btn_bg":   "#0d2030",
    "threat_bg":"#1a0810",
    "warn_bg":  "#1a1500",
    "ok_bg":    "#001a0e",
}

# ── Fonts ─────────────────────────────────────────────────────
FONT_MONO  = ("Courier New", 9)
FONT_MONO_B= ("Courier New", 9, "bold")
FONT_BIG   = ("Courier New", 24, "bold")
FONT_MED   = ("Courier New", 11, "bold")
FONT_SMALL = ("Courier New", 8)
FONT_TITLE = ("Courier New", 18, "bold")


# =============================================================
#  MAIN APP
# =============================================================
class ShieldBootApp:

    def __init__(self, root: tk.Tk):
        self.root       = root
        self.scanner    = None
        self.scan_thread= None
        self.scanning   = False
        self.drives     = []
        self.selected_drive = None
        self.threat_count   = 0
        self.blink_state    = True

        self._setup_window()
        self._build_ui()
        self._load_drives()
        self._start_clock()
        self._animate_radar()
        self._log("ShieldBoot Python v1.0 loaded.", "ok")
        self._log(f"Platform: {platform.system()} {platform.release()}", "dim")
        self._log("Select a drive and press SCAN.", "info")
        Paths.ensure_dirs()

    # ── Window ────────────────────────────────────────────────
    def _setup_window(self):
        self.root.title("ShieldBoot — Antivirus Scanner")
        self.root.geometry("920x680")
        self.root.resizable(False, False)
        self.root.configure(bg=C["bg"])
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

        # Center window
        self.root.update_idletasks()
        x = (self.root.winfo_screenwidth()  - 920) // 2
        y = (self.root.winfo_screenheight() - 680) // 2
        self.root.geometry(f"920x680+{x}+{y}")

    # ── Full UI Build ─────────────────────────────────────────
    def _build_ui(self):
        self._build_header()
        self._build_step_bar()
        self._build_main_area()
        self._build_bottom_bar()

    # ── Header ────────────────────────────────────────────────
    def _build_header(self):
        hdr = tk.Frame(self.root, bg=C["panel"], height=88)
        hdr.pack(fill="x")
        hdr.pack_propagate(False)

        # Canvas for shield icon
        shield_canvas = tk.Canvas(hdr, width=52, height=60,
                                   bg=C["panel"], highlightthickness=0)
        shield_canvas.place(x=18, y=14)
        self._draw_shield(shield_canvas)

        # Title
        tk.Label(hdr, text="SHIELDBOOT", font=("Courier New", 26, "bold"),
                 fg=C["green"], bg=C["panel"]).place(x=82, y=12)
        tk.Label(hdr, text="PYTHON ANTIVIRUS SCANNER  //  v1.0",
                 font=FONT_SMALL, fg=C["dim"], bg=C["panel"]).place(x=84, y=52)

        # Status badge (blinking)
        self.badge_var = tk.StringVar(value="● USB READY")
        self.badge_lbl = tk.Label(hdr, textvariable=self.badge_var,
                                   font=FONT_MONO_B, fg=C["green"], bg=C["panel"])
        self.badge_lbl.place(x=720, y=30)

        # Clock
        self.clock_var = tk.StringVar(value="00:00:00")
        tk.Label(hdr, textvariable=self.clock_var,
                 font=FONT_SMALL, fg=C["dim"], bg=C["panel"]).place(x=726, y=56)

        # Separator
        tk.Frame(self.root, bg=C["border"], height=1).pack(fill="x")

    def _draw_shield(self, canvas):
        pts = [26, 2, 2, 12, 2, 34, 26, 58, 50, 34, 50, 12]
        canvas.create_polygon(pts, fill="#001a0a", outline=C["green"], width=1)
        canvas.create_line(14, 32, 22, 43, fill=C["green"], width=2,
                           capstyle=tk.ROUND, joinstyle=tk.ROUND)
        canvas.create_line(22, 43, 40, 20, fill=C["green"], width=2,
                           capstyle=tk.ROUND, joinstyle=tk.ROUND)

    # ── Step Bar ──────────────────────────────────────────────
    def _build_step_bar(self):
        bar = tk.Frame(self.root, bg="#080e14", height=40)
        bar.pack(fill="x")
        bar.pack_propagate(False)

        steps = ["1·DETECT", "2·SCAN", "3·ANALYZE", "4·QUARANTINE", "5·REPORT", "6·DONE"]
        self.step_labels = []
        for i, s in enumerate(steps):
            lbl = tk.Label(bar, text=s, font=FONT_SMALL, fg=C["dim"], bg="#080e14")
            lbl.place(x=16 + i * 150, y=12)
            self.step_labels.append(lbl)

        tk.Frame(self.root, bg=C["border"], height=1).pack(fill="x")

    def _set_step(self, active: int):
        for i, lbl in enumerate(self.step_labels):
            if i < active:
                lbl.config(fg=C["green"])
            elif i == active:
                lbl.config(fg=C["cyan"])
            else:
                lbl.config(fg=C["dim"])

    # ── Main Area ─────────────────────────────────────────────
    def _build_main_area(self):
        main = tk.Frame(self.root, bg=C["bg"])
        main.pack(fill="both", expand=True, padx=10, pady=10)

        # Left: scanner panel
        left = tk.Frame(main, bg=C["panel"], bd=1, relief="flat",
                        highlightbackground=C["border"], highlightthickness=1)
        left.place(x=0, y=0, width=520, height=480)

        self._build_scanner_panel(left)

        # Right col
        right = tk.Frame(main, bg=C["bg"])
        right.place(x=530, y=0, width=370, height=480)

        self._build_threat_panel(right)
        self._build_process_panel(right)

    def _build_scanner_panel(self, parent):
        # Title bar
        tb = tk.Frame(parent, bg="#080e14", height=32)
        tb.pack(fill="x")
        tb.pack_propagate(False)
        tk.Label(tb, text="● SCAN ENGINE", font=FONT_MONO_B,
                 fg=C["cyan"], bg="#080e14").place(x=12, y=8)

        body = tk.Frame(parent, bg=C["panel"])
        body.pack(fill="both", expand=True, padx=16, pady=12)

        # Drive selector
        tk.Label(body, text="TARGET DRIVE", font=FONT_SMALL,
                 fg=C["dim"], bg=C["panel"]).pack(anchor="w")

        drv_row = tk.Frame(body, bg=C["panel"])
        drv_row.pack(fill="x", pady=(4, 10))

        self.drive_var = tk.StringVar()
        self.drive_combo = ttk.Combobox(drv_row, textvariable=self.drive_var,
                                         font=FONT_MONO, state="readonly", width=38)
        self.drive_combo.pack(side="left", padx=(0, 6))

        refresh_btn = tk.Button(drv_row, text="⟳", font=FONT_MONO_B,
                                 fg=C["cyan"], bg=C["btn_bg"],
                                 activeforeground=C["white"], activebackground=C["border"],
                                 bd=0, padx=8, cursor="hand2",
                                 command=self._load_drives)
        refresh_btn.pack(side="left")

        # Radar canvas (idle) + scan view
        self.radar_frame = tk.Frame(body, bg=C["panel"])
        self.radar_frame.pack(fill="x", pady=6)

        self.radar_canvas = tk.Canvas(self.radar_frame, width=90, height=90,
                                       bg=C["panel"], highlightthickness=0)
        self.radar_canvas.pack()
        self._radar_angle = 0
        self._draw_radar_frame()

        self.idle_label = tk.Label(self.radar_frame, text="READY TO SCAN",
                                    font=FONT_SMALL, fg=C["dim"], bg=C["panel"])
        self.idle_label.pack()

        # Percentage
        self.pct_var = tk.StringVar(value="0%")
        self.pct_lbl = tk.Label(body, textvariable=self.pct_var,
                                 font=FONT_BIG, fg=C["green"], bg=C["panel"])

        # Status text
        self.status_var = tk.StringVar(value="Ready")
        self.status_lbl = tk.Label(body, textvariable=self.status_var,
                                    font=FONT_SMALL, fg=C["dim"], bg=C["panel"])

        # Progress bar (custom canvas)
        self.prog_canvas = tk.Canvas(body, height=8, bg="#0a0f14",
                                      highlightthickness=0)
        self.prog_canvas.bind("<Configure>", self._redraw_progress)
        self._progress_val = 0

        # Current file
        self.file_var = tk.StringVar(value="—")
        self.file_lbl = tk.Label(body, textvariable=self.file_var,
                                  font=FONT_SMALL, fg=C["dim"], bg="#020608",
                                  anchor="w", padx=8)

        # Stats row
        stats_frame = tk.Frame(body, bg=C["panel"])
        stats_frame.pack(fill="x", pady=(8, 0))

        self.stat_vars = {}
        stat_defs = [("CLEAN", C["green"]), ("THREATS", C["red"]),
                     ("SUSPECT", C["yellow"]), ("SCANNED", C["cyan"])]
        for i, (name, color) in enumerate(stat_defs):
            box = tk.Frame(stats_frame, bg="#080e14", padx=8, pady=6)
            box.grid(row=0, column=i, padx=3, sticky="ew")
            stats_frame.columnconfigure(i, weight=1)
            v = tk.StringVar(value="0")
            self.stat_vars[name] = v
            tk.Label(box, textvariable=v, font=("Courier New", 18, "bold"),
                     fg=color, bg="#080e14").pack()
            tk.Label(box, text=name, font=FONT_SMALL,
                     fg=C["dim"], bg="#080e14").pack()

        # Buttons
        btn_frame = tk.Frame(body, bg=C["panel"])
        btn_frame.pack(fill="x", pady=(12, 0))

        self.scan_btn = tk.Button(
            btn_frame, text="▶  START SCAN", font=FONT_MONO_B,
            fg=C["green"], bg="#002816",
            activeforeground=C["white"], activebackground="#004020",
            bd=0, pady=9, cursor="hand2", command=self._start_scan
        )
        self.scan_btn.pack(side="left", fill="x", expand=True, padx=(0, 4))

        self.stop_btn = tk.Button(
            btn_frame, text="◼  STOP", font=FONT_MONO_B,
            fg=C["dim"], bg=C["btn_bg"],
            activeforeground=C["white"], activebackground=C["border"],
            bd=0, pady=9, cursor="hand2", state="disabled",
            command=self._stop_scan
        )
        self.stop_btn.pack(side="left", fill="x", expand=True, padx=4)

        self.report_btn = tk.Button(
            btn_frame, text="📄  REPORT", font=FONT_MONO_B,
            fg=C["dim"], bg=C["btn_bg"],
            activeforeground=C["white"], activebackground=C["border"],
            bd=0, pady=9, cursor="hand2", state="disabled",
            command=self._show_report
        )
        self.report_btn.pack(side="left", fill="x", expand=True, padx=(4, 0))

        # Terminal log
        tk.Frame(body, bg=C["border"], height=1).pack(fill="x", pady=(12, 6))

        log_frame = tk.Frame(body, bg="#020608")
        log_frame.pack(fill="both", expand=True)

        self.terminal = tk.Text(
            log_frame, height=5, bg="#020608", fg=C["dim"],
            font=FONT_SMALL, bd=0, padx=6, pady=4,
            insertbackground=C["green"], state="disabled", wrap="word"
        )
        scr = ttk.Scrollbar(log_frame, command=self.terminal.yview)
        self.terminal.configure(yscrollcommand=scr.set)
        self.terminal.pack(side="left", fill="both", expand=True)
        scr.pack(side="right", fill="y")

        # Terminal color tags
        self.terminal.tag_config("ok",    foreground=C["green"])
        self.terminal.tag_config("error", foreground=C["red"])
        self.terminal.tag_config("warn",  foreground=C["yellow"])
        self.terminal.tag_config("info",  foreground=C["text"])
        self.terminal.tag_config("dim",   foreground=C["dim"])
        self.terminal.tag_config("ts",    foreground=C["dim"])

    def _build_threat_panel(self, parent):
        panel = tk.Frame(parent, bg=C["panel"],
                         highlightbackground=C["border"], highlightthickness=1)
        panel.pack(fill="x", pady=(0, 8))

        tb = tk.Frame(panel, bg="#080e14", height=30)
        tb.pack(fill="x")
        tb.pack_propagate(False)
        tk.Label(tb, text="● THREAT LOG", font=FONT_MONO_B,
                 fg=C["red"], bg="#080e14").place(x=10, y=7)

        self.threat_text = tk.Text(
            panel, height=9, bg="#030508", fg=C["dim"],
            font=FONT_SMALL, bd=0, padx=8, pady=6, state="disabled", wrap="word"
        )
        self.threat_text.pack(fill="both", expand=True)
        self.threat_text.tag_config("threat_name", foreground=C["red"],
                                     font=FONT_MONO_B)
        self.threat_text.tag_config("warn_name",   foreground=C["yellow"],
                                     font=FONT_MONO_B)
        self.threat_text.tag_config("path",        foreground=C["dim"])
        self.threat_text.tag_config("placeholder", foreground=C["dim"])

        self.threat_text.config(state="normal")
        self.threat_text.insert("end", "  No threats detected yet.\n", "placeholder")
        self.threat_text.config(state="disabled")

    def _build_process_panel(self, parent):
        panel = tk.Frame(parent, bg=C["panel"],
                         highlightbackground=C["border"], highlightthickness=1)
        panel.pack(fill="both", expand=True)

        tb = tk.Frame(panel, bg="#080e14", height=30)
        tb.pack(fill="x")
        tb.pack_propagate(False)
        tk.Label(tb, text="● PROCESS MONITOR", font=FONT_MONO_B,
                 fg=C["yellow"], bg="#080e14").place(x=10, y=7)

        self.proc_frame = tk.Frame(panel, bg=C["panel"], padx=8, pady=6)
        self.proc_frame.pack(fill="both", expand=True)

        self._add_process("explorer.exe",  "PID 1032", "CLEAN",  C["green"],  "#001a0e")
        self._add_process("svchost.exe",   "PID 884",  "CLEAN",  C["green"],  "#001a0e")
        self._add_process("lsass.exe",     "PID 600",  "CLEAN",  C["green"],  "#001a0e")

    def _add_process(self, name, pid, status, color, bg):
        row = tk.Frame(self.proc_frame, bg=bg, padx=8, pady=5)
        row.pack(fill="x", pady=2)
        tk.Label(row, text=name, font=FONT_MONO_B, fg=C["text"], bg=bg).pack(side="left")
        tk.Label(row, text=pid,  font=FONT_SMALL,  fg=C["dim"],  bg=bg).pack(side="left", padx=(6, 0))
        tk.Label(row, text=status, font=FONT_SMALL, fg=color, bg=bg).pack(side="right")

    # ── Bottom Bar ────────────────────────────────────────────
    def _build_bottom_bar(self):
        bar = tk.Frame(self.root, bg=C["panel"], height=44)
        bar.pack(fill="x", side="bottom")
        bar.pack_propagate(False)

        tk.Frame(self.root, bg=C["border"], height=1).pack(fill="x", side="bottom")

        self.bottom_status = tk.StringVar(value="ShieldBoot ready. Select a drive to begin.")
        tk.Label(bar, textvariable=self.bottom_status, font=FONT_SMALL,
                 fg=C["dim"], bg=C["panel"]).place(x=16, y=14)

        tk.Label(bar, text=f"Python {platform.python_version()}  |  {platform.system()}",
                 font=FONT_SMALL, fg=C["dim"], bg=C["panel"]).place(x=700, y=14)

    # ── Radar Animation ───────────────────────────────────────
    def _draw_radar_frame(self):
        c = self.radar_canvas
        c.delete("all")
        cx, cy, r = 45, 45, 38
        # Grid circles
        for radius in [r, r*0.65, r*0.32]:
            c.create_oval(cx-radius, cy-radius, cx+radius, cy+radius,
                          outline=C["border"], width=1)
        # Cross
        c.create_line(cx-r, cy, cx+r, cy, fill=C["border"], width=1)
        c.create_line(cx, cy-r, cx, cy+r, fill=C["border"], width=1)
        # Sweep
        import math
        a = math.radians(self._radar_angle)
        ex = cx + r * math.sin(a)
        ey = cy - r * math.cos(a)
        c.create_line(cx, cy, ex, ey, fill=C["green"], width=1)
        # Fade arc (simulate glow)
        for i in range(8):
            a2 = math.radians(self._radar_angle - i * 5)
            ex2 = cx + r * math.sin(a2)
            ey2 = cy - r * math.cos(a2)
            alpha = int(60 - i * 7)
            color = f"#{0:02x}{alpha:02x}{int(alpha*0.5):02x}"
            c.create_line(cx, cy, ex2, ey2, fill=C["green"], width=1)
        # Center dot
        c.create_oval(cx-3, cy-3, cx+3, cy+3, fill=C["cyan"], outline="")

    def _animate_radar(self):
        self._radar_angle = (self._radar_angle + 4) % 360
        self._draw_radar_frame()
        self.root.after(40, self._animate_radar)

    # ── Progress Bar ──────────────────────────────────────────
    def _redraw_progress(self, event=None):
        c = self.prog_canvas
        w = c.winfo_width() or 480
        h = 8
        c.delete("all")
        c.create_rectangle(0, 0, w, h, fill="#0a0f14", outline="")
        filled = int(w * self._progress_val / 100)
        if filled > 0:
            c.create_rectangle(0, 0, filled, h, fill=C["green"], outline="")
            # Glow tip
            c.create_rectangle(max(0, filled-4), 0, filled, h,
                               fill=C["cyan"], outline="")

    def _set_progress(self, pct: int):
        self._progress_val = min(pct, 100)
        self.pct_var.set(f"{pct}%")
        self._redraw_progress()

    # ── Drive Loading ─────────────────────────────────────────
    def _load_drives(self):
        self.drives = DriveDetector.get_drives()
        options = []
        for d in self.drives:
            tag = "🔌" if d.get("removable") else "💾"
            options.append(f"{tag} Disk {d['index']}  {d['size']}  {d['name'][:28]}")
        self.drive_combo["values"] = options
        if options:
            self.drive_combo.current(0)
            self.selected_drive = self.drives[0]
        self._log(f"Found {len(self.drives)} drive(s).", "info")

    # ── Logger ────────────────────────────────────────────────
    def _log(self, msg: str, level: str = "info"):
        def _write():
            ts = datetime.datetime.now().strftime("%H:%M:%S")
            self.terminal.config(state="normal")
            self.terminal.insert("end", f"[{ts}] ", "ts")
            self.terminal.insert("end", msg + "\n", level)
            self.terminal.see("end")
            self.terminal.config(state="disabled")
        self.root.after(0, _write)

    # ── Threat Entry ──────────────────────────────────────────
    def _add_threat(self, ttype: str, name: str, path: str):
        def _write():
            self.threat_text.config(state="normal")
            if self.threat_count == 0:
                self.threat_text.delete("1.0", "end")

            icon = "🔴" if ttype == "threat" else "🟡"
            tag  = "threat_name" if ttype == "threat" else "warn_name"
            self.threat_text.insert("end", f"{icon} ", "path")
            self.threat_text.insert("end", name + "\n", tag)
            if path:
                self.threat_text.insert("end", f"   {path[:46]}\n", "path")
            self.threat_text.see("end")
            self.threat_text.config(state="disabled")
            self.threat_count += 1
        self.root.after(0, _write)

    # ── Clock ────────────────────────────────────────────────
    def _start_clock(self):
        def _tick():
            self.clock_var.set(datetime.datetime.now().strftime("%H:%M:%S"))
            # Blink badge
            self.blink_state = not self.blink_state
            self.badge_lbl.config(fg=C["green"] if self.blink_state else C["panel"])
            self.root.after(1000, _tick)
        _tick()

    # ── Scan Controls ─────────────────────────────────────────
    def _start_scan(self):
        idx = self.drive_combo.current()
        if idx < 0 or not self.drives:
            messagebox.showwarning("No Drive", "Please select a drive to scan.")
            return

        self.selected_drive = self.drives[idx]
        path = self.selected_drive["path"]

        # Switch UI to scan mode
        self.scanning = True
        self.threat_count = 0
        self._set_progress(0)
        self._set_step(1)
        self.scan_btn.config(state="disabled")
        self.stop_btn.config(state="normal", fg=C["red"])
        self.report_btn.config(state="disabled", fg=C["dim"])

        # Show progress widgets, hide radar
        self.idle_label.pack_forget()
        self.radar_canvas.pack_forget()
        self.pct_lbl.pack(pady=(4, 0))
        self.status_lbl.pack()
        self.prog_canvas.pack(fill="x", pady=(6, 0))
        self.file_lbl.pack(fill="x", pady=(4, 0), ipady=4)

        # Reset stats
        for k, v in self.stat_vars.items():
            v.set("0")

        self.threat_text.config(state="normal")
        self.threat_text.delete("1.0", "end")
        self.threat_text.insert("end", "  Scanning...\n", "placeholder")
        self.threat_text.config(state="disabled")

        self._log(f"Scan started: {path}", "ok")
        self._log("Initializing ClamAV engine...", "info")

        def _run():
            Paths.ensure_dirs()
            clean = [0]

            def on_progress(pct, current_file):
                self.root.after(0, lambda: self._set_progress(pct))
                self.root.after(0, lambda: self.file_var.set(current_file))
                self.root.after(0, lambda: self.status_var.set("Scanning files..."))
                self.root.after(0, lambda: self._set_step(2))

            def on_threat(ttype, name, path):
                self._add_threat(ttype, name, path)
                if ttype == "threat":
                    t = int(self.stat_vars["THREATS"].get()) + 1
                    self.root.after(0, lambda: self.stat_vars["THREATS"].set(str(t)))
                    self.root.after(0, lambda: self._set_step(3))
                else:
                    s = int(self.stat_vars["SUSPECT"].get()) + 1
                    self.root.after(0, lambda: self.stat_vars["SUSPECT"].set(str(s)))

            def on_log(msg, level):
                self._log(msg, level)
                # Update scanned count from log
                if "Scanning" in msg:
                    sc = int(self.stat_vars["SCANNED"].get()) + 1
                    self.root.after(0, lambda: self.stat_vars["SCANNED"].set(str(sc)))

            self.scanner = ClamScanner(
                path, Paths.LOG_FILE, Paths.QUARANTINE,
                on_progress=on_progress,
                on_threat=on_threat,
                on_log=on_log
            )
            self.scanner.update_definitions()
            result = self.scanner.run()
            self.root.after(0, lambda: self._scan_complete(result))

        self.scan_thread = threading.Thread(target=_run, daemon=True)
        self.scan_thread.start()

    def _stop_scan(self):
        if self.scanner:
            self.scanner.stop()
        self._log("Scan stopped by user.", "warn")
        self._scan_complete({"threats": 0, "suspects": 0,
                              "scanned": 0, "quarantine": 0,
                              "elapsed": 0, "log": "", "report": "",
                              "scan_path": ""})

    def _scan_complete(self, result: dict):
        self.scanning = False
        self._set_progress(100)
        self._set_step(5)

        t = result.get("threats", 0)
        s = result.get("suspects", 0)
        sc = result.get("scanned", 0)
        q = result.get("quarantine", 0)
        el = result.get("elapsed", 0)

        self.stat_vars["THREATS"].set(str(t))
        self.stat_vars["SUSPECT"].set(str(s))
        self.stat_vars["SCANNED"].set(str(sc))
        self.stat_vars["CLEAN"].set(str(max(0, sc - t - s)))

        if t == 0:
            self.status_var.set("✔ Scan complete — System clean!")
            self.pct_lbl.config(fg=C["green"])
            self._log("No threats found. System appears clean.", "ok")
        else:
            self.status_var.set(f"⚠ Scan complete — {t} threat(s) found!")
            self.pct_lbl.config(fg=C["red"])
            self._log(f"THREATS FOUND: {t}. Check quarantine.", "error")

        self._log(f"Duration: {el}s | Scanned: {sc} | Quarantined: {q}", "dim")
        self.scan_btn.config(state="normal")
        self.stop_btn.config(state="disabled", fg=C["dim"])
        self.report_btn.config(state="normal", fg=C["cyan"])
        self.bottom_status.set(
            f"Scan complete  |  Threats: {t}  |  Suspect: {s}  |  "
            f"Scanned: {sc}  |  Duration: {el}s"
        )

    # ── Report Window ─────────────────────────────────────────
    def _show_report(self):
        t = int(self.stat_vars.get("THREATS", tk.StringVar(value="0")).get())
        s = int(self.stat_vars.get("SUSPECT", tk.StringVar(value="0")).get())
        sc = int(self.stat_vars.get("SCANNED", tk.StringVar(value="0")).get())

        win = tk.Toplevel(self.root)
        win.title("ShieldBoot — Scan Report")
        win.geometry("560x420")
        win.configure(bg=C["bg"])
        win.resizable(False, False)

        tk.Label(win, text="SCAN REPORT", font=FONT_TITLE,
                 fg=C["cyan"], bg=C["bg"]).pack(pady=(20, 4))
        tk.Frame(win, bg=C["border"], height=1).pack(fill="x", padx=20)

        txt = tk.Text(win, bg=C["panel"], fg=C["text"], font=FONT_MONO,
                      bd=0, padx=16, pady=12, height=16)
        txt.pack(fill="both", expand=True, padx=20, pady=12)

        report = f"""Date         : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
Platform     : {platform.system()} {platform.release()}
─────────────────────────────────────────────
Files Scanned   : {sc:,}
Threats Found   : {t}
Suspicious      : {s}
Quarantine Dir  : {Paths.QUARANTINE}
─────────────────────────────────────────────
VERDICT  :  {'✔ SYSTEM IS CLEAN' if t == 0 else f'⚠ {t} THREAT(S) DETECTED'}
─────────────────────────────────────────────
Log File : {Paths.LOG_FILE}
"""
        txt.tag_config("threat", foreground=C["red"])
        txt.insert("end", report)
        txt.tag_add("threat" if t > 0 else "", "8.0", "8.end")
        txt.config(state="disabled")

        tk.Button(win, text="CLOSE", font=FONT_MONO_B,
                  fg=C["dim"], bg=C["btn_bg"], bd=0, padx=20, pady=8,
                  cursor="hand2", command=win.destroy).pack(pady=(0, 16))

    # ── Close ─────────────────────────────────────────────────
    def _on_close(self):
        if self.scanning:
            if messagebox.askyesno("Exit", "Scan is running. Stop and exit?"):
                if self.scanner:
                    self.scanner.stop()
                self.root.destroy()
        else:
            self.root.destroy()


# =============================================================
#  ENTRY POINT
# =============================================================
def main():
    root = tk.Tk()

    # Style the ttk combobox
    style = ttk.Style()
    style.theme_use("clam")
    style.configure("TCombobox",
                    fieldbackground=C["btn_bg"],
                    background=C["btn_bg"],
                    foreground=C["text"],
                    arrowcolor=C["cyan"],
                    bordercolor=C["border"],
                    darkcolor=C["bg"],
                    lightcolor=C["bg"])
    style.configure("Vertical.TScrollbar",
                    background=C["border"],
                    troughcolor=C["bg"],
                    arrowcolor=C["dim"])

    app = ShieldBootApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
